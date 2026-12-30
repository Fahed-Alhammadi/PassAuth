//! Registration, OPAQUE login, two-factor, sessions.
//!
//! Login never reveals whether an email exists: unknown emails get a
//! deterministic fake prelogin answer and the OPAQUE exchange runs against a
//! fake record, failing only at the final step like a wrong password.

use std::net::IpAddr;

use axum::extract::{FromRequestParts, State};
use axum::http::{HeaderMap, StatusCode, request::Parts};
use axum::routing::{get, post};
use axum::{Json, Router};
use passauth_core::item::{b64, unb64};
use passauth_core::kdf::KdfParams;
use passauth_core::keys::AccountBundle;
use passauth_core::opaque::Suite;
use passauth_core::opaque::opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration,
};
use rand_core06::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::canonical;
use crate::db::{now, now_ms};
use crate::email_change::{self, former_owner, sign_in_email};
use crate::error::{ApiError, ApiResult, code};
use crate::events::Event;
use crate::invites::{self, Entry};
use crate::mail::Email;
use crate::passkeys;
use crate::policies;
use crate::settings::Num;
use crate::state::{
    AppState, Class, DeviceInfo, DeviceLogin, KeyContext, PendingLogin, PendingRegistration,
    PendingTwoFactor, Sessions, SyncNotice, ct_eq, hash_token, normalize_email, random_token,
};
use crate::twofactor;

pub const ACCESS_TTL: i64 = 15 * 60;

/// An admin setting in days, as seconds. Read at each use: `session_days` (a
/// session ends this long after sign-in however often it is refreshed),
/// `refresh_days` (a device may stay away this long), `remember_device_days`.
fn days(state: &AppState, n: Num) -> i64 {
    state.num(n) * 86_400
}

/// `X-PassAuth-Client: <name>/<version>`, sent by every client app.
pub const CLIENT_HEADER: &str = "x-passauth-client";

/// The client app from [`CLIENT_HEADER`] (e.g. `ios/0.6.0`), if well-formed.
pub fn client_app(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(CLIENT_HEADER)?.to_str().ok()?.trim();
    let (name, version) = value.split_once('/')?;
    let part = |s: &str| {
        !s.is_empty()
            && s.len() <= 32
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.+".contains(&b))
    };
    (part(name) && part(version)).then(|| value.to_owned())
}

/// The first release of each app that reads epoch-bound (v2) account wraps (signed
/// sharing, 2026-11-16): `<name>/<version>` as the apps send it. The web vault is
/// served by the server (0.12.0 and later read them); the macOS AutoFill extension
/// carries the desktop app's version. Any other name is unknown here.
const READS_BOUND_WRAPS: &[(&str, (u64, u64, u64))] = &[
    ("web", (0, 12, 0)),
    ("desktop", (0, 9, 0)),
    ("macos-autofill", (0, 9, 0)),
    ("extension", (0, 8, 0)),
    ("ios", (0, 8, 0)),
    ("android", (0, 8, 0)),
];

/// Whether the app of a session (its [`CLIENT_HEADER`], `None` when it never said)
/// reads epoch-bound account wraps: a known app at or above its first such release.
/// Missing, unknown or unparseable = no (an app from before API 2 sent nothing).
/// Version: `X[.Y[.Z]]`, anything from the first `-` or `+` on ignored.
pub fn reads_bound_wraps(client: Option<&str>) -> bool {
    client_at_least(client, READS_BOUND_WRAPS)
}

/// The first release of each app that keeps vault manifests (2026-11-18): it sends
/// the next manifest with every write into a vault that has one, so a vault's first
/// manifest waits until every signed-in app of every member is one of these
/// (`manifest_ok` in `/sync`).
const KEEPS_MANIFESTS: &[(&str, (u64, u64, u64))] = &[
    ("web", (0, 15, 0)),
    ("desktop", (0, 13, 0)),
    ("macos-autofill", (0, 13, 0)),
    ("extension", (0, 12, 0)),
    ("ios", (0, 12, 0)),
    ("android", (0, 12, 0)),
];

/// Whether the app of a session keeps vault manifests ([`KEEPS_MANIFESTS`]; missing,
/// unknown or unparseable = no).
pub fn keeps_manifests(client: Option<&str>) -> bool {
    client_at_least(client, KEEPS_MANIFESTS)
}

/// The first desktop release that follows a changed email address: every one after 0.20.1.
const HANDLES_EMAIL_CHANGE: &[(&str, (u64, u64, u64))] = &[("desktop", (0, 20, 2))];

/// Whether the app of a request takes the account's address from `/sync` as it is now. A
/// desktop app from before the email change looks its Secret Key up under the address it
/// signed in with but saves it under the one in `/sync`: it would ask for the Secret Key
/// at every start. Every other app from before ignores the address in `/sync`.
pub fn handles_email_change(client: Option<&str>) -> bool {
    !client.is_some_and(|c| c.split_once('/').is_some_and(|(name, _)| name == "desktop"))
        || client_at_least(client, HANDLES_EMAIL_CHANGE)
}

/// Whether `client` (`<name>/<version>`) is a known app at or above its version in
/// `table`. Version: `X[.Y[.Z]]`, anything from the first `-` or `+` on ignored.
fn client_at_least(client: Option<&str>, table: &[(&str, (u64, u64, u64))]) -> bool {
    let Some((name, version)) = client.and_then(|c| c.split_once('/')) else {
        return false;
    };
    let Some(&(_, min)) = table.iter().find(|(n, _)| *n == name) else {
        return false;
    };
    let core = version.split(['-', '+']).next().unwrap_or_default();
    let mut parts = core.split('.');
    let mut next = |required: bool| -> Option<u64> {
        match parts.next() {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok(),
            None if !required => Some(0),
            _ => None,
        }
    };
    let (Some(major), Some(minor), Some(patch)) = (next(true), next(false), next(false)) else {
        return false;
    };
    parts.next().is_none() && (major, minor, patch) >= min
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/prelogin", post(prelogin))
        .route("/register/init", post(register_init))
        .route("/register/start", post(register_start))
        .route("/register/finish", post(register_finish))
        .route("/login/start", post(login_start))
        .route("/login/finish", post(login_finish))
        .route("/2fa/verify", post(two_factor_verify))
        .route("/2fa/email", post(two_factor_send_email))
        .route("/2fa/passkey/start", post(two_factor_passkey_start))
        .route("/2fa/passkey/finish", post(two_factor_passkey_finish))
        .route("/2fa/passkey/context", get(two_factor_passkey_context))
        .route("/refresh", post(refresh))
        .route("/logout", post(logout))
        .route("/verify-email", post(verify_email))
        .route("/verify-email/resend", post(resend_verification))
        .route("/requests", post(crate::auth_requests::create))
        .route("/requests/{id}", get(crate::auth_requests::poll))
}

// ---------------------------------------------------------------- extractor

/// An authenticated request (valid, unexpired access token).
#[derive(Clone)]
pub struct AuthUser {
    pub user_id: String,
    pub session_id: String,
    pub email: String,
    /// The app that sent the request ([`CLIENT_HEADER`]), for the activity log.
    pub client: Option<String>,
    /// The visitor's address ([`visitor_ip`]), for the activity log.
    pub ip: Option<String>,
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> ApiResult<Self> {
        // Header only: `?access_token=` is accepted on the WebSocket route alone (`ws::WsUser`).
        let token = bearer(&parts.headers).ok_or(ApiError::Unauthorized)?;
        let mut user = authenticate(state, &token).await?;
        policies::two_step_gate(
            state,
            &user.user_id,
            &parts.method,
            policies::request_path(parts),
        )
        .await?;
        user.client = client_app(&parts.headers);
        user.ip = visitor_ip(state, &parts.headers);
        Ok(user)
    }
}

pub async fn authenticate(state: &AppState, token: &str) -> ApiResult<AuthUser> {
    let hash = hash_token(token);
    let row: Option<(String, String, String, i64)> = sqlx::query_as(
        "SELECT s.id, s.user_id, u.email, s.refresh_retries FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.access_hash = $1 AND s.access_expires > $2 AND u.disabled = 0",
    )
    .bind(&hash)
    .bind(now())
    .fetch_optional(&state.db)
    .await?;
    let (session_id, user_id, email, retries) = row.ok_or(ApiError::Unauthorized)?;
    if retries > 0 {
        // The first use of the tokens of a refresh: its answer arrived, so the token
        // before them is now spent for good ([`refresh`]). No row: a retry replaced
        // this access token since the read above. While a long write holds the database
        // this must not hold up a request that only reads: it is remembered here instead,
        // and a later request writes it down.
        let clear = sqlx::query(
            "UPDATE sessions SET refresh_retries = 0 WHERE id = $1 AND access_hash = $2",
        )
        .bind(&session_id)
        .bind(&hash);
        match state.db.execute_if_free(clear).await? {
            Some(done) if done.rows_affected() == 0 => return Err(ApiError::Unauthorized),
            Some(_) => {}
            None => state.used_tokens.add(&session_id, &hash),
        }
    }
    Ok(AuthUser {
        user_id,
        session_id,
        email,
        client: None,
        ip: None,
    })
}

pub fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get("authorization")?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(|t| t.trim().to_owned())
}

/// Internal header set by the server from the TCP peer address (see `main::peer_ip`).
pub const PEER_IP_HEADER: &str = "x-passauth-peer-ip";

/// Client address for rate limiting.
///
/// The `IP_HEADER` value is believed only when the TCP peer is a trusted proxy
/// (`TRUSTED_PROXIES`, default loopback and private networks), and then the
/// right-most address that isn't itself a trusted proxy is used: entries to
/// its left were written by the client and can be anything. Several lines of the
/// header count as one list in their order (some proxies add a line of their own
/// instead of extending the visitor's). When every address is a trusted proxy's,
/// the right-most one is used, the only one the nearest proxy saw itself. IPv6
/// addresses are bucketed by /64, since one host usually controls a whole /64.
pub fn client_ip(state: &AppState, headers: &HeaderMap) -> String {
    client_addr(state, headers).map_or_else(|| "direct".into(), rate_key)
}

/// The visitor's address as text (IPv4-mapped IPv6 as IPv4), for the activity log.
pub fn visitor_ip(state: &AppState, headers: &HeaderMap) -> Option<String> {
    client_addr(state, headers).map(|ip| canonical(ip).to_string())
}

/// The visitor's address: `IP_HEADER` when the peer is a trusted proxy, else the TCP peer.
pub fn client_addr(state: &AppState, headers: &HeaderMap) -> Option<IpAddr> {
    let peer: Option<IpAddr> = headers
        .get(PEER_IP_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());
    let trusted = |ip: IpAddr| match &state.config.trusted_proxies {
        Some(nets) => nets.iter().any(|n| n.contains(ip)),
        None => is_private(ip),
    };
    let forwarded = state
        .config
        .ip_header
        .as_deref()
        .filter(|_| peer.is_some_and(trusted))
        .and_then(|name| {
            let hops: Vec<IpAddr> = headers
                .get_all(name)
                .iter()
                // By bytes: a visitor's entry that isn't text must not hide the others.
                .flat_map(|line| line.as_bytes().split(|b| *b == b','))
                .filter_map(|h| parse_hop(std::str::from_utf8(h).ok()?.trim()))
                .collect();
            hops.iter()
                .rev()
                .find(|ip| !trusted(**ip))
                .or(hops.last())
                .copied()
        });
    forwarded.or(peer)
}

/// An address from a forwarding header: `1.2.3.4`, `1.2.3.4:567`, `[::1]:80` or `::1`.
fn parse_hop(h: &str) -> Option<IpAddr> {
    h.parse()
        .ok()
        .or_else(|| h.parse::<std::net::SocketAddr>().ok().map(|a| a.ip()))
        .or_else(|| h.trim_start_matches('[').trim_end_matches(']').parse().ok())
}

fn is_private(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// The visitor's rate-limit bucket where many addresses of one site must not count
/// as many visitors (new sign-in requests, the admin sign-in): the IPv4 address, or
/// the IPv6 /48 (one site often holds a whole /48: /64 buckets would give it 65,536).
pub(crate) fn site_bucket(state: &AppState, headers: &HeaderMap) -> String {
    match client_addr(state, headers).map(canonical) {
        Some(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
        Some(ip) => ip.to_string(),
        None => "direct".into(),
    }
}

/// Rate-limit bucket for an address (IPv6 by /64).
fn rate_key(ip: IpAddr) -> String {
    match canonical(ip) {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

/// A per-address limit ([`Class::Address`]).
fn limit(state: &AppState, key: String, n: u32, window: i64) -> ApiResult<()> {
    state.limiter.limit(Class::Address, &key, n, window)
}

/// A limit of an account that is signed in, or that a sign-in in progress has proven
/// exists ([`Class::Target`]).
pub(crate) fn limit_account(state: &AppState, key: String, n: u32, window: i64) -> ApiResult<()> {
    state.limiter.limit(Class::Target, &key, n, window)
}

/// Sign-in attempts per email within [`LOGIN_PER_EMAIL_WINDOW`] from every address
/// together. Counted in a [`crate::state::SlotCounter`]: every email, with an account
/// or not, the same way, and no flood of other emails resets it.
pub const LOGIN_PER_EMAIL: u32 = 100;
pub const LOGIN_PER_EMAIL_WINDOW: i64 = 300;
/// Confirmation emails anyone may ask for again per address and hour, from every address
/// together.
pub const RESENDS_PER_EMAIL: u32 = 5;

// ---------------------------------------------------------------- prelogin

#[derive(Deserialize)]
struct EmailBody {
    email: String,
}

#[derive(Serialize)]
pub struct Prelogin {
    pub account_id: String,
    pub kdf: KdfParams,
    pub secret_key_required: bool,
}

async fn prelogin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<EmailBody>,
) -> ApiResult<Json<Prelogin>> {
    // Every sign-in starts here, so twice the sign-in attempts (60 by default).
    let attempts = state.num(Num::SigninAttemptsPerMinute) as u32;
    limit(
        &state,
        format!("prelogin:{}", client_ip(&state, &headers)),
        attempts * 2,
        60,
    )?;
    let email = sign_in_email(&state.db, &normalize_email(&b.email)).await?;
    let bundle: Option<String> = sqlx::query_scalar("SELECT bundle FROM users WHERE email = $1")
        .bind(&email)
        .fetch_optional(&state.db)
        .await?;
    Ok(Json(match bundle {
        Some(json) => {
            let b: AccountBundle = serde_json::from_str(&json).map_err(anyhow::Error::from)?;
            Prelogin {
                account_id: b.account_id,
                kdf: b.kdf,
                secret_key_required: b.secret_key_enabled,
            }
        }
        None => fake_prelogin(&state, &email),
    }))
}

pub(crate) fn keyed(state: &AppState, label: &str, email: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(state.prelogin_secret);
    h.update(label.as_bytes());
    h.update(email.as_bytes());
    h.finalize().into()
}

/// The answer for an email without an account: stable, and shaped like a new
/// account's under the server's policies (key derivation, Secret Key), so it
/// doesn't stand out from real ones.
fn fake_prelogin(state: &AppState, email: &str) -> Prelogin {
    let id: [u8; 16] = keyed(state, "id", email)[..16]
        .try_into()
        .expect("16 bytes");
    let salt = &keyed(state, "salt", email)[..16];
    let (memory_kib, iterations) = policies::new_account_kdf(state);
    Prelogin {
        account_id: uuid::Builder::from_random_bytes(id).into_uuid().to_string(),
        kdf: KdfParams {
            memory_kib,
            iterations,
            parallelism: 1,
            salt: b64(salt),
        },
        secret_key_required: state.flag(crate::settings::Flag::RequireSecretKey),
    }
}

// ------------------------------------------------------------ registration

#[derive(Deserialize)]
struct RegisterInit {
    email: String,
    /// The token of the invitation link (`invite=`), when the visitor came with one. Apps
    /// from before it don't send it.
    #[serde(default)]
    invite_token: Option<String>,
}

/// Whether `email` (normalized) can be the address of a new account: one `@` with text on
/// both sides, and nothing invisible or blank that could make it pass for another address
/// or break the lines of an email. Unlike a changed address (`is_statement_email`) it may
/// have letters outside ASCII.
pub(crate) fn is_email(email: &str) -> bool {
    email.len() <= 254
        && !email
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_format(c))
        && email
            .split_once('@')
            .is_some_and(|(l, d)| !l.is_empty() && !d.is_empty() && !d.contains('@'))
}

async fn register_init(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<RegisterInit>,
) -> ApiResult<Json<Value>> {
    limit(
        &state,
        format!("register:{}", client_ip(&state, &headers)),
        10,
        3600,
    )?;
    let email = normalize_email(&b.email);
    if !is_email(&email) {
        return Err(ApiError::bad("invalid email address"));
    }
    let token = b.invite_token.as_deref();
    let taken = {
        let mut conn = state.db.acquire().await?;
        invites::may_register(&mut conn, &state, &email, token).await?;
        let there: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
            .bind(&email)
            .fetch_one(&mut *conn)
            .await?;
        // The invited person, with the link, may take the place of an account made without it.
        (there > 0
            && !(invites::unproven_account(&mut conn, &email)
                .await?
                .is_some()
                && invites::opened(&mut conn, &email, token).await?))
            || former_owner(&mut conn, &email).await?.is_some()
    };
    if taken {
        return Err(email_change::taken());
    }
    let account_id = uuid::Uuid::new_v4().to_string();
    let registration_id = state.registrations.insert(
        PendingRegistration {
            email,
            account_id: account_id.clone(),
            invite_token: b.invite_token,
        },
        15 * 60,
    );
    Ok(Json(
        json!({ "registration_id": registration_id, "account_id": account_id }),
    ))
}

#[derive(Deserialize)]
struct RegisterStart {
    registration_id: String,
    message: String,
}

async fn register_start(
    State(state): State<AppState>,
    Json(b): Json<RegisterStart>,
) -> ApiResult<Json<Value>> {
    let (exp, pending) = state
        .registrations
        .take(&b.registration_id)
        .ok_or(ApiError::expired("registration expired"))?;
    let req = RegistrationRequest::<Suite>::deserialize(&unb64(&b.message)?)
        .map_err(|_| ApiError::bad("bad message"))?;
    let resp =
        ServerRegistration::<Suite>::start(&state.opaque, req, pending.account_id.as_bytes())
            .map_err(|_| ApiError::bad("bad message"))?;
    state
        .registrations
        .put_back(b.registration_id, pending, exp);
    Ok(Json(json!({ "message": b64(&resp.message.serialize()) })))
}

#[derive(Deserialize)]
pub struct NewVault {
    pub id: String,
    pub meta: String,
    pub wrapped_key: String,
}

#[derive(Deserialize)]
struct RegisterFinish {
    registration_id: String,
    upload: String,
    bundle: AccountBundle,
    #[serde(default)]
    name: String,
    vault: NewVault,
}

/// "Name (email)" for an email to someone else, or the email alone. The name is that
/// person's own text: one short line, nothing to dress up as.
pub(crate) fn person(name: &str, email: &str) -> String {
    let (name, email) = (display_text(name, 64), display_text(email, 254));
    if name.is_empty() {
        email
    } else {
        format!("{name} ({email})")
    }
}

/// Take the account's row for the rest of the transaction, its first write. PostgreSQL runs
/// requests of one account side by side: what depends on its other two-step methods or
/// security keys then sees them as the request before left them. (An update, so SQLite
/// never has to upgrade a read transaction.)
pub(crate) async fn lock_account(conn: &mut sqlx::AnyConnection, user_id: &str) -> ApiResult<()> {
    sqlx::query("UPDATE users SET updated_at = updated_at WHERE id = $1")
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(())
}

/// A person's name as stored: trimmed, at most 100 characters (not bytes: letters
/// outside the Latin alphabet take two or more).
pub(crate) fn account_name(name: &str) -> ApiResult<&str> {
    let name = name.trim();
    if name.chars().count() > 100 {
        return Err(ApiError::bad("name too long"));
    }
    Ok(name)
}

async fn register_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<RegisterFinish>,
) -> ApiResult<Json<Value>> {
    let (_, pending) = state
        .registrations
        .take(&b.registration_id)
        .ok_or(ApiError::expired("registration expired"))?;
    if b.bundle.account_id != pending.account_id {
        return Err(ApiError::bad("bundle does not match registration"));
    }
    b.bundle.kdf.validate()?;
    policies::check_new_keys(&state, &b.bundle)?;
    let name = account_name(&b.name)?;
    let upload = RegistrationUpload::<Suite>::deserialize(&unb64(&b.upload)?)
        .map_err(|_| ApiError::bad("bad upload"))?;
    let record = b64(&ServerRegistration::<Suite>::finish(upload).serialize());
    let t = now();
    let verified = !state.mailer.enabled();
    let token = pending.invite_token.as_deref();
    let mut tx = state.db.begin().await?;
    invites::hold(&mut tx, &pending.email).await?;
    let replaced = invites::replace_unproven(&mut tx, &state, &pending.email, token).await?;
    sqlx::query(
        "INSERT INTO users (id, email, name, email_verified, disabled, opaque_record, bundle, public_key, revision, created_at, updated_at)
         VALUES ($1, $2, $3, $4, 0, $5, $6, $7, $8, $9, $9)",
    )
    .bind(&pending.account_id)
    .bind(&pending.email)
    .bind(name)
    .bind(verified as i64)
    .bind(&record)
    .bind(serde_json::to_string(&b.bundle).map_err(anyhow::Error::from)?)
    .bind(&b.bundle.public_key)
    .bind(now_ms())
    .bind(t)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        ApiError::conflict_on_unique(
            e,
            code::ACCOUNT_EXISTS,
            "an account with this email already exists",
        )
    })?;
    // Only now, after the write (keep this order, here and in `email_change::confirm`):
    // the unique index made the insert wait for an account leaving this address at the same
    // moment, and its reservation is visible now. Read before the insert, both could go
    // through and people who know that account would see this one under its address.
    if former_owner(&mut tx, &pending.email).await?.is_some() {
        return Err(email_change::taken());
    }
    // Up to 15 minutes after the first request: the invitation may be gone, or sign-ups closed.
    let entry = invites::may_register(&mut tx, &state, &pending.email, token).await?;
    let unproven = i64::from(entry == Entry::Unproven);
    crate::vault::insert_vault(&mut tx, &pending.account_id, &b.vault, "owner", "account").await?;
    let stmt = if entry == Entry::Unproven {
        // The invitation stays for whoever it was sent to.
        "UPDATE users SET invite_unproven = 1 WHERE email = $1"
    } else {
        "DELETE FROM invites WHERE email = $1"
    };
    sqlx::query(stmt)
        .bind(&pending.email)
        .execute(&mut *tx)
        .await?;
    let (client, ip) = (client_app(&headers), visitor_ip(&state, &headers));
    for event in [
        Event::new("account.created"),
        Event::new("vault.created").vault(&b.vault.id),
    ] {
        event
            .actor(&pending.account_id)
            .from(client.clone(), ip.clone())
            .record(&mut tx, &state)
            .await?;
    }
    tx.commit().await?;
    if let Some(replaced) = replaced {
        replaced.settle(&state).await;
    }

    if !verified {
        send_verification(&state, &pending.account_id, &pending.email).await?;
    }
    tracing::info!(user = %pending.account_id, "account registered");
    // Only when the sign-in would be refused: otherwise the apps open the new vault at once.
    let required = state.must_confirm_email(verified as i64, unproven);
    Ok(Json(
        json!({ "user_id": pending.account_id, "email_verification_required": required }),
    ))
}

/// [`verification_email`] in the background.
async fn send_verification(state: &AppState, user_id: &str, email: &str) -> ApiResult<()> {
    let message = verification_email(state, user_id).await?;
    state.mailer.send_later(email.to_owned(), message);
    Ok(())
}

/// The email with a new confirmation link for the account's address (48 hours); the
/// link sent before stops working.
pub(crate) async fn verification_email(state: &AppState, user_id: &str) -> ApiResult<Email> {
    let token = random_token();
    sqlx::query("DELETE FROM email_tokens WHERE user_id = $1 AND purpose = 'verify'")
        .bind(user_id)
        .execute(&state.db)
        .await?;
    sqlx::query("INSERT INTO email_tokens (id, user_id, purpose, token_hash, attempts, expires_at) VALUES ($1, $2, 'verify', $3, 0, $4)")
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(user_id)
        .bind(hash_token(&token))
        .bind(now() + 48 * 3600)
        .execute(&state.db)
        .await?;
    Ok(Email {
        subject: "Verify your PassAuth email".into(),
        heading: "Confirm your email address".into(),
        body: "Welcome to PassAuth! Confirm this address to finish setting up your account. The link expires in 48 hours.\nIf you didn't create this account, don't confirm it.".into(),
        action: Some(("Verify email".into(), format!("{}/verify-email?token={token}", state.config.domain))),
        code: None,
    })
}

/// Mark the account's address confirmed inside the caller's transaction; its
/// confirmation links stop working, and an invitation for the address is used up. Returns
/// the new sync revision for `notify_sync` (`/sync` reports `email_verified`); `None` when
/// the account is gone.
pub(crate) async fn confirm_email(
    tx: &mut sqlx::AnyConnection,
    user_id: &str,
) -> ApiResult<Option<i64>> {
    // The invitation first, as in `register_finish`, or the two could wait for each other.
    sqlx::query("DELETE FROM invites WHERE email = (SELECT email FROM users WHERE id = $1)")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE users SET email_verified = 1, invite_unproven = 0, updated_at = $1 WHERE id = $2",
    )
    .bind(now())
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM email_tokens WHERE user_id = $1 AND purpose = 'verify'")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    crate::vault::bump_user(tx, user_id).await
}

#[derive(Deserialize)]
struct TokenBody {
    token: String,
}

async fn verify_email(
    State(state): State<AppState>,
    Json(b): Json<TokenBody>,
) -> ApiResult<Json<Value>> {
    let user_id: Option<String> = sqlx::query_scalar(
        "SELECT user_id FROM email_tokens WHERE purpose = 'verify' AND token_hash = $1 AND expires_at > $2",
    )
    .bind(hash_token(&b.token))
    .bind(now())
    .fetch_optional(&state.db)
    .await?;
    let user_id = user_id.ok_or(ApiError::expired("invalid or expired link"))?;
    let mut tx = state.db.begin().await?;
    // `/sync` reports `email_verified`: signed-in devices pick the change up.
    let Some(revision) = confirm_email(&mut tx, &user_id).await? else {
        // Deleted or replaced (`invites.rs`) since the read above.
        return Err(ApiError::expired("invalid or expired link"));
    };
    tx.commit().await?;
    state.notify_sync(vec![(user_id, SyncNotice::new(revision, None))]);
    Ok(Json(json!({ "verified": true })))
}

async fn resend_verification(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<EmailBody>,
) -> ApiResult<Json<Value>> {
    limit(
        &state,
        format!("resend:{}", client_ip(&state, &headers)),
        5,
        3600,
    )?;
    let email = normalize_email(&b.email);
    // Whether or not it has an account, so the answer doesn't tell. The link sent last keeps
    // working, so nobody can keep someone from confirming their address either.
    state.limiter.resend_email.limit(&email)?;
    let row: Option<(String, i64)> =
        sqlx::query_as("SELECT id, email_verified FROM users WHERE email = $1")
            .bind(&email)
            .fetch_optional(&state.db)
            .await?;
    if let Some((id, 0)) = row {
        send_verification(&state, &id, &email).await?;
    }
    Ok(Json(json!({ "ok": true })))
}

// ------------------------------------------------------------------- login

#[derive(Deserialize)]
struct LoginStart {
    email: String,
    message: String,
}

async fn login_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<LoginStart>,
) -> ApiResult<Json<Value>> {
    let typed = normalize_email(&b.email);
    limit(
        &state,
        format!("login-ip:{}", client_ip(&state, &headers)),
        state.num(Num::SigninAttemptsPerMinute) as u32,
        60,
    )?;
    // Before the limits per email: a former address gives no extra tries.
    let email = sign_in_email(&state.db, &typed).await?;
    // Per (email, address), so nobody can lock an account out from elsewhere;
    // the higher per-email ceiling still slows a distributed guesser.
    let ip = client_ip(&state, &headers);
    limit(&state, format!("login-email:{email}:{ip}"), 10, 300)?;
    state.limiter.login_email.limit(&email)?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT id, opaque_record FROM users WHERE email = $1")
            .bind(&email)
            .fetch_optional(&state.db)
            .await?;
    let (account, record, credential_id) = match row {
        Some((id, stored)) => {
            let record = ServerRegistration::<Suite>::deserialize(&unb64(&stored)?)
                .map_err(|_| anyhow::anyhow!("corrupt OPAQUE record"))?;
            (Some((id.clone(), stored)), Some(record), id)
        }
        None => (None, None, fake_prelogin(&state, &email).account_id),
    };
    let req = CredentialRequest::<Suite>::deserialize(&unb64(&b.message)?)
        .map_err(|_| ApiError::bad("bad message"))?;
    let start = ServerLogin::start(
        &mut OsRng,
        &state.opaque,
        record,
        req,
        credential_id.as_bytes(),
        ServerLoginParameters::default(),
    )
    .map_err(|_| ApiError::bad("bad message"))?;
    let login_id = state.logins.insert(
        PendingLogin {
            account,
            email: typed,
            state: start.state.serialize().to_vec(),
        },
        120,
    );
    Ok(Json(
        json!({ "login_id": login_id, "message": b64(&start.message.serialize()) }),
    ))
}

#[derive(Deserialize)]
pub struct DeviceBody {
    pub id: String,
    pub name: String,
    #[serde(default = "default_kind")]
    pub kind: String,
}

fn default_kind() -> String {
    "web".into()
}

/// Unicode format characters (general category Cf: bidi embeddings, overrides and
/// isolates, zero-width characters, the byte order mark, tags…) and the line and
/// paragraph separators: invisible, or able to make a text read differently from
/// what it is (`evil\u{202E}moc.elgoog`).
fn is_format(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Text someone else's screen or email shows as it was sent (a device name):
/// without control and format characters, at most `max` characters, trimmed.
pub(crate) fn display_text(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !is_format(*c))
        .take(max)
        .collect::<String>()
        .trim()
        .to_owned()
}

impl DeviceBody {
    /// Bounded, printable device details (they appear in emails and the session list).
    pub(crate) fn validated(self) -> ApiResult<DeviceInfo> {
        let id = self.id.trim();
        if id.is_empty()
            || id.len() > 128
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c))
        {
            return Err(ApiError::bad("invalid device id"));
        }
        let kind = self.kind.trim().to_ascii_lowercase();
        if kind.is_empty()
            || kind.len() > 32
            || !kind
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
        {
            return Err(ApiError::bad("invalid device kind"));
        }
        Ok(DeviceInfo {
            id: id.to_owned(),
            name: display_text(&self.name, 100),
            kind,
        })
    }
}

#[derive(Deserialize)]
struct LoginFinish {
    login_id: String,
    message: String,
    device: DeviceBody,
    /// "session" (default) or "reauth" (fresh proof of password for sensitive actions).
    #[serde(default)]
    purpose: Option<String>,
    remember_token: Option<String>,
}

async fn login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<LoginFinish>,
) -> ApiResult<Json<Value>> {
    let (_, pending) = state
        .logins
        .take(&b.login_id)
        .ok_or(ApiError::expired("login expired, try again"))?;
    let server_login = ServerLogin::<Suite>::deserialize(&pending.state)
        .map_err(|_| anyhow::anyhow!("corrupt login state"))?;
    // A finalization that doesn't even parse is a wrong password too (and counted).
    let fin = CredentialFinalization::<Suite>::deserialize(&unb64(&b.message)?).ok();
    let ok = fin.is_some_and(|fin| {
        server_login
            .finish(fin, ServerLoginParameters::default())
            .is_ok()
    });
    let reauth = b.purpose.as_deref() == Some("reauth");
    let (user_id, record) = match (ok, pending.account) {
        (true, Some(account)) => account,
        (_, known) => {
            if let Some((id, _)) = known {
                let reason = if reauth { "reauth" } else { "password" };
                failed(&state, &headers, &id, reason);
            }
            return Err(ApiError::InvalidCredentials);
        }
    };

    if reauth {
        let current = match bearer(&headers) {
            Some(t) => authenticate(&state, &t).await?,
            None => return Err(ApiError::Unauthorized),
        };
        if current.user_id != user_id {
            return Err(ApiError::Forbidden(
                "re-authentication must use the signed-in account".into(),
            ));
        }
        let token = state.reauth.insert(user_id.clone(), 5 * 60);
        // The password may have changed since this proof began. Checked with the token
        // in place: a change committed after this read drops it (`keys_finish`).
        let stored: Option<String> =
            sqlx::query_scalar("SELECT opaque_record FROM users WHERE id = $1")
                .bind(&user_id)
                .fetch_optional(&state.db)
                .await?;
        if stored.as_ref() != Some(&record) {
            state.reauth.take(&token);
            return Err(ApiError::InvalidCredentials);
        }
        return Ok(Json(json!({ "reauth_token": token })));
    }

    let (disabled, verified, unproven): (i64, i64, i64) =
        sqlx::query_as("SELECT disabled, email_verified, invite_unproven FROM users WHERE id = $1")
            .bind(&user_id)
            .fetch_one(&state.db)
            .await?;
    if disabled != 0 {
        failed(&state, &headers, &user_id, "account_disabled");
        return Err(ApiError::coded(
            StatusCode::FORBIDDEN,
            code::ACCOUNT_DISABLED,
            "this account is disabled",
        ));
    }
    if state.must_confirm_email(verified, unproven) {
        failed(&state, &headers, &user_id, "email_not_verified");
        return Err(ApiError::coded(
            StatusCode::FORBIDDEN,
            code::EMAIL_NOT_VERIFIED,
            "email_not_verified",
        ));
    }

    let device = b.device.validated()?;
    let providers = twofactor::enabled_providers(&state.db, &user_id).await?;
    let remembered = match &b.remember_token {
        Some(t) => remembered_device(&state, &user_id, &device.id, &hash_token(t)).await?,
        None => false,
    };
    if !providers.is_empty() && !remembered {
        return Ok(Json(two_factor_challenge(
            &state,
            user_id,
            record,
            pending.email,
            device,
            providers,
        )));
    }
    let two_step = remembered.then_some("remembered_device");
    Ok(Json(
        issue_session(
            &state,
            &headers,
            &user_id,
            &device,
            None,
            two_step,
            None,
            SignIn::Password {
                record: &record,
                email: &pending.email,
            },
        )
        .await?
        // Nothing to use up here.
        .ok_or(ApiError::InvalidCredentials)?,
    ))
}

/// The answer that asks a password sign-in for two-step login
/// (`two_factor_required`, a five-minute `two_factor_token`, the account's
/// `providers` plus `recovery`).
fn two_factor_challenge(
    state: &AppState,
    user_id: String,
    record: String,
    email: String,
    device: DeviceInfo,
    providers: Vec<String>,
) -> Value {
    let token = state.two_factor.insert(
        PendingTwoFactor {
            user_id,
            record,
            email,
            device,
            attempts: 0,
            passkey: None,
            key_context: None,
        },
        5 * 60,
    );
    let mut all = providers;
    all.push(twofactor::RECOVERY.into());
    json!({ "two_factor_required": true, "two_factor_token": token, "providers": all })
}

/// Count a failed sign-in to an existing account in the activity log, after the
/// answer has gone out (`events::FailureLog`): the answer takes as long as one
/// for an email without an account, which writes nothing. Best effort: the
/// sign-in already failed, and the answer stays the same.
pub(crate) fn failed(state: &AppState, headers: &HeaderMap, user_id: &str, reason: &'static str) {
    state.failures.record(
        user_id,
        reason,
        client_app(headers),
        visitor_ip(state, headers),
        state.numbers.event_ip(),
    );
}

/// Whether `device_id` holds an unexpired "remember this device" token for the
/// account whose SHA-256 is `token_hash` (it then skips two-step login).
pub(crate) async fn remembered_device(
    state: &AppState,
    user_id: &str,
    device_id: &str,
    token_hash: &str,
) -> ApiResult<bool> {
    let hash: Option<(Option<String>, Option<i64>)> = sqlx::query_as(
        "SELECT remember_hash, remember_expires FROM devices WHERE user_id = $1 AND id = $2",
    )
    .bind(user_id)
    .bind(device_id)
    .fetch_optional(&state.db)
    .await?;
    Ok(matches!(hash, Some((Some(h), Some(exp))) if exp > now() && ct_eq(&h, token_hash)))
}

#[derive(Deserialize)]
struct TwoFactorVerify {
    two_factor_token: String,
    provider: String,
    code: String,
    #[serde(default)]
    remember: bool,
}

async fn two_factor_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<TwoFactorVerify>,
) -> ApiResult<Json<Value>> {
    let (exp, pending) = state
        .two_factor
        .take(&b.two_factor_token)
        .ok_or(ApiError::expired("sign-in expired, start again"))?;
    if let Err(e) = reserve_two_factor(&state, &pending.user_id).await {
        // Nothing was checked: the sign-in goes on once a try is free again.
        state.two_factor.put_back(b.two_factor_token, pending, exp);
        return Err(e);
    }
    let proof = match twofactor::check(&state.db, &pending.user_id, &b.provider, &b.code).await {
        Ok(Some(proof)) => proof,
        Ok(None) => {
            return Err(
                two_factor_failed(&state, &headers, b.two_factor_token, pending, exp).await?,
            );
        }
        Err(e) => {
            // Nothing was checked (a method unknown here, the database): not a wrong code.
            let _ = twofactor::release_attempt(&state.db, &pending.user_id).await;
            if undecided(&e) {
                state.two_factor.put_back(b.two_factor_token, pending, exp);
            }
            return Err(e);
        }
    };
    let method = match b.provider.as_str() {
        twofactor::TOTP => twofactor::TOTP,
        twofactor::EMAIL => twofactor::EMAIL,
        _ => twofactor::RECOVERY,
    };
    let second = SecondStep::Code(proof);
    let done = two_factor_session(&state, &headers, &pending, method, &second, b.remember).await;
    match done {
        Ok(Some(session)) => Ok(Json(session)),
        // Used by another request since the check.
        Ok(None) => {
            Err(two_factor_failed(&state, &headers, b.two_factor_token, pending, exp).await?)
        }
        Err(e) => {
            if undecided(&e) {
                state.two_factor.put_back(b.two_factor_token, pending, exp);
            }
            Err(e)
        }
    }
}

/// An error that says nothing about the sign-in itself (the database, a long write): it can
/// go on with the same code.
fn undecided(e: &ApiError) -> bool {
    matches!(
        e,
        ApiError::Busy | ApiError::Internal(_) | ApiError::Conflict(_)
    )
}

/// The session of a sign-in whose second step was right; see [`issue_session`]. After an
/// [`undecided`] error neither the second step nor the try counted for it is used up.
async fn two_factor_session(
    state: &AppState,
    headers: &HeaderMap,
    pending: &PendingTwoFactor,
    method: &'static str,
    second: &SecondStep,
    remember: bool,
) -> ApiResult<Option<Value>> {
    let done = issue_session(
        state,
        headers,
        &pending.user_id,
        &pending.device,
        remember.then(random_token),
        Some(method),
        Some(second),
        SignIn::Password {
            record: &pending.record,
            email: &pending.email,
        },
    )
    .await;
    if done.as_ref().is_err_and(undecided) {
        let _ = twofactor::release_attempt(&state.db, &pending.user_id).await;
        if let SecondStep::Code(proof) = second {
            let _ = proof.keep(&state.db).await;
        }
    }
    done
}

/// Count a try of the account's two-step login before it is checked, so tries made at
/// the same moment can't get past the hourly limit together; 429 when none is left.
async fn reserve_two_factor(state: &AppState, user_id: &str) -> ApiResult<()> {
    let max = state.num(Num::TwoStepAttemptsPerHour);
    match twofactor::reserve_attempt(&state.db, user_id, max).await? {
        None => Ok(()),
        Some(left) => Err(ApiError::TooManyRequests(left)),
    }
}

/// The try counted by [`reserve_two_factor`] was a wrong code or a failed security-key
/// assertion: pause two-step login when it was the last one allowed, keep the sign-in
/// alive for a few more tries, and give the error to answer with.
async fn two_factor_failed(
    state: &AppState,
    headers: &HeaderMap,
    token: String,
    mut pending: PendingTwoFactor,
    exp: i64,
) -> ApiResult<ApiError> {
    failed(state, headers, &pending.user_id, "two_step");
    let user_id = pending.user_id.clone();
    let locked = two_factor_pause(state, headers, &user_id).await;
    pending.attempts += 1;
    pending.passkey = None;
    // Also when the pause couldn't be written: the try stays counted.
    if !matches!(locked, Ok(true)) && pending.attempts < 5 {
        state.two_factor.put_back(token, pending, exp);
    }
    if locked? {
        alert_two_factor_lockout(state, &user_id).await?;
        return Ok(ApiError::TooManyRequests(twofactor::LOCKOUT as u64));
    }
    Ok(ApiError::invalid_code("invalid two-factor code"))
}

/// Pause two-step login if that was the last try allowed; true when it did.
async fn two_factor_pause(state: &AppState, headers: &HeaderMap, user_id: &str) -> ApiResult<bool> {
    let max = state.num(Num::TwoStepAttemptsPerHour);
    let mut tx = state.db.begin().await?;
    let locked = twofactor::lock_if_spent(&mut tx, user_id, max).await?;
    if locked {
        Event::new("auth.two_step_locked")
            .target(user_id)
            .from(client_app(headers), visitor_ip(state, headers))
            .data(json!({ "seconds": twofactor::LOCKOUT }))
            .record(&mut tx, state)
            .await?;
    }
    tx.commit().await?;
    Ok(locked)
}

// ------------------------------------------------- security keys / passkeys

/// Assertion options for the account's security keys (`allowCredentials`).
async fn two_factor_passkey_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<TwoFactorEmail>,
) -> ApiResult<Json<Value>> {
    let (exp, mut pending) = state
        .two_factor
        .take(&b.two_factor_token)
        .ok_or(ApiError::expired("sign-in expired, start again"))?;
    if let Some(left) = twofactor::lockout_left(&state.db, &pending.user_id).await? {
        state.two_factor.put_back(b.two_factor_token, pending, exp);
        return Err(ApiError::TooManyRequests(left));
    }
    let webauthn = match passkeys::relying_party(&state) {
        Ok(w) => w,
        Err(e) => {
            state.two_factor.put_back(b.two_factor_token, pending, exp);
            return Err(e);
        }
    };
    if let Err(e) = limit_account(&state, format!("2fa-passkey:{}", pending.user_id), 20, 300) {
        state.two_factor.put_back(b.two_factor_token, pending, exp);
        return Err(e);
    }
    let keys = passkeys::list(&state.db, &pending.user_id).await?;
    if keys.is_empty() {
        state.two_factor.put_back(b.two_factor_token, pending, exp);
        return Err(ApiError::bad("this account has no security keys"));
    }
    let creds: Vec<_> = keys.into_iter().map(|k| k.key).collect();
    let (options, auth_state) = webauthn
        .start_securitykey_authentication(&creds)
        .map_err(|e| anyhow::anyhow!("webauthn authentication start: {e:?}"))?;
    let options = passkeys::options(&options)?;
    pending.passkey = Some(auth_state);
    if let Some(challenge) = options["publicKey"]["challenge"].as_str() {
        pending.key_context = Some(KeyContext {
            challenge: challenge.to_owned(),
            client: key_page_client(&headers),
            ip: visitor_ip(&state, &headers),
            started_at: now(),
        });
        state.passkey_challenges.put_back(
            challenge.to_owned(),
            b.two_factor_token.clone(),
            exp.min(now() + passkeys::CHALLENGE_TTL),
        );
    }
    state.two_factor.put_back(b.two_factor_token, pending, exp);
    Ok(Json(json!({
        "options": options,
        "key_page": passkeys::key_page(&state),
    })))
}

/// The app types the key page names (`X-PassAuth-Client` name part).
const KEY_PAGE_CLIENTS: &[&str] = &[
    "web",
    "desktop",
    "extension",
    "ios",
    "android",
    "macos-autofill",
];

fn key_page_client(headers: &HeaderMap) -> Option<String> {
    let app = client_app(headers)?;
    let name = app.split_once('/').map_or(app.as_str(), |(n, _)| n);
    KEY_PAGE_CLIENTS.contains(&name).then(|| name.to_owned())
}

#[derive(Deserialize)]
struct KeyContextQuery {
    challenge: String,
}

/// `GET /auth/2fa/passkey/context?challenge=…`: what the key page shows about the
/// sign-in waiting for this security-key challenge (which app, device name,
/// address, when), so a person sent a key page by someone else can see it isn't
/// theirs. Public; never the email, user id or token. 404 for an unknown, finished
/// or expired challenge alike. Challenges are not logged.
async fn two_factor_passkey_context(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Query(q): axum::extract::Query<KeyContextQuery>,
) -> ApiResult<Json<Value>> {
    let ip = client_ip(&state, &headers);
    limit(&state, format!("2fa-key-context:{ip}"), 30, 60)?;
    if q.challenge.is_empty() || q.challenge.len() > 128 {
        return Err(ApiError::NotFound);
    }
    let token = state
        .passkey_challenges
        .peek(&q.challenge, Clone::clone)
        .ok_or(ApiError::NotFound)?;
    let found = state.two_factor.peek(&token, |p| {
        let ctx = p.key_context.as_ref()?;
        // Only the latest challenge of a sign-in still waiting for its key.
        (p.passkey.is_some() && ctx.challenge == q.challenge).then(|| {
            json!({
                "client": ctx.client,
                "device_name": (!p.device.name.trim().is_empty()).then(|| p.device.name.clone()),
                "ip": ctx.ip,
                "started_at": ctx.started_at,
            })
        })
    });
    found.flatten().map(Json).ok_or(ApiError::NotFound)
}

#[derive(Deserialize)]
struct TwoFactorPasskeyFinish {
    two_factor_token: String,
    credential: webauthn_rs::prelude::PublicKeyCredential,
    #[serde(default)]
    remember: bool,
}

async fn two_factor_passkey_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<TwoFactorPasskeyFinish>,
) -> ApiResult<Json<Value>> {
    let (exp, mut pending) = state
        .two_factor
        .take(&b.two_factor_token)
        .ok_or(ApiError::expired("sign-in expired, start again"))?;
    if let Some(left) = twofactor::lockout_left(&state.db, &pending.user_id).await? {
        state.two_factor.put_back(b.two_factor_token, pending, exp);
        return Err(ApiError::TooManyRequests(left));
    }
    let Some(auth_state) = pending.passkey.take() else {
        state.two_factor.put_back(b.two_factor_token, pending, exp);
        return Err(ApiError::bad("ask for security key options first"));
    };
    let webauthn = passkeys::relying_party(&state)?;
    if let Err(e) = reserve_two_factor(&state, &pending.user_id).await {
        // Nothing was checked: the same challenge can still be answered.
        pending.passkey = Some(auth_state);
        state.two_factor.put_back(b.two_factor_token, pending, exp);
        return Err(e);
    }
    let result = match webauthn.finish_securitykey_authentication(&b.credential, &auth_state) {
        Ok(r) => r,
        Err(e) => {
            use webauthn_rs::prelude::WebauthnError;
            let cred = b64(&b.credential.raw_id);
            match e {
                WebauthnError::CredentialPossibleCompromise => {
                    tracing::warn!(user = %pending.user_id, credential = %cred, "security key counter went backwards: possible cloned key");
                    alert_passkey_compromise(&state, &pending.user_id).await?;
                }
                WebauthnError::UserNotVerified | WebauthnError::InvalidRPOrigin => {
                    tracing::warn!(user = %pending.user_id, credential = %cred, error = ?e, "security key assertion rejected (check DOMAIN / authenticator settings)");
                }
                _ => tracing::debug!(error = ?e, "security key assertion rejected"),
            }
            return Err(
                two_factor_failed(&state, &headers, b.two_factor_token, pending, exp).await?,
            );
        }
    };
    let second = SecondStep::Key(result);
    let method = twofactor::PASSKEY;
    let done = two_factor_session(&state, &headers, &pending, method, &second, b.remember).await;
    match done {
        Ok(Some(session)) => Ok(Json(session)),
        // The key was removed from the account since the challenge.
        Ok(None) => {
            Err(two_factor_failed(&state, &headers, b.two_factor_token, pending, exp).await?)
        }
        Err(e) => {
            if undecided(&e) {
                // The same answer of the key is still good.
                pending.passkey = Some(auth_state);
                state.two_factor.put_back(b.two_factor_token, pending, exp);
            }
            Err(e)
        }
    }
}

/// Tell the owner that a security key's signature counter went backwards (a
/// cloned key, or a reset one; either way worth a look).
async fn alert_passkey_compromise(state: &AppState, user_id: &str) -> ApiResult<()> {
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&state.db)
        .await?;
    state.mailer.send_later(
        email,
        Email {
            subject: "PassAuth security key check failed".into(),
            heading: "Unexpected security key response".into(),
            body: "A security key for your account returned an unexpected counter during two-step login; it may have been cloned. The sign-in was refused. If you don't recognise this, remove the key in Settings → Two-step login and change your master password.".into(),
            action: Some(("Review two-step login".into(), format!("{}/settings/two-step", state.config.domain))),
            code: None,
        },
    );
    Ok(())
}

/// Tell the owner that someone with their password is guessing two-factor codes.
async fn alert_two_factor_lockout(state: &AppState, user_id: &str) -> ApiResult<()> {
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&state.db)
        .await?;
    tracing::warn!(user = %user_id, "two-factor sign-in locked after repeated wrong codes");
    state
        .mailer
        .send_later(email, two_factor_lockout_alert(&state.config.domain));
    Ok(())
}

/// The email sent when wrong two-step codes paused sign-in; like the new-device
/// alert, its button opens the web vault's session list.
pub(crate) fn two_factor_lockout_alert(domain: &str) -> Email {
    Email {
        subject: "PassAuth sign-in paused after wrong codes".into(),
        heading: "Too many wrong two-step codes".into(),
        body: "Someone entered your master password correctly but then the wrong two-step login code many times. Two-step sign-in is paused for an hour. If this wasn't you, change your master password now.".into(),
        action: Some((
            "Review sessions".into(),
            format!("{domain}/settings/sessions"),
        )),
        code: None,
    }
}

#[derive(Deserialize)]
struct TwoFactorEmail {
    two_factor_token: String,
}

async fn two_factor_send_email(
    State(state): State<AppState>,
    Json(b): Json<TwoFactorEmail>,
) -> ApiResult<Json<Value>> {
    // Only looked at: a refused or failed request must not end the sign-in, nor may a
    // code sent at the same moment find it gone.
    let user_id = state
        .two_factor
        .peek(&b.two_factor_token, |p| p.user_id.clone())
        .ok_or(ApiError::expired("sign-in expired, start again"))?;
    limit_account(&state, format!("2fa-email:{}", user_id), 5, 600)?;
    let providers = twofactor::enabled_providers(&state.db, &user_id).await?;
    if providers.iter().any(|p| p == twofactor::EMAIL) {
        let code = twofactor::issue_email_code(&state.db, &user_id, "2fa").await?;
        let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
            .bind(&user_id)
            .fetch_one(&state.db)
            .await?;
        state.mailer.send_later(
            email,
            Email {
                subject: "Your PassAuth sign-in code".into(),
                heading: "Sign-in verification code".into(),
                body: "Enter this code to finish signing in. It expires in 10 minutes.".into(),
                action: None,
                code: Some(code),
            },
        );
    }
    Ok(Json(json!({ "sent": true })))
}

/// How an account proved who it is when a session starts.
pub(crate) enum SignIn<'a> {
    /// The master password (OPAQUE), proven against this stored record: no session once
    /// the account has another one (the password changed meanwhile). `email` is the
    /// address typed.
    Password { record: &'a str, email: &'a str },
    /// A sign-in request another device approved (`auth_requests.rs`). The account
    /// key sealed to the new device goes out with the session, never before it.
    Device(&'a DeviceLogin),
}

/// The right second step of a two-step login, used up with the session it makes.
pub(crate) enum SecondStep {
    Code(twofactor::Proof),
    Key(webauthn_rs::prelude::AuthenticationResult),
}

impl SecondStep {
    /// Use it up and clear the account's wrong tries. False when it is no longer good.
    async fn spend(&self, conn: &mut sqlx::AnyConnection, user_id: &str) -> ApiResult<bool> {
        let good = match self {
            Self::Code(proof) => proof.spend(conn, user_id).await?,
            Self::Key(result) => passkeys::record_use(conn, user_id, result).await?,
        };
        if good {
            twofactor::clear_failures(&mut *conn, user_id).await?;
        }
        Ok(good)
    }
}

/// Create a session for `device`, alerting the user by email on new devices.
/// The app that signed in ([`CLIENT_HEADER`]) is kept with the session; the
/// sign-in goes into the activity log with the two-step method used, if any
/// (`remembered_device` when this device may skip it, `device_approval` for an
/// approved sign-in request of an account with two-step login), and for an approved
/// sign-in request `method: "device"` with the request's id. That sign-in's answer
/// also carries the sealed account key (`sealed_key`). `email` in the answer is the
/// address the app signed in with, a former one included: the apps keep the Secret Key
/// under the address typed and look it up under the one answered.
///
/// What works once (`second`, an approved request) is used up in the transaction that makes
/// the session: after an error it is as good as before. `None`: it was used or ended since
/// the caller looked, and there is no session.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn issue_session(
    state: &AppState,
    headers: &HeaderMap,
    user_id: &str,
    device: &DeviceInfo,
    remember: Option<String>,
    two_step: Option<&str>,
    second: Option<&SecondStep>,
    via: SignIn<'_>,
) -> ApiResult<Option<Value>> {
    let client = client_app(headers);
    let t = now();
    let known: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE user_id = $1 AND id = $2")
            .bind(user_id)
            .bind(&device.id)
            .fetch_one(&state.db)
            .await?;
    // The device, the session and the sign-in event: all or nothing. A write
    // first (SQLite then never has to upgrade a read transaction), on the account's
    // row: it waits for an admin disabling the account at the same moment and then
    // sees it, so an account disabled since this sign-in began gets no session (nor,
    // for an approved device, the sealed key). A new master password likewise: a
    // sign-in proven against the old one gets none.
    let mut tx = state.db.begin().await?;
    let open = match &via {
        SignIn::Password { record, .. } => {
            sqlx::query(
                "UPDATE users SET updated_at = updated_at WHERE id = $1 AND disabled = 0 AND opaque_record = $2",
            )
            .bind(user_id)
            .bind(*record)
            .execute(&mut *tx)
            .await?
        }
        SignIn::Device(_) => {
            sqlx::query("UPDATE users SET updated_at = updated_at WHERE id = $1 AND disabled = 0")
                .bind(user_id)
                .execute(&mut *tx)
                .await?
        }
    };
    if open.rows_affected() == 0 {
        let disabled: Option<i64> = sqlx::query_scalar("SELECT disabled FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
        drop(tx);
        if disabled == Some(0) {
            failed(state, headers, user_id, "password");
            return Err(ApiError::InvalidCredentials);
        }
        failed(state, headers, user_id, "account_disabled");
        return Err(ApiError::coded(
            StatusCode::FORBIDDEN,
            code::ACCOUNT_DISABLED,
            "this account is disabled",
        ));
    }
    if let Some(second) = second
        && !second.spend(&mut tx, user_id).await?
    {
        return Ok(None);
    }
    if let SignIn::Device(login) = &via
        && !crate::auth_requests::claim(&mut *tx, &login.request_id).await?
    {
        return Ok(None);
    }
    // The account's very first sign-in sends no new-device email. Kept with the account:
    // its devices are forgotten in time, and its activity log is deleted.
    let first = sqlx::query(
        "UPDATE users SET first_sign_in_at = $1 WHERE id = $2 AND first_sign_in_at IS NULL",
    )
    .bind(t)
    .bind(user_id)
    .execute(&mut *tx)
    .await?
    .rows_affected()
        > 0;
    // Upsert: two sign-ins from one device at once must not hit the primary key.
    sqlx::query(
        "INSERT INTO devices (user_id, id, name, kind, created_at, last_seen) VALUES ($1, $2, $3, $4, $5, $5)
         ON CONFLICT (user_id, id) DO UPDATE SET name = excluded.name, last_seen = excluded.last_seen",
    )
    .bind(user_id)
    .bind(&device.id)
    .bind(&device.name)
    .bind(&device.kind)
    .bind(t)
    .execute(&mut *tx)
    .await?;
    if let Some(r) = &remember {
        sqlx::query("UPDATE devices SET remember_hash = $1, remember_expires = $2 WHERE user_id = $3 AND id = $4")
            .bind(hash_token(r))
            .bind(t + days(state, Num::RememberDeviceDays))
            .bind(user_id)
            .bind(&device.id)
            .execute(&mut *tx)
            .await?;
    }

    let (email, bundle): (String, String) =
        sqlx::query_as("SELECT email, bundle FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
    // The former address the app signed in with. Read here, with the account's row held:
    // the address may have changed (or been released) since the sign-in began.
    let typed: Option<String> = match &via {
        SignIn::Password { email, .. } => Some((*email).to_owned()),
        SignIn::Device(login) => {
            sqlx::query_scalar("SELECT sign_in_email FROM auth_requests WHERE id = $1")
                .bind(&login.request_id)
                .fetch_optional(&mut *tx)
                .await?
                .flatten()
        }
    };
    let former = match typed.filter(|t| *t != email) {
        Some(t) if former_owner(&mut tx, &t).await?.as_deref() == Some(user_id) => Some(t),
        _ => None,
    };

    let (access, refresh) = (random_token(), random_token());
    let session_id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO sessions (id, user_id, device_id, access_hash, access_expires, refresh_hash, refresh_expires, created_at, last_used, client, email)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8, $9, $10)",
    )
    .bind(&session_id)
    .bind(user_id)
    .bind(&device.id)
    .bind(hash_token(&access))
    .bind(t + ACCESS_TTL)
    .bind(hash_token(&refresh))
    .bind(t + days(state, Num::RefreshDays).min(days(state, Num::SessionDays)))
    .bind(t)
    .bind(&client)
    .bind(&former)
    .execute(&mut *tx)
    .await?;
    let mut data = json!({
        "two_step": two_step,
        "device_kind": device.kind,
        "new_device": known == 0,
    });
    if let SignIn::Device(login) = &via {
        data["method"] = "device".into();
        data["request"] = login.request_id.clone().into();
    }
    Event::new("auth.signed_in")
        .actor(user_id)
        .session(&session_id)
        .from(client.clone(), visitor_ip(state, headers))
        .data(data)
        .record(&mut tx, state)
        .await?;
    tx.commit().await?;
    tracing::debug!(user = %user_id, session = %session_id, client = client.as_deref().unwrap_or("-"), "session started");

    if known == 0 && !first {
        state.mailer.send_later(
            email.clone(),
            new_device_alert(&state.config.domain, device),
        );
    }
    let mut out = json!({
        "access_token": access,
        "refresh_token": refresh,
        "expires_in": ACCESS_TTL,
        "remember_token": remember,
        "user_id": user_id,
        "email": former.unwrap_or(email),
        "bundle": serde_json::from_str::<Value>(&bundle).map_err(anyhow::Error::from)?,
    });
    if let SignIn::Device(login) = via {
        out["sealed_key"] = login.sealed_key.clone().into();
    }
    Ok(Some(out))
}

/// The email sent when a device signs in for the first time; its button opens
/// the web vault's session list.
pub(crate) fn new_device_alert(domain: &str, device: &DeviceInfo) -> Email {
    Email {
        subject: "New sign-in to your PassAuth account".into(),
        heading: "New device signed in".into(),
        body: format!(
            "Your account was just accessed from a new device: {} ({}).\nIf this wasn't you, change your master password and review your sessions.",
            device.name, device.kind
        ),
        action: Some((
            "Review sessions".into(),
            format!("{domain}/settings/sessions"),
        )),
        code: None,
    }
}

// ---------------------------------------------------------------- sessions

#[derive(Deserialize)]
struct RefreshBody {
    refresh_token: String,
}

/// How long after a rotation its refresh token may be presented again, when the
/// answer with the new tokens may have been lost.
pub(crate) const REFRESH_RETRY_SECS: i64 = 60;
/// How often within [`REFRESH_RETRY_SECS`].
const REFRESH_RETRIES: i64 = 3;

/// A session whose current refresh token replaced the one presented.
#[derive(sqlx::FromRow)]
struct Rotated {
    id: String,
    user_id: String,
    created_at: i64,
    access_hash: String,
    refresh_hash: String,
    refreshed_at: i64,
    refresh_retries: i64,
    disabled: i64,
}

/// Rotate the refresh token. Presenting an already-rotated token means it leaked:
/// the whole session is revoked. One exception: the answer to a refresh can get lost
/// (a phone changing networks), and the app then only has the old token. So for
/// [`REFRESH_RETRY_SECS`] after the rotation, and only while neither of the new tokens
/// has been used (`sessions.refresh_retries`, set to 0 by [`authenticate`], or
/// `App::used_tokens` while that couldn't be written), the token just rotated is
/// accepted again. The unused tokens are replaced and stop working; their refresh token is remembered as spent (`spent_refresh_tokens`), so
/// whoever holds it revokes the session by using it, and so does any later use of the
/// old one. A session can't be refreshed past `session_days` (admin page) after sign-in.
async fn refresh(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(b): Json<RefreshBody>,
) -> ApiResult<Json<Value>> {
    let h = hash_token(&b.refresh_token);
    let t = now();
    // Again when another request changed the session between the read and the write.
    for _ in 0..REFRESH_RETRIES + 1 {
        let rotated: Option<Rotated> = sqlx::query_as(
            "SELECT s.id, s.user_id, s.created_at, s.access_hash, s.refresh_hash, s.refreshed_at, s.refresh_retries, u.disabled
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.prev_refresh_hash = $1",
        )
        .bind(&h)
        .fetch_optional(&state.db)
        .await?;
        let Some(s) = rotated else { break };
        let retry = s.refresh_retries > 0
            && (0..=REFRESH_RETRY_SECS).contains(&(t - s.refreshed_at))
            && s.disabled == 0
            && !state.used_tokens.has(&s.id, &s.access_hash);
        if !retry {
            return Err(revoke_reused(&state, &headers, &s.id, &s.user_id).await?);
        }
        if let Some(answer) = refresh_again(&state, &headers, &h, &s, t).await? {
            return Ok(Json(answer));
        }
    }
    let spent: Option<(String, String)> = sqlx::query_as(
        "SELECT s.id, s.user_id FROM spent_refresh_tokens x JOIN sessions s ON s.id = x.session_id
         WHERE x.token_hash = $1",
    )
    .bind(&h)
    .fetch_optional(&state.db)
    .await?;
    if let Some((id, user_id)) = spent {
        return Err(revoke_reused(&state, &headers, &id, &user_id).await?);
    }
    let row: Option<(String, i64, String, String)> = sqlx::query_as(
        "SELECT s.id, s.created_at, s.user_id, s.device_id FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.refresh_hash = $1 AND s.refresh_expires > $2 AND u.disabled = 0",
    )
    .bind(&h)
    .bind(t)
    .fetch_optional(&state.db)
    .await?;
    let (id, created, user_id, device_id) = row.ok_or(ApiError::Unauthorized)?;
    let end = created + days(&state, Num::SessionDays);
    if t >= end {
        return Err(ApiError::coded(
            StatusCode::UNAUTHORIZED,
            code::SESSION_EXPIRED,
            "authentication required",
        ));
    }
    let (access, refresh) = (random_token(), random_token());
    // Conditional on the token presented: of two concurrent refreshes with the
    // same token only one rotates; the other gets 401 instead of silently
    // replacing the first one's tokens.
    let done = sqlx::query(
        "UPDATE sessions SET access_hash = $1, access_expires = $2, prev_refresh_hash = refresh_hash,
         refresh_hash = $3, refresh_expires = $4, last_used = $5, client = COALESCE($6, client),
         refreshed_at = $5, refresh_retries = $9
         WHERE id = $7 AND refresh_hash = $8",
    )
    .bind(hash_token(&access))
    .bind((t + ACCESS_TTL).min(end))
    .bind(hash_token(&refresh))
    .bind((t + days(&state, Num::RefreshDays)).min(end))
    .bind(t)
    .bind(client_app(&headers))
    .bind(&id)
    .bind(&h)
    .bind(REFRESH_RETRIES)
    .execute(&state.db)
    .await?;
    if done.rows_affected() != 1 {
        return Err(ApiError::Unauthorized);
    }
    // The device was seen (at most one write an hour): the admin page's "last
    // seen", and the sweeper forgets devices unseen for 90 days without a session.
    // Best effort: the rotation above is committed, so the client must get the new
    // tokens. An error here would leave it with the old refresh token, whose next
    // use counts as reuse and revokes the session.
    // For the same reason it doesn't wait for its turn: the answer must not be late.
    let seen = sqlx::query(
        "UPDATE devices SET last_seen = $1 WHERE user_id = $2 AND id = $3 AND last_seen < $4",
    )
    .bind(t)
    .bind(&user_id)
    .bind(&device_id)
    .bind(t - 3600);
    if let Err(e) = state.db.execute_if_free(seen).await {
        tracing::warn!(user = %user_id, error = %e, "refresh: device last-seen not recorded");
    }
    Ok(Json(
        json!({ "access_token": access, "refresh_token": refresh, "expires_in": ACCESS_TTL.min(end - t) }),
    ))
}

/// [`refresh`] with the token rotated last, whose answer was lost: replace the unused
/// tokens. `None` when the session changed since `s` was read (one of them was used
/// after all, or another retry came first).
async fn refresh_again(
    state: &AppState,
    headers: &HeaderMap,
    presented: &str,
    s: &Rotated,
    t: i64,
) -> ApiResult<Option<Value>> {
    let end = s.created_at + days(state, Num::SessionDays);
    if t >= end {
        return Err(ApiError::coded(
            StatusCode::UNAUTHORIZED,
            code::SESSION_EXPIRED,
            "authentication required",
        ));
    }
    let (access, refresh) = (random_token(), random_token());
    let client = client_app(headers);
    let mut tx = state.db.begin().await?;
    // Used since `s` was read, while this waited for its turn.
    if state.used_tokens.has(&s.id, &s.access_hash) {
        return Ok(None);
    }
    let done = sqlx::query(
        "UPDATE sessions SET access_hash = $1, access_expires = $2, refresh_hash = $3, refresh_expires = $4,
         last_used = $5, client = COALESCE($6, client), refresh_retries = refresh_retries - 1
         WHERE id = $7 AND refresh_hash = $8 AND prev_refresh_hash = $9 AND refresh_retries > 0",
    )
    .bind(hash_token(&access))
    .bind((t + ACCESS_TTL).min(end))
    .bind(hash_token(&refresh))
    .bind((t + days(state, Num::RefreshDays)).min(end))
    .bind(t)
    .bind(&client)
    .bind(&s.id)
    .bind(&s.refresh_hash)
    .bind(presented)
    .execute(&mut *tx)
    .await?;
    if done.rows_affected() != 1 {
        return Ok(None);
    }
    sqlx::query("INSERT INTO spent_refresh_tokens (token_hash, session_id) VALUES ($1, $2)")
        .bind(&s.refresh_hash)
        .bind(&s.id)
        .execute(&mut *tx)
        .await?;
    Event::new("session.refresh_retried")
        .target(&s.user_id)
        .from(client, visitor_ip(state, headers))
        .data(json!({ "session": s.id }))
        .record(&mut tx, state)
        .await?;
    tx.commit().await?;
    Ok(Some(
        json!({ "access_token": access, "refresh_token": refresh, "expires_in": ACCESS_TTL.min(end - t) }),
    ))
}

/// A spent refresh token was used: end its session, and give the error to answer with.
async fn revoke_reused(
    state: &AppState,
    headers: &HeaderMap,
    id: &str,
    user_id: &str,
) -> ApiResult<ApiError> {
    let mut tx = state.db.begin().await?;
    let done = sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    crate::push::drop_orphans(&mut tx, user_id).await?;
    if done.rows_affected() > 0 {
        Event::new("session.revoked")
            .target(user_id)
            .from(client_app(headers), visitor_ip(state, headers))
            .data(json!({ "session": id, "reason": "refresh_token_reused" }))
            .record(&mut tx, state)
            .await?;
    }
    tx.commit().await?;
    tracing::warn!(user = %user_id, "refresh token reuse detected; session revoked");
    state.notify_logout(user_id, Sessions::Only(id.to_owned()));
    Ok(ApiError::Unauthorized)
}

async fn logout(State(state): State<AppState>, user: AuthUser) -> ApiResult<Json<Value>> {
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(&user.session_id)
        .execute(&mut *tx)
        .await?;
    crate::push::drop_orphans(&mut tx, &user.user_id).await?;
    Event::new("session.signed_out")
        .by(&user)
        .record(&mut tx, &state)
        .await?;
    tx.commit().await?;
    state.notify_logout(&user.user_id, Sessions::Only(user.session_id));
    Ok(Json(json!({ "ok": true })))
}

/// Consume a reauth token issued by `login/finish` with `purpose: "reauth"`.
pub fn require_reauth(state: &AppState, user: &AuthUser, token: Option<&str>) -> ApiResult<()> {
    let token = token.ok_or_else(ApiError::reauth_required)?;
    match state.reauth.take(token) {
        Some((_, uid)) if uid == user.user_id => Ok(()),
        _ => Err(ApiError::reauth_required()),
    }
}

/// The message of 403 `reauth_required` on steps older apps took without
/// confirming the master password (turning on an authenticator app or email
/// codes), for those apps to show as it is.
pub const REAUTH_FIRST: &str =
    "Confirm your master password first. Update the app if it doesn't ask for it.";

fn reauth_required_with(message: &str) -> ApiError {
    ApiError::coded(StatusCode::FORBIDDEN, code::REAUTH_REQUIRED, message)
}

/// Check a reauth token of `user` without using it up (403 `reauth_required`
/// with `message` otherwise); [`require_reauth_or`] uses it once the change goes
/// through, so a step that fails on a mistyped code can be tried again.
pub fn check_reauth(
    state: &AppState,
    user: &AuthUser,
    token: Option<&str>,
    message: &str,
) -> ApiResult<()> {
    let theirs = token
        .and_then(|t| state.reauth.peek(t, |uid| *uid == user.user_id))
        .unwrap_or(false);
    if theirs {
        Ok(())
    } else {
        Err(reauth_required_with(message))
    }
}

/// [`require_reauth`] answering with `message`.
pub fn require_reauth_or(
    state: &AppState,
    user: &AuthUser,
    token: Option<&str>,
    message: &str,
) -> ApiResult<()> {
    let token = token.ok_or_else(|| reauth_required_with(message))?;
    match state.reauth.take(token) {
        Some((_, uid)) if uid == user.user_id => Ok(()),
        _ => Err(reauth_required_with(message)),
    }
}
