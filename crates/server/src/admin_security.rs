//! Admin page protection on top of the user name and password: two-step login with
//! an authenticator app (plus recovery codes), set up on the admin page, and the
//! optional network limit `PASSAUTH_ADMIN_ALLOWED_NETWORKS`.
//!
//! The state is one `server_settings` row (`admin_2fa`) read on every check, so
//! `passauth-server reset-admin-2fa` takes effect on a running server.

use std::net::IpAddr;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::account::urlencode;
use crate::admin::Admin;
use crate::auth::{client_addr, client_app, client_ip, site_bucket, visitor_ip};
use crate::config::IpNet;
use crate::db::{self, Db, now};
use crate::error::{ApiError, ApiResult, code};
use crate::events::Event;
use crate::mail::Email;
use crate::pool::WriteTx;
use crate::state::{AdminLogin, AppState, Class, ct_eq, hash_token};
use crate::twofactor::{self, check_totp, new_recovery_codes, new_totp_secret};

pub const SETTING: &str = "admin_2fa";
/// How long a started setup waits for its first code.
const SETUP_TTL: i64 = 10 * 60;

#[derive(Serialize, Deserialize)]
struct Admin2fa {
    /// Base32 authenticator secret.
    secret: String,
    /// Last code step used (each code works once).
    last_step: i64,
    /// SHA-256 of the unused recovery codes.
    recovery: Vec<String>,
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/2fa", get(status))
        .route("/2fa/setup", post(setup))
        .route("/2fa/enable", post(enable))
        .route("/2fa/disable", post(disable))
        .route("/2fa/recovery-codes", post(new_codes))
}

// ------------------------------------------------------------------ network

/// Whether `ip` may use the admin page; `nets` = `None` allows everyone.
pub fn network_allows(nets: Option<&[IpNet]>, ip: Option<IpAddr>) -> bool {
    match nets {
        None => true,
        Some(nets) => ip.is_some_and(|ip| nets.iter().any(|n| n.contains(ip))),
    }
}

/// Refuse visitors outside `PASSAUTH_ADMIN_ALLOWED_NETWORKS`.
pub fn check_network(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    let ip = client_addr(state, headers);
    if network_allows(state.config.admin_networks.as_deref(), ip) {
        return Ok(());
    }
    tracing::info!(
        ?ip,
        "admin page refused: address outside PASSAUTH_ADMIN_ALLOWED_NETWORKS"
    );
    Err(ApiError::Forbidden(
        "The admin page can only be opened from the networks set in PASSAUTH_ADMIN_ALLOWED_NETWORKS".into(),
    ))
}

// ------------------------------------------------------------ two-step login

async fn load<'e, E>(db: E) -> ApiResult<Option<(String, Admin2fa)>>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let Some(raw) = db::setting(db, SETTING).await? else {
        return Ok(None);
    };
    let data = serde_json::from_str(&raw).map_err(anyhow::Error::from)?;
    Ok(Some((raw, data)))
}

pub async fn enabled(db: &Db) -> ApiResult<bool> {
    Ok(db::setting(db, SETTING).await?.is_some())
}

/// Turn two-step login off without a code (`reset-admin-2fa`), and forget the wrong codes
/// counted so far. True when it was on.
pub async fn reset(db: &Db) -> anyhow::Result<bool> {
    twofactor::clear_failures(db, FAILURES_ID)
        .await
        .map_err(|e| anyhow::anyhow!(e))?;
    db::delete_setting(db, SETTING).await
}

/// `two_factor_failures` row of the admin page (accounts' rows go by their UUID).
const FAILURES_ID: &str = "admin-page";
/// Wrong authenticator codes per hour from every address together; then codes from the
/// authenticator app are refused for [`twofactor::LOCKOUT`].
pub const WRONG_CODES_PER_HOUR: i64 = 10;
/// Recovery code tries per address (IPv6 by /48) and hour. Never counted for the whole
/// server: whoever has the admin password could otherwise keep the admin out, and these
/// codes are too long to guess.
const RECOVERY_TRIES_PER_HOUR: u32 = 20;

fn is_authenticator_code(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

/// Check an authenticator code or a recovery code and use it up, in the transaction
/// returned: the caller does there what the code is for and commits, so a write that fails
/// loses no code. `None` when it is wrong, already used, or two-step login is off. Wrong authenticator codes are counted
/// for the whole server and pause that kind of code after [`WRONG_CODES_PER_HOUR`] (403
/// `two_step_paused`); recovery codes work during the pause. Every wrong code goes into
/// the activity log with `step`, what the code was asked for.
pub async fn check_code(
    state: &AppState,
    headers: &HeaderMap,
    code: &str,
    step: &'static str,
) -> ApiResult<Option<WriteTx>> {
    let code = code.trim().replace([' ', '-'], "");
    let app = is_authenticator_code(&code);
    if app {
        // Counted before it is checked, so codes sent at once can't pass together.
        let left = twofactor::reserve_attempt(&state.db, FAILURES_ID, WRONG_CODES_PER_HOUR).await?;
        if let Some(left) = left {
            return Err(paused(left));
        }
    } else {
        state.limiter.limit(
            Class::Address,
            &format!("admin-recovery:{}", site_bucket(state, headers)),
            RECOVERY_TRIES_PER_HOUR,
            3600,
        )?;
    }
    match use_code(&state.db, &code).await {
        Ok(Some(tx)) => return Ok(Some(tx)),
        Ok(None) => {}
        Err(e) => {
            if app {
                let _ = twofactor::release_attempt(&state.db, FAILURES_ID).await;
            }
            return Err(e);
        }
    }
    tracing::warn!(ip = %client_ip(state, headers), step, "admin page: wrong two-step code");
    let (client, ip) = (client_app(headers), visitor_ip(state, headers));
    let mut tx = state.db.begin().await?;
    let locked =
        app && twofactor::lock_if_spent(&mut tx, FAILURES_ID, WRONG_CODES_PER_HOUR).await?;
    Event::new("admin.sign_in_failed")
        .from(client.clone(), ip.clone())
        .data(json!({ "reason": "two_step", "step": step }))
        .record(&mut tx, state)
        .await?;
    if locked {
        Event::new("admin.two_step_locked")
            .from(client, ip)
            .data(json!({ "seconds": twofactor::LOCKOUT }))
            .record(&mut tx, state)
            .await?;
    }
    tx.commit().await?;
    if locked {
        tracing::warn!("admin page: authenticator codes are paused after repeated wrong codes");
        alert(state);
        return Err(paused(twofactor::LOCKOUT as u64));
    }
    Ok(None)
}

/// 403, not 429: the wait isn't about the visitor's address, and a recovery code works now.
fn paused(seconds: u64) -> ApiError {
    let mut fields = serde_json::Map::new();
    fields.insert("retry_after".into(), seconds.into());
    ApiError::with_fields(
        StatusCode::FORBIDDEN,
        code::TWO_STEP_PAUSED,
        format!(
            "Too many wrong codes. Codes from the authenticator app work again in {} minutes. A recovery code works now.",
            seconds.div_ceil(60)
        ),
        fields,
    )
}

/// Email the admin that codes are being guessed. The server knows an address for them
/// only when the admin user name is one.
fn alert(state: &AppState) {
    let AdminLogin::Password { username, .. } = &state.admin else {
        return;
    };
    if !username.contains('@') {
        return;
    }
    state.mailer.send_later(
        username.clone(),
        Email {
            subject: "PassAuth admin sign-in paused after wrong codes".into(),
            heading: "Too many wrong admin two-step codes".into(),
            body: "Someone entered the admin password of your PassAuth server correctly but then the wrong two-step code many times. Codes from the authenticator app are paused for an hour; recovery codes still work. If this wasn't you, change PASSAUTH_ADMIN_PASSWORD now.".into(),
            action: Some(("Open the admin page".into(), format!("{}/admin", state.config.domain))),
            code: None,
        },
    );
}

/// [`check_code`] without its limits; `code` has no spaces or dashes. A right code from
/// the authenticator app clears the count of wrong ones.
async fn use_code(db: &Db, code: &str) -> ApiResult<Option<WriteTx>> {
    let Some((raw, mut data)) = load(db).await? else {
        return Ok(None);
    };
    let app = is_authenticator_code(code);
    if app {
        let Some(step) = check_totp(&data.secret, code, data.last_step) else {
            return Ok(None);
        };
        data.last_step = step;
    } else {
        let h = hash_token(&code.to_ascii_uppercase());
        let Some(pos) = data.recovery.iter().position(|x| ct_eq(x, &h)) else {
            return Ok(None);
        };
        data.recovery.remove(pos);
    }
    let new = serde_json::to_string(&data).map_err(anyhow::Error::from)?;
    // Only if nobody used a code in between, so one code can't sign in twice.
    let mut tx = db.begin().await?;
    if !db::swap_setting(&mut *tx, SETTING, &raw, &new).await? {
        return Ok(None);
    }
    if app {
        twofactor::clear_failures(&mut *tx, FAILURES_ID).await?;
    } else {
        tracing::warn!(left = data.recovery.len(), "admin recovery code used");
    }
    Ok(Some(tx))
}

/// Wrong codes on these endpoints are limited per address like the sign-in.
fn limit(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    state.limiter.limit(
        Class::Address,
        &format!("admin2fa:{}", site_bucket(state, headers)),
        10,
        60,
    )
}

const WRONG_CODE: &str =
    "That code isn't right. Enter the newest code from your authenticator app, or a recovery code.";

async fn status(State(state): State<AppState>, _: Admin) -> ApiResult<Json<Value>> {
    let data = load(&state.db).await?;
    Ok(Json(json!({
        "enabled": data.is_some(),
        "recovery_codes_left": data.map_or(0, |(_, d)| d.recovery.len()),
    })))
}

/// Start setup: a new secret, kept in memory until the first code confirms it.
async fn setup(State(state): State<AppState>, _: Admin) -> ApiResult<Json<Value>> {
    if enabled(&state.db).await? {
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            code::ALREADY_ENABLED,
            "two-step login is already on",
        ));
    }
    let secret = new_totp_secret();
    *state.admin_2fa_setup.lock().expect("admin 2fa setup lock") =
        Some((secret.clone(), now() + SETUP_TTL));
    let host = url::Url::parse(&state.config.domain)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "server".into());
    let label = urlencode(&format!("PassAuth admin:{host}"));
    let issuer = urlencode("PassAuth admin");
    Ok(Json(json!({
        "secret": secret,
        "uri": format!("otpauth://totp/{label}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"),
    })))
}

#[derive(Deserialize)]
struct CodeBody {
    code: String,
}

/// Confirm setup with the first code; returns the recovery codes (shown once).
async fn enable(
    State(state): State<AppState>,
    admin: Admin,
    headers: HeaderMap,
    Json(b): Json<CodeBody>,
) -> ApiResult<Json<Value>> {
    limit(&state, &headers)?;
    let pending = state
        .admin_2fa_setup
        .lock()
        .expect("admin 2fa setup lock")
        .clone()
        .filter(|(_, expires)| *expires > now());
    let Some((secret, _)) = pending else {
        return Err(ApiError::expired("the setup has expired. Start it again"));
    };
    let code = b.code.trim().replace(' ', "");
    let Some(step) = check_totp(&secret, &code, -1) else {
        return Err(ApiError::invalid_code(
            "that code isn't right. Check that the time on your phone is correct and enter the newest code",
        ));
    };
    if enabled(&state.db).await? {
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            code::ALREADY_ENABLED,
            "two-step login is already on",
        ));
    }
    let (codes, hashes) = new_recovery_codes();
    let data = Admin2fa {
        secret,
        last_step: step,
        recovery: hashes,
    };
    let json = serde_json::to_string(&data).map_err(anyhow::Error::from)?;
    let mut tx = state.db.begin().await?;
    db::set_setting(&mut *tx, SETTING, &json).await?;
    Event::new("admin.two_step_enabled")
        .by_admin(&admin)
        .record(&mut tx, &state)
        .await?;
    tx.commit().await?;
    *state.admin_2fa_setup.lock().expect("admin 2fa setup lock") = None;
    tracing::warn!(ip = %client_ip(&state, &headers), "admin two-step login turned on");
    Ok(Json(json!({ "recovery_codes": codes })))
}

async fn disable(
    State(state): State<AppState>,
    admin: Admin,
    headers: HeaderMap,
    Json(b): Json<CodeBody>,
) -> ApiResult<Json<Value>> {
    limit(&state, &headers)?;
    let Some(mut tx) = check_code(&state, &headers, &b.code, "settings").await? else {
        return Err(ApiError::invalid_code(WRONG_CODE));
    };
    if db::delete_setting(&mut *tx, SETTING).await? {
        Event::new("admin.two_step_disabled")
            .by_admin(&admin)
            .record(&mut tx, &state)
            .await?;
    }
    tx.commit().await?;
    tracing::warn!(ip = %client_ip(&state, &headers), "admin two-step login turned off");
    Ok(Json(json!({ "enabled": false })))
}

/// Replace the recovery codes (the old ones stop working).
async fn new_codes(
    State(state): State<AppState>,
    admin: Admin,
    headers: HeaderMap,
    Json(b): Json<CodeBody>,
) -> ApiResult<Json<Value>> {
    limit(&state, &headers)?;
    let Some(mut tx) = check_code(&state, &headers, &b.code, "settings").await? else {
        return Err(ApiError::invalid_code(WRONG_CODE));
    };
    let Some((raw, mut data)) = load(&mut *tx).await? else {
        return Err(ApiError::Conflict("two-step login is off".into()));
    };
    let (codes, hashes) = new_recovery_codes();
    data.recovery = hashes;
    let new = serde_json::to_string(&data).map_err(anyhow::Error::from)?;
    if !db::swap_setting(&mut *tx, SETTING, &raw, &new).await? {
        return Err(ApiError::Conflict("try again".into()));
    }
    Event::new("admin.recovery_codes_created")
        .by_admin(&admin)
        .record(&mut tx, &state)
        .await?;
    tx.commit().await?;
    tracing::info!("admin recovery codes replaced");
    Ok(Json(json!({ "recovery_codes": codes })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_limit_the_admin_page() {
        let lan = [
            IpNet::parse("192.168.1.0/24").unwrap(),
            IpNet::parse("fd00::/8").unwrap(),
        ];
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        assert!(network_allows(None, None));
        assert!(network_allows(None, ip("203.0.113.9")));
        assert!(network_allows(Some(&lan), ip("192.168.1.20")));
        assert!(network_allows(Some(&lan), ip("::ffff:192.168.1.20")));
        assert!(network_allows(Some(&lan), ip("fd12::1")));
        assert!(!network_allows(Some(&lan), ip("192.168.2.1")));
        assert!(
            !network_allows(Some(&lan), None),
            "unknown address is refused"
        );
    }
}
