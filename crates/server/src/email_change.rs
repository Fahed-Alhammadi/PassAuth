//! Changing an account's email address (docs/ARCHITECTURE.md "Changing the email
//! address"): `POST /account/email/start` and `/confirm`, and former addresses.
//!
//! - A confirmed former address stays with its account (`former_emails`) until the
//!   account is deleted or the admin releases it: nobody else can register it, change to
//!   it or be invited with it, so people who pinned the account never see another one
//!   under the address they know.
//! - It works for signing in only ([`sign_in_email`]), never for the sharing lookup,
//!   emergency invitations or mail. A sign-in with it is answered with it
//!   (`sessions.email`), because the apps keep the Secret Key under the address they
//!   signed in with.
//! - `sessions.email` is the earlier address the session's app knows: a former one, or one
//!   that was never confirmed (which is not reserved and signs nobody in). It goes into
//!   `/sync` for desktop apps from before this feature
//!   ([`crate::auth::handles_email_change`]), nowhere else: mail always goes to
//!   `users.email`.
//! - The account's signing identity signs the change (`users.email_statement`), so
//!   people who pinned it can tell a move from a server that lists something else.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use passauth_core::crypto::random_bytes;
use passauth_core::sharing::{EmailStatement, MAX_EMAIL_SEQ, is_statement_email};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::AnyConnection;

use crate::auth::{AuthUser, REAUTH_FIRST, check_reauth, limit_account, require_reauth_or};
use crate::db::{Db, now};
use crate::error::{ApiError, ApiResult, code};
use crate::events::Event;
use crate::invites;
use crate::mail::Email;
use crate::state::{AppState, SyncNotice, ct_eq, hash_token, normalize_email};
use crate::twofactor;

/// How long a started change waits for its code.
const CHANGE_TTL: i64 = 600;
const CODE_ATTEMPTS: i64 = 5;
const STARTS_PER_HOUR: u32 = 5;
/// Codes sent to one address per hour, whoever asks.
const STARTS_PER_ADDRESS: u32 = 5;
const CHANGES_PER_DAY: i64 = 3;
/// Former addresses one account keeps.
pub(crate) const FORMER_MAX: i64 = 10;

/// Routes under `/account`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/email/start", post(start))
        .route("/email/confirm", post(confirm))
}

/// The address the account behind `typed` signs in with now: its current one when
/// `typed` is a former address, else `typed`. The same query for every address. Call it
/// after the per-visitor limit and before everything counted or made up per email, so an
/// account's addresses share one count and one answer.
pub(crate) async fn sign_in_email(db: &Db, typed: &str) -> ApiResult<String> {
    let current: Option<String> = sqlx::query_scalar(
        "SELECT u.email FROM former_emails f JOIN users u ON u.id = f.user_id WHERE f.email = $1",
    )
    .bind(typed)
    .fetch_optional(db)
    .await?;
    Ok(current.unwrap_or_else(|| typed.to_owned()))
}

/// The account that keeps `email` as a former address.
pub(crate) async fn former_owner(
    conn: &mut AnyConnection,
    email: &str,
) -> ApiResult<Option<String>> {
    Ok(
        sqlx::query_scalar("SELECT user_id FROM former_emails WHERE email = $1")
            .bind(email)
            .fetch_optional(&mut *conn)
            .await?,
    )
}

/// 409 `account_exists`: the address is someone's, now or from before.
pub(crate) fn taken() -> ApiError {
    ApiError::coded(
        StatusCode::CONFLICT,
        code::ACCOUNT_EXISTS,
        "an account with this email already exists",
    )
}

/// The `email_statement` of a public identity as answers carry it: the stored JSON object,
/// or null.
pub(crate) fn statement_json(stored: Option<&str>) -> Value {
    stored
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(Value::Null)
}

/// What decides whether the account may move to `new` (at the start and again at the
/// switch): a way to get its email codes there, the server's sign-up domains, and room for
/// the address it leaves.
async fn check_allowed(
    conn: &mut AnyConnection,
    state: &AppState,
    user_id: &str,
    new: &str,
    invite_token: Option<&str>,
) -> ApiResult<()> {
    if !state.mailer.enabled()
        && twofactor::enabled_providers(&mut *conn, user_id)
            .await?
            .iter()
            .any(|p| p == twofactor::EMAIL)
    {
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            code::EMAIL_TWO_STEP_NEEDS_MAIL,
            "this account gets its two-step codes by email, and the server can't send email now",
        ));
    }
    let accepted = state
        .signups
        .read()
        .expect("signup policy lock")
        .accepts_domain(new);
    // With email on, the code sent to the new address shows that it is theirs.
    let confirmed = state.mailer.enabled();
    if !accepted
        && invites::invited(&mut *conn, new, invite_token, confirmed)
            .await?
            .is_none()
    {
        return Err(ApiError::coded(
            StatusCode::FORBIDDEN,
            code::EMAIL_DOMAIN_NOT_ALLOWED,
            "this server doesn't allow addresses at that domain",
        ));
    }
    // After the switch: those kept now, the current one if it was confirmed, without the
    // new one if it is one of them.
    let kept: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM former_emails WHERE user_id = $1 AND email <> $2")
            .bind(user_id)
            .bind(new)
            .fetch_one(&mut *conn)
            .await?;
    let verified: i64 = sqlx::query_scalar("SELECT email_verified FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&mut *conn)
        .await?;
    if kept + i64::from(verified != 0) > FORMER_MAX {
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            code::FORMER_EMAILS_FULL,
            "this account already keeps 10 former addresses; ask the server's admin to release one",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
struct Start {
    email: String,
    /// The highest number the account signed a change with, as far as its app knows.
    #[serde(default)]
    last_seq: Option<i64>,
    /// The token of an invitation for the new address, where only that allows it
    /// (`invites.rs`); `confirm` takes it too.
    #[serde(default)]
    invite_token: Option<String>,
}

/// `POST /account/email/start {email, last_seq}` with a reauth token: `{email, seq,
/// code_required, email_sent, email_error}`. `email` is the address as it will be stored
/// and `seq` its number: what the app signs. A server restored from a backup may have
/// counted less than the account signed: it goes on from `last_seq` then, however far that
/// is, or the account's app would refuse every change and its contacts would ignore them. The code goes to the new address; without email on this
/// server `code_required` is false. A new start replaces the one before.
async fn start(
    State(state): State<AppState>,
    headers: HeaderMap,
    user: AuthUser,
    Json(b): Json<Start>,
) -> ApiResult<Json<Value>> {
    let reauth = headers.get("x-reauth-token").and_then(|v| v.to_str().ok());
    check_reauth(&state, &user, reauth, REAUTH_FIRST)?;
    let email = normalize_email(&b.email);
    if !is_statement_email(&email) {
        return Err(ApiError::bad("invalid email address"));
    }
    if email == user.email {
        return Err(ApiError::bad("this is your email address already"));
    }
    let id = &user.user_id;
    limit_account(&state, format!("email-change:{id}"), STARTS_PER_HOUR, 3600)?;
    limit_account(
        &state,
        format!("email-change-to:{email}"),
        STARTS_PER_ADDRESS,
        3600,
    )?;
    let mut conn = state.db.writer().await?;
    let (t, day) = (now(), 86_400);
    let (changes, first): (i64, Option<i64>) = sqlx::query_as(
        "SELECT COUNT(*), MIN(at) FROM events
         WHERE actor_id = $1 AND type = 'account.email_changed' AND at > $2",
    )
    .bind(id)
    .bind(t - day)
    .fetch_one(&mut *conn)
    .await?;
    if changes >= CHANGES_PER_DAY {
        let left = first.map_or(day, |at| at + day - t);
        return Err(ApiError::TooManyRequests(left.max(1) as u64));
    }
    check_allowed(&mut conn, &state, id, &email, b.invite_token.as_deref()).await?;
    let used: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&mut *conn)
        .await?;
    if used > 0
        || former_owner(&mut conn, &email)
            .await?
            .is_some_and(|o| o != *id)
    {
        return Err(taken());
    }
    let seq: i64 = sqlx::query_scalar("SELECT email_seq FROM users WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *conn)
        .await?;
    let secret = state
        .mailer
        .enabled()
        .then(|| random_bytes::<4>().map(|r| format!("{:06}", u32::from_le_bytes(r) % 1_000_000)))
        .transpose()?;
    require_reauth_or(&state, &user, reauth, REAUTH_FIRST)?;
    let seq = match b.last_seq {
        Some(last) if last > seq && last < MAX_EMAIL_SEQ as i64 => {
            sqlx::query("UPDATE users SET email_seq = $1 WHERE id = $2 AND email_seq < $1")
                .bind(last)
                .bind(id)
                .execute(&mut *conn)
                .await?;
            last
        }
        _ => seq,
    };
    sqlx::query(
        "INSERT INTO email_changes (user_id, id, email, code_hash, attempts, expires_at)
         VALUES ($1, $2, $3, $4, 0, $5)
         ON CONFLICT (user_id) DO UPDATE SET id = excluded.id, email = excluded.email,
             code_hash = excluded.code_hash, attempts = 0, expires_at = excluded.expires_at",
    )
    .bind(id)
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&email)
    .bind(secret.as_deref().map(hash_token))
    .bind(t + CHANGE_TTL)
    .execute(&mut *conn)
    .await?;
    drop(conn);
    let code_required = secret.is_some();
    let (sent, error) = match secret {
        Some(secret) => state.mailer.deliver(&email, code_email(secret)).await,
        None => (false, None),
    };
    Ok(Json(json!({
        "email": email,
        "seq": seq + 1,
        "code_required": code_required,
        "email_sent": sent,
        "email_error": error,
    })))
}

fn code_email(secret: String) -> Email {
    Email {
        subject: "Confirm your new PassAuth email".into(),
        heading: "Confirm your new email address".into(),
        body: "Enter this code in PassAuth to use this address for your account. It works for 10 minutes. If you didn't ask for this, ignore this email.".into(),
        action: None,
        code: Some(secret),
    }
}

/// To the address the account leaves. It doesn't name the new one, and it has no way back:
/// someone who took over the mailbox must not be able to take the account back with it.
fn changed_email() -> Email {
    Email {
        subject: "Your PassAuth email address was changed".into(),
        heading: "Email address changed".into(),
        body: "Your account now uses another email address. Alerts and sign-in codes no longer come here. If this wasn't you, contact your PassAuth administrator immediately.".into(),
        action: None,
        code: None,
    }
}

#[derive(Deserialize)]
struct Confirm {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    statement: Option<EmailStatement>,
    #[serde(default)]
    invite_token: Option<String>,
}

fn start_again() -> ApiError {
    ApiError::expired("this email change has expired, start again")
}

/// `POST /account/email/confirm {code, statement}`: switch to the address of the started
/// change. No second reauth: the change exists only because of one, and it fixes the
/// address. `code` is null when none was required; `statement` is the account's signed
/// `{email, seq, signature}`, null only for an account without a signing identity. `{ok,
/// email, seq}`.
async fn confirm(
    State(state): State<AppState>,
    user: AuthUser,
    Json(b): Json<Confirm>,
) -> ApiResult<Json<Value>> {
    let id = &user.user_id;
    let row: Option<(String, String, Option<String>, i64)> = sqlx::query_as(
        "SELECT id, email, code_hash, expires_at FROM email_changes WHERE user_id = $1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await?;
    let (change, email, code_hash, expires) = row.ok_or_else(start_again)?;
    if expires < now() {
        return Err(start_again());
    }
    match &code_hash {
        Some(hash) => {
            // Counted before it is compared: tries made at the same moment can't all pass.
            let counted = sqlx::query(
                "UPDATE email_changes SET attempts = attempts + 1 WHERE id = $1 AND attempts < $2",
            )
            .bind(&change)
            .bind(CODE_ATTEMPTS)
            .execute(&state.db)
            .await?;
            if counted.rows_affected() != 1 {
                return Err(start_again());
            }
            let given = b.code.as_deref().unwrap_or_default().trim();
            if !ct_eq(hash, &hash_token(given)) {
                return Err(ApiError::invalid_code("invalid code"));
            }
        }
        // Started while the server had no email; now the address can be checked.
        None if state.mailer.enabled() => return Err(start_again()),
        None => {}
    }

    let mut tx = state.db.begin().await?;
    // The account's row first, held from here on: sign-ins finishing now come before or
    // after. In this order, as in a password change (which drops a started change too), or
    // the two could wait for each other. (A write, so SQLite never has to upgrade a read
    // transaction.)
    sqlx::query("UPDATE users SET updated_at = updated_at WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    // Then the invitation, before the address is taken, as in `register_finish`.
    invites::hold(&mut tx, &email).await?;
    // One row: of two confirmations at once, one makes the change.
    let gone = sqlx::query("DELETE FROM email_changes WHERE id = $1")
        .bind(&change)
        .execute(&mut *tx)
        .await?;
    if gone.rows_affected() != 1 {
        return Err(start_again());
    }
    let (old, was_confirmed, seq): (String, i64, i64) =
        sqlx::query_as("SELECT email, email_verified, email_seq FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(ApiError::Unauthorized)?;
    let seq = seq + 1;
    let identity = crate::signing::identity_of(&mut tx, id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let statement = match (identity.signing_key.is_some(), &b.statement) {
        (true, Some(s))
            if s.email == email
                && i64::try_from(s.seq) == Ok(seq)
                && s.verify(&identity).is_ok() =>
        {
            Some(serde_json::to_string(s).map_err(anyhow::Error::from)?)
        }
        (false, None) => None,
        _ => return Err(crate::signing::bad_signature("email address")),
    };
    check_allowed(&mut tx, &state, id, &email, b.invite_token.as_deref()).await?;
    let done = sqlx::query(
        "UPDATE users SET email = $1, email_verified = 1, email_seq = $2, email_statement = $3, updated_at = $4
         WHERE id = $5 AND email = $6",
    )
    .bind(&email)
    .bind(seq)
    .bind(&statement)
    .bind(now())
    .bind(id)
    .bind(&old)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        ApiError::conflict_on_unique(
            e,
            code::ACCOUNT_EXISTS,
            "an account with this email already exists",
        )
    })?;
    if done.rows_affected() != 1 {
        return Err(ApiError::Conflict(
            "your email address changed meanwhile; start again".into(),
        ));
    }
    // Only now, after the write (keep this order, here and in `register_finish`): the
    // unique index made this transaction wait for another account leaving or taking the
    // address at the same moment, and what that one reserved is visible now. Read before
    // the write, both could go through.
    match former_owner(&mut tx, &email).await? {
        Some(owner) if owner != *id => return Err(taken()),
        _ => {}
    }
    sqlx::query("DELETE FROM former_emails WHERE email = $1 AND user_id = $2")
        .bind(&email)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    // The address the signed-in apps know, also one that was never confirmed: only older
    // desktop apps are told it, in `/sync`. It reserves nothing and signs nobody in.
    sqlx::query("UPDATE sessions SET email = $1 WHERE user_id = $2 AND email IS NULL")
        .bind(&old)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    // An address that was never confirmed may be a typo: its real owner can register it.
    if was_confirmed != 0 {
        sqlx::query("INSERT INTO former_emails (email, user_id, changed_at) VALUES ($1, $2, $3)")
            .bind(&old)
            .bind(id)
            .bind(now())
            .execute(&mut *tx)
            .await?;
        // The devices asking to sign in right now.
        sqlx::query(
            "UPDATE auth_requests SET sign_in_email = $1
             WHERE user_id = $2 AND sign_in_email IS NULL AND status IN ('pending', 'approved')",
        )
        .bind(&old)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("DELETE FROM invites WHERE email = $1")
        .bind(&email)
        .execute(&mut *tx)
        .await?;
    // Links and codes that went to the address left behind.
    sqlx::query(
        "DELETE FROM email_tokens WHERE user_id = $1 AND purpose IN ('verify', '2fa', '2fa-setup')",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    let revision = crate::vault::bump_user(&mut tx, id).await?;
    // Without addresses: `confirmed` says whether a code sent to the new one proved it.
    Event::new("account.email_changed")
        .by(&user)
        .data(json!({ "confirmed": code_hash.is_some() }))
        .record(&mut tx, &state)
        .await?;
    tx.commit().await?;
    if let Some(revision) = revision {
        let origin = state.origin(&user.session_id);
        state.notify_sync(vec![(id.clone(), SyncNotice::new(revision, Some(origin)))]);
    }
    if was_confirmed != 0 {
        state.mailer.send_later(old, changed_email());
    }
    // The change is made: a problem here only means that others see it at their next sync.
    if let Err(e) = crate::vault::tell_co_members(&state, id).await {
        tracing::warn!(user = %id, error = %e, "the members of shared vaults weren't told about a new address");
    }
    tracing::info!(user = %id, "email address changed");
    Ok(Json(json!({ "ok": true, "email": email, "seq": seq })))
}

/// The admin gives up `email` for the account `id` (`DELETE
/// /admin/users/{id}/former-emails/{email}`): it no longer signs in to it, and anyone can
/// use it. 404 when the account doesn't keep it.
pub(crate) async fn release(tx: &mut AnyConnection, id: &str, email: &str) -> ApiResult<()> {
    // The account's row first, like a sign-in: one with this address is done before (its
    // session is cleared below) or finds it released.
    sqlx::query("UPDATE users SET updated_at = updated_at WHERE id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let gone = sqlx::query("DELETE FROM former_emails WHERE email = $1 AND user_id = $2")
        .bind(email)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if gone.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    for stmt in [
        "UPDATE sessions SET email = NULL WHERE user_id = $1 AND email = $2",
        "UPDATE auth_requests SET sign_in_email = NULL WHERE user_id = $1 AND sign_in_email = $2",
    ] {
        sqlx::query(stmt)
            .bind(id)
            .bind(email)
            .execute(&mut *tx)
            .await?;
    }
    Ok(())
}
