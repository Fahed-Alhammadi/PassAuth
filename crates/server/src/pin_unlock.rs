//! The server's part of the extension's PIN unlock (feature `pin_unlock`,
//! `passauth_core::pin`): it keeps a random share per session, gives it only for the
//! right proof of the PIN, and counts the wrong ones. It never sees the PIN or a key,
//! and can't test a PIN: the proof also needs a secret only the browser has.
//!
//! One row per session (`pin_unlocks`), which goes with the session (the foreign key's
//! cascade), with a new master password or Secret Key, and after too many wrong proofs.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, post, put};
use axum::{Json, Router};
use passauth_core::item::{b64, unb64};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::auth::{AuthUser, limit_account};
use crate::db::now;
use crate::error::{ApiError, ApiResult, code};
use crate::events::Event;
use crate::state::{AppState, ct_eq, hash_token};

/// Wrong proofs in a row before the row is deleted.
const MAX_FAILURES: i64 = 5;
/// Wrong proofs in total: right ones in between only reset the count above.
const MAX_FAILURES_TOTAL: i64 = 50;
/// Requests per account within [`WINDOW`] seconds, for opening and for setting each.
const PER_ACCOUNT: u32 = 30;
const WINDOW: i64 = 300;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/pin-unlock", put(set))
        .route("/pin-unlock/open", post(open))
        .route("/pin-unlock/{id}", delete(remove))
}

/// base64url of exactly 32 bytes, in its one spelling.
fn bytes32(value: &str, what: &str) -> ApiResult<String> {
    match unb64(value) {
        Ok(b) if b.len() == 32 => Ok(b64(&b)),
        _ => Err(ApiError::bad(format!(
            "{what} must be 32 bytes in base64url"
        ))),
    }
}

fn pin_off() -> ApiError {
    ApiError::coded(
        StatusCode::NOT_FOUND,
        code::PIN_OFF,
        "PIN unlock is off for this session",
    )
}

#[derive(Deserialize)]
struct SetPin {
    auth: String,
    share: String,
}

/// `PUT /account/pin-unlock` `{auth, share}` → `{id}`: this session's PIN, replacing the
/// one it had (a new id, all counts at 0).
async fn set(
    State(state): State<AppState>,
    user: AuthUser,
    Json(b): Json<SetPin>,
) -> ApiResult<Json<Value>> {
    let auth = bytes32(&b.auth, "auth")?;
    let share = bytes32(&b.share, "share")?;
    limit_account(
        &state,
        format!("pin-set:{}", user.user_id),
        PER_ACCOUNT,
        WINDOW,
    )?;
    let id = Uuid::new_v4().to_string();
    let mut tx = state.db.begin().await?;
    // Only while the session still exists: one signed out at this moment gets no row.
    let done = sqlx::query(
        "INSERT INTO pin_unlocks (session_id, id, user_id, auth_hash, share, failures,
             failures_total, created_at, used_at)
         SELECT id, $2, user_id, $3, $4, 0, 0, $5, NULL FROM sessions WHERE id = $1 AND user_id = $6
         ON CONFLICT (session_id) DO UPDATE SET id = excluded.id, user_id = excluded.user_id,
             auth_hash = excluded.auth_hash, share = excluded.share, failures = 0,
             failures_total = 0, created_at = excluded.created_at, used_at = NULL",
    )
    .bind(&user.session_id)
    .bind(&id)
    .bind(hash_token(&auth))
    .bind(&share)
    .bind(now())
    .bind(&user.user_id)
    .execute(&mut *tx)
    .await;
    let done = match done {
        // PostgreSQL: the session was deleted while this statement ran.
        Err(e)
            if e.as_database_error()
                .is_some_and(|d| d.is_foreign_key_violation()) =>
        {
            return Err(ApiError::Unauthorized);
        }
        done => done?,
    };
    if done.rows_affected() == 0 {
        return Err(ApiError::Unauthorized);
    }
    Event::new("account.pin_enabled")
        .by(&user)
        .record(&mut tx, &state)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({ "id": id })))
}

#[derive(Deserialize)]
struct OpenPin {
    id: String,
    auth: String,
}

/// `POST /account/pin-unlock/open` `{id, auth}` → `{share}` for the right proof, else
/// `{tries_left}` (0: PIN unlock is now off). 404 `pin_off` when this session has no PIN
/// with this id; nothing is counted then. Every answer is given only once its count is
/// committed.
async fn open(
    State(state): State<AppState>,
    user: AuthUser,
    Json(b): Json<OpenPin>,
) -> ApiResult<Json<Value>> {
    let auth = bytes32(&b.auth, "auth")?;
    limit_account(
        &state,
        format!("pin-open:{}", user.user_id),
        PER_ACCOUNT,
        WINDOW,
    )?;
    if Uuid::parse_str(&b.id).is_err() {
        return Err(pin_off());
    }
    let mut tx = state.db.begin().await?;
    // Counted as wrong before it is checked. This locks the row: tries at the same time
    // go one after the other, each with its own count.
    let row: Option<(String, String, i64, i64)> = sqlx::query_as(
        "UPDATE pin_unlocks SET failures = failures + 1, failures_total = failures_total + 1
         WHERE id = $1 AND session_id = $2
         RETURNING auth_hash, share, failures, failures_total",
    )
    .bind(&b.id)
    .bind(&user.session_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((hash, share, failures, total)) = row else {
        return Err(pin_off());
    };
    if ct_eq(&hash, &hash_token(&auth)) {
        sqlx::query(
            "UPDATE pin_unlocks SET failures = 0, failures_total = failures_total - 1, used_at = $1
             WHERE id = $2",
        )
        .bind(now())
        .bind(&b.id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(Json(json!({ "share": share })));
    }
    let tries_left = (MAX_FAILURES - failures)
        .min(MAX_FAILURES_TOTAL - total)
        .max(0);
    if tries_left == 0 {
        sqlx::query("DELETE FROM pin_unlocks WHERE id = $1")
            .bind(&b.id)
            .execute(&mut *tx)
            .await?;
        // Nobody who proved to be the account's owner did this: no actor.
        Event::new("account.pin_locked")
            .target(&user.user_id)
            .from(user.client.clone(), user.ip.clone())
            .data(json!({ "session": user.session_id }))
            .record(&mut tx, &state)
            .await?;
    }
    tx.commit().await?;
    if tries_left == 0 {
        tracing::warn!(user = %user.user_id, "PIN unlock turned off after too many wrong PINs");
    }
    Ok(Json(json!({ "tries_left": tries_left })))
}

/// `DELETE /account/pin-unlock/{id}` → 204, also when this session has no such PIN (any
/// more).
async fn remove(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    if Uuid::parse_str(&id).is_err() {
        return Ok(StatusCode::NO_CONTENT);
    }
    let mut tx = state.db.begin().await?;
    let done = sqlx::query("DELETE FROM pin_unlocks WHERE id = $1 AND session_id = $2")
        .bind(&id)
        .bind(&user.session_id)
        .execute(&mut *tx)
        .await?;
    if done.rows_affected() > 0 {
        Event::new("account.pin_disabled")
            .by(&user)
            .record(&mut tx, &state)
            .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
