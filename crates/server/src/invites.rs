//! Invitations to create an account while sign-ups are closed (`invites`; the admin side is
//! in `admin.rs`).
//!
//! The link in an invitation holds a random token, of which the server keeps only the hash.
//! The token is needed wherever nothing else tells the invited person from someone who only
//! knows their address: a new account while it needn't confirm its address (email off, or
//! `signups_verify` off), a changed address while email is off. Where the mailbox is
//! confirmed it isn't asked for: released phone and desktop apps don't send one. Invitations
//! from before the tokens (NULL) stay good for their address until they expire.
//!
//! An account made without the token of an invitation that has one is marked
//! (`users.invite_unproven`) and can't sign in before its address is confirmed, whatever the
//! settings become. Until then the invitation stays, and whoever comes with the token
//! replaces that account: it never signed in, so nothing of anyone is in it.
//!
//! Locks (PostgreSQL): the invitation ([`hold`]), then vaults, then users.

use axum::http::StatusCode;
use sqlx::AnyConnection;

use crate::account::{self, Deleted};
use crate::db::now;
use crate::error::{ApiError, ApiResult, code};
use crate::events::Event;
use crate::state::{App, AppState, ct_eq, hash_token};

/// How long an invitation is good.
pub const TTL: i64 = 7 * 24 * 3600;

/// How someone may use an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// By the sign-up policy, the token of their invitation, or an invitation without one.
    Open,
    /// Invited, but without the token: only the confirmation of the address can show that
    /// they are the invited person.
    Unproven,
}

/// Take the invitation for `email`, if there is one, for the rest of the transaction.
pub async fn hold(conn: &mut AnyConnection, email: &str) -> ApiResult<()> {
    sqlx::query("UPDATE invites SET expires_at = expires_at WHERE email = $1")
        .bind(email)
        .execute(conn)
        .await?;
    Ok(())
}

/// The invitation of `email` while it is good: the hash of its token (`None`: from before
/// the tokens).
async fn current(conn: &mut AnyConnection, email: &str) -> ApiResult<Option<Option<String>>> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT token_hash FROM invites WHERE email = $1 AND expires_at > $2")
            .bind(email)
            .bind(now())
            .fetch_optional(conn)
            .await?;
    Ok(row.map(|(hash,)| hash))
}

fn fits(hash: &str, token: Option<&str>) -> bool {
    token.is_some_and(|t| ct_eq(hash, &hash_token(t)))
}

/// Whether `token` is that of the invitation of `email`.
pub async fn opened(conn: &mut AnyConnection, email: &str, token: Option<&str>) -> ApiResult<bool> {
    let hash = current(conn, email).await?.flatten();
    Ok(hash.is_some_and(|hash| fits(&hash, token)))
}

/// How `email` may use its invitation with `token` (as the link gave it); `None` without an
/// invitation. 403 `invite_link_needed` when it has one that needs another token.
/// `confirmed`: whoever uses it still has to show that the mailbox is theirs, so the token
/// isn't needed.
pub async fn invited(
    conn: &mut AnyConnection,
    email: &str,
    token: Option<&str>,
    confirmed: bool,
) -> ApiResult<Option<Entry>> {
    Ok(match current(conn, email).await? {
        None => None,
        Some(None) => Some(Entry::Open),
        Some(Some(hash)) if fits(&hash, token) => Some(Entry::Open),
        Some(Some(_)) if confirmed => Some(Entry::Unproven),
        Some(Some(_)) => {
            return Err(ApiError::coded(
                StatusCode::FORBIDDEN,
                code::INVITE_LINK_NEEDED,
                "this address is invited: open the link from the invitation, or ask the server's admin for a new one",
            ));
        }
    })
}

/// Whether a new account needs the token of its invitation.
pub fn needs_token(state: &App) -> bool {
    !state.must_confirm_email(0, 0)
}

/// How `email` may register now; 403 `signups_closed` when neither the sign-up policy nor an
/// invitation allows it.
pub async fn may_register(
    conn: &mut AnyConnection,
    state: &App,
    email: &str,
    token: Option<&str>,
) -> ApiResult<Entry> {
    let permitted = state
        .signups
        .read()
        .expect("signup policy lock")
        .permits(email);
    if permitted {
        return Ok(Entry::Open);
    }
    invited(conn, email, token, !needs_token(state))
        .await?
        .ok_or_else(|| {
            ApiError::coded(
                StatusCode::FORBIDDEN,
                code::SIGNUPS_CLOSED,
                "registration is closed on this server",
            )
        })
}

/// The account of `email` that the invited person may replace: made without the token,
/// never confirmed, never signed in.
pub async fn unproven_account(conn: &mut AnyConnection, email: &str) -> ApiResult<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM users WHERE email = $1 AND invite_unproven = 1 AND email_verified = 0
         AND first_sign_in_at IS NULL",
    )
    .bind(email)
    .fetch_optional(conn)
    .await?)
}

/// Delete the [`unproven_account`] of `email` for the holder of `token`, in the transaction
/// that makes theirs (after [`hold`]). [`Deleted::settle`] follows the commit.
pub async fn replace_unproven(
    conn: &mut AnyConnection,
    state: &AppState,
    email: &str,
    token: Option<&str>,
) -> ApiResult<Option<Deleted>> {
    if !opened(conn, email, token).await? {
        return Ok(None);
    }
    let Some(id) = unproven_account(conn, email).await? else {
        return Ok(None);
    };
    let vaults = account::vaults_of(conn, &id).await?;
    for vault in &vaults {
        crate::vault::lock_vault(conn, vault).await?;
    }
    // Its row, and looked at again: it may have been confirmed since the read.
    crate::auth::lock_account(conn, &id).await?;
    if unproven_account(conn, email).await?.as_ref() != Some(&id) {
        return Ok(None);
    }
    let event = Event::new("account.deleted")
        .target(&id)
        .data(serde_json::json!({ "reason": "invitation_link" }));
    Ok(Some(
        account::delete_user_in(conn, state, &id, vaults, event).await?,
    ))
}
