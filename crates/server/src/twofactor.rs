//! Two-factor providers: TOTP, email codes, recovery codes.

use passauth_core::crypto::random_bytes;
use passauth_core::totp::Totp;
use serde::{Deserialize, Serialize};

use sqlx::AnyConnection;

use crate::db::{Db, now};
use crate::error::{ApiError, ApiResult};
use crate::state::{ct_eq, hash_token};

pub const TOTP: &str = "totp";
pub const EMAIL: &str = "email";
pub const RECOVERY: &str = "recovery";
/// Security keys / passkeys (WebAuthn, `passkeys.rs`); the `two_factor` row only marks the method on.
pub const PASSKEY: &str = "passkey";
const EMAIL_CODE_TTL: i64 = 10 * 60;
const EMAIL_CODE_ATTEMPTS: i64 = 5;
/// Wrong codes are counted per account within this window; after the admin's
/// `two_step_attempts_per_hour` (10 by default) two-step sign-in is paused for
/// [`LOCKOUT`]. Each password login issues a fresh two-factor token, so the
/// per-token limit alone doesn't bound guessing.
const FAILURE_WINDOW: i64 = 3600;
pub const LOCKOUT: i64 = 3600;

#[derive(Serialize, Deserialize)]
pub struct TotpData {
    pub secret: String,
}

#[derive(Serialize, Deserialize)]
pub struct RecoveryData {
    pub hashes: Vec<String>,
}

/// Enabled interactive providers (recovery codes are implied when any exist).
/// On the pool or inside a caller's transaction.
pub async fn enabled_providers<'e, E>(db: E, user_id: &str) -> ApiResult<Vec<String>>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    Ok(sqlx::query_scalar(
        "SELECT provider FROM two_factor WHERE user_id = $1 AND enabled = 1 AND provider <> 'recovery' ORDER BY provider",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?)
}

/// A right code, not used up yet: [`Proof::spend`] does that in the transaction it is good
/// for, so a code is never lost to a write that failed.
#[derive(Debug)]
pub enum Proof {
    /// The step of the code, and the method's data it was checked with.
    Totp { step: i64, data: String },
    /// The `email_tokens` row.
    Email { id: String },
    /// The code's hash.
    Recovery { hash: String },
}

/// Check a two-step code. `None`: it is wrong.
pub async fn check(db: &Db, user_id: &str, provider: &str, code: &str) -> ApiResult<Option<Proof>> {
    let code = code.trim().replace([' ', '-'], "");
    match provider {
        TOTP => check_totp_code(db, user_id, &code).await,
        EMAIL => check_email_code(db, user_id, "2fa", &code).await,
        RECOVERY => check_recovery(db, user_id, &code).await,
        PASSKEY => Err(ApiError::bad(
            "security keys sign in through /auth/2fa/passkey/start and /finish",
        )),
        _ => Err(ApiError::bad("unknown two-factor provider")),
    }
}

impl Proof {
    /// Use the code up. False when that is no longer possible: another request used it, or
    /// the method was turned off or set up anew since the check.
    pub async fn spend(&self, conn: &mut AnyConnection, user_id: &str) -> ApiResult<bool> {
        let done =
            match self {
                Self::Totp { step, data } => sqlx::query(
                    "UPDATE two_factor SET last_used = $1 WHERE user_id = $2 AND provider = 'totp'
                     AND enabled = 1 AND data = $3 AND last_used < $1",
                )
                .bind(step)
                .bind(user_id)
                .bind(data)
                .execute(&mut *conn)
                .await?,
                // A sign-in code only while email codes are on: one asked for just before
                // they were turned off can be stored just after.
                Self::Email { id } => {
                    sqlx::query(
                        "DELETE FROM email_tokens WHERE id = $1 AND user_id = $2
                     AND (purpose <> '2fa' OR EXISTS (SELECT 1 FROM two_factor
                          WHERE user_id = $2 AND provider = 'email' AND enabled = 1))",
                    )
                    .bind(id)
                    .bind(user_id)
                    .execute(&mut *conn)
                    .await?
                }
                Self::Recovery { hash } => return spend_recovery(conn, user_id, hash).await,
            };
        Ok(done.rows_affected() == 1)
    }

    /// The write that would have used the code failed: take back the try of an emailed code
    /// that [`check_email_code`] counted. (Left out while another write runs.)
    pub async fn keep(&self, db: &Db) -> ApiResult<()> {
        if let Self::Email { id } = self {
            db.execute_if_free(
                sqlx::query(
                    "UPDATE email_tokens SET attempts = attempts - 1 WHERE id = $1 AND attempts > 0",
                )
                .bind(id),
            )
            .await?;
        }
        Ok(())
    }
}

async fn check_totp_code(db: &Db, user_id: &str, code: &str) -> ApiResult<Option<Proof>> {
    let Some((raw, last_used)): Option<(String, i64)> = sqlx::query_as(
        "SELECT data, last_used FROM two_factor WHERE user_id = $1 AND provider = 'totp' AND enabled = 1",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?
    else {
        return Ok(None);
    };
    let data: TotpData = serde_json::from_str(&raw).map_err(anyhow::Error::from)?;
    Ok(check_totp(&data.secret, code, last_used).map(|step| Proof::Totp { step, data: raw }))
}

/// Accept the current step ±1, rejecting any step at or before `last_step`
/// (replay protection). Returns the matched step.
pub fn check_totp(secret: &str, code: &str, last_step: i64) -> Option<i64> {
    let totp = Totp::parse(secret).ok()?;
    let t = now() as u64;
    let period = totp.period;
    for drift in [0i64, -1, 1] {
        let at = (t as i64 + drift * period as i64).max(0) as u64;
        let step = (at / period) as i64;
        if step > last_step && ct_eq(&totp.generate(at), code) {
            return Some(step);
        }
    }
    None
}

pub fn new_totp_secret() -> String {
    data_encoding_base32(&random_bytes::<20>().expect("rng"))
}

fn data_encoding_base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0);
    for &b in bytes {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Create a 6-digit code for `purpose`, replacing any previous one.
pub async fn issue_email_code(db: &Db, user_id: &str, purpose: &str) -> ApiResult<String> {
    let n = u32::from_le_bytes(random_bytes::<4>()?) % 1_000_000;
    let code = format!("{n:06}");
    let mut tx = db.begin().await?;
    sqlx::query("DELETE FROM email_tokens WHERE user_id = $1 AND purpose = $2")
        .bind(user_id)
        .bind(purpose)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO email_tokens (id, user_id, purpose, token_hash, attempts, expires_at) VALUES ($1, $2, $3, $4, 0, $5)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(user_id)
    .bind(purpose)
    .bind(hash_token(&code))
    .bind(now() + EMAIL_CODE_TTL)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(code)
}

/// Check an emailed code for `purpose`. `None`: it is wrong or no longer good.
pub async fn check_email_code(
    db: &Db,
    user_id: &str,
    purpose: &str,
    code: &str,
) -> ApiResult<Option<Proof>> {
    let row: Option<(String, String, i64)> = sqlx::query_as(
        "SELECT id, token_hash, expires_at FROM email_tokens WHERE user_id = $1 AND purpose = $2",
    )
    .bind(user_id)
    .bind(purpose)
    .fetch_optional(db)
    .await?;
    let Some((id, hash, expires)) = row else {
        return Ok(None);
    };
    // Counted before it is compared: tries made at the same moment can't all pass.
    let counted = expires >= now()
        && sqlx::query(
            "UPDATE email_tokens SET attempts = attempts + 1 WHERE id = $1 AND attempts < $2",
        )
        .bind(&id)
        .bind(EMAIL_CODE_ATTEMPTS)
        .execute(db)
        .await?
        .rows_affected()
            == 1;
    if !counted {
        // No longer usable.
        sqlx::query("DELETE FROM email_tokens WHERE id = $1")
            .bind(&id)
            .execute(db)
            .await?;
        return Ok(None);
    }
    Ok(ct_eq(&hash, &hash_token(code)).then_some(Proof::Email { id }))
}

/// Other codes of the account used at the same moment this many times in a row.
const RECOVERY_TRIES: usize = 5;

/// The account's recovery codes as stored, and where `hash` is among them.
async fn find_recovery<'e, E>(
    db: E,
    user_id: &str,
    hash: &str,
) -> ApiResult<Option<(String, RecoveryData, usize)>>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    let stored: Option<String> = sqlx::query_scalar(
        "SELECT data FROM two_factor WHERE user_id = $1 AND provider = 'recovery'",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?;
    let Some(raw) = stored else {
        return Ok(None);
    };
    let data: RecoveryData = serde_json::from_str(&raw).map_err(anyhow::Error::from)?;
    let pos = data.hashes.iter().position(|x| ct_eq(x, hash));
    Ok(pos.map(|pos| (raw, data, pos)))
}

async fn check_recovery(db: &Db, user_id: &str, code: &str) -> ApiResult<Option<Proof>> {
    let hash = hash_token(&code.to_ascii_uppercase());
    let found = find_recovery(db, user_id, &hash).await?;
    Ok(found.map(|_| Proof::Recovery { hash }))
}

async fn spend_recovery(conn: &mut AnyConnection, user_id: &str, hash: &str) -> ApiResult<bool> {
    for _ in 0..RECOVERY_TRIES {
        let Some((old, mut data, pos)) = find_recovery(&mut *conn, user_id, hash).await? else {
            return Ok(false);
        };
        data.hashes.remove(pos);
        // Only if the list is still the one read: one code can't be used twice at the
        // same moment, and neither a used code nor an old list comes back.
        let done = sqlx::query(
            "UPDATE two_factor SET data = $1, last_used = $2
             WHERE user_id = $3 AND provider = 'recovery' AND data = $4",
        )
        .bind(serde_json::to_string(&data).map_err(anyhow::Error::from)?)
        .bind(now())
        .bind(user_id)
        .bind(&old)
        .execute(&mut *conn)
        .await?;
        if done.rows_affected() == 1 {
            return Ok(true);
        }
    }
    Err(ApiError::Conflict("try again".into()))
}

/// Generate 10 fresh recovery codes, replacing any existing set.
/// Ten new recovery codes (`ABCDE-FGHIJ`) and the hashes to store for them.
pub fn new_recovery_codes() -> (Vec<String>, Vec<String>) {
    let codes: Vec<String> = (0..10)
        .map(|_| {
            let raw = data_encoding_base32(&random_bytes::<6>().expect("rng"));
            format!("{}-{}", &raw[..5], &raw[5..10])
        })
        .collect();
    let hashes = codes
        .iter()
        .map(|c| hash_token(&c.replace('-', "")))
        .collect();
    (codes, hashes)
}

pub async fn regenerate_recovery_codes(
    conn: &mut AnyConnection,
    user_id: &str,
) -> ApiResult<Vec<String>> {
    let (codes, hashes) = new_recovery_codes();
    let data = RecoveryData { hashes };
    upsert(
        conn,
        user_id,
        RECOVERY,
        &serde_json::to_string(&data).map_err(anyhow::Error::from)?,
        true,
    )
    .await?;
    Ok(codes)
}

pub async fn upsert(
    conn: &mut AnyConnection,
    user_id: &str,
    provider: &str,
    data: &str,
    enabled: bool,
) -> ApiResult<()> {
    // One statement: a failure can't leave the user without their old codes.
    sqlx::query(
        "INSERT INTO two_factor (user_id, provider, data, enabled, last_used) VALUES ($1, $2, $3, $4, 0)
         ON CONFLICT (user_id, provider) DO UPDATE SET data = excluded.data, enabled = excluded.enabled, last_used = 0",
    )
    .bind(user_id)
    .bind(provider)
    .bind(data)
    .bind(enabled as i64)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Keep the secret of an authenticator being set up, in place of an earlier setup's. False,
/// with nothing changed, when an authenticator is on.
pub async fn begin_totp(conn: &mut AnyConnection, user_id: &str, data: &str) -> ApiResult<bool> {
    let done = sqlx::query(
        "INSERT INTO two_factor (user_id, provider, data, enabled, last_used) VALUES ($1, $2, $3, 0, 0)
         ON CONFLICT (user_id, provider) DO UPDATE SET data = excluded.data, last_used = 0
         WHERE two_factor.enabled = 0",
    )
    .bind(user_id)
    .bind(TOTP)
    .bind(data)
    .execute(&mut *conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Seconds left while two-step sign-in is paused for this account after wrong codes.
pub async fn lockout_left(db: &Db, user_id: &str) -> ApiResult<Option<u64>> {
    let until: Option<i64> =
        sqlx::query_scalar("SELECT locked_until FROM two_factor_failures WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(db)
            .await?;
    let t = now();
    Ok(until.filter(|u| *u > t).map(|u| (u - t) as u64))
}

/// Count a try against the account before its code is checked: `max_failures` per
/// [`FAILURE_WINDOW`]. One statement, so of many tries at once only so many are
/// checked. `Some(seconds)` when none is left or two-step sign-in is paused. The pause
/// itself starts only once a counted try turned out wrong ([`lock_if_spent`]); a right
/// one clears the count ([`clear_failures`]).
pub async fn reserve_attempt(db: &Db, user_id: &str, max_failures: i64) -> ApiResult<Option<u64>> {
    let t = now();
    let counted = sqlx::query(
        "INSERT INTO two_factor_failures (user_id, failures, window_start, locked_until) VALUES ($1, 1, $2, 0)
         ON CONFLICT (user_id) DO UPDATE SET
           failures = CASE WHEN two_factor_failures.window_start <= $3 THEN 1 ELSE two_factor_failures.failures + 1 END,
           window_start = CASE WHEN two_factor_failures.window_start <= $3 THEN $2 ELSE two_factor_failures.window_start END
         WHERE two_factor_failures.locked_until <= $2
           AND (two_factor_failures.window_start <= $3 OR two_factor_failures.failures < $4)",
    )
    .bind(user_id)
    .bind(t)
    .bind(t - FAILURE_WINDOW)
    .bind(max_failures)
    .execute(db)
    .await?;
    if counted.rows_affected() > 0 {
        return Ok(None);
    }
    // Paused, or every try left is being checked right now (`window_start` then says
    // when the count starts again at the latest).
    let row: Option<(i64, i64)> = sqlx::query_as(
        "SELECT locked_until, window_start FROM two_factor_failures WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?;
    let until = row.map_or(t, |(locked, start)| {
        if locked > t {
            locked
        } else {
            start + FAILURE_WINDOW
        }
    });
    Ok(Some((until - t).max(1) as u64))
}

/// Take back a try counted by [`reserve_attempt`] whose code was never checked, or was right
/// without a session coming of it. Left out while another write runs: then it stays counted.
pub async fn release_attempt(db: &Db, user_id: &str) -> ApiResult<()> {
    db.execute_if_free(
        sqlx::query(
            "UPDATE two_factor_failures SET failures = failures - 1 WHERE user_id = $1 AND failures > 0",
        )
        .bind(user_id),
    )
    .await?;
    Ok(())
}

/// A counted try was wrong: pause two-step sign-in when it used the last one. Returns
/// true when this starts the pause.
pub async fn lock_if_spent(
    conn: &mut AnyConnection,
    user_id: &str,
    max_failures: i64,
) -> ApiResult<bool> {
    let t = now();
    let locked = sqlx::query(
        "UPDATE two_factor_failures SET locked_until = $1, failures = 0, window_start = $2
         WHERE user_id = $3 AND failures >= $4",
    )
    .bind(t + LOCKOUT)
    .bind(t)
    .bind(user_id)
    .bind(max_failures)
    .execute(&mut *conn)
    .await?;
    Ok(locked.rows_affected() == 1)
}

/// On the pool or inside a caller's transaction.
pub async fn clear_failures<'e, E>(db: E, user_id: &str) -> ApiResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Any>,
{
    sqlx::query("DELETE FROM two_factor_failures WHERE user_id = $1")
        .bind(user_id)
        .execute(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_replay_rejected() {
        let secret = new_totp_secret();
        let t = Totp::parse(&secret).unwrap();
        let code = t.generate(now() as u64);
        let step = check_totp(&secret, &code, 0).unwrap();
        assert!(check_totp(&secret, &code, step).is_none());
        assert!(check_totp(&secret, "000000x", 0).is_none());
    }

    #[test]
    fn base32_secret_parses() {
        let s = new_totp_secret();
        assert_eq!(s.len(), 32);
        assert!(Totp::parse(&s).is_ok());
    }
}
