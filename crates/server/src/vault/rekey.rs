//! Replacing a vault key in parts (migration 22, feature `staged_rekey`), for vaults too
//! large for the one request of `POST /vaults/{id}/rotate`.
//!
//! The app begins a replacement, uploads the re-encrypted items in small parts and
//! commits. Until the commit the parts wait in `vault_rekey_items`, which nothing ever
//! serves; the vault stays as it is and its members keep working in it. The commit
//! carries what `/rotate` carries besides the items, and one transaction puts everything
//! in place or nothing:
//!
//! - every item of the vault needs a staged copy made from its current revision, so a
//!   write since then refuses the commit (`revision_conflict`) instead of being lost;
//! - `check`, a hash over the ids, revisions and digests of those copies, must match
//!   what the app sent. The commit destroys the old ciphertext, so a late duplicate or
//!   another session must not decide what replaces it.
//!
//! A user has one stage at a time; beginning another replaces it. That, its limit
//! (`max_bytes`, from the vault's own size), [`BEGINS_PER_HOUR`] and [`OPEN_TTL`] bound
//! what someone can store here, because staged bytes don't count toward the storage
//! limits: a vault must always be able to get a new key. Items that come back larger than
//! re-encrypting makes them do count ([`Held::new_data`]), at the commit. Several admins may have a stage
//! for one vault, so none can hold off their own removal; the first commit wins.
//!
//! The commit runs detached from its connection. The app sends it again when the answer
//! doesn't come, and a finished stage (`done`) answers with success again.
//!
//! Locks (PostgreSQL): vaults, then users, then the stage. Begin, part and cancel lock
//! only the caller's stage row and read the rest without locks.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::AnyConnection;
use tokio::sync::RwLock;

use super::sharing::{self, RotateKey, RotationHead};
use super::{
    MAX_ITEM_BLOB, ManifestIn, Need, Role, VaultWrite, at_least, check_id, check_size, item_bytes,
    member_role, require,
};
use crate::auth::AuthUser;
use crate::db::{is_postgres, now, now_ms};
use crate::disk::ensure_room;
use crate::error::{ApiError, ApiResult, code};
use crate::state::{AppState, Class};

/// Largest body of one part. Apps send far smaller ones; the largest item must fit.
pub(super) const PART_BODY: usize = 16 * 1024 * 1024;
const _: () = assert!(PART_BODY > 2 * MAX_ITEM_BLOB);
/// Most items in one part.
const PART_ITEMS: usize = 1000;
/// An item's wrapped key is about 100 characters; a larger one only where the stored
/// one is as large.
const MAX_ITEM_KEY: usize = 16 * 1024;
/// A stage without a new part for this long is dropped.
pub(crate) const OPEN_TTL: i64 = 3600;
/// How long a finished stage still answers a repeated commit.
pub(crate) const DONE_TTL: i64 = 86_400;
/// Stages one user may begin per hour.
pub(crate) const BEGINS_PER_HOUR: u32 = 20;
/// How long a commit's request waits for it, below the 30 s the apps give a request.
const COMMIT_WAIT: Duration = Duration::from_secs(15);
/// The copy goes in statements of at most this many items and bytes: SQLite keeps what
/// one statement changes in a temporary file until it ends, and /tmp is memory in the
/// container.
const COPY_ITEMS: usize = 200;
const COPY_BYTES: i64 = 2 * 1024 * 1024;
/// Staged rows, and about how many bytes of them, deleted in one transaction, so other
/// writers get their turn (SQLite reads every page it frees).
const DELETE_ROWS: i64 = 200;
const DELETE_BYTES: i64 = 1024 * 1024;

/// The commits running in this server.
#[derive(Default)]
pub struct Rekeys {
    running: Mutex<HashSet<String>>,
    /// Every vault write, a new stage and a part hold this shared, a commit alone. A
    /// large commit takes seconds (minutes on a slow disk) and others can't write
    /// meanwhile. Here they wait before they take a database connection, for as long as
    /// their request lives. The writes outside the vaults (refreshes, sign-ins, two-step
    /// counters) don't pass here: on SQLite they wait for their turn in `pool.rs`, also
    /// without a connection, so reads and `/health` always find one.
    pub(super) gate: Arc<RwLock<()>>,
    /// A test holds this to stop a commit right before its copy.
    #[cfg(test)]
    pub hold: RwLock<()>,
    /// The tests' [`COMMIT_WAIT`] in milliseconds (0: the real one).
    #[cfg(test)]
    pub wait_ms: std::sync::atomic::AtomicU64,
}

impl Rekeys {
    fn wait(&self) -> Duration {
        #[cfg(test)]
        {
            let ms = self.wait_ms.load(std::sync::atomic::Ordering::Relaxed);
            if ms > 0 {
                return Duration::from_millis(ms);
            }
        }
        COMMIT_WAIT
    }
}

/// Marks a commit as running until it is dropped, also when the commit panics.
struct Running {
    state: AppState,
    key: String,
}

impl Running {
    /// `None` when it is running already.
    fn start(state: &AppState, user: &str, rekey: &str) -> Option<Self> {
        // The user is part of the key: nobody learns of another's commit.
        let key = format!("{user}:{rekey}");
        let mut running = state.rekeys.running.lock().expect("rekeys lock");
        running.insert(key.clone()).then(|| Self {
            state: state.clone(),
            key,
        })
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Ok(mut running) = self.state.rekeys.running.lock() {
            running.remove(&self.key);
        }
    }
}

/// What a vault holds before its key is replaced: the measure for what comes back.
pub(super) struct Held {
    pub items: i64,
    bytes: i64,
    /// Bytes per item that earlier replacements added for free (`vaults.rekey_growth`).
    /// Kept per item, so a vault that lost most of its items has its share left.
    grown: i64,
}

/// What re-encrypting may add to an item over all key replacements together: a newer app
/// writes a few more fields, and the encryption's own part can grow.
const ITEM_GROWTH: i64 = 2048;

impl Held {
    pub async fn of(conn: &mut AnyConnection, vault: &str) -> ApiResult<Self> {
        let (items, bytes, grown) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM items i WHERE i.vault_id = v.id),
                    (SELECT CAST(COALESCE(SUM(octet_length(i.item_key) + octet_length(i.data)), 0) AS BIGINT)
                     FROM items i WHERE i.vault_id = v.id),
                    v.rekey_growth
             FROM vaults v WHERE v.id = $1",
        )
        .bind(vault)
        .fetch_optional(conn)
        .await?
        .ok_or(ApiError::NotFound)?;
        Ok(Self {
            items,
            bytes,
            grown,
        })
    }

    /// The most the re-encrypted items may have together.
    pub fn max_bytes(&self) -> i64 {
        self.bytes + self.bytes / 2 + ITEM_GROWTH * self.items + 1024 * 1024
    }

    /// The items come back with `bytes`: how many of them re-encrypting doesn't explain.
    /// Only these count toward the owner's storage limit: a full vault must always be able
    /// to get a new key. The rest is noted, so it isn't given again with every replacement.
    pub async fn new_data(
        &self,
        conn: &mut AnyConnection,
        vault: &str,
        bytes: i64,
    ) -> ApiResult<i64> {
        let more = (bytes - self.bytes).max(0);
        let free = more.min((ITEM_GROWTH - self.grown).max(0) * self.items);
        if free > 0 {
            sqlx::query("UPDATE vaults SET rekey_growth = $1 WHERE id = $2")
                .bind(self.grown + (free + self.items - 1) / self.items)
                .bind(vault)
                .execute(conn)
                .await?;
        }
        Ok(more - free)
    }
}

/// 413: more than [`Held::max_bytes`].
pub(super) fn much_larger() -> ApiError {
    ApiError::coded(
        StatusCode::PAYLOAD_TOO_LARGE,
        code::TOO_LARGE,
        "these items are much larger than the vault they come from",
    )
}

fn rekey_gone() -> ApiError {
    ApiError::coded(
        StatusCode::CONFLICT,
        code::REKEY_GONE,
        "this key replacement is no longer open; start again",
    )
}

/// The answer when the caller has no such open stage: 404 or 403 like everywhere for
/// those who couldn't have one, else `rekey_gone`, whether or not the id ever existed.
async fn no_stage(state: &AppState, user: &AuthUser, vault: &str) -> ApiError {
    match require(state, &user.user_id, vault, Role::Admin).await {
        Ok(_) => rekey_gone(),
        Err(e) => e,
    }
}

// ------------------------------------------------------------------- begin

#[derive(Deserialize)]
pub(super) struct Begin {
    /// The epoch of the key being replaced.
    key_epoch: i64,
}

/// `POST /vaults/{id}/rekeys {"key_epoch"}` (admin or owner): a new stage for the
/// caller, replacing the one they had: `{"id", "expires_in"}`. 409 `vault_key_changed`
/// at another epoch, 507 without room for the stage and the copy the commit makes.
pub(super) async fn begin(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault): Path<String>,
    Json(b): Json<Begin>,
) -> ApiResult<Json<Value>> {
    require(&state, &user.user_id, &vault, Role::Admin).await?;
    let key_epoch: i64 = sqlx::query_scalar("SELECT key_epoch FROM vaults WHERE id = $1")
        .bind(&vault)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound)?;
    if key_epoch != b.key_epoch {
        return Err(ApiError::vault_key_changed());
    }
    state.limiter.limit(
        Class::Target,
        &format!("rekey-begin:{}", user.user_id),
        BEGINS_PER_HOUR,
        3600,
    )?;
    let held = {
        let mut conn = state.db.acquire().await?;
        Held::of(&mut conn, &vault).await?
    };
    let max_bytes = held.max_bytes();
    ensure_room(&state, (max_bytes + held.bytes) as u64).await?;

    let id = uuid::Uuid::new_v4().to_string();
    let place = state.rekeys.gate.read().await;
    let mut tx = state.db.begin().await?;
    let fresh = sqlx::query(
        "INSERT INTO vault_rekeys (user_id, id, vault_id, key_epoch, state, bytes, max_bytes, updated_at)
         VALUES ($1, $2, $3, $4, 'open', 0, $5, $6) ON CONFLICT (user_id) DO NOTHING",
    )
    .bind(&user.user_id)
    .bind(&id)
    .bind(&vault)
    .bind(key_epoch)
    .bind(max_bytes)
    .bind(now())
    .execute(&mut *tx)
    .await?
    .rows_affected()
        == 1;
    let mut replaced: Option<String> = None;
    if !fresh {
        // Locks the row (PostgreSQL), so of two begins at once the second replaces the
        // first's stage and knows its id.
        replaced = sqlx::query_scalar(
            "UPDATE vault_rekeys SET updated_at = $1 WHERE user_id = $2 RETURNING id",
        )
        .bind(now())
        .bind(&user.user_id)
        .fetch_optional(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO vault_rekeys (user_id, id, vault_id, key_epoch, state, bytes, max_bytes, updated_at)
             VALUES ($1, $2, $3, $4, 'open', 0, $5, $6)
             ON CONFLICT (user_id) DO UPDATE SET id = excluded.id, vault_id = excluded.vault_id,
                 key_epoch = excluded.key_epoch, state = excluded.state, bytes = excluded.bytes,
                 max_bytes = excluded.max_bytes, updated_at = excluded.updated_at",
        )
        .bind(&user.user_id)
        .bind(&id)
        .bind(&vault)
        .bind(key_epoch)
        .bind(max_bytes)
        .bind(now())
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    drop(place);
    // Before the answer, so beginning again and again can't pile up data.
    if let Some(old) = replaced {
        drop_items(&state, &old).await?;
    }
    Ok(Json(json!({ "id": id, "expires_in": OPEN_TTL })))
}

// ------------------------------------------------------------------- parts

#[derive(Deserialize)]
pub(super) struct Part {
    items: Vec<PartItem>,
}

#[derive(Deserialize)]
struct PartItem {
    id: String,
    /// The item's key and data, re-encrypted for the new vault key.
    key: String,
    data: String,
    /// The revision they were made from.
    revision: i64,
}

/// `PUT /vaults/{id}/rekeys/{rekey}/items {"items": [{id, key, data, revision}]}`: add
/// re-encrypted items to the caller's open stage, or replace what it has for them.
/// Answers `{"stale": [ids]}`: those not in the vault at that revision (any more), of
/// which nothing was stored. Sending a part again is harmless. This writes nothing to
/// the vault, so no [`VaultWrite`]: members don't sync because of it.
pub(super) async fn put_items(
    State(state): State<AppState>,
    user: AuthUser,
    Path((vault, rekey)): Path<(String, String)>,
    Json(b): Json<Part>,
) -> ApiResult<Json<Value>> {
    if b.items.is_empty() || b.items.len() > PART_ITEMS {
        return Err(ApiError::bad("a part holds 1 to 1000 items"));
    }
    let mut ids: Vec<&str> = Vec::with_capacity(b.items.len());
    for i in &b.items {
        check_size(&i.key, MAX_ITEM_BLOB)?;
        check_size(&i.data, MAX_ITEM_BLOB)?;
        ids.push(&i.id);
    }
    ids.sort_unstable();
    if ids.windows(2).any(|w| w[0] == w[1]) {
        return Err(ApiError::bad("each item once in a part"));
    }
    let given: i64 = b.items.iter().map(|i| item_bytes(&i.key, &i.data)).sum();
    ensure_room(&state, given as u64).await?;

    let _place = state.rekeys.gate.read().await;
    let mut tx = state.db.begin().await?;
    let stage: Option<(i64, i64, i64)> = sqlx::query_as(
        "UPDATE vault_rekeys SET updated_at = $1
         WHERE user_id = $2 AND id = $3 AND vault_id = $4 AND state = 'open'
         RETURNING key_epoch, bytes, max_bytes",
    )
    .bind(now())
    .bind(&user.user_id)
    .bind(&rekey)
    .bind(&vault)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((key_epoch, mut bytes, max_bytes)) = stage else {
        drop(tx);
        return Err(no_stage(&state, &user, &vault).await);
    };
    let role = member_role(&mut tx, &user.user_id, &vault)
        .await?
        .ok_or(ApiError::NotFound)?;
    at_least(role, Role::Admin)?;
    let current: Option<i64> = sqlx::query_scalar("SELECT key_epoch FROM vaults WHERE id = $1")
        .bind(&vault)
        .fetch_optional(&mut *tx)
        .await?;
    if current != Some(key_epoch) {
        return Err(ApiError::vault_key_changed());
    }

    let ids = serde_json::to_string(&ids).map_err(anyhow::Error::from)?;
    let postgres = is_postgres(&state.config.database_url);
    let stored: HashMap<String, (i64, i64)> = stored_items(&mut tx, postgres, &vault, &ids).await?;
    let mut staged = staged_bytes(&mut tx, postgres, &rekey, &ids).await?;
    let mut stale = Vec::new();
    for i in &b.items {
        let key_len = match stored.get(&i.id) {
            Some((revision, key_len)) if *revision == i.revision => *key_len,
            _ => {
                stale.push(i.id.as_str());
                continue;
            }
        };
        if i.key.len() > MAX_ITEM_KEY && i.key.len() as i64 > key_len {
            return Err(ApiError::bad("encrypted value missing or too large"));
        }
        let size = item_bytes(&i.key, &i.data);
        bytes += size - staged.insert(i.id.clone(), size).unwrap_or(0);
        if bytes > max_bytes {
            return Err(much_larger());
        }
        sqlx::query(
            "INSERT INTO vault_rekey_items (rekey_id, item_id, revision, bytes, digest, item_key, data)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (rekey_id, item_id) DO UPDATE SET revision = excluded.revision,
                 bytes = excluded.bytes, digest = excluded.digest, item_key = excluded.item_key,
                 data = excluded.data",
        )
        .bind(&rekey)
        .bind(&i.id)
        .bind(i.revision)
        .bind(size)
        .bind(digest(&i.key, &i.data))
        .bind(&i.key)
        .bind(&i.data)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query("UPDATE vault_rekeys SET bytes = $1 WHERE user_id = $2")
        .bind(bytes)
        .bind(&user.user_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(json!({ "stale": stale })))
}

/// (revision, bytes of the item key) of those of `ids` (a JSON list) in `vault`, found
/// by their ids (see [`copy`]).
async fn stored_items(
    conn: &mut AnyConnection,
    postgres: bool,
    vault: &str,
    ids: &str,
) -> ApiResult<HashMap<String, (i64, i64)>> {
    let sql = if postgres {
        "SELECT id, revision, CAST(octet_length(item_key) AS BIGINT) FROM items
         WHERE vault_id || '' = $1 AND id IN (SELECT json_array_elements_text($2::json))"
    } else {
        "SELECT id, revision, octet_length(item_key) FROM items
         WHERE vault_id || '' = $1 AND id IN (SELECT value FROM json_each($2))"
    };
    let rows: Vec<(String, i64, i64)> = sqlx::query_as(sql)
        .bind(vault)
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(id, revision, key_len)| (id, (revision, key_len)))
        .collect())
}

/// Bytes the stage already has for those of `ids` (a JSON list).
async fn staged_bytes(
    conn: &mut AnyConnection,
    postgres: bool,
    rekey: &str,
    ids: &str,
) -> ApiResult<HashMap<String, i64>> {
    let sql = if postgres {
        "SELECT item_id, bytes FROM vault_rekey_items
         WHERE rekey_id = $1 AND item_id IN (SELECT json_array_elements_text($2::json))"
    } else {
        "SELECT item_id, bytes FROM vault_rekey_items
         WHERE rekey_id = $1 AND item_id IN (SELECT value FROM json_each($2))"
    };
    let rows: Vec<(String, i64)> = sqlx::query_as(sql)
        .bind(rekey)
        .bind(ids)
        .fetch_all(&mut *conn)
        .await?;
    Ok(rows.into_iter().collect())
}

/// What a staged item is known by in `check`: base64url SHA-256 over its key, a zero
/// byte and its data.
pub(crate) fn digest(key: &str, data: &str) -> String {
    let hash = Sha256::new()
        .chain_update(key.as_bytes())
        .chain_update([0])
        .chain_update(data.as_bytes())
        .finalize();
    passauth_core::item::b64(&hash)
}

/// The `check` of a whole stage: base64url SHA-256 over every (id, revision, digest), by
/// id in byte order, each as `id 0x00 revision 0x00 digest 0x0A`. Sorted here and not
/// by the database, whose text order can differ.
pub(crate) fn check_of(rows: &mut [(String, i64, String)]) -> String {
    rows.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut hash = Sha256::new();
    for (id, revision, digest) in rows {
        hash.update(id.as_bytes());
        hash.update([0]);
        hash.update(revision.to_string().as_bytes());
        hash.update([0]);
        hash.update(digest.as_bytes());
        hash.update(b"\n");
    }
    passauth_core::item::b64(&hash.finalize())
}

// ------------------------------------------------------------------ commit

#[derive(Deserialize)]
pub(super) struct Commit {
    key_epoch: i64,
    keys: Vec<RotateKey>,
    meta: String,
    #[serde(default)]
    roster: Option<String>,
    #[serde(default)]
    manifests: Vec<ManifestIn>,
    /// [`check_of`] every item of the vault as the app staged it.
    check: String,
    /// The member who leaves with this replacement.
    #[serde(default)]
    remove: Option<String>,
}

/// `POST /vaults/{id}/rekeys/{rekey}/commit`: put the staged items, the new keys and
/// the rest in place, and take `remove`'s access away with them. 200 `{"key_epoch"}`,
/// also when the same commit is sent again; 202 `{"state": "running"}` while it isn't
/// finished: send it again. Nothing changes on an error.
pub(super) async fn commit(
    State(state): State<AppState>,
    user: AuthUser,
    Path((vault, rekey)): Path<(String, String)>,
    Json(b): Json<Commit>,
) -> ApiResult<Response> {
    let running = || (StatusCode::ACCEPTED, Json(json!({ "state": "running" }))).into_response();
    // Marked before the stage is read: a commit that finished in between is `done` then.
    let Some(mark) = Running::start(&state, &user.user_id, &rekey) else {
        return Ok(running());
    };
    let stage: Option<(String, i64, i64)> = sqlx::query_as(
        "SELECT state, key_epoch, bytes FROM vault_rekeys
         WHERE user_id = $1 AND id = $2 AND vault_id = $3",
    )
    .bind(&user.user_id)
    .bind(&rekey)
    .bind(&vault)
    .fetch_optional(&state.db)
    .await?;
    let Some((stage, key_epoch, bytes)) = stage else {
        return Err(no_stage(&state, &user, &vault).await);
    };
    if stage == "done" {
        return Ok(Json(json!({ "key_epoch": key_epoch + 1 })).into_response());
    }
    if let Some(member) = &b.remove {
        check_id(member)?;
        sharing::not_oneself(member, &user.user_id)?;
    }
    let head = RotationHead {
        keys: b.keys,
        meta: Some(b.meta),
        roster: b.roster,
        manifests: b.manifests,
    };
    sharing::check_head(&head, &user.user_id)?;
    if key_epoch != b.key_epoch {
        return Err(ApiError::vault_key_changed());
    }

    let wait = state.rekeys.wait();
    let work = tokio::spawn(async move {
        let _mark = mark;
        let done = run(
            &state,
            &user,
            &vault,
            &rekey,
            &Checked {
                head,
                key_epoch,
                bytes,
                check: b.check,
                remove: b.remove,
            },
        )
        .await;
        if let Err(ApiError::Internal(e)) = &done {
            // The request may be long gone.
            tracing::error!(error = ?e, vault = %vault, "replacing a vault key failed");
        }
        done
    });
    match tokio::time::timeout(wait, work).await {
        Ok(Ok(done)) => Ok(Json(json!({ "key_epoch": done? })).into_response()),
        Ok(Err(e)) => Err(anyhow::Error::from(e).into()),
        Err(_) => Ok(running()),
    }
}

/// A commit whose body passed the checks that need no database.
struct Checked {
    head: RotationHead,
    key_epoch: i64,
    /// Bytes in the stage.
    bytes: i64,
    check: String,
    remove: Option<String>,
}

/// Whether what is staged is what the app means to commit.
enum Staged {
    /// The items' ids with the bytes staged for them.
    Matches(Vec<(String, i64)>),
    Differs,
}

async fn run(
    state: &AppState,
    user: &AuthUser,
    vault: &str,
    rekey: &str,
    b: &Checked,
) -> ApiResult<i64> {
    match replace(state, user, vault, rekey, b).await? {
        Some(key_epoch) => {
            // Afterwards, in small transactions; the sweeper gets what is left.
            let (state, rekey) = (state.clone(), rekey.to_owned());
            tokio::spawn(async move {
                if let Err(e) = drop_items(&state, &rekey).await {
                    tracing::warn!(error = %e, "removing the parts of a finished key replacement failed");
                }
            });
            Ok(key_epoch)
        }
        None => {
            // Not what the app made: never offered again.
            give_up(state, user, vault, rekey).await?;
            Err(rekey_gone())
        }
    }
}

/// The transaction. Everything that can refuse the commit comes before the copy, so an
/// error arrives quickly instead of being lost behind a 202. `None`: `check` differs.
async fn replace(
    state: &AppState,
    user: &AuthUser,
    vault: &str,
    rekey: &str,
    b: &Checked,
) -> ApiResult<Option<i64>> {
    ensure_room(state, b.bytes as u64).await?;
    let need = Need::new(vault, Role::Admin, Some(b.key_epoch));
    let mut w = VaultWrite::begin_alone(state, user, &[need]).await?;
    let removal = match &b.remove {
        Some(member) => Some((member, sharing::check_removal(&mut w, vault, member).await?)),
        None => None,
    };
    // Invitations carry the sealed key and the encrypted name: both change.
    w.tell_invitees(vault);
    w.bump().await?;
    let mine = sqlx::query(
        "UPDATE vault_rekeys SET state = 'done', updated_at = $1
         WHERE user_id = $2 AND id = $3 AND vault_id = $4 AND key_epoch = $5 AND state = 'open'",
    )
    .bind(now())
    .bind(&user.user_id)
    .bind(rekey)
    .bind(vault)
    .bind(b.key_epoch)
    .execute(w.conn())
    .await?;
    if mine.rows_affected() != 1 {
        return Err(rekey_gone());
    }
    if let Some((member, removal)) = removal {
        sharing::remove_membership(&mut w, vault, member, removal).await?;
    }

    let head = &b.head;
    let signer =
        super::signed::signer_for_change(w.conn(), vault, &user.user_id, head.roster.is_some())
            .await?;
    let new_epoch = b.key_epoch + 1;
    let members = sharing::exact_members(w.conn(), vault, head).await?;
    sharing::write_keys(w.conn(), vault, head, &members, signer.as_ref(), new_epoch).await?;
    if let Some(meta) = &head.meta {
        sharing::write_name(w.conn(), vault, meta).await?;
    }
    w.manifests(&head.manifests, &[vault]).await?;
    if let (Some(signer), Some(roster)) = (&signer, &head.roster) {
        super::signed::store_roster(w.conn(), vault, roster, signer, new_epoch).await?;
    }
    let Staged::Matches(items) = compare(w.conn(), vault, rekey, &b.check).await? else {
        return Ok(None);
    };
    sharing::limit_key_replacements(state, vault)?;

    #[cfg(test)]
    let _held = state.rekeys.hold.read().await;
    let held = Held::of(w.conn(), vault).await?;
    let bytes = items.iter().map(|(_, bytes)| bytes).sum();
    let new_data = held.new_data(w.conn(), vault, bytes).await?;
    w.charge(vault, 0, new_data);
    let seq = w.seq(vault);
    copy(&mut w, vault, rekey, seq, &items).await?;
    let key_epoch = sharing::finish_rotation(w.conn(), vault).await?;
    sharing::log_rotation(&mut w, vault, key_epoch, signer.is_some()).await?;
    w.commit(state).await?;
    Ok(Some(key_epoch))
}

/// Put the staged copies of `items` in place, as sequence number `seq`. (`vault_id || ''`:
/// found by their ids; by the vault's index, every batch would read the whole vault.)
async fn copy(
    w: &mut VaultWrite,
    vault: &str,
    rekey: &str,
    seq: i64,
    items: &[(String, i64)],
) -> ApiResult<()> {
    let sql = if w.postgres {
        "UPDATE items SET
           item_key = (SELECT s.item_key FROM vault_rekey_items s WHERE s.rekey_id = $1 AND s.item_id = items.id),
           data = (SELECT s.data FROM vault_rekey_items s WHERE s.rekey_id = $1 AND s.item_id = items.id),
           revision = $2, updated_at = $3, seq = $4
         WHERE vault_id || '' = $5 AND id IN (SELECT json_array_elements_text($6::json))
           AND EXISTS (SELECT 1 FROM vault_rekey_items s
             WHERE s.rekey_id = $1 AND s.item_id = items.id AND s.revision = items.revision)"
    } else {
        "UPDATE items SET
           item_key = (SELECT s.item_key FROM vault_rekey_items s WHERE s.rekey_id = $1 AND s.item_id = items.id),
           data = (SELECT s.data FROM vault_rekey_items s WHERE s.rekey_id = $1 AND s.item_id = items.id),
           revision = $2, updated_at = $3, seq = $4
         WHERE vault_id || '' = $5 AND id IN (SELECT value FROM json_each($6))
           AND EXISTS (SELECT 1 FROM vault_rekey_items s
             WHERE s.rekey_id = $1 AND s.item_id = items.id AND s.revision = items.revision)"
    };
    let (revision, updated_at) = (now_ms(), now());
    let mut rest = items;
    while !rest.is_empty() {
        let n = batch(&rest[..rest.len().min(COPY_ITEMS)], COPY_BYTES);
        let (these, later) = rest.split_at(n);
        rest = later;
        let ids: Vec<&str> = these.iter().map(|(id, _)| id.as_str()).collect();
        let ids = serde_json::to_string(&ids).map_err(anyhow::Error::from)?;
        let copied = sqlx::query(sql)
            .bind(rekey)
            .bind(revision)
            .bind(updated_at)
            .bind(seq)
            .bind(vault)
            .bind(ids)
            .execute(w.conn())
            .await?
            .rows_affected();
        if copied != n as u64 {
            return Err(anyhow::anyhow!("a key replacement copied {copied} of {n} items").into());
        }
    }
    Ok(())
}

/// Compare the stage with the vault: every item needs a copy of its current revision
/// (409 `revision_conflict`), and together they must be what the app says it staged.
/// Copies of items that left the vault don't count.
async fn compare(
    conn: &mut AnyConnection,
    vault: &str,
    rekey: &str,
    check: &str,
) -> ApiResult<Staged> {
    let rows: Vec<(String, i64, Option<String>, Option<i64>)> = sqlx::query_as(
        "SELECT i.id, i.revision, s.digest, s.bytes FROM items i
         LEFT JOIN vault_rekey_items s
           ON s.rekey_id = $1 AND s.item_id = i.id AND s.revision = i.revision
         WHERE i.vault_id = $2",
    )
    .bind(rekey)
    .bind(vault)
    .fetch_all(&mut *conn)
    .await?;
    let mut staged = Vec::with_capacity(rows.len());
    let mut items = Vec::with_capacity(rows.len());
    for (id, revision, digest, bytes) in rows {
        let Some(digest) = digest else {
            return Err(ApiError::revision_conflict(
                "an item changed while the key was being replaced; sync and retry",
            ));
        };
        items.push((id.clone(), bytes.unwrap_or(0)));
        staged.push((id, revision, digest));
    }
    Ok(if check_of(&mut staged) == check {
        Staged::Matches(items)
    } else {
        Staged::Differs
    })
}

// ------------------------------------------------------------------ the end

/// `DELETE /vaults/{id}/rekeys/{rekey}`: give up the caller's own open stage; 200 also
/// when it is gone already.
pub(super) async fn cancel(
    State(state): State<AppState>,
    user: AuthUser,
    Path((vault, rekey)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    if !give_up(&state, &user, &vault, &rekey).await? {
        require(&state, &user.user_id, &vault, Role::Read).await?;
    }
    Ok(Json(json!({ "ok": true })))
}

/// Delete `user`'s open stage with its items; false when there was none.
async fn give_up(state: &AppState, user: &AuthUser, vault: &str, rekey: &str) -> ApiResult<bool> {
    let gone = sqlx::query(
        "DELETE FROM vault_rekeys
         WHERE user_id = $1 AND id = $2 AND vault_id = $3 AND state = 'open'",
    )
    .bind(&user.user_id)
    .bind(rekey)
    .bind(vault)
    .execute(&state.db)
    .await?;
    if gone.rows_affected() == 0 {
        return Ok(false);
    }
    drop_items(state, rekey).await?;
    Ok(true)
}

/// Delete the staged items of `rekey`, which no open stage names any more. Between two
/// transactions it waits as long as the last one took: on a slow disk the others' writes
/// would otherwise queue up behind it, each holding a database connection.
async fn drop_items(state: &AppState, rekey: &str) -> ApiResult<()> {
    let sql = if is_postgres(&state.config.database_url) {
        "DELETE FROM vault_rekey_items WHERE rekey_id = $1
         AND item_id IN (SELECT json_array_elements_text($2::json))"
    } else {
        "DELETE FROM vault_rekey_items WHERE rekey_id = $1
         AND item_id IN (SELECT value FROM json_each($2))"
    };
    loop {
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT item_id, bytes FROM vault_rekey_items WHERE rekey_id = $1 LIMIT $2",
        )
        .bind(rekey)
        .bind(DELETE_ROWS)
        .fetch_all(&state.db)
        .await?;
        if rows.is_empty() {
            return Ok(());
        }
        let ids: Vec<&str> = rows[..batch(&rows, DELETE_BYTES)]
            .iter()
            .map(|(id, _)| id.as_str())
            .collect();
        let started = Instant::now();
        sqlx::query(sql)
            .bind(rekey)
            .bind(serde_json::to_string(&ids).map_err(anyhow::Error::from)?)
            .execute(&state.db)
            .await?;
        tokio::time::sleep(started.elapsed().min(Duration::from_millis(500))).await;
    }
}

/// How many of `rows` (id, bytes) from the first on fit into `max` bytes together; at
/// least one.
fn batch(rows: &[(String, i64)], max: i64) -> usize {
    let mut bytes = 0;
    rows.iter()
        .take_while(|(_, size)| {
            let fits = bytes == 0 || bytes + size <= max;
            bytes += size;
            fits
        })
        .count()
}

/// Housekeeping: stages past their time, then items without an open stage (the rest of
/// a finished, replaced or deleted one, or of a server stopped meanwhile).
pub async fn sweep(state: &AppState) -> ApiResult<()> {
    let t = now();
    let expired: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM vault_rekeys
         WHERE (state = 'open' AND updated_at < $1) OR (state <> 'open' AND updated_at < $2)",
    )
    .bind(t - OPEN_TTL)
    .bind(t - DONE_TTL)
    .fetch_all(&state.db)
    .await?;
    // One at a time, so it never waits for one row while holding another; looked at
    // again, because a part may have come in.
    for id in expired {
        sqlx::query(
            "DELETE FROM vault_rekeys WHERE id = $3
             AND ((state = 'open' AND updated_at < $1) OR (state <> 'open' AND updated_at < $2))",
        )
        .bind(t - OPEN_TTL)
        .bind(t - DONE_TTL)
        .bind(&id)
        .execute(&state.db)
        .await?;
    }
    // Items first: a stage begun between the two reads then shows up in the second.
    let staged: Vec<String> = sqlx::query_scalar("SELECT DISTINCT rekey_id FROM vault_rekey_items")
        .fetch_all(&state.db)
        .await?;
    if staged.is_empty() {
        return Ok(());
    }
    let open: Vec<String> = sqlx::query_scalar("SELECT id FROM vault_rekeys WHERE state = 'open'")
        .fetch_all(&state.db)
        .await?;
    for id in staged.iter().filter(|id| !open.contains(id)) {
        drop_items(state, id).await?;
    }
    Ok(())
}
