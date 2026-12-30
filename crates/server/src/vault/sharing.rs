//! Vaults and their members: create, rename (meta), delete, share (an
//! invitation the invitee accepts or declines), remove, and vault key rotation.
//!
//! Sharing a vault with someone who isn't a member yet makes an `invited`
//! membership holding the vault key sealed to them, as before. Until they accept
//! it, they can't read or write the vault and `/sync` doesn't list it: it shows
//! the invitation instead (`invitations`, with the sealed key and the encrypted
//! name, so their app can show the name and the sharer's fingerprint). So nobody
//! can put a vault, and logins in it, into someone's apps without their consent,
//! and apps from before invitations never show a vault that wasn't accepted.

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::AnyConnection;

use super::items::ItemBody;
use super::{
    INVITED, MAX_META, MAX_OLD_META, Need, Role, VaultWrite, at_least, check_id, check_meta,
    check_size, check_vault_key, item_bytes, membership, require,
};
use crate::auth::{AuthUser, NewVault};
use crate::db::{now, now_ms};
use crate::disk::ensure_room;
use crate::email_change::statement_json;
use crate::error::{ApiError, ApiResult, code};
use crate::events::Event;
use crate::mail::Email;
use crate::state::{AppState, Class, normalize_email};
use passauth_core::sharing::PublicIdentity;

/// Create vault `v` with `user_id` as its first member. Its id (chosen by the app)
/// is taken for good in `vault_ids` first: an id any vault ever had, also one
/// deleted since (by its owner or with their account), is a 409 `vault_exists`, so
/// whoever learned a deleted vault's id can't make a vault under it and read the
/// old vault's activity log, history or files. The unique key decides, so two
/// creates at once, or a create racing a deletion, can't both get it. The id must be
/// a UUID in its usual form (lowercase, with hyphens): the same UUID spelled another
/// way would be another vault here, but the same one in a sync cursor. It is refused
/// rather than changed, because the app's encryption is bound to it.
pub async fn insert_vault(
    conn: &mut AnyConnection,
    user_id: &str,
    v: &NewVault,
    role: &str,
    key_kind: &str,
) -> ApiResult<()> {
    check_id(&v.id)?;
    if crate::files::canonical_id(&v.id).as_deref() != Some(v.id.as_str()) {
        return Err(ApiError::bad(
            "a new vault's id must be a lowercase UUID with hyphens",
        ));
    }
    check_meta(&v.meta)?;
    check_vault_key(&v.wrapped_key)?;
    let t = now();
    let taken = |e| ApiError::conflict_on_unique(e, code::VAULT_EXISTS, "vault id already exists");
    sqlx::query("INSERT INTO vault_ids (id, created_at) VALUES ($1, $2)")
        .bind(&v.id)
        .bind(t)
        .execute(&mut *conn)
        .await
        .map_err(taken)?;
    sqlx::query("INSERT INTO vaults (id, meta, created_by, created_at, updated_at) VALUES ($1, $2, $3, $4, $4)")
        .bind(&v.id)
        .bind(&v.meta)
        .bind(user_id)
        .bind(t)
        .execute(&mut *conn)
        .await
        .map_err(taken)?;
    sqlx::query(
        "INSERT INTO vault_members (vault_id, user_id, role, wrapped_key, key_kind, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&v.id)
    .bind(user_id)
    .bind(role)
    .bind(&v.wrapped_key)
    .bind(key_kind)
    .bind(t)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

// ------------------------------------------------------------------ vaults

/// New vaults one user may create per hour: they don't count toward the storage
/// limits, so this bounds how fast someone can fill the disk with them.
pub(crate) const VAULTS_PER_HOUR: u32 = 100;

pub(super) async fn create_vault(
    State(state): State<AppState>,
    user: AuthUser,
    Json(v): Json<NewVault>,
) -> ApiResult<Json<Value>> {
    crate::disk::ensure_room(&state, (v.meta.len() + v.wrapped_key.len()) as u64).await?;
    let mut w = VaultWrite::begin(&state, &user, &[]).await?;
    insert_vault(w.conn(), &user.user_id, &v, "owner", "account").await?;
    // Counted only for a vault that is really made; over the limit, it rolls back.
    state.limiter.limit(
        Class::Target,
        &format!("vault-create:{}", user.user_id),
        VAULTS_PER_HOUR,
        3600,
    )?;
    w.created(&v.id);
    w.log(Event::new("vault.created").vault(&v.id)).await?;
    let revision = w.commit(&state).await?;
    Ok(Json(json!({ "id": v.id, "revision": revision })))
}

#[derive(Deserialize)]
pub(super) struct VaultMeta {
    meta: String,
    /// Epoch of the vault key `meta` is encrypted with.
    key_epoch: Option<i64>,
}

pub(super) async fn update_vault(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    Json(b): Json<VaultMeta>,
) -> ApiResult<Json<Value>> {
    check_meta(&b.meta)?;
    let need = Need::new(&id, Role::Admin, b.key_epoch);
    let mut w = VaultWrite::begin(&state, &user, &[need]).await?;
    let grown = b.meta.len() as i64 - stored_meta_len(w.conn(), &id).await?;
    if grown > 0 {
        crate::disk::ensure_room(&state, grown as u64).await?;
    }
    sqlx::query("UPDATE vaults SET meta = $1 WHERE id = $2")
        .bind(&b.meta)
        .bind(&id)
        .execute(w.conn())
        .await?;
    // Invitations show the (encrypted) name.
    w.tell_invitees(&id);
    w.log(Event::new("vault.renamed").vault(&id)).await?;
    let revision = w.commit(&state).await?;
    Ok(Json(json!({ "revision": revision })))
}

/// Bytes of a vault's encrypted name as stored.
async fn stored_meta_len(conn: &mut AnyConnection, vault: &str) -> ApiResult<i64> {
    Ok(
        sqlx::query_scalar("SELECT CAST(octet_length(meta) AS BIGINT) FROM vaults WHERE id = $1")
            .bind(vault)
            .fetch_one(&mut *conn)
            .await?,
    )
}

pub(super) async fn delete_vault(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let need = Need::new(&id, Role::Owner, None);
    let mut w = VaultWrite::begin(&state, &user, &[need]).await?;
    // Before the members go: they all re-sync and see the vault gone (and the
    // invitees their invitation).
    w.tell_invitees(&id);
    w.bump().await?;
    // Counted only now: `bump` holds the owner's row (PostgreSQL), so of two vaults
    // deleted at once the second waits here and counts without the first.
    let owned: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM vault_members WHERE user_id = $1 AND role = 'owner'",
    )
    .bind(&user.user_id)
    .fetch_one(w.conn())
    .await?;
    if owned <= 1 {
        return Err(ApiError::coded(
            StatusCode::CONFLICT,
            code::LAST_VAULT,
            "you can't delete your last vault",
        ));
    }
    let files = super::attachments::detach_vault(w.conn(), &id).await?;
    crate::emergency::forget_vault_keys(w.conn(), &id).await?;
    for stmt in [
        "DELETE FROM items WHERE vault_id = $1",
        "DELETE FROM item_versions WHERE vault_id = $1",
        "DELETE FROM item_tombstones WHERE vault_id = $1",
        "DELETE FROM vault_rosters WHERE vault_id = $1",
        "DELETE FROM vault_manifest_log WHERE vault_id = $1",
        "DELETE FROM vault_rekeys WHERE vault_id = $1",
        "DELETE FROM vault_members WHERE vault_id = $1",
        "DELETE FROM vaults WHERE id = $1",
    ] {
        sqlx::query(stmt).bind(&id).execute(w.conn()).await?;
    }
    w.log(Event::new("vault.deleted").vault(&id)).await?;
    let revision = w.commit(&state).await?;
    super::attachments::remove_files(&state, &files).await;
    Ok(Json(json!({ "revision": revision })))
}

// ----------------------------------------------------------------- sharing

#[derive(Deserialize)]
pub(super) struct LookupQuery {
    email: String,
}

/// Public key of a verified user, so a vault key can be sealed to them. A former address
/// finds nobody.
/// Clients must show the fingerprint for out-of-band confirmation.
pub(super) async fn lookup_user(
    State(state): State<AppState>,
    user: AuthUser,
    Query(q): Query<LookupQuery>,
) -> ApiResult<Json<Value>> {
    state
        .limiter
        .limit(Class::Target, &format!("lookup:{}", user.user_id), 30, 600)?;
    type Row = (
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let row: Option<Row> = sqlx::query_as(
        "SELECT id, name, public_key, signing_key, identity_signature, x25519_signature, email_statement FROM users
         WHERE email = $1 AND email_verified = 1 AND disabled = 0",
    )
    .bind(normalize_email(&q.email))
    .fetch_optional(&state.db)
    .await?;
    let (id, name, public_key, signing_key, identity_signature, x25519_signature, statement) =
        row.ok_or(ApiError::NotFound)?;
    // `signing_key` / `identity_signature` / `x25519_signature`: null for an account
    // without a signing identity yet (signed sharing).
    Ok(Json(json!({
        "user_id": id,
        "name": name,
        "public_key": public_key,
        "signing_key": signing_key,
        "identity_signature": identity_signature,
        "x25519_signature": x25519_signature,
        "email_statement": statement_json(statement.as_deref()),
    })))
}

#[derive(Serialize, sqlx::FromRow)]
struct MemberRow {
    user_id: String,
    email: String,
    name: String,
    role: String,
    public_key: String,
    /// Signed sharing: the member's signing identity (null without one).
    signing_key: Option<String>,
    identity_signature: Option<String>,
    x25519_signature: Option<String>,
    #[serde(skip)]
    statement: Option<String>,
    /// "My address is now this", signed by that identity (`email_change.rs`), or null.
    #[sqlx(skip)]
    email_statement: Value,
    /// `active`, or `invited` until they accept.
    status: String,
    /// Who shared the vault with them (`null` for members from before invitations).
    invited_by: Option<String>,
    invited_at: Option<i64>,
    /// `account` (the owner's own wrap) or `sealed`.
    key_kind: String,
    #[serde(skip)]
    share_signature: Option<String>,
    #[serde(skip)]
    share_signer_identity: Option<String>,
    #[serde(skip)]
    signer_gone: i64,
    /// Signed sharing: the share signature and its signer (see `signed::share_json`).
    #[sqlx(skip)]
    share: Value,
}

/// Every member, invitations included (`status`): a key replacement must seal
/// the new key to invitees too.
pub(super) async fn list_members(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    require(&state, &user.user_id, &id, Role::Read).await?;
    // One snapshot: the members and the roster they are compared with.
    let mut tx = state.db.snapshot().await?;
    if crate::db::is_postgres(&state.config.database_url) {
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
    }
    let mut members: Vec<MemberRow> = sqlx::query_as(
        "SELECT m.user_id, u.email, u.name, m.role, u.public_key, u.signing_key, u.identity_signature,
                u.x25519_signature, u.email_statement AS statement, m.status, m.invited_by, m.invited_at, m.key_kind, m.share_signature,
                m.share_signer_identity,
                CASE WHEN s.id IS NULL THEN 1 ELSE 0 END AS signer_gone
         FROM vault_members m JOIN users u ON u.id = m.user_id
         LEFT JOIN users s ON s.id = m.share_signer
         WHERE m.vault_id = $1 ORDER BY m.created_at",
    )
    .bind(&id)
    .fetch_all(&mut *tx)
    .await?;
    let (key_epoch, roster, roster_seq): (i64, Option<String>, i64) = sqlx::query_as(
        "SELECT key_epoch, member_roster, member_roster_seq FROM vaults WHERE id = $1",
    )
    .bind(&id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    for m in &mut members {
        m.email_statement = statement_json(m.statement.as_deref());
        m.share = super::signed::share_json(
            m.share_signature.take(),
            m.share_signer_identity.take(),
            m.signer_gone != 0,
        );
    }
    Ok(Json(json!({
        "members": members,
        "key_epoch": key_epoch,
        "member_roster": roster,
        "member_roster_seq": roster_seq,
    })))
}

#[derive(Deserialize)]
pub(super) struct AddMember {
    user_id: String,
    role: String,
    /// Vault key sealed to the member's public key.
    sealed_key: String,
    /// Epoch of the vault key that was sealed.
    key_epoch: Option<i64>,
    /// Signed sharing: the share signature (with `roster`).
    #[serde(default)]
    signature: Option<String>,
    /// Signed sharing: the vault's next member roster, listing this member (with
    /// `signature`).
    #[serde(default)]
    roster: Option<String>,
}

/// New invitations one user may send per hour.
const INVITATIONS_PER_HOUR: u32 = 100;
/// Invitations that may wait for one user: every `/sync` of theirs lists them all.
pub(crate) const INVITATIONS_WAITING: i64 = 50;
/// How many of those one sharer may send, so nobody alone uses them all up and keeps
/// other people's invitations out.
pub(crate) const INVITATIONS_WAITING_PER_SENDER: i64 = 20;
/// Key replacements (`/rotate`, `/members/{user}/remove`) per vault and hour. Each one
/// adds a retired key id to every member's key pins; this bounds how fast an admin can
/// grow them (signed sharing review round 4 L5; the core also caps them).
pub(crate) const KEY_REPLACEMENTS_PER_HOUR: u32 = 30;

/// Share a vault: someone who isn't a member yet gets an invitation (`invited`,
/// shown to them in `/sync` until they accept or decline it, and emailed when
/// email is set up); for an existing member or invitation this changes the role
/// and the sealed key and keeps the status. Answers `{"revision", "status"}`, with
/// `"rotation_pending": true` when the vault had emergency-access wraps: an
/// emergency contact may hold its key, so the sharing app replaces it at once.
pub(super) async fn add_member(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    Json(b): Json<AddMember>,
) -> ApiResult<Json<Value>> {
    let role = Role::parse(&b.role)?;
    // Ownership only comes from creating a vault. Granting it would let anyone
    // plant a vault that other people's apps pick as their default place to save.
    if role == Role::Owner {
        return Err(ApiError::Forbidden(
            "ownership of a vault can't be given to another member".into(),
        ));
    }
    check_id(&b.user_id)?;
    check_vault_key(&b.sealed_key)?;
    if b.signature.is_some() != b.roster.is_some() {
        return Err(ApiError::bad(
            "send the share signature and the member roster together",
        ));
    }
    if let Some(s) = &b.signature {
        super::signed::check_signature(s)?;
        if b.key_epoch.is_none() {
            return Err(ApiError::bad("a signed share needs its key_epoch"));
        }
    }
    let target: Option<String> = sqlx::query_scalar(
        "SELECT email FROM users WHERE id = $1 AND email_verified = 1 AND disabled = 0",
    )
    .bind(&b.user_id)
    .fetch_optional(&state.db)
    .await?;
    let Some(invitee_email) = target else {
        return Err(ApiError::bad("unknown user"));
    };
    let need = Need::new(&id, Role::Admin, b.key_epoch);
    let mut w = VaultWrite::begin(&state, &user, &[need]).await?;
    let mine = w.role(&id);
    if role > mine {
        return Err(ApiError::Forbidden(
            "cannot grant a role above your own".into(),
        ));
    }
    // Only the owner makes admins. In a vault with a member roster its chain says the same
    // (`store_roster`, 403 `roster_unauthorized`).
    if role == Role::Admin
        && mine != Role::Owner
        && super::signed::roster_seq(w.conn(), &id).await? == 0
    {
        return Err(ApiError::Forbidden(
            "only the vault's owner can make someone an admin".into(),
        ));
    }
    let current = membership(w.conn(), &b.user_id, &id).await?;
    if let Some((current, _)) = current
        && (current == Role::Owner || current >= mine)
    {
        return Err(ApiError::Forbidden(
            "you can't change the access of a member at or above your own role".into(),
        ));
    }
    // Signed sharing: the caller signs the share, checked against the stored
    // identities; a vault with a member roster takes signed changes only.
    let key_epoch = w.locked(&id).key_epoch;
    let signer =
        super::signed::signer_for_change(w.conn(), &id, &user.user_id, b.roster.is_some()).await?;
    if let (Some(signer), Some(signature)) = (&signer, &b.signature) {
        super::signed::check_share(
            w.conn(),
            &id,
            &b.user_id,
            &b.role,
            key_epoch,
            &b.sealed_key,
            signer,
            signature,
        )
        .await?;
    }
    let share_signer = signer.as_ref().map(|_| user.user_id.as_str());
    let snapshot = match &signer {
        Some(_) => Some(super::signed::signer_snapshot(w.conn(), &user.user_id).await?),
        None => None,
    };
    if current.is_none_or(|(_, invited)| invited) {
        // Their invitation (new, or its role or key) is in their `/sync`.
        w.tell(&b.user_id);
    }
    w.bump().await?;
    // Again, now that `bump` holds their row (with the other members', in id order):
    // an account deleted since the check above must not leave a membership behind.
    let there: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users WHERE id = $1 AND email_verified = 1 AND disabled = 0",
    )
    .bind(&b.user_id)
    .fetch_one(w.conn())
    .await?;
    if there == 0 {
        return Err(ApiError::bad("unknown user"));
    }
    let invited = match current {
        None => {
            state.limiter.limit(
                Class::Target,
                &format!("invite:{}", user.user_id),
                INVITATIONS_PER_HOUR,
                3600,
            )?;
            check_waiting_invitations(w.conn(), &b.user_id, &user.user_id).await?;
            let t = now();
            sqlx::query(
                "INSERT INTO vault_members (vault_id, user_id, role, wrapped_key, key_kind, created_at, status, invited_by, invited_at, share_signature, share_signer, share_signer_identity)
                 VALUES ($1, $2, $3, $4, 'sealed', $5, 'invited', $6, $5, $7, $8, $9)",
            )
            .bind(&id)
            .bind(&b.user_id)
            .bind(&b.role)
            .bind(&b.sealed_key)
            .bind(t)
            .bind(&user.user_id)
            .bind(&b.signature)
            .bind(share_signer)
            .bind(&snapshot)
            .execute(w.conn())
            .await?;
            w.log(
                Event::new("member.invited")
                    .vault(&id)
                    .target(&b.user_id)
                    .data(json!({ "role": b.role, "signed": signer.is_some() })),
            )
            .await?;
            true
        }
        Some((was, invited)) => {
            sqlx::query(
                "UPDATE vault_members SET role = $1, wrapped_key = $2, key_kind = 'sealed',
                     share_signature = $3, share_signer = $4, share_signer_identity = $5
                 WHERE vault_id = $6 AND user_id = $7",
            )
            .bind(&b.role)
            .bind(&b.sealed_key)
            .bind(&b.signature)
            .bind(share_signer)
            .bind(&snapshot)
            .bind(&id)
            .bind(&b.user_id)
            .execute(w.conn())
            .await?;
            let status = if invited { "invited" } else { "active" };
            let event = if was == role {
                Event::new("member.key_updated").data(json!({ "role": b.role, "status": status }))
            } else {
                Event::new("member.role_changed")
                    .data(json!({ "role": b.role, "from": role_name(was), "status": status }))
            };
            w.log(event.vault(&id).target(&b.user_id)).await?;
            invited
        }
    };
    // Shared now (or still): no emergency contact gets this vault's key from here on.
    // A contact may already hold it (an approved access, or a compromised server
    // handing the key out early), and the other members never chose to trust them:
    // the vault is marked for a new key, which the owner's apps make.
    let rekey = crate::emergency::forget_vault_keys(w.conn(), &id).await? > 0;
    if rekey {
        sqlx::query("UPDATE vaults SET rotation_pending = 1 WHERE id = $1")
            .bind(&id)
            .execute(w.conn())
            .await?;
    }
    let roster_seq = match (&signer, &b.roster) {
        (Some(signer), Some(roster)) => {
            Some(super::signed::store_roster(w.conn(), &id, roster, signer, key_epoch).await?)
        }
        _ => None,
    };
    let revision = w.commit(&state).await?;
    if current.is_none()
        && let Err(e) = send_invitation(&state, &user, invitee_email).await
    {
        tracing::warn!(error = %e, "emailing a vault invitation failed");
    }
    let status = if invited { "invited" } else { "active" };
    let mut answer = json!({ "revision": revision, "status": status });
    if rekey {
        // The sharing app replaces the key now, sealing the new one to everyone.
        answer["rotation_pending"] = true.into();
    }
    if let Some(seq) = roster_seq {
        answer["member_roster_seq"] = seq.into();
    }
    Ok(Json(answer))
}

/// 409 when `invitee` can't take another invitation from `sharer`: too many wait for
/// their answer already. Inside the write, after the invitee's row was locked.
async fn check_waiting_invitations(
    conn: &mut AnyConnection,
    invitee: &str,
    sharer: &str,
) -> ApiResult<()> {
    let (all, mine): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), CAST(COALESCE(SUM(CASE WHEN invited_by = $2 THEN 1 ELSE 0 END), 0) AS BIGINT)
         FROM vault_members WHERE user_id = $1 AND status = 'invited'",
    )
    .bind(invitee)
    .bind(sharer)
    .fetch_one(&mut *conn)
    .await?;
    if all >= INVITATIONS_WAITING || mine >= INVITATIONS_WAITING_PER_SENDER {
        return Err(ApiError::Conflict(
            "this person has too many invitations waiting; ask them to accept or decline some first"
                .into(),
        ));
    }
    Ok(())
}

/// Remove memberships whose account no longer exists (the sweeper): an invitation
/// that crossed the deletion of its account could leave one on servers up to 0.22.
/// Nobody sees it, but every key replacement of the vault would need a key for it.
/// The vaults are marked for a new key, as when a member leaves. Returns how many went.
pub async fn drop_ghost_members(state: &AppState) -> ApiResult<u64> {
    let vaults: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT m.vault_id FROM vault_members m
         WHERE m.role <> 'owner' AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = m.user_id)
         ORDER BY m.vault_id",
    )
    .fetch_all(&state.db)
    .await?;
    let mut dropped = 0;
    for vault in vaults {
        let mut w = match VaultWrite::system(state, &vault).await {
            Ok(w) => w,
            Err(ApiError::NotFound) => continue,
            Err(e) => return Err(e),
        };
        let gone: Vec<(String, String)> = sqlx::query_as(
            "DELETE FROM vault_members WHERE vault_id = $1 AND role <> 'owner'
             AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id = vault_members.user_id)
             RETURNING user_id, status",
        )
        .bind(&vault)
        .fetch_all(w.conn())
        .await?;
        if gone.is_empty() {
            continue;
        }
        sqlx::query("UPDATE vaults SET rotation_pending = 1 WHERE id = $1")
            .bind(&vault)
            .execute(w.conn())
            .await?;
        for (user, status) in &gone {
            w.log(
                Event::new("member.removed")
                    .vault(&vault)
                    .target(user)
                    .data(json!({ "status": status, "rotated": false })),
            )
            .await?;
        }
        w.commit(state).await?;
        dropped += gone.len() as u64;
    }
    if dropped > 0 {
        tracing::info!(
            members = dropped,
            "removed vault memberships of deleted accounts"
        );
    }
    Ok(dropped)
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Read => "read",
        Role::Write => "write",
        Role::Admin => "admin",
        Role::Owner => "owner",
    }
}

/// "You've been invited to a shared vault", naming the sharer. The vault's name
/// is encrypted, so the email can't say it; the invitee sees it in PassAuth.
async fn send_invitation(state: &AppState, by: &AuthUser, to: String) -> ApiResult<()> {
    if !state.mailer.enabled() {
        return Ok(());
    }
    let name: String = sqlx::query_scalar("SELECT name FROM users WHERE id = $1")
        .bind(&by.user_id)
        .fetch_one(&state.db)
        .await?;
    state
        .mailer
        .send_later(to, invitation_email(&state.config.domain, &name, &by.email));
    Ok(())
}

/// The invitation email: names the sharer and links to the web vault's
/// "Vaults & sharing" page, where invitations are accepted or declined.
pub(crate) fn invitation_email(domain: &str, name: &str, email: &str) -> Email {
    let sharer = crate::auth::person(name, email);
    Email {
        subject: "You've been invited to a shared vault".into(),
        heading: "You've been invited to a shared vault".into(),
        body: format!(
            "{sharer} invited you to a shared vault on your PassAuth server. Open PassAuth to see the invitation, then accept or decline it. Nothing from the vault appears in your apps until you accept.\nBefore accepting, check with {sharer} in person or by phone that the fingerprint PassAuth shows for them matches theirs."
        ),
        action: Some((
            "See the invitation".into(),
            format!("{domain}/settings/vaults"),
        )),
        code: None,
    }
}

/// `POST /vaults/{id}/invitation/accept`: the invitation becomes membership. The
/// vault's members (now including the caller) get a new revision, so the vault
/// arrives with the next sync. Accepting again is harmless. Answers
/// `{"revision", "vault_seq", "status": "active"}`.
pub(super) async fn accept_invitation(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (mut w, invited) = VaultWrite::invitation(&state, &user, &id).await?;
    let seq = w.seq(&id);
    if !invited {
        // Already a member (an earlier try landed): nothing to write.
        drop(w);
        let revision: i64 = sqlx::query_scalar("SELECT revision FROM users WHERE id = $1")
            .bind(&user.user_id)
            .fetch_one(&state.db)
            .await?;
        return Ok(Json(
            json!({ "revision": revision, "vault_seq": seq - 1, "status": "active" }),
        ));
    }
    sqlx::query(
        "UPDATE vault_members SET status = 'active' WHERE vault_id = $1 AND user_id = $2 AND status = $3",
    )
    .bind(&id)
    .bind(&user.user_id)
    .bind(INVITED)
    .execute(w.conn())
    .await?;
    w.log(Event::new("member.accepted").vault(&id)).await?;
    let revision = w.commit(&state).await?;
    Ok(Json(
        json!({ "revision": revision, "vault_seq": seq, "status": "active" }),
    ))
}

/// `DELETE /vaults/{id}/invitation`: decline. The invitation goes away (404 when
/// there is none, also once accepted: leave the vault instead). The vault is
/// marked for a key replacement like after someone leaves: the invitation
/// handed out the vault key (sealed to the invitee, whose app opens it to show
/// the vault's name), and a non-member who knows the key shouldn't be able to
/// read what is saved there later, should they ever get the ciphertext.
pub(super) async fn decline_invitation(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let (mut w, invited) = VaultWrite::invitation(&state, &user, &id).await?;
    if !invited {
        return Err(ApiError::NotFound);
    }
    w.tell(&user.user_id);
    w.bump().await?;
    sqlx::query("DELETE FROM vault_members WHERE vault_id = $1 AND user_id = $2")
        .bind(&id)
        .bind(&user.user_id)
        .execute(w.conn())
        .await?;
    sqlx::query("UPDATE vaults SET rotation_pending = 1 WHERE id = $1")
        .bind(&id)
        .execute(w.conn())
        .await?;
    w.log(Event::new("member.declined").vault(&id)).await?;
    let revision = w.commit(&state).await?;
    Ok(Json(json!({ "revision": revision })))
}

/// Leave a vault, cancel an invitation, or remove a member without replacing the key
/// (older clients, and the web vault's explicit second step when the vault is too
/// large to be sent in one request).
pub(super) async fn remove_member(
    State(state): State<AppState>,
    user: AuthUser,
    Path((id, member)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let need = Need::new(&id, Role::Read, None);
    let mut w = VaultWrite::begin(&state, &user, &[need]).await?;
    let mine = w.role(&id);
    let (target, invited) = membership(w.conn(), &member, &id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if target == Role::Owner {
        return Err(ApiError::Forbidden("the owner cannot be removed".into()));
    }
    if member != user.user_id {
        at_least(mine, Role::Admin)?;
        if target >= mine {
            return Err(ApiError::Forbidden(
                "you can't remove a member at or above your own role".into(),
            ));
        }
    }
    if invited {
        w.tell(&member);
    }
    w.bump().await?;
    sqlx::query("DELETE FROM vault_members WHERE vault_id = $1 AND user_id = $2")
        .bind(&id)
        .bind(&member)
        .execute(w.conn())
        .await?;
    // The removed member still knows the old key (an invitee's app opened it to
    // show the vault's name). Recorded on the vault, so any admin's client
    // finishes the rotation even if this one never does (a member leaving can't
    // rotate: they lose access). Prefer `.../remove`, which does both.
    sqlx::query("UPDATE vaults SET rotation_pending = 1 WHERE id = $1")
        .bind(&id)
        .execute(w.conn())
        .await?;
    let event = if member == user.user_id {
        Event::new("member.left")
    } else {
        Event::new("member.removed")
            .target(&member)
            .data(json!({ "status": if invited { "invited" } else { "active" }, "rotated": false }))
    };
    w.log(event.vault(&id)).await?;
    let revision = w.commit(&state).await?;
    Ok(Json(json!({ "revision": revision })))
}

#[derive(Deserialize)]
pub(super) struct RotateKey {
    user_id: String,
    wrapped_key: String,
    key_kind: String,
    /// Signed sharing: the share signature of a sealed key (with the body's `roster`),
    /// over the new key epoch.
    #[serde(default)]
    signature: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct Rotate {
    keys: Vec<RotateKey>,
    items: Vec<ItemBody>,
    /// Vault name etc. re-encrypted under the new key, stored in the same
    /// transaction (older clients send it with a separate PUT afterwards).
    #[serde(default)]
    meta: Option<String>,
    /// The epoch of the key being replaced: a rotation that raced another one
    /// gets 409 `vault_key_changed`.
    key_epoch: Option<i64>,
    /// Signed sharing: the vault's next member roster at the new key epoch, listing
    /// the members who remain; every sealed key then carries its `signature`.
    #[serde(default)]
    roster: Option<String>,
    /// A vault with a manifest: its next one, computed afresh over the re-encrypted
    /// items with the new key (the manifest's keys come from the vault key) and
    /// sealed for the new key epoch.
    #[serde(default)]
    manifests: Vec<super::ManifestIn>,
}

/// What every key replacement carries besides the items: moved out of a [`Rotate`], or
/// out of the commit of a replacement whose items were uploaded before (`rekey.rs`).
pub(super) struct RotationHead {
    pub keys: Vec<RotateKey>,
    pub meta: Option<String>,
    pub roster: Option<String>,
    pub manifests: Vec<super::ManifestIn>,
}

impl Rotate {
    fn split(self) -> (RotationHead, Vec<ItemBody>) {
        let head = RotationHead {
            keys: self.keys,
            meta: self.meta,
            roster: self.roster,
            manifests: self.manifests,
        };
        (head, self.items)
    }
}

/// Replace the vault key for every member and re-encrypted items atomically.
///
/// Everything is checked inside the transaction after locking the vault, so a
/// member or item added meanwhile makes the rotation fail instead of being
/// left on the old key.
pub(super) async fn rotate_vault(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    Json(b): Json<Rotate>,
) -> ApiResult<Json<Value>> {
    let key_epoch = b.key_epoch;
    let (head, items) = b.split();
    check_rotation(&head, &items, &id, &user.user_id)?;
    let need = Need::new(&id, Role::Admin, key_epoch);
    let mut w = VaultWrite::begin(&state, &user, &[need]).await?;
    // Invitations carry the sealed key and the encrypted name: both change.
    w.tell_invitees(&id);
    let seq = w.seq(&id);
    let (key_epoch, roster_seq) = apply_rotation(&state, &mut w, &id, &head, &items, seq).await?;
    // Counted only once every check passed (review round 5 L), before the commit: a
    // refused request costs nothing, an over-limit one rolls back.
    limit_key_replacements(&state, &id)?;
    let manifest = (w.manifest_seq(&id), w.manifest_link(&id));
    let revision = w.commit(&state).await?;
    Ok(Json(rotated(
        revision, key_epoch, seq, roster_seq, manifest,
    )))
}

/// Remove a member and replace the vault key in one transaction, so a removal
/// never happens without its rotation. The body is a [`Rotate`] for the members
/// who remain.
pub(super) async fn remove_member_and_rotate(
    State(state): State<AppState>,
    user: AuthUser,
    Path((id, member)): Path<(String, String)>,
    Json(b): Json<Rotate>,
) -> ApiResult<Json<Value>> {
    not_oneself(&member, &user.user_id)?;
    let key_epoch = b.key_epoch;
    let (head, items) = b.split();
    check_rotation(&head, &items, &id, &user.user_id)?;
    let need = Need::new(&id, Role::Admin, key_epoch);
    let mut w = VaultWrite::begin(&state, &user, &[need]).await?;
    let removal = check_removal(&mut w, &id, &member).await?;
    // The other invitations carry the vault key and name, which both change.
    w.tell_invitees(&id);
    w.bump().await?;
    remove_membership(&mut w, &id, &member, removal).await?;
    let seq = w.seq(&id);
    let (key_epoch, roster_seq) = apply_rotation(&state, &mut w, &id, &head, &items, seq).await?;
    limit_key_replacements(&state, &id)?;
    let manifest = (w.manifest_seq(&id), w.manifest_link(&id));
    let revision = w.commit(&state).await?;
    Ok(Json(rotated(
        revision, key_epoch, seq, roster_seq, manifest,
    )))
}

/// Leaving a vault never replaces its key: who leaves can't make the new one.
pub(super) fn not_oneself(member: &str, me: &str) -> ApiResult<()> {
    if member == me {
        return Err(ApiError::bad(
            "to leave a vault, remove yourself; an admin replaces the key",
        ));
    }
    Ok(())
}

/// A member who may be removed with a key replacement ([`check_removal`]).
pub(super) struct Removal {
    invited: bool,
}

/// Whether the caller of `w` may remove `member` from vault `id` (never the owner, nor
/// anyone at or above their own role); someone only invited is told. Before the write's
/// [`VaultWrite::bump`]; [`remove_membership`] follows after it.
pub(super) async fn check_removal(
    w: &mut VaultWrite,
    id: &str,
    member: &str,
) -> ApiResult<Removal> {
    let mine = w.role(id);
    let (target, invited) = membership(w.conn(), member, id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if target == Role::Owner {
        return Err(ApiError::Forbidden("the owner cannot be removed".into()));
    }
    if target >= mine {
        return Err(ApiError::Forbidden(
            "you can't remove a member at or above your own role".into(),
        ));
    }
    if invited {
        w.tell(member);
    }
    Ok(Removal { invited })
}

/// The removal itself, in the write that also replaces the key.
pub(super) async fn remove_membership(
    w: &mut VaultWrite,
    id: &str,
    member: &str,
    Removal { invited }: Removal,
) -> ApiResult<()> {
    sqlx::query("DELETE FROM vault_members WHERE vault_id = $1 AND user_id = $2")
        .bind(id)
        .bind(member)
        .execute(w.conn())
        .await?;
    w.log(
        Event::new("member.removed")
            .vault(id)
            .target(member)
            .data(json!({ "status": if invited { "invited" } else { "active" }, "rotated": true })),
    )
    .await
}

/// Count a key replacement of vault `id` ([`KEY_REPLACEMENTS_PER_HOUR`]). Called only
/// after the replacement was applied inside its transaction (the caller's admin role and
/// every check of the body passed: review round 5 L, so a member's refused requests can't
/// use up the vault's budget), before the commit: over the limit, the error rolls the
/// replacement back. The key names a vault the request has proven exists (a
/// [`Class::Target`] key).
pub(super) fn limit_key_replacements(state: &AppState, id: &str) -> ApiResult<()> {
    state.limiter.limit(
        Class::Target,
        &format!("key-replacement:{id}"),
        KEY_REPLACEMENTS_PER_HOUR,
        3600,
    )
}

/// A rotation's answer: `{"revision", "key_epoch", "vault_seq", "manifest_seq",
/// "manifest_link"}` (the vault's manifest after it: version and link, 0 and null
/// without one), plus `"member_roster_seq"` when a roster was stored.
fn rotated(
    revision: i64,
    key_epoch: i64,
    seq: i64,
    roster_seq: Option<i64>,
    (manifest_seq, manifest_link): (i64, Option<String>),
) -> Value {
    let mut answer = json!({
        "revision": revision,
        "key_epoch": key_epoch,
        "vault_seq": seq,
        "manifest_seq": manifest_seq,
        "manifest_link": manifest_link,
    });
    if let Some(r) = roster_seq {
        answer["member_roster_seq"] = r.into();
    }
    answer
}

/// Shape checks of a rotation body that need no database.
fn check_rotation(b: &RotationHead, items: &[ItemBody], id: &str, me: &str) -> ApiResult<()> {
    check_keys(b, me)?;
    let mut ids = HashSet::new();
    for i in items {
        i.check_rotated()?;
        if i.vault_id != id || !ids.insert(i.id.as_str()) {
            return Err(ApiError::bad(
                "every item in the vault must be re-encrypted exactly once",
            ));
        }
        // Apps that sign also send each item's revision, so an edit made meanwhile is
        // a 409 `revision_conflict`, never overwritten by the re-encrypted copy.
        if b.roster.is_some() && i.revision.is_none() {
            return Err(ApiError::bad(
                "a signed key replacement sends every item's revision",
            ));
        }
    }
    check_name_and_manifests(b)
}

/// [`check_rotation`] without items.
pub(super) fn check_head(b: &RotationHead, me: &str) -> ApiResult<()> {
    check_keys(b, me)?;
    check_name_and_manifests(b)
}

fn check_keys(b: &RotationHead, me: &str) -> ApiResult<()> {
    for k in &b.keys {
        check_vault_key(&k.wrapped_key)?;
        if let Some(s) = &k.signature {
            if b.roster.is_none() || k.key_kind != "sealed" {
                return Err(ApiError::bad(
                    "share signatures go on sealed keys, with the member roster",
                ));
            }
            super::signed::check_signature(s)?;
        } else if b.roster.is_some() && k.key_kind == "sealed" {
            return Err(ApiError::bad(
                "with a member roster, every sealed key needs its signature",
            ));
        }
        match k.key_kind.as_str() {
            // Only the member themselves can wrap a key with their account key.
            "account" if k.user_id == me => {}
            "sealed" => {}
            _ => {
                return Err(ApiError::bad(
                    "key_kind must be account (your own) or sealed",
                ));
            }
        }
    }
    Ok(())
}

fn check_name_and_manifests(b: &RotationHead) -> ApiResult<()> {
    if let Some(meta) = &b.meta {
        // The usual limit is checked against the stored name (`write_name`).
        check_size(meta, MAX_OLD_META)?;
    }
    super::ManifestIn::check_all(&b.manifests)?;
    Ok(())
}

/// Write a rotation inside a write that has locked the vault and checked the
/// caller's role: new keys for exactly the current members (invitees included:
/// they need the new key sealed to them), every item re-encrypted once (stamped
/// with the write's sequence number `seq`), the pending-rotation mark cleared and
/// the key epoch raised. Earlier item versions are deleted: they are encrypted
/// with the old key, which the new one is meant to replace; so are the vault's
/// emergency-access wraps (the owner's apps wrap the new key). Attachments stay as
/// they are: each file has its own key, kept inside its (re-encrypted) item.
/// Signed sharing: the share signatures are checked against the new epoch and the
/// roster (listing the members after the change, at the new epoch) is stored; a
/// vault with a roster takes signed rotations only. Returns the new epoch and the
/// roster's version. The caller tells the invitees (their invitation's key and name
/// change).
async fn apply_rotation(
    state: &AppState,
    w: &mut VaultWrite,
    id: &str,
    b: &RotationHead,
    items: &[ItemBody],
    seq: i64,
) -> ApiResult<(i64, Option<i64>)> {
    let caller = w.me.as_ref().expect("a caller's rotation").user_id.clone();
    let signer =
        super::signed::signer_for_change(w.conn(), id, &caller, b.roster.is_some()).await?;
    let new_epoch = w.locked(id).key_epoch + 1;
    let members = exact_members(w.conn(), id, b).await?;
    let held = super::rekey::Held::of(w.conn(), id).await?;
    if items.len() as i64 != held.items {
        return Err(ApiError::bad(
            "every item in the vault must be re-encrypted exactly once",
        ));
    }
    let bytes = items_bytes(items);
    if bytes > held.max_bytes() {
        return Err(super::rekey::much_larger());
    }
    let new_data = held.new_data(w.conn(), id, bytes).await?;
    if new_data > 0 {
        // Only for what is new: the disk's reserve must never keep a member in, or a vault on
        // a key that someone who left knows.
        ensure_room(state, new_data as u64).await?;
    }
    w.charge(id, 0, new_data);
    write_keys(w.conn(), id, b, &members, signer.as_ref(), new_epoch).await?;
    write_items(w.conn(), id, items, seq).await?;
    if let Some(meta) = &b.meta {
        write_name(w.conn(), id, meta).await?;
    }
    let key_epoch = finish_rotation(w.conn(), id).await?;
    w.manifests(&b.manifests, &[id]).await?;
    let roster_seq = match (&signer, &b.roster) {
        (Some(signer), Some(roster)) => {
            Some(super::signed::store_roster(w.conn(), id, roster, signer, key_epoch).await?)
        }
        _ => None,
    };
    log_rotation(w, id, key_epoch, signer.is_some()).await?;
    Ok((key_epoch, roster_seq))
}

pub(super) async fn log_rotation(
    w: &mut VaultWrite,
    id: &str,
    key_epoch: i64,
    signed: bool,
) -> ApiResult<()> {
    w.log(
        Event::new("vault.key_rotated")
            .vault(id)
            .data(json!({ "key_epoch": key_epoch, "signed": signed })),
    )
    .await
}

/// The members of vault `id` with their roles (invitees too), when `b` has a new key for
/// exactly them.
pub(super) async fn exact_members(
    conn: &mut AnyConnection,
    id: &str,
    b: &RotationHead,
) -> ApiResult<Vec<(String, String)>> {
    let members: Vec<(String, String)> =
        sqlx::query_as("SELECT user_id, role FROM vault_members WHERE vault_id = $1")
            .bind(id)
            .fetch_all(&mut *conn)
            .await?;
    let mut given: Vec<&str> = b.keys.iter().map(|k| k.user_id.as_str()).collect();
    given.sort_unstable();
    let mut expected: Vec<&str> = members.iter().map(|(u, _)| u.as_str()).collect();
    expected.sort_unstable();
    if given != expected {
        return Err(ApiError::bad(
            "a new key is required for exactly the current members",
        ));
    }
    Ok(members)
}

/// Every member's new wrapped key, with its share signature checked at `new_epoch`.
pub(super) async fn write_keys(
    conn: &mut AnyConnection,
    id: &str,
    b: &RotationHead,
    members: &[(String, String)],
    signer: Option<&PublicIdentity>,
    new_epoch: i64,
) -> ApiResult<()> {
    let snapshot = match signer {
        Some(s) => Some(super::signed::signer_snapshot(&mut *conn, &s.user_id).await?),
        None => None,
    };
    for k in &b.keys {
        if let (Some(signer), Some(signature)) = (signer, &k.signature) {
            let role = &members
                .iter()
                .find(|(u, _)| *u == k.user_id)
                .expect("checked above")
                .1;
            super::signed::check_share(
                &mut *conn,
                id,
                &k.user_id,
                role,
                new_epoch,
                &k.wrapped_key,
                signer,
                signature,
            )
            .await?;
        }
        let signed = signer.is_some() && k.signature.is_some();
        sqlx::query(
            "UPDATE vault_members SET wrapped_key = $1, key_kind = $2, share_signature = $3, share_signer = $4,
                 share_signer_identity = $5
             WHERE vault_id = $6 AND user_id = $7",
        )
        .bind(&k.wrapped_key)
        .bind(&k.key_kind)
        .bind(k.signature.as_deref().filter(|_| signed))
        .bind(signer.map(|s| s.user_id.as_str()).filter(|_| signed))
        .bind(snapshot.as_deref().filter(|_| signed))
        .bind(id)
        .bind(&k.user_id)
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

fn items_bytes(items: &[ItemBody]) -> i64 {
    items.iter().map(|i| item_bytes(&i.key, &i.data)).sum()
}

/// The re-encrypted items of a one-request rotation, each from the revision it names.
async fn write_items(
    conn: &mut AnyConnection,
    id: &str,
    items: &[ItemBody],
    seq: i64,
) -> ApiResult<()> {
    let rev = now_ms();
    for i in items {
        let done = match i.revision {
            Some(r) => sqlx::query("UPDATE items SET item_key = $1, data = $2, revision = $3, updated_at = $4, seq = $5 WHERE id = $6 AND vault_id = $7 AND revision = $8")
                .bind(&i.key)
                .bind(&i.data)
                .bind(rev)
                .bind(now())
                .bind(seq)
                .bind(&i.id)
                .bind(id)
                .bind(r)
                .execute(&mut *conn)
                .await?,
            None => sqlx::query("UPDATE items SET item_key = $1, data = $2, revision = $3, updated_at = $4, seq = $5 WHERE id = $6 AND vault_id = $7")
                .bind(&i.key)
                .bind(&i.data)
                .bind(rev)
                .bind(now())
                .bind(seq)
                .bind(&i.id)
                .bind(id)
                .execute(&mut *conn)
                .await?,
        };
        if done.rows_affected() != 1 {
            return Err(match i.revision {
                Some(_) => ApiError::revision_conflict(
                    "an item changed while the key was being replaced; sync and retry",
                ),
                None => ApiError::bad("unknown item in rotation"),
            });
        }
    }
    Ok(())
}

/// The vault's name encrypted with the new key.
pub(super) async fn write_name(conn: &mut AnyConnection, id: &str, meta: &str) -> ApiResult<()> {
    // A name stored before the limit may stay as large as it is: a vault must
    // always be able to get a new key.
    if meta.len() > MAX_META {
        let stored = stored_meta_len(&mut *conn, id).await? as usize;
        if stored <= MAX_META || meta.len() > stored + 1024 {
            return Err(ApiError::bad("encrypted value missing or too large"));
        }
    }
    sqlx::query("UPDATE vaults SET meta = $1 WHERE id = $2")
        .bind(meta)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The rest of a rotation once everything is written: what is still encrypted with the
/// old key goes, the mark for a new key is cleared and the epoch raised. Returns the
/// new epoch.
pub(super) async fn finish_rotation(conn: &mut AnyConnection, id: &str) -> ApiResult<i64> {
    sqlx::query("DELETE FROM item_versions WHERE vault_id = $1")
        .bind(id)
        .execute(&mut *conn)
        .await?;
    // Emergency contacts' wraps hold the old key; the owner's apps wrap the new one.
    crate::emergency::forget_vault_keys(conn, id).await?;
    Ok(sqlx::query_scalar(
        "UPDATE vaults SET rotation_pending = 0, key_epoch = key_epoch + 1 WHERE id = $1 RETURNING key_epoch",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await?)
}
