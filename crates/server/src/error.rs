use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

pub type ApiResult<T> = Result<T, ApiError>;

tokio::task_local! {
    /// Id of the request being handled (`x-request-id`), set by `main::request_id`.
    pub static REQUEST_ID: String;
}

/// The current request's id, inside a request.
pub fn request_id() -> Option<String> {
    REQUEST_ID.try_with(Clone::clone).ok()
}

/// Machine-readable reasons (`error` in the JSON body) for cases clients act on.
/// Statuses without one use the generic code of the status (`bad_request`,
/// `forbidden`, `conflict`…). Messages stay as they were: older clients compare them.
pub mod code {
    /// 400: a pending step (sign-in, registration, setup, email link) is gone; start again.
    pub const EXPIRED: &str = "expired";
    /// 400: a wrong two-step, setup or email code.
    pub const INVALID_CODE: &str = "invalid_code";
    /// 403: codes from the admin page's authenticator app are paused after too many wrong
    /// ones (`retry_after` seconds); a recovery code works meanwhile.
    pub const TWO_STEP_PAUSED: &str = "two_step_paused";
    /// 401: the session reached its absolute lifetime; sign in again.
    pub const SESSION_EXPIRED: &str = "session_expired";
    /// 403: the account must confirm its email before signing in.
    pub const EMAIL_NOT_VERIFIED: &str = "email_not_verified";
    /// 403: this action needs a fresh master-password confirmation (`x-reauth-token`).
    pub const REAUTH_REQUIRED: &str = "reauth_required";
    /// 403: the account was disabled by the admin.
    pub const ACCOUNT_DISABLED: &str = "account_disabled";
    /// 403: the vault owner's item or storage limit (admin page) would be passed.
    pub const QUOTA_EXCEEDED: &str = "quota_exceeded";
    /// 403: self-registration is closed (or limited to other email domains).
    pub const SIGNUPS_CLOSED: &str = "signups_closed";
    /// 403: the address is invited, but without email the server can only tell the invited
    /// person by the link they got, and the request didn't carry its secret.
    pub const INVITE_LINK_NEEDED: &str = "invite_link_needed";
    /// 409: the request used a vault key that has since been replaced; nothing was written.
    pub const VAULT_KEY_CHANGED: &str = "vault_key_changed";
    /// 409: the caller has no such key replacement under way (`vault/rekey.rs`): never
    /// begun, replaced by a newer one, given up, or its parts aren't what the app sent.
    pub const REKEY_GONE: &str = "rekey_gone";
    /// 409: an item write carried a revision that is no longer the stored one.
    pub const REVISION_CONFLICT: &str = "revision_conflict";
    /// 409: an item with this id already exists with different contents.
    pub const ITEM_EXISTS: &str = "item_exists";
    /// 409: a vault with this id already exists.
    pub const VAULT_EXISTS: &str = "vault_exists";
    /// 409: an account with this email already exists.
    pub const ACCOUNT_EXISTS: &str = "account_exists";
    /// 409: the new email address can't be used: the account gets its two-step codes by
    /// email and the server can't send any now.
    pub const EMAIL_TWO_STEP_NEEDS_MAIL: &str = "email_two_step_needs_mail";
    /// 403: the admin limits addresses to other email domains (and no invitation exists).
    pub const EMAIL_DOMAIN_NOT_ALLOWED: &str = "email_domain_not_allowed";
    /// 409: the account already keeps as many former addresses as it can.
    pub const FORMER_EMAILS_FULL: &str = "former_emails_full";
    /// 404: PIN unlock isn't on for this session (never set, replaced, turned off, or
    /// deleted after too many wrong PINs).
    pub const PIN_OFF: &str = "pin_off";
    /// 409: the user's last own vault can't be deleted.
    pub const LAST_VAULT: &str = "last_vault";
    /// 409: the two-step method is already on.
    pub const ALREADY_ENABLED: &str = "already_enabled";
    /// 403: the server requires two-step login and the account has no method yet
    /// (only setting one up, `GET /account` and signing out still work), or the
    /// request would remove the account's last method.
    pub const TWO_STEP_REQUIRED: &str = "two_step_required";
    /// 400: the server requires a Secret Key; the new account keys don't use one.
    pub const SECRET_KEY_REQUIRED: &str = "secret_key_required";
    /// 400: the new account keys' key derivation is below the server's minimum.
    pub const KDF_TOO_WEAK: &str = "kdf_too_weak";
    /// 401: a Send's password (its verifier) is wrong.
    pub const WRONG_PASSWORD: &str = "wrong_password";
    /// 403: the admin turned Send off.
    pub const SENDS_DISABLED: &str = "sends_disabled";
    /// 413: a request or upload is larger than this server allows.
    pub const TOO_LARGE: &str = "too_large";
    /// 403: the admin turned attachments off, or the server has no folder for them.
    pub const ATTACHMENTS_DISABLED: &str = "attachments_disabled";
    /// 409: an attachment with this id already exists for another item or size.
    pub const ATTACHMENT_EXISTS: &str = "attachment_exists";
    /// 409: the attachment's file was already uploaded (an earlier try landed).
    pub const ALREADY_UPLOADED: &str = "already_uploaded";
    /// 409: another upload of this attachment is running.
    pub const UPLOAD_IN_PROGRESS: &str = "upload_in_progress";
    /// 403: the admin turned emergency access off.
    pub const EMERGENCY_ACCESS_DISABLED: &str = "emergency_access_disabled";
    /// 400: the request comes from an app too old for what this server requires
    /// (confirming an emergency contact without emergency keys).
    pub const UPDATE_REQUIRED: &str = "update_required";
    /// 409: the roster of emergency contacts changed since the app read it
    /// (`PUT /emergency-access/roster` with a stale `seq`).
    pub const ROSTER_CHANGED: &str = "roster_changed";
    /// 409: the emergency vault keys sent don't fit the grantor's personal vaults
    /// (one missing, extra, or no longer personal); `expected` names the vaults to
    /// wrap. Nothing was stored.
    pub const EMERGENCY_VAULTS_CHANGED: &str = "emergency_vaults_changed";
    /// 403: the admin turned signing in with another device's approval off.
    pub const LOGIN_WITH_DEVICE_DISABLED: &str = "login_with_device_disabled";
    /// 409: the admin turned sign-in request push notifications off; no push token is
    /// kept (`/api/config` doesn't list `push` then).
    pub const PUSH_DISABLED: &str = "push_disabled";
    /// 507: the server's disk is down to the admin's free-space reserve
    /// (`min_free_disk_mb`); nothing new is stored until space is freed. Reading,
    /// syncing and deleting still work.
    pub const INSUFFICIENT_STORAGE: &str = "insufficient_storage";
    /// 400: a signature (share, member roster or identity) doesn't verify against the
    /// keys the server has for its signer.
    pub const BAD_SIGNATURE: &str = "bad_signature";
    /// 400: signing (a share or a member roster) needs the caller's signing identity
    /// first (`PUT /account/identity`).
    pub const SIGNING_IDENTITY_REQUIRED: &str = "signing_identity_required";
    /// 409: the account already has another signing identity (it is set once).
    pub const IDENTITY_EXISTS: &str = "identity_exists";
    /// 409: the key pins changed since the app read them (`PUT /account/key-pins`
    /// with a stale `seq`).
    pub const KEY_PINS_CHANGED: &str = "key_pins_changed";
    /// 409: the vault's member roster changed since the app read it (a roster whose
    /// `version` isn't the stored one + 1).
    pub const MEMBER_ROSTER_CHANGED: &str = "member_roster_changed";
    /// 409: the member roster sent doesn't list exactly the vault's members after the
    /// change (user ids, roles, identities) or not its key epoch.
    pub const MEMBERS_CHANGED: &str = "members_changed";
    /// 403: signed sharing: a member roster that doesn't follow the vault's stored one
    /// (signed by someone who may not make the change, or the hierarchy broken: only
    /// the owner changes the owner entry and admins).
    pub const ROSTER_UNAUTHORIZED: &str = "roster_unauthorized";
    /// 503: the database is busy with a long write (SQLite: a large vault getting a new
    /// key); nothing was written, try again in a moment (`Retry-After`).
    pub const BUSY: &str = "busy";
    pub const MANIFEST_CONFLICT: &str = "manifest_conflict";
    pub const MANIFEST_REQUIRED: &str = "manifest_required";
    pub const MANIFEST_NOT_READY: &str = "manifest_not_ready";
}

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),
    #[error("authentication required")]
    Unauthorized,
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("{0}")]
    Forbidden(String),
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    Conflict(String),
    /// 429; the value is the `Retry-After` in seconds.
    #[error("too many requests, try again later")]
    TooManyRequests(u64),
    /// Any status with its own `error` code (see [`code`]).
    #[error("{message}")]
    Coded {
        status: StatusCode,
        code: &'static str,
        message: String,
    },
    /// [`Self::Coded`] with more fields in the body (e.g. `expected`).
    #[error("{message}")]
    CodedWith {
        status: StatusCode,
        code: &'static str,
        message: String,
        fields: serde_json::Map<String, serde_json::Value>,
    },
    /// 503 `busy`: a write got no turn (`pool.rs`), so nothing was written.
    #[error("the server is busy saving a large change; try again in a moment")]
    Busy,
    #[error("internal error")]
    Internal(anyhow::Error),
}

/// `Retry-After` of [`ApiError::Busy`], in seconds.
const BUSY_RETRY_SECS: u64 = 5;

impl ApiError {
    pub fn bad(msg: impl Into<String>) -> Self {
        Self::BadRequest(msg.into())
    }

    pub fn coded(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self::Coded {
            status,
            code,
            message: message.into(),
        }
    }

    /// A coded error whose body also carries `fields` (never `error`, `message` or
    /// `request_id`, which they can't replace).
    pub fn with_fields(
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
        fields: serde_json::Map<String, serde_json::Value>,
    ) -> Self {
        Self::CodedWith {
            status,
            code,
            message: message.into(),
            fields,
        }
    }

    pub fn expired(msg: &str) -> Self {
        Self::coded(StatusCode::BAD_REQUEST, code::EXPIRED, msg)
    }

    pub fn invalid_code(msg: &str) -> Self {
        Self::coded(StatusCode::BAD_REQUEST, code::INVALID_CODE, msg)
    }

    pub fn reauth_required() -> Self {
        Self::coded(
            StatusCode::FORBIDDEN,
            code::REAUTH_REQUIRED,
            "reauth_required",
        )
    }

    pub fn vault_key_changed() -> Self {
        Self::coded(
            StatusCode::CONFLICT,
            code::VAULT_KEY_CHANGED,
            "the vault's key was replaced; sync and try again",
        )
    }

    pub fn quota_exceeded() -> Self {
        Self::coded(
            StatusCode::FORBIDDEN,
            code::QUOTA_EXCEEDED,
            "storage limit reached",
        )
    }

    /// `quota_exceeded` for the admin's attachment storage limit per user.
    pub fn attachment_quota_exceeded() -> Self {
        Self::coded(
            StatusCode::FORBIDDEN,
            code::QUOTA_EXCEEDED,
            "attachment storage limit reached",
        )
    }

    pub fn insufficient_storage() -> Self {
        Self::coded(
            StatusCode::INSUFFICIENT_STORAGE,
            code::INSUFFICIENT_STORAGE,
            "the server is almost out of disk space, so nothing new can be saved right now; deleting still works. Ask the server's admin to free up space",
        )
    }

    /// The manifest sent with a write isn't the next one for its vault (another write
    /// came first, or the vault has none yet): sync, check, compute again, retry.
    pub fn manifest_conflict() -> Self {
        Self::coded(
            StatusCode::CONFLICT,
            code::MANIFEST_CONFLICT,
            "this vault changed on another device; sync and try again",
        )
    }

    /// A write into a vault that has a manifest came without the next one. 400, not
    /// 409: apps from before manifests show the message instead of offering to
    /// overwrite (as with `update_required`); apps that know manifests go by the code.
    pub fn manifest_required() -> Self {
        Self::coded(
            StatusCode::BAD_REQUEST,
            code::MANIFEST_REQUIRED,
            "Update PassAuth to change this vault.",
        )
    }

    pub fn revision_conflict(msg: &str) -> Self {
        Self::coded(StatusCode::CONFLICT, code::REVISION_CONFLICT, msg)
    }

    /// 409 with `code` when `e` is a unique-constraint violation; any other
    /// database error (busy, disconnected…) stays an internal error.
    pub fn conflict_on_unique(e: sqlx::Error, code: &'static str, msg: &str) -> Self {
        if e.as_database_error()
            .is_some_and(|d| d.is_unique_violation())
        {
            Self::coded(StatusCode::CONFLICT, code, msg)
        } else {
            e.into()
        }
    }

    pub fn status(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized | Self::InvalidCredentials => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Coded { status, .. } | Self::CodedWith { status, .. } => *status,
            Self::Busy => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::BadRequest(_) => "bad_request",
            Self::Unauthorized => "unauthorized",
            Self::InvalidCredentials => "invalid_credentials",
            Self::Forbidden(_) => "forbidden",
            Self::NotFound => "not_found",
            Self::Conflict(_) => "conflict",
            Self::TooManyRequests(_) => "rate_limited",
            Self::Coded { code, .. } | Self::CodedWith { code, .. } => code,
            Self::Busy => code::BUSY,
            Self::Internal(_) => "internal",
        }
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        if crate::pool::is_busy(&e) {
            Self::Busy
        } else {
            Self::Internal(e.into())
        }
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        let busy = |c: &(dyn std::error::Error + 'static)| {
            c.downcast_ref().is_some_and(crate::pool::is_busy)
        };
        if e.chain().any(busy) {
            Self::Busy
        } else {
            Self::Internal(e)
        }
    }
}

impl From<passauth_core::Error> for ApiError {
    fn from(e: passauth_core::Error) -> Self {
        Self::BadRequest(e.to_string())
    }
}

/// The JSON error body: `{"error", "message", "request_id"}`.
pub fn body(code: &str, message: &str) -> serde_json::Value {
    let mut body = json!({ "error": code, "message": message });
    if let Some(id) = request_id() {
        body["request_id"] = id.into();
    }
    body
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Self::Internal(e) = &self {
            tracing::error!(error = ?e, request_id = request_id().unwrap_or_default(), "internal error");
        }
        let mut json = body(self.code(), &self.to_string());
        if let Self::CodedWith { fields, .. } = &self
            && let Some(obj) = json.as_object_mut()
        {
            for (k, v) in fields {
                obj.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        let mut resp = (self.status(), Json(json)).into_response();
        let retry_after = match self {
            Self::TooManyRequests(secs) => Some(secs.max(1)),
            Self::Busy => Some(BUSY_RETRY_SECS),
            _ => None,
        };
        if let Some(secs) = retry_after {
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        }
        resp
    }
}
