//! Invitations: without email the link's secret is what shows who was invited, with email
//! the confirmation of the address does. Looked at again when the account is made, and the
//! same for an account that changes its address to an invited one.

use super::admin_email::email_on;
use super::email_change::{ADMIN, PW, confirm, is, start};
use super::signing::user;
use super::*;
use crate::auth::verification_email;

const LINK_NEEDED: &str = "invite_link_needed";
const FORBIDDEN: StatusCode = StatusCode::FORBIDDEN;

/// Invite `email`; the secret in its link.
async fn invite(app: &Router, email: &str) -> String {
    let body = json!({ "email": email });
    let v = ok(app, Method::POST, "/api/admin/invites", ADMIN, body).await;
    let link = v["link"].as_str().unwrap();
    let (address, token) = link.split_once("#invite=").expect("a secret in the link");
    assert!(address.contains("/register?email="), "{link}");
    assert_eq!(token.len(), 43, "256 random bits");
    token.to_owned()
}

/// Email that works, and new accounts that have to confirm their address with it.
async fn confirmed_addresses(app: &Router, state: &AppState, port: u16) {
    email_on(state, port);
    let body = json!({ "signups_verify": true });
    ok(app, Method::PUT, "/api/admin/settings", ADMIN, body).await;
}

/// An invitation from a server before the secrets.
async fn old_invite(state: &AppState, email: &str) {
    sqlx::query("INSERT INTO invites (email, created_at, expires_at) VALUES ($1, 1, 9999999999)")
        .bind(email)
        .execute(&state.db)
        .await
        .unwrap();
}

fn sign_ups(state: &AppState, allowed: bool, domains: &[&str]) {
    *state.signups.write().unwrap() = crate::config::SignupPolicy {
        allowed,
        domains: domains.iter().map(|d| (*d).to_owned()).collect(),
    };
}

pub(super) async fn init(app: &Router, email: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut body = json!({ "email": email });
    if let Some(t) = token {
        body["invite_token"] = t.into();
    }
    call(app, Method::POST, "/api/auth/register/init", None, body).await
}

/// The rest of a registration begun with [`init`].
pub(super) async fn complete(app: &Router, (s, init): (StatusCode, Value)) -> (StatusCode, Value) {
    assert_eq!(s, StatusCode::OK, "{init}");
    let account_id = init["account_id"].as_str().unwrap();
    let acct = AccountBundle::create_with_kdf(account_id, PW, false, fast_kdf()).unwrap();
    let begun = opaque::register_start(&acct.master.login).unwrap();
    let body = json!({ "registration_id": init["registration_id"], "message": begun.message });
    let (_, resp) = call(app, Method::POST, "/api/auth/register/start", None, body).await;
    let message = resp["message"].as_str().unwrap();
    let upload = opaque::register_finish(&begun.state, &acct.master.login, message).unwrap();
    let vault_id = uuid::Uuid::new_v4().to_string();
    let (_, wrapped) = acct.unlocked.new_vault_key(&vault_id).unwrap();
    let body = json!({
        "registration_id": init["registration_id"], "upload": upload, "bundle": acct.bundle,
        "vault": { "id": vault_id, "meta": "bmFtZQ", "wrapped_key": wrapped },
    });
    call(app, Method::POST, "/api/auth/register/finish", None, body).await
}

async fn users(state: &AppState) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&state.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn without_email_an_invitation_needs_its_link() {
    let (app, state) = app_with_state().await;
    sign_ups(&state, false, &[]);
    let first = invite(&app, "New@example.com").await;
    // Invited again: only the newest link works.
    let token = invite(&app, "new@example.com").await;
    assert_ne!(first, token);
    for wrong in [None, Some(""), Some("guess"), Some(first.as_str())] {
        is(
            &init(&app, "new@example.com", wrong).await,
            FORBIDDEN,
            LINK_NEEDED,
        );
    }
    // The secret is for its own address only.
    is(
        &init(&app, "other@example.com", Some(&token)).await,
        FORBIDDEN,
        "signups_closed",
    );
    let begun = init(&app, "New@Example.com", Some(&token)).await;
    let (s, v) = complete(&app, begun).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Used up.
    let left = ok(&app, Method::GET, "/api/admin/invites", ADMIN, json!(null)).await;
    assert_eq!(left["invites"], json!([]));
}

/// The server keeps a hash only, so the list can't give the whole link again; it says so.
#[tokio::test]
async fn the_list_says_whether_its_link_is_enough() {
    let (app, state) = app_with_state().await;
    let token = invite(&app, "new@example.com").await;
    old_invite(&state, "old@example.com").await;
    let list = async || {
        let v = ok(&app, Method::GET, "/api/admin/invites", ADMIN, json!(null)).await;
        assert!(!v.to_string().contains(&token), "{v}");
        let rows = v["invites"].as_array().unwrap().clone();
        let of = |email: &str| rows.iter().find(|r| r["email"] == email).unwrap().clone();
        (of("new@example.com"), of("old@example.com"))
    };
    let (new, old) = list().await;
    assert_eq!(
        new["link"],
        "http://localhost/register?email=new%40example.com"
    );
    assert_eq!(
        (&new["link_complete"], &old["link_complete"]),
        (&json!(false), &json!(true))
    );
    let stored: String =
        sqlx::query_scalar("SELECT token_hash FROM invites WHERE token_hash IS NOT NULL")
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!(stored, crate::state::hash_token(&token));
    confirmed_addresses(&app, &state, 1).await;
    assert_eq!(list().await.0["link_complete"], true);
}

/// Released phone and desktop apps send no secret: where the address is confirmed they still
/// can register, and so can everyone where sign-ups are open or the invitation is from before.
#[tokio::test]
async fn invitations_work_without_the_link_where_it_proves_nothing() {
    let (app, state) = app_with_state().await;
    sign_ups(&state, false, &[]);
    old_invite(&state, "old@example.com").await;
    let begun = init(&app, "old@example.com", None).await;
    assert_eq!(complete(&app, begun).await.0, StatusCode::OK);

    invite(&app, "open@example.com").await;
    sign_ups(&state, true, &[]);
    let begun = init(&app, "open@example.com", None).await;
    assert_eq!(complete(&app, begun).await.0, StatusCode::OK);

    sign_ups(&state, false, &[]);
    invite(&app, "mail@example.com").await;
    confirmed_addresses(&app, &state, 1).await;
    let begun = init(&app, "mail@example.com", None).await;
    let (s, v) = complete(&app, begun).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let confirmed: i64 =
        sqlx::query_scalar("SELECT email_verified FROM users WHERE email = 'mail@example.com'")
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!(confirmed, 0, "the address isn't proven yet");
}

/// Between the first and the last request of a registration (up to 15 minutes) the admin
/// may withdraw the invitation, close sign-ups or turn email off.
#[tokio::test]
async fn whether_someone_may_register_is_checked_again_at_the_end() {
    let (app, state) = app_with_state().await;
    sign_ups(&state, false, &[]);
    let token = invite(&app, "a@example.com").await;
    let withdrawn = init(&app, "a@example.com", Some(&token)).await;
    let path = "/api/admin/invites/a@example.com";
    ok(&app, Method::DELETE, path, ADMIN, json!(null)).await;
    is(
        &complete(&app, withdrawn).await,
        FORBIDDEN,
        "signups_closed",
    );

    sign_ups(&state, true, &[]);
    let closed = init(&app, "b@example.com", None).await;
    sign_ups(&state, false, &[]);
    is(&complete(&app, closed).await, FORBIDDEN, "signups_closed");

    // Invited anew meanwhile: the link this one began with is no longer good.
    let token = invite(&app, "c@example.com").await;
    let replaced = init(&app, "c@example.com", Some(&token)).await;
    let token = invite(&app, "c@example.com").await;
    is(&complete(&app, replaced).await, FORBIDDEN, LINK_NEEDED);
    assert_eq!(users(&state).await, 0);
    let begun = init(&app, "c@example.com", Some(&token)).await;
    assert_eq!(complete(&app, begun).await.0, StatusCode::OK);
}

/// An account moving to an address only its invitation allows: the same rule.
#[tokio::test]
async fn an_address_change_needs_the_link_too() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "ch@example.com").await;
    let token = invite(&app, "ch@invited.example").await;
    sign_ups(&state, false, &["example.com"]);
    is(
        &start(&app, &a, "ch@example.com", "ch@invited.example").await,
        FORBIDDEN,
        LINK_NEEDED,
    );
    let reauth = reauth_token(&app, "ch@example.com", PW, &a.t).await;
    let (s, v) = call_with(
        &app,
        Method::POST,
        "/api/account/email/start",
        Some(&a.t),
        &[("x-reauth-token", &reauth)],
        json!({ "email": "ch@invited.example", "invite_token": token }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    is(
        &confirm(&app, &a.t, json!(null), json!(null)).await,
        FORBIDDEN,
        LINK_NEEDED,
    );
    let body = json!({ "code": null, "statement": null, "invite_token": token });
    let path = "/api/account/email/confirm";
    ok(&app, Method::POST, path, &a.t, body).await;
    assert_eq!(
        synced(&app, &a.t).await["user"]["email"],
        "ch@invited.example"
    );
}

/// Addresses that could pass for another one, or break the lines of an email.
#[tokio::test]
async fn addresses_that_are_none_are_refused() {
    let (app, state) = app_with_state().await;
    sign_ups(&state, true, &["example.com"]);
    for bad in [
        "nobody",
        "@example.com",
        "a@",
        "a@evil.example@example.com",
        "a b@example.com",
        "a\nb@example.com",
        "a\u{202e}b@example.com",
        "a\u{200b}b@example.com",
    ] {
        state.limiter.clear();
        is(
            &init(&app, bad, None).await,
            StatusCode::BAD_REQUEST,
            "bad_request",
        );
        let body = json!({ "email": bad });
        let path = "/api/admin/invites";
        let invited = call(&app, Method::POST, path, Some(ADMIN), body).await;
        is(&invited, StatusCode::BAD_REQUEST, "bad_request");
    }
    sign_ups(&state, true, &[]);
    for good in ["o'brien+x@example.com", "jos\u{e9}@b\u{fc}cher.example"] {
        let (s, v) = init(&app, good, None).await;
        assert_eq!(s, StatusCode::OK, "{good}: {v}");
    }
}

/// Anyone can ask for another confirmation email: only so many go to one address,
/// from wherever they are asked for, and the answer is the same without an account.
#[tokio::test]
async fn confirmation_emails_to_one_address_are_limited() {
    let (app, state) = app_with_state().await;
    email_on(&state, 1);
    let (s, begun) = init(&app, "bomb@example.com", None).await;
    complete(&app, (s, begun)).await;
    let sent = || {
        let outbox = state.mailer.outbox.lock().unwrap();
        outbox.iter().filter(|m| m.0 == "bomb@example.com").count()
    };
    let before = sent();
    for email in ["bomb@example.com", "nobody@example.com"] {
        for n in 1..=8 {
            let body = json!({ "email": email });
            let ip = format!("10.4.{n}.1");
            let path = "/api/auth/verify-email/resend";
            let (s, v) = call_from(&app, &ip, Method::POST, path, None, body).await;
            let expected = if n <= 5 {
                StatusCode::OK
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };
            assert_eq!(s, expected, "{email} {n}: {v}");
        }
    }
    assert_eq!(sent() - before, 5);
}

/// An invitation made before the update keeps working as it was.
#[tokio::test]
async fn invitations_from_before_the_update_stay_good() {
    let mut config = test_config().await;
    let dir = on_disk(&mut config);
    let state = App::new(config.clone()).await.unwrap();
    old_invite(&state, "before@example.com").await;
    for &stmt in undo_to(23) {
        sqlx::query(stmt).execute(&state.db).await.unwrap();
    }
    state.db.close().await;
    drop(state);
    let state = App::new(config).await.unwrap();
    let app = crate::router(state.clone());
    sign_ups(&state, false, &[]);
    let begun = init(&app, "before@example.com", None).await;
    assert_eq!(complete(&app, begun).await.0, StatusCode::OK);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Email that is on confirms nothing while new accounts needn't confirm their address: the
/// link is needed then too, and the admin's list says that its own link isn't enough.
#[tokio::test]
async fn without_confirmed_addresses_an_invitation_needs_its_link() {
    let (app, state) = app_with_state().await;
    let (port, _) = super::admin_email::mail_server(false).await;
    email_on(&state, port);
    sign_ups(&state, false, &[]);
    for (verify, status) in [(false, FORBIDDEN), (true, StatusCode::OK)] {
        let body = json!({ "signups_verify": verify });
        ok(&app, Method::PUT, "/api/admin/settings", ADMIN, body).await;
        let email = format!("new-{verify}@example.com");
        let token = invite(&app, &email).await;
        let (s, v) = init(&app, &email, None).await;
        assert_eq!(s, status, "{verify}: {v}");
        assert_eq!(init(&app, &email, Some(&token)).await.0, StatusCode::OK);
        let list = ok(&app, Method::GET, "/api/admin/invites", ADMIN, Value::Null).await;
        let row = list["invites"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["email"] == email.as_str())
            .unwrap();
        assert_eq!(row["link_complete"], verify, "{row}");
    }
}

async fn one(state: &AppState, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&state.db).await.unwrap()
}

/// Someone who knows only that `new@example.com` is invited has made an account for it:
/// (its id, the token of the invitation).
pub(super) async fn squatted(app: &Router, state: &AppState) -> (String, String) {
    sign_ups(state, false, &[]);
    confirmed_addresses(app, state, 1).await;
    let token = invite(app, "new@example.com").await;
    let begun = init(app, "new@example.com", None).await;
    let (s, v) = complete(app, begun).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["email_verification_required"], true);
    (v["user_id"].as_str().unwrap().to_owned(), token)
}

async fn email_off(app: &Router) {
    let path = "/api/admin/settings/smtp";
    ok(app, Method::DELETE, path, ADMIN, json!(null)).await;
}

async fn verify_required(app: &Router, on: bool) {
    let body = json!({ "signups_verify": on });
    ok(app, Method::PUT, "/api/admin/settings", ADMIN, body).await;
}

/// Open the confirmation link sent to `id`.
async fn open_confirmation(app: &Router, state: &AppState, id: &str) -> (StatusCode, Value) {
    let link = verification_email(state, id).await.unwrap().action.unwrap();
    let token = link.1.split_once("token=").unwrap().1.to_owned();
    let path = "/api/auth/verify-email";
    call(app, Method::POST, path, None, json!({ "token": token })).await
}

/// It never signs in before its address is confirmed, whatever the admin turns off later;
/// the confirmation makes it an account like any other and uses the invitation up.
#[tokio::test]
async fn an_account_made_without_the_link_waits_for_its_confirmation() {
    let (app, state) = app_with_state().await;
    let (id, _) = squatted(&app, &state).await;
    let mails = state.mailer.outbox.lock().unwrap().clone();
    let (_, _, text) = mails.iter().find(|m| m.1.starts_with("Verify")).unwrap();
    assert!(
        text.contains("If you didn't create this account, don't confirm it."),
        "{text}"
    );
    let invites = "SELECT COUNT(*) FROM invites";
    let refused = async |why: &str| {
        let answer = login(&app, "new@example.com", PW, "d").await;
        assert_eq!(
            (answer.0, &answer.1["error"]),
            (FORBIDDEN, &json!("email_not_verified")),
            "{why}"
        );
        assert_eq!(one(&state, invites).await, 1, "{why}");
    };
    refused("as made").await;
    verify_required(&app, false).await;
    refused("signups_verify off").await;
    email_off(&app).await;
    refused("email off").await;
    sign_ups(&state, true, &[]);
    refused("sign-ups open").await;

    email_on(&state, 1);
    let (s, v) = open_confirmation(&app, &state, &id).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(one(&state, invites).await, 0);
    let (s, v) = login(&app, "new@example.com", PW, "d").await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// Nor with the approval of a device, which such an account can't have; an account made
/// while anyone could sign up isn't held to this.
#[tokio::test]
async fn only_accounts_from_an_invitation_without_its_link_are_held() {
    let (app, state) = app_with_state().await;
    squatted(&app, &state).await;
    sign_ups(&state, true, &[]);
    let begun = init(&app, "free@example.com", None).await;
    assert_eq!(complete(&app, begun).await.0, StatusCode::OK);
    verify_required(&app, false).await;
    assert_eq!(
        login(&app, "free@example.com", PW, "d").await.0,
        StatusCode::OK
    );
    for (email, shown) in [("new@example.com", 0), ("free@example.com", 1)] {
        let keys = passauth_core::crypto::KeyPair::generate().unwrap();
        let body = json!({
            "email": email, "public_key": b64(&keys.public_bytes()), "access_code": b64(&[7; 32]),
            "device_id": "p", "device_name": "Phone", "device_kind": "ios",
        });
        let (s, v) = call(&app, Method::POST, "/api/auth/requests", None, body).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let seen = "SELECT COUNT(*) FROM auth_requests WHERE user_id IS NOT NULL";
        assert_eq!(one(&state, seen).await, shown, "{email}");
    }
}

/// The invited person comes with the link: their account takes the place of the one that
/// was made without it, with everything of that one gone. With and without email.
#[tokio::test]
async fn the_link_replaces_an_account_made_without_it() {
    for mail in [true, false] {
        let (app, state) = app_with_state().await;
        let (old, token) = squatted(&app, &state).await;
        for wrong in [None, Some("guess")] {
            is(
                &init(&app, "new@example.com", wrong).await,
                StatusCode::CONFLICT,
                "account_exists",
            );
        }
        if !mail {
            email_off(&app).await;
        }
        let begun = init(&app, "new@example.com", Some(&token)).await;
        let (s, v) = complete(&app, begun).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let new = v["user_id"].as_str().unwrap();
        assert_ne!(new, old);
        for (what, sql, n) in [
            ("users", "SELECT COUNT(*) FROM users", 1),
            ("vaults", "SELECT COUNT(*) FROM vaults", 1),
            ("members", "SELECT COUNT(*) FROM vault_members", 1),
            (
                "links",
                "SELECT COUNT(*) FROM email_tokens",
                i64::from(mail),
            ),
            ("invitations", "SELECT COUNT(*) FROM invites", 0),
        ] {
            assert_eq!(one(&state, sql).await, n, "{what}, mail {mail}");
        }
        let events = stored_events(&state).await;
        let gone = of_type(&events, "account.deleted");
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0]["target_user_id"], json!(old));
        // Theirs isn't held to anything beyond the settings, and nobody replaces it.
        verify_required(&app, false).await;
        assert_eq!(
            login(&app, "new@example.com", PW, "d").await.0,
            StatusCode::OK
        );
        is(
            &init(&app, "new@example.com", Some(&token)).await,
            FORBIDDEN,
            "signups_closed",
        );
    }
}

/// An account whose address was confirmed, or that ever signed in, is never replaced.
#[tokio::test]
async fn the_link_never_replaces_an_account_in_use() {
    for how in ["link", "admin", "signed in"] {
        let (app, state) = app_with_state().await;
        let (id, token) = squatted(&app, &state).await;
        let begun = init(&app, "new@example.com", Some(&token)).await;
        match how {
            "link" => {
                let (s, _) = open_confirmation(&app, &state, &id).await;
                assert_eq!(s, StatusCode::OK);
            }
            "admin" => {
                let path = format!("/api/admin/users/{id}/email/confirm");
                ok(&app, Method::POST, &path, ADMIN, json!(null)).await;
            }
            _ => {
                sqlx::query("UPDATE users SET first_sign_in_at = 1")
                    .execute(&state.db)
                    .await
                    .unwrap();
            }
        }
        // Also when the registration began before.
        is(
            &complete(&app, begun).await,
            StatusCode::CONFLICT,
            "account_exists",
        );
        let (s, v) = init(&app, "new@example.com", Some(&token)).await;
        if how == "signed in" {
            is(&(s, v), StatusCode::CONFLICT, "account_exists");
        } else {
            is(&(s, v), FORBIDDEN, "signups_closed"); // used up
        }
        let there: String = sqlx::query_scalar("SELECT id FROM users")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(there, id, "{how}");
    }
}

/// The invitation may have run out meanwhile: the admin can make a new link all the same.
#[tokio::test]
async fn someone_can_be_invited_again_over_an_account_made_without_the_link() {
    let (app, state) = app_with_state().await;
    let (id, first) = squatted(&app, &state).await;
    let token = invite(&app, "new@example.com").await;
    assert_ne!(first, token);
    let begun = init(&app, "new@example.com", Some(&token)).await;
    let (s, v) = complete(&app, begun).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_ne!(v["user_id"], json!(id));
    let body = json!({ "email": "new@example.com" });
    let path = "/api/admin/invites";
    is(
        &call(&app, Method::POST, path, Some(ADMIN), body).await,
        StatusCode::CONFLICT,
        "account_exists",
    );
}
