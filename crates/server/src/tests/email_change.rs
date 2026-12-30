//! Changing the email address: the code to the new address and the notice to the old one,
//! the signed statement, former addresses (reserved, good for signing in only, released by
//! the admin), what each app's session is told, and changes racing registrations.

use passauth_core::sharing::{EmailStatement, SigningIdentity};

use super::admin_email::{email_on, mail_server};
use super::device_login::{NewDevice, approve, ask, id_of, polled};
use super::signing::{User, identity, user};
use super::*;
use crate::state::PendingRegistration;

pub(super) const PW: &str = "pw-signing-1";
const CODE: &str = "123456";
pub(super) const ADMIN: &str = "test-admin";

async fn start_with(app: &Router, t: &str, reauth: &str, new: &str) -> (StatusCode, Value) {
    call_with(
        app,
        Method::POST,
        "/api/account/email/start",
        Some(t),
        &[("x-reauth-token", reauth)],
        json!({ "email": new }),
    )
    .await
}

/// Start a change of the account that signs in with `email` now.
pub(super) async fn start(app: &Router, u: &User, email: &str, new: &str) -> (StatusCode, Value) {
    let reauth = reauth_token(app, email, PW, &u.t).await;
    start_with(app, &u.t, &reauth, new).await
}

pub(super) async fn confirm(
    app: &Router,
    t: &str,
    code: Value,
    statement: Value,
) -> (StatusCode, Value) {
    call(
        app,
        Method::POST,
        "/api/account/email/confirm",
        Some(t),
        json!({ "code": code, "statement": statement }),
    )
    .await
}

/// A whole change on a server without email, by an account without a signing identity.
async fn change(app: &Router, u: &User, email: &str, new: &str) {
    let (s, v) = start(app, u, email, new).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = confirm(app, &u.t, json!(null), json!(null)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

fn signed(id: &SigningIdentity, started: &Value) -> Value {
    json!(
        id.sign_email(
            started["email"].as_str().unwrap(),
            started["seq"].as_u64().unwrap()
        )
        .unwrap()
    )
}

async fn exec(state: &AppState, sql: &'static str) {
    sqlx::query(sql).execute(&state.db).await.unwrap();
}

async fn count(state: &AppState, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&state.db).await.unwrap()
}

/// The code sent last, replaced by a known one.
async fn known_code(state: &AppState) {
    sqlx::query("UPDATE email_changes SET code_hash = $1")
        .bind(crate::state::hash_token(CODE))
        .execute(&state.db)
        .await
        .unwrap();
}

/// What the mailer was given: (to, subject, body).
fn mails(state: &AppState) -> Vec<(String, String, String)> {
    state.mailer.outbox.lock().unwrap().clone()
}

/// `/sync` `user.email` for an app that calls itself `client`.
async fn sync_email(app: &Router, t: &str, client: &str) -> String {
    let (s, v) = call_with(
        app,
        Method::GET,
        "/api/sync",
        Some(t),
        &[("x-passauth-client", client)],
        json!(null),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["user"]["email"].as_str().unwrap().to_owned()
}

pub(super) fn is(answer: &(StatusCode, Value), status: StatusCode, code: &str) {
    assert_eq!((answer.0, &answer.1["error"]), (status, &json!(code)));
}

#[tokio::test]
async fn an_address_changes_with_a_code_and_a_signature() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "old@example.com").await;
    let b = user(&app, "bob-st@example.com").await;
    let alice = identity(&app, &a).await;
    let (_, other) = login(&app, "old@example.com", PW, "dev-2").await;
    let other = other["access_token"].as_str().unwrap();
    let revision = rev_of(&app, other).await;
    exec(
        &state,
        "INSERT INTO invites (email, created_at, expires_at) VALUES ('new@example.com', 1, 9999999999)",
    )
    .await;
    let (port, inbox) = mail_server(false).await;
    email_on(&state, port);
    state.mailer.outbox.lock().unwrap().clear();

    let (s, started) = start(&app, &a, "old@example.com", " New@Example.com ").await;
    assert_eq!(s, StatusCode::OK, "{started}");
    assert_eq!(
        started,
        json!({ "email": "new@example.com", "seq": 1, "code_required": true,
                "email_sent": true, "email_error": null })
    );
    let sent = mails(&state);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0].0.as_str(), sent[0].1.as_str()),
        ("new@example.com", "Confirm your new PassAuth email")
    );
    let code: String = {
        let inbox = inbox.lock().unwrap();
        // The email about the new sign-in goes out in the background and may arrive first.
        let text = inbox.iter().find_map(|m| m.split("Code: ").nth(1)).unwrap();
        text.chars().take(6).collect()
    };
    // Nothing changed yet.
    assert_eq!(synced(&app, &a.t).await["user"]["email"], "old@example.com");

    let statement = signed(&alice, &started);
    let (s, v) = confirm(&app, &a.t, json!(code), statement.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        v,
        json!({ "ok": true, "email": "new@example.com", "seq": 1 })
    );
    let full = synced(&app, other).await;
    assert!(full["revision"].as_i64().unwrap() > revision);
    assert_eq!(full["user"]["email"], "new@example.com");
    assert_eq!(full["user"]["email_verified"], true);
    assert_eq!(full["user"]["email_statement"], statement);
    let account = ok(&app, Method::GET, "/api/account", &a.t, json!(null)).await;
    assert_eq!(account["email"], "new@example.com");
    assert_eq!(count(&state, "SELECT COUNT(*) FROM invites").await, 0);

    // The notice goes to the old address and doesn't name the new one.
    let sent = mails(&state);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].0, "old@example.com");
    assert_eq!(sent[1].1, "Your PassAuth email address was changed");
    assert!(!sent[1].2.contains("new@"), "{}", sent[1].2);

    // Once only.
    is(
        &confirm(&app, &a.t, json!(code), statement.clone()).await,
        StatusCode::BAD_REQUEST,
        "expired",
    );
    // The log holds no address.
    let events = stored_events(&state).await;
    let changed = of_type(&events, "account.email_changed");
    assert_eq!(changed.len(), 1);
    let text = changed[0].to_string();
    assert!(text.contains("confirmed") && !text.contains('@'), "{text}");

    // Other people get the statement wherever they get the identity.
    let found = ok(
        &app,
        Method::GET,
        "/api/users/lookup?email=new@example.com",
        &b.t,
        json!(null),
    )
    .await;
    assert_eq!(found["email_statement"], statement);
    let vault = (a.c.vault_id.as_str(), &a.c.vault_key);
    let (s, v) = share_vault(&app, vault, &a.t, "bob-st@example.com", "read", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let bobs = synced(&app, &b.t).await;
    assert_eq!(bobs["user"]["email_statement"], json!(null));
    let by = &invitations(&bobs)[0]["invited_by"];
    assert_eq!(by["email"], "new@example.com");
    assert_eq!(by["email_statement"], statement);
    let list = members(&app, &a.t, &a.c.vault_id).await;
    assert_eq!(member(&list, &a.id).unwrap()["email_statement"], statement);
    assert_eq!(
        member(&list, &b.id).unwrap()["email_statement"],
        json!(null)
    );
    let st: EmailStatement = serde_json::from_value(statement).unwrap();
    st.verify(&alice.public()).unwrap();
}

#[tokio::test]
async fn members_of_shared_vaults_hear_about_a_new_address() {
    let app = app().await;
    let a = user(&app, "tella@example.com").await;
    let b = user(&app, "tellb@example.com").await;
    let c = user(&app, "tellc@example.com").await;
    let vault = (a.c.vault_id.as_str(), &a.c.vault_key);
    let (s, v) = share_vault(&app, vault, &a.t, "tellb@example.com", "read", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let before = [rev_of(&app, &a.t).await, rev_of(&app, &c.t).await];
    // Still invited: the owner's list shows the address all the same.
    change(&app, &b, "tellb@example.com", "tellb2@example.com").await;
    let after = [rev_of(&app, &a.t).await, rev_of(&app, &c.t).await];
    assert!(after[0] > before[0], "{before:?} {after:?}");
    assert_eq!(after[1], before[1]);
    let list = members(&app, &a.t, &a.c.vault_id).await;
    assert_eq!(member(&list, &b.id).unwrap()["email"], "tellb2@example.com");
}

#[tokio::test]
async fn a_restored_server_goes_on_from_the_number_the_app_knows() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "seq@example.com").await;
    let alice = identity(&app, &a).await;
    let ask = async |email: &str, last: Value| {
        let reauth = reauth_token(&app, "seq@example.com", PW, &a.t).await;
        call_with(
            &app,
            Method::POST,
            "/api/account/email/start",
            Some(&a.t),
            &[("x-reauth-token", &reauth)],
            json!({ "email": email, "last_seq": last }),
        )
        .await
    };
    // Its own count, whatever an app says that is lower or that no number can follow.
    for last in [json!(null), json!(-4), json!(9_007_199_254_740_991_i64)] {
        let (s, v) = ask("seq2@example.com", last).await;
        assert_eq!((s, &v["seq"]), (StatusCode::OK, &json!(1)), "{v}");
    }
    let (s, started) = ask("seq2@example.com", json!(7)).await;
    assert_eq!((s, &started["seq"]), (StatusCode::OK, &json!(8)));
    let (s, v) = confirm(&app, &a.t, json!(null), signed(&alice, &started)).await;
    assert_eq!((s, &v["seq"]), (StatusCode::OK, &json!(8)), "{v}");
    assert_eq!(count(&state, "SELECT email_seq FROM users").await, 8);
    // However far behind: the app refuses anything lower, so the address could never change again.
    let (s, v) = ask("seq3@example.com", json!(50_000)).await;
    assert_eq!((s, &v["seq"]), (StatusCode::OK, &json!(50_001)), "{v}");
}

#[tokio::test]
async fn a_change_needs_a_fresh_password_and_the_code() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "ra@example.com").await;
    let b = user(&app, "rb@example.com").await;
    email_on(&state, 1);
    let (s, v) = call(
        &app,
        Method::POST,
        "/api/account/email/start",
        Some(&a.t),
        json!({ "email": "rx@example.com" }),
    )
    .await;
    is(&(s, v), StatusCode::FORBIDDEN, "reauth_required");
    let theirs = reauth_token(&app, "rb@example.com", PW, &b.t).await;
    is(
        &start_with(&app, &a.t, &theirs, "rx@example.com").await,
        StatusCode::FORBIDDEN,
        "reauth_required",
    );
    let mine = reauth_token(&app, "ra@example.com", PW, &a.t).await;
    // A refused address doesn't use it up; a started change does.
    is(
        &start_with(&app, &a.t, &mine, "rb@example.com").await,
        StatusCode::CONFLICT,
        "account_exists",
    );
    let (s, v) = start_with(&app, &a.t, &mine, "rx@example.com").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The mail server didn't take it: the app shows why.
    assert_eq!(v["email_sent"], false);
    assert!(v["email_error"].is_string(), "{v}");
    is(
        &start_with(&app, &a.t, &mine, "rx@example.com").await,
        StatusCode::FORBIDDEN,
        "reauth_required",
    );

    // Five tries, then not even the right code; nobody else's session can confirm.
    known_code(&state).await;
    is(
        &confirm(&app, &b.t, json!(CODE), json!(null)).await,
        StatusCode::BAD_REQUEST,
        "expired",
    );
    for code in [json!("000000"), json!(""), json!(null), json!("1234567")] {
        is(
            &confirm(&app, &a.t, code, json!(null)).await,
            StatusCode::BAD_REQUEST,
            "invalid_code",
        );
    }
    is(
        &confirm(&app, &a.t, json!("000000"), json!(null)).await,
        StatusCode::BAD_REQUEST,
        "invalid_code",
    );
    is(
        &confirm(&app, &a.t, json!(CODE), json!(null)).await,
        StatusCode::BAD_REQUEST,
        "expired",
    );

    // A new start replaces the one before, with new tries.
    let (s, _) = start(&app, &a, "ra@example.com", "ry@example.com").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(count(&state, "SELECT COUNT(*) FROM email_changes").await, 1);
    known_code(&state).await;
    exec(&state, "UPDATE email_changes SET expires_at = 5").await;
    is(
        &confirm(&app, &a.t, json!(CODE), json!(null)).await,
        StatusCode::BAD_REQUEST,
        "expired",
    );
    let (s, _) = start(&app, &a, "ra@example.com", "rz@example.com").await;
    assert_eq!(s, StatusCode::OK);
    known_code(&state).await;
    let (s, v) = confirm(&app, &a.t, json!(format!(" {CODE} ")), json!(null)).await;
    assert_eq!((s, &v["email"]), (StatusCode::OK, &json!("rz@example.com")));
}

#[tokio::test]
async fn addresses_that_cannot_be_used_are_refused() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "inv@example.com").await;
    let reauth = reauth_token(&app, "inv@example.com", PW, &a.t).await;
    let long = format!("{}@example.com", "a".repeat(243));
    for bad in [
        "nobody",
        "@example.com",
        "x@",
        "a@b@example.com",
        "a b@example.com",
        "jos\u{e9}@example.com",
        "a@b\u{fc}cher.example",
        "\u{430}lice@example.com",
        "a@example.com.",
        long.as_str(),
        "inv@example.com",
        "INV@example.com",
    ] {
        let (s, v) = start_with(&app, &a.t, &reauth, bad).await;
        assert_eq!(
            (s, &v["error"]),
            (StatusCode::BAD_REQUEST, &json!("bad_request")),
            "{bad}"
        );
    }
    assert_eq!(count(&state, "SELECT COUNT(*) FROM email_changes").await, 0);
    let (s, v) = start_with(&app, &a.t, &reauth, "a@xn--bcher-kva.example").await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn starts_and_changes_are_limited() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "lim@example.com").await;
    let mut email = "lim@example.com".to_owned();
    for n in 1..=3 {
        let new = format!("lim{n}@example.com");
        change(&app, &a, &email, &new).await;
        email = new;
    }
    let refused = start(&app, &a, &email, "lim4@example.com").await;
    is(&refused, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    // The day passes: the next start goes through, the one after is the hour's sixth.
    exec(&state, "UPDATE events SET at = at - 90000").await;
    let (s, _) = start(&app, &a, &email, "lim4@example.com").await;
    assert_eq!(s, StatusCode::OK);
    let refused = start(&app, &a, &email, "lim5@example.com").await;
    is(&refused, StatusCode::TOO_MANY_REQUESTS, "rate_limited");

    // Codes to one address, whoever asks.
    for n in 0..6 {
        let from = format!("lim-u{n}@example.com");
        let u = user(&app, &from).await;
        let (s, v) = start(&app, &u, &from, "target@example.com").await;
        if n < 5 {
            assert_eq!(s, StatusCode::OK, "{v}");
        } else {
            is(&(s, v), StatusCode::TOO_MANY_REQUESTS, "rate_limited");
        }
    }
}

/// Create an account up to the last request; its body.
async fn almost_registered(app: &Router, state: &AppState, email: &str) -> Value {
    let account_id = uuid::Uuid::new_v4().to_string();
    let registration = state.registrations.insert(
        PendingRegistration {
            email: email.into(),
            account_id: account_id.clone(),
            invite_token: None,
        },
        900,
    );
    let acct = AccountBundle::create_with_kdf(&account_id, PW, false, fast_kdf()).unwrap();
    let begun = opaque::register_start(&acct.master.login).unwrap();
    let resp = call(
        app,
        Method::POST,
        "/api/auth/register/start",
        None,
        json!({ "registration_id": registration, "message": begun.message }),
    )
    .await
    .1;
    let upload = opaque::register_finish(
        &begun.state,
        &acct.master.login,
        resp["message"].as_str().unwrap(),
    )
    .unwrap();
    let vault_id = uuid::Uuid::new_v4().to_string();
    let (key, wrapped) = acct.unlocked.new_vault_key(&vault_id).unwrap();
    let meta = b64(&key.encrypt(br#"{"name":"Personal"}"#, b"meta").unwrap());
    json!({
        "registration_id": registration, "upload": upload, "bundle": acct.bundle, "name": "T",
        "vault": { "id": vault_id, "meta": meta, "wrapped_key": wrapped },
    })
}

async fn finish(app: &Router, body: Value) -> (StatusCode, Value) {
    call(app, Method::POST, "/api/auth/register/finish", None, body).await
}

#[tokio::test]
async fn a_former_address_stays_reserved() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "keep@example.com").await;
    let b = user(&app, "other@example.com").await;
    // Someone began to register the address before it was anyone's.
    let late = almost_registered(&app, &state, "keep@example.com").await;
    change(&app, &a, "keep@example.com", "moved@example.com").await;

    is(
        &start(&app, &b, "other@example.com", "keep@example.com").await,
        StatusCode::CONFLICT,
        "account_exists",
    );
    let init = json!({ "email": "Keep@example.com" });
    is(
        &call(&app, Method::POST, "/api/auth/register/init", None, init).await,
        StatusCode::CONFLICT,
        "account_exists",
    );
    is(
        &finish(&app, late).await,
        StatusCode::CONFLICT,
        "account_exists",
    );
    assert_eq!(count(&state, "SELECT COUNT(*) FROM users").await, 2);
    assert_eq!(count(&state, "SELECT COUNT(*) FROM vaults").await, 2);
    let invite = json!({ "email": "keep@example.com" });
    is(
        &call(
            &app,
            Method::POST,
            "/api/admin/invites",
            Some(ADMIN),
            invite,
        )
        .await,
        StatusCode::CONFLICT,
        "account_exists",
    );
    assert_eq!(count(&state, "SELECT COUNT(*) FROM invites").await, 0);

    // Nor does it lead other people to the account.
    let (s, _) = call(
        &app,
        Method::GET,
        "/api/users/lookup?email=keep@example.com",
        Some(&b.t),
        json!(null),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/emergency-access",
        Some(&b.t),
        json!({ "grantee_email": "keep@example.com", "wait_days": 7 }),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Back to it, and the count goes on; the address left behind is kept now.
    change(&app, &a, "moved@example.com", "keep@example.com").await;
    let (seq, former): (i64, String) = sqlx::query_as(
        "SELECT u.email_seq, f.email FROM users u JOIN former_emails f ON f.user_id = u.id",
    )
    .fetch_one(&state.db)
    .await
    .unwrap();
    assert_eq!((seq, former.as_str()), (2, "moved@example.com"));

    // Deleting the account frees all of them.
    let reauth = reauth_token(&app, "moved@example.com", PW, &a.t).await;
    start_with(&app, &a.t, &reauth, "third@example.com").await;
    let reauth = reauth_token(&app, "keep@example.com", PW, &a.t).await;
    let (s, _) = call_with(
        &app,
        Method::DELETE,
        "/api/account",
        Some(&a.t),
        &[("x-reauth-token", &reauth)],
        json!(null),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(count(&state, "SELECT COUNT(*) FROM former_emails").await, 0);
    assert_eq!(count(&state, "SELECT COUNT(*) FROM email_changes").await, 0);
    register(&app, "moved@example.com", PW).await;
}

#[tokio::test]
async fn an_unconfirmed_address_is_not_kept_and_ten_are_the_most() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "typo@example.com").await;
    exec(&state, "UPDATE users SET email_verified = 0").await;
    state.mailer.outbox.lock().unwrap().clear();
    change(&app, &a, "typo@example.com", "right@example.com").await;
    assert_eq!(count(&state, "SELECT COUNT(*) FROM former_emails").await, 0);
    assert_eq!(count(&state, "SELECT email_verified FROM users").await, 1);
    // Nobody is told at an address that was never confirmed.
    assert!(mails(&state).iter().all(|m| m.0 != "typo@example.com"));
    register(&app, "typo@example.com", PW).await;

    for n in 0..10 {
        sqlx::query("INSERT INTO former_emails (email, user_id, changed_at) VALUES ($1, $2, $3)")
            .bind(format!("f{n}@example.com"))
            .bind(&a.id)
            .bind(n as i64)
            .execute(&state.db)
            .await
            .unwrap();
    }
    is(
        &start(&app, &a, "right@example.com", "more@example.com").await,
        StatusCode::CONFLICT,
        "former_emails_full",
    );
    // Going back to one of them makes no more.
    change(&app, &a, "right@example.com", "f3@example.com").await;
    assert_eq!(
        count(&state, "SELECT COUNT(*) FROM former_emails").await,
        10
    );
}

#[tokio::test]
async fn the_domain_list_counts_and_closed_sign_ups_do_not() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "dom@example.com").await;
    let policy = |domains: &[&str]| {
        *state.signups.write().unwrap() = crate::config::SignupPolicy {
            allowed: false,
            domains: domains.iter().map(|d| (*d).to_owned()).collect(),
        };
    };
    policy(&[]);
    change(&app, &a, "dom@example.com", "dom@one.example").await;
    policy(&["two.example"]);
    is(
        &start(&app, &a, "dom@one.example", "dom@three.example").await,
        StatusCode::FORBIDDEN,
        "email_domain_not_allowed",
    );
    exec(
        &state,
        "INSERT INTO invites (email, created_at, expires_at) VALUES ('dom@three.example', 1, 9999999999)",
    )
    .await;
    change(&app, &a, "dom@one.example", "dom@three.example").await;
    // Changed between the start and the switch.
    let (s, _) = start(&app, &a, "dom@three.example", "dom@two.example").await;
    assert_eq!(s, StatusCode::OK);
    policy(&["four.example"]);
    is(
        &confirm(&app, &a.t, json!(null), json!(null)).await,
        StatusCode::FORBIDDEN,
        "email_domain_not_allowed",
    );
    policy(&["two.example"]);
    let (s, v) = confirm(&app, &a.t, json!(null), json!(null)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn a_former_address_signs_in_and_is_answered() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "s1@example.com").await;
    change(&app, &a, "s1@example.com", "s2@example.com").await;
    let pre = async |email: &str| {
        let body = json!({ "email": email });
        call(&app, Method::POST, "/api/auth/prelogin", None, body)
            .await
            .1
    };
    assert_eq!(pre("S1@example.com").await, pre("s2@example.com").await);
    assert_eq!(pre("s1@example.com").await["account_id"], a.id.as_str());

    let (s, v) = login(&app, "S1@example.com", PW, "dev-old").await;
    assert_eq!((s, &v["email"]), (StatusCode::OK, &json!("s1@example.com")));
    let old = v["access_token"].as_str().unwrap().to_owned();
    let (_, v) = login(&app, "s2@example.com", PW, "dev-new").await;
    assert_eq!(v["email"], "s2@example.com");
    let new = v["access_token"].as_str().unwrap().to_owned();
    // The new-device mails went to the current address.
    let told = mails(&state);
    let told: Vec<_> = told
        .iter()
        .filter(|m| m.1.starts_with("New sign-in"))
        .map(|m| m.0.as_str())
        .collect();
    assert_eq!(told, ["s2@example.com", "s2@example.com"]);
    // Reauth with either address.
    reauth_token(&app, "s1@example.com", PW, &old).await;
    reauth_token(&app, "s2@example.com", PW, &old).await;

    // Two-step login keeps the typed address too.
    let codes = enable_totp(&app, "s2@example.com", PW, &new).await;
    let (_, v) = login(&app, "s1@example.com", PW, "dev-3").await;
    assert_eq!(v["two_factor_required"], true, "{v}");
    let (s, v) = call(
        &app,
        Method::POST,
        "/api/auth/2fa/verify",
        None,
        json!({ "two_factor_token": v["two_factor_token"], "provider": "recovery", "code": codes[0] }),
    )
    .await;
    assert_eq!((s, &v["email"]), (StatusCode::OK, &json!("s1@example.com")));

    // So does a sign-in another device approves.
    let phone = NewDevice::new("dev-phone");
    let asked = id_of(&ask(&app, &phone, "s1@example.com").await);
    let stored: Option<String> =
        sqlx::query_scalar("SELECT sign_in_email FROM auth_requests WHERE id = $1")
            .bind(&asked)
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!(stored.as_deref(), Some("s1@example.com"));
    approve(&app, &a.c, &new, &phone, &asked).await;
    assert_eq!(
        polled(&app, &asked, &phone).await["email"],
        "s1@example.com"
    );
    // An unknown address leaves no trace of itself.
    let nobody = id_of(&ask(&app, &NewDevice::new("dev-x"), "nobody@example.com").await);
    let stored: Option<String> =
        sqlx::query_scalar("SELECT sign_in_email FROM auth_requests WHERE id = $1")
            .bind(&nobody)
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!(stored, None);
}

/// The address changes while a sign-in with the one before is on its way: the app still
/// gets the address it knows, under which it keeps the Secret Key.
#[tokio::test]
async fn a_change_during_a_sign_in_keeps_the_typed_address() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "w1@example.com").await;
    let codes = enable_totp(&app, "w1@example.com", PW, &a.t).await;
    let (_, waiting) = login(&app, "w1@example.com", PW, "dev-2").await;
    let phone = NewDevice::new("dev-phone");
    let asked = id_of(&ask(&app, &phone, "w1@example.com").await);
    change(&app, &a, "w1@example.com", "w2@example.com").await;
    let (s, v) = call(
        &app,
        Method::POST,
        "/api/auth/2fa/verify",
        None,
        json!({ "two_factor_token": waiting["two_factor_token"], "provider": "recovery", "code": codes[0] }),
    )
    .await;
    assert_eq!((s, &v["email"]), (StatusCode::OK, &json!("w1@example.com")));
    approve(&app, &a.c, &a.t, &phone, &asked).await;
    assert_eq!(
        polled(&app, &asked, &phone).await["email"],
        "w1@example.com"
    );
    assert_eq!(
        count(
            &state,
            "SELECT COUNT(*) FROM sessions WHERE email = 'w1@example.com'"
        )
        .await,
        3
    );
}

#[tokio::test]
async fn all_addresses_of_an_account_share_its_limits() {
    let (app, _state) = app_with_state().await;
    let a = user(&app, "l1@example.com").await;
    change(&app, &a, "l1@example.com", "l2@example.com").await;
    // Ten tries per address and visitor in five minutes; two were used above.
    let tries = async |email: &str| {
        let body = json!({ "email": email, "message": "x" });
        call(&app, Method::POST, "/api/auth/login/start", None, body)
            .await
            .0
    };
    let mut allowed = 0;
    for n in 0..20 {
        let email = if n % 2 == 0 {
            "l1@example.com"
        } else {
            "l2@example.com"
        };
        if tries(email).await != StatusCode::TOO_MANY_REQUESTS {
            allowed += 1;
        }
    }
    assert!((8..=10).contains(&allowed), "{allowed}");
    // Prompts on the account's devices likewise: five in all.
    let mut shown = 0;
    for n in 0..8 {
        let email = if n % 2 == 0 {
            "l1@example.com"
        } else {
            "l2@example.com"
        };
        ask(&app, &NewDevice::new(&format!("d{n}")), email).await;
        shown = ok(
            &app,
            Method::GET,
            "/api/account/auth-requests",
            &a.t,
            json!(null),
        )
        .await["requests"]
            .as_array()
            .unwrap()
            .len();
    }
    assert_eq!(shown, 5);
}

#[tokio::test]
async fn older_desktop_apps_keep_the_address_they_know() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "d1@example.com").await;
    change(&app, &a, "d1@example.com", "d2@example.com").await;
    let everyone = [
        "desktop/0.20.2",
        "desktop/0.21.0",
        "extension/0.20.4",
        "ios/0.18.1",
        "android/0.17.1",
        "web/0.22.1",
        "macos-autofill/0.20.1",
    ];
    for client in everyone {
        assert_eq!(sync_email(&app, &a.t, client).await, "d2@example.com");
    }
    for client in ["desktop/0.20.1", "desktop/0.9.0", "desktop/dev"] {
        assert_eq!(sync_email(&app, &a.t, client).await, "d1@example.com");
    }
    // It keeps the first one it knew; a sign-in with the current address knows that one.
    let (_, v) = login(&app, "d2@example.com", PW, "dev-2").await;
    let second = v["access_token"].as_str().unwrap().to_owned();
    let old = "desktop/0.20.1";
    assert_eq!(sync_email(&app, &second, old).await, "d2@example.com");
    change(&app, &a, "d2@example.com", "d3@example.com").await;
    assert_eq!(sync_email(&app, &a.t, old).await, "d1@example.com");
    assert_eq!(sync_email(&app, &second, old).await, "d2@example.com");
    // GET /account always names the current one.
    let (_, v) = call_with(
        &app,
        Method::GET,
        "/api/account",
        Some(&a.t),
        &[("x-passauth-client", old)],
        json!(null),
    )
    .await;
    assert_eq!(v["email"], "d3@example.com");

    // The admin sees and releases them.
    let users = ok(&app, Method::GET, "/api/admin/users", ADMIN, json!(null)).await;
    let mut former: Vec<String> =
        serde_json::from_value(users["users"][0]["former_emails"].clone()).unwrap();
    former.sort();
    assert_eq!(former, ["d1@example.com", "d2@example.com"]);
    let path = format!("/api/admin/users/{}/former-emails/d1@example.com", a.id);
    let (s, _) = call(&app, Method::DELETE, &path, Some(&a.t), json!(null)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    ok(&app, Method::DELETE, &path, ADMIN, json!(null)).await;
    let (s, _) = call(&app, Method::DELETE, &path, Some(ADMIN), json!(null)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(sync_email(&app, &a.t, old).await, "d3@example.com");
    assert_eq!(sync_email(&app, &second, old).await, "d2@example.com");
    let (s, _) = login(&app, "d1@example.com", PW, "dev-3").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let events = stored_events(&state).await;
    let released = of_type(&events, "admin.former_email_released");
    assert_eq!(released.len(), 1);
    assert!(!released[0].to_string().contains('@'));
    register(&app, "d1@example.com", PW).await;

    // The same for an address that was never confirmed. It still reserves nothing.
    let typo = user(&app, "typo@example.com").await;
    exec(
        &state,
        "UPDATE users SET email_verified = 0 WHERE email = 'typo@example.com'",
    )
    .await;
    change(&app, &typo, "typo@example.com", "right@example.com").await;
    assert_eq!(sync_email(&app, &typo.t, old).await, "typo@example.com");
    assert_eq!(
        sync_email(&app, &typo.t, "desktop/0.20.2").await,
        "right@example.com"
    );
    let (s, _) = login(&app, "typo@example.com", PW, "dev-4").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    register(&app, "typo@example.com", PW).await;
    assert_eq!(sync_email(&app, &typo.t, old).await, "typo@example.com");
}

#[tokio::test]
async fn the_statement_must_be_the_accounts_own() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "sig@example.com").await;
    let b = user(&app, "sig-b@example.com").await;
    let alice = identity(&app, &a).await;
    let bob = identity(&app, &b).await;
    let (_, started) = start(&app, &a, "sig@example.com", "sig2@example.com").await;
    let good = signed(&alice, &started);
    let mut forged = good.clone();
    forged["signature"] = signed(&bob, &started)["signature"].clone();
    for bad in [
        json!(null),
        json!(alice.sign_email("sig3@example.com", 1).unwrap()),
        json!(alice.sign_email("sig2@example.com", 2).unwrap()),
        forged,
    ] {
        is(
            &confirm(&app, &a.t, json!(null), bad).await,
            StatusCode::BAD_REQUEST,
            "bad_signature",
        );
        assert_eq!(synced(&app, &a.t).await["user"]["email"], "sig@example.com");
    }
    let (s, v) = confirm(&app, &a.t, json!(null), good).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // An account without an identity has nothing to sign with.
    let c = user(&app, "sig-c@example.com").await;
    let (_, started) = start(&app, &c, "sig-c@example.com", "sig-d@example.com").await;
    is(
        &confirm(&app, &c.t, json!(null), signed(&bob, &started)).await,
        StatusCode::BAD_REQUEST,
        "bad_signature",
    );
    let events = stored_events(&state).await;
    let changed = of_type(&events, "account.email_changed");
    assert_eq!(changed.len(), 1);
    // No mail on this server: the address wasn't checked.
    assert_eq!(changed[0]["data"]["confirmed"], false);
}

#[tokio::test]
async fn email_codes_follow_the_address() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "c1@example.com").await;
    sqlx::query("INSERT INTO two_factor (user_id, provider, data, enabled, last_used) VALUES ($1, 'email', '{}', 1, 0)")
        .bind(&a.id)
        .execute(&state.db)
        .await
        .unwrap();
    is(
        &start(&app, &a, "c1@example.com", "c2@example.com").await,
        StatusCode::CONFLICT,
        "email_two_step_needs_mail",
    );
    email_on(&state, 1);
    let (_, waiting) = login(&app, "c1@example.com", PW, "dev-2").await;
    let send = async || {
        let body = json!({ "two_factor_token": waiting["two_factor_token"] });
        let (s, _) = call(&app, Method::POST, "/api/auth/2fa/email", None, body).await;
        assert_eq!(s, StatusCode::OK);
        mails(&state).last().unwrap().0.clone()
    };
    assert_eq!(send().await, "c1@example.com");
    let (s, _) = start(&app, &a, "c1@example.com", "c2@example.com").await;
    assert_eq!(s, StatusCode::OK);
    known_code(&state).await;
    let (s, v) = confirm(&app, &a.t, json!(CODE), json!(null)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // The code in the old mailbox is gone.
    assert_eq!(count(&state, "SELECT COUNT(*) FROM email_tokens").await, 0);
    assert_eq!(send().await, "c2@example.com");
}

#[tokio::test]
async fn a_change_started_without_mail_starts_again_with_it() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "m1@example.com").await;
    let (_, v) = start(&app, &a, "m1@example.com", "m2@example.com").await;
    assert_eq!((&v["code_required"], &v["seq"]), (&json!(false), &json!(1)));
    email_on(&state, 1);
    is(
        &confirm(&app, &a.t, json!(null), json!(null)).await,
        StatusCode::BAD_REQUEST,
        "expired",
    );
    assert_eq!(synced(&app, &a.t).await["user"]["email"], "m1@example.com");
}

#[tokio::test]
async fn a_change_and_a_registration_never_both_get_an_address() {
    let (app, state) = app_with_state().await;
    for n in 0..4 {
        let old = format!("r{n}@example.com");
        let new = format!("n{n}@example.com");
        let a = user(&app, &old).await;
        // Both want the new address.
        let registering = almost_registered(&app, &state, &new).await;
        let (s, v) = start(&app, &a, &old, &new).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        let (c, r) = tokio::join!(
            confirm(&app, &a.t, json!(null), json!(null)),
            finish(&app, registering)
        );
        let won = [c.0, r.0].iter().filter(|s| **s == StatusCode::OK).count();
        assert_eq!(won, 1, "{c:?} {r:?}");
        let lost = if c.0 == StatusCode::OK { &r } else { &c };
        is(lost, StatusCode::CONFLICT, "account_exists");

        // The account leaves an address someone is registering.
        let b = user(&app, &format!("q{n}@example.com")).await;
        let left = format!("q{n}@example.com");
        let registering = almost_registered(&app, &state, &left).await;
        let (s, _) = start(&app, &b, &left, &format!("p{n}@example.com")).await;
        assert_eq!(s, StatusCode::OK);
        let (c, r) = tokio::join!(
            confirm(&app, &b.t, json!(null), json!(null)),
            finish(&app, registering)
        );
        assert_eq!(c.0, StatusCode::OK, "{c:?}");
        is(&r, StatusCode::CONFLICT, "account_exists");
    }
    // One account per address, now or before.
    let twice: i64 = count(
        &state,
        "SELECT COUNT(*) FROM former_emails f JOIN users u ON u.email = f.email",
    )
    .await;
    assert_eq!(twice, 0);
}

/// The order inside the two transactions ("write first, then read `former_emails`"): one
/// that waits for an account leaving the address sees its reservation when it goes on.
#[tokio::test]
async fn an_address_left_at_the_same_moment_is_reserved() {
    let (app, state) = app_with_state().await;
    for by_registering in [true, false] {
        let old = format!("left-{by_registering}@example.com");
        let a = user(&app, &old).await;
        let b = user(&app, &format!("b-{old}")).await;
        let registering = almost_registered(&app, &state, &old).await;
        sqlx::query(
            "INSERT INTO email_changes (user_id, id, email, attempts, expires_at)
             VALUES ($1, $1, $2, 0, 9999999999)",
        )
        .bind(&b.id)
        .bind(&old)
        .execute(&state.db)
        .await
        .unwrap();
        let mut leaving = state.db.begin().await.unwrap();
        for (sql, value) in [
            (
                "UPDATE users SET email = $2 WHERE id = $1",
                format!("gone-{old}"),
            ),
            (
                "INSERT INTO former_emails (user_id, email, changed_at) VALUES ($1, $2, 1)",
                old.clone(),
            ),
        ] {
            sqlx::query(sql)
                .bind(&a.id)
                .bind(value)
                .execute(&mut *leaving)
                .await
                .unwrap();
        }
        let (app2, t) = (app.clone(), b.t.clone());
        let taking = tokio::spawn(async move {
            if by_registering {
                finish(&app2, registering).await
            } else {
                confirm(&app2, &t, json!(null), json!(null)).await
            }
        });
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        leaving.commit().await.unwrap();
        is(
            &taking.await.unwrap(),
            StatusCode::CONFLICT,
            "account_exists",
        );
    }
    let twice = count(
        &state,
        "SELECT COUNT(*) FROM former_emails f JOIN users u ON u.email = f.email",
    )
    .await;
    assert_eq!(twice, 0);
}

/// The account's row comes first in the switch, as in a password change: the two never wait
/// for each other, and a change started with the old password ends with it.
#[tokio::test]
async fn a_password_change_at_the_same_moment_ends_the_change() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "lock1@example.com").await;
    let (s, _) = start(&app, &a, "lock1@example.com", "lock2@example.com").await;
    assert_eq!(s, StatusCode::OK);
    // What `keys_finish` does, in its order.
    let mut keys = state.db.begin().await.unwrap();
    sqlx::query("UPDATE users SET updated_at = updated_at WHERE id = $1")
        .bind(&a.id)
        .execute(&mut *keys)
        .await
        .unwrap();
    let (app2, t) = (app.clone(), a.t.clone());
    let confirming =
        tokio::spawn(async move { confirm(&app2, &t, json!(null), json!(null)).await });
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    sqlx::query("DELETE FROM email_changes WHERE user_id = $1")
        .bind(&a.id)
        .execute(&mut *keys)
        .await
        .unwrap();
    keys.commit().await.unwrap();
    is(
        &confirming.await.unwrap(),
        StatusCode::BAD_REQUEST,
        "expired",
    );
    assert_eq!(
        synced(&app, &a.t).await["user"]["email"],
        "lock1@example.com"
    );
}

/// An account deleted while its address changes leaves no address reserved for nobody.
#[tokio::test]
async fn deleting_the_account_during_a_change_frees_the_address() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "del1@example.com").await;
    // The end of a switch, not committed yet.
    let mut switching = state.db.begin().await.unwrap();
    for stmt in [
        "UPDATE users SET email = 'del2@example.com' WHERE id = $1",
        "INSERT INTO former_emails (user_id, email, changed_at) VALUES ($1, 'del1@example.com', 1)",
    ] {
        sqlx::query(stmt)
            .bind(&a.id)
            .execute(&mut *switching)
            .await
            .unwrap();
    }
    let (state2, id) = (state.clone(), a.id.clone());
    let deleting = tokio::spawn(async move {
        let event = crate::events::Event::new("account.deleted");
        crate::account::delete_user(&state2, &id, event).await
    });
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    switching.commit().await.unwrap();
    assert!(deleting.await.unwrap().is_ok());
    assert_eq!(count(&state, "SELECT COUNT(*) FROM users").await, 0);
    assert_eq!(count(&state, "SELECT COUNT(*) FROM former_emails").await, 0);
    register(&app, "del1@example.com", PW).await;
}

#[tokio::test]
async fn databases_from_versions_18_and_20_get_the_change() {
    for version in [18, 20] {
        let mut config = test_config().await;
        let dir = on_disk(&mut config);
        let state = App::new(config.clone()).await.unwrap();
        let app = crate::router(state.clone());
        let a = user(&app, "mig@example.com").await;
        for &stmt in undo_to(version) {
            sqlx::query(stmt).execute(&state.db).await.unwrap();
        }
        drop(app);
        state.db.close().await;
        drop(state);
        let state = App::new(config).await.unwrap();
        let app = crate::router(state.clone());
        assert_eq!(
            sync_email(&app, &a.t, "desktop/0.20.1").await,
            "mig@example.com"
        );
        change(&app, &a, "mig@example.com", "mig2@example.com").await;
        assert_eq!(
            sync_email(&app, &a.t, "desktop/0.20.1").await,
            "mig@example.com"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
