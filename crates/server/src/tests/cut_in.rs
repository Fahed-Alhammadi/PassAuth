//! Another write lands between what a request read and what it writes. Each test holds that
//! write open (a row lock on PostgreSQL, the turn to write on SQLite) until the request
//! waits for it, so the order is the same every time.

use std::time::Duration;

use super::*;
use crate::pool::WriteTx;
use crate::twofactor;

const PW_CUT: &str = "pw-cut-in-123";

async fn on_file() -> (Router, AppState, std::path::PathBuf) {
    let mut config = test_config().await;
    let dir = on_disk(&mut config);
    let state = App::new(config).await.unwrap();
    (crate::router(state.clone()), state, dir)
}

/// The answer to `request` when `other` is committed only once it waits for that write.
async fn after<F>(other: WriteTx, request: F) -> (StatusCode, Value)
where
    F: Future<Output = (StatusCode, Value)> + Send + 'static,
{
    let request = tokio::spawn(request);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!request.is_finished(), "it didn't wait for the other write");
    other.commit().await.unwrap();
    request.await.unwrap()
}

/// The hour's wrong passwords are used up while the right one is on its way: it gets the
/// answer every password gets then, so guesses sent all at once aren't worth more.
#[tokio::test]
async fn a_right_send_password_counts_only_within_the_hours_guesses() {
    let (app, state, dir) = on_file().await;
    register(&app, "ci-s@example.com", PW_CUT).await;
    let t = token(&app, "ci-s@example.com", PW_CUT).await;
    let password =
        json!({ "access_salt": "sendpw-v1$salt-salt", "access_verifier": "right-verifier" });
    let send = new_send(&app, &t, password).await;
    let id = send["id"].as_str().unwrap().to_owned();
    let wrong = async |n: i64| {
        let mut tx = state.db.begin().await.unwrap();
        sqlx::query("UPDATE sends SET wrong_passwords = $1, wrong_since = $2")
            .bind(n)
            .bind(crate::db::now())
            .execute(&mut *tx)
            .await
            .unwrap();
        tx
    };
    let open = |ip: &'static str| {
        let (app, id) = (app.clone(), id.clone());
        async move { open_send(&app, ip, &id, Some("right-verifier")).await }
    };
    let (s, v) = after(wrong(100).await, open("192.0.2.1")).await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::TOO_MANY_REQUESTS, &json!("rate_limited")),
        "{v}"
    );
    assert_eq!(my_send(&app, &t, &id).await["views"], 0);
    sqlx::query("UPDATE sends SET wrong_passwords = 0")
        .execute(&state.db)
        .await
        .unwrap();
    // One guess left is enough, and right passwords use none.
    let (s, v) = after(wrong(99).await, open("192.0.2.2")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    for ip in ["192.0.2.3", "192.0.2.4"] {
        assert_eq!(open(ip).await.0, StatusCode::OK);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A Send edited while someone opens it: name and text belong together.
#[tokio::test]
async fn an_opened_send_has_the_name_of_its_text() {
    let (app, state, dir) = on_file().await;
    register(&app, "ci-n@example.com", PW_CUT).await;
    let t = token(&app, "ci-n@example.com", PW_CUT).await;
    let send = new_send(&app, &t, json!({})).await;
    let id = send["id"].as_str().unwrap().to_owned();
    let mut tx = state.db.begin().await.unwrap();
    sqlx::query("UPDATE sends SET name = 'new-name', data = 'new-data'")
        .execute(&mut *tx)
        .await
        .unwrap();
    let app2 = app.clone();
    let (s, v) = after(
        tx,
        async move { open_send(&app2, "192.0.2.1", &id, None).await },
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        (&v["name"], &v["data"]),
        (&json!("new-name"), &json!("new-data"))
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The first writes of a request that takes a two-step method away: the account's row, then
/// the method.
async fn taking_away(state: &AppState, user: &str, provider: &str) -> WriteTx {
    let mut tx = state.db.begin().await.unwrap();
    sqlx::query("UPDATE users SET updated_at = updated_at WHERE id = $1")
        .bind(user)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("DELETE FROM two_factor WHERE user_id = $1 AND provider = $2")
        .bind(user)
        .bind(provider)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx
}

/// Two methods turned off at once: neither request may count on the other's method. (Only
/// PostgreSQL ran them side by side.)
#[tokio::test]
async fn two_methods_turned_off_at_once_leave_the_required_one() {
    let (app, state, dir) = on_file().await;
    let email = "ci-2@example.com";
    register(&app, email, PW_CUT).await;
    let t = token(&app, email, PW_CUT).await;
    let id = user_id(&app, &t).await;
    let key = add_security_key(&app, email, PW_CUT, &t).await.id();
    let confirmed = || reauth_token(&app, email, PW_CUT, &t);
    let off = |path: String, reauth: String| {
        let (app, t) = (app.clone(), t.clone());
        async move {
            let headers = [("x-reauth-token", reauth.as_str())];
            call_with(&app, Method::DELETE, &path, Some(&t), &headers, json!(null)).await
        }
    };
    let rows = async || -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM two_factor")
            .fetch_one(&state.db)
            .await
            .unwrap()
    };
    let require = |on: bool| admin_set(&app, json!({ "require_two_step": on }));
    require(true).await;
    for path in [
        format!("/api/account/2fa/passkey/{key}"),
        "/api/account/2fa/email".into(),
    ] {
        add_email_codes(&state, &id).await;
        let request = off(path.clone(), confirmed().await);
        let other = if path.ends_with("email") {
            "passkey"
        } else {
            "email"
        };
        let (s, v) = after(taking_away(&state, &id, other).await, request).await;
        assert_eq!(
            (s, &v["error"]),
            (StatusCode::FORBIDDEN, &json!("two_step_required")),
            "{path}: {v}"
        );
    }
    // Nothing required: with the last method the recovery codes go too.
    require(false).await;
    sqlx::query("DELETE FROM two_factor WHERE provider <> 'recovery'")
        .execute(&state.db)
        .await
        .unwrap();
    add_email_codes(&state, &id).await;
    add_totp(&app, email, PW_CUT, &t).await;
    let request = off("/api/account/2fa/email".into(), confirmed().await);
    let (s, v) = after(taking_away(&state, &id, "totp").await, request).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(rows().await, 0, "recovery codes without a method");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An authenticator set up anew while the code of the one before is checked, and one turned
/// on while another setup begins: only what was checked is ever on, and stays on.
#[tokio::test]
async fn an_authenticator_is_on_only_with_the_secret_that_was_checked() {
    let (app, state, dir) = on_file().await;
    let email = "ci-t@example.com";
    register(&app, email, PW_CUT).await;
    let t = token(&app, email, PW_CUT).await;
    let id = user_id(&app, &t).await;
    let path = "/api/account/2fa/totp/setup";
    let setup = ok(&app, Method::POST, path, &t, json!({})).await;
    let first = Totp::parse(setup["uri"].as_str().unwrap()).unwrap();
    let enabled = async || -> i64 {
        sqlx::query_scalar("SELECT enabled FROM two_factor WHERE provider = 'totp'")
            .fetch_one(&state.db)
            .await
            .unwrap()
    };

    let reauth = reauth_token(&app, email, PW_CUT, &t).await;
    let mut again = state.db.begin().await.unwrap();
    twofactor::upsert(
        &mut again,
        &id,
        twofactor::TOTP,
        r#"{"secret":"JBSWY3DPEHPK3PXP"}"#,
        false,
    )
    .await
    .unwrap();
    let body = json!({ "code": first.generate(crate::db::now() as u64) });
    let (app2, t2) = (app.clone(), t.clone());
    let (s, v) = after(again, async move {
        let headers = [("x-reauth-token", reauth.as_str())];
        let path = "/api/account/2fa/totp/enable";
        call_with(&app2, Method::POST, path, Some(&t2), &headers, body).await
    })
    .await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::BAD_REQUEST, &json!("expired")),
        "{v}"
    );
    assert_eq!(enabled().await, 0);

    let mut on = state.db.begin().await.unwrap();
    sqlx::query("UPDATE two_factor SET enabled = 1 WHERE provider = 'totp'")
        .execute(&mut *on)
        .await
        .unwrap();
    let (app2, t2) = (app.clone(), t.clone());
    let (s, v) = after(on, async move {
        call(&app2, Method::POST, path, Some(&t2), json!({})).await
    })
    .await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::CONFLICT, &json!("already_enabled")),
        "{v}"
    );
    assert_eq!(enabled().await, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Another request of the account, holding its row, has just run `statements` (`$1`: the
/// account's id).
async fn holding(state: &AppState, user: &str, statements: &[&'static str]) -> WriteTx {
    let mut tx = state.db.begin().await.unwrap();
    for &stmt in [
        &["UPDATE users SET updated_at = updated_at WHERE id = $1"],
        statements,
    ]
    .concat()
    .iter()
    {
        sqlx::query(stmt)
            .bind(user)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    tx
}

/// What the account has of `two_factor`, in order.
async fn methods(state: &AppState) -> Vec<String> {
    sqlx::query_scalar("SELECT provider FROM two_factor ORDER BY provider")
        .fetch_all(&state.db)
        .await
        .unwrap()
}

const ALL_OFF: &str = "DELETE FROM two_factor WHERE user_id = $1";

/// New recovery codes while the last method goes: none are left behind without a method.
#[tokio::test]
async fn recovery_codes_are_not_made_for_a_method_just_turned_off() {
    let (app, state, dir) = on_file().await;
    let email = "ci-r@example.com";
    register(&app, email, PW_CUT).await;
    let t = token(&app, email, PW_CUT).await;
    let id = user_id(&app, &t).await;
    enable_totp(&app, email, PW_CUT, &t).await;
    let reauth = reauth_token(&app, email, PW_CUT, &t).await;
    let other = holding(&state, &id, &[ALL_OFF]).await;
    let (s, v) = after(other, async move {
        let headers = [("x-reauth-token", reauth.as_str())];
        let path = "/api/account/2fa/recovery";
        call_with(&app, Method::POST, path, Some(&t), &headers, json!({})).await
    })
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(methods(&state).await, [""; 0]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Email codes turned on while the only other method goes, and the recovery codes with it:
/// they come with new ones.
#[tokio::test]
async fn email_codes_turned_on_as_the_last_method_goes_bring_recovery_codes() {
    let (app, state, dir) = on_file().await;
    let email = "ci-e@example.com";
    register(&app, email, PW_CUT).await;
    let t = token(&app, email, PW_CUT).await;
    let id = user_id(&app, &t).await;
    enable_totp(&app, email, PW_CUT, &t).await;
    let code = twofactor::issue_email_code(&state.db, &id, "2fa-setup")
        .await
        .unwrap();
    let reauth = reauth_token(&app, email, PW_CUT, &t).await;
    let other = holding(&state, &id, &[ALL_OFF]).await;
    let (s, v) = after(other, async move {
        let headers = [("x-reauth-token", reauth.as_str())];
        let path = "/api/account/2fa/email/enable";
        let body = json!({ "code": code });
        call_with(&app, Method::POST, path, Some(&t), &headers, body).await
    })
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["recovery_codes"].is_array(), "{v}");
    assert_eq!(methods(&state).await, ["email", "recovery"]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The admin resets two-step login while the account turns a method on: it goes too.
#[tokio::test]
async fn an_admins_reset_takes_a_method_just_turned_on() {
    let (app, state, dir) = on_file().await;
    let email = "ci-a@example.com";
    register(&app, email, PW_CUT).await;
    let t = token(&app, email, PW_CUT).await;
    let id = user_id(&app, &t).await;
    let on = "INSERT INTO two_factor (user_id, provider, data, enabled, last_used)
              VALUES ($1, 'email', '{}', 1, 0)";
    let other = holding(&state, &id, &[on]).await;
    let (s, v) = after(other, async move {
        let path = format!("/api/admin/users/{id}/two-factor/reset");
        call(&app, Method::POST, &path, Some("test-admin"), json!({})).await
    })
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(methods(&state).await, [""; 0]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A security key finishing its setup next to the one that takes the last place.
#[tokio::test]
async fn security_keys_set_up_at_once_stay_within_the_limit() {
    let (app, state, dir) = on_file().await;
    let email = "ci-k@example.com";
    register(&app, email, PW_CUT).await;
    let t = token(&app, email, PW_CUT).await;
    let id = user_id(&app, &t).await;
    let reauth = reauth_token(&app, email, PW_CUT, &t).await;
    let headers = [("x-reauth-token", reauth.as_str())];
    let path = "/api/account/2fa/passkey/register/start";
    let (s, start) = call_with(&app, Method::POST, path, Some(&t), &headers, json!({})).await;
    assert_eq!(s, StatusCode::OK, "{start}");
    for n in 1..crate::passkeys::MAX_PER_USER {
        sqlx::query(
            "INSERT INTO passkey_credentials (id, user_id, name, credential, created_at)
             VALUES ($1, $2, 'Key', '{}', 1)",
        )
        .bind(n.to_string())
        .bind(&id)
        .execute(&state.db)
        .await
        .unwrap();
    }
    let last = "INSERT INTO passkey_credentials (id, user_id, name, credential, created_at)
                VALUES ('last', $1, 'Key', '{}', 1)";
    let other = holding(&state, &id, &[last]).await;
    let (_, credential) = SoftKey::create(&start["options"]);
    let body = json!({ "registration_id": start["registration_id"], "name": "Key", "credential": credential });
    let (s, v) = after(other, async move {
        let path = "/api/account/2fa/passkey/register/finish";
        call(&app, Method::POST, path, Some(&t), body).await
    })
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The address of an account made without the invitation's link is confirmed while the
/// invited person's registration, with the link, is about to replace it: it stays.
#[tokio::test]
async fn an_account_confirmed_just_now_is_not_replaced() {
    let (app, state, dir) = on_file().await;
    let (id, token) = super::invites::squatted(&app, &state).await;
    let begun = super::invites::init(&app, "new@example.com", Some(&token)).await;
    let confirmed = "UPDATE users SET email_verified = 1 WHERE id = $1";
    let other = holding(&state, &id, &[confirmed]).await;
    let (s, v) = after(
        other,
        async move { super::invites::complete(&app, begun).await },
    )
    .await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::CONFLICT, &json!("account_exists")),
        "{v}"
    );
    let there: String = sqlx::query_scalar("SELECT id FROM users")
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!(there, id);
    let _ = std::fs::remove_dir_all(&dir);
}
