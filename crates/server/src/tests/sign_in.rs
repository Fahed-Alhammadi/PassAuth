//! Sign-in under pressure: a password changed while a sign-in is on its way, tries made
//! at the same moment, lost answers to a refresh, alerts for new devices, and the admin
//! page's own two-step codes.

use futures_util::future::join_all;

use super::*;
use crate::state::{DeviceInfo, PendingTwoFactor};
use crate::{admin_security, twofactor};

/// A password sign-in up to its last request: the body of `login/finish`.
async fn begin(app: &Router, email: &str, pw: &str) -> Value {
    let (_, pre) = call(
        app,
        Method::POST,
        "/api/auth/prelogin",
        None,
        json!({ "email": email }),
    )
    .await;
    let kdf: KdfParams = serde_json::from_value(pre["kdf"].clone()).unwrap();
    let master =
        derive_master_keys(pw, None, pre["account_id"].as_str().unwrap(), &kdf, false).unwrap();
    let start = opaque::login_start(&master.login).unwrap();
    let (s, resp) = call(
        app,
        Method::POST,
        "/api/auth/login/start",
        None,
        json!({ "email": email, "message": start.message }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{resp}");
    let message = opaque::login_finish(
        &start.state,
        &master.login,
        resp["message"].as_str().unwrap(),
    )
    .unwrap();
    json!({
        "login_id": resp["login_id"], "message": message,
        "device": { "id": "d-late", "name": "Late", "kind": "cli" },
    })
}

async fn finish(app: &Router, token: Option<&str>, body: Value) -> (StatusCode, Value) {
    call(app, Method::POST, "/api/auth/login/finish", token, body).await
}

async fn verify(app: &Router, token: &Value, provider: &str, code: &str) -> (StatusCode, Value) {
    call(
        app,
        Method::POST,
        "/api/auth/2fa/verify",
        None,
        json!({ "two_factor_token": token, "provider": provider, "code": code }),
    )
    .await
}

async fn sessions(state: &AppState) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&state.db)
        .await
        .unwrap()
}

/// What a password change stores, without the calls that also drop what is in memory: a
/// sign-in in the middle of its last request sees exactly this.
async fn replace_record(state: &AppState) {
    sqlx::query("UPDATE users SET opaque_record = 'another'")
        .execute(&state.db)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_password_change_ends_sign_ins_begun_with_the_old_one() {
    let (app, state) = app_with_state().await;
    let (email, pw) = ("change@example.com", "old-password-1");
    register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let open = begin(&app, email, pw).await;
    let mut confirm = begin(&app, email, pw).await;
    confirm["purpose"] = "reauth".into();
    let fresh = reauth_token(&app, email, pw, &t).await;
    let (s, v) = change_keys(&app, email, pw, &t, |_| {}).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(sessions(&state).await, 1);
    let (s, _) = finish(&app, None, open).await;
    assert!(s.is_client_error(), "{s}");
    let (s, _) = finish(&app, Some(&t), confirm).await;
    assert!(s.is_client_error(), "{s}");
    let (s, v) = call_with(
        &app,
        Method::DELETE,
        "/api/account",
        Some(&t),
        &[("x-reauth-token", &fresh)],
        json!(null),
    )
    .await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::FORBIDDEN, &json!("reauth_required")),
        "a confirmation of the old password"
    );
    assert_eq!(sessions(&state).await, 1);
}

/// The same when the change lands after the sign-in left memory: its record decides.
#[tokio::test]
async fn a_sign_in_proven_against_a_replaced_record_gets_nothing() {
    let (app, state) = app_with_state().await;
    let (email, pw) = ("record@example.com", "old-password-1");
    register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let open = begin(&app, email, pw).await;
    let mut confirm = begin(&app, email, pw).await;
    confirm["purpose"] = "reauth".into();
    let recovery = enable_totp(&app, email, pw, &t).await;
    let (_, waiting) = login(&app, email, pw, "d-two").await;
    assert_eq!(waiting["two_factor_required"], true);
    replace_record(&state).await;

    let (s, v) = verify(&app, &waiting["two_factor_token"], "recovery", &recovery[0]).await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_credentials"))
    );
    let (s, v) = finish(&app, Some(&t), confirm).await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_credentials"))
    );
    sqlx::query("DELETE FROM two_factor")
        .execute(&state.db)
        .await
        .unwrap();
    let (s, v) = finish(&app, None, open).await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_credentials"))
    );
    assert_eq!(sessions(&state).await, 1);
}

/// Sign-ins of the account waiting for their two-step code.
async fn waiting(state: &AppState, email: &str, n: usize) -> Vec<Value> {
    let (id, record): (String, String) =
        sqlx::query_as("SELECT id, opaque_record FROM users WHERE email = $1")
            .bind(email)
            .fetch_one(&state.db)
            .await
            .unwrap();
    (0..n)
        .map(|_| {
            let pending = PendingTwoFactor {
                user_id: id.clone(),
                record: record.clone(),
                email: email.into(),
                device: DeviceInfo {
                    id: "d-many".into(),
                    name: "Many".into(),
                    kind: "cli".into(),
                },
                attempts: 0,
                passkey: None,
                key_context: None,
            };
            json!(state.two_factor.insert(pending, 300))
        })
        .collect()
}

async fn wrong_codes_counted(state: &AppState) -> i64 {
    stored_events(state)
        .await
        .iter()
        .filter(|e| e["type"] == "auth.signin_failed" && e["data"]["reason"] == "two_step")
        .map(|e| e["data"]["count"].as_i64().unwrap())
        .sum()
}

/// Guesses sent at the same moment, each with a sign-in of its own, get no more tries
/// than guesses one after the other.
#[tokio::test]
async fn two_step_guesses_at_once_share_the_hourly_limit() {
    let (app, state) = app_with_state().await;
    let (email, pw) = ("burst@example.com", "pw-burst-12");
    register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let recovery = enable_totp(&app, email, pw, &t).await;
    let tokens = waiting(&state, email, 31).await;
    join_all(
        tokens[..30]
            .iter()
            .map(|t| verify(&app, t, "recovery", "WRONG-WRONG")),
    )
    .await;
    assert_eq!(wrong_codes_counted(&state).await, 10);
    let events = stored_events(&state).await;
    assert_eq!(of_type(&events, "auth.two_step_locked").len(), 1);
    let (s, _) = verify(&app, &tokens[30], "recovery", &recovery[0]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
}

/// No try is free (all being checked, or the admin lowered the limit): 429, and the same
/// sign-in goes on afterwards, without the master password again.
#[tokio::test]
async fn a_sign_in_without_a_free_try_goes_on_later() {
    let (app, state) = app_with_state().await;
    let (email, pw) = ("full@example.com", "pw-full-1234");
    register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let id = user_id(&app, &t).await;
    let recovery = enable_totp(&app, email, pw, &t).await;
    let waiting = waiting(&state, email, 1).await.remove(0);
    for _ in 0..10 {
        let left = twofactor::reserve_attempt(&state.db, &id, 10)
            .await
            .unwrap();
        assert_eq!(left, None);
    }
    let (s, v) = verify(&app, &waiting, "recovery", &recovery[0]).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    twofactor::release_attempt(&state.db, &id).await.unwrap();
    let (s, v) = verify(&app, &waiting, "recovery", &recovery[0]).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// The last try allowed may still be the right one: no pause, no alert, and the count
/// starts again. A request that checks nothing isn't counted.
#[tokio::test]
async fn a_right_code_on_the_last_try_is_no_lockout() {
    let (app, state) = app_with_state().await;
    let (email, pw) = ("tenth@example.com", "pw-tenth-12");
    register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let recovery = enable_totp(&app, email, pw, &t).await;
    let tokens = waiting(&state, email, 16).await;
    for t in &tokens[..9] {
        assert_eq!(
            verify(&app, t, "recovery", "WRONG").await.0,
            StatusCode::BAD_REQUEST
        );
    }
    for t in &tokens[9..15] {
        let (s, v) = verify(&app, t, "carrier-pigeon", "1").await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    let (s, v) = verify(&app, &tokens[15], "recovery", &recovery[0]).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(of_type(&stored_events(&state).await, "auth.two_step_locked").is_empty());
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM two_factor_failures")
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

/// Whether a checked code could be used up.
async fn spend(
    db: &crate::db::Db,
    user: &str,
    proof: Option<twofactor::Proof>,
) -> crate::error::ApiResult<bool> {
    let Some(proof) = proof else {
        return Ok(false);
    };
    let mut tx = db.begin().await?;
    let done = proof.spend(&mut tx, user).await?;
    tx.commit().await?;
    Ok(done)
}

#[tokio::test]
async fn one_time_codes_work_once_also_at_the_same_moment() {
    let (app, state) = app_with_state().await;
    let (email, pw) = ("once@example.com", "pw-once-123");
    register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let id = user_id(&app, &t).await;
    let recovery = enable_totp(&app, email, pw, &t).await;
    let used = |codes: Vec<String>| {
        let (db, id) = (state.db.clone(), id.clone());
        async move {
            join_all(codes.iter().map(async |c| {
                let proof = twofactor::check(&db, &id, twofactor::RECOVERY, c).await?;
                spend(&db, &id, proof).await
            }))
            .await
            .into_iter()
            .map(Result::unwrap)
            .filter(|ok| *ok)
            .count()
        }
    };
    assert_eq!(used(vec![recovery[0].clone(); 4]).await, 1, "one code");
    assert_eq!(used(recovery[1..4].to_vec()).await, 3, "different codes");
    assert_eq!(used(recovery[..4].to_vec()).await, 0, "none came back");
    let account = ok(&app, Method::GET, "/api/account", &t, json!(null)).await;
    assert_eq!(account["recovery_codes_left"], 6);

    // Emailed codes: five tries, however they arrive, and one use.
    add_email_codes(&state, &id).await;
    let email_code = |code: String| {
        let (db, id) = (state.db.clone(), id.clone());
        async move {
            let proof = twofactor::check_email_code(&db, &id, "2fa", &code)
                .await
                .unwrap();
            spend(&db, &id, proof).await.unwrap()
        }
    };
    let code = twofactor::issue_email_code(&state.db, &id, "2fa")
        .await
        .unwrap();
    let hits = join_all((0..4).map(|_| email_code(code.clone()))).await;
    assert_eq!(hits.iter().filter(|h| **h).count(), 1);
    let code = twofactor::issue_email_code(&state.db, &id, "2fa")
        .await
        .unwrap();
    join_all((0..5).map(|_| email_code("nope".into()))).await;
    let tries: i64 = sqlx::query_scalar("SELECT attempts FROM email_tokens WHERE user_id = $1")
        .bind(&id)
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!(tries, 5);
    assert!(!email_code(code).await, "no tries left");
}

/// One request for an emailed code too many is refused, and the sign-in goes on.
#[tokio::test]
async fn asking_for_too_many_codes_keeps_the_sign_in() {
    let (app, state) = app_with_state().await;
    let (email, pw) = ("again@example.com", "pw-again-12");
    register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let id = user_id(&app, &t).await;
    let mut conn = state.db.writer().await.unwrap();
    twofactor::upsert(&mut conn, &id, twofactor::EMAIL, "{}", true)
        .await
        .unwrap();
    drop(conn);
    let waiting = waiting(&state, email, 1).await.remove(0);
    let send = || {
        call(
            &app,
            Method::POST,
            "/api/auth/2fa/email",
            None,
            json!({ "two_factor_token": waiting }),
        )
    };
    for _ in 0..5 {
        assert_eq!(send().await.0, StatusCode::OK);
    }
    assert_eq!(send().await.0, StatusCode::TOO_MANY_REQUESTS);
    let code = twofactor::issue_email_code(&state.db, &id, "2fa")
        .await
        .unwrap();
    let (s, v) = verify(&app, &waiting, "email", &code).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn setup_codes_by_email_are_limited_per_account() {
    let (app, state) = app_with_state().await;
    admin_email::email_on(&state, 1);
    let mut accounts = Vec::new();
    for email in ["flood-a@example.com", "flood-b@example.com"] {
        register(&app, email, "pw-flood-12").await;
        accounts.push(token(&app, email, "pw-flood-12").await);
    }
    let setup = |t: String| {
        let app = app.clone();
        async move {
            let path = "/api/account/2fa/email/setup";
            call(&app, Method::POST, path, Some(&t), json!(null))
                .await
                .0
        }
    };
    for _ in 0..5 {
        assert_eq!(setup(accounts[0].clone()).await, StatusCode::OK);
    }
    assert_eq!(
        setup(accounts[0].clone()).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(setup(accounts[1].clone()).await, StatusCode::OK);
}

#[tokio::test]
async fn names_are_counted_in_letters_not_bytes() {
    let app = app().await;
    register(&app, "name@example.com", "pw-name-1234").await;
    let t = token(&app, "name@example.com", "pw-name-1234").await;
    let rename = |name: String| {
        call(
            &app,
            Method::PUT,
            "/api/account/profile",
            Some(&t),
            json!({ "name": name }),
        )
    };
    let sixty = "\u{0645}".repeat(60);
    let (s, v) = rename(sixty.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let account = ok(&app, Method::GET, "/api/account", &t, json!(null)).await;
    assert_eq!(account["name"], sixty);
    let (s, _) = rename("\u{0645}".repeat(101)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

fn new_device_mails(state: &AppState, email: &str) -> usize {
    let outbox = state.mailer.outbox.lock().unwrap();
    outbox
        .iter()
        .filter(|(to, subject, _)| to == email && subject == "New sign-in to your PassAuth account")
        .count()
}

/// Only an account's very first sign-in sends no new-device email, not one after all
/// its devices were forgotten; accounts from before the update count as signed in.
#[tokio::test]
async fn a_dormant_account_still_hears_about_a_new_device() {
    let (app, state) = app_with_state().await;
    let (email, pw) = ("dormant@example.com", "pw-dormant-1");
    register(&app, email, pw).await;
    login(&app, email, pw, "d1").await;
    assert_eq!(new_device_mails(&state, email), 0, "the first sign-in");
    login(&app, email, pw, "d1").await;
    assert_eq!(new_device_mails(&state, email), 0, "a known device");
    for table in [
        "DELETE FROM sessions",
        "DELETE FROM devices",
        "DELETE FROM events",
    ] {
        sqlx::query(table).execute(&state.db).await.unwrap();
    }
    login(&app, email, pw, "d2").await;
    assert_eq!(new_device_mails(&state, email), 1);
}

#[tokio::test]
async fn accounts_from_before_the_update_count_as_signed_in() {
    let mut config = test_config().await;
    let dir = on_disk(&mut config);
    let state = App::new(config.clone()).await.unwrap();
    let app = crate::router(state.clone());
    register(&app, "before@example.com", "pw-before-12").await;
    // Back to the schema of migration 18.
    for &stmt in undo_to(18) {
        sqlx::query(stmt).execute(&state.db).await.unwrap();
    }
    drop(app);
    state.db.close().await;
    drop(state);
    let state = App::new(config).await.unwrap();
    let app = crate::router(state.clone());
    let (s, _) = login(&app, "before@example.com", "pw-before-12", "d1").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(new_device_mails(&state, "before@example.com"), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

// --------------------------------------------------------- refresh retries

async fn refresh(app: &Router, token: &Value) -> (StatusCode, Value) {
    call(
        app,
        Method::POST,
        "/api/auth/refresh",
        None,
        json!({ "refresh_token": token }),
    )
    .await
}

async fn works(app: &Router, tokens: &Value) -> bool {
    let access = tokens["access_token"].as_str();
    let (s, _) = call(app, Method::GET, "/api/account", access, json!(null)).await;
    s == StatusCode::OK
}

/// A signed-in account with one refresh behind it whose answer got lost: (the token the
/// app still has, the lost answer).
async fn lost_answer(app: &Router, email: &str) -> (Value, Value) {
    register(app, email, "pw-lost-1234").await;
    let (_, l) = login(app, email, "pw-lost-1234", "d").await;
    let (s, lost) = refresh(app, &l["refresh_token"]).await;
    assert_eq!(s, StatusCode::OK);
    (l["refresh_token"].clone(), lost)
}

#[tokio::test]
async fn a_refresh_whose_answer_got_lost_can_be_retried() {
    let (app, state) = app_with_state().await;
    let (old, lost) = lost_answer(&app, "retry@example.com").await;
    let (s, again) = refresh(&app, &old).await;
    assert_eq!(s, StatusCode::OK, "{again}");
    assert!(!works(&app, &lost).await, "the lost tokens were replaced");
    assert!(works(&app, &again).await);
    let events = stored_events(&state).await;
    assert_eq!(of_type(&events, "session.refresh_retried").len(), 1);
    assert!(of_type(&events, "session.revoked").is_empty());
    // The new tokens are in use: the old one now means it leaked.
    assert_eq!(refresh(&app, &old).await.0, StatusCode::UNAUTHORIZED);
    assert!(!works(&app, &again).await, "session revoked");
    assert_eq!(sessions(&state).await, 0);
}

/// Whoever got the tokens a retry replaced reveals the theft by using them, however
/// often the session was refreshed since.
#[tokio::test]
async fn a_replaced_refresh_token_revokes_the_session() {
    let (app, state) = app_with_state().await;
    let (old, lost) = lost_answer(&app, "spent@example.com").await;
    let (_, again) = refresh(&app, &old).await;
    assert!(works(&app, &again).await);
    let (s, later) = refresh(&app, &again["refresh_token"]).await;
    assert_eq!(s, StatusCode::OK);
    assert!(works(&app, &later).await);
    assert_eq!(
        refresh(&app, &lost["refresh_token"]).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(sessions(&state).await, 0);
    let events = stored_events(&state).await;
    let revoked = of_type(&events, "session.revoked");
    assert_eq!(revoked[0]["data"]["reason"], "refresh_token_reused");
    sqlx::query(crate::SWEEP_SPENT_TOKENS)
        .execute(&state.db)
        .await
        .unwrap();
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM spent_refresh_tokens")
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

/// No retry once one of the new tokens was used, a minute after the rotation, after
/// three of them, or for a refresh from before the update.
#[tokio::test]
async fn refresh_retries_have_strict_limits() {
    let (app, state) = app_with_state().await;
    let (old, new) = lost_answer(&app, "strict-a@example.com").await;
    assert_eq!(refresh(&app, &new["refresh_token"]).await.0, StatusCode::OK);
    assert_eq!(
        refresh(&app, &old).await.0,
        StatusCode::UNAUTHORIZED,
        "the new refresh token was used"
    );

    let (old, _) = lost_answer(&app, "strict-b@example.com").await;
    sqlx::query("UPDATE sessions SET refreshed_at = refreshed_at - 61")
        .execute(&state.db)
        .await
        .unwrap();
    let before = sessions(&state).await;
    assert_eq!(refresh(&app, &old).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(sessions(&state).await, before - 1, "too late: revoked");

    let (old, _) = lost_answer(&app, "strict-c@example.com").await;
    let mut last = Value::Null;
    for _ in 0..3 {
        let (s, v) = refresh(&app, &old).await;
        assert_eq!(s, StatusCode::OK);
        last = v;
    }
    assert_eq!(refresh(&app, &old).await.0, StatusCode::UNAUTHORIZED);
    assert!(!works(&app, &last).await);

    let (old, _) = lost_answer(&app, "strict-d@example.com").await;
    sqlx::query("UPDATE sessions SET refreshed_at = 0, refresh_retries = 0")
        .execute(&state.db)
        .await
        .unwrap();
    assert_eq!(refresh(&app, &old).await.0, StatusCode::UNAUTHORIZED);
}

/// Retries sent at once leave exactly one working pair of tokens.
#[tokio::test]
async fn refresh_retries_at_once_leave_one_working_session() {
    let (app, _) = app_with_state().await;
    let (old, _) = lost_answer(&app, "race@example.com").await;
    let answers = join_all((0..3).map(|_| refresh(&app, &old))).await;
    let mut working = 0;
    for (s, v) in &answers {
        if *s == StatusCode::OK && works(&app, v).await {
            working += 1;
        }
    }
    assert_eq!(working, 1, "{answers:?}");
}

// ------------------------------------------------------------ the admin page

/// Turn two-step login on for the admin page; returns its recovery codes.
async fn admin_two_step_on(app: &Router, state: &AppState) -> (String, Vec<String>) {
    let (_, v) = admin_session(app, state, None).await;
    let admin = v["token"].as_str().unwrap().to_owned();
    let setup = ok(app, Method::POST, "/api/admin/2fa/setup", &admin, json!({})).await;
    let totp = Totp::parse(setup["secret"].as_str().unwrap()).unwrap();
    // One step back, so the current code can still sign in.
    let code = totp.generate(crate::db::now() as u64 - 30);
    let v = ok(
        app,
        Method::POST,
        "/api/admin/2fa/enable",
        &admin,
        json!({ "code": code }),
    )
    .await;
    (
        setup["secret"].as_str().unwrap().to_owned(),
        serde_json::from_value(v["recovery_codes"].clone()).unwrap(),
    )
}

/// Wrong authenticator codes are counted for the whole server, whatever the address:
/// the tenth pauses them, also for the right code. Recovery codes keep working, and
/// `reset-admin-2fa` ends the pause.
#[tokio::test]
async fn admin_codes_pause_after_ten_wrong_ones_from_anywhere() {
    let (app, state) = app_with_state().await;
    let (secret, recovery) = admin_two_step_on(&app, &state).await;
    let totp = Totp::parse(&secret).unwrap();
    let pending = || json!(state.admin_pending.insert(0, 300));
    let try_code = |n: usize, pending: Value, code: String| {
        let app = app.clone();
        async move {
            call_from(
                &app,
                &format!("[2001:db8:{n:x}::1]"),
                Method::POST,
                "/api/admin/login/2fa",
                None,
                json!({ "pending": pending, "code": code }),
            )
            .await
        }
    };
    let now = crate::db::now() as u64;
    let right: Vec<String> = [now - 30, now, now + 30, now + 60]
        .map(|t| totp.generate(t))
        .into();
    let wrong = (0..)
        .map(|n| format!("{n:06}"))
        .find(|c| !right.contains(c))
        .unwrap();
    // All at once: no more than ten are checked.
    join_all((0..25).map(|n| try_code(n, pending(), wrong.clone()))).await;
    let events = stored_events(&state).await;
    let failed = of_type(&events, "admin.sign_in_failed");
    assert_eq!(failed.len(), 10);
    assert_eq!(
        failed[0]["data"],
        json!({ "reason": "two_step", "step": "sign_in" })
    );
    assert_eq!(of_type(&events, "admin.two_step_locked").len(), 1);

    // Paused, for the right code too; the sign-in stays open for a recovery code.
    let open = pending();
    let (s, v) = try_code(100, open.clone(), totp.generate(crate::db::now() as u64)).await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::FORBIDDEN, &json!("two_step_paused"))
    );
    assert!(v["retry_after"].as_i64().unwrap() > 3500, "{v}");
    let (s, v) = try_code(100, open, recovery[0].clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = try_code(101, pending(), totp.generate(crate::db::now() as u64)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "still paused");

    assert!(admin_security::reset(&state.db).await.unwrap());
    let (secret, _) = admin_two_step_on(&app, &state).await;
    let code = Totp::parse(&secret)
        .unwrap()
        .generate(crate::db::now() as u64);
    let (s, v) = try_code(102, pending(), code).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// The pause is emailed when the admin's user name is an address, and the limit per
/// address covers a whole IPv6 /48.
#[tokio::test]
async fn admin_code_guessing_is_emailed_and_limited_per_site() {
    let config = Config {
        admin_username: "boss@example.com".into(),
        admin_password: Some("a long admin password".into()),
        ..test_config().await
    };
    let state = App::new(config).await.unwrap();
    let app = crate::router(state.clone());
    crate::db::set_setting(
        &state.db,
        admin_security::SETTING,
        &json!({ "secret": twofactor::new_totp_secret(), "last_step": i64::MAX, "recovery": [] })
            .to_string(),
    )
    .await
    .unwrap();
    let try_from = |ip: String| {
        let (app, pending) = (app.clone(), state.admin_pending.insert(0, 300));
        async move {
            call_from(
                &app,
                &ip,
                Method::POST,
                "/api/admin/login/2fa",
                None,
                json!({ "pending": pending, "code": "123456" }),
            )
            .await
            .0
        }
    };
    for n in 0..10 {
        try_from(format!("[2001:db8:1:{n:x}::1]")).await;
    }
    let mails: Vec<String> = {
        let outbox = state.mailer.outbox.lock().unwrap();
        outbox.iter().map(|(to, ..)| to.clone()).collect()
    };
    assert_eq!(mails, ["boss@example.com"]);
    assert_eq!(
        try_from("[2001:db8:1:ffff::1]".into()).await,
        StatusCode::TOO_MANY_REQUESTS,
        "another /64 of the same /48"
    );
}

/// Removing a security key.
async fn remove_key(app: &Router, email: &str, pw: &str, t: &str, id: &str) {
    let ra = reauth_token(app, email, pw, t).await;
    let path = format!("/api/account/2fa/passkey/{id}");
    let headers = [("x-reauth-token", ra.as_str())];
    let (s, v) = call_with(app, Method::DELETE, &path, Some(t), &headers, json!(null)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// A key taken off the account ends the sign-ins waiting for it, and one that slips past
/// that is refused like a wrong key.
#[tokio::test]
async fn a_removed_security_key_finishes_no_sign_in() {
    let (app, state) = app_with_state().await;
    let (email, pw) = ("lost-key@example.com", "pw-lostkey-1");
    register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    add_totp(&app, email, pw, &t).await;
    for slips in [false, true] {
        let key = add_security_key(&app, email, pw, &t).await;
        let (s, tf, options) = passkey_challenge(&app, email, pw).await;
        assert_eq!(s, StatusCode::OK, "{options}");
        let tf = tf.as_str().unwrap();
        if slips {
            // On its way while the key is removed.
            let (exp, pending) = state.two_factor.take(tf).unwrap();
            remove_key(&app, email, pw, &t, &key.id()).await;
            state.two_factor.put_back(tf.into(), pending, exp);
        } else {
            remove_key(&app, email, pw, &t, &key.id()).await;
        }
        let body = json!({
            "two_factor_token": tf, "credential": key.assert(&options, true), "remember": true,
        });
        let path = "/api/auth/2fa/passkey/finish";
        let (s, v) = call(&app, Method::POST, path, None, body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
        let why = if slips { "invalid_code" } else { "expired" };
        assert_eq!(v["error"], why, "{v}");
    }
}

/// Email codes turned off: one sent before is no longer good, nor one asked for before
/// and stored only after.
#[tokio::test]
async fn an_emailed_code_ends_with_its_method() {
    let (app, state) = app_with_state().await;
    let (email, pw) = ("no-mail@example.com", "pw-nomail-12");
    register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let id = user_id(&app, &t).await;
    add_totp(&app, email, pw, &t).await;
    add_email_codes(&state, &id).await;
    let before = twofactor::issue_email_code(&state.db, &id, "2fa")
        .await
        .unwrap();
    let ra = reauth_token(&app, email, pw, &t).await;
    let path = "/api/account/2fa/email";
    let headers = [("x-reauth-token", ra.as_str())];
    let (s, v) = call_with(&app, Method::DELETE, path, Some(&t), &headers, json!(null)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let waiting = waiting(&state, email, 2).await;
    let (s, v) = verify(&app, &waiting[0], "email", &before).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let after = twofactor::issue_email_code(&state.db, &id, "2fa")
        .await
        .unwrap();
    let (s, v) = verify(&app, &waiting[1], "email", &after).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
}

/// The same code, key answer or approval sent three times at the same moment makes one
/// session, whatever the sign-ins it is sent for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_the_same_moment_everything_works_once() {
    use super::device_login::{NewDevice, approve, ask, id_of, poll_owned};
    let (app, state) = app_with_state().await;
    let (email, pw) = ("thrice@example.com", "pw-thrice-123");
    let c = register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let id = user_id(&app, &t).await;
    let key = add_security_key(&app, email, pw, &t).await;
    let totp = add_totp(&app, email, pw, &t).await;
    add_email_codes(&state, &id).await;
    let codes = recovery_codes(&app, email, pw, &t).await;
    let emailed = twofactor::issue_email_code(&state.db, &id, "2fa")
        .await
        .unwrap();
    let next = totp.generate(crate::db::now() as u64 + totp.period);
    let sessions = async || -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&state.db)
            .await
            .unwrap()
    };
    for (provider, code) in [
        ("recovery", &codes[0]),
        ("email", &emailed),
        ("totp", &next),
    ] {
        let before = sessions().await;
        let sign_ins = waiting(&state, email, 3).await;
        let tries = sign_ins.into_iter().map(|tf| {
            let (app, code) = (app.clone(), code.clone());
            tokio::spawn(async move { verify(&app, &tf, provider, &code).await.0 })
        });
        let answers: Vec<_> = join_all(tries)
            .await
            .into_iter()
            .map(|a| a.unwrap())
            .collect();
        let good = answers.iter().filter(|s| **s == StatusCode::OK).count();
        assert_eq!(good, 1, "{provider}: {answers:?}");
        assert_eq!(sessions().await, before + 1, "{provider}");
    }
    let (_, tf, options) = passkey_challenge(&app, email, pw).await;
    let answer = json!({ "two_factor_token": tf, "credential": key.assert(&options, true) });
    let nd = NewDevice::new("new-phone");
    let request = id_of(&ask(&app, &nd, email).await);
    approve(&app, &c, &t, &nd, &request).await;
    let before = sessions().await;
    let tries = (0..3).map(|_| {
        let (app, answer) = (app.clone(), answer.clone());
        tokio::spawn(async move {
            let path = "/api/auth/2fa/passkey/finish";
            call(&app, Method::POST, path, None, answer).await
        })
    });
    let _ = join_all(tries).await;
    assert_eq!(sessions().await, before + 1, "the key's answer");
    join_all((0..3).map(|_| poll_owned(&app, &request, &nd))).await;
    assert_eq!(sessions().await, before + 2, "the approval");
}

/// What works once is used up with the session it makes: when that can't be written, the
/// same code, key answer or approval works afterwards.
#[tokio::test]
async fn a_session_that_cannot_be_written_uses_up_nothing() {
    use super::device_login::{NewDevice, approve, ask, id_of, poll_owned};
    let (app, state) = app_with_state().await;
    let (email, pw) = ("no-session@example.com", "pw-nosession-1");
    let c = register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let id = user_id(&app, &t).await;
    let key = add_security_key(&app, email, pw, &t).await;
    let totp = add_totp(&app, email, pw, &t).await;
    let codes = recovery_codes(&app, email, pw, &t).await;
    add_email_codes(&state, &id).await;
    let emailed = twofactor::issue_email_code(&state.db, &id, "2fa")
        .await
        .unwrap();
    // Its last try.
    sqlx::query("UPDATE email_tokens SET attempts = 4")
        .execute(&state.db)
        .await
        .unwrap();
    let nd = NewDevice::new("new-phone");
    let request = id_of(&ask(&app, &nd, email).await);
    approve(&app, &c, &t, &nd, &request).await;
    let next = totp.generate(crate::db::now() as u64 + totp.period);
    let sign_ins = waiting(&state, email, 3).await;
    let (_, tf, options) = passkey_challenge(&app, email, pw).await;
    let answer = json!({ "two_factor_token": tf, "credential": key.assert(&options, true) });
    let all = async || {
        let finish = "/api/auth/2fa/passkey/finish";
        [
            verify(&app, &sign_ins[0], "recovery", &codes[0]).await,
            verify(&app, &sign_ins[1], "email", &emailed).await,
            verify(&app, &sign_ins[2], "totp", &next).await,
            call(&app, Method::POST, finish, None, answer.clone()).await,
            poll_owned(&app, &request, &nd).await,
        ]
    };

    let postgres = std::env::var("PASSAUTH_TEST_DATABASE_URL").is_ok();
    let (break_it, mend_it): (&[&'static str], &'static str) = if postgres {
        (
            &[
                "CREATE FUNCTION fail_sessions() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$ LANGUAGE plpgsql",
                "CREATE TRIGGER fail_sessions BEFORE INSERT ON sessions FOR EACH ROW EXECUTE FUNCTION fail_sessions()",
            ],
            "DROP TRIGGER fail_sessions ON sessions",
        )
    } else {
        (
            &[
                "CREATE TRIGGER fail_sessions BEFORE INSERT ON sessions BEGIN SELECT RAISE(ABORT, 'injected'); END",
            ],
            "DROP TRIGGER fail_sessions",
        )
    };
    for sql in break_it {
        sqlx::query(*sql).execute(&state.db).await.unwrap();
    }
    for (n, (s, v)) in all().await.into_iter().enumerate() {
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{n}: {v}");
    }
    let tries: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(failures), 0) FROM two_factor_failures")
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!(tries, 0, "right codes count as no wrong try");
    sqlx::query(mend_it).execute(&state.db).await.unwrap();
    for (n, (s, v)) in all().await.into_iter().enumerate() {
        assert_eq!(s, StatusCode::OK, "{n}: {v}");
        assert!(v["access_token"].is_string(), "{n}: {v}");
    }
    // Each of them once.
    let again = all().await;
    for (s, v) in &again[..4] {
        assert_eq!(*s, StatusCode::BAD_REQUEST, "{v}");
    }
    assert_eq!(again[4].1["status"], "used");
}
