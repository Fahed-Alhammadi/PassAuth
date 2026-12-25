//! SQLite while one long write holds the database (`pool.rs`): what waits too long is
//! refused with nothing written, no session is lost, a refresh token is good no more
//! often than otherwise, no guess is answered that wasn't counted, and nothing that works
//! once is lost. (PostgreSQL has no such queue: there these tests end at once.)

use std::sync::atomic::Ordering;
use std::time::Duration;

use super::*;
use crate::pool::WriteTx;
use crate::twofactor;

/// An app on disk whose writes wait for half a second, unless this runs on PostgreSQL.
async fn on_sqlite() -> Option<(Router, AppState, std::path::PathBuf)> {
    let mut config = test_config().await;
    if crate::db::is_postgres(&config.database_url) {
        return None;
    }
    let dir = on_disk(&mut config);
    let state = App::new(config).await.unwrap();
    let app = crate::router(state.clone());
    Some((app, state, dir))
}

/// The long write; writes wait for `wait` ms meanwhile.
async fn long_write(state: &AppState, wait: u64) -> WriteTx {
    let mut tx = state.db.begin().await.unwrap();
    sqlx::query("INSERT INTO server_settings (name, value) VALUES ('test-long-write', '1')")
        .execute(&mut *tx)
        .await
        .unwrap();
    state.db.wait_ms.store(wait, Ordering::Relaxed);
    tx
}

/// The answer to `request` when a long write takes the turn right after its first write.
async fn cut_in<F>(state: &AppState, request: F) -> (StatusCode, Value)
where
    F: Future<Output = (StatusCode, Value)> + Send + 'static,
{
    // The turn goes round in the order they ask for it.
    let first = long_write(state, 1000).await;
    let request = tokio::spawn(request);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let db = state.db.clone();
    let second = tokio::spawn(async move { db.begin().await.unwrap() });
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(first);
    let answer = request.await.unwrap();
    drop(second.await.unwrap());
    state.db.wait_ms.store(0, Ordering::Relaxed);
    answer
}

async fn refresh(app: &Router, token: &Value) -> (StatusCode, Value) {
    let body = json!({ "refresh_token": token });
    call(app, Method::POST, "/api/auth/refresh", None, body).await
}

async fn revision(app: &Router, tokens: &Value) -> StatusCode {
    let t = tokens["access_token"].as_str();
    let read = call(app, Method::GET, "/api/sync/revision", t, json!(null));
    let answer = tokio::time::timeout(Duration::from_secs(3), read).await;
    answer.expect("reading waits").0
}

fn is_busy((s, v): &(StatusCode, Value)) -> bool {
    (*s, v["error"].as_str()) == (StatusCode::SERVICE_UNAVAILABLE, Some("busy"))
}

async fn retries(state: &AppState) -> i64 {
    sqlx::query_scalar("SELECT MAX(refresh_retries) FROM sessions")
        .fetch_one(&state.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_refresh_refused_as_busy_works_later() {
    let Some((app, state, dir)) = on_sqlite().await else {
        return;
    };
    register(&app, "busy-a@example.com", "pw-busy-1234").await;
    let (_, l) = login(&app, "busy-a@example.com", "pw-busy-1234", "d").await;
    let long = long_write(&state, 500).await;
    let req = Request::post("/api/auth/refresh")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({ "refresh_token": l["refresh_token"] }).to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(resp.headers()["retry-after"], "5");
    // Nor is a new sign-in lost for good.
    let late = login(&app, "busy-a@example.com", "pw-busy-1234", "d2").await;
    assert!(is_busy(&late), "{late:?}");
    long.commit().await.unwrap();
    assert_eq!(revision(&app, &l).await, StatusCode::OK);
    let (s, v) = refresh(&app, &l["refresh_token"]).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(revision(&app, &v).await, StatusCode::OK);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The first use of new tokens can't be written down during the long write. The request
/// goes on, and the token before them is spent all the same.
#[tokio::test]
async fn a_first_use_during_a_long_write_counts() {
    let Some((app, state, dir)) = on_sqlite().await else {
        return;
    };
    for (n, meanwhile) in [(0, false), (1, true)] {
        let email = format!("busy-b{n}@example.com");
        register(&app, &email, "pw-busy-1234").await;
        let (_, l) = login(&app, &email, "pw-busy-1234", "d").await;
        let (s, new) = refresh(&app, &l["refresh_token"]).await;
        assert_eq!(s, StatusCode::OK);

        let long = long_write(&state, 10_000).await;
        // A retry that waits for the long write while the tokens are used.
        let waiting = meanwhile.then(|| {
            let (app, old) = (app.clone(), l["refresh_token"].clone());
            tokio::spawn(async move { refresh(&app, &old).await })
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(revision(&app, &new).await, StatusCode::OK);
        assert_eq!(retries(&state).await, 3, "not written down");
        drop(long);
        let old = match waiting {
            Some(w) => w.await.unwrap(),
            None => refresh(&app, &l["refresh_token"]).await,
        };
        assert_eq!(old.0, StatusCode::UNAUTHORIZED, "{old:?}");
        assert_eq!(revision(&app, &new).await, StatusCode::UNAUTHORIZED);
    }

    // Without a second use of the old token nothing happens, and a later request
    // writes it down.
    register(&app, "busy-c@example.com", "pw-busy-1234").await;
    let (_, l) = login(&app, "busy-c@example.com", "pw-busy-1234", "d").await;
    let (_, new) = refresh(&app, &l["refresh_token"]).await;
    let long = long_write(&state, 10_000).await;
    assert_eq!(revision(&app, &new).await, StatusCode::OK);
    drop(long);
    assert_eq!(revision(&app, &new).await, StatusCode::OK);
    assert_eq!(retries(&state).await, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A guess that can't be counted isn't answered: the right password or code gets the
/// same `busy`, and the sign-in goes on afterwards.
#[tokio::test]
async fn guesses_that_cannot_be_counted_are_not_answered() {
    let Some((app, state, dir)) = on_sqlite().await else {
        return;
    };
    let (email, pw) = ("busy-d@example.com", "pw-busy-1234");
    register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let send = new_send(
        &app,
        &t,
        json!({ "access_salt": "c2FsdHNhbHQ", "access_verifier": "right-verifier" }),
    )
    .await;
    let send = send["id"].as_str().unwrap();
    let codes = enable_totp(&app, email, pw, &t).await;
    let (_, challenge) = login(&app, email, pw, "d2").await;
    let verify = |code: &str| {
        let body = json!({
            "two_factor_token": challenge["two_factor_token"], "provider": "recovery", "code": code,
        });
        let app = app.clone();
        async move { call(&app, Method::POST, "/api/auth/2fa/verify", None, body).await }
    };

    let long = long_write(&state, 300).await;
    for code in ["WRONG-CODE", &codes[0], &codes[0]] {
        let answer = verify(code).await;
        assert!(is_busy(&answer), "{answer:?}");
    }
    for verifier in ["wrong-verifier", "right-verifier"] {
        let answer = open_send(&app, "192.0.2.90", send, Some(verifier)).await;
        assert!(is_busy(&answer), "{verifier}: {answer:?}");
    }
    // While the hour's wrong passwords are used up: one answer for right and wrong.
    drop(long);
    let locked = async |wrong: i64| {
        sqlx::query("UPDATE sends SET wrong_passwords = $1, wrong_since = $2")
            .bind(wrong)
            .bind(crate::db::now())
            .execute(&state.db)
            .await
            .unwrap();
    };
    locked(100).await;
    let long = long_write(&state, 300).await;
    for verifier in ["wrong-verifier", "right-verifier"] {
        let (s, v) = open_send(&app, "192.0.2.91", send, Some(verifier)).await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{verifier}: {v}");
    }
    drop(long);
    locked(0).await;
    let (s, v) = verify(&codes[0]).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = open_send(&app, "192.0.2.90", send, Some("wrong-verifier")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
    let (s, v) = open_send(&app, "192.0.2.90", send, Some("right-verifier")).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A long write between checking a two-step code and making the session: the code and the
/// sign-in are as good as before.
#[tokio::test]
async fn a_two_step_code_is_not_lost_to_a_long_write() {
    let Some((app, state, dir)) = on_sqlite().await else {
        return;
    };
    let (email, pw) = ("busy-e@example.com", "pw-busy-1234");
    register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let id = user_id(&app, &t).await;
    let key = add_security_key(&app, email, pw, &t).await;
    let totp = add_totp(&app, email, pw, &t).await;
    // The code of the next step: the one of now turned the method on.
    let next = || totp.generate(crate::db::now() as u64 + totp.period);
    let codes = recovery_codes(&app, email, pw, &t).await;
    add_email_codes(&state, &id).await;
    let emailed = twofactor::issue_email_code(&state.db, &id, "2fa")
        .await
        .unwrap();
    for (provider, code) in [
        ("recovery", codes[0].clone()),
        ("email", emailed),
        ("totp", next()),
        ("passkey", String::new()),
    ] {
        let (path, body) = if provider == "passkey" {
            let (_, tf, options) = passkey_challenge(&app, email, pw).await;
            let credential = key.assert(&options, true);
            (
                "/api/auth/2fa/passkey/finish",
                json!({ "two_factor_token": tf, "credential": credential }),
            )
        } else {
            let (_, l) = login(&app, email, pw, "d2").await;
            (
                "/api/auth/2fa/verify",
                json!({ "two_factor_token": l["two_factor_token"], "provider": provider, "code": code }),
            )
        };
        let send = {
            let app = app.clone();
            move |body| async move { call(&app, Method::POST, path, None, body).await }
        };
        let answer = cut_in(&state, send.clone()(body.clone())).await;
        assert!(is_busy(&answer), "{provider}: {answer:?}");
        let (s, v) = send.clone()(body.clone()).await;
        assert_eq!(s, StatusCode::OK, "{provider}: {v}");
        assert!(v["access_token"].is_string(), "{provider}: {v}");
        // And it worked once.
        let (s, _) = send(body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{provider}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A wrong code whose count couldn't be finished doesn't end the sign-in either.
#[tokio::test]
async fn a_wrong_code_during_a_long_write_keeps_the_sign_in() {
    let Some((app, state, dir)) = on_sqlite().await else {
        return;
    };
    let (email, pw) = ("busy-w@example.com", "pw-busy-1234");
    register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let codes = enable_totp(&app, email, pw, &t).await;
    let (_, l) = login(&app, email, pw, "d2").await;
    let verify = |code: &str| {
        let body = json!({
            "two_factor_token": l["two_factor_token"], "provider": "recovery", "code": code,
        });
        let app = app.clone();
        async move { call(&app, Method::POST, "/api/auth/2fa/verify", None, body).await }
    };
    let answer = cut_in(&state, verify("WRONG-CODE")).await;
    assert!(is_busy(&answer), "{answer:?}");
    let tries: i64 = sqlx::query_scalar("SELECT failures FROM two_factor_failures")
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!(tries, 1, "the wrong code stays counted");
    let (s, v) = verify(&codes[0]).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The same for the approval of a new device.
#[tokio::test]
async fn an_approval_is_not_lost_to_a_long_write() {
    use super::device_login::{NewDevice, approve, ask, id_of, poll_owned, polled};
    let Some((app, state, dir)) = on_sqlite().await else {
        return;
    };
    let (email, pw) = ("busy-f@example.com", "pw-busy-1234");
    let c = register(&app, email, pw).await;
    let t = token(&app, email, pw).await;
    let nd = NewDevice::new("new-phone");
    let id = id_of(&ask(&app, &nd, email).await);
    approve(&app, &c, &t, &nd, &id).await;
    let (s, mut v) = cut_in(&state, poll_owned(&app, &id, &nd)).await;
    if s != StatusCode::OK {
        v = polled(&app, &id, &nd).await;
    }
    assert_eq!(v["status"], "approved", "{v}");
    assert!(v["access_token"].is_string(), "{v}");
    assert_eq!(polled(&app, &id, &nd).await["status"], "used");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The admin page's codes, for signing in and for its settings.
#[tokio::test]
async fn an_admin_code_is_not_lost_to_a_long_write() {
    let mut config = test_config().await;
    if crate::db::is_postgres(&config.database_url) {
        return;
    }
    let dir = on_disk(&mut config);
    let state = App::new(config).await.unwrap();
    let app = crate::router(state.clone());
    let send = |path: &'static str, token: Option<String>, body: Value| {
        let app = app.clone();
        async move { call(&app, Method::POST, path, token.as_deref(), body).await }
    };
    let password = json!({ "token": "test-admin" });
    let (s, v) = send("/api/admin/login", None, password.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let admin = v["token"].as_str().map(str::to_owned);
    let (_, setup) = send("/api/admin/2fa/setup", admin.clone(), json!({})).await;
    let totp = Totp::parse(setup["uri"].as_str().unwrap()).unwrap();
    let code = json!({ "code": totp.generate(crate::db::now() as u64) });
    let (s, v) = send("/api/admin/2fa/enable", admin.clone(), code).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let codes: Vec<String> = serde_json::from_value(v["recovery_codes"].clone()).unwrap();

    let (_, l) = send("/api/admin/login", None, password).await;
    let body = json!({ "pending": l["pending"], "code": codes[0] });
    let sign_in = || send("/api/admin/login/2fa", None, body.clone());
    let mut answer = cut_in(&state, sign_in()).await;
    if answer.0 != StatusCode::OK {
        assert!(is_busy(&answer), "{answer:?}");
        answer = sign_in().await;
    }
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let admin = answer.1["token"].as_str().map(str::to_owned);

    let renew = || {
        send(
            "/api/admin/2fa/recovery-codes",
            admin.clone(),
            json!({ "code": codes[1] }),
        )
    };
    let mut answer = cut_in(&state, renew()).await;
    if answer.0 != StatusCode::OK {
        assert!(is_busy(&answer), "{answer:?}");
        answer = renew().await;
    }
    assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A request that goes away during its write: the next one gets the turn only when SQLite
/// is done, never while it would have to wait inside.
#[tokio::test]
async fn an_abandoned_write_keeps_its_turn_until_sqlite_is_done() {
    let Some((_, state, dir)) = on_sqlite().await else {
        return;
    };
    const SLOW: &str = "INSERT INTO server_settings (name, value)
        WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1500000)
        SELECT 'slow-' || $1, CAST(MAX(i) AS TEXT) FROM n";
    let gone = Duration::from_millis(5);
    // Two connections ready, so that opening one takes no time below.
    drop((
        state.db.acquire().await.unwrap(),
        state.db.acquire().await.unwrap(),
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;
    for abandoned in ["commit", "transaction", "statement"] {
        match abandoned {
            "commit" => {
                let mut tx = state.db.begin().await.unwrap();
                // All of it is written by the commit, none before.
                sqlx::query("PRAGMA cache_size = -400000")
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                sqlx::query(
                    "INSERT INTO server_settings (name, value)
                     VALUES ('large', CAST(zeroblob(150000000) AS TEXT))",
                )
                .execute(&mut *tx)
                .await
                .unwrap();
                let cut = tokio::time::timeout(gone, tx.commit()).await;
                assert!(cut.is_err(), "the commit was too quick for this test");
            }
            "transaction" => {
                let mut tx = state.db.begin().await.unwrap();
                let slow = sqlx::query(SLOW).bind("tx").execute(&mut *tx);
                assert!(tokio::time::timeout(gone, slow).await.is_err());
            }
            _ => {
                let slow = sqlx::query(SLOW).bind("one").execute(&state.db);
                assert!(tokio::time::timeout(gone, slow).await.is_err());
            }
        }
        let mut next = state.db.begin().await.unwrap();
        sqlx::query("PRAGMA busy_timeout = 0")
            .execute(&mut *next)
            .await
            .unwrap();
        sqlx::query("INSERT INTO server_settings (name, value) VALUES ($1, '1')")
            .bind(abandoned)
            .execute(&mut *next)
            .await
            .unwrap_or_else(|e| panic!("after the {abandoned}: {e}"));
        next.commit().await.unwrap();
    }
    let written: Vec<String> =
        sqlx::query_scalar("SELECT name FROM server_settings WHERE name IN ('large', 'slow-tx')")
            .fetch_all(&state.db)
            .await
            .unwrap();
    assert_eq!(written, ["large"], "a commit once begun counts");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Lists that are only read answer during a long write.
#[tokio::test]
async fn emergency_access_is_listed_during_a_long_write() {
    let Some((app, state, dir)) = on_sqlite().await else {
        return;
    };
    register(&app, "busy-g@example.com", "pw-busy-1234").await;
    let t = token(&app, "busy-g@example.com", "pw-busy-1234").await;
    let long = long_write(&state, 300).await;
    let list = call(
        &app,
        Method::GET,
        "/api/emergency-access",
        Some(&t),
        json!(null),
    )
    .await;
    assert_eq!(list.0, StatusCode::OK, "{list:?}");
    drop(long);
    let _ = std::fs::remove_dir_all(&dir);
}
