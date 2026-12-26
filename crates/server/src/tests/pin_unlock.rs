//! The server's part of the extension's PIN unlock (`pin_unlock.rs`): the share only for
//! the right proof, the counts (in a row, in total, many at once, committed before the
//! answer), and the row going with its session, a new master password and the account.

use std::sync::atomic::Ordering;

use passauth_core::pin::PinAttempt;

use super::*;

const ADMIN: Option<&str> = Some("test-admin");
const PW: &str = "pw-pin-1234";
const PATH: &str = "/api/account/pin-unlock";

fn proof(n: u8) -> String {
    b64(&[n; 32])
}

async fn set(app: &Router, token: &str, n: u8) -> String {
    let body = json!({ "auth": proof(n), "share": b64(&[n + 100; 32]) });
    let v = ok(app, Method::PUT, PATH, token, body).await;
    v["id"].as_str().unwrap().to_owned()
}

async fn open(app: &Router, token: &str, id: &str, n: u8) -> (StatusCode, Value) {
    let body = json!({ "id": id, "auth": proof(n) });
    call(
        app,
        Method::POST,
        &format!("{PATH}/open"),
        Some(token),
        body,
    )
    .await
}

fn shared(n: u8) -> (StatusCode, Value) {
    (StatusCode::OK, json!({ "share": b64(&[n + 100; 32]) }))
}

fn left(n: i64) -> (StatusCode, Value) {
    (StatusCode::OK, json!({ "tries_left": n }))
}

fn is_off((s, v): &(StatusCode, Value)) -> bool {
    (*s, v["error"].as_str()) == (StatusCode::NOT_FOUND, Some("pin_off"))
}

/// An answer without its request id.
fn said((s, v): &(StatusCode, Value)) -> (StatusCode, Value) {
    let mut v = v.clone();
    v.as_object_mut().unwrap().remove("request_id");
    (*s, v)
}

/// `(id, failures, failures_total)` of every row.
async fn rows(state: &AppState) -> Vec<(String, i64, i64)> {
    sqlx::query_as("SELECT id, failures, failures_total FROM pin_unlocks ORDER BY created_at, id")
        .fetch_all(&state.db)
        .await
        .unwrap()
}

/// The account's PIN events, oldest first.
async fn events(app: &Router, token: &str) -> Vec<Value> {
    let v = ok(app, Method::GET, "/api/account/events", token, json!(null)).await;
    let mut found: Vec<Value> = v["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["type"].as_str().unwrap().starts_with("account.pin_"))
        .cloned()
        .collect();
    found.reverse();
    found
}

async fn one_user(email: &str) -> (Router, AppState, String) {
    let (app, state) = app_with_state().await;
    register(&app, email, PW).await;
    let t = token(&app, email, PW).await;
    (app, state, t)
}

#[tokio::test]
async fn the_share_is_given_for_the_right_pin_only() {
    let (app, state) = app_with_state().await;
    let email = "pin-a@example.com";
    let c = register(&app, email, PW).await;
    let t = token(&app, email, PW).await;
    let account = &c.unlocked.account_id;
    // As the extension does it, with the core.
    let setup = c.unlocked.pin_setup("482915").unwrap();
    let body = json!({ "auth": *setup.auth, "share": *setup.share });
    let v = ok(&app, Method::PUT, PATH, &t, body).await;
    let id = v["id"].as_str().unwrap();
    let attempt = |pin: &str| PinAttempt::new(pin, &setup.salt, &setup.secret, account).unwrap();
    let ask = async |a: &PinAttempt| {
        let body = json!({ "id": id, "auth": *a.auth() });
        ok(&app, Method::POST, &format!("{PATH}/open"), &t, body).await
    };
    assert_eq!(ask(&attempt("482916")).await, json!({ "tries_left": 4 }));
    let right = attempt("482915");
    let v = ask(&right).await;
    let back = right
        .open(v["share"].as_str().unwrap(), &setup.sealed)
        .unwrap();
    assert_eq!(
        back.account_key.as_bytes(),
        c.unlocked.account_key.as_bytes()
    );
    assert_eq!(rows(&state).await, [(id.to_owned(), 0, 1)]);
    // The proof itself isn't kept.
    let (hash, used): (String, Option<i64>) =
        sqlx::query_as("SELECT auth_hash, used_at FROM pin_unlocks")
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!(hash, crate::state::hash_token(&setup.auth));
    assert!(used.is_some());
}

#[tokio::test]
async fn five_wrong_pins_in_a_row_turn_it_off() {
    let (app, state, t) = one_user("pin-b@example.com").await;
    let id = set(&app, &t, 1).await;
    for n in [4, 3, 2, 1] {
        assert_eq!(open(&app, &t, &id, 9).await, left(n));
        // Counted for good before the answer.
        assert_eq!(rows(&state).await, [(id.clone(), 5 - n, 5 - n)]);
    }
    // The fifth try may still be the right one, and starts the count again.
    assert_eq!(open(&app, &t, &id, 1).await, shared(1));
    for n in [4, 3, 2, 1, 0] {
        assert_eq!(open(&app, &t, &id, 9).await, left(n));
    }
    assert!(rows(&state).await.is_empty());
    for n in [1, 9] {
        assert!(is_off(&open(&app, &t, &id, n).await));
    }
    let log = events(&app, &t).await;
    let kinds: Vec<&str> = log.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["account.pin_enabled", "account.pin_locked"]);
    let me = user_id(&app, &t).await;
    assert_eq!(log[0]["actor"]["id"], json!(me));
    assert_eq!(
        log[1]["actor"],
        json!(null),
        "nobody proved to be the owner"
    );
    assert_eq!(log[1]["target_user"]["id"], json!(me));
}

#[tokio::test]
async fn fifty_wrong_pins_in_total_turn_it_off() {
    let (app, state, t) = one_user("pin-c@example.com").await;
    let id = set(&app, &t, 1).await;
    for round in 0..12 {
        state.limiter.clear();
        for n in [4, 3, 2, 1] {
            // Near the end the total is what is left.
            let total = 50 - (round * 4 + 5 - n);
            assert_eq!(open(&app, &t, &id, 9).await, left(n.min(total)));
        }
        assert_eq!(open(&app, &t, &id, 1).await, shared(1));
    }
    assert_eq!(rows(&state).await, [(id.clone(), 0, 48)]);
    state.limiter.clear();
    assert_eq!(open(&app, &t, &id, 9).await, left(1));
    assert_eq!(open(&app, &t, &id, 1).await, shared(1));
    assert_eq!(open(&app, &t, &id, 9).await, left(0));
    assert!(rows(&state).await.is_empty());
    assert!(is_off(&open(&app, &t, &id, 1).await));
}

#[tokio::test]
async fn right_pins_use_nothing_up() {
    let (app, state, t) = one_user("pin-d@example.com").await;
    let id = set(&app, &t, 1).await;
    for n in 0..60 {
        if n % 20 == 0 {
            state.limiter.clear();
        }
        assert_eq!(open(&app, &t, &id, 1).await, shared(1), "unlock {n}");
    }
    assert_eq!(rows(&state).await, [(id, 0, 0)]);
}

#[tokio::test]
async fn wrong_pins_at_the_same_time_are_each_counted() {
    let (app, state, t) = one_user("pin-e@example.com").await;
    let id = set(&app, &t, 1).await;
    let tries: Vec<_> = (0..30)
        .map(|_| {
            let (app, t, id) = (app.clone(), t.clone(), id.clone());
            tokio::spawn(async move { open(&app, &t, &id, 9).await })
        })
        .collect();
    let (mut counted, mut off) = (Vec::new(), 0);
    for answer in tries {
        let answer = answer.await.unwrap();
        if is_off(&answer) {
            off += 1;
        } else {
            assert_eq!(answer.0, StatusCode::OK, "{answer:?}");
            counted.push(answer.1["tries_left"].as_i64().unwrap());
        }
    }
    counted.sort_unstable();
    assert_eq!((counted, off), (vec![0, 1, 2, 3, 4], 25));
    assert!(rows(&state).await.is_empty());
    let locked = events(&app, &t).await;
    assert_eq!(locked.len(), 2, "turned on, and off once: {locked:?}");
}

/// No answer, right or wrong, unless its count is committed: with commits that fail, both
/// get the same error and nothing is given away.
#[tokio::test]
async fn nothing_is_answered_before_the_commit() {
    let (app, state, t) = one_user("pin-f@example.com").await;
    let id = set(&app, &t, 1).await;
    let run = async |stmts: &[&'static str]| {
        for &stmt in stmts {
            sqlx::query(stmt).execute(&state.db).await.unwrap();
        }
    };
    // Every statement works; the broken reference is found by the commit.
    run(&[
        "CREATE TABLE test_parent (id BIGINT PRIMARY KEY)",
        "CREATE TABLE test_child (id BIGINT REFERENCES test_parent (id) DEFERRABLE INITIALLY DEFERRED)",
    ])
    .await;
    let postgres = crate::db::is_postgres(&state.config.database_url);
    if postgres {
        run(&[
            "CREATE FUNCTION fail_commit() RETURNS trigger AS $$ BEGIN INSERT INTO test_child VALUES (1); RETURN NEW; END $$ LANGUAGE plpgsql",
            "CREATE TRIGGER fail_commit AFTER UPDATE ON pin_unlocks FOR EACH ROW EXECUTE FUNCTION fail_commit()",
        ])
        .await;
    } else {
        run(&["CREATE TRIGGER fail_commit AFTER UPDATE ON pin_unlocks BEGIN INSERT INTO test_child VALUES (1); END"]).await;
    }
    let right = open(&app, &t, &id, 1).await;
    let wrong = open(&app, &t, &id, 9).await;
    assert_eq!(right.0, StatusCode::INTERNAL_SERVER_ERROR, "{right:?}");
    assert_eq!(said(&right), said(&wrong));
    if postgres {
        run(&["DROP TRIGGER fail_commit ON pin_unlocks"]).await;
    } else {
        run(&["DROP TRIGGER fail_commit"]).await;
    }
    assert_eq!(rows(&state).await, [(id.clone(), 0, 0)]);
    assert_eq!(open(&app, &t, &id, 1).await, shared(1));
}

#[tokio::test]
async fn malformed_requests_and_other_ids_count_nothing() {
    let (app, state, t) = one_user("pin-g@example.com").await;
    let id = set(&app, &t, 1).await;
    let path = format!("{PATH}/open");
    for bad in [
        String::new(),
        "not base64!".into(),
        b64(&[1; 31]),
        b64(&[1; 33]),
        format!("{}=", proof(1)),
    ] {
        let body = json!({ "id": id, "auth": bad });
        let (s, v) = call(&app, Method::POST, &path, Some(&t), body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad:?}: {v}");
        for (auth, share) in [(&bad, &proof(1)), (&proof(1), &bad)] {
            let body = json!({ "auth": auth, "share": share });
            let (s, v) = call(&app, Method::PUT, PATH, Some(&t), body).await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{bad:?}: {v}");
        }
    }
    let unknown = uuid::Uuid::new_v4().to_string();
    for other in [unknown.as_str(), "", "nope", "a\0b"] {
        assert!(is_off(&open(&app, &t, other, 1).await), "{other:?}");
    }
    assert_eq!(rows(&state).await, [(id.clone(), 0, 0)]);
    for (method, path) in [
        (Method::PUT, PATH.to_owned()),
        (Method::POST, path),
        (Method::DELETE, format!("{PATH}/{id}")),
    ] {
        let body = json!({ "id": id, "auth": proof(1), "share": proof(1) });
        let (s, _) = call(&app, method, &path, None, body).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(rows(&state).await.len(), 1);
}

#[tokio::test]
async fn tries_are_limited_per_account_before_they_count() {
    let (app, state, t) = one_user("pin-h@example.com").await;
    let id = set(&app, &t, 1).await;
    for _ in 0..30 {
        assert_eq!(open(&app, &t, &id, 1).await, shared(1));
    }
    for n in [1, 9] {
        let (s, v) = open(&app, &t, &id, n).await;
        assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    }
    // Another session of the account has no tries of its own.
    let t2 = token(&app, "pin-h@example.com", PW).await;
    let id2 = set(&app, &t2, 2).await;
    let (s, _) = open(&app, &t2, &id2, 2).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert!(rows(&state).await.iter().all(|r| (r.1, r.2) == (0, 0)));
}

#[tokio::test]
async fn a_new_pin_replaces_the_old_one_and_turning_it_off_names_it() {
    let (app, state, t) = one_user("pin-i@example.com").await;
    let first = set(&app, &t, 1).await;
    assert_eq!(open(&app, &t, &first, 9).await, left(4));
    let second = set(&app, &t, 2).await;
    assert_ne!(first, second);
    assert_eq!(rows(&state).await, [(second.clone(), 0, 0)]);
    for n in [1, 2] {
        assert!(is_off(&open(&app, &t, &first, n).await));
    }
    assert_eq!(open(&app, &t, &second, 1).await, left(4));
    assert_eq!(open(&app, &t, &second, 2).await, shared(2));

    let off = async |id: &str| {
        let path = format!("{PATH}/{id}");
        call(&app, Method::DELETE, &path, Some(&t), json!(null))
            .await
            .0
    };
    // A late DELETE of the old one leaves the new one alone.
    for id in [first.as_str(), "nope", "%00"] {
        assert_eq!(off(id).await, StatusCode::NO_CONTENT);
        assert_eq!(rows(&state).await.len(), 1);
    }
    for _ in 0..2 {
        assert_eq!(off(&second).await, StatusCode::NO_CONTENT);
        assert!(rows(&state).await.is_empty());
    }
    let log = events(&app, &t).await;
    let kinds: Vec<&str> = log.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        [
            "account.pin_enabled",
            "account.pin_enabled",
            "account.pin_disabled"
        ],
        "turned off once"
    );
}

#[tokio::test]
async fn a_pin_belongs_to_its_session() {
    let (app, state, t) = one_user("pin-j@example.com").await;
    let id = set(&app, &t, 1).await;
    // The same account signed in again, and another account.
    let same = token(&app, "pin-j@example.com", PW).await;
    register(&app, "pin-k@example.com", PW).await;
    let other = token(&app, "pin-k@example.com", PW).await;
    for t in [&same, &other] {
        for n in [1, 9] {
            assert!(is_off(&open(&app, t, &id, n).await));
        }
        let path = format!("{PATH}/{id}");
        let (s, _) = call(&app, Method::DELETE, &path, Some(t), json!(null)).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    assert_eq!(rows(&state).await, [(id.clone(), 0, 0)]);
    let theirs = set(&app, &same, 2).await;
    assert_eq!(open(&app, &t, &id, 1).await, shared(1));
    assert_eq!(open(&app, &same, &theirs, 2).await, shared(2));
}

/// The database deletes the row with its session, on every way a session ends.
#[tokio::test]
async fn a_pin_ends_with_its_session() {
    let mut config = test_config().await;
    // On disk SQLite has several connections: the cascade must work on each.
    let dir = on_disk(&mut config);
    let state = App::new(config).await.unwrap();
    let app = crate::router(state.clone());
    let email = "pin-l@example.com";
    register(&app, email, PW).await;
    if !crate::db::is_postgres(&state.config.database_url) {
        let mut held = Vec::new();
        for _ in 0..5 {
            let mut conn = state.db.acquire().await.unwrap();
            let on: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
                .fetch_one(&mut *conn)
                .await
                .unwrap();
            assert_eq!(on, 1);
            held.push(conn);
        }
    }
    let keeper = token(&app, email, PW).await;
    let me = user_id(&app, &keeper).await;
    let kept = set(&app, &keeper, 7).await;
    let ids = async || -> Vec<String> {
        let rows = rows(&state).await;
        rows.into_iter().map(|r| r.0).collect()
    };

    for how in [
        "logout",
        "revoke",
        "revoke-others",
        "forget-device",
        "reused",
        "swept",
    ] {
        state.limiter.clear();
        let (s, l) = login(&app, email, PW, "dev-2").await;
        assert_eq!(s, StatusCode::OK, "{l}");
        let t = l["access_token"].as_str().unwrap();
        let id = set(&app, t, 1).await;
        let mut both = vec![kept.clone(), id];
        both.sort_unstable();
        let mut now = ids().await;
        now.sort_unstable();
        assert_eq!(now, both, "before {how}");
        let sessions = ok(&app, Method::GET, "/api/account/sessions", t, json!(null)).await;
        let session = sessions["current"].as_str().unwrap();
        match how {
            "logout" => {
                ok(&app, Method::POST, "/api/auth/logout", t, json!({})).await;
            }
            "revoke" => {
                let path = format!("/api/account/sessions/{session}");
                ok(&app, Method::DELETE, &path, &keeper, json!(null)).await;
            }
            "revoke-others" => {
                let path = "/api/account/sessions/revoke-others";
                ok(&app, Method::POST, path, &keeper, json!({})).await;
            }
            "forget-device" => {
                let path = "/api/account/devices/dev-2/forget";
                ok(&app, Method::POST, path, &keeper, json!({})).await;
            }
            "reused" => {
                let refresh = async |token: &Value| {
                    let body = json!({ "refresh_token": token });
                    call(&app, Method::POST, "/api/auth/refresh", None, body).await
                };
                let (s, new) = refresh(&l["refresh_token"]).await;
                assert_eq!(s, StatusCode::OK, "{new}");
                // A refreshed session is the same one: its PIN stays.
                assert_eq!(ids().await.len(), 2);
                let new = new["access_token"].as_str().unwrap();
                ok(&app, Method::GET, "/api/account", new, json!(null)).await;
                let (s, _) = refresh(&l["refresh_token"]).await;
                assert_eq!(s, StatusCode::UNAUTHORIZED);
            }
            _ => {
                sqlx::query("UPDATE sessions SET refresh_expires = 1 WHERE id = $1")
                    .bind(session)
                    .execute(&state.db)
                    .await
                    .unwrap();
                // The sweeper's.
                sqlx::query("DELETE FROM sessions WHERE refresh_expires < $1")
                    .bind(crate::db::now())
                    .execute(&state.db)
                    .await
                    .unwrap();
            }
        }
        assert_eq!(ids().await, std::slice::from_ref(&kept), "after {how}");
    }

    // The admin signs the account out, or disables it.
    for path in ["sessions/revoke", "disable"] {
        state.limiter.clear();
        let t = token(&app, email, PW).await;
        set(&app, &t, 1).await;
        let path = format!("/api/admin/users/{me}/{path}");
        let (s, v) = call(&app, Method::POST, &path, ADMIN, json!({})).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert!(ids().await.is_empty(), "after {path}");
        let (s, _) = open(&app, &t, &kept, 7).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_new_master_password_turns_every_pin_off() {
    let (app, state, t) = one_user("pin-m@example.com").await;
    let id = set(&app, &t, 1).await;
    let other = token(&app, "pin-m@example.com", PW).await;
    set(&app, &other, 2).await;
    register(&app, "pin-n@example.com", PW).await;
    let theirs = token(&app, "pin-n@example.com", PW).await;
    let theirs_id = set(&app, &theirs, 3).await;
    super::device_login::change_password(&app, "pin-m@example.com", PW, &t).await;
    // This session goes on, without its PIN.
    ok(&app, Method::GET, "/api/account", &t, json!(null)).await;
    assert!(is_off(&open(&app, &t, &id, 1).await));
    assert_eq!(rows(&state).await, [(theirs_id, 0, 0)]);
}

#[tokio::test]
async fn deleting_the_account_deletes_its_pins() {
    let (app, state, t) = one_user("pin-o@example.com").await;
    set(&app, &t, 1).await;
    let me = user_id(&app, &t).await;
    crate::account::delete_user(&state, &me, crate::events::Event::new("account.deleted"))
        .await
        .unwrap();
    assert!(rows(&state).await.is_empty());
}

/// A session signed out while its request was on the way gets no row.
#[tokio::test]
async fn no_pin_without_a_session() {
    let (app, state, t) = one_user("pin-p@example.com").await;
    let me = user_id(&app, &t).await;
    for user in [me.as_str(), "nobody"] {
        let done = sqlx::query(
            "INSERT INTO pin_unlocks (session_id, id, user_id, auth_hash, share, failures,
                 failures_total, created_at) VALUES ('gone', 'x', $1, 'h', 's', 0, 0, 0)",
        )
        .bind(user)
        .execute(&state.db)
        .await;
        assert!(
            done.is_err(),
            "the database refuses a row without a session"
        );
    }
    ok(&app, Method::POST, "/api/auth/logout", &t, json!({})).await;
    let body = json!({ "auth": proof(1), "share": proof(1) });
    let (s, _) = call(&app, Method::PUT, PATH, Some(&t), body).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(rows(&state).await.is_empty());
}

/// While a long write holds SQLite, a try is refused as busy, right or wrong, and none is
/// counted. (PostgreSQL has no such queue.)
#[tokio::test]
async fn a_busy_database_gives_nothing_away() {
    let mut config = test_config().await;
    if crate::db::is_postgres(&config.database_url) {
        return;
    }
    let dir = on_disk(&mut config);
    let state = App::new(config).await.unwrap();
    let app = crate::router(state.clone());
    register(&app, "pin-q@example.com", PW).await;
    let t = token(&app, "pin-q@example.com", PW).await;
    let id = set(&app, &t, 1).await;
    let long = state.db.begin().await.unwrap();
    state.db.wait_ms.store(200, Ordering::Relaxed);
    let right = open(&app, &t, &id, 1).await;
    let wrong = open(&app, &t, &id, 9).await;
    let body = json!({ "auth": proof(2), "share": proof(2) });
    let put = call(&app, Method::PUT, PATH, Some(&t), body).await;
    for answer in [&right, &wrong, &put] {
        assert_eq!(answer.0, StatusCode::SERVICE_UNAVAILABLE, "{answer:?}");
        assert_eq!(answer.1["error"], "busy");
    }
    assert_eq!(said(&right), said(&wrong));
    drop(long);
    state.db.wait_ms.store(0, Ordering::Relaxed);
    assert_eq!(rows(&state).await, [(id.clone(), 0, 0)]);
    assert_eq!(open(&app, &t, &id, 1).await, shared(1));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Neither the copy `backup` writes nor a database after `reset-sync` has any PIN: old
/// counts and PINs turned off since would come back with it.
#[tokio::test]
async fn backups_and_reset_sync_leave_pins_out() {
    let mut config = test_config().await;
    let url = config.database_url.clone();
    let postgres = crate::db::is_postgres(&url);
    let dir = on_disk(&mut config);
    let url = if postgres {
        url
    } else {
        config.database_url.clone()
    };
    let state = App::new(config).await.unwrap();
    let app = crate::router(state.clone());
    register(&app, "pin-r@example.com", PW).await;
    let t = token(&app, "pin-r@example.com", PW).await;
    let id = set(&app, &t, 1).await;
    if !postgres {
        let share = b64(&[101; 32]);
        let target = dir.join("backup.db");
        crate::db::backup(&url, None, &target).await.unwrap();
        let bytes = std::fs::read(&target).unwrap();
        let holds = |what: &str| bytes.windows(what.len()).any(|w| w == what.as_bytes());
        assert!(holds("pin-r@example.com"), "a copy of this database");
        assert!(!holds(&share), "not in free pages either");
        assert!(!holds(&id));
        let copy = crate::db::connect(&format!("sqlite://{}", target.display()), 1)
            .await
            .unwrap();
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pin_unlocks")
            .fetch_one(&copy)
            .await
            .unwrap();
        assert_eq!(left, 0);
        copy.close().await;
    }
    // The running server's stay.
    assert_eq!(open(&app, &t, &id, 1).await, shared(1));
    crate::db::after_restore(&state.db).await.unwrap();
    assert!(rows(&state).await.is_empty());
    let generation: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM server_secrets WHERE name = $1")
        .bind(crate::state::SYNC_GENERATION)
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!(generation, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_database_from_version_22_gets_pin_unlock() {
    let mut config = test_config().await;
    let dir = on_disk(&mut config);
    let state = App::new(config.clone()).await.unwrap();
    let app = crate::router(state.clone());
    register(&app, "pin-s@example.com", PW).await;
    let t = token(&app, "pin-s@example.com", PW).await;
    for &stmt in undo_to(22) {
        sqlx::query(stmt).execute(&state.db).await.unwrap();
    }
    // A copy of a database from before has no table to empty.
    if !crate::db::is_postgres(&config.database_url) {
        crate::db::backup(&config.database_url, None, &dir.join("backup.db"))
            .await
            .unwrap();
    }
    drop(app);
    state.db.close().await;
    drop(state);
    let state = App::new(config).await.unwrap();
    let app = crate::router(state.clone());
    let id = set(&app, &t, 1).await;
    assert_eq!(open(&app, &t, &id, 1).await, shared(1));
    ok(&app, Method::POST, "/api/auth/logout", &t, json!({})).await;
    assert!(rows(&state).await.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
