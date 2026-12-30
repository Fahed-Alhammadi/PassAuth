//! What bounds vaults and invitations: the sizes of encrypted names and wrapped keys,
//! invitations waiting for one user, new vaults per hour and the disk reserve, the
//! spelling of new vault ids, item history at the storage limit, and memberships of
//! deleted accounts.

use super::*;

async fn post(app: &Router, token: &str, path: &str, body: Value) -> (StatusCode, Value) {
    call(app, Method::POST, path, Some(token), body).await
}

fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

#[tokio::test]
async fn vault_names_and_keys_have_their_own_small_limits() {
    let (app, state) = app_with_state().await;
    let c = register(&app, "vl-a@example.com", "pw-alice-123").await;
    register(&app, "vl-b@example.com", "pw-bobby-123").await;
    let ta = token(&app, "vl-a@example.com", "pw-alice-123").await;
    let tb = token(&app, "vl-b@example.com", "pw-bobby-123").await;
    let (a, b) = (user_id(&app, &ta).await, user_id(&app, &tb).await);
    let (name, key) = ("n".repeat(16 * 1024), "k".repeat(4096));
    let (long_name, long_key) = (format!("{name}n"), format!("{key}k"));
    let refused = |r: (StatusCode, Value)| assert_eq!(r.0, StatusCode::BAD_REQUEST, "{}", r.1);

    for (meta, wrapped) in [(&long_name, &key), (&name, &long_key)] {
        let body = json!({ "id": uuid(), "meta": meta, "wrapped_key": wrapped });
        refused(post(&app, &ta, "/api/vaults", body).await);
    }
    let body = json!({ "id": uuid(), "meta": name, "wrapped_key": key });
    ok(&app, Method::POST, "/api/vaults", &ta, body).await;

    let vault = format!("/api/vaults/{}", c.vault_id);
    let rename = |meta: &str| {
        let body = json!({ "meta": meta });
        call(&app, Method::PUT, &vault, Some(&ta), body)
    };
    refused(rename(&long_name).await);
    assert_eq!(rename(&name).await.0, StatusCode::OK);

    let members = format!("{vault}/members");
    let share = |k: &str| json!({ "user_id": b, "role": "read", "sealed_key": k });
    refused(post(&app, &ta, &members, share(&long_key)).await);
    ok(&app, Method::POST, &members, &ta, share(&key)).await;

    // A key replacement: the same limits, except for a name stored before them, so
    // that such a vault can still get a new key.
    let rotate = format!("{vault}/rotate");
    let body = |k: &str, meta: &str| {
        json!({ "items": [], "meta": meta, "keys": [
            { "user_id": a, "wrapped_key": "a2V5", "key_kind": "account" },
            { "user_id": b, "wrapped_key": k, "key_kind": "sealed" },
        ] })
    };
    refused(post(&app, &ta, &rotate, body(&long_key, "bmV3")).await);
    refused(post(&app, &ta, &rotate, body(&key, &long_name)).await);
    let old = "o".repeat(40_000);
    sqlx::query("UPDATE vaults SET meta = $1 WHERE id = $2")
        .bind(&old)
        .bind(&c.vault_id)
        .execute(&state.db)
        .await
        .unwrap();
    refused(post(&app, &ta, &rotate, body(&key, &"o".repeat(60_000))).await);
    ok(&app, Method::POST, &rotate, &ta, body(&key, &old)).await;
}

/// Only the owner makes someone an admin, by invitation or by a new role, also in a vault
/// without a signed member list (where one exists, its rules say the same).
#[tokio::test]
async fn only_the_owner_adds_admins() {
    let app = app().await;
    let pw = "pw-admins-123";
    let owner = register(&app, "ad-a@example.com", pw).await;
    let mut people = Vec::new();
    for who in ["b", "c", "d"] {
        let email = format!("ad-{who}@example.com");
        register(&app, &email, pw).await;
        let t = token(&app, &email, pw).await;
        people.push((user_id(&app, &t).await, t));
    }
    let ta = token(&app, "ad-a@example.com", pw).await;
    let [b, c, d] = &people[..] else {
        unreachable!()
    };
    let members = format!("/api/vaults/{}/members", owner.vault_id);
    let give = async |by: &str, to: &str, role: &str| {
        let body = json!({ "user_id": to, "role": role, "sealed_key": "a2V5" });
        post(&app, by, &members, body).await.0
    };
    assert_eq!(give(&ta, &b.0, "admin").await, StatusCode::OK);
    accept(&app, &b.1, &owner.vault_id).await;
    // The admin still shares, and changes what others may do below their own role.
    for role in ["read", "write"] {
        assert_eq!(give(&b.1, &c.0, role).await, StatusCode::OK);
    }
    for who in [&c.0, &d.0] {
        assert_eq!(give(&b.1, who, "admin").await, StatusCode::FORBIDDEN);
    }
    accept(&app, &c.1, &owner.vault_id).await;
    assert_eq!(give(&b.1, &c.0, "admin").await, StatusCode::FORBIDDEN);
    assert_eq!(give(&ta, &c.0, "admin").await, StatusCode::OK);
}

#[tokio::test]
async fn invitations_waiting_for_one_user_are_limited() {
    let (app, state) = app_with_state().await;
    let mut tokens = Vec::new();
    for who in ["a", "b", "c"] {
        let email = format!("iw-{who}@example.com");
        register(&app, &email, "pw-waiting-123").await;
        tokens.push(token(&app, &email, "pw-waiting-123").await);
    }
    let [ta, tb, tc] = &tokens[..] else {
        unreachable!()
    };
    let (a, c) = (user_id(&app, ta).await, user_id(&app, tc).await);
    let invite = |t: &str| {
        let (app, t, c) = (app.clone(), t.to_owned(), c.clone());
        async move {
            let id = uuid();
            let body = json!({ "id": id, "meta": "bWV0YQ", "wrapped_key": "a2V5" });
            ok(&app, Method::POST, "/api/vaults", &t, body).await;
            let body = json!({ "user_id": c, "role": "read", "sealed_key": "a2V5" });
            let (s, v) = post(&app, &t, &format!("/api/vaults/{id}/members"), body).await;
            (id, s, v)
        }
    };
    let refused = |(_, s, v): (String, StatusCode, Value)| {
        assert_eq!((s, &v["error"]), (StatusCode::CONFLICT, &json!("conflict")));
        assert!(v["message"].as_str().unwrap().contains("too many"), "{v}");
    };
    let mut last = String::new();
    for _ in 0..crate::vault::INVITATIONS_WAITING_PER_SENDER {
        let (id, s, v) = invite(ta).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        last = id;
    }
    refused(invite(ta).await);
    // One sharer can't keep the others out.
    let (_, s, v) = invite(tb).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // An invitation that waits already can still change.
    let body = json!({ "user_id": c, "role": "write", "sealed_key": "a2V5" });
    ok(
        &app,
        Method::POST,
        &format!("/api/vaults/{last}/members"),
        ta,
        body,
    )
    .await;
    // An answer makes room.
    ok(
        &app,
        Method::DELETE,
        &format!("/api/vaults/{last}/invitation"),
        tc,
        json!(null),
    )
    .await;
    let (_, s, v) = invite(ta).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // All sharers together.
    let waiting = invitations(&synced(&app, tc).await).len() as i64;
    for _ in waiting..crate::vault::INVITATIONS_WAITING {
        sqlx::query(
            "INSERT INTO vault_members (vault_id, user_id, role, wrapped_key, key_kind, created_at, status, invited_by, invited_at)
             VALUES ($1, $2, 'read', 'a2V5', 'sealed', 1, 'invited', $3, 1)",
        )
        .bind(uuid())
        .bind(&c)
        .bind(format!("other-than-{a}"))
        .execute(&state.db)
        .await
        .unwrap();
    }
    refused(invite(tb).await);
}

#[tokio::test]
async fn new_vaults_are_limited_per_hour_and_by_the_disk_reserve() {
    const MB: u64 = 1024 * 1024;
    let (app, state) = app_with_state().await;
    let c = register(&app, "vh@example.com", "pw-vaults-123").await;
    let t = token(&app, "vh@example.com", "pw-vaults-123").await;
    let new = || json!({ "id": uuid(), "meta": "bWV0YQ", "wrapped_key": "a2V5" });

    // Below the reserve: no new vault and no longer name; the same length, deleting
    // and a new key still work.
    state.disk.pretend_free(Some(1000 * MB));
    let full = |r: (StatusCode, Value)| {
        assert_eq!(
            (r.0, &r.1["error"]),
            (
                StatusCode::INSUFFICIENT_STORAGE,
                &json!("insufficient_storage")
            )
        );
    };
    full(post(&app, &t, "/api/vaults", new()).await);
    let vault = format!("/api/vaults/{}", c.vault_id);
    let stored = synced(&app, &t).await["vaults"][0]["meta"].clone();
    let longer = json!({ "meta": format!("{}x", stored.as_str().unwrap()) });
    full(call(&app, Method::PUT, &vault, Some(&t), longer).await);
    ok(&app, Method::PUT, &vault, &t, json!({ "meta": stored })).await;
    let me = user_id(&app, &t).await;
    let keys = json!([{ "user_id": me, "wrapped_key": "a2V5", "key_kind": "account" }]);
    ok(
        &app,
        Method::POST,
        &format!("{vault}/rotate"),
        &t,
        json!({ "keys": keys, "items": [], "meta": "bG9uZ2Vy" }),
    )
    .await;
    state.disk.pretend_free(Some(1 << 50));

    // Refused creates don't count, real ones do.
    let taken = json!({ "id": c.vault_id, "meta": "bWV0YQ", "wrapped_key": "a2V5" });
    for _ in 0..3 {
        let (s, _) = post(&app, &t, "/api/vaults", taken.clone()).await;
        assert_eq!(s, StatusCode::CONFLICT);
    }
    for _ in 0..crate::vault::VAULTS_PER_HOUR {
        ok(&app, Method::POST, "/api/vaults", &t, new()).await;
    }
    let (s, v) = post(&app, &t, "/api/vaults", new()).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(
        synced(&app, &t).await["vaults"].as_array().unwrap().len(),
        1 + crate::vault::VAULTS_PER_HOUR as usize,
        "the refused one is rolled back"
    );
}

#[tokio::test]
async fn new_vault_ids_have_one_spelling() {
    let app = app().await;
    let c = register(&app, "vid@example.com", "pw-spelling-1").await;
    let t = token(&app, "vid@example.com", "pw-spelling-1").await;
    let id = "8c6f2b8e-7a51-4c1e-9d55-2f1f5c2b7a10";
    for other in [
        c.vault_id.to_uppercase(),
        id.to_uppercase(),
        id.replace('-', ""),
        format!("{{{id}}}"),
        format!("urn:uuid:{id}"),
    ] {
        let body = json!({ "id": other, "meta": "bWV0YQ", "wrapped_key": "a2V5" });
        let (s, v) = post(&app, &t, "/api/vaults", body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{other}: {v}");
    }
    let body = json!({ "id": id, "meta": "bWV0YQ", "wrapped_key": "a2V5" });
    ok(&app, Method::POST, "/api/vaults", &t, body).await;
}

#[tokio::test]
async fn history_makes_room_at_the_storage_limit() {
    let (app, state) = app_with_state().await;
    let c = register(&app, "hq@example.com", "pw-history-12").await;
    let t = token(&app, "hq@example.com", "pw-history-12").await;
    let v = (c.vault_id.as_str(), &c.vault_key);
    let used = || async {
        ok(&app, Method::GET, "/api/account", &t, json!(null)).await["usage"]["storage_bytes"]
            .as_i64()
            .unwrap()
    };
    let limit = |mb: i64| admin_set(&app, json!({ "max_storage_mb_per_user": mb }));
    assert_eq!(limit(1).await.0, StatusCode::OK);

    // About 270 KB encrypted: the item and two versions fit into 1 MB.
    let (x, body) = new_item(v, &"0".repeat(200_000));
    ok(&app, Method::POST, "/api/items", &t, body).await;
    // Each edit a little larger, like a longer password.
    let mut sent = Vec::new();
    for n in 1..=6 {
        let text = n.to_string().repeat(200_000 + 10 * n);
        sent.push(edit_item(&app, &t, &x, v, &text).await);
        assert!(used().await <= 1024 * 1024, "edit {n}");
    }
    let kept = versions(&app, &t, &x).await;
    assert_eq!(kept.len(), 2, "the oldest went");
    let path = format!("/api/items/{x}/versions/{}", kept[0]["seq"]);
    let newest = ok(&app, Method::GET, &path, &t, json!(null)).await;
    assert_eq!(newest["data"], sent[4]["data"], "the newest version stays");

    // The trash passes at the limit too, and makes room the same way.
    let item = format!("/api/items/{x}");
    ok(&app, Method::DELETE, &item, &t, json!(null)).await;
    assert!(used().await <= 1024 * 1024);
    assert_eq!(stored_versions(&state, &x).await, 2);
    let restore = format!("{item}/restore");
    ok(&app, Method::POST, &restore, &t, json!(null)).await;

    // A limit lowered below what is used: an edit adds nothing on top, and doesn't
    // throw the whole history away either.
    assert_eq!(limit(0).await.0, StatusCode::OK);
    for n in 7..=9 {
        edit_item(&app, &t, &x, v, &n.to_string().repeat(200_000)).await;
    }
    let (before, versions_before) = (used().await, stored_versions(&state, &x).await);
    assert!(before > 1024 * 1024);
    assert_eq!(limit(1).await.0, StatusCode::OK);
    edit_item(&app, &t, &x, v, &"a".repeat(200_000)).await;
    assert!(used().await <= before);
    assert_eq!(stored_versions(&state, &x).await, versions_before);
}

/// An item's own old versions make room for its growth, whether or not they grew with
/// this edit; what doesn't fit without any of them is refused and changes nothing.
#[tokio::test]
async fn an_items_old_versions_make_room_for_its_growth() {
    let (app, state) = app_with_state().await;
    let c = register(&app, "hg@example.com", "pw-history-12").await;
    let t = token(&app, "hg@example.com", "pw-history-12").await;
    let v = (c.vault_id.as_str(), &c.vault_key);
    let used = || async {
        ok(&app, Method::GET, "/api/account", &t, json!(null)).await["usage"]["storage_bytes"]
            .as_i64()
            .unwrap()
    };
    let mb = 1024 * 1024;
    let set = |body: Value| admin_set(&app, body);
    assert_eq!(
        set(json!({ "max_storage_mb_per_user": 1 })).await.0,
        StatusCode::OK
    );
    // About 4/3 of the text once encrypted: the item and two versions, 800 KB.
    let (x, body) = new_item(v, &"0".repeat(200_000));
    ok(&app, Method::POST, "/api/items", &t, body).await;
    for n in 1..=2 {
        edit_item(&app, &t, &x, v, &n.to_string().repeat(200_000)).await;
    }
    assert_eq!(stored_versions(&state, &x).await, 2);
    // Grows by more than the free space: only the old versions make it fit.
    edit_item(&app, &t, &x, v, &"3".repeat(420_000)).await;
    assert!(used().await <= mb);
    assert_eq!(stored_versions(&state, &x).await, 1, "no more than needed");
    // Larger than the limit by itself: refused, history kept.
    let before = used().await;
    let path = format!("/api/items/{x}");
    let body = item_body(&x, v, &"4".repeat(800_000));
    let (s, e) = call(&app, Method::PUT, &path, Some(&t), body).await;
    assert_eq!(
        (s, &e["error"]),
        (StatusCode::FORBIDDEN, &json!("quota_exceeded"))
    );
    assert_eq!(
        (used().await, stored_versions(&state, &x).await),
        (before, 1)
    );
}

/// The same when the item already has all the versions the admin lets it keep: saving
/// one then drops one of the same size, so its history doesn't grow at all.
#[tokio::test]
async fn a_full_history_makes_room_too() {
    let (app, state) = app_with_state().await;
    let c = register(&app, "hf@example.com", "pw-history-12").await;
    let t = token(&app, "hf@example.com", "pw-history-12").await;
    let v = (c.vault_id.as_str(), &c.vault_key);
    let set = |body: Value| admin_set(&app, body);
    let limits = json!({ "max_storage_mb_per_user": 1, "item_versions_kept": 2 });
    assert_eq!(set(limits).await.0, StatusCode::OK);
    let (x, body) = new_item(v, &"0".repeat(200_000));
    ok(&app, Method::POST, "/api/items", &t, body).await;
    for n in 1..=3 {
        edit_item(&app, &t, &x, v, &n.to_string().repeat(200_000)).await;
    }
    assert_eq!(stored_versions(&state, &x).await, 2);
    edit_item(&app, &t, &x, v, &"4".repeat(420_000)).await;
    assert_eq!(stored_versions(&state, &x).await, 1);
    let account = ok(&app, Method::GET, "/api/account", &t, json!(null)).await;
    assert!(account["usage"]["storage_bytes"].as_i64().unwrap() <= 1024 * 1024);
}

/// Bob deletes his account while an invitation for him is being written: the first
/// look found him, but no membership may be left behind.
#[tokio::test]
async fn an_invitation_crossing_the_deletion_of_its_account_is_refused() {
    let mut config = test_config().await;
    let dir = on_disk(&mut config);
    let state = App::new(config).await.unwrap();
    let app = crate::router(state.clone());
    let alice = register(&app, "gx-a@example.com", "pw-alice-123").await;
    register(&app, "gx-b@example.com", "pw-bobby-123").await;
    let ta = token(&app, "gx-a@example.com", "pw-alice-123").await;
    let tb = token(&app, "gx-b@example.com", "pw-bobby-123").await;
    let bob = user_id(&app, &tb).await;
    // The deletion holds Bob's row (SQLite: the write lock) while the share starts.
    let mut deletion = state.db.begin().await.unwrap();
    sqlx::query("UPDATE users SET updated_at = updated_at WHERE id = $1")
        .bind(&bob)
        .execute(&mut *deletion)
        .await
        .unwrap();
    let sharing = tokio::spawn({
        let (app, ta) = (app.clone(), ta.clone());
        async move { share(&app, &alice, &ta, "gx-b@example.com", "read").await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!sharing.is_finished(), "the share waits for the deletion");
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&bob)
        .execute(&mut *deletion)
        .await
        .unwrap();
    deletion.commit().await.unwrap();
    let (s, v) = sharing.await.unwrap();
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(v["message"], "unknown user");
    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM vault_members WHERE user_id = $1 AND status = 'invited'",
    )
    .bind(&bob)
    .fetch_one(&state.db)
    .await
    .unwrap();
    assert_eq!(left, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn memberships_without_an_account_are_removed_by_the_sweeper() {
    let (app, state) = app_with_state().await;
    let alice = register(&app, "gm-a@example.com", "pw-alice-123").await;
    register(&app, "gm-b@example.com", "pw-bobby-123").await;
    let ta = token(&app, "gm-a@example.com", "pw-alice-123").await;
    let tb = token(&app, "gm-b@example.com", "pw-bobby-123").await;
    assert_eq!(
        share(&app, &alice, &ta, "gm-b@example.com", "read").await.0,
        StatusCode::OK
    );
    accept(&app, &tb, &alice.vault_id).await;
    let drop_ghosts = || crate::vault::drop_ghost_members(&state);
    assert_eq!(drop_ghosts().await.unwrap(), 0, "Bob has an account");
    sqlx::query(
        "INSERT INTO vault_members (vault_id, user_id, role, wrapped_key, key_kind, created_at, status)
         VALUES ($1, $2, 'read', 'a2V5', 'sealed', 1, 'invited')",
    )
    .bind(&alice.vault_id)
    .bind(uuid())
    .execute(&state.db)
    .await
    .unwrap();
    let (a, b) = (user_id(&app, &ta).await, user_id(&app, &tb).await);
    let body = json!({ "items": [], "keys": [
        { "user_id": a, "wrapped_key": "a2V5", "key_kind": "account" },
        { "user_id": b, "wrapped_key": "a2V5", "key_kind": "sealed" },
    ] });
    let rotate = format!("/api/vaults/{}/rotate", alice.vault_id);
    let (s, v) = post(&app, &ta, &rotate, body.clone()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "the ghost needs a key: {v}");

    let before = rev_of(&app, &ta).await;
    assert_eq!(drop_ghosts().await.unwrap(), 1);
    let sync = synced(&app, &ta).await;
    assert!(sync["revision"].as_i64().unwrap() > before);
    let vault = vault_in(&sync, &alice.vault_id).unwrap();
    assert_eq!(vault["rotation_pending"], 1);
    ok(&app, Method::POST, &rotate, &ta, body).await;
    assert_eq!(drop_ghosts().await.unwrap(), 0);
}
