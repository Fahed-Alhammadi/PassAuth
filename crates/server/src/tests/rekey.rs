//! Replacing a vault key in parts (migration 22): the same outcome as the one-request
//! routes, with and without removing a member; writes between the parts and the commit;
//! the check over the staged set; who may use a stage; its limits; lost answers and
//! slow commits; what sweeps it; and commits crossing every other kind of write.

use passauth_core::manifest;

use super::manifest::{entry, link_of, sent, started, verdict};
use super::sec789::{expire_sessions_of, session_as};
use super::signing::{User, identity, input, signed_add, user};
use super::*;
use crate::vault::{
    DONE_TTL, KEY_REPLACEMENTS_PER_HOUR, OPEN_TTL, REKEYS_PER_HOUR, check_of, digest,
};

const MB: u64 = 1024 * 1024;
const NEW_APP: &str = "ios/0.12.0";

fn rekeys(vault: &str) -> String {
    format!("/api/vaults/{vault}/rekeys")
}

async fn begin(app: &Router, t: &str, vault: &str, epoch: i64) -> (StatusCode, Value) {
    call(
        app,
        Method::POST,
        &rekeys(vault),
        Some(t),
        json!({ "key_epoch": epoch }),
    )
    .await
}

/// A new stage's id.
async fn stage(app: &Router, t: &str, vault: &str, epoch: i64) -> String {
    let (s, v) = begin(app, t, vault, epoch).await;
    assert_eq!((s, &v["expires_in"]), (StatusCode::OK, &json!(3600)), "{v}");
    v["id"].as_str().unwrap().to_owned()
}

async fn part(
    app: &Router,
    t: &str,
    vault: &str,
    id: &str,
    items: &[Value],
) -> (StatusCode, Value) {
    let path = format!("{}/{id}/items", rekeys(vault));
    call(app, Method::PUT, &path, Some(t), json!({ "items": items })).await
}

async fn commit(app: &Router, t: &str, vault: &str, id: &str, body: &Value) -> (StatusCode, Value) {
    let path = format!("{}/{id}/commit", rekeys(vault));
    call(app, Method::POST, &path, Some(t), body.clone()).await
}

/// What an error answer names, with its status.
fn refused((s, v): (StatusCode, Value)) -> (u16, String) {
    assert!(!s.is_success(), "{v}");
    (
        s.as_u16(),
        v["error"].as_str().unwrap_or_default().to_owned(),
    )
}

fn is(status: u16, code: &str) -> (u16, String) {
    (status, code.to_owned())
}

/// Every item `sync` shows in `vault`, re-encrypted with `key`, as a part carries it.
fn reencrypted(sync: &Value, vault: &str, key: &SymmetricKey) -> Vec<Value> {
    sync["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["vault_id"] == vault)
        .map(|i| {
            let id = i["id"].as_str().unwrap();
            let mut b = item_body(id, (vault, key), "re-encrypted");
            b["revision"] = i["revision"].clone();
            b
        })
        .collect()
}

fn check(items: &[Value]) -> String {
    let mut rows: Vec<(String, i64, String)> = items
        .iter()
        .map(|i| {
            let s = |k: &str| i[k].as_str().unwrap();
            (
                s("id").to_owned(),
                i["revision"].as_i64().unwrap(),
                digest(s("key"), s("data")),
            )
        })
        .collect();
    check_of(&mut rows)
}

/// An unsigned commit body: new keys for `members`, the first of them the caller.
fn body(epoch: i64, members: &[&str], items: &[Value]) -> Value {
    json!({ "key_epoch": epoch, "keys": keys(members), "meta": "bmV3LW5hbWU", "check": check(items) })
}

fn keys(members: &[&str]) -> Value {
    members
        .iter()
        .enumerate()
        .map(|(n, u)| {
            json!({ "user_id": u, "wrapped_key": format!("bmV3{n}"), "key_kind": if n == 0 { "account" } else { "sealed" } })
        })
        .collect()
}

/// Alice's vault with two members (`write`, `admin`), an invitee and three items, one of
/// them edited (so it has a version) and one in the trash.
struct Scene {
    app: Router,
    state: AppState,
    dir: std::path::PathBuf,
    alice: Client,
    ta: String,
    tb: String,
    tc: String,
    td: String,
    a: String,
    b: String,
    c: String,
    d: String,
    items: Vec<String>,
}

impl Scene {
    fn vault(&self) -> &str {
        &self.alice.vault_id
    }

    fn vault_and_key(&self) -> (&str, &SymmetricKey) {
        (&self.alice.vault_id, &self.alice.vault_key)
    }

    async fn sync(&self) -> Value {
        synced(&self.app, &self.ta).await
    }

    /// Alice's stage with the whole vault in it: its id and items.
    async fn staged(&self, key: &SymmetricKey) -> (String, Vec<Value>) {
        let items = reencrypted(&self.sync().await, self.vault(), key);
        let id = stage(&self.app, &self.ta, self.vault(), 0).await;
        let (s, v) = part(&self.app, &self.ta, self.vault(), &id, &items).await;
        assert_eq!((s, &v["stale"]), (StatusCode::OK, &json!([])), "{v}");
        (id, items)
    }

    fn everyone(&self) -> Vec<&str> {
        vec![&self.a, &self.b, &self.c, &self.d]
    }

    async fn count(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql)
            .fetch_one(&self.state.db)
            .await
            .unwrap()
    }

    async fn stages(&self) -> i64 {
        self.count("SELECT COUNT(*) FROM vault_rekeys").await
    }

    async fn staged_rows(&self) -> i64 {
        self.count("SELECT COUNT(*) FROM vault_rekey_items").await
    }

    /// The rows of a finished stage go shortly after the answer.
    async fn cleaned(&self) {
        for _ in 0..200 {
            if self.staged_rows().await == 0 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        panic!("staged items are still there");
    }

    /// Everything a refused request must leave alone.
    async fn untouched(&self, before: &Value) {
        let now = self.sync().await;
        assert_eq!(now["items"], before["items"]);
        assert_eq!(now["vaults"], before["vaults"]);
        assert_eq!(now["revision"], before["revision"]);
    }

    fn done(self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn scene() -> Scene {
    let mut config = test_config().await;
    let dir = on_disk(&mut config);
    let state = App::new(config).await.unwrap();
    let app = crate::router(state.clone());
    let pw = "pw-rekey-1234";
    let alice = register(&app, "rk-a@example.com", pw).await;
    for e in ["rk-b@example.com", "rk-c@example.com", "rk-d@example.com"] {
        register(&app, e, pw).await;
    }
    let ta = token(&app, "rk-a@example.com", pw).await;
    let tb = token(&app, "rk-b@example.com", pw).await;
    let tc = token(&app, "rk-c@example.com", pw).await;
    let td = token(&app, "rk-d@example.com", pw).await;
    for (email, role) in [
        ("rk-b@example.com", "write"),
        ("rk-c@example.com", "admin"),
        ("rk-d@example.com", "read"),
    ] {
        assert_eq!(
            share(&app, &alice, &ta, email, role).await.0,
            StatusCode::OK
        );
    }
    accept(&app, &tb, &alice.vault_id).await;
    accept(&app, &tc, &alice.vault_id).await;
    let vault = (alice.vault_id.as_str(), &alice.vault_key);
    let mut items = Vec::new();
    for name in ["one", "two", "three"] {
        let (id, b) = new_item(vault, name);
        ok(&app, Method::POST, "/api/items", &ta, b).await;
        items.push(id);
    }
    let edited = item_body(&items[0], vault, "one, edited");
    ok(
        &app,
        Method::PUT,
        &format!("/api/items/{}", items[0]),
        &tb,
        edited,
    )
    .await;
    ok(
        &app,
        Method::DELETE,
        &format!("/api/items/{}", items[2]),
        &ta,
        json!(null),
    )
    .await;
    let (a, b, c, d) = (
        user_id(&app, &ta).await,
        user_id(&app, &tb).await,
        user_id(&app, &tc).await,
        user_id(&app, &td).await,
    );
    Scene {
        app,
        state,
        dir,
        alice,
        ta,
        tb,
        tc,
        td,
        a,
        b,
        c,
        d,
        items,
    }
}

/// What a key replacement left behind, with the ids and clock values that differ
/// between two runs taken out.
async fn outcome(s: &Scene, cursor: &Value, items: &[Value]) -> Value {
    let sync = s.sync().await;
    let v = vault_in(&sync, s.vault()).unwrap();
    let mut rows = Vec::new();
    for (n, sent) in items.iter().enumerate() {
        let row = item_in(&sync, sent["id"].as_str().unwrap()).unwrap();
        assert_eq!(
            (&row["item_key"], &row["data"]),
            (&sent["key"], &sent["data"])
        );
        assert_ne!(row["revision"], sent["revision"]);
        rows.push(json!([
            n,
            row["deleted_at"].is_i64(),
            row["seq"],
            row["revision"] == items_revision(&sync, items)
        ]));
    }
    let editors: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT updated_by FROM items WHERE vault_id = $1 ORDER BY created_at, id",
    )
    .bind(s.vault())
    .fetch_all(&s.state.db)
    .await
    .unwrap();
    let delta = delta(&s.app, &s.tb, cursor, "").await;
    let bobs = synced(&s.app, &s.tb).await;
    let invitation = &synced(&s.app, &s.td).await["invitations"][0];
    let events: Vec<Value> = stored_events(&s.state)
        .await
        .iter()
        .filter(|e| {
            let kind = e["type"].as_str().unwrap();
            kind == "vault.key_rotated" || kind == "member.removed"
        })
        .map(|e| {
            json!([
                e["type"],
                e["data"],
                e["actor_id"] == s.a.as_str(),
                e["target_user_id"].is_string()
            ])
        })
        .collect();
    json!({
        "vault": [v["key_epoch"], v["rotation_pending"], v["meta"], v["wrapped_key"], v["key_kind"], v["seq"], v["manifest_seq"]],
        "rows": rows,
        "edited by someone": editors.iter().filter(|e| e.is_some()).count(),
        "versions": s.count("SELECT COUNT(*) FROM item_versions").await,
        "reset for bob": delta["reset"].as_array().map(Vec::len),
        "bob's key": vault_in(&bobs, s.vault()).map(|v| v["wrapped_key"].clone()),
        "invitation": [invitation["sealed_key"], invitation["wrapped_key"], invitation["meta"], invitation["key_epoch"]],
        "events": events,
    })
}

fn items_revision(sync: &Value, items: &[Value]) -> Value {
    item_in(sync, items[0]["id"].as_str().unwrap()).unwrap()["revision"].clone()
}

#[tokio::test]
async fn a_replacement_in_parts_equals_one_in_a_single_request() {
    for remove in [false, true] {
        let mut results = Vec::new();
        for staged in [false, true] {
            let s = scene().await;
            let key = SymmetricKey::generate().unwrap();
            let cursor = synced(&s.app, &s.tb).await["cursor"].clone();
            let items = reencrypted(&s.sync().await, s.vault(), &key);
            assert_eq!(items.len(), 3);
            // The admin (accepted) leaves in the removal.
            let members = if remove {
                vec![s.a.as_str(), &s.b, &s.d]
            } else {
                s.everyone()
            };
            let mut b = body(0, &members, &items);
            if staged {
                let before = s.sync().await;
                let events = stored_events(&s.state).await.len();
                let id = stage(&s.app, &s.ta, s.vault(), 0).await;
                // In two parts, the second sent twice (its answer got lost).
                for p in [&items[..2], &items[2..], &items[2..]] {
                    let (st, v) = part(&s.app, &s.ta, s.vault(), &id, p).await;
                    assert_eq!((st, &v["stale"]), (StatusCode::OK, &json!([])), "{v}");
                }
                // Until the commit nobody sees any of it.
                s.untouched(&before).await;
                assert_eq!(delta(&s.app, &s.tb, &cursor, "").await["items"], json!([]));
                assert_eq!(stored_events(&s.state).await.len(), events);
                if remove {
                    b["remove"] = s.c.as_str().into();
                }
                let (st, v) = commit(&s.app, &s.ta, s.vault(), &id, &b).await;
                assert_eq!((st, v), (StatusCode::OK, json!({ "key_epoch": 1 })));
                s.cleaned().await;
            } else {
                b["items"] = json!(items);
                let path = if remove {
                    format!("/api/vaults/{}/members/{}/remove", s.vault(), s.c)
                } else {
                    format!("/api/vaults/{}/rotate", s.vault())
                };
                ok(&s.app, Method::POST, &path, &s.ta, b).await;
            }
            let gone = vault_in(&synced(&s.app, &s.tc).await, s.vault()).is_none();
            assert_eq!(gone, remove, "the admin's access");
            results.push(outcome(&s, &cursor, &items).await);
            s.done();
        }
        assert_eq!(results[0], results[1], "remove: {remove}");
        assert_eq!(results[0]["vault"][0], 1);
        assert_eq!(results[0]["versions"], 0);
        assert_eq!(results[0]["reset for bob"], 1);
    }
}

#[tokio::test]
async fn a_signed_vault_with_a_manifest_gets_its_key_in_parts() {
    let (app, state) = app_with_state().await;
    let a = user(&app, "rks-a@example.com").await;
    let b = user(&app, "rks-b@example.com").await;
    let c = user(&app, "rks-c@example.com").await;
    // Only apps that keep manifests are signed in.
    let a = User {
        t: session_as(&app, "rks-a@example.com", "pw-signing-1", Some(NEW_APP)).await,
        ..a
    };
    let b = User {
        t: session_as(&app, "rks-b@example.com", "pw-signing-1", Some(NEW_APP)).await,
        ..b
    };
    let c = User {
        t: session_as(&app, "rks-c@example.com", "pw-signing-1", Some(NEW_APP)).await,
        ..c
    };
    expire_sessions_of(&state, None).await;
    let (alice, bob, carol) = (
        identity(&app, &a).await,
        identity(&app, &b).await,
        identity(&app, &c).await,
    );
    let mut members = vec![input(&alice.public(), "owner")];
    for (n, who, to) in [(1, &bob, &b), (2, &carol, &c)] {
        members.push(input(&who.public(), "write"));
        let (s, v) = signed_add(&app, &a, &alice, &who.public(), "write", n, &members).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        accept(&app, &to.t, &a.c.vault_id).await;
    }
    let vault = (a.c.vault_id.as_str(), &a.c.vault_key);
    for name in ["x", "y"] {
        ok(
            &app,
            Method::POST,
            "/api/items",
            &a.t,
            new_item(vault, name).1,
        )
        .await;
    }
    started(&app, &a.t, vault).await;
    let sync = synced(&app, &a.t).await;

    let (key, wrapped) = a.c.unlocked.new_vault_key(vault.0).unwrap();
    let items = reencrypted(&sync, vault.0, &key);
    let id = stage(&app, &a.t, vault.0, 0).await;
    ok(
        &app,
        Method::PUT,
        &format!("{}/{id}/items", rekeys(vault.0)),
        &a.t,
        json!({ "items": items }),
    )
    .await;
    let fresh: Vec<_> = items
        .iter()
        .map(|i| entry(i["id"].as_str().unwrap(), false, i))
        .collect();
    let share = alice
        .seal_and_sign_share(&key, vault.0, &bob.public(), "write", 1)
        .unwrap();
    let roster = |version, epoch, list: &[_]| {
        let r = alice
            .sign_roster_unchecked(&key, vault.0, version, epoch, list)
            .unwrap();
        r.to_json().unwrap()
    };
    let link = link_of(&sync, vault.0);
    let sealed = |seq, prev: &str| {
        json!([sent(
            vault.0,
            &manifest::start(&key, vault.0, 1, seq, Some(prev), &fresh).unwrap()
        )])
    };
    let good = json!({
        "key_epoch": 0, "meta": "bmV3LW5hbWU", "check": check(&items), "remove": c.id,
        "keys": [
            { "user_id": a.id, "wrapped_key": wrapped, "key_kind": "account" },
            { "user_id": b.id, "wrapped_key": share.sealed_key, "key_kind": "sealed", "signature": share.signature },
        ],
        "roster": roster(3, 1, &members[..2]), "manifests": sealed(2, &link),
    });
    // Everything `/remove` refuses, with nothing changed and the stage still open.
    let with = |field: &str, value: Value| {
        let mut b = good.clone();
        b[field] = value;
        b
    };
    let mut bad_share = good.clone();
    bad_share["keys"][1]["signature"] = json!(b64(&[7; 64]));
    for (b, why) in [
        (with("manifests", json!([])), is(400, "manifest_required")),
        (
            with("manifests", sealed(3, &link)),
            is(409, "manifest_conflict"),
        ),
        (
            with("manifests", sealed(2, &b64(&[5; 32]))),
            is(409, "manifest_conflict"),
        ),
        (
            with("roster", json!(roster(4, 1, &members[..2]))),
            is(409, "member_roster_changed"),
        ),
        (
            with("roster", json!(roster(3, 1, &members))),
            is(409, "members_changed"),
        ),
        (
            with("roster", json!(roster(3, 0, &members[..2]))),
            is(409, "members_changed"),
        ),
        (with("remove", json!(null)), is(400, "bad_request")),
        (bad_share, is(400, "bad_signature")),
    ] {
        assert_eq!(refused(commit(&app, &a.t, vault.0, &id, &b).await), why);
    }
    let mut unsigned = body(0, &[&a.id, &b.id], &items);
    unsigned["remove"] = json!(c.id);
    assert_eq!(
        refused(commit(&app, &a.t, vault.0, &id, &unsigned).await),
        is(400, "update_required")
    );
    // A write between the app's sync and its commit: the manifest is another's by now.
    let (z, mut z_body) = new_item(vault, "z");
    let next = manifest::advance(
        vault.1,
        vault.0,
        0,
        manifest::Row {
            seq: 1,
            prev: vault_in(&sync, vault.0).unwrap()["manifest_prev"].as_str(),
            sealed: vault_in(&sync, vault.0).unwrap()["manifest"].as_str(),
        },
        &[],
        &[entry(&z, false, &z_body)],
    )
    .unwrap();
    z_body["manifests"] = json!([sent(vault.0, &next)]);
    ok(&app, Method::POST, "/api/items", &b.t, z_body).await;
    assert_eq!(
        refused(commit(&app, &a.t, vault.0, &id, &good).await),
        is(409, "manifest_conflict")
    );
    let sync2 = synced(&app, &a.t).await;
    assert_eq!(vault_in(&sync2, vault.0).unwrap()["key_epoch"], 0);
    assert!(vault_in(&synced(&app, &c.t).await, vault.0).is_some());

    // The next round: only the new item, then head and manifest from the new sync.
    let mut all = items.clone();
    all.extend(
        reencrypted(&sync2, vault.0, &key)
            .into_iter()
            .filter(|i| i["id"] == z.as_str()),
    );
    let path = format!("{}/{id}/items", rekeys(vault.0));
    ok(&app, Method::PUT, &path, &a.t, json!({ "items": [all[2]] })).await;
    let fresh: Vec<_> = all
        .iter()
        .map(|i| entry(i["id"].as_str().unwrap(), false, i))
        .collect();
    let w = manifest::start(&key, vault.0, 1, 3, Some(&link_of(&sync2, vault.0)), &fresh).unwrap();
    let mut b2 = with("manifests", json!([sent(vault.0, &w)]));
    b2["check"] = json!(check(&all));
    let (s, v) = commit(&app, &a.t, vault.0, &id, &b2).await;
    assert_eq!((s, v), (StatusCode::OK, json!({ "key_epoch": 1 })));
    for t in [&a.t, &b.t] {
        let sync = synced(&app, t).await;
        assert_eq!(verdict(&sync, (vault.0, &key), None), manifest::Status::Ok);
        let v = vault_in(&sync, vault.0).unwrap();
        assert_eq!(
            (&v["member_roster_seq"], &v["manifest_seq"]),
            (&json!(3), &json!(3)),
            "{v}"
        );
    }
    let theirs = synced(&app, &b.t).await;
    let sealed_key = vault_in(&theirs, vault.0).unwrap()["wrapped_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(sealed_key, share.sealed_key);
    assert!(vault_in(&synced(&app, &c.t).await, vault.0).is_none());
}

/// More items than one copy statement takes, and items larger than one.
#[tokio::test]
async fn many_and_large_items_are_all_copied() {
    let app = app().await;
    let c = register(&app, "rkn@example.com", "pw-rekey-1234").await;
    let t = token(&app, "rkn@example.com", "pw-rekey-1234").await;
    let mut import: Vec<Value> = (0..450)
        .map(|n| new_item((&c.vault_id, &c.vault_key), &format!("item {n}")).1)
        .collect();
    for i in import.iter_mut().step_by(100) {
        i["data"] = "x".repeat(1_500_000).into();
    }
    for chunk in import.chunks(150) {
        ok(
            &app,
            Method::POST,
            "/api/items/import",
            &t,
            json!({ "items": chunk }),
        )
        .await;
    }
    let key = SymmetricKey::generate().unwrap();
    let mut items = reencrypted(&synced(&app, &t).await, &c.vault_id, &key);
    for (n, i) in items.iter_mut().enumerate().step_by(90) {
        i["data"] = format!("{n}{}", "y".repeat(1_400_000)).into();
    }
    let id = stage(&app, &t, &c.vault_id, 0).await;
    for chunk in items.chunks(200) {
        let (s, v) = part(&app, &t, &c.vault_id, &id, chunk).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let me = user_id(&app, &t).await;
    let (s, v) = commit(&app, &t, &c.vault_id, &id, &body(0, &[&me], &items)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let sync = synced(&app, &t).await;
    assert_eq!(sync["items"].as_array().unwrap().len(), 450);
    for i in &items {
        let row = item_in(&sync, i["id"].as_str().unwrap()).unwrap();
        assert!(row["data"] == i["data"] && row["item_key"] == i["key"]);
    }
}

#[tokio::test]
async fn who_may_be_removed_in_a_commit() {
    let s = scene().await;
    let key = SymmetricKey::generate().unwrap();
    // The admin's own stage.
    let items = reencrypted(&synced(&s.app, &s.tc).await, s.vault(), &key);
    let id = stage(&s.app, &s.tc, s.vault(), 0).await;
    part(&s.app, &s.tc, s.vault(), &id, &items).await;
    let before = s.sync().await;
    let try_remove = |who: &str, members: Vec<&str>| {
        let mut b = body(0, &members, &items);
        b["remove"] = who.into();
        let (app, tc, vault, id) = (
            s.app.clone(),
            s.tc.clone(),
            s.vault().to_owned(),
            id.clone(),
        );
        async move { commit(&app, &tc, &vault, &id, &b).await }
    };
    // The owner, oneself, a stranger.
    assert_eq!(
        refused(try_remove(&s.a, vec![&s.c, &s.b, &s.d]).await),
        is(403, "forbidden")
    );
    assert_eq!(
        refused(try_remove(&s.c, vec![&s.a, &s.b, &s.d]).await),
        is(400, "bad_request")
    );
    let nobody = uuid::Uuid::new_v4().to_string();
    assert_eq!(
        refused(try_remove(&nobody, vec![&s.c, &s.b, &s.d]).await),
        is(404, "not_found")
    );
    // Another admin is at the caller's own level.
    let (st, v) = share(&s.app, &s.alice, &s.ta, "rk-b@example.com", "admin").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        refused(try_remove(&s.b, vec![&s.c, &s.a, &s.d]).await),
        is(403, "forbidden")
    );
    share(&s.app, &s.alice, &s.ta, "rk-b@example.com", "write").await;
    // Keys for someone who leaves, or not for everyone who stays.
    assert_eq!(
        refused(try_remove(&s.b, vec![&s.c, &s.a, &s.b, &s.d]).await),
        is(400, "bad_request")
    );
    assert_eq!(
        refused(try_remove(&s.b, vec![&s.c, &s.a]).await),
        is(400, "bad_request")
    );
    assert_eq!(s.sync().await["items"], before["items"]);
    // Someone only invited: gone, and told.
    let cursor = synced(&s.app, &s.td).await;
    assert_eq!(cursor["invitations"].as_array().unwrap().len(), 1);
    let (st, v) = try_remove(&s.d, vec![&s.c, &s.a, &s.b]).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let after = synced(&s.app, &s.td).await;
    assert_eq!(after["invitations"], json!([]));
    assert_ne!(after["revision"], cursor["revision"]);
    s.done();
}

#[tokio::test]
async fn writes_after_staging_refuse_the_commit_until_their_item_is_staged_again() {
    let s = scene().await;
    let key = SymmetricKey::generate().unwrap();
    let (id, mut items) = s.staged(&key).await;
    let path = |n: usize| format!("/api/items/{}", s.items[n]);
    let other = new_vault(&s.app, &s.alice, &s.ta).await;
    let (moved, moved_body) = new_item((&other.0, &other.1), "elsewhere");
    let there = ok(&s.app, Method::POST, "/api/items", &s.ta, moved_body).await;
    // Each kind of write into the vault, by a member, after everything was staged.
    for kind in ["add", "edit", "trash", "restore", "move in"] {
        match kind {
            "add" => {
                let b = new_item(s.vault_and_key(), "new").1;
                ok(&s.app, Method::POST, "/api/items", &s.tb, b).await;
            }
            "edit" => {
                let b = item_body(&s.items[1], s.vault_and_key(), "edited");
                ok(&s.app, Method::PUT, &path(1), &s.tb, b).await;
            }
            "trash" => {
                ok(&s.app, Method::DELETE, &path(1), &s.tb, json!(null)).await;
            }
            "restore" => {
                ok(
                    &s.app,
                    Method::POST,
                    &format!("{}/restore", path(1)),
                    &s.tb,
                    json!(null),
                )
                .await;
            }
            _ => {
                let mut b = item_body(&moved, s.vault_and_key(), "moved in");
                b["revision"] = there["revision"].clone();
                ok(
                    &s.app,
                    Method::PUT,
                    &format!("/api/items/{moved}"),
                    &s.ta,
                    b,
                )
                .await;
            }
        }
        let before = s.sync().await;
        let b = body(0, &s.everyone(), &items);
        let answer = refused(commit(&s.app, &s.ta, s.vault(), &id, &b).await);
        assert_eq!(answer, is(409, "revision_conflict"), "{kind}");
        s.untouched(&before).await;
        // That item alone again; its old copy is refused by its revision.
        let (st, v) = part(&s.app, &s.ta, s.vault(), &id, &items).await;
        assert_eq!(st, StatusCode::OK);
        let now = reencrypted(&before, s.vault(), &key);
        let known = |i: &Value| {
            items
                .iter()
                .any(|o| o["id"] == i["id"] && o["revision"] == i["revision"])
        };
        let changed: Vec<Value> = now.iter().filter(|i| !known(i)).cloned().collect();
        assert_eq!(changed.len(), 1, "{kind}");
        let stale = v["stale"].as_array().unwrap();
        assert!(stale.iter().all(|x| *x == changed[0]["id"]), "{kind}: {v}");
        let (_, v) = part(&s.app, &s.ta, s.vault(), &id, &changed).await;
        assert_eq!(v["stale"], json!([]));
        items.retain(|i| i["id"] != changed[0]["id"]);
        items.extend(changed);
    }
    // Items that leave the vault don't hold the commit up: deleted for good, moved out.
    ok(
        &s.app,
        Method::DELETE,
        &format!("{}/permanent", path(2)),
        &s.ta,
        json!(null),
    )
    .await;
    let mut b = item_body(&moved, (&other.0, &other.1), "moved out");
    b["revision"] = item_in(&s.sync().await, &moved).unwrap()["revision"].clone();
    ok(
        &s.app,
        Method::PUT,
        &format!("/api/items/{moved}"),
        &s.ta,
        b,
    )
    .await;
    items.retain(|i| i["id"] != s.items[2].as_str() && i["id"] != moved.as_str());
    let (st, v) = commit(
        &s.app,
        &s.ta,
        s.vault(),
        &id,
        &body(0, &s.everyone(), &items),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let sync = s.sync().await;
    assert_eq!(
        item_in(&sync, &moved).unwrap()["vault_id"],
        other.0.as_str()
    );
    for i in &items {
        assert_eq!(
            item_in(&sync, i["id"].as_str().unwrap()).unwrap()["data"],
            i["data"]
        );
    }
    s.done();
}

#[tokio::test]
async fn the_check_decides_what_replaces_the_items() {
    let s = scene().await;
    let key = SymmetricKey::generate().unwrap();
    let (id, items) = s.staged(&key).await;
    let before = s.sync().await;
    // Another ciphertext of the same revision lands late (a duplicate of an earlier
    // round, another session): the commit for the first one is refused, and the stage
    // is never offered again.
    let mut late = item_body(&s.items[0], (s.vault(), &key), "something else");
    late["revision"] = items
        .iter()
        .find(|i| i["id"] == s.items[0].as_str())
        .unwrap()["revision"]
        .clone();
    assert_eq!(
        part(&s.app, &s.ta, s.vault(), &id, &[late]).await.0,
        StatusCode::OK
    );
    let b = body(0, &s.everyone(), &items);
    for _ in 0..2 {
        assert_eq!(
            refused(commit(&s.app, &s.ta, s.vault(), &id, &b).await),
            is(409, "rekey_gone")
        );
    }
    s.untouched(&before).await;
    assert_eq!((s.stages().await, s.staged_rows().await), (0, 0));
    s.done();
}

/// The same vector is in web/src/lib/rekey.test.ts: app and server must agree.
#[test]
fn digests_and_checks_are_the_apps() {
    assert_eq!(
        digest("a2V5", "ZGF0YQ"),
        "udJ7ImCwtTZ1SdPLvpyK02C-s2rRVHgNdAElGctQnRc"
    );
    let mut rows = vec![
        (
            "b0000000-0000-4000-8000-000000000000".to_owned(),
            1_766_000_000_001,
            digest("a2V5", "ZGF0YQ"),
        ),
        (
            "0b000000-0000-4000-8000-000000000000".to_owned(),
            7,
            digest("k", ""),
        ),
        (
            "B0000000-0000-4000-8000-000000000000".to_owned(),
            12,
            digest("", "d"),
        ),
    ];
    // Byte order: digits, capitals, small letters.
    let check = check_of(&mut rows);
    assert!(rows[0].0.starts_with('0') && rows[1].0.starts_with('B') && rows[2].0.starts_with('b'));
    assert_eq!(check, "v5H7oV2W5tYXZ0ck_ixU4b40GTe1dJlzZHlhpzzBMEo");
    assert_eq!(
        check_of(&mut []),
        "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
    );
}

#[tokio::test]
async fn the_first_of_two_admins_wins() {
    let s = scene().await;
    let (k1, k2) = (
        SymmetricKey::generate().unwrap(),
        SymmetricKey::generate().unwrap(),
    );
    let (mine, items) = s.staged(&k1).await;
    let theirs = stage(&s.app, &s.tc, s.vault(), 0).await;
    let other = reencrypted(&s.sync().await, s.vault(), &k2);
    part(&s.app, &s.tc, s.vault(), &theirs, &other).await;
    let b = body(0, &[&s.c, &s.a, &s.b, &s.d], &other);
    assert_eq!(
        commit(&s.app, &s.tc, s.vault(), &theirs, &b).await.0,
        StatusCode::OK
    );
    let after = s.sync().await;
    // Part, commit and a new beginning at the old epoch all learn it.
    assert_eq!(
        refused(part(&s.app, &s.ta, s.vault(), &mine, &items).await),
        is(409, "vault_key_changed")
    );
    let b = body(0, &s.everyone(), &items);
    assert_eq!(
        refused(commit(&s.app, &s.ta, s.vault(), &mine, &b).await),
        is(409, "vault_key_changed")
    );
    assert_eq!(
        refused(begin(&s.app, &s.ta, s.vault(), 0).await),
        is(409, "vault_key_changed")
    );
    s.untouched(&after).await;
    s.done();
}

#[tokio::test]
async fn a_stage_is_its_owners_alone() {
    let s = scene().await;
    let key = SymmetricKey::generate().unwrap();
    let (id, items) = s.staged(&key).await;
    let b = body(0, &s.everyone(), &items);
    let made_up = uuid::Uuid::new_v4().to_string();
    register(&s.app, "rk-x@example.com", "pw-rekey-1234").await;
    let tx = token(&s.app, "rk-x@example.com", "pw-rekey-1234").await;
    // Another admin, a member who can write, an invitee and an outsider: the same
    // answer for the real stage and one that never existed.
    for (t, why) in [
        (&s.tc, is(409, "rekey_gone")),
        (&s.tb, is(403, "forbidden")),
        (&s.td, is(404, "not_found")),
        (&tx, is(404, "not_found")),
    ] {
        for rid in [&id, &made_up] {
            assert_eq!(refused(part(&s.app, t, s.vault(), rid, &items).await), why);
            assert_eq!(refused(commit(&s.app, t, s.vault(), rid, &b).await), why);
            let path = format!("{}/{rid}", rekeys(s.vault()));
            let gone = call(&s.app, Method::DELETE, &path, Some(t), json!(null)).await;
            assert_eq!(
                gone.0,
                if why.0 == 404 {
                    StatusCode::NOT_FOUND
                } else {
                    StatusCode::OK
                }
            );
        }
        let begun = begin(&s.app, t, s.vault(), 0).await;
        if why.0 == 409 {
            assert_eq!(begun.0, StatusCode::OK);
        } else {
            assert_eq!(refused(begun), why);
        }
    }
    assert_eq!(s.staged_rows().await, 3, "the owner's stage is still whole");
    // Named through another vault it isn't there either.
    let (second, _) = new_vault(&s.app, &s.alice, &s.ta).await;
    assert_eq!(
        refused(part(&s.app, &s.ta, &second, &id, &items).await),
        is(409, "rekey_gone")
    );

    // The admin's own stage dies with the role, and with the session.
    let theirs = stage(&s.app, &s.tc, s.vault(), 0).await;
    share(&s.app, &s.alice, &s.ta, "rk-c@example.com", "write").await;
    let cb = body(0, &[&s.c, &s.a, &s.b, &s.d], &items);
    assert_eq!(
        refused(part(&s.app, &s.tc, s.vault(), &theirs, &items).await),
        is(403, "forbidden")
    );
    assert_eq!(
        refused(commit(&s.app, &s.tc, s.vault(), &theirs, &cb).await),
        is(403, "forbidden")
    );
    let leave = format!("/api/vaults/{}/members/{}", s.vault(), s.c);
    ok(&s.app, Method::DELETE, &leave, &s.ta, json!(null)).await;
    assert_eq!(
        refused(part(&s.app, &s.tc, s.vault(), &theirs, &items).await),
        is(404, "not_found")
    );
    assert_eq!(
        refused(commit(&s.app, &s.tc, s.vault(), &theirs, &cb).await),
        is(404, "not_found")
    );
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(&s.a)
        .execute(&s.state.db)
        .await
        .unwrap();
    assert_eq!(
        part(&s.app, &s.ta, s.vault(), &id, &items).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        commit(&s.app, &s.ta, s.vault(), &id, &b).await.0,
        StatusCode::UNAUTHORIZED
    );
    s.done();
}

#[tokio::test]
async fn stages_count_their_bytes_and_stay_within_the_vaults_size() {
    let s = scene().await;
    let key = SymmetricKey::generate().unwrap();
    let (id, items) = s.staged(&key).await;
    let size = |items: &[Value]| -> i64 {
        items
            .iter()
            .map(|i| (i["key"].as_str().unwrap().len() + i["data"].as_str().unwrap().len()) as i64)
            .sum()
    };
    let total = || s.count("SELECT bytes FROM vault_rekeys");
    assert_eq!(total().await, size(&items));
    part(&s.app, &s.ta, s.vault(), &id, &items).await;
    assert_eq!(total().await, size(&items), "the same part again");
    let mut longer = items.clone();
    longer[1]["data"] = "x".repeat(5000).into();
    part(&s.app, &s.ta, s.vault(), &id, &longer[1..2]).await;
    assert_eq!(total().await, size(&longer), "a changed part");

    // Far more than the vault holds: refused, nothing of that part kept.
    let mut huge = items.clone();
    for i in &mut huge {
        i["data"] = "x".repeat(700_000).into();
    }
    assert_eq!(
        refused(part(&s.app, &s.ta, s.vault(), &id, &huge).await),
        is(413, "too_large")
    );
    assert_eq!(total().await, size(&longer));
    let kept: i64 = s
        .count("SELECT CAST(SUM(bytes) AS BIGINT) FROM vault_rekey_items")
        .await;
    assert_eq!(kept, size(&longer));

    // Shapes.
    let twice = vec![items[0].clone(), items[0].clone()];
    let mut long_key = items[0].clone();
    long_key["key"] = "k".repeat(16 * 1024 + 1).into();
    let mut no_revision = items[0].clone();
    no_revision.as_object_mut().unwrap().remove("revision");
    let many: Vec<Value> = (0..1001)
        .map(|_| {
            let mut i = items[0].clone();
            i["id"] = uuid::Uuid::new_v4().to_string().into();
            i
        })
        .collect();
    for bad in [&[][..], &twice, &[long_key], &[no_revision], &many] {
        let (code, error) = refused(part(&s.app, &s.ta, s.vault(), &id, bad).await);
        assert!(
            (code == 400 || code == 422) && error == "bad_request",
            "{code} {error}"
        );
    }

    // Beginning again and again leaves one stage's data, and only so often an hour.
    let mut last = id;
    for _ in 1..REKEYS_PER_HOUR {
        let next = stage(&s.app, &s.ta, s.vault(), 0).await;
        assert_eq!(
            refused(part(&s.app, &s.ta, s.vault(), &last, &items).await),
            is(409, "rekey_gone")
        );
        part(&s.app, &s.ta, s.vault(), &next, &items).await;
        assert_eq!((s.stages().await, s.staged_rows().await), (1, 3));
        last = next;
    }
    assert_eq!(
        refused(begin(&s.app, &s.ta, s.vault(), 0).await),
        is(429, "rate_limited")
    );
    // Cancelled: gone, and cancelling again is fine.
    let path = format!("{}/{last}", rekeys(s.vault()));
    for _ in 0..2 {
        ok(&s.app, Method::DELETE, &path, &s.ta, json!(null)).await;
        assert_eq!((s.stages().await, s.staged_rows().await), (0, 0));
    }
    s.done();
}

#[tokio::test]
async fn a_repeated_commit_answers_again_without_a_second_replacement() {
    let s = scene().await;
    let key = SymmetricKey::generate().unwrap();
    let (id, items) = s.staged(&key).await;
    let b = body(0, &s.everyone(), &items);
    for _ in 0..KEY_REPLACEMENTS_PER_HOUR + 2 {
        let (st, v) = commit(&s.app, &s.ta, s.vault(), &id, &b).await;
        assert_eq!((st, v), (StatusCode::OK, json!({ "key_epoch": 1 })));
    }
    assert_eq!(
        vault_in(&s.sync().await, s.vault()).unwrap()["key_epoch"],
        1
    );
    let events = stored_events(&s.state).await;
    assert_eq!(
        events
            .iter()
            .filter(|e| e["type"] == "vault.key_rotated")
            .count(),
        1
    );
    // A finished stage takes no more parts and can't be cancelled into anything.
    assert_eq!(
        refused(part(&s.app, &s.ta, s.vault(), &id, &items).await),
        is(409, "rekey_gone")
    );
    let path = format!("{}/{id}", rekeys(s.vault()));
    ok(&s.app, Method::DELETE, &path, &s.ta, json!(null)).await;
    assert_eq!(
        commit(&s.app, &s.ta, s.vault(), &id, &b).await.0,
        StatusCode::OK
    );
    // Only one was counted: the vault's hourly budget is otherwise unused.
    for epoch in 1..i64::from(KEY_REPLACEMENTS_PER_HOUR) {
        let items = reencrypted(&s.sync().await, s.vault(), &key);
        let mut b = body(epoch, &s.everyone(), &items);
        b["items"] = json!(items);
        ok(
            &s.app,
            Method::POST,
            &format!("/api/vaults/{}/rotate", s.vault()),
            &s.ta,
            b,
        )
        .await;
    }
    let epoch = i64::from(KEY_REPLACEMENTS_PER_HOUR);
    let items = reencrypted(&s.sync().await, s.vault(), &key);
    let id = stage(&s.app, &s.ta, s.vault(), epoch).await;
    part(&s.app, &s.ta, s.vault(), &id, &items).await;
    let before = s.sync().await;
    let over = commit(
        &s.app,
        &s.ta,
        s.vault(),
        &id,
        &body(epoch, &s.everyone(), &items),
    )
    .await;
    assert_eq!(refused(over), is(429, "rate_limited"));
    s.untouched(&before).await;
    s.done();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_commit_outlives_its_connection_and_answers_202_while_it_runs() {
    use std::sync::atomic::Ordering::Relaxed;
    let s = scene().await;
    s.state.rekeys.wait_ms.store(50, Relaxed);
    let key = SymmetricKey::generate().unwrap();
    let (id, items) = s.staged(&key).await;
    let b = body(0, &s.everyone(), &items);
    let hold = s.state.rekeys.hold.write().await;
    for _ in 0..3 {
        let (st, v) = commit(&s.app, &s.ta, s.vault(), &id, &b).await;
        assert_eq!(
            (st, v),
            (StatusCode::ACCEPTED, json!({ "state": "running" }))
        );
    }
    // Reading goes on meanwhile, and shows the vault as it was.
    assert_eq!(
        vault_in(&s.sync().await, s.vault()).unwrap()["key_epoch"],
        0
    );
    drop(hold);
    let mut answer = commit(&s.app, &s.ta, s.vault(), &id, &b).await;
    for _ in 0..200 {
        if answer.0 != StatusCode::ACCEPTED {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        answer = commit(&s.app, &s.ta, s.vault(), &id, &b).await;
    }
    assert_eq!(answer, (StatusCode::OK, json!({ "key_epoch": 1 })));
    s.cleaned().await;

    // The connection drops while the commit runs: it finishes all the same.
    s.state.rekeys.wait_ms.store(0, Relaxed);
    let items = reencrypted(&s.sync().await, s.vault(), &key);
    let id = stage(&s.app, &s.ta, s.vault(), 1).await;
    part(&s.app, &s.ta, s.vault(), &id, &items).await;
    let b = body(1, &s.everyone(), &items);
    let hold = s.state.rekeys.hold.write().await;
    let dropped = tokio::time::timeout(
        std::time::Duration::from_millis(400),
        commit(&s.app, &s.ta, s.vault(), &id, &b),
    )
    .await;
    assert!(dropped.is_err(), "the request was cut off");
    drop(hold);
    for _ in 0..200 {
        if vault_in(&s.sync().await, s.vault()).unwrap()["key_epoch"] == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let (st, v) = commit(&s.app, &s.ta, s.vault(), &id, &b).await;
    assert_eq!((st, v), (StatusCode::OK, json!({ "key_epoch": 2 })));

    // An error comes before the copy, so it is given even while copies are held up,
    // and again when asked again.
    let hold = s.state.rekeys.hold.write().await;
    let id = stage(&s.app, &s.ta, s.vault(), 2).await;
    let b = body(2, &s.everyone(), &[]);
    for _ in 0..2 {
        assert_eq!(
            refused(commit(&s.app, &s.ta, s.vault(), &id, &b).await),
            is(409, "revision_conflict")
        );
    }
    drop(hold);
    s.done();
}

#[tokio::test]
async fn a_full_disk_stops_it_and_a_full_quota_does_not() {
    let s = scene().await;
    let key = SymmetricKey::generate().unwrap();
    let (id, items) = s.staged(&key).await;
    let before = s.sync().await;
    s.state.disk.pretend_free(Some(1024 * MB));
    let full = is(507, "insufficient_storage");
    assert_eq!(
        refused(part(&s.app, &s.ta, s.vault(), &id, &items).await),
        full
    );
    let b = body(0, &s.everyone(), &items);
    assert_eq!(
        refused(commit(&s.app, &s.ta, s.vault(), &id, &b).await),
        full
    );
    assert_eq!(refused(begin(&s.app, &s.ta, s.vault(), 0).await), full);
    // Room for the stage but not for the copy as well.
    s.state.disk.pretend_free(Some(1024 * MB + 1024));
    assert_eq!(refused(begin(&s.app, &s.ta, s.vault(), 0).await), full);
    s.state.disk.pretend_free(Some(1 << 50));
    s.untouched(&before).await;
    // The owner is over every limit; the vault still gets its key.
    for (name, value) in [
        ("max_items_per_user", "1"),
        ("max_storage_mb_per_user", "1"),
    ] {
        crate::db::set_setting(&s.state.db, name, value)
            .await
            .unwrap();
    }
    s.state
        .numbers
        .set(crate::settings::Num::MaxItemsPerUser, 1);
    assert_eq!(
        part(&s.app, &s.ta, s.vault(), &id, &items).await.0,
        StatusCode::OK
    );
    assert_eq!(
        commit(&s.app, &s.ta, s.vault(), &id, &b).await.0,
        StatusCode::OK
    );
    s.done();
}

#[tokio::test]
async fn stages_are_swept_and_go_with_their_vault_and_account() {
    let s = scene().await;
    let key = SymmetricKey::generate().unwrap();
    let (id, items) = s.staged(&key).await;
    let theirs = stage(&s.app, &s.tc, s.vault(), 0).await;
    part(&s.app, &s.tc, s.vault(), &theirs, &items).await;
    let age = |user: String, by: i64| {
        let db = s.state.db.clone();
        async move {
            sqlx::query("UPDATE vault_rekeys SET updated_at = $1 WHERE user_id = $2")
                .bind(crate::db::now() - by)
                .bind(user)
                .execute(&db)
                .await
                .unwrap();
        }
    };
    let sweep = || crate::vault::sweep_rekeys(&s.state);
    // In use: a part keeps it.
    age(s.a.clone(), OPEN_TTL + 5).await;
    age(s.c.clone(), OPEN_TTL + 5).await;
    part(&s.app, &s.tc, s.vault(), &theirs, &items).await;
    sweep().await.unwrap();
    assert_eq!((s.stages().await, s.staged_rows().await), (1, 3));
    assert_eq!(
        refused(part(&s.app, &s.ta, s.vault(), &id, &items).await),
        is(409, "rekey_gone")
    );
    let b = body(0, &[&s.c, &s.a, &s.b, &s.d], &items);
    assert_eq!(
        commit(&s.app, &s.tc, s.vault(), &theirs, &b).await.0,
        StatusCode::OK
    );
    s.cleaned().await;
    // Finished: kept a day for a repeated commit.
    age(s.c.clone(), DONE_TTL - 60).await;
    sweep().await.unwrap();
    assert_eq!(
        commit(&s.app, &s.tc, s.vault(), &theirs, &b).await.0,
        StatusCode::OK
    );
    age(s.c.clone(), DONE_TTL + 5).await;
    sweep().await.unwrap();
    assert_eq!(s.stages().await, 0);

    // The vault goes, and another admin's stage for it.
    let (second, second_key) = new_vault(&s.app, &s.alice, &s.ta).await;
    share_vault(
        &s.app,
        (&second, &second_key),
        &s.ta,
        "rk-c@example.com",
        "admin",
        None,
    )
    .await;
    accept(&s.app, &s.tc, &second).await;
    ok(
        &s.app,
        Method::POST,
        "/api/items",
        &s.ta,
        new_item((&second, &second_key), "x").1,
    )
    .await;
    let staged = |t: String, vault: String, epoch: i64| {
        let app = s.app.clone();
        let key = key.clone();
        async move {
            let items = reencrypted(&synced(&app, &t).await, &vault, &key);
            let id = stage(&app, &t, &vault, epoch).await;
            assert_eq!(part(&app, &t, &vault, &id, &items).await.0, StatusCode::OK);
        }
    };
    staged(s.tc.clone(), second.clone(), 0).await;
    ok(
        &s.app,
        Method::DELETE,
        &format!("/api/vaults/{second}"),
        &s.ta,
        json!(null),
    )
    .await;
    assert_eq!(s.stages().await, 0);
    sweep().await.unwrap();
    assert_eq!(s.staged_rows().await, 0);
    // An account goes: its own stage, and those for the vaults deleted with it.
    let of_bob = vault_in(&synced(&s.app, &s.tb).await, s.vault()).unwrap()["id"].clone();
    assert_eq!(of_bob, s.vault());
    staged(s.tc.clone(), s.vault().to_owned(), 1).await;
    staged(s.ta.clone(), s.vault().to_owned(), 1).await;
    assert_eq!(s.stages().await, 2);
    for (email, t, left) in [
        ("rk-c@example.com", &s.tc, 1),
        ("rk-a@example.com", &s.ta, 0),
    ] {
        let reauth = reauth_token(&s.app, email, "pw-rekey-1234", t).await;
        let headers = [("x-reauth-token", reauth.as_str())];
        let (st, v) = call_with(
            &s.app,
            Method::DELETE,
            "/api/account",
            Some(t),
            &headers,
            json!(null),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{v}");
        assert_eq!(s.stages().await, left);
    }
    sweep().await.unwrap();
    assert_eq!(s.staged_rows().await, 0);
    s.done();
}

#[tokio::test]
async fn the_migration_keeps_the_data_and_a_restored_backup_forgets_the_stage() {
    let mut config = test_config().await;
    let dir = on_disk(&mut config);
    let state = App::new(config.clone()).await.unwrap();
    let app = crate::router(state.clone());
    let c = register(&app, "rkm@example.com", "pw-rekey-1234").await;
    let t = token(&app, "rkm@example.com", "pw-rekey-1234").await;
    ok(
        &app,
        Method::POST,
        "/api/items",
        &t,
        new_item((&c.vault_id, &c.vault_key), "kept").1,
    )
    .await;
    let before = synced(&app, &t).await;
    // Back to the schema of migration 21.
    for &stmt in undo_to(21) {
        sqlx::query(stmt).execute(&state.db).await.unwrap();
    }
    drop(app);
    state.db.close().await;
    drop(state);
    let state = App::new(config.clone()).await.unwrap();
    let app = crate::router(state.clone());
    let after = synced(&app, &t).await;
    assert_eq!(
        (&after["items"], &after["vaults"]),
        (&before["items"], &before["vaults"])
    );
    let key = SymmetricKey::generate().unwrap();
    let items = reencrypted(&after, &c.vault_id, &key);
    let id = stage(&app, &t, &c.vault_id, 0).await;
    part(&app, &t, &c.vault_id, &id, &items).await;
    if std::env::var("PASSAUTH_TEST_DATABASE_URL").is_err() {
        let target = dir.join("backup.db");
        crate::db::backup(&config.database_url, None, &target)
            .await
            .unwrap();
        let mut restored = config.clone();
        restored.database_url = format!("sqlite://{}?mode=rwc", target.display());
        let state = App::new(restored).await.unwrap();
        sqlx::query("UPDATE vault_rekeys SET updated_at = updated_at - 3700")
            .execute(&state.db)
            .await
            .unwrap();
        crate::vault::sweep_rekeys(&state).await.unwrap();
        let left: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM vault_rekeys) + (SELECT COUNT(*) FROM vault_rekey_items)",
        )
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert_eq!(left, 0);
        let items = synced(&crate::router(state), &t).await["items"].clone();
        assert_eq!(items, before["items"]);
    }
    let me = user_id(&app, &t).await;
    let (st, v) = commit(&app, &t, &c.vault_id, &id, &body(0, &[&me], &items)).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// More members' writes than there are database connections wait for a long commit
/// without keeping reads and the health check out, and all of them go through after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writers_waiting_for_a_commit_leave_the_connections_to_others() {
    let s = std::sync::Arc::new(scene().await);
    let key = SymmetricKey::generate().unwrap();
    let (id, items) = s.staged(&key).await;
    let hold = s.state.rekeys.hold.write().await;
    let b = body(0, &s.everyone(), &items);
    let running = tokio::spawn({
        let s = s.clone();
        async move { commit(&s.app, &s.ta, s.vault(), &id, &b).await }
    });
    // Until the commit has the vault: its beginning waits for writes before it.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let writers: Vec<_> = (0..25)
        .map(|n| {
            let s = s.clone();
            tokio::spawn(async move {
                let b = new_item(s.vault_and_key(), "waits").1;
                let t = [&s.ta, &s.tb, &s.tc][n % 3];
                call(&s.app, Method::POST, "/api/items", Some(t), b).await
            })
        })
        .collect();
    // Parts wait the same way: a dozen of them would use up the connections too.
    let parts: Vec<_> = (0..12)
        .map(|_| {
            let (s, items) = (s.clone(), items.clone());
            tokio::spawn(async move { part(&s.app, &s.tc, s.vault(), "none", &items).await })
        })
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    for _ in 0..5 {
        let quick = std::time::Duration::from_millis(1500);
        let health = call(&s.app, Method::GET, "/api/health", None, json!(null));
        let (st, v) = tokio::time::timeout(quick, health)
            .await
            .expect("the health check waits");
        assert_eq!(st, StatusCode::OK, "{v}");
        let sync = tokio::time::timeout(quick, s.sync())
            .await
            .expect("reading waits");
        assert_eq!(vault_in(&sync, s.vault()).unwrap()["key_epoch"], 0);
    }
    drop(hold);
    assert_eq!(running.await.unwrap().0, StatusCode::OK);
    for w in writers {
        let (st, v) = w.await.unwrap();
        assert_eq!(st, StatusCode::OK, "{v}");
    }
    for p in parts {
        assert_eq!(refused(p.await.unwrap()), is(409, "rekey_gone"));
    }
    assert_eq!(s.sync().await["items"].as_array().unwrap().len(), 28);
    std::sync::Arc::into_inner(s).unwrap().done();
}

/// The same for the writes outside the vaults: on SQLite more refreshes than there are
/// connections wait for a long commit, one of them for a session whose last tokens were
/// never used. Reading goes on, also with an access token used for the first time (which
/// has something to write down), and every refresh goes through afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refreshes_waiting_for_a_commit_leave_the_connections_to_others() {
    let s = std::sync::Arc::new(scene().await);
    let refresh = |token: &Value| {
        let (app, body) = (s.app.clone(), json!({ "refresh_token": token }));
        async move { call(&app, Method::POST, "/api/auth/refresh", None, body).await }
    };
    let mut tokens = Vec::new();
    for n in 0..14 {
        let email = ["rk-a", "rk-b", "rk-c", "rk-d"][n % 4];
        let email = format!("{email}@example.com");
        let (st, v) = login(&s.app, &email, "pw-rekey-1234", &format!("wait-{n}")).await;
        assert_eq!(st, StatusCode::OK, "{v}");
        tokens.push(v);
    }
    let first_use = refresh(&tokens.pop().unwrap()["refresh_token"]).await.1;
    let first_use = first_use["access_token"].as_str().unwrap();

    let key = SymmetricKey::generate().unwrap();
    let (id, items) = s.staged(&key).await;
    let hold = s.state.rekeys.hold.write().await;
    let b = body(0, &s.everyone(), &items);
    let running = tokio::spawn({
        let s = s.clone();
        async move { commit(&s.app, &s.ta, s.vault(), &id, &b).await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let waiting: Vec<_> = tokens
        .iter()
        .map(|t| tokio::spawn(refresh(&t["refresh_token"])))
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let quick = std::time::Duration::from_millis(1500);
    for path in [
        "/api/health",
        "/api/sync/revision",
        "/api/sync",
        "/api/account",
        "/api/health",
    ] {
        let read = call(&s.app, Method::GET, path, Some(first_use), json!(null));
        let (st, v) = tokio::time::timeout(quick, read).await.expect(path);
        assert_eq!(st, StatusCode::OK, "{path}: {v}");
    }
    drop(hold);
    assert_eq!(running.await.unwrap().0, StatusCode::OK);
    for w in waiting {
        let (st, v) = w.await.unwrap();
        assert_eq!(st, StatusCode::OK, "{v}");
        let t = v["access_token"].as_str();
        let (st, _) = call(&s.app, Method::GET, "/api/account", t, json!(null)).await;
        assert_eq!(st, StatusCode::OK);
    }
    std::sync::Arc::into_inner(s).unwrap().done();
}

/// Commits crossing item writes, parts, new beginnings by the same user, a member's
/// removal, the deletion of a member's account and of the committer's, and a second
/// commit: no deadlock, no 5xx, and the vault is either wholly replaced or not at all.
/// Needs a pool with several connections (SQLite on disk, or the PostgreSQL job).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commits_crossing_other_writes_never_fail_half_way() {
    for round in 0..6 {
        let s = std::sync::Arc::new(scene().await);
        let key = SymmetricKey::generate().unwrap();
        let (id, items) = s.staged(&key).await;
        // The admin has a stage too.
        let theirs = stage(&s.app, &s.tc, s.vault(), 0).await;
        part(&s.app, &s.tc, s.vault(), &theirs, &items).await;
        let reauth_b = reauth_token(&s.app, "rk-b@example.com", "pw-rekey-1234", &s.tb).await;
        let reauth_a = reauth_token(&s.app, "rk-a@example.com", "pw-rekey-1234", &s.ta).await;
        let mut tasks = Vec::new();
        let mut spawn = |work: std::pin::Pin<
            Box<dyn std::future::Future<Output = (StatusCode, Value)> + Send>,
        >| {
            tasks.push(tokio::spawn(work));
        };
        for n in 0..14 {
            let (s, id, theirs, items) = (s.clone(), id.clone(), theirs.clone(), items.clone());
            let (reauth_a, reauth_b) = (reauth_a.clone(), reauth_b.clone());
            spawn(Box::pin(async move {
                let v = s.vault().to_owned();
                tokio::time::sleep(std::time::Duration::from_millis((n * 7 + round * 5) % 23))
                    .await;
                match n {
                    0 | 1 => commit(&s.app, &s.ta, &v, &id, &body(0, &s.everyone(), &items)).await,
                    2 => {
                        commit(
                            &s.app,
                            &s.tc,
                            &v,
                            &theirs,
                            &body(0, &[&s.c, &s.a, &s.b, &s.d], &items),
                        )
                        .await
                    }
                    3 | 4 => part(&s.app, &s.ta, &v, &id, &items).await,
                    5 => part(&s.app, &s.tc, &v, &theirs, &items).await,
                    6 if round % 2 == 0 => begin(&s.app, &s.ta, &v, 0).await,
                    7 if round % 3 == 0 => {
                        let path = format!("/api/vaults/{v}/members/{}", s.d);
                        call(&s.app, Method::DELETE, &path, Some(&s.tc), json!(null)).await
                    }
                    8 if round % 3 == 1 => {
                        let h = [("x-reauth-token", reauth_b.as_str())];
                        call_with(
                            &s.app,
                            Method::DELETE,
                            "/api/account",
                            Some(&s.tb),
                            &h,
                            json!(null),
                        )
                        .await
                    }
                    9 if round == 5 => {
                        let h = [("x-reauth-token", reauth_a.as_str())];
                        call_with(
                            &s.app,
                            Method::DELETE,
                            "/api/account",
                            Some(&s.ta),
                            &h,
                            json!(null),
                        )
                        .await
                    }
                    _ => {
                        let b = new_item(s.vault_and_key(), "busy").1;
                        let t = if n % 2 == 0 { &s.tb } else { &s.tc };
                        call(&s.app, Method::POST, "/api/items", Some(t), b).await
                    }
                }
            }));
        }
        for t in tasks {
            let (st, v) = t.await.unwrap();
            assert!(!st.is_server_error(), "round {round}: {st} {v}");
        }
        if round < 5 {
            let sync = s.sync().await;
            let v = vault_in(&sync, s.vault()).unwrap();
            let epoch = v["key_epoch"].as_i64().unwrap();
            assert!((0..=1).contains(&epoch), "{v}");
            let staged: Vec<&Value> = items.iter().map(|i| &i["data"]).collect();
            for i in &items {
                let row = item_in(&sync, i["id"].as_str().unwrap()).unwrap();
                assert_eq!(staged.contains(&&row["data"]), epoch == 1, "round {round}");
            }
        }
        std::sync::Arc::into_inner(s).unwrap().done();
    }
}

/// Re-encrypting makes items hardly longer. Both ways to replace a key keep the disk
/// reserve, refuse much more than the vault holds, and count what goes beyond toward the
/// owner's storage; a full vault still gets its key.
#[tokio::test]
async fn a_replacement_brings_in_no_new_data() {
    let s = scene().await;
    let key = SymmetricKey::generate().unwrap();
    let rotate = format!("/api/vaults/{}/rotate", s.vault());
    let send = async |path: &str, epoch: i64, members: &[&str], items: &[Value]| {
        let mut b = body(epoch, members, items);
        b["items"] = json!(items);
        call(&s.app, Method::POST, path, Some(&s.ta), b).await
    };
    let filled = |items: &[Value], len: usize| {
        let mut items = items.to_vec();
        items[0]["data"] = "x".repeat(len).into();
        items
    };
    let before = s.sync().await;
    let items = reencrypted(&before, s.vault(), &key);

    // The disk is down to the reserve: nothing larger comes in.
    s.state.disk.pretend_free(Some(1024 * MB));
    let remove = format!("/api/vaults/{}/members/{}/remove", s.vault(), s.b);
    let full = is(507, "insufficient_storage");
    let larger = filled(&items, 500_000);
    assert_eq!(
        refused(send(&rotate, 0, &s.everyone(), &larger).await),
        full
    );
    assert_eq!(
        refused(send(&remove, 0, &[&s.a, &s.c, &s.d], &larger).await),
        full
    );
    s.state.disk.pretend_free(Some(1 << 50));

    // Far more than the vault holds.
    let huge = filled(&items, 3 * MB as usize);
    assert_eq!(
        refused(send(&rotate, 0, &s.everyone(), &huge).await),
        is(413, "too_large")
    );

    // Within that, but the owner's storage is full: only what re-encrypting can add.
    use crate::settings::Num;
    s.state.numbers.set(Num::MaxStorageMbPerUser, 1);
    let send_row = "INSERT INTO sends (id, user_id, kind, name, data, owner_key, delete_at, created_at, updated_at)
         VALUES ('fill', $1, 'text', '', $2, '', 9999999999, 1, 1)";
    sqlx::query(send_row)
        .bind(&s.a)
        .bind("x".repeat(2 * MB as usize))
        .execute(&s.state.db)
        .await
        .unwrap();
    let grown = filled(&items, 500_000);
    let quota = is(403, "quota_exceeded");
    assert_eq!(
        refused(send(&rotate, 0, &s.everyone(), &grown).await),
        quota
    );
    let id = stage(&s.app, &s.ta, s.vault(), 0).await;
    let (st, v) = part(&s.app, &s.ta, s.vault(), &id, &grown).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let b = body(0, &s.everyone(), &grown);
    assert_eq!(
        refused(commit(&s.app, &s.ta, s.vault(), &id, &b).await),
        quota
    );
    s.untouched(&before).await;
    let longer = filled(&items, 3000);
    let (st, v) = send(&rotate, 0, &s.everyone(), &longer).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    let items = reencrypted_as(&s.sync().await, s.vault(), 1500);
    let id = stage(&s.app, &s.ta, s.vault(), 1).await;
    part(&s.app, &s.ta, s.vault(), &id, &items).await;
    let b = body(1, &s.everyone(), &items);
    let (st, v) = commit(&s.app, &s.ta, s.vault(), &id, &b).await;
    assert_eq!((st, v), (StatusCode::OK, json!({ "key_epoch": 2 })));

    // With room in the owner's storage the rest passes and is counted.
    s.state.numbers.set(Num::MaxStorageMbPerUser, 100);
    let items = reencrypted_as(&s.sync().await, s.vault(), 200_000);
    let (st, v) = send(&rotate, 2, &s.everyone(), &items).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    s.done();
}

/// At the free-disk reserve someone can still be removed, and a vault still gets its key.
#[tokio::test]
async fn a_full_disk_never_keeps_a_member_in() {
    let s = scene().await;
    s.state.disk.pretend_free(Some(1024 * MB));
    for (epoch, path, members) in [
        (0, format!("members/{}/remove", s.b), vec![&s.a, &s.c, &s.d]),
        (1, "rotate".into(), vec![&s.a, &s.c, &s.d]),
    ] {
        let key = SymmetricKey::generate().unwrap();
        let items = reencrypted(&s.sync().await, s.vault(), &key);
        let members: Vec<&str> = members.into_iter().map(String::as_str).collect();
        let mut b = body(epoch, &members, &items);
        b["items"] = json!(items);
        let path = format!("/api/vaults/{}/{path}", s.vault());
        ok(&s.app, Method::POST, &path, &s.ta, b).await;
    }
    s.done();
}

/// What re-encrypting may add for free is given once, not with every replacement: an owner
/// at the limit can't grow a vault round by round, and still replaces its key.
#[tokio::test]
async fn free_growth_is_not_given_again_with_every_replacement() {
    let s = scene().await;
    s.state
        .numbers
        .set(crate::settings::Num::MaxStorageMbPerUser, 1);
    sqlx::query(
        "INSERT INTO sends (id, user_id, kind, name, data, owner_key, delete_at, created_at, updated_at)
         VALUES ('fill', $1, 'text', '', $2, '', 9999999999, 1, 1)",
    )
    .bind(&s.a)
    .bind("x".repeat(2 * MB as usize))
    .execute(&s.state.db)
    .await
    .unwrap();
    let held = "SELECT CAST(SUM(octet_length(item_key) + octet_length(data)) AS BIGINT) FROM items";
    let begun = s.count(held).await;
    let mut epoch = 0;
    // Both ways in turn; `len` characters in every item.
    let replace = async |epoch: i64, len: usize| -> (StatusCode, Value) {
        let items = reencrypted_as(&s.sync().await, s.vault(), len);
        let mut b = body(epoch, &s.everyone(), &items);
        if epoch % 2 == 0 {
            b["items"] = json!(items);
            let path = format!("/api/vaults/{}/rotate", s.vault());
            return call(&s.app, Method::POST, &path, Some(&s.ta), b).await;
        }
        let id = stage(&s.app, &s.ta, s.vault(), epoch).await;
        part(&s.app, &s.ta, s.vault(), &id, &items).await;
        commit(&s.app, &s.ta, s.vault(), &id, &b).await
    };
    let mut refusals = 0;
    for round in 1..=12 {
        let (st, v) = replace(epoch, 700 * round).await;
        if st == StatusCode::OK {
            epoch += 1;
        } else {
            assert_eq!(refused((st, v)), is(403, "quota_exceeded"), "{round}");
            refusals += 1;
        }
    }
    let grown = s.count(held).await - begun;
    assert!((1..=3 * 2048).contains(&grown), "{grown}");
    assert!(refusals >= 8, "{refusals}");

    // The usual few bytes always pass, also once most of the items are gone.
    sqlx::query("DELETE FROM items WHERE id <> $1")
        .bind(&s.items[1])
        .execute(&s.state.db)
        .await
        .unwrap();
    let now = s
        .count("SELECT CAST(MAX(octet_length(data)) AS BIGINT) FROM items")
        .await;
    for more in 1..=6 {
        let (st, v) = replace(epoch, (now + 4 * more) as usize).await;
        assert_eq!(st, StatusCode::OK, "{more}: {v}");
        epoch += 1;
    }
    s.done();
}

/// Every item of the vault with `len` characters of data, whatever it held.
fn reencrypted_as(sync: &Value, vault: &str, len: usize) -> Vec<Value> {
    let items = sync["items"].as_array().unwrap().iter();
    items
        .filter(|i| i["vault_id"] == vault)
        .map(|i| {
            json!({ "id": i["id"], "vault_id": vault, "key": "a2V5",
                    "data": "x".repeat(len), "revision": i["revision"] })
        })
        .collect()
}
