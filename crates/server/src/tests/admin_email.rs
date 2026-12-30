//! Email from the admin page's side: a mail server that takes or refuses messages,
//! invitations and their links, accounts that haven't confirmed their address, and mail
//! settings that couldn't be saved.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::*;
use crate::config::{SmtpConfig, SmtpSecurity};
use crate::mail::Mailer;

/// Email settings for a mail server on 127.0.0.1 (nothing listens on port 1).
fn settings(port: u16) -> SmtpConfig {
    SmtpConfig {
        host: "127.0.0.1".into(),
        port,
        security: SmtpSecurity::Off,
        username: None,
        password: None,
        from: "passauth@example.com".into(),
        from_name: "PassAuth".into(),
    }
}

pub(super) fn email_on(state: &AppState, port: u16) {
    state
        .mailer
        .install(Mailer::prepare(Some(&settings(port))).unwrap());
}

/// A mail server that keeps what it is sent, or refuses every recipient.
pub(super) async fn mail_server(refuse: bool) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let inbox = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&inbox);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let kept = Arc::clone(&kept);
            tokio::spawn(async move {
                let (read, mut write) = stream.into_split();
                let mut lines = BufReader::new(read).lines();
                let mut message: Option<String> = None;
                write.write_all(b"220 test\r\n").await.unwrap();
                while let Ok(Some(line)) = lines.next_line().await {
                    if let Some(text) = &mut message {
                        if line != "." {
                            text.push_str(&line);
                            text.push('\n');
                            continue;
                        }
                        kept.lock().unwrap().push(message.take().unwrap());
                    }
                    let answer: &[u8] = match line.get(..4) {
                        Some("RCPT") if refuse => b"550 no such mailbox\r\n",
                        Some("DATA") => {
                            message = Some(String::new());
                            b"354 go on\r\n"
                        }
                        Some("QUIT") => b"221 bye\r\n",
                        _ => b"250 ok\r\n",
                    };
                    if write.write_all(answer).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, inbox)
}

const ADMIN: &str = "test-admin";

async fn invite(app: &Router, email: &str) -> (StatusCode, Value) {
    call(
        app,
        Method::POST,
        "/api/admin/invites",
        Some(ADMIN),
        json!({ "email": email }),
    )
    .await
}

/// The answer says whether the mail server took the invitation, and always has the
/// sign-up link; an address with an account is refused before anything is sent.
#[tokio::test]
async fn an_invitation_says_whether_its_email_went_out() {
    let (app, state) = app_with_state().await;
    let address = "http://localhost/register?email=new%2Bme%40example.com";
    // The address, and a secret of its own each time.
    let mut links = Vec::new();
    let mut link_of = |v: &Value| {
        let link = v["link"].as_str().unwrap().to_owned();
        assert!(link.starts_with(&format!("{address}#invite=")), "{link}");
        assert!(!links.contains(&link), "{link}");
        links.push(link.clone());
        link
    };
    let (s, v) = invite(&app, "New+Me@example.com").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let link = link_of(&v);
    assert_eq!(
        v,
        json!({ "invited": "new+me@example.com", "email_sent": false, "email_error": null, "link": link })
    );

    let (port, _) = mail_server(true).await;
    email_on(&state, port);
    let (s, v) = invite(&app, "new+me@example.com").await;
    assert_eq!((s, &v["email_sent"]), (StatusCode::OK, &json!(false)));
    let error = v["email_error"].as_str().unwrap();
    assert_eq!(
        error.matches("no such mailbox").count(),
        1,
        "said once: {v}"
    );
    link_of(&v);

    let (port, inbox) = mail_server(false).await;
    email_on(&state, port);
    let (_, v) = invite(&app, "new+me@example.com").await;
    assert_eq!(
        (&v["email_sent"], &v["email_error"]),
        (&json!(true), &json!(null))
    );
    assert_eq!(inbox.lock().unwrap().len(), 1);
    let link = link_of(&v);
    let secret = link.split_once("#invite=").unwrap().1.to_owned();
    assert!(inbox.lock().unwrap()[0].contains(&secret), "in the email");
    let list = ok(&app, Method::GET, "/api/admin/invites", ADMIN, json!(null)).await;
    assert_eq!(list["invites"].as_array().unwrap().len(), 1);
    assert_eq!(list["invites"][0]["link"], address);

    register(&app, "has@example.com", "pw-has-1234").await;
    let sent = inbox.lock().unwrap().len();
    let (s, v) = invite(&app, "Has@example.com").await;
    assert_eq!(
        (s, &v["error"]),
        (StatusCode::CONFLICT, &json!("account_exists"))
    );
    let list = ok(&app, Method::GET, "/api/admin/invites", ADMIN, json!(null)).await;
    assert_eq!(list["invites"].as_array().unwrap().len(), 1, "not saved");
    let invitations = |inbox: &Mutex<Vec<String>>| {
        inbox
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.contains("been invited"))
            .count()
    };
    assert!(sent >= 1);
    assert_eq!(invitations(&inbox), 1, "nor sent");
}

/// A new account is sent to its inbox first only when it can't sign in without that.
#[tokio::test]
async fn signing_up_asks_for_the_confirmation_only_where_it_is_required() {
    let (app, state) = app_with_state().await;
    let (port, inbox) = mail_server(false).await;
    email_on(&state, port);
    for (email, on) in [("free@example.com", false), ("held@example.com", true)] {
        admin_set(&app, json!({ "signups_verify": on })).await;
        let (_, v) = register_answer(&app, email, "pw-new-1234").await;
        assert_eq!(v["email_verification_required"], on, "{v}");
        let expected = if on {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::OK
        };
        assert_eq!(login(&app, email, "pw-new-1234", "d").await.0, expected);
    }
    // The link is sent either way.
    for _ in 0..50 {
        if inbox.lock().unwrap().len() >= 2 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no confirmation emails");
}

/// The admin can send a new confirmation link or confirm the address; without email
/// nobody is held to a link that can't be sent.
#[tokio::test]
async fn the_admin_helps_accounts_that_never_confirmed() {
    let (app, state) = app_with_state().await;
    let (port, inbox) = mail_server(false).await;
    email_on(&state, port);
    let (a, b) = ("late-a@example.com", "late-b@example.com");
    register(&app, a, "pw-late-1234").await;
    register(&app, b, "pw-late-1234").await;
    let id = |email: &'static str| {
        let db = state.db.clone();
        async move {
            sqlx::query_scalar::<_, String>("SELECT id FROM users WHERE email = $1")
                .bind(email)
                .fetch_one(&db)
                .await
                .unwrap()
        }
    };
    let (ida, idb) = (id(a).await, id(b).await);
    assert_eq!(
        admin_set(&app, json!({ "signups_verify": true })).await.0,
        StatusCode::OK
    );
    let count = || async {
        ok(&app, Method::GET, "/api/admin/overview", ADMIN, json!(null)).await["users_unconfirmed"]
            .clone()
    };
    assert_eq!(count().await, 2);
    assert_eq!(
        login(&app, a, "pw-late-1234", "d").await.0,
        StatusCode::FORBIDDEN
    );

    // A new link: the last email's works.
    let resend = format!("/api/admin/users/{ida}/email/resend");
    let v = ok(&app, Method::POST, &resend, ADMIN, json!(null)).await;
    assert_eq!(
        v,
        json!({ "ok": true, "email_sent": true, "email_error": null })
    );
    let mail = inbox.lock().unwrap().last().unwrap().clone();
    // Undo the transfer encoding's soft line breaks and escapes.
    let mail = mail.replace("=\n", "").replace("=3D", "=");
    let link = mail.split("/verify-email?token=").nth(1).unwrap();
    let token = &link[..43];
    let (s, v) = call(
        &app,
        Method::POST,
        "/api/auth/verify-email",
        None,
        json!({ "token": token }),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v} {token}");
    assert_eq!(login(&app, a, "pw-late-1234", "d").await.0, StatusCode::OK);
    let (s, _) = call(&app, Method::POST, &resend, Some(ADMIN), json!(null)).await;
    assert_eq!(s, StatusCode::CONFLICT, "confirmed already");

    // Email off: the check rests, and the address stays unconfirmed.
    ok(
        &app,
        Method::DELETE,
        "/api/admin/settings/smtp",
        ADMIN,
        json!(null),
    )
    .await;
    assert_eq!(login(&app, b, "pw-late-1234", "d").await.0, StatusCode::OK);
    assert_eq!(count().await, 1);
    let resend = format!("/api/admin/users/{idb}/email/resend");
    let (s, _) = call(&app, Method::POST, &resend, Some(ADMIN), json!(null)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    email_on(&state, port);
    assert_eq!(
        login(&app, b, "pw-late-1234", "d").await.0,
        StatusCode::FORBIDDEN
    );

    // Confirmed by the admin, once.
    let confirm = format!("/api/admin/users/{idb}/email/confirm");
    for _ in 0..2 {
        let v = ok(&app, Method::POST, &confirm, ADMIN, json!(null)).await;
        assert_eq!(v, json!({ "ok": true }));
    }
    assert_eq!(login(&app, b, "pw-late-1234", "d").await.0, StatusCode::OK);
    assert_eq!(count().await, 0);
    let events = stored_events(&state).await;
    let confirmed = of_type(&events, "admin.email_confirmed");
    assert_eq!(confirmed.len(), 1);
    assert_eq!(confirmed[0]["target_user_id"], json!(idb));
    assert_eq!(of_type(&events, "admin.confirmation_resent").len(), 1);
    for action in ["resend", "confirm"] {
        let path = format!("/api/admin/users/nobody/email/{action}");
        let (s, _) = call(&app, Method::POST, &path, Some(ADMIN), json!(null)).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = call(&app, Method::POST, &path, None, json!(null)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
}

/// Mail settings that couldn't be saved are not used either.
#[tokio::test]
async fn mail_settings_apply_only_once_saved() {
    let (app, state) = app_with_state().await;
    email_on(&state, 2525);
    let statements: &[&'static str] = if std::env::var("PASSAUTH_TEST_DATABASE_URL").is_ok() {
        &[
            "CREATE FUNCTION fail_settings() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$ LANGUAGE plpgsql",
            "CREATE TRIGGER fail_settings BEFORE INSERT ON server_settings FOR EACH ROW EXECUTE FUNCTION fail_settings()",
        ]
    } else {
        &[
            "CREATE TRIGGER fail_settings BEFORE INSERT ON server_settings BEGIN SELECT RAISE(ABORT, 'injected'); END",
        ]
    };
    for &stmt in statements {
        sqlx::query(stmt).execute(&state.db).await.unwrap();
    }
    let (s, _) = call(
        &app,
        Method::PUT,
        "/api/admin/settings/smtp",
        Some(ADMIN),
        json!({ "host": "other.example.com", "security": "starttls", "from": "a@example.com" }),
    )
    .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(state.mailer.config(), Some(settings(2525)));
    let (s, _) = call(
        &app,
        Method::DELETE,
        "/api/admin/settings/smtp",
        Some(ADMIN),
        json!(null),
    )
    .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(state.mailer.config(), Some(settings(2525)));
}

/// The test email has a button that opens the address links in emails use, and the
/// overview says whether that address was ever set.
#[tokio::test]
async fn the_test_email_opens_the_configured_address() {
    for set in [true, false] {
        let config = Config {
            domain_set: set,
            ..test_config().await
        };
        let state = App::new(config).await.unwrap();
        let app = crate::router(state.clone());
        let (port, inbox) = mail_server(false).await;
        email_on(&state, port);
        let v = ok(
            &app,
            Method::POST,
            "/api/admin/smtp/test",
            ADMIN,
            json!({ "to": "admin@example.com" }),
        )
        .await;
        assert_eq!(v["sent"], true);
        let mail = inbox.lock().unwrap()[0].clone();
        assert!(mail.contains("Open PassAuth: http://localhost"), "{mail}");
        let v = ok(&app, Method::GET, "/api/admin/overview", ADMIN, json!(null)).await;
        assert_eq!(v["config"]["domain_set"], set);
    }
}
