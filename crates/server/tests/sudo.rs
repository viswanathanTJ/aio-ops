//! Sudo mode: the step-up ceremony, its expiry and its lockout.

mod common;

use aio_ops_auth::allowlist::{self, parse_entry};
use aio_ops_auth::settings::{self, AllowlistScope};
use aio_ops_db::sqlx;
use aio_ops_server::extract::RequireSudo;
use axum::Router;
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::routing::post;
use common::acct::{
    Acct, Env, Login, PASSWORD, add, assertion, assertion_for_foreign_challenge, env, login,
    post as post_as,
};
use common::{Reply, peer, probe_app, request, send};
use serde_json::{Value, json};

fn probe(e: &Env) -> Router {
    probe_app(
        e.st.clone(),
        peer("203.0.113.5"),
        Router::new().route(
            "/p",
            post(|_: RequireSudo| async { StatusCode::NO_CONTENT }),
        ),
    )
}

async fn probe_status(e: &Env, cookie: &str) -> (StatusCode, Value) {
    let (status, _, body) = send(
        &probe(e),
        request(Method::POST, "/p", Some(cookie), None, None),
    )
    .await;
    (status, body)
}

fn cookie_of(h: &HeaderMap) -> String {
    h.get(header::SET_COOKIE)
        .expect("a session cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// Runs the passkey step-up and returns the finish reply.
async fn sudo_passkey(e: &Env, a: &mut Acct, who: &Login) -> Reply {
    let (status, _, start) = post_as(&e.app, "/api/auth/sudo/start", who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    assert_eq!(start["method"], "passkey");
    let credential = assertion(e, a, &start["options"]);
    post_as(
        &e.app,
        "/api/auth/sudo/finish",
        who,
        json!({"challenge_id": start["challenge_id"], "credential": credential}),
    )
    .await
}

async fn sudo_password(e: &Env, who: &Login, password: &str, code: &str) -> Reply {
    post_as(
        &e.app,
        "/api/auth/sudo/finish",
        who,
        json!({"password": password, "code": code}),
    )
    .await
}

#[tokio::test]
async fn probe_without_sudo_is_403_sudo_required() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, false).await;
    let who = login(&e, &a).await;
    let (status, body) = probe_status(&e, &who.cookie).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "sudo_required");
}

#[tokio::test]
async fn sudo_via_passkey_then_probe_ok() {
    let e = env().await;
    let mut a = add(&e, "alice", false, false, true, false).await;
    let who = login(&e, &a).await;
    let (status, headers, body) = sudo_passkey(&e, &mut a, &who).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let new_cookie = cookie_of(&headers);
    assert_ne!(new_cookie, who.cookie, "the session token rotates");
    let new_csrf = body["csrf_token"].as_str().unwrap();
    assert_ne!(new_csrf, who.csrf);
    assert!(
        body["sudo_until"].as_str().unwrap().ends_with('Z'),
        "{body}"
    );

    assert_eq!(
        probe_status(&e, &new_cookie).await.0,
        StatusCode::NO_CONTENT
    );
    let (status, body) = probe_status(&e, &who.cookie).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "old cookie is dead: {body}"
    );
    assert!(e.audit_actions().await.contains(&"auth.sudo".to_owned()));

    // The new CSRF token belongs to the new session.
    let fresh = Login {
        cookie: new_cookie,
        csrf: new_csrf.to_owned(),
        session_id: String::new(),
    };
    let (status, _, _) = common::acct::get_as(&e.app, "/api/me", &fresh).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn sudo_expires_after_ten_minutes() {
    let e = env().await;
    let mut a = add(&e, "alice", false, false, true, false).await;
    let who = login(&e, &a).await;
    let (_, headers, body) = sudo_passkey(&e, &mut a, &who).await;
    let cookie = cookie_of(&headers);
    assert!(body["sudo_until"].is_string());
    e.clock.advance(599);
    assert_eq!(probe_status(&e, &cookie).await.0, StatusCode::NO_CONTENT);
    e.clock.advance(1);
    let (status, body) = probe_status(&e, &cookie).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "sudo_required");
}

#[tokio::test]
async fn sudo_with_other_users_passkey_rejected() {
    let e = env().await;
    let mut alice = add(&e, "alice", false, false, true, false).await;
    let mut bob = add(&e, "bob", false, false, true, false).await;
    let alice_in = login(&e, &alice).await;
    let bob_in = login(&e, &bob).await;

    // Bob answers his own challenge with Alice's key.
    let (_, _, start) = post_as(&e.app, "/api/auth/sudo/start", &bob_in, json!({})).await;
    let credential = assertion_for_foreign_challenge(&e, &mut alice, &start["options"]);
    let (status, _, body) = post_as(
        &e.app,
        "/api/auth/sudo/finish",
        &bob_in,
        json!({"challenge_id": start["challenge_id"], "credential": credential}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "unauthorized");

    // Bob presents a challenge that was started for Alice.
    let (_, _, theirs) = post_as(&e.app, "/api/auth/sudo/start", &alice_in, json!({})).await;
    let credential = assertion_for_foreign_challenge(&e, &mut bob, &theirs["options"]);
    let (status, _, body) = post_as(
        &e.app,
        "/api/auth/sudo/finish",
        &bob_in,
        json!({"challenge_id": theirs["challenge_id"], "credential": credential}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(
        probe_status(&e, &bob_in.cookie).await.0,
        StatusCode::FORBIDDEN
    );
    let failed = e
        .audit_actions()
        .await
        .into_iter()
        .filter(|a| a == "auth.sudo_failed")
        .count();
    assert_eq!(failed, 2);
}

#[tokio::test]
async fn sudo_password_path_for_user_without_passkeys() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login(&e, &a).await;
    let (status, _, start) = post_as(&e.app, "/api/auth/sudo/start", &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    assert_eq!(start["method"], "password_totp");
    assert!(start["challenge_id"].is_null() && start["options"].is_null());

    let (status, _, body) = sudo_password(&e, &who, "not the password at all", &a.code(&e)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, _, body) = sudo_password(&e, &who, PASSWORD, &a.wrong_code(&e)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    let (status, headers, body) = sudo_password(&e, &who, PASSWORD, &a.code(&e)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        probe_status(&e, &cookie_of(&headers)).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        probe_status(&e, &who.cookie).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn sudo_password_path_is_refused_for_a_user_with_a_usable_passkey() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let who = login(&e, &a).await;
    let (status, _, body) = sudo_password(&e, &who, PASSWORD, &a.code(&e)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "forbidden");
    assert_eq!(
        probe_status(&e, &who.cookie).await.0,
        StatusCode::FORBIDDEN,
        "still not in sudo (sudo_required)"
    );
}

#[tokio::test]
async fn sudo_password_path_needs_both_fields() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login(&e, &a).await;
    for body in [
        json!({}),
        json!({"password": PASSWORD}),
        json!({"code": "123456"}),
    ] {
        let (status, _, reply) = post_as(&e.app, "/api/auth/sudo/finish", &who, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{reply}");
        assert_eq!(reply["error"], "validation");
    }
}

#[tokio::test]
async fn sudo_start_without_a_usable_factor_is_409() {
    let e = env().await;
    let a = add(&e, "alice", true, false, false, false).await;
    let who = login(&e, &a).await;
    let (status, _, body) = post_as(&e.app, "/api/auth/sudo/start", &who, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "conflict");
}

#[tokio::test]
async fn sudo_requires_a_session() {
    let e = env().await;
    let (status, _, body) =
        common::post_json(&e.app, "/api/auth/sudo/start", None, None, &json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
}

#[tokio::test]
async fn sudo_password_failures_lock() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login(&e, &a).await;
    for _ in 0..4 {
        let (status, _, _) = sudo_password(&e, &who, "not the password at all", &a.code(&e)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, headers, body) =
        sudo_password(&e, &who, "not the password at all", &a.code(&e)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"], "locked");
    assert!(headers.contains_key(header::RETRY_AFTER));
    // Even the right answer is refused while locked, and sign-in shares the lock.
    let (status, _, body) = sudo_password(&e, &who, PASSWORD, &a.code(&e)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    let (status, _, _) = common::post_json(
        &e.app,
        "/api/auth/password",
        None,
        None,
        &json!({"username": "alice", "password": PASSWORD}),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(probe_status(&e, &who.cookie).await.0, StatusCode::FORBIDDEN);
    let audit = e.audit_actions().await;
    assert_eq!(audit.iter().filter(|a| *a == "auth.sudo_failed").count(), 5);
    assert_eq!(audit.iter().filter(|a| *a == "auth.locked").count(), 1);
    // The lock tripped during a step-up, so its row names who was signed in.
    let actor: (String, Option<String>) =
        sqlx::query_as("SELECT actor_kind, actor_id FROM audit_log WHERE action = 'auth.locked'")
            .fetch_one(&e.st.db)
            .await
            .unwrap();
    assert_eq!(actor, ("user".to_owned(), Some(a.id.clone())));
}

#[tokio::test]
async fn sudo_password_step_uses_lockout() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login(&e, &a).await;
    // The fifth wrong password trips the lock; the sixth attempt is refused
    // unchecked, even with the right answer.
    for _ in 0..4 {
        let (status, ..) = sudo_password(&e, &who, "not the password at all", &a.code(&e)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _, body) = sudo_password(&e, &who, "not the password at all", &a.code(&e)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    let (status, headers, body) = sudo_password(&e, &who, PASSWORD, &a.code(&e)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"], "locked");
    assert!(headers.contains_key(header::RETRY_AFTER));
    let locked = e
        .audit_actions()
        .await
        .into_iter()
        .filter(|a| a == "auth.locked")
        .count();
    assert_eq!(locked, 1, "one row for the lock, none for the refusal");
}

#[tokio::test]
async fn sudo_finish_ip_blocked() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login(&e, &a).await;
    {
        let mut c = e.st.db.acquire().await.unwrap();
        allowlist::add(
            &mut c,
            parse_entry("198.51.100.0/24").unwrap(),
            None,
            "cli",
            1,
        )
        .await
        .unwrap();
        settings::set_allowlist_scope(&mut c, AllowlistScope::SensitiveOnly)
            .await
            .unwrap();
    }
    let body = json!({"password": PASSWORD, "code": a.code(&e)});
    // Before sign-in: the address is refused before the session is looked at.
    let (status, _, err) =
        common::post_json(&e.app, "/api/auth/sudo/finish", None, None, &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "ip_blocked");
    // After sign-in: the same refusal, and nothing is granted.
    let (status, _, err) = sudo_password(&e, &who, PASSWORD, &a.code(&e)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "ip_blocked");
    assert_eq!(probe_status(&e, &who.cookie).await.0, StatusCode::FORBIDDEN);
    assert!(!e.audit_actions().await.contains(&"auth.sudo".to_owned()));
}

#[tokio::test]
async fn sudo_finish_bad_credential_is_401_and_audited() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login(&e, &a).await;
    let (status, _, body) = sudo_password(&e, &who, "not the password at all", &a.code(&e)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "unauthorized");
    let (status, _, body) = sudo_password(&e, &who, PASSWORD, &a.wrong_code(&e)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let failed = e
        .audit_actions()
        .await
        .into_iter()
        .filter(|a| a == "auth.sudo_failed")
        .count();
    assert_eq!(failed, 2);
    assert_eq!(probe_status(&e, &who.cookie).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn sudo_honours_the_method_toggles() {
    let e = env().await;
    let mut a = add(&e, "alice", true, true, true, false).await;
    let who = login(&e, &a).await;

    // Passkey off: start offers the password path and a passkey answer is refused.
    e.set_methods(false, true).await;
    let (_, _, start) = post_as(&e.app, "/api/auth/sudo/start", &who, json!({})).await;
    assert_eq!(start["method"], "password_totp", "{start}");
    e.set_methods(true, true).await;
    let (_, _, pk) = post_as(&e.app, "/api/auth/sudo/start", &who, json!({})).await;
    assert_eq!(pk["method"], "passkey");
    let credential = assertion(&e, &mut a, &pk["options"]);
    e.set_methods(false, true).await;
    let (status, _, body) = post_as(
        &e.app,
        "/api/auth/sudo/finish",
        &who,
        json!({"challenge_id": pk["challenge_id"], "credential": credential}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(probe_status(&e, &who.cookie).await.0, StatusCode::FORBIDDEN);

    // Password off: the passkey is offered and the password path is refused.
    e.set_methods(true, false).await;
    let (_, _, start) = post_as(&e.app, "/api/auth/sudo/start", &who, json!({})).await;
    assert_eq!(start["method"], "passkey");
    let (status, _, body) = sudo_password(&e, &who, PASSWORD, &a.code(&e)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

    // Password-only account with the password method off has nothing to offer.
    let b = add(&e, "bob", true, true, false, false).await;
    let b_in = login(&e, &b).await;
    let (status, _, _) = post_as(&e.app, "/api/auth/sudo/start", &b_in, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn sudo_audit_failure_grants_nothing_and_keeps_the_old_cookie() {
    let e = env().await;
    let mut a = add(&e, "alice", false, false, true, false).await;
    let who = login(&e, &a).await;
    common::block_audit(&e.st.db).await;
    let (status, ..) = sudo_passkey(&e, &mut a, &who).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    common::unblock_audit(&e.st.db).await;
    // The rotation rolled back: the old cookie is the live session, with no sudo.
    let (status, body) = probe_status(&e, &who.cookie).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "sudo_required");
}
