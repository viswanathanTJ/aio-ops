//! My account: profile, sessions, passkeys, password, authenticator app and
//! recovery codes, with the lock-out guards.

mod common;

use aio_ops_auth::{recovery, users};
use axum::http::{Method, StatusCode, header};
use common::acct::{
    Acct, Env, Login, PASSWORD, add, add_passkey_via_api, call, delete, env, get_as, login,
    login_as, login_sudo, post,
};
use common::post_json;
use serde_json::{Value, json};
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};

const LONG_ENOUGH: &str = "a brand new passphrase";

async fn me(e: &Env, who: &Login) -> Value {
    let (status, _, body) = get_as(&e.app, "/api/me", who).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

#[tokio::test]
async fn me_shows_the_account() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, true).await;
    let who = login_sudo(&e, &a).await;
    let body = me(&e, &who).await;
    assert_eq!(body["id"], a.id);
    assert_eq!(body["username"], "alice");
    assert_eq!(body["display_name"], "alice");
    assert_eq!(body["role"], "owner");
    assert!(body["email"].is_null());
    assert_eq!(body["has_password"], true);
    assert_eq!(body["totp_enabled"], true);
    assert_eq!(body["recovery_codes_left"], 10);
    let keys = body["passkeys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["name"], "Passkey");
}

#[tokio::test]
async fn me_requires_a_session() {
    let e = env().await;
    for uri in ["/api/me", "/api/me/sessions", "/api/me/passkeys"] {
        let (status, _, body) = common::get(&e.app, uri).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}: {body}");
    }
}

#[tokio::test]
async fn me_never_returns_secrets() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, true).await;
    let who = login_sudo(&e, &a).await;
    let phc = {
        let mut c = e.st.db.acquire().await.unwrap();
        users::password_hash(&mut c, &a.id).await.unwrap().unwrap()
    };
    let secret = a.secret.as_ref().unwrap().base32();
    let seen = vec![
        me(&e, &who).await.to_string(),
        get_as(&e.app, "/api/me/sessions", &who).await.2.to_string(),
        get_as(&e.app, "/api/me/passkeys", &who).await.2.to_string(),
    ];
    for needle in [
        phc.as_str(),
        "argon2",
        "password_hash",
        "totp_secret",
        "totp_last_step",
        secret.as_str(),
        who.cookie.trim_start_matches("aio_session="),
    ] {
        for body in &seen {
            assert!(!body.contains(needle), "{needle} leaked in {body}");
        }
    }
    for code in &a.codes {
        for body in &seen {
            assert!(!body.contains(code.as_str()));
        }
    }
}

#[tokio::test]
async fn sessions_list_marks_the_current_one() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, false).await;
    let here = login_sudo(&e, &a).await;
    let there = login_as(&e, &a.id, "192.0.2.9", "other-browser").await;
    let (status, _, body) = get_as(&e.app, "/api/me/sessions", &here).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let list = body.as_array().unwrap();
    assert_eq!(list.len(), 2);
    let cur: Vec<_> = list.iter().filter(|s| s["current"] == true).collect();
    assert_eq!(cur.len(), 1);
    assert_eq!(cur[0]["id"], here.session_id);
    let other = list.iter().find(|s| s["id"] == there.session_id).unwrap();
    assert_eq!(other["current"], false);
    assert_eq!(other["ip"], "192.0.2.9");
    assert_eq!(other["user_agent"], "other-browser");
    assert!(other["created_at"].as_str().unwrap().ends_with('Z'));
    assert!(other["last_seen_at"].as_str().unwrap().ends_with('Z'));
}

#[tokio::test]
async fn revoke_other_own_session_stops_it_next_request() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, false).await;
    let here = login_sudo(&e, &a).await;
    let there = login_as(&e, &a.id, "192.0.2.9", "other-browser").await;
    assert_eq!(get_as(&e.app, "/api/me", &there).await.0, StatusCode::OK);
    let uri = format!("/api/me/sessions/{}", there.session_id);
    let (status, _, _) = delete(&e.app, &uri, &here).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        get_as(&e.app, "/api/me", &there).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(get_as(&e.app, "/api/me", &here).await.0, StatusCode::OK);
    assert!(
        e.audit_actions()
            .await
            .contains(&"session.revoked".to_owned())
    );
    // Gone is gone.
    assert_eq!(delete(&e.app, &uri, &here).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cannot_revoke_another_users_session() {
    let e = env().await;
    let alice = add(&e, "alice", false, false, true, false).await;
    let bob = add(&e, "bob", false, false, true, false).await;
    let a_in = login_sudo(&e, &alice).await;
    let b_in = login_sudo(&e, &bob).await;
    let uri = format!("/api/me/sessions/{}", b_in.session_id);
    let (status, _, body) = delete(&e.app, &uri, &a_in).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(get_as(&e.app, "/api/me", &b_in).await.0, StatusCode::OK);
    let (status, _, _) = delete(&e.app, "/api/me/sessions/no-such-id", &a_in).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn revoking_the_current_session_signs_out() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, false).await;
    let here = login_sudo(&e, &a).await;
    let uri = format!("/api/me/sessions/{}", here.session_id);
    let (status, headers, _) = delete(&e.app, &uri, &here).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    assert_eq!(
        get_as(&e.app, "/api/me", &here).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn adding_a_passkey_lists_it() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, false).await;
    let who = login_sudo(&e, &a).await;
    let (_key, (status, _, body)) = add_passkey_via_api(&e, &who, "Laptop").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "Laptop");
    let (_, _, list) = get_as(&e.app, "/api/me/passkeys", &who).await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert!(
        e.audit_actions()
            .await
            .contains(&"passkey.added".to_owned())
    );
}

#[tokio::test]
async fn passkey_can_be_renamed_by_its_owner_only() {
    let e = env().await;
    let alice = add(&e, "alice", false, false, true, false).await;
    let bob = add(&e, "bob", false, false, true, false).await;
    let a_in = login_sudo(&e, &alice).await;
    let b_in = login_sudo(&e, &bob).await;
    let (_, _, list) = get_as(&e.app, "/api/me/passkeys", &a_in).await;
    let id = list[0]["id"].as_str().unwrap().to_owned();
    let uri = format!("/api/me/passkeys/{id}");
    let (status, _, body) = call(
        &e.app,
        Method::PATCH,
        &uri,
        &a_in,
        Some(json!({"name": "Phone"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "Phone");
    let (status, _, _) = call(
        &e.app,
        Method::PATCH,
        &uri,
        &b_in,
        Some(json!({"name": "Mine now"})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, body) = call(
        &e.app,
        Method::PATCH,
        &uri,
        &a_in,
        Some(json!({"name": "  "})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _, _) = delete(&e.app, &uri, &b_in).await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "another user's passkey is not theirs to delete"
    );
}

#[tokio::test]
async fn last_passkey_guard() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, false).await;
    let who = login_sudo(&e, &a).await;
    let (_, _, list) = get_as(&e.app, "/api/me/passkeys", &who).await;
    let first = list[0]["id"].as_str().unwrap().to_owned();
    let (status, _, body) = delete(&e.app, &format!("/api/me/passkeys/{first}"), &who).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "conflict");
    assert_eq!(
        body["message"],
        "Add another passkey before removing this one."
    );
    assert_eq!(me(&e, &who).await["passkeys"].as_array().unwrap().len(), 1);

    let (_key, (status, _, _)) = add_passkey_via_api(&e, &who, "Second").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = delete(&e.app, &format!("/api/me/passkeys/{first}"), &who).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(me(&e, &who).await["passkeys"].as_array().unwrap().len(), 1);
    assert!(
        e.audit_actions()
            .await
            .contains(&"passkey.removed".to_owned())
    );
}

#[tokio::test]
async fn last_passkey_removable_when_password_and_totp_usable() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let who = login_sudo(&e, &a).await;
    let (_, _, list) = get_as(&e.app, "/api/me/passkeys", &who).await;
    let id = list[0]["id"].as_str().unwrap();
    let (status, _, body) = delete(&e.app, &format!("/api/me/passkeys/{id}"), &who).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(
        me(&e, &who).await["passkeys"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn passkey_removal_refused_when_password_method_off() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    e.set_methods(true, false).await;
    let who = login_sudo(&e, &a).await;
    let (_, _, list) = get_as(&e.app, "/api/me/passkeys", &who).await;
    let id = list[0]["id"].as_str().unwrap();
    let (status, _, body) = delete(&e.app, &format!("/api/me/passkeys/{id}"), &who).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body["message"],
        "Add another passkey before removing this one."
    );
    assert_eq!(me(&e, &who).await["passkeys"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn totp_enrol_confirm_then_password_signin() {
    let e = env().await;
    let a = add(&e, "alice", true, false, true, false).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, start) = post(&e.app, "/api/me/totp/start", &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let secret = aio_ops_auth::totp::TotpSecret::from_bytes(data_encoding_decode(
        start["secret"].as_str().unwrap(),
    ));
    let code = aio_ops_auth::totp::code_at(&secret, e.now());
    let wrong = if code == "000000" { "000001" } else { "000000" };
    let (status, _, _) = post(
        &e.app,
        "/api/me/totp/confirm",
        &who,
        json!({"enrolment_id": start["enrolment_id"], "code": wrong}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!me(&e, &who).await["totp_enabled"].as_bool().unwrap());
    let (status, _, body) = post(
        &e.app,
        "/api/me/totp/confirm",
        &who,
        json!({"enrolment_id": start["enrolment_id"], "code": code}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(me(&e, &who).await["totp_enabled"].as_bool().unwrap());
    assert!(e.audit_actions().await.contains(&"totp.enabled".to_owned()));

    // Password then an authenticator code now signs in. The confirming code's
    // step is spent, so wait for the next one.
    e.clock.advance(30);
    let (status, _, step) = post_json(
        &e.app,
        "/api/auth/password",
        None,
        None,
        &json!({"username": "alice", "password": PASSWORD}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{step}");
    let (status, _, body) = post_json(
        &e.app,
        "/api/auth/totp",
        None,
        None,
        &json!({"ticket": step["ticket"], "code": aio_ops_auth::totp::code_at(&secret, e.now())}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Base32 (RFC 4648, no padding) to bytes, enough for the tests.
fn data_encoding_decode(s: &str) -> Vec<u8> {
    let mut bits = 0u32;
    let mut have = 0;
    let mut out = Vec::new();
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => panic!("not base32: {c}"),
        };
        bits = (bits << 5) | u32::from(v);
        have += 5;
        if have >= 8 {
            have -= 8;
            out.push(u8::try_from((bits >> have) & 0xff).unwrap());
        }
    }
    out
}

#[tokio::test]
async fn delete_totp_clears_password_and_needs_passkey() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, body) = delete(&e.app, "/api/me/totp", &who).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body["message"],
        "Add a passkey before turning off the authenticator app."
    );
    let m = me(&e, &who).await;
    assert!(m["totp_enabled"].as_bool().unwrap() && m["has_password"].as_bool().unwrap());

    let (_key, (status, _, _)) = add_passkey_via_api(&e, &who, "Laptop").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = delete(&e.app, "/api/me/totp", &who).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let m = me(&e, &who).await;
    assert_eq!(m["totp_enabled"], false);
    assert_eq!(
        m["has_password"], false,
        "a password without TOTP is cleared too"
    );
    assert!(
        e.audit_actions()
            .await
            .contains(&"totp.disabled".to_owned())
    );
}

#[tokio::test]
async fn delete_totp_refused_when_passkey_method_off() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    e.set_methods(false, true).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, body) = delete(&e.app, "/api/me/totp", &who).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body["message"],
        "Turn on passkey sign-in first, or you couldn't sign in."
    );
    assert!(me(&e, &who).await["totp_enabled"].as_bool().unwrap());
}

#[tokio::test]
async fn password_change_requires_current() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let who = login_sudo(&e, &a).await;
    let uri = "/api/me/password";
    let (status, _, body) = post(&e.app, uri, &who, json!({"new_password": LONG_ENOUGH})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "validation");
    let (status, _, body) = post(
        &e.app,
        uri,
        &who,
        json!({"current_password": "definitely not it", "new_password": LONG_ENOUGH}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, _, body) = post(
        &e.app,
        uri,
        &who,
        json!({"current_password": PASSWORD, "new_password": "short"}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _, body) = post(
        &e.app,
        uri,
        &who,
        json!({"current_password": PASSWORD, "new_password": LONG_ENOUGH}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(e.audit_actions().await.contains(&"password.set".to_owned()));

    // The new password works and the old one does not.
    let (status, _, _) = post_json(
        &e.app,
        "/api/auth/password",
        None,
        None,
        &json!({"username": "alice", "password": LONG_ENOUGH}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = post_json(
        &e.app,
        "/api/auth/password",
        None,
        None,
        &json!({"username": "alice", "password": PASSWORD}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn first_password_needs_no_current() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, false).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, body) = post(
        &e.app,
        "/api/me/password",
        &who,
        json!({"new_password": PASSWORD}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(me(&e, &who).await["has_password"].as_bool().unwrap());
}

#[tokio::test]
async fn wrong_current_password_counts_toward_lockout() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let who = login_sudo(&e, &a).await;
    for _ in 0..4 {
        let (status, _, _) = post(
            &e.app,
            "/api/me/password",
            &who,
            json!({"current_password": "definitely not it", "new_password": LONG_ENOUGH}),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _, body) = post(
        &e.app,
        "/api/me/password",
        &who,
        json!({"current_password": "definitely not it", "new_password": LONG_ENOUGH}),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"], "locked");
}

#[tokio::test]
async fn regenerate_invalidates_old_codes() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, true).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, body) =
        post(&e.app, "/api/me/recovery-codes/regenerate", &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let fresh: Vec<String> = serde_json::from_value(body["codes"].clone()).unwrap();
    assert_eq!(fresh.len(), 10);
    assert_eq!(me(&e, &who).await["recovery_codes_left"], 10);
    assert!(
        e.audit_actions()
            .await
            .contains(&"recovery.regenerated".to_owned())
    );

    let mut c = e.st.db.acquire().await.unwrap();
    let now = e.now();
    for old in &a.codes {
        assert!(
            !recovery::consume(&mut c, &e.st.key, &a.id, old, now)
                .await
                .unwrap()
        );
    }
    assert!(
        recovery::consume(&mut c, &e.st.key, &a.id, &fresh[0], now)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn mutations_need_a_csrf_token() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, true).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, body) = common::send(
        &e.app,
        common::request(
            Method::POST,
            "/api/me/recovery-codes/regenerate",
            Some(&who.cookie),
            None,
            Some(&json!({})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn credential_routes_need_sudo() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, true).await;
    let plain = login(&e, &a).await;
    let (_, _, list) = get_as(&e.app, "/api/me/passkeys", &plain).await;
    let pid = list[0]["id"].as_str().unwrap().to_owned();
    let gated: Vec<(Method, String, Option<Value>)> = vec![
        (
            Method::POST,
            "/api/me/passkeys/start".into(),
            Some(json!({})),
        ),
        (
            Method::POST,
            "/api/me/passkeys/finish".into(),
            Some(json!({"challenge_id": "x", "credential": {}})),
        ),
        (Method::DELETE, format!("/api/me/passkeys/{pid}"), None),
        (
            Method::POST,
            "/api/me/password".into(),
            Some(json!({"current_password": PASSWORD, "new_password": LONG_ENOUGH})),
        ),
        (Method::POST, "/api/me/totp/start".into(), Some(json!({}))),
        (
            Method::POST,
            "/api/me/totp/confirm".into(),
            Some(json!({"enrolment_id": "x", "code": "123456"})),
        ),
        (Method::DELETE, "/api/me/totp".into(), None),
        (
            Method::POST,
            "/api/me/recovery-codes/regenerate".into(),
            Some(json!({})),
        ),
    ];
    let sudo = login_sudo(&e, &a).await;
    for (method, uri, body) in gated {
        // A credential change signs out the other sessions, so each route gets
        // a fresh one without sudo.
        let plain = login(&e, &a).await;
        let (status, _, reply) = call(&e.app, method.clone(), &uri, &plain, body.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}: {reply}");
        assert_eq!(reply["error"], "sudo_required", "{method} {uri}");
        let (status, _, reply) = call(&e.app, method.clone(), &uri, &sudo, body).await;
        assert_ne!(reply["error"], "sudo_required", "{method} {uri}: {reply}");
        assert_ne!(status, StatusCode::FORBIDDEN, "{method} {uri}: {reply}");
    }
}

/// The with-sudo half of `credential_routes_need_sudo`: every credential route
/// does its job (exact statuses and effects), not merely "not refused".
#[tokio::test]
async fn credential_routes_with_sudo_succeed() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, true).await;
    let who = login_sudo(&e, &a).await;

    // Passkey: start + finish add one, delete removes it again.
    let (_key, (status, _, added)) = add_passkey_via_api(&e, &who, "Phone").await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(me(&e, &who).await["passkeys"].as_array().unwrap().len(), 2);
    let (status, _, body) = delete(
        &e.app,
        &format!("/api/me/passkeys/{}", added["id"].as_str().unwrap()),
        &who,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(me(&e, &who).await["passkeys"].as_array().unwrap().len(), 1);

    // Password change.
    let (status, _, body) = post(
        &e.app,
        "/api/me/password",
        &who,
        json!({"current_password": PASSWORD, "new_password": LONG_ENOUGH}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // Authenticator app: re-enrol, then turn off.
    let (status, _, start) = post(&e.app, "/api/me/totp/start", &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let secret = aio_ops_auth::totp::TotpSecret::from_bytes(data_encoding_decode(
        start["secret"].as_str().unwrap(),
    ));
    let (status, _, body) = post(
        &e.app,
        "/api/me/totp/confirm",
        &who,
        json!({
            "enrolment_id": start["enrolment_id"],
            "code": aio_ops_auth::totp::code_at(&secret, e.now()),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _, body) = delete(&e.app, "/api/me/totp", &who).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let m = me(&e, &who).await;
    assert_eq!(m["totp_enabled"], false);
    assert_eq!(m["has_password"], false);

    // Recovery codes.
    let (status, _, body) =
        post(&e.app, "/api/me/recovery-codes/regenerate", &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["codes"].as_array().unwrap().len(), 10);

    let actions = e.audit_actions().await;
    for want in [
        "passkey.added",
        "passkey.removed",
        "password.set",
        "totp.enabled",
        "totp.disabled",
        "recovery.regenerated",
    ] {
        assert!(actions.contains(&want.to_owned()), "{want} in {actions:?}");
    }
}

/// Sudo rotates the session. The new cookie must be able to do the work sudo
/// was for, and the old one must be dead.
#[tokio::test]
async fn passkey_add_after_rotate() {
    let e = env().await;
    let mut a = add(&e, "alice", false, false, true, false).await;
    let plain = login(&e, &a).await;
    let (status, _, start) = post(&e.app, "/api/auth/sudo/start", &plain, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let credential = common::acct::assertion(&e, &mut a, &start["options"]);
    let (status, headers, granted) = post(
        &e.app,
        "/api/auth/sudo/finish",
        &plain,
        json!({"challenge_id": start["challenge_id"], "credential": credential}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let cookie = headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let rotated = Login {
        cookie,
        csrf: granted["csrf_token"].as_str().unwrap().to_owned(),
        session_id: String::new(),
    };
    assert_eq!(
        get_as(&e.app, "/api/me", &plain).await.0,
        StatusCode::UNAUTHORIZED,
        "the old cookie died with the rotation"
    );
    let (_key, (status, _, body)) = add_passkey_via_api(&e, &rotated, "Second device").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        me(&e, &rotated).await["passkeys"].as_array().unwrap().len(),
        2
    );
}

#[tokio::test]
async fn sudo_start_409_when_passkey_method_off() {
    let e = env().await;
    // A passkey and nothing else: with passkey sign-in off there is no way to
    // confirm, and the answer says so instead of offering a dead passkey flow.
    let a = add(&e, "alice", false, false, true, false).await;
    let who = login(&e, &a).await;
    e.set_methods(false, true).await;
    let (status, _, body) = post(&e.app, "/api/auth/sudo/start", &who, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "conflict");
    // Turning the method back on restores the passkey flow.
    e.set_methods(true, true).await;
    let (status, _, body) = post(&e.app, "/api/auth/sudo/start", &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["method"], "passkey");
}

#[tokio::test]
async fn totp_confirm_and_passkey_rename_roll_back_when_the_audit_entry_fails() {
    let e = env().await;
    let a = add(&e, "alice", true, false, true, false).await;
    let who = login_sudo(&e, &a).await;
    let (_, _, list) = get_as(&e.app, "/api/me/passkeys", &who).await;
    let pid = list[0]["id"].as_str().unwrap().to_owned();
    let before = list[0]["name"].clone();
    let (status, _, start) = post(&e.app, "/api/me/totp/start", &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let secret = aio_ops_auth::totp::TotpSecret::from_bytes(data_encoding_decode(
        start["secret"].as_str().unwrap(),
    ));
    let confirm = json!({
        "enrolment_id": start["enrolment_id"],
        "code": aio_ops_auth::totp::code_at(&secret, e.now()),
    });

    common::block_audit(&e.st.db).await;
    let (status, _, body) = post(&e.app, "/api/me/totp/confirm", &who, confirm.clone()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let (status, _, body) = call(
        &e.app,
        Method::PATCH,
        &format!("/api/me/passkeys/{pid}"),
        &who,
        Some(json!({"name": "Renamed"})),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    common::unblock_audit(&e.st.db).await;

    let m = me(&e, &who).await;
    assert_eq!(
        m["totp_enabled"], false,
        "the failed confirm enabled nothing"
    );
    assert_eq!(m["passkeys"][0]["name"], before, "the rename did not stick");
    // The enrolment was not consumed by the rolled-back confirm.
    let (status, _, body) = post(&e.app, "/api/me/totp/confirm", &who, confirm).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

#[tokio::test]
async fn read_only_routes_and_rename_need_no_sudo() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, false).await;
    let who = login(&e, &a).await;
    for uri in ["/api/me", "/api/me/sessions", "/api/me/passkeys"] {
        assert_eq!(get_as(&e.app, uri, &who).await.0, StatusCode::OK, "{uri}");
    }
    let (_, _, list) = get_as(&e.app, "/api/me/passkeys", &who).await;
    let uri = format!("/api/me/passkeys/{}", list[0]["id"].as_str().unwrap());
    let (status, _, _) = call(
        &e.app,
        Method::PATCH,
        &uri,
        &who,
        Some(json!({"name": "Phone"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn passkey_delete_audit_failure_keeps_passkey() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let who = login_sudo(&e, &a).await;
    let (_, _, list) = get_as(&e.app, "/api/me/passkeys", &who).await;
    let id = list[0]["id"].as_str().unwrap().to_owned();
    common::block_audit(&e.st.db).await;
    let (status, _, body) = delete(&e.app, &format!("/api/me/passkeys/{id}"), &who).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    common::unblock_audit(&e.st.db).await;
    assert_eq!(me(&e, &who).await["passkeys"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn passkey_finish_audit_failure_rolls_back_and_burns_the_challenge() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, start) = post(&e.app, "/api/me/passkeys/start", &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let ccr = serde_json::from_value(start["options"].clone()).unwrap();
    let cred = SoftPasskey::new(true)
        .do_registration(e.st.config.public_url.clone(), ccr)
        .unwrap();
    let body = json!({"challenge_id": start["challenge_id"], "credential": cred, "name": "New"});

    common::block_audit(&e.st.db).await;
    let (status, _, reply) = post(&e.app, "/api/me/passkeys/finish", &who, body.clone()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{reply}");
    common::unblock_audit(&e.st.db).await;
    assert_eq!(me(&e, &who).await["passkeys"].as_array().unwrap().len(), 1);

    // The rollback must not bring the single-use challenge back.
    let (status, _, reply) = post(&e.app, "/api/me/passkeys/finish", &who, body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{reply}");
    assert_eq!(me(&e, &who).await["passkeys"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn password_audit_failure_keeps_the_old_password() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let who = login_sudo(&e, &a).await;
    let change = json!({"current_password": PASSWORD, "new_password": LONG_ENOUGH});
    common::block_audit(&e.st.db).await;
    let (status, _, body) = post(&e.app, "/api/me/password", &who, change.clone()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    common::unblock_audit(&e.st.db).await;
    // The old password still verifies, so the same change goes through.
    let (status, _, body) = post(&e.app, "/api/me/password", &who, change).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

#[tokio::test]
async fn me_changes_roll_back_when_the_audit_entry_fails() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, true).await;
    let who = login_sudo(&e, &a).await;
    let codes_before = me(&e, &who).await["recovery_codes_left"].clone();
    common::block_audit(&e.st.db).await;
    let (status, ..) = delete(&e.app, "/api/me/totp", &who).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let (status, ..) = post(&e.app, "/api/me/recovery-codes/regenerate", &who, json!({})).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let (status, ..) = delete(
        &e.app,
        &format!("/api/me/sessions/{}", who.session_id),
        &who,
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    common::unblock_audit(&e.st.db).await;
    let m = me(&e, &who).await;
    assert_eq!(m["totp_enabled"], true);
    assert_eq!(m["has_password"], true);
    assert_eq!(m["recovery_codes_left"], codes_before);
}

async fn last_summary(e: &Env, action: &str) -> Value {
    let text: String = aio_ops_db::sqlx::query_scalar(
        "SELECT summary FROM audit_log WHERE action = ? ORDER BY seq DESC LIMIT 1",
    )
    .bind(action)
    .fetch_one(&e.st.db)
    .await
    .unwrap();
    serde_json::from_str(&text).unwrap()
}

async fn two_logins(e: &Env, a: &Acct) -> (Login, Login) {
    let here = login_sudo(e, a).await;
    let there = login_as(e, &a.id, "192.0.2.9", "other-browser").await;
    assert_eq!(
        get_as(&e.app, "/api/session", &there).await.0,
        StatusCode::OK
    );
    (here, there)
}

async fn assert_only_here_survives(e: &Env, here: &Login, there: &Login, action: &str) {
    assert_eq!(
        get_as(&e.app, "/api/session", there).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(get_as(&e.app, "/api/session", here).await.0, StatusCode::OK);
    assert_eq!(last_summary(e, action).await["other_sessions_revoked"], 1);
}

#[tokio::test]
async fn password_change_revokes_other_sessions() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let (here, there) = two_logins(&e, &a).await;
    let (status, _, body) = post(
        &e.app,
        "/api/me/password",
        &here,
        json!({"current_password": PASSWORD, "new_password": LONG_ENOUGH}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_only_here_survives(&e, &here, &there, "password.set").await;
}

#[tokio::test]
async fn totp_off_revokes_other_sessions() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let (here, there) = two_logins(&e, &a).await;
    let (status, _, body) = delete(&e.app, "/api/me/totp", &here).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_only_here_survives(&e, &here, &there, "totp.disabled").await;
}

#[tokio::test]
async fn passkey_removal_revokes_other_sessions() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let (here, there) = two_logins(&e, &a).await;
    let (_, _, list) = get_as(&e.app, "/api/me/passkeys", &here).await;
    let id = list[0]["id"].as_str().unwrap();
    let (status, _, body) = delete(&e.app, &format!("/api/me/passkeys/{id}"), &here).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_only_here_survives(&e, &here, &there, "passkey.removed").await;
}

#[tokio::test]
async fn a_refused_credential_change_keeps_other_sessions() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, false).await;
    let (here, there) = two_logins(&e, &a).await;
    let (_, _, list) = get_as(&e.app, "/api/me/passkeys", &here).await;
    let id = list[0]["id"].as_str().unwrap();
    // The last passkey cannot go: the guard fails after the delete, and the
    // rollback must take any revocation with it.
    let (status, ..) = delete(&e.app, &format!("/api/me/passkeys/{id}"), &here).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        get_as(&e.app, "/api/session", &there).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_failed_audit_keeps_other_sessions() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let (here, there) = two_logins(&e, &a).await;
    common::block_audit(&e.st.db).await;
    let (status, ..) = post(
        &e.app,
        "/api/me/password",
        &here,
        json!({"current_password": PASSWORD, "new_password": LONG_ENOUGH}),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    common::unblock_audit(&e.st.db).await;
    assert_eq!(
        get_as(&e.app, "/api/session", &there).await.0,
        StatusCode::OK
    );
}
