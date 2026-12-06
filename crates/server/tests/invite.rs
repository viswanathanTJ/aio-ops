//! Accepting an invite: the page, the API behind it and what finishing does.

mod common;

use aio_ops_auth::totp::{self, TotpSecret};
use aio_ops_auth::{Role, allowlist, invites, passkeys, recovery, users};
use aio_ops_db::sqlx;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::acct::{self, Env, add, login_sudo};
use common::{Reply, get, post_json, send};
use serde_json::{Value, json};
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs_proto::{AllowCredentials, PublicKeyCredential, RequestChallengeResponse};

struct Invite {
    id: String,
    token: String,
}

/// An owner, and an invite for `role` made through the admin API.
async fn invite_as(e: &Env, role: &str) -> Invite {
    let owner = add(e, "owner", false, false, false, false).await;
    let who = login_sudo(e, &owner).await;
    let (status, _, b) = acct::post(&e.app, "/api/invites", &who, json!({ "role": role })).await;
    assert_eq!(status, StatusCode::CREATED, "{b}");
    let link = b["link"].as_str().unwrap();
    let token = link.split("token=").nth(1).unwrap().to_owned();
    Invite {
        id: b["id"].as_str().unwrap().to_owned(),
        token,
    }
}

fn with_token(method: Method, uri: &str, token: &str, json: Option<&Value>) -> Request<Body> {
    let b = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-invite-token", token);
    match json {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string())),
        None => b.body(Body::empty()),
    }
    .unwrap()
}

async fn info(e: &Env, token: &str) -> Reply {
    send(
        &e.app,
        with_token(Method::GET, "/api/invite/info", token, None),
    )
    .await
}

async fn page(e: &Env, token: &str) -> StatusCode {
    get(&e.app, &format!("/invite?token={token}")).await.0
}

async fn call(e: &Env, uri: &str, token: &str, body: Value) -> Reply {
    send(
        &e.app,
        with_token(
            Method::POST,
            &format!("/api/invite/{uri}"),
            token,
            Some(&body),
        ),
    )
    .await
}

async fn claim(e: &Env, token: &str, username: &str) -> Reply {
    call(
        e,
        "claim",
        token,
        json!({"username": username, "display_name": "Newbie"}),
    )
    .await
}

/// Registers a software passkey for the invitee.
async fn register(e: &Env, token: &str) -> (SoftPasskey, Value, Reply) {
    let (status, _, start) = call(e, "passkey/start", token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let ccr = serde_json::from_value(start["options"].clone()).unwrap();
    let mut key = SoftPasskey::new(true);
    let cred = key
        .do_registration(e.st.config.public_url.clone(), ccr)
        .unwrap();
    let raw_id = serde_json::to_value(&cred.raw_id).unwrap();
    let reply = call(
        e,
        "passkey/finish",
        token,
        json!({"challenge_id": start["challenge_id"], "credential": cred, "name": "Laptop"}),
    )
    .await;
    (key, raw_id, reply)
}

fn base32_decode(s: &str) -> Vec<u8> {
    let (mut bits, mut acc, mut out) = (0u32, 0u32, Vec::new());
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => continue,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap());
        }
    }
    out
}

async fn password_and_totp(e: &Env, token: &str) {
    let (status, _, b) = call(e, "password", token, json!({"password": acct::PASSWORD})).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{b}");
    let (status, _, start) = call(e, "totp/start", token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let secret = TotpSecret::from_bytes(base32_decode(start["secret"].as_str().unwrap()));
    let code = totp::code_at(&secret, e.now());
    let (status, _, b) = call(
        e,
        "totp/confirm",
        token,
        json!({"enrolment_id": start["enrolment_id"], "code": code}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{b}");
}

async fn user_id(e: &Env, name: &str) -> String {
    let mut c = e.st.db.acquire().await.unwrap();
    users::by_username(&mut c, name).await.unwrap().unwrap().id
}

async fn audit_count(e: &Env, action: &str) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM audit_log WHERE action = ?")
        .bind(action)
        .fetch_one(&e.st.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn unknown_token_is_the_unknown_route_404() {
    let e = acct::env().await;
    invite_as(&e, "operator").await;
    let (_, _, nope) = get(&e.app, "/api/nope").await;
    for bad in ["wrong", &"A".repeat(43)] {
        let (status, _, body) = info(&e, bad).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, nope);
    }
    for uri in ["claim", "passkey/start", "password", "totp/start", "finish"] {
        let (status, _, body) = call(&e, uri, "wrong", json!({})).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(body, nope, "{uri}");
    }
}

#[tokio::test]
async fn missing_header_is_404() {
    let e = acct::env().await;
    invite_as(&e, "operator").await;
    let (status, _, body) = get(&e.app, "/api/invite/info").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    let (status, _, _) = post_json(&e.app, "/api/invite/claim", None, None, &json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn info_shows_the_invite_and_progress() {
    let e = acct::env().await;
    let inv = invite_as(&e, "viewer").await;
    let (status, _, b) = info(&e, &inv.token).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_eq!(b["role"], "viewer");
    assert_eq!(
        b["methods"],
        json!({"passkey": true, "password_totp": true})
    );
    assert!(b["claimed"].is_null());
    // Credential steps need a username first.
    let (status, _, b) = call(&e, "passkey/start", &inv.token, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["message"], "Choose a username first.");
    let (status, _, b) = claim(&e, &inv.token, "newbie").await;
    assert_eq!(status, StatusCode::CREATED, "{b}");
    assert_eq!(b["username"], "newbie");
    assert_eq!(b["passkeys"], json!([]));
    let (_, _, b) = info(&e, &inv.token).await;
    assert_eq!(b["claimed"]["username"], "newbie");
}

#[tokio::test]
async fn expired_invite_is_410_with_copy() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    e.clock.advance(172_800);
    let (status, _, b) = info(&e, &inv.token).await;
    assert_eq!(status, StatusCode::GONE, "{b}");
    assert_eq!(b["error"], "expired");
    assert_eq!(b["message"], "This invite has expired. Ask for a new one.");
    let (status, _, b) = claim(&e, &inv.token, "newbie").await;
    assert_eq!(
        (status, b["error"].as_str()),
        (StatusCode::GONE, Some("expired"))
    );
}

#[tokio::test]
async fn invite_page_status() {
    let e = acct::env().await;
    let live = invite_as(&e, "operator").await;
    assert_eq!(page(&e, &live.token).await, StatusCode::OK);
    assert_eq!(page(&e, "unknown").await, StatusCode::NOT_FOUND);
    assert_eq!(get(&e.app, "/invite").await.0, StatusCode::NOT_FOUND);

    // Used: finish one, then its page is gone.
    claim(&e, &live.token, "newbie").await;
    register(&e, &live.token).await;
    let (status, _, b) = call(&e, "finish", &live.token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_eq!(page(&e, &live.token).await, StatusCode::NOT_FOUND);

    // Expired still serves the page (it explains itself).
    let mut c = e.st.db.acquire().await.unwrap();
    let owner = users::by_username(&mut c, "owner").await.unwrap().unwrap();
    let (token, _) = invites::create(&mut c, Role::Viewer, None, &owner.id, e.now())
        .await
        .unwrap();
    drop(c);
    assert_eq!(page(&e, &token).await, StatusCode::OK);
    e.clock.advance(172_800);
    assert_eq!(page(&e, &token).await, StatusCode::OK);
}

#[tokio::test]
async fn accept_with_passkey_signs_in_as_operator() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    let (status, _, b) = claim(&e, &inv.token, "Newbie").await;
    assert_eq!(status, StatusCode::CREATED, "{b}");
    let (_, _, reply) = register(&e, &inv.token).await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
    assert_eq!(reply.2["name"], "Laptop");

    let (status, headers, b) = call(&e, "finish", &inv.token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_eq!(b["signed_in"]["user"]["username"], "newbie");
    assert_eq!(b["signed_in"]["user"]["role"], "operator");
    assert_eq!(b["recovery_codes"].as_array().unwrap().len(), 10);
    let cookie = headers[header::SET_COOKIE].to_str().unwrap();
    let cookie = cookie.split(';').next().unwrap();
    let (status, _, s) = send(
        &e.app,
        common::request(Method::GET, "/api/session", Some(cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{s}");
    assert_eq!(s["user"]["role"], "operator");

    let uid = user_id(&e, "newbie").await;
    let mut c = e.st.db.acquire().await.unwrap();
    assert_eq!(recovery::remaining(&mut c, &uid).await.unwrap(), 10);
    drop(c);
    let actions = e.audit_actions().await;
    for a in [
        "invite.claimed",
        "passkey.added",
        "invite.accepted",
        "auth.signin",
    ] {
        assert!(actions.iter().any(|x| x == a), "{a} in {actions:?}");
    }
    let accepted: (Option<String>, Option<String>) =
        sqlx::query_as("SELECT actor_id, target FROM audit_log WHERE action = 'invite.accepted'")
            .fetch_one(&e.st.db)
            .await
            .unwrap();
    assert_eq!(accepted, (Some(uid), Some(inv.id)));
}

#[tokio::test]
async fn accept_with_password_and_totp() {
    let e = acct::env().await;
    let inv = invite_as(&e, "viewer").await;
    claim(&e, &inv.token, "newbie").await;
    password_and_totp(&e, &inv.token).await;
    let (_, _, b) = info(&e, &inv.token).await;
    assert_eq!(b["claimed"]["has_password"], true);
    assert_eq!(b["claimed"]["totp_enabled"], true);
    let (status, _, b) = call(&e, "finish", &inv.token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_eq!(b["signed_in"]["user"]["role"], "viewer");
    let actions = e.audit_actions().await;
    for a in ["password.set", "totp.enabled"] {
        assert!(actions.iter().any(|x| x == a), "{a} in {actions:?}");
    }
}

#[tokio::test]
async fn password_without_totp_cannot_finish() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    let (status, _, b) = call(&e, "password", &inv.token, json!({"password": "short"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{b}");
    call(
        &e,
        "password",
        &inv.token,
        json!({"password": acct::PASSWORD}),
    )
    .await;
    let (status, _, b) = call(&e, "finish", &inv.token, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{b}");
    assert_eq!(
        b["message"],
        "Add a passkey, or a password and an authenticator app, before finishing."
    );
    // Nothing was spent.
    assert_eq!(info(&e, &inv.token).await.0, StatusCode::OK);
}

#[tokio::test]
async fn finish_respects_method_toggles() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    register(&e, &inv.token).await;
    e.set_methods(false, true).await;
    let (status, _, b) = call(&e, "finish", &inv.token, json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{b}");
}

#[tokio::test]
async fn second_claim_conflicts() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    let (a, b) = tokio::join!(
        claim(&e, &inv.token, "first"),
        claim(&e, &inv.token, "second")
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::CREATED, StatusCode::CONFLICT],
        "{a:?} {b:?}"
    );
    let mut c = e.st.db.acquire().await.unwrap();
    let all = users::list(&mut c).await.unwrap();
    assert_eq!(all.len(), 2, "owner and one invitee");
}

#[tokio::test]
async fn claim_username_rules() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    let (status, _, b) = claim(&e, &inv.token, "OWNER").await;
    assert_eq!(status, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["message"], "That username is taken.");
    let (status, _, b) = claim(&e, &inv.token, "a").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{b}");
    let (status, _, b) = call(
        &e,
        "claim",
        &inv.token,
        json!({"username": "okname", "display_name": "  "}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{b}");
    // The failed attempts left the invite unclaimed.
    let (_, _, b) = info(&e, &inv.token).await;
    assert!(b["claimed"].is_null());
}

#[tokio::test]
async fn concurrent_finish_one_wins() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    register(&e, &inv.token).await;
    let (a, b) = tokio::join!(
        call(&e, "finish", &inv.token, json!({})),
        call(&e, "finish", &inv.token, json!({}))
    );
    let ok = [&a, &b].iter().filter(|r| r.0 == StatusCode::OK).count();
    assert_eq!(ok, 1, "{a:?} {b:?}");
    let loser = if a.0 == StatusCode::OK { &b } else { &a };
    assert!(
        [StatusCode::NOT_FOUND, StatusCode::CONFLICT].contains(&loser.0),
        "{loser:?}"
    );
    assert_eq!(audit_count(&e, "invite.accepted").await, 1);
    let uid = user_id(&e, "newbie").await;
    let mut c = e.st.db.acquire().await.unwrap();
    assert_eq!(recovery::remaining(&mut c, &uid).await.unwrap(), 10);
}

#[tokio::test]
async fn invite_is_single_use() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    register(&e, &inv.token).await;
    let (status, ..) = call(&e, "finish", &inv.token, json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info(&e, &inv.token).await.0, StatusCode::NOT_FOUND);
}

/// A discoverable sign-in with the invitee's passkey.
async fn passkey_signin(e: &Env, key: &mut SoftPasskey, raw_id: &Value, uid: &str) -> Reply {
    let (status, _, start) =
        post_json(&e.app, "/api/auth/passkey/start", None, None, &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let mut rcr: RequestChallengeResponse =
        serde_json::from_value(start["options"].clone()).unwrap();
    rcr.public_key.allow_credentials = vec![AllowCredentials {
        type_: "public-key".to_owned(),
        id: serde_json::from_value(raw_id.clone()).unwrap(),
        transports: None,
    }];
    let mut cred: PublicKeyCredential = key
        .do_authentication(e.st.config.public_url.clone(), rcr)
        .unwrap();
    cred.response.user_handle = Some(users::user_handle(uid).unwrap().as_bytes().to_vec());
    post_json(
        &e.app,
        "/api/auth/passkey/finish",
        None,
        None,
        &json!({"challenge_id": start["challenge_id"], "credential": cred}),
    )
    .await
}

#[tokio::test]
async fn pending_user_cannot_sign_in() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    let (mut key, raw_id, reply) = register(&e, &inv.token).await;
    assert_eq!(reply.0, StatusCode::OK);
    let uid = user_id(&e, "newbie").await;
    let (status, _, b) = passkey_signin(&e, &mut key, &raw_id, &uid).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{b}");
}

/// Positive control for `passkey_signin`: the helper does sign an invitee in
/// once the invite is finished, so the 401s above are about the pending state
/// and not a broken helper.
#[tokio::test]
async fn passkey_signin_helper_succeeds_after_a_completed_finish() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    let (mut key, raw_id, reply) = register(&e, &inv.token).await;
    assert_eq!(reply.0, StatusCode::OK);
    let uid = user_id(&e, "newbie").await;
    let (status, _, b) = passkey_signin(&e, &mut key, &raw_id, &uid).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "pending: {b}");
    let (status, _, b) = call(&e, "finish", &inv.token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    let (status, headers, b) = passkey_signin(&e, &mut key, &raw_id, &uid).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert!(headers.contains_key(header::SET_COOKIE));
    assert_eq!(b["user"]["username"], "newbie");
}

/// Ruling T4a-1 on the invite path: the challenge is consumed in its own
/// committed step, so a finish that rolls back cannot be replayed.
#[tokio::test]
async fn invite_passkey_challenge_is_burned_by_a_rolled_back_finish() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    let (status, _, start) = call(&e, "passkey/start", &inv.token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let ccr = serde_json::from_value(start["options"].clone()).unwrap();
    let cred = SoftPasskey::new(true)
        .do_registration(e.st.config.public_url.clone(), ccr)
        .unwrap();
    let body = json!({"challenge_id": start["challenge_id"], "credential": cred, "name": "Laptop"});

    common::block_audit(&e.st.db).await;
    let (status, _, b) = call(&e, "passkey/finish", &inv.token, body.clone()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{b}");
    common::unblock_audit(&e.st.db).await;
    let uid = user_id(&e, "newbie").await;
    let mut c = e.st.db.acquire().await.unwrap();
    assert_eq!(passkeys::count(&mut c, &uid).await.unwrap(), 0);
    drop(c);

    let (status, _, b) = call(&e, "passkey/finish", &inv.token, body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "replay: {b}");
    let mut c = e.st.db.acquire().await.unwrap();
    assert_eq!(passkeys::count(&mut c, &uid).await.unwrap(), 0);
}

#[tokio::test]
async fn expiry_mid_acceptance_is_refused_and_revoke_cleans_up() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    let (mut key, raw_id, _) = register(&e, &inv.token).await;
    e.clock.advance(172_801);
    let (status, _, b) = call(&e, "finish", &inv.token, json!({})).await;
    assert_eq!(
        (status, b["error"].as_str()),
        (StatusCode::GONE, Some("expired"))
    );
    let uid = user_id(&e, "newbie").await;
    let (status, _, b) = passkey_signin(&e, &mut key, &raw_id, &uid).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{b}");

    let owner = users::by_username(&mut e.st.db.acquire().await.unwrap(), "owner")
        .await
        .unwrap()
        .unwrap();
    let who = login_sudo(
        &e,
        &acct::Acct {
            id: owner.id,
            name: "owner".into(),
            secret: None,
            passkey: None,
            raw_id: None,
            codes: vec![],
        },
    )
    .await;
    let (status, ..) = acct::delete(&e.app, &format!("/api/invites/{}", inv.id), &who).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, _, list) = acct::get_as(&e.app, "/api/users", &who).await;
    let names: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["username"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["owner"], "{list}");
}

#[tokio::test]
async fn credential_step_rolls_back_with_its_audit_row() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    common::block_audit(&e.st.db).await;
    let (_, _, reply) = register(&e, &inv.token).await;
    assert_eq!(reply.0, StatusCode::INTERNAL_SERVER_ERROR, "{}", reply.2);
    let uid = user_id(&e, "newbie").await;
    let mut c = e.st.db.acquire().await.unwrap();
    assert_eq!(passkeys::count(&mut c, &uid).await.unwrap(), 0);
}

#[tokio::test]
async fn finish_is_atomic_with_its_sign_in() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    register(&e, &inv.token).await;
    common::block_signin_audit(&e.st.db).await;
    let (status, headers, b) = call(&e, "finish", &inv.token, json!({})).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{b}");
    assert!(headers.get(header::SET_COOKIE).is_none());
    // The invite is not spent and no codes were issued; a retry works.
    let uid = user_id(&e, "newbie").await;
    let mut c = e.st.db.acquire().await.unwrap();
    assert_eq!(recovery::remaining(&mut c, &uid).await.unwrap(), 0);
    drop(c);
    common::unblock_audit(&e.st.db).await;
    let (status, _, b) = call(&e, "finish", &inv.token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn invite_routes_use_the_auth_rate_tier() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    for _ in 0..30 {
        assert_eq!(info(&e, &inv.token).await.0, StatusCode::OK);
    }
    let (status, ..) = info(&e, &inv.token).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn invite_routes_obey_whole_panel_allowlist() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    let mut c = e.st.db.acquire().await.unwrap();
    allowlist::add(
        &mut c,
        allowlist::parse_entry("198.51.100.1").unwrap(),
        None,
        "cli",
        1,
    )
    .await
    .unwrap();
    drop(c);
    let (status, _, b) = info(&e, &inv.token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["error"], "ip_blocked");
}

/// Under the sensitive-only scope the middleware lets every address through,
/// and the invite routes are not sensitive actions: an invitee on an unlisted
/// address still gets in.
#[tokio::test]
async fn invite_routes_and_page_stay_reachable_from_an_unlisted_ip_under_sensitive_only() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    let mut c = e.st.db.acquire().await.unwrap();
    allowlist::add(
        &mut c,
        allowlist::parse_entry("198.51.100.1").unwrap(),
        None,
        "cli",
        1,
    )
    .await
    .unwrap();
    aio_ops_auth::settings::set_allowlist_scope(
        &mut c,
        aio_ops_auth::settings::AllowlistScope::SensitiveOnly,
    )
    .await
    .unwrap();
    drop(c);
    assert_eq!(page(&e, &inv.token).await, StatusCode::OK);
    let (status, _, b) = info(&e, &inv.token).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    let (status, _, b) = claim(&e, &inv.token, "newbie").await;
    assert_eq!(status, StatusCode::CREATED, "{b}");
    let (_, _, reply) = register(&e, &inv.token).await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
    let (status, _, b) = call(&e, "finish", &inv.token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
}

/// Usernames other than the inviting owner's.
async fn invitees(e: &Env) -> Vec<String> {
    sqlx::query_scalar::<_, String>("SELECT username FROM users WHERE username != 'owner'")
        .fetch_all(&e.st.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn concurrent_http_claims_one_wins() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    let (a, b) = tokio::join!(
        claim(&e, &inv.token, "first"),
        claim(&e, &inv.token, "second")
    );
    let mut statuses = [a.0, b.0];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::CREATED, StatusCode::CONFLICT],
        "{a:?} {b:?}"
    );
    let winner = if a.0 == StatusCode::CREATED { &a } else { &b };
    assert_eq!(invitees(&e).await, [winner.2["username"].as_str().unwrap()]);
    assert_eq!(audit_count(&e, "invite.claimed").await, 1);
}

/// Runs a credential step that reads the invite as live, then waits for the
/// write lock held here. `change` runs while the step waits, inside the held
/// transaction, and commits before the step gets the lock.
async fn race_with<F>(e: &Env, uri: &'static str, token: &str, body: Value, change: F) -> Reply
where
    F: AsyncFnOnce(&mut sqlx::SqliteConnection),
{
    let mut tx = e.st.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let racer = {
        let (app, token) = (e.app.clone(), token.to_owned());
        tokio::spawn(async move {
            send(
                &app,
                with_token(
                    Method::POST,
                    &format!("/api/invite/{uri}"),
                    &token,
                    Some(&body),
                ),
            )
            .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    change(&mut tx).await;
    tx.commit().await.unwrap();
    racer.await.unwrap()
}

#[tokio::test]
async fn credential_step_after_a_finish_won_the_lock_is_refused() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    register(&e, &inv.token).await;
    let now = e.now();
    let id = inv.id.clone();
    let (status, _, b) = race_with(
        &e,
        "password",
        &inv.token,
        json!({"password": acct::PASSWORD}),
        async move |tx| {
            invites::complete(tx, &id, now).await.unwrap();
        },
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{b}");
    let uid = user_id(&e, "newbie").await;
    let mut c = e.st.db.acquire().await.unwrap();
    assert!(users::password_hash(&mut c, &uid).await.unwrap().is_none());
    assert_eq!(audit_count(&e, "password.set").await, 0);
}

#[tokio::test]
async fn credential_step_after_a_revoke_won_the_lock_is_refused() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    let (status, _, start) = call(&e, "passkey/start", &inv.token, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let ccr = serde_json::from_value(start["options"].clone()).unwrap();
    let cred = SoftPasskey::new(true)
        .do_registration(e.st.config.public_url.clone(), ccr)
        .unwrap();
    let id = inv.id.clone();
    let (status, _, b) = race_with(
        &e,
        "passkey/finish",
        &inv.token,
        json!({"challenge_id": start["challenge_id"], "credential": cred}),
        async move |tx| {
            assert!(invites::revoke(tx, &id).await.unwrap());
        },
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{b}");
    assert!(invitees(&e).await.is_empty());
    assert_eq!(audit_count(&e, "passkey.added").await, 0);
}

#[tokio::test]
async fn finish_after_a_revoke_won_the_lock_is_refused() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    register(&e, &inv.token).await;
    let id = inv.id.clone();
    let (status, _, b) = race_with(&e, "finish", &inv.token, json!({}), async move |tx| {
        assert!(invites::revoke(tx, &id).await.unwrap());
    })
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{b}");
    assert!(invitees(&e).await.is_empty());
    assert_eq!(audit_count(&e, "invite.accepted").await, 0);
}

#[tokio::test]
async fn credential_step_that_waited_past_expiry_is_410() {
    let e = acct::env().await;
    let inv = invite_as(&e, "operator").await;
    claim(&e, &inv.token, "newbie").await;
    let clock = e.clock.clone();
    let (status, _, b) = race_with(
        &e,
        "password",
        &inv.token,
        json!({"password": acct::PASSWORD}),
        async move |_| {
            clock.advance(172_801);
        },
    )
    .await;
    assert_eq!(
        (status, b["error"].as_str(), b["message"].as_str()),
        (
            StatusCode::GONE,
            Some("expired"),
            Some("This invite has expired. Ask for a new one.")
        ),
        "{b}"
    );
    assert_eq!(audit_count(&e, "password.set").await, 0);
}
