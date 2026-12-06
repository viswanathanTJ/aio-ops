//! Enrolment links: the page, the API behind it and what finishing does.

mod common;

use aio_ops_auth::{allowlist, breakglass, users};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::acct::{self, Env, add, login};
use common::{Reply, get, post_json, send};
use serde_json::{Value, json};
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs_proto::{AllowCredentials, PublicKeyCredential, RequestChallengeResponse};

struct Link {
    token: String,
    user_id: String,
}

/// An owner with a passkey, codes and a session, then a break-glass reset.
async fn reset(e: &Env) -> (Link, acct::Login) {
    let a = add(e, "alice", true, false, true, true).await;
    let who = login(e, &a).await;
    let token = breakglass::reset_passkeys(&e.st.db, &a.id, "root", e.now())
        .await
        .unwrap();
    (
        Link {
            token,
            user_id: a.id,
        },
        who,
    )
}

fn with_token(method: Method, uri: &str, token: &str, json: Option<&Value>) -> Request<Body> {
    let b = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-enrol-token", token);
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
        with_token(Method::GET, "/api/enrol/info", token, None),
    )
    .await
}

async fn page(e: &Env, token: &str) -> StatusCode {
    get(&e.app, &format!("/enrol?token={token}")).await.0
}

async fn finish(e: &Env, token: &str) -> Reply {
    send(
        &e.app,
        with_token(Method::POST, "/api/enrol/finish", token, Some(&json!({}))),
    )
    .await
}

/// Registers a new software passkey through the enrolment API.
async fn enrol_passkey(e: &Env, token: &str, name: &str) -> (SoftPasskey, Value, Reply) {
    let (status, _, start) = send(
        &e.app,
        with_token(
            Method::POST,
            "/api/enrol/passkey/start",
            token,
            Some(&json!({})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let ccr = serde_json::from_value(start["options"].clone()).unwrap();
    let mut key = SoftPasskey::new(true);
    let cred = key
        .do_registration(e.st.config.public_url.clone(), ccr)
        .unwrap();
    let raw_id = serde_json::to_value(&cred.raw_id).unwrap();
    let reply = send(
        &e.app,
        with_token(
            Method::POST,
            "/api/enrol/passkey/finish",
            token,
            Some(&json!({"challenge_id": start["challenge_id"], "credential": cred, "name": name})),
        ),
    )
    .await;
    (key, raw_id, reply)
}

#[tokio::test]
async fn enrol_page_and_api_404_for_wrong_used_or_expired_token() {
    let e = acct::env().await;
    let (link, _) = reset(&e).await;

    let (status, _, body) = info(&e, &link.token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["username"], "alice");
    assert_eq!(body["passkeys"], json!([]));
    assert_eq!(page(&e, &link.token).await, StatusCode::OK);

    // Wrong, missing and malformed tokens look like an unknown route.
    for bad in ["", "nope", &"A".repeat(43)] {
        assert_eq!(info(&e, bad).await.0, StatusCode::NOT_FOUND, "{bad}");
        assert_eq!(page(&e, bad).await, StatusCode::NOT_FOUND, "{bad}");
    }
    let (status, _, body) = get(&e.app, "/api/enrol/info").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(get(&e.app, "/enrol").await.0, StatusCode::NOT_FOUND);
    for uri in ["/api/enrol/passkey/start", "/api/enrol/finish"] {
        let (status, _, _) = post_json(&e.app, uri, None, None, &json!({})).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }

    // Used.
    let mut c = e.st.db.acquire().await.unwrap();
    let (id, _) = aio_ops_auth::enrol::check(&mut c, &link.token, e.now())
        .await
        .unwrap()
        .unwrap();
    assert!(
        aio_ops_auth::enrol::complete(&mut c, &id, e.now())
            .await
            .unwrap()
    );
    drop(c);
    assert_eq!(info(&e, &link.token).await.0, StatusCode::NOT_FOUND);
    assert_eq!(page(&e, &link.token).await, StatusCode::NOT_FOUND);

    // Expired: a fresh link, then 1801 s later.
    let token = breakglass::reset_passkeys(&e.st.db, &link.user_id, "root", e.now())
        .await
        .unwrap();
    assert_eq!(page(&e, &token).await, StatusCode::OK);
    e.clock.advance(1800);
    assert_eq!(page(&e, &token).await, StatusCode::NOT_FOUND);
    assert_eq!(info(&e, &token).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn enrol_finish_needs_a_passkey() {
    let e = acct::env().await;
    let (link, _) = reset(&e).await;
    let (status, _, body) = finish(&e, &link.token).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "conflict");
    // The link is still good and nothing was issued.
    assert_eq!(page(&e, &link.token).await, StatusCode::OK);
    let mut c = e.st.db.acquire().await.unwrap();
    assert_eq!(
        aio_ops_auth::recovery::remaining(&mut c, &link.user_id)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn enrol_finish_returns_ten_codes_and_kills_link() {
    let e = acct::env().await;
    let (link, old_session) = reset(&e).await;

    // The reset already signed the old browser out.
    let (status, _, _) = acct::get_as(&e.app, "/api/me", &old_session).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (_, _, reply) = enrol_passkey(&e, &link.token, "Laptop").await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
    assert_eq!(reply.2["passkeys"][0]["name"], "Laptop");
    let (_, _, body) = info(&e, &link.token).await;
    assert_eq!(body["passkeys"].as_array().unwrap().len(), 1);

    let (status, headers, body) = finish(&e, &link.token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let codes = body["codes"].as_array().unwrap();
    assert_eq!(codes.len(), 10);
    assert!(
        headers.get(header::SET_COOKIE).is_none(),
        "finish must not sign in"
    );

    // The codes work at sign-in; the link does not work again.
    let mut c = e.st.db.acquire().await.unwrap();
    assert!(
        aio_ops_auth::recovery::consume(
            &mut c,
            &e.st.key,
            &link.user_id,
            codes[0].as_str().unwrap(),
            e.now()
        )
        .await
        .unwrap()
    );
    drop(c);
    assert_eq!(finish(&e, &link.token).await.0, StatusCode::NOT_FOUND);
    assert_eq!(info(&e, &link.token).await.0, StatusCode::NOT_FOUND);
    assert_eq!(page(&e, &link.token).await, StatusCode::NOT_FOUND);
    assert_eq!(
        enrol_passkey_status(&e, &link.token).await,
        StatusCode::NOT_FOUND
    );
    assert!(
        e.audit_actions()
            .await
            .contains(&"user.passkeys_reenrolled".to_owned())
    );
}

async fn enrol_passkey_status(e: &Env, token: &str) -> StatusCode {
    send(
        &e.app,
        with_token(
            Method::POST,
            "/api/enrol/passkey/start",
            token,
            Some(&json!({})),
        ),
    )
    .await
    .0
}

#[tokio::test]
async fn new_passkey_signs_in_after_enrol() {
    let e = acct::env().await;
    let (link, _) = reset(&e).await;
    let (mut key, raw_id, reply) = enrol_passkey(&e, &link.token, "Phone").await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
    assert_eq!(finish(&e, &link.token).await.0, StatusCode::OK);

    let (status, _, start) =
        post_json(&e.app, "/api/auth/passkey/start", None, None, &json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let mut rcr: RequestChallengeResponse =
        serde_json::from_value(start["options"].clone()).unwrap();
    rcr.public_key.allow_credentials = vec![AllowCredentials {
        type_: "public-key".to_owned(),
        id: serde_json::from_value(raw_id).unwrap(),
        transports: None,
    }];
    let mut cred: PublicKeyCredential = key
        .do_authentication(e.st.config.public_url.clone(), rcr)
        .unwrap();
    cred.response.user_handle = Some(
        users::user_handle(&link.user_id)
            .unwrap()
            .as_bytes()
            .to_vec(),
    );
    let (status, headers, body) = post_json(
        &e.app,
        "/api/auth/passkey/finish",
        None,
        None,
        &json!({"challenge_id": start["challenge_id"], "credential": cred}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(headers.get(header::SET_COOKIE).is_some());
}

#[tokio::test]
async fn enrol_bodies_are_validated_as_json() {
    let e = acct::env().await;
    let (link, _) = reset(&e).await;
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/enrol/passkey/finish")
        .header("x-enrol-token", &link.token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{\"nope\":1}"))
        .unwrap();
    let (status, _, body) = send(&e.app, req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "validation");
}

#[tokio::test]
async fn enrol_routes_follow_the_allowlist() {
    let e = acct::env().await;
    let (link, _) = reset(&e).await;
    let mut c = e.st.db.acquire().await.unwrap();
    allowlist::add(
        &mut c,
        allowlist::parse_entry("198.51.100.0/24").unwrap(),
        None,
        "root",
        e.now(),
    )
    .await
    .unwrap();
    drop(c);
    // The test client (203.0.113.5) is not on the list.
    assert_eq!(page(&e, &link.token).await, StatusCode::FORBIDDEN);
    assert_eq!(info(&e, &link.token).await.0, StatusCode::FORBIDDEN);
    assert_eq!(
        enrol_passkey_status(&e, &link.token).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(finish(&e, &link.token).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn enrol_passkey_is_audited_when_added_not_only_at_finish() {
    let e = acct::env().await;
    let (link, _old) = reset(&e).await;
    let (_, _, reply) = enrol_passkey(&e, &link.token, "Laptop").await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
    // Finish was never pressed, yet the new credential has a row.
    let (action, kind, actor, target): (String, String, Option<String>, Option<String>) =
        aio_ops_db::sqlx::query_as(
            "SELECT action, actor_kind, actor_id, target FROM audit_log \
             WHERE action = 'user.passkey_enrolled'",
        )
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    assert_eq!(action, "user.passkey_enrolled");
    // C18: anonymous, with the user as the target.
    assert_eq!((kind.as_str(), actor), ("anonymous", None));
    assert_eq!(target.as_deref(), Some(link.user_id.as_str()));
    assert!(
        !e.audit_actions()
            .await
            .contains(&"user.passkeys_reenrolled".to_owned())
    );
}

#[tokio::test]
async fn enrol_finish_audit_failure_keeps_link_usable() {
    let e = acct::env().await;
    let (link, _) = reset(&e).await;
    let (_, _, reply) = enrol_passkey(&e, &link.token, "Laptop").await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);

    common::block_audit(&e.st.db).await;
    let (status, _, body) = finish(&e, &link.token).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    common::unblock_audit(&e.st.db).await;

    assert_eq!(page(&e, &link.token).await, StatusCode::OK);
    let mut c = e.st.db.acquire().await.unwrap();
    assert_eq!(
        aio_ops_auth::recovery::remaining(&mut c, &link.user_id)
            .await
            .unwrap(),
        0
    );
    drop(c);
    assert_eq!(finish(&e, &link.token).await.0, StatusCode::OK);
}

#[tokio::test]
async fn enrol_passkey_audit_failure_stores_nothing_and_burns_the_challenge() {
    let e = acct::env().await;
    let (link, _) = reset(&e).await;
    let (status, _, start) = send(
        &e.app,
        with_token(
            Method::POST,
            "/api/enrol/passkey/start",
            &link.token,
            Some(&json!({})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let ccr = serde_json::from_value(start["options"].clone()).unwrap();
    let cred = SoftPasskey::new(true)
        .do_registration(e.st.config.public_url.clone(), ccr)
        .unwrap();
    let body = json!({"challenge_id": start["challenge_id"], "credential": cred});
    let finish_passkey = |body: Value| {
        let app = e.app.clone();
        let token = link.token.clone();
        async move {
            send(
                &app,
                with_token(
                    Method::POST,
                    "/api/enrol/passkey/finish",
                    &token,
                    Some(&body),
                ),
            )
            .await
        }
    };

    common::block_audit(&e.st.db).await;
    assert_eq!(
        finish_passkey(body.clone()).await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    common::unblock_audit(&e.st.db).await;
    assert_eq!(info(&e, &link.token).await.2["passkeys"], json!([]));
    // The challenge was consumed before the rollback and stays consumed.
    assert_eq!(finish_passkey(body).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn enrol_audit_is_anonymous_with_target() {
    let e = acct::env().await;
    let (link, _) = reset(&e).await;
    enrol_passkey(&e, &link.token, "Laptop").await;
    assert_eq!(finish(&e, &link.token).await.0, StatusCode::OK);
    for action in ["user.passkey_enrolled", "user.passkeys_reenrolled"] {
        let (kind, actor, target, summary): (String, Option<String>, Option<String>, String) =
            aio_ops_db::sqlx::query_as(
                "SELECT actor_kind, actor_id, target, summary FROM audit_log WHERE action = ?",
            )
            .bind(action)
            .fetch_one(&e.st.db)
            .await
            .unwrap();
        assert_eq!(kind, "anonymous", "{action}");
        assert_eq!(actor, None, "{action}");
        let summary: Value = serde_json::from_str(&summary).unwrap();
        assert_eq!(summary["via"], "enrolment_link", "{action}");
        assert_eq!(target.as_deref(), Some(link.user_id.as_str()), "{action}");
    }
}

#[tokio::test]
async fn concurrent_enrol_finish_one_wins() {
    let e = acct::env().await;
    let (link, _) = reset(&e).await;
    let (_, _, reply) = enrol_passkey(&e, &link.token, "Laptop").await;
    assert_eq!(reply.0, StatusCode::OK, "{}", reply.2);
    let (a, b) = tokio::join!(finish(&e, &link.token), finish(&e, &link.token));
    let ok = [&a, &b].iter().filter(|r| r.0 == StatusCode::OK).count();
    assert_eq!(ok, 1, "{a:?} {b:?}");
    let loser = if a.0 == StatusCode::OK { &b } else { &a };
    assert_eq!(loser.0, StatusCode::NOT_FOUND, "{loser:?}");
    // One finisher got one set of ten codes, and one audit row.
    let mut c = e.st.db.acquire().await.unwrap();
    assert_eq!(
        aio_ops_auth::recovery::remaining(&mut c, &link.user_id)
            .await
            .unwrap(),
        10
    );
    drop(c);
    let rows = e
        .audit_actions()
        .await
        .iter()
        .filter(|a| *a == "user.passkeys_reenrolled")
        .count();
    assert_eq!(rows, 1);
}
