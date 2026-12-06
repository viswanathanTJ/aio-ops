//! First-run setup: the token, the page, the API and finishing.

mod common;

use std::sync::Arc;

use aio_ops_auth::{recovery, setup, totp};
use aio_ops_server::AppState;
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{FakeClock, Reply, get, peer, send, state_with_clock};
use serde_json::{Value, json};
use tempfile::TempDir;
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs_proto::CreationChallengeResponse;

const URL: &str = "https://ops.example.com";
const CLIENT: &str = "203.0.113.5";
const LONG: &str = "a long enough passphrase";

struct Env {
    dir: TempDir,
    st: AppState,
    app: Router,
    clock: Arc<FakeClock>,
    token: String,
    key: SoftPasskey,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::new();
    let st = state_with_clock(dir.path(), URL, clock.clone()).await;
    let now = st.clock.now().unix_timestamp();
    let token = setup::issue_token(&st.db, now).await.unwrap();
    let app = common::app(st.clone(), peer(CLIENT));
    Env {
        dir,
        st,
        app,
        clock,
        token,
        key: SoftPasskey::new(true),
    }
}

fn req(method: Method, uri: &str, token: Option<&str>, body: Option<&Value>) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        b = b.header("x-setup-token", t);
    }
    match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string())),
        None => b.body(Body::empty()),
    }
    .unwrap()
}

async fn call(e: &Env, method: Method, uri: &str, body: Option<&Value>) -> Reply {
    send(&e.app, req(method, uri, Some(&e.token), body)).await
}

async fn post(e: &Env, uri: &str, body: Value) -> Reply {
    call(e, Method::POST, uri, Some(&body)).await
}

async fn state_of(e: &Env) -> Value {
    let (status, _, body) = call(e, Method::GET, "/api/setup/state", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn owner(e: &Env) -> Value {
    let (status, _, body) = post(
        e,
        "/api/setup/owner",
        json!({"username": "Owner", "display_name": "Ada Owner", "email": "ada@example.com"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn add_passkey(e: &mut Env) {
    let (status, _, body) = post(e, "/api/setup/passkey/start", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let options: CreationChallengeResponse =
        serde_json::from_value(body["options"].clone()).unwrap();
    let credential = e
        .key
        .do_registration(e.st.config.public_url.clone(), options)
        .unwrap();
    let (status, _, body) = post(
        e,
        "/api/setup/passkey/finish",
        json!({
            "challenge_id": body["challenge_id"],
            "credential": serde_json::to_value(&credential).unwrap(),
            "name": "Laptop",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn generate(e: &Env) -> Vec<String> {
    let (status, _, body) = post(e, "/api/setup/recovery/generate", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect()
}

async fn ack_and_kit(e: &Env) {
    for path in ["ack", "kit-downloaded"] {
        let (status, _, body) = post(e, &format!("/api/setup/recovery/{path}"), json!({})).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{path}: {body}");
    }
}

async fn skip_allowlist(e: &Env) {
    let (status, _, body) = post(e, "/api/setup/allowlist", json!({"decision": "skipped"})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Everything `finish` needs except `finish` itself.
async fn ready(e: &mut Env) -> Vec<String> {
    owner(e).await;
    add_passkey(e).await;
    let codes = generate(e).await;
    ack_and_kit(e).await;
    skip_allowlist(e).await;
    codes
}

async fn finish(e: &Env) -> Reply {
    post(e, "/api/setup/finish", json!({})).await
}

#[tokio::test]
async fn setup_page_404_without_or_wrong_token() {
    let e = env().await;
    for uri in ["/setup", "/setup?token=", "/setup?token=wrong"] {
        let (status, _, _) = get(&e.app, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
}

#[tokio::test]
async fn setup_page_200_with_token() {
    let e = env().await;
    let (status, headers, _) = get(&e.app, &format!("/setup?token={}", e.token)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
}

#[tokio::test]
async fn setup_api_404_identical_to_unknown_route() {
    let e = env().await;
    let unknown = get(&e.app, "/api/nope").await;
    for token in [None, Some("wrong")] {
        let (status, _, body) =
            send(&e.app, req(Method::GET, "/api/setup/state", token, None)).await;
        assert_eq!((status, &body), (unknown.0, &unknown.2));
    }
}

#[tokio::test]
async fn expired_token_404() {
    let e = env().await;
    e.clock.advance(1799);
    assert_eq!(state_of(&e).await["can_finish"], false);
    e.clock.advance(2);
    let (status, _, _) = call(&e, Method::GET, "/api/setup/state", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn new_token_invalidates_old() {
    let e = env().await;
    let now = e.st.clock.now().unix_timestamp();
    let newer = setup::issue_token(&e.st.db, now).await.unwrap();
    let (status, _, _) = call(&e, Method::GET, "/api/setup/state", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = send(
        &e.app,
        req(Method::GET, "/api/setup/state", Some(&newer), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn finish_rejected_until_each_condition() {
    let mut e = env().await;
    let mut seen = Vec::new();
    let mut expect_missing = async |e: &Env| {
        let (status, _, body) = finish(e).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"], "conflict");
        let msg = body["message"].as_str().unwrap().to_owned();
        assert!(!seen.contains(&msg), "{msg} repeated");
        seen.push(msg);
    };
    expect_missing(&e).await;
    owner(&e).await;
    expect_missing(&e).await;
    add_passkey(&mut e).await;
    expect_missing(&e).await;
    generate(&e).await;
    let (status, _, _) = post(&e, "/api/setup/recovery/ack", json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    expect_missing(&e).await;
    let (status, _, _) = post(&e, "/api/setup/recovery/kit-downloaded", json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    expect_missing(&e).await;
    assert_eq!(state_of(&e).await["can_finish"], false);
    skip_allowlist(&e).await;
    assert_eq!(state_of(&e).await["can_finish"], true);
    let (status, _, body) = finish(&e).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn ack_and_kit_order_is_enforced() {
    let mut e = env().await;
    owner(&e).await;
    add_passkey(&mut e).await;
    let (status, _, body) = post(&e, "/api/setup/recovery/ack", json!({})).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::CONFLICT, &json!("conflict"))
    );
    generate(&e).await;
    let (status, _, body) = post(&e, "/api/setup/recovery/kit-downloaded", json!({})).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::CONFLICT, &json!("conflict"))
    );
}

#[tokio::test]
async fn finish_with_one_passkey_signs_in() {
    let mut e = env().await;
    ready(&mut e).await;
    let (status, headers, body) = finish(&e).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["user"]["username"], "owner");
    assert_eq!(body["user"]["role"], "owner");
    assert_eq!(body["recovery_codes_left"], 10);
    let cookie = headers[header::SET_COOKIE].to_str().unwrap().to_owned();
    for part in [
        "aio_session=",
        "HttpOnly",
        "SameSite=Strict",
        "Secure",
        "Path=/",
    ] {
        assert!(cookie.contains(part), "{part} missing from {cookie}");
    }
    let pair = cookie.split(';').next().unwrap();
    let (status, _, session) = send(
        &e.app,
        common::request(Method::GET, "/api/session", Some(pair), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(session["csrf_token"], body["csrf_token"]);
    assert_eq!(session["passkey_count"], 1);

    let (status, _, _) = get(&e.app, &format!("/setup?token={}", e.token)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(&e, Method::GET, "/api/setup/state", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(
        setup::is_complete(&mut e.st.db.acquire().await.unwrap())
            .await
            .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_finish_one_wins() {
    let mut e = env().await;
    ready(&mut e).await;
    let tasks: Vec<_> = (0..2)
        .map(|_| {
            let app = e.app.clone();
            let token = e.token.clone();
            tokio::spawn(async move {
                send(
                    &app,
                    req(
                        Method::POST,
                        "/api/setup/finish",
                        Some(&token),
                        Some(&json!({})),
                    ),
                )
                .await
                .0
            })
        })
        .collect();
    let mut statuses = Vec::new();
    for t in tasks {
        statuses.push(t.await.unwrap());
    }
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::NOT_FOUND]);
}

#[tokio::test]
async fn restart_resumes_progress() {
    let mut e = env().await;
    owner(&e).await;
    add_passkey(&mut e).await;
    generate(&e).await;
    // A second state over the same database and key is a restarted server.
    let st2 = state_with_clock(e.dir.path(), URL, e.clock.clone()).await;
    let e2 = Env {
        app: common::app(st2.clone(), peer(CLIENT)),
        st: st2,
        dir: tempfile::tempdir().unwrap(),
        clock: e.clock.clone(),
        token: e.token.clone(),
        key: SoftPasskey::new(true),
    };
    let s = state_of(&e2).await;
    assert_eq!(s["owner"]["username"], "owner");
    assert_eq!(s["owner"]["display_name"], "Ada Owner");
    assert_eq!(s["owner"]["email"], "ada@example.com");
    assert_eq!(s["passkeys"].as_array().unwrap().len(), 1);
    assert_eq!(s["passkeys"][0]["name"], "Laptop");
    assert_eq!(s["recovery_generated"], true);
    assert_eq!(s["recovery_acknowledged"], false);
    assert_eq!(s["client_ip"], CLIENT);
    assert_eq!(s["client_ip_is_proxy"], false);
}

#[tokio::test]
async fn owner_can_be_edited_until_finish() {
    let e = env().await;
    let first = owner(&e).await;
    let (status, _, second) = post(
        &e,
        "/api/setup/owner",
        json!({"username": "ada", "display_name": "Ada"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["username"], "ada");
    assert_eq!(second["email"], Value::Null);
    assert_ne!(first["username"], second["username"]);
    let (status, _, body) = post(
        &e,
        "/api/setup/owner",
        json!({"username": "!", "display_name": "Ada"}),
    )
    .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("validation"))
    );
}

#[tokio::test]
async fn regenerate_after_ack_resets_ack_and_kit() {
    let mut e = env().await;
    let first = ready(&mut e).await;
    let s = state_of(&e).await;
    assert_eq!(
        (
            s["recovery_acknowledged"].clone(),
            s["kit_downloaded"].clone()
        ),
        (json!(true), json!(true))
    );

    let second = generate(&e).await;
    assert_ne!(first, second);
    let s = state_of(&e).await;
    assert_eq!(s["recovery_generated"], true);
    assert_eq!(s["recovery_acknowledged"], false);
    assert_eq!(s["kit_downloaded"], false);
    assert_eq!(s["can_finish"], false);

    let user_id = s_user_id(&e).await;
    let now = e.st.clock.now().unix_timestamp();
    let mut c = e.st.db.acquire().await.unwrap();
    assert!(
        !recovery::consume(&mut c, &e.st.key, &user_id, &first[0], now)
            .await
            .unwrap(),
        "the first set must be dead"
    );
    drop(c);

    let (status, _, _) = finish(&e).await;
    assert_eq!(status, StatusCode::CONFLICT);
    ack_and_kit(&e).await;
    let (status, _, body) = finish(&e).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["recovery_codes_left"], 10);
}

async fn s_user_id(e: &Env) -> String {
    let mut c = e.st.db.acquire().await.unwrap();
    aio_ops_auth::setup::state(&mut c)
        .await
        .unwrap()
        .owner_user_id
        .unwrap()
}

#[tokio::test]
async fn recovery_generate_returns_ten_and_stores_hashes_only() {
    let e = env().await;
    owner(&e).await;
    let codes = generate(&e).await;
    assert_eq!(codes.len(), 10);
    let hashes: Vec<Vec<u8>> =
        aio_ops_db::sqlx::query_scalar("SELECT code_hash FROM recovery_codes")
            .fetch_all(&e.st.db)
            .await
            .unwrap();
    assert_eq!(hashes.len(), 10);
    for h in hashes {
        assert_eq!(h.len(), 32);
        for c in &codes {
            assert!(!String::from_utf8_lossy(&h).contains(&c.replace('-', "")));
        }
    }
}

#[tokio::test]
async fn allow_current_uses_client_ip_not_body() {
    let e = env().await;
    let (status, _, body) = post(
        &e,
        "/api/setup/allowlist",
        json!({"decision": "allow_current", "ranges": ["198.51.100.0/24"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let entries = body["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["cidr"], format!("{CLIENT}/32"));
    assert_eq!(state_of(&e).await["allowlist_decision"], "allow_current");
}

#[tokio::test]
async fn ranges_excluding_self_need_confirm() {
    let e = env().await;
    let other = json!({"decision": "ranges", "ranges": ["198.51.100.0/24"]});
    let (status, _, body) = post(&e, "/api/setup/allowlist", other.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "self_block");
    assert_eq!(
        body["message"],
        format!(
            "These ranges don't include your current IP address ({CLIENT}). You would be locked out."
        )
    );
    assert_eq!(state_of(&e).await["allowlist_decision"], Value::Null);

    let mut confirmed = other;
    confirmed["confirm_self_block"] = json!(true);
    let (status, _, body) = post(&e, "/api/setup/allowlist", confirmed).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["entries"][0]["cidr"], "198.51.100.0/24");

    // The confirmed range shuts this client out now. An operator undoes it from
    // the CLI (modelled as a direct delete) before the wizard can go on.
    aio_ops_db::sqlx::query("DELETE FROM allowlist")
        .execute(&e.st.db)
        .await
        .unwrap();

    // Re-posting replaces the earlier setup entries; a range holding the client needs no flag.
    let (status, _, body) = post(
        &e,
        "/api/setup/allowlist",
        json!({"decision": "ranges", "ranges": ["203.0.113.0/24", "192.0.2.9"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cidrs: Vec<_> = body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["cidr"].as_str().unwrap())
        .collect();
    assert_eq!(cidrs.len(), 2);
    assert!(cidrs.contains(&"203.0.113.0/24") && cidrs.contains(&"192.0.2.9/32"));

    let (status, _, body) = post(
        &e,
        "/api/setup/allowlist",
        json!({"decision": "ranges", "ranges": ["nope"]}),
    )
    .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("validation"))
    );
    let (status, _, _) = post(&e, "/api/setup/allowlist", json!({"decision": "skipped"})).await;
    assert_eq!(status, StatusCode::OK);
    let n: i64 = aio_ops_db::sqlx::query_scalar("SELECT COUNT(*) FROM allowlist")
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn setup_totp_confirm_wrong_code_is_unauthorized() {
    let e = env().await;
    owner(&e).await;
    let (status, _, body) = post(&e, "/api/setup/totp/start", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let secret =
        totp::TotpSecret::from_bytes(data_encoding_base32(body["secret"].as_str().unwrap()));
    assert!(
        body["otpauth_uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/")
    );
    assert!(body["qr_svg"].as_str().unwrap().starts_with("<svg"));
    let now = e.st.clock.now().unix_timestamp();
    let valid: Vec<String> = [-30, 0, 30]
        .iter()
        .map(|d| totp::code_at(&secret, now + d))
        .collect();
    let wrong = ["000000", "111111"]
        .into_iter()
        .find(|c| !valid.iter().any(|v| v == c))
        .unwrap();
    let (status, _, err) = post(
        &e,
        "/api/setup/totp/confirm",
        json!({"enrolment_id": body["enrolment_id"], "code": wrong}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "unauthorized");
    assert_eq!(state_of(&e).await["totp_enabled"], false);

    let (status, _, err) = post(
        &e,
        "/api/setup/totp/confirm",
        json!({"enrolment_id": body["enrolment_id"], "code": totp::code_at(&secret, now)}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{err}");
    assert_eq!(state_of(&e).await["totp_enabled"], true);
}

#[tokio::test]
async fn setup_totp_confirm_rolls_back_when_the_audit_entry_fails() {
    let e = env().await;
    owner(&e).await;
    let (status, _, start) = post(&e, "/api/setup/totp/start", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let secret =
        totp::TotpSecret::from_bytes(data_encoding_base32(start["secret"].as_str().unwrap()));
    let now = e.st.clock.now().unix_timestamp();
    let confirm = json!({
        "enrolment_id": start["enrolment_id"],
        "code": totp::code_at(&secret, now),
    });
    common::block_audit(&e.st.db).await;
    let (status, _, body) = post(&e, "/api/setup/totp/confirm", confirm.clone()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    common::unblock_audit(&e.st.db).await;
    assert_eq!(state_of(&e).await["totp_enabled"], false);
    // The pending enrolment and its code step survived the rollback.
    let (status, _, body) = post(&e, "/api/setup/totp/confirm", confirm).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(state_of(&e).await["totp_enabled"], true);
}

/// RFC 4648 base32 without padding, as the TOTP secret is shown.
fn data_encoding_base32(s: &str) -> Vec<u8> {
    const A: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut buf, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in s.trim_end_matches('=').chars() {
        buf = (buf << 5) | u32::try_from(A.find(c).unwrap()).unwrap();
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buf >> bits) & 0xff).unwrap());
        }
    }
    out
}

#[tokio::test]
async fn password_step_sets_password() {
    let e = env().await;
    owner(&e).await;
    let (status, _, body) = post(&e, "/api/setup/password", json!({"password": "short"})).await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("validation"))
    );
    let (status, _, _) = post(
        &e,
        "/api/setup/password",
        json!({"password": "correct horse battery staple"}),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(state_of(&e).await["password_set"], true);
}

#[tokio::test]
async fn steps_need_an_owner() {
    let e = env().await;
    for path in [
        "/api/setup/passkey/start",
        "/api/setup/recovery/generate",
        "/api/setup/totp/start",
    ] {
        let (status, _, body) = post(&e, path, json!({})).await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::CONFLICT, &json!("conflict")),
            "{path}"
        );
    }
}

#[tokio::test]
async fn audit_rows_hold_no_secrets() {
    let mut e = env().await;
    let codes = ready(&mut e).await;
    let password = "correct horse battery staple";
    post(&e, "/api/setup/password", json!({"password": password})).await;
    let (_, _, t) = post(&e, "/api/setup/totp/start", json!({})).await;
    let secret = t["secret"].as_str().unwrap().to_owned();
    let (status, headers, _) = finish(&e).await;
    assert_eq!(status, StatusCode::OK);
    let cookie_token = headers[header::SET_COOKIE].to_str().unwrap().to_owned();

    let rows: Vec<(String, String, String, Option<String>)> = aio_ops_db::sqlx::query_as(
        "SELECT action, summary, actor_kind, target FROM audit_log ORDER BY seq",
    )
    .fetch_all(&e.st.db)
    .await
    .unwrap();
    let actions: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    for want in [
        "setup.owner",
        "setup.passkey",
        "setup.recovery_generated",
        "setup.recovery_acknowledged",
        "setup.kit_downloaded",
        "setup.allowlist",
        "setup.password",
        "setup.totp_started",
        "setup.completed",
    ] {
        assert!(actions.contains(&want), "{want} missing from {actions:?}");
    }
    let dump = format!("{rows:?}");
    let session = cookie_token.split(['=', ';']).nth(1).unwrap();
    for secret in codes.iter().map(String::as_str).chain([
        e.token.as_str(),
        password,
        secret.as_str(),
        session,
    ]) {
        assert!(!dump.contains(secret), "audit leaks a secret");
    }
    for code in &codes {
        assert!(!dump.contains(&code.replace('-', "")), "audit leaks a code");
    }
}

#[tokio::test]
async fn body_rejections_are_json_400_validation() {
    let e = env().await;
    let cases = [
        ("/api/setup/owner", json!({"username": "olivia"})), // missing field
        ("/api/setup/allowlist", json!({"decision": "maybe"})), // unknown enum value
    ];
    for (uri, body) in cases {
        let (status, headers, reply) = post(&e, uri, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {reply}");
        assert_eq!(headers[header::CONTENT_TYPE], "application/json", "{uri}");
        assert_eq!(reply["error"], "validation", "{uri}");
        assert!(reply["message"].is_string());
    }
    // Malformed JSON and a missing content type.
    let raw = |ct: Option<&str>, body: &'static str| {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri("/api/setup/owner")
            .header("x-setup-token", &e.token);
        if let Some(ct) = ct {
            b = b.header(header::CONTENT_TYPE, ct);
        }
        b.body(Body::from(body)).unwrap()
    };
    for req in [
        raw(Some("application/json"), "{not json"),
        raw(Some("text/plain"), "{}"),
        raw(None, "{}"),
    ] {
        let (status, _, reply) = send(&e.app, req).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(reply["error"], "validation");
    }
}

const SETUP_POSTS: [&str; 11] = [
    "/api/setup/owner",
    "/api/setup/passkey/start",
    "/api/setup/passkey/finish",
    "/api/setup/recovery/generate",
    "/api/setup/recovery/ack",
    "/api/setup/recovery/kit-downloaded",
    "/api/setup/allowlist",
    "/api/setup/password",
    "/api/setup/totp/start",
    "/api/setup/totp/confirm",
    "/api/setup/finish",
];

#[tokio::test]
async fn setup_posts_without_token_are_the_unknown_route_404() {
    let e = env().await;
    let unknown = send(
        &e.app,
        req(Method::POST, "/api/nope", None, Some(&json!({}))),
    )
    .await;
    assert_eq!(unknown.0, StatusCode::NOT_FOUND);
    for path in SETUP_POSTS {
        let (status, _, body) = send(&e.app, req(Method::POST, path, None, Some(&json!({})))).await;
        assert_eq!((status, &body), (unknown.0, &unknown.2), "{path}");
    }
}

#[tokio::test]
async fn setup_posts_after_completion_are_the_unknown_route_404() {
    let mut e = env().await;
    ready(&mut e).await;
    let (status, _, _) = finish(&e).await;
    assert_eq!(status, StatusCode::OK);
    let unknown = get(&e.app, "/api/nope").await;
    for path in SETUP_POSTS {
        let (status, _, body) = post(&e, path, json!({})).await;
        assert_eq!((status, &body), (unknown.0, &unknown.2), "{path}");
    }
}

/// The token check and `is_complete` before the write are outside the write
/// transaction. Hold setup's completion uncommitted while the request waits
/// for the write lock: when the request gets it, setup is closed and the
/// in-handler check answers 404, without touching the stored codes.
#[tokio::test]
async fn recovery_generate_after_complete_is_404() {
    let mut e = env().await;
    ready(&mut e).await;
    let codes_before =
        recovery::remaining(&mut e.st.db.acquire().await.unwrap(), &s_user_id(&e).await)
            .await
            .unwrap();
    let hashes = |e: &Env| {
        let db = e.st.db.clone();
        async move {
            aio_ops_db::sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT code_hash FROM recovery_codes ORDER BY id",
            )
            .fetch_all(&db)
            .await
            .unwrap()
        }
    };
    let stored = hashes(&e).await;
    let now = e.st.clock.now().unix_timestamp();
    let mut tx = e.st.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    assert!(setup::complete_in(&mut tx, &e.token, now).await.unwrap());
    let racer = {
        let (app, token) = (e.app.clone(), e.token.clone());
        tokio::spawn(async move {
            send(
                &app,
                req(
                    Method::POST,
                    "/api/setup/recovery/generate",
                    Some(&token),
                    Some(&json!({})),
                ),
            )
            .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    tx.commit().await.unwrap();
    let (status, _, body) = racer.await.unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"], "not_found");
    assert_eq!(hashes(&e).await, stored, "the codes must be untouched");
    let mut c = e.st.db.acquire().await.unwrap();
    assert_eq!(
        recovery::remaining(&mut c, &s_user_id(&e).await)
            .await
            .unwrap(),
        codes_before
    );
    let rows: i64 = aio_ops_db::sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'setup.recovery_generated'",
    )
    .fetch_one(&mut *c)
    .await
    .unwrap();
    assert_eq!(rows, 1, "only the generation before completion is audited");
}

#[tokio::test]
async fn setup_refuses_reserved_usernames() {
    let e = env().await;
    for name in ["system", "cli", "anonymous", "SYSTEM"] {
        let (status, _, body) = post(
            &e,
            "/api/setup/owner",
            json!({"username": name, "display_name": "Ada Owner"}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert_eq!(body["error"], "validation", "{name}");
    }
    assert_eq!(state_of(&e).await["owner"], Value::Null);
}

#[tokio::test]
async fn setup_steps_roll_back_when_the_audit_entry_fails() {
    let mut e = env().await;
    common::block_audit(&e.st.db).await;
    let (status, ..) = post(
        &e,
        "/api/setup/owner",
        json!({"username": "Owner", "display_name": "Ada Owner"}),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    common::unblock_audit(&e.st.db).await;
    assert_eq!(state_of(&e).await["owner"], Value::Null);

    ready(&mut e).await;
    common::block_audit(&e.st.db).await;
    let (status, ..) = post(&e, "/api/setup/password", json!({"password": LONG})).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let (status, ..) = post(&e, "/api/setup/recovery/generate", json!({})).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let (status, ..) = post(
        &e,
        "/api/setup/allowlist",
        json!({"decision": "allow_current"}),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let (status, ..) = finish(&e).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    common::unblock_audit(&e.st.db).await;

    let s = state_of(&e).await;
    assert_eq!(s["password_set"], false);
    assert_eq!(s["recovery_acknowledged"], true, "generate rolled back");
    assert_eq!(s["allowlist_decision"], "skipped");
    // Setup is still open: finishing now works.
    assert_eq!(finish(&e).await.0, StatusCode::OK);
}

#[tokio::test]
async fn setup_passkey_audit_failure_stores_nothing_and_burns_the_challenge() {
    let mut e = env().await;
    owner(&e).await;
    let (_, _, start) = post(&e, "/api/setup/passkey/start", json!({})).await;
    let options: CreationChallengeResponse =
        serde_json::from_value(start["options"].clone()).unwrap();
    let cred = e
        .key
        .do_registration(e.st.config.public_url.clone(), options)
        .unwrap();
    let body = json!({"challenge_id": start["challenge_id"], "credential": cred});
    common::block_audit(&e.st.db).await;
    let (status, ..) = post(&e, "/api/setup/passkey/finish", body.clone()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    common::unblock_audit(&e.st.db).await;
    assert_eq!(state_of(&e).await["passkeys"], json!([]));
    let (status, ..) = post(&e, "/api/setup/passkey/finish", body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn finish_failing_at_the_sign_in_keeps_setup_open() {
    let mut e = env().await;
    ready(&mut e).await;
    // `setup.completed` is written first; the failing sign-in row must take
    // the closed setup and the session back with it.
    common::block_signin_audit(&e.st.db).await;
    let (status, headers, _) = finish(&e).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!headers.contains_key(header::SET_COOKIE));
    common::unblock_audit(&e.st.db).await;
    assert!(
        !setup::is_complete(&mut e.st.db.acquire().await.unwrap())
            .await
            .unwrap()
    );
    let live: i64 = aio_ops_db::sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    assert_eq!(live, 0);
    assert_eq!(finish(&e).await.0, StatusCode::OK);
}
