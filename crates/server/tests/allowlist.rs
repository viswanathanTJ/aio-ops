//! IP allowlist enforcement, the allowlist API and the sign-in settings API.

mod common;

use std::sync::Arc;

use aio_ops_auth::allowlist::{self, parse_entry};
use aio_ops_auth::settings::{self, AllowlistScope};
use aio_ops_db::sqlx;
use aio_ops_server::{AppState, extract::RequireSudo};
use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use axum::routing::post;
use common::acct::{Env, add, call, delete, env, get_as, login, login_sudo, post as post_as};
use common::{
    FakeClock, Reply, app, config, full_app, get, peer, probe_app, send, state_with_config,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const BLOCKED_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>AIO Ops</title></head><body><h1>Access from this network isn't allowed.</h1></body></html>";

async fn state_trusting_loopback(clock: Arc<FakeClock>) -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(dir.path(), "https://ops.example.com");
    cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    let st = state_with_config(cfg, clock).await;
    (dir, st)
}

async fn list_add(st: &AppState, cidr: &str) {
    let mut c = st.db.acquire().await.unwrap();
    allowlist::add(&mut c, parse_entry(cidr).unwrap(), None, "cli", 1)
        .await
        .unwrap();
}

async fn blocked_rows(st: &AppState) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM audit_log WHERE action = 'access.blocked'")
        .fetch_one(&st.db)
        .await
        .unwrap()
}

async fn with_xff(app: &Router, uri: &str, xff: &str) -> Reply {
    send(
        app,
        Request::get(uri)
            .header("x-forwarded-for", xff)
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn empty_allowlist_allows_all() {
    let (_d, st) = state_trusting_loopback(FakeClock::new()).await;
    let (status, ..) = get(&app(st, peer("198.51.100.9")), "/api/health").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn whole_panel_blocks_unlisted_ip() {
    let (_d, st) = state_trusting_loopback(FakeClock::new()).await;
    list_add(&st, "203.0.113.0/24").await;
    let (status, _, body) = get(&app(st.clone(), peer("198.51.100.9")), "/api/health").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "ip_blocked");

    let res = full_app(st.clone(), peer("198.51.100.9"))
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        res.headers()[header::CONTENT_TYPE],
        "text/html; charset=utf-8"
    );
    assert!(res.headers().contains_key(header::CONTENT_SECURITY_POLICY));
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(std::str::from_utf8(&bytes).unwrap(), BLOCKED_PAGE);

    let (status, ..) = get(&app(st, peer("203.0.113.9")), "/api/health").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn hooks_are_exempt() {
    let (_d, st) = state_trusting_loopback(FakeClock::new()).await;
    list_add(&st, "203.0.113.0/24").await;
    let (status, _, body) = get(&app(st.clone(), peer("198.51.100.9")), "/hooks/x").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "not_found");
    assert_eq!(blocked_rows(&st).await, 0);
}

#[tokio::test]
async fn untrusted_peer_xff_ignored() {
    let (_d, st) = state_trusting_loopback(FakeClock::new()).await;
    list_add(&st, "203.0.113.7").await;
    let a = app(st, peer("198.51.100.9"));
    let (status, ..) = with_xff(&a, "/api/health", "203.0.113.7").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ipv4_mapped_peer_matches_v4_entry() {
    let (_d, st) = state_trusting_loopback(FakeClock::new()).await;
    list_add(&st, "203.0.113.7").await;
    let (status, ..) = get(&app(st, peer("::ffff:203.0.113.7")), "/api/health").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn mapped_trusted_proxy_still_unwraps_xff() {
    let (_d, st) = state_trusting_loopback(FakeClock::new()).await;
    list_add(&st, "203.0.113.7").await;
    let a = app(st, peer("::ffff:127.0.0.1"));
    let (status, ..) = with_xff(&a, "/api/health", "203.0.113.7").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn ipv6_cidr_entry() {
    let (_d, st) = state_trusting_loopback(FakeClock::new()).await;
    list_add(&st, "2001:db8::/32").await;
    let (ok, ..) = get(&app(st.clone(), peer("2001:db8::5")), "/api/health").await;
    assert_eq!(ok, StatusCode::OK);
    let (no, ..) = get(&app(st, peer("2001:db9::1")), "/api/health").await;
    assert_eq!(no, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn blocked_audit_rate_limited() {
    let clock = FakeClock::new();
    let (_d, st) = state_trusting_loopback(clock.clone()).await;
    list_add(&st, "203.0.113.0/24").await;
    let a = app(st.clone(), peer("198.51.100.9"));
    for _ in 0..3 {
        get(&a, "/api/health").await;
    }
    assert_eq!(blocked_rows(&st).await, 1);
    clock.advance(601);
    get(&a, "/api/health").await;
    assert_eq!(blocked_rows(&st).await, 2);
}

#[tokio::test]
async fn blocked_flood_stays_ip_blocked() {
    let (_d, st) = state_trusting_loopback(FakeClock::new()).await;
    list_add(&st, "198.51.100.1").await;
    let a = app(st.clone(), peer("203.0.113.9"));
    for i in 0..101 {
        let (status, _, body) = get(&a, "/api/health").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "request {i}");
        assert_eq!(body["error"], "ip_blocked", "request {i}");
    }
    assert_eq!(blocked_rows(&st).await, 1, "the audit throttle still holds");
}

#[tokio::test]
async fn sensitive_only_rejection_is_audited_once_per_window() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login_sudo(&e, &a).await;
    list_add(&e.st, "198.51.100.0/24").await;
    {
        let mut c = e.st.db.acquire().await.unwrap();
        settings::set_allowlist_scope(&mut c, AllowlistScope::SensitiveOnly)
            .await
            .unwrap();
    }
    for _ in 0..2 {
        let (status, _, body) = post_as(&e.app, "/api/auth/sudo/start", &who, json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "ip_blocked");
    }
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT summary FROM audit_log WHERE action = 'access.blocked' ORDER BY seq",
    )
    .fetch_all(&e.st.db)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    let summary: Value = serde_json::from_str(&rows[0]).unwrap();
    assert_eq!(summary["scope"], "sensitive_only");
}

#[tokio::test]
async fn blocked_audit_global_cap() {
    let (_d, st) = state_trusting_loopback(FakeClock::new()).await;
    list_add(&st, "203.0.113.0/24").await;
    for i in 0..100 {
        let (status, ..) = get(
            &app(st.clone(), peer(&format!("198.51.100.{i}"))),
            "/api/health",
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert_eq!(blocked_rows(&st).await, 60);
}

#[tokio::test]
async fn cli_style_insert_applies_immediately() {
    let (_d, st) = state_trusting_loopback(FakeClock::new()).await;
    let a = app(st.clone(), peer("198.51.100.9"));
    assert_eq!(get(&a, "/api/health").await.0, StatusCode::OK);
    list_add(&st, "203.0.113.0/24").await;
    assert_eq!(get(&a, "/api/health").await.0, StatusCode::FORBIDDEN);
}

async fn put_json(e: &Env, uri: &str, who: &common::acct::Login, body: Value) -> Reply {
    call(&e.app, Method::PUT, uri, who, Some(body)).await
}

#[tokio::test]
async fn allowlist_change_requires_sudo() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login(&e, &a).await;
    let (status, _, body) = post_as(
        &e.app,
        "/api/allowlist",
        &who,
        json!({"cidr": "203.0.113.5"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "sudo_required");
    let (status, ..) = get_as(&e.app, "/api/allowlist", &who).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn allowlist_view_add_and_remove() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, view) = get_as(&e.app, "/api/allowlist", &who).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(view["your_ip"], "203.0.113.5");
    assert_eq!(view["your_ip_is_proxy"], false);
    assert_eq!(view["scope"], "panel");
    assert_eq!(view["entries"], json!([]));

    let (status, _, entry) = post_as(
        &e.app,
        "/api/allowlist",
        &who,
        json!({"cidr": "203.0.113.0/24", "note": "office"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{entry}");
    assert_eq!(entry["cidr"], "203.0.113.0/24");
    assert_eq!(entry["note"], "office");

    let (status, _, bad) = post_as(&e.app, "/api/allowlist", &who, json!({"cidr": "nope"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");

    let uri = format!("/api/allowlist/{}", entry["id"].as_str().unwrap());
    assert_eq!(delete(&e.app, &uri, &who).await.0, StatusCode::NO_CONTENT);
    assert_eq!(delete(&e.app, &uri, &who).await.0, StatusCode::NOT_FOUND);
    let actions = e.audit_actions().await;
    assert!(actions.contains(&"allowlist.added".to_owned()));
    assert!(actions.contains(&"allowlist.removed".to_owned()));
}

#[tokio::test]
async fn self_block_needs_confirm() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, body) = post_as(
        &e.app,
        "/api/allowlist",
        &who,
        json!({"cidr": "198.51.100.0/24"}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "self_block");
    assert_eq!(
        body["message"],
        "This change would block your current IP address (203.0.113.5). Confirm to continue."
    );
    let (_, _, view) = get_as(&e.app, "/api/allowlist", &who).await;
    assert_eq!(view["entries"], json!([]), "refused change is rolled back");

    // Confirmed, the same change goes through (and locks this client out).
    let (status, ..) = post_as(
        &e.app,
        "/api/allowlist",
        &who,
        json!({"cidr": "198.51.100.0/24", "confirm_self_block": true}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(get(&e.app, "/api/health").await.0, StatusCode::FORBIDDEN);
    let mut c = e.st.db.acquire().await.unwrap();
    allowlist::remove_cidr(&mut c, parse_entry("198.51.100.0/24").unwrap())
        .await
        .unwrap();
    drop(c);

    // Own range first, then another; removing the own range is a self-block.
    let (_, _, mine) = post_as(
        &e.app,
        "/api/allowlist",
        &who,
        json!({"cidr": "203.0.113.5"}),
    )
    .await;
    let (status, ..) = post_as(
        &e.app,
        "/api/allowlist",
        &who,
        json!({"cidr": "198.51.100.0/24"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let uri = format!("/api/allowlist/{}", mine["id"].as_str().unwrap());
    let (status, _, body) = delete(&e.app, &uri, &who).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "self_block");
    let (status, ..) = delete(&e.app, &format!("{uri}?confirm_self_block=true"), &who).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn sensitive_only_blocks_only_sudo() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login_sudo(&e, &a).await;
    list_add(&e.st, "198.51.100.0/24").await;
    {
        let mut c = e.st.db.acquire().await.unwrap();
        settings::set_allowlist_scope(&mut c, AllowlistScope::SensitiveOnly)
            .await
            .unwrap();
    }
    assert_eq!(get(&e.app, "/api/health").await.0, StatusCode::OK);
    assert_eq!(get_as(&e.app, "/api/me", &who).await.0, StatusCode::OK);

    let (status, _, body) = post_as(&e.app, "/api/auth/sudo/start", &who, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "ip_blocked");
    let (status, _, body) = post_as(
        &e.app,
        "/api/allowlist",
        &who,
        json!({"cidr": "203.0.113.5"}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "ip_blocked");

    let probe: Router = probe_app(
        e.st.clone(),
        peer("203.0.113.5"),
        Router::new().route(
            "/p",
            post(|_: RequireSudo| async { StatusCode::NO_CONTENT }),
        ),
    );
    let (status, _, body) = send(
        &probe,
        common::request(Method::POST, "/p", Some(&who.cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "ip_blocked");
    let allowed = probe_app(
        e.st.clone(),
        peer("198.51.100.9"),
        Router::new().route(
            "/p",
            post(|_: RequireSudo| async { StatusCode::NO_CONTENT }),
        ),
    );
    let (status, ..) = send(
        &allowed,
        common::request(Method::POST, "/p", Some(&who.cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

fn settings_body(passkey: bool, password_totp: bool) -> Value {
    json!({"methods": {"passkey": passkey, "password_totp": password_totp}, "allowlist_scope": "panel"})
}

#[tokio::test]
async fn settings_get_and_put_round_trip() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, body) = get_as(&e.app, "/api/settings/auth", &who).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, settings_body(true, true));
    let (status, _, body) =
        put_json(&e, "/api/settings/auth", &who, settings_body(true, false)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, settings_body(true, false));
    let (_, _, body) = get_as(&e.app, "/api/settings/auth", &who).await;
    assert_eq!(body, settings_body(true, false));
    assert!(
        e.audit_actions()
            .await
            .contains(&"settings.auth_changed".to_owned())
    );
}

#[tokio::test]
async fn settings_put_requires_sudo() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let who = login(&e, &a).await;
    let (status, _, body) =
        put_json(&e, "/api/settings/auth", &who, settings_body(true, false)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "sudo_required");
}

#[tokio::test]
async fn settings_both_off_rejected() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, true).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, body) =
        put_json(&e, "/api/settings/auth", &who, settings_body(false, false)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "validation");
}

#[tokio::test]
async fn settings_cannot_disable_passkey_when_owner_lacks_password() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, true).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, body) =
        put_json(&e, "/api/settings/auth", &who, settings_body(false, true)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        body["message"],
        "This would leave the owner alice with no way to sign in."
    );
}

#[tokio::test]
async fn settings_cannot_disable_password_when_owner_has_no_passkey() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, true).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, body) =
        put_json(&e, "/api/settings/auth", &who, settings_body(true, false)).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}

#[tokio::test]
async fn settings_guard_covers_every_owner_not_just_the_actor() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    add(&e, "bob", true, true, false, false).await;
    let who = login_sudo(&e, &a).await;
    // Alice alone could use passkeys, Bob only password plus TOTP.
    let (status, ..) = put_json(&e, "/api/settings/auth", &who, settings_body(true, false)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, ..) = put_json(&e, "/api/settings/auth", &who, settings_body(false, true)).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn recovery_codes_do_not_count_as_a_usable_method() {
    let e = env().await;
    let a = add(&e, "alice", false, false, false, true).await;
    let who = login_sudo(&e, &a).await;
    let (status, ..) = put_json(&e, "/api/settings/auth", &who, settings_body(true, false)).await;
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn duplicate_range_is_conflict_not_self_block() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login_sudo(&e, &a).await;
    let own = json!({"cidr": "203.0.113.5"});
    let (status, ..) = post_as(&e.app, "/api/allowlist", &who, own.clone()).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _, body) = post_as(&e.app, "/api/allowlist", &who, own).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "conflict", "{body}");
    assert_eq!(body["message"], "That range is already on the list.");
}

#[tokio::test]
async fn audit_failure_rolls_back_the_change() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login_sudo(&e, &a).await;
    let (status, _, body) = post_as(
        &e.app,
        "/api/allowlist",
        &who,
        json!({"cidr": "203.0.113.5"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["id"].as_str().unwrap().to_owned();

    common::block_audit(&e.st.db).await;
    let (status, _, body) = post_as(
        &e.app,
        "/api/allowlist",
        &who,
        json!({"cidr": "203.0.113.0/24"}),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let (status, _, body) = delete(&e.app, &format!("/api/allowlist/{id}"), &who).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");

    common::unblock_audit(&e.st.db).await;
    let (_, _, body) = get_as(&e.app, "/api/allowlist", &who).await;
    let cidrs: Vec<&str> = body["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["cidr"].as_str().unwrap())
        .collect();
    assert_eq!(cidrs, ["203.0.113.5/32"], "{body}");
}

#[tokio::test]
async fn settings_audit_failure_rolls_back() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, false).await;
    let who = login_sudo(&e, &a).await;
    common::block_audit(&e.st.db).await;
    let (status, _, body) =
        put_json(&e, "/api/settings/auth", &who, settings_body(true, false)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    common::unblock_audit(&e.st.db).await;
    let (_, _, body) = get_as(&e.app, "/api/settings/auth", &who).await;
    assert_eq!(body, settings_body(true, true));
}
