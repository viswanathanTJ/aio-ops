mod common;

use aio_ops_auth::AuthError;
use aio_ops_server::{ApiError, api_router};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::response::IntoResponse;
use common::{FakeClock, app, get, peer, send, state, state_with_clock};
use http_body_util::BodyExt;
use serde_json::Value;

const HTTP: &str = "http://localhost:8484";

async fn code_of(e: ApiError) -> (StatusCode, Option<String>, Value) {
    let res = e.into_response();
    let (parts, body) = res.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let retry = parts
        .headers
        .get(header::RETRY_AFTER)
        .map(|v| v.to_str().unwrap().to_owned());
    (parts.status, retry, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn auth_errors_map_to_codes() {
    let cases: Vec<(AuthError, StatusCode, &str)> = vec![
        (
            AuthError::Mismatch,
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        ),
        (
            AuthError::Locked { until: 5 },
            StatusCode::TOO_MANY_REQUESTS,
            "locked",
        ),
        (
            AuthError::Validation("bad".into()),
            StatusCode::BAD_REQUEST,
            "validation",
        ),
        (
            AuthError::Conflict("dup".into()),
            StatusCode::CONFLICT,
            "conflict",
        ),
        (AuthError::NotFound, StatusCode::NOT_FOUND, "not_found"),
        (
            AuthError::Crypto("secret detail".into()),
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
        ),
        (
            AuthError::Webauthn("secret detail".into()),
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
        ),
        (
            AuthError::Db(aio_ops_db::sqlx::Error::RowNotFound),
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
        ),
    ];
    for (err, status, code) in cases {
        let label = err.to_string();
        let (s, _, body) = code_of(ApiError::from(err)).await;
        assert_eq!(s, status, "{label}");
        assert_eq!(body["error"], code, "{label}");
        assert!(!body["message"].as_str().unwrap().contains("secret detail"));
    }

    let (s, retry, body) = code_of(ApiError::from(AuthError::Locked { until: 0 })).await;
    assert_eq!(
        (s, body["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("locked"))
    );
    assert_eq!(retry.as_deref(), Some("900"));

    // Routes that know `now` send the remaining time, never less than a second.
    let (_, retry, _) = code_of(ApiError::from_auth(AuthError::Locked { until: 1100 }, 1000)).await;
    assert_eq!(retry.as_deref(), Some("100"));
    let (_, retry, _) = code_of(ApiError::from_auth(AuthError::Locked { until: 900 }, 1000)).await;
    assert_eq!(retry.as_deref(), Some("1"));
}

#[tokio::test]
async fn fixed_constructors_have_the_spec_codes() {
    for (e, status, code) in [
        (
            ApiError::unauthorized(),
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        ),
        (
            ApiError::mismatch(),
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        ),
        (
            ApiError::forbidden("no"),
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            ApiError::sudo_required(),
            StatusCode::FORBIDDEN,
            "sudo_required",
        ),
        (ApiError::ip_blocked(), StatusCode::FORBIDDEN, "ip_blocked"),
        (
            ApiError::rate_limited(3),
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
        ),
        (
            ApiError::internal(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
        ),
    ] {
        let (s, _, body) = code_of(e).await;
        assert_eq!((s, body["error"].as_str()), (status, Some(code)));
    }
    let (_, retry, _) = code_of(ApiError::rate_limited(3)).await;
    assert_eq!(retry.as_deref(), Some("3"));
}

#[tokio::test]
async fn missing_connect_info_is_500() {
    let dir = tempfile::tempdir().unwrap();
    let app = api_router(state(dir.path(), HTTP).await);
    let (status, _, body) = get(&app, "/api/health").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["error"], "internal");
}

#[tokio::test]
async fn auth_rate_limit_429() {
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::new();
    let st = state_with_clock(dir.path(), HTTP, clock).await;
    let a = app(st.clone(), peer("203.0.113.1"));
    let b = app(st, peer("203.0.113.2"));
    for i in 1..=30 {
        let (status, _, _) = send(
            &a,
            Request::post("/api/auth/nope").body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "request {i}");
    }
    let (status, headers, body) = send(
        &a,
        Request::post("/api/auth/nope").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "rate_limited");
    assert!(headers.contains_key(header::RETRY_AFTER));
    // The refusal still carries the security headers (outermost layer).
    assert!(headers.contains_key(header::CONTENT_SECURITY_POLICY));
    let (status, _, _) = send(
        &b,
        Request::post("/api/auth/nope").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn general_limit_is_separate_and_larger() {
    let dir = tempfile::tempdir().unwrap();
    let a = app(state(dir.path(), HTTP).await, peer("203.0.113.1"));
    for i in 1..=100 {
        assert_eq!(
            get(&a, "/api/nope").await.0,
            StatusCode::NOT_FOUND,
            "request {i}"
        );
    }
    assert_eq!(get(&a, "/api/nope").await.0, StatusCode::TOO_MANY_REQUESTS);
    // The auth bucket is untouched by general traffic.
    let (status, _, _) = send(
        &a,
        Request::post("/api/auth/nope").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// Static SPA assets skip the General limiter: a page load fetches dozens of
/// them. API routes from the same IP are still limited.
#[tokio::test]
async fn static_assets_skip_the_general_limit() {
    let dir = tempfile::tempdir().unwrap();
    let a = app(state(dir.path(), HTTP).await, peer("203.0.113.2"));
    for i in 1..=200 {
        for uri in [
            "/_app/immutable/chunks/app.js",
            "/_app/version.json",
            "/favicon.svg",
        ] {
            assert_ne!(
                get(&a, uri).await.0,
                StatusCode::TOO_MANY_REQUESTS,
                "{uri} request {i}"
            );
        }
    }
    for i in 1..=100 {
        assert_ne!(
            get(&a, "/api/nope").await.0,
            StatusCode::TOO_MANY_REQUESTS,
            "api request {i}"
        );
    }
    assert_eq!(get(&a, "/api/nope").await.0, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn client_ip_follows_trusted_proxy_xff() {
    use aio_ops_server::middleware::ClientIp;
    use axum::Json;
    use axum::extract::Extension;
    use axum::routing::get as route_get;

    async fn whoami(Extension(ClientIp(ip)): Extension<ClientIp>) -> Json<String> {
        Json(ip.to_string())
    }
    let dir = tempfile::tempdir().unwrap();
    let mut st = state(dir.path(), HTTP).await;
    let mut cfg = (*st.config).clone();
    cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    st.config = std::sync::Arc::new(cfg);
    let routes = || axum::Router::new().route("/who", route_get(whoami));
    let xff = |app: axum::Router| async move {
        let req = Request::get("/who")
            .header("x-forwarded-for", "198.51.100.9")
            .body(Body::empty())
            .unwrap();
        send(&app, req).await.2
    };
    let trusted = common::probe_app(st.clone(), peer("127.0.0.1"), routes());
    assert_eq!(xff(trusted).await, "198.51.100.9");
    let untrusted = common::probe_app(st, peer("203.0.113.7"), routes());
    assert_eq!(xff(untrusted).await, "203.0.113.7");
}

async fn state_behind_proxy(dir: &std::path::Path) -> aio_ops_server::AppState {
    let mut st = state(dir, HTTP).await;
    let mut cfg = (*st.config).clone();
    cfg.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    st.config = std::sync::Arc::new(cfg);
    st
}

#[tokio::test]
async fn multiple_xff_headers_are_joined() {
    use aio_ops_server::middleware::ClientIp;
    use axum::Json;
    use axum::extract::Extension;
    use axum::routing::get as route_get;

    async fn whoami(Extension(ClientIp(ip)): Extension<ClientIp>) -> Json<String> {
        Json(ip.to_string())
    }
    let dir = tempfile::tempdir().unwrap();
    let st = state_behind_proxy(dir.path()).await;
    let app = common::probe_app(
        st,
        peer("127.0.0.1"),
        axum::Router::new().route("/who", route_get(whoami)),
    );
    // The proxy appended a second header: the last one is the nearest hop.
    let req = Request::get("/who")
        .header("x-forwarded-for", "198.51.100.9")
        .header("x-forwarded-for", "198.51.100.77")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&app, req).await.2, "198.51.100.77");
}

#[tokio::test]
async fn limiter_keys_on_the_forwarded_client_behind_a_trusted_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(state_behind_proxy(dir.path()).await, peer("127.0.0.1"));
    let post = |client: &'static str| {
        Request::post("/api/auth/nope")
            .header("x-forwarded-for", client)
            .body(Body::empty())
            .unwrap()
    };
    for i in 1..=30 {
        let (status, _, _) = send(&app, post("198.51.100.1")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "request {i}");
    }
    let (status, _, _) = send(&app, post("198.51.100.1")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    // A different client behind the same proxy has its own bucket.
    let (status, _, _) = send(&app, post("198.51.100.2")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn oversized_body_is_413_validation() {
    let dir = tempfile::tempdir().unwrap();
    let app = app(state(dir.path(), HTTP).await, peer("203.0.113.5"));
    // Well past the 2 MiB body limit set on the API router.
    let big = serde_json::json!({ "username": "olivia", "password": "x".repeat(3 * 1024 * 1024) });
    let (status, headers, body) =
        common::post_json(&app, "/api/auth/password", None, None, &big).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body}");
    assert_eq!(headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(body["error"], "validation");
    assert_eq!(body["message"], "The request body is too large.");
    // A small body on the same route is still read (and then refused on its merits).
    let small = serde_json::json!({ "username": "olivia", "password": "x" });
    let (status, _, _) = common::post_json(&app, "/api/auth/password", None, None, &small).await;
    assert_ne!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // The limit is 2 MiB exactly: one byte over is refused, the limit itself is read.
    const LIMIT: usize = 2 * 1024 * 1024;
    let sized = |len: usize| {
        let pad = len - r#"{"username":"olivia","password":""}"#.len();
        serde_json::json!({ "username": "olivia", "password": "x".repeat(pad) })
    };
    let (status, _, _) =
        common::post_json(&app, "/api/auth/password", None, None, &sized(LIMIT + 1)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let (status, _, _) =
        common::post_json(&app, "/api/auth/password", None, None, &sized(LIMIT)).await;
    assert_ne!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[cfg(not(feature = "e2e-test-hooks"))]
#[tokio::test]
async fn test_clock_route_is_absent_without_the_feature() {
    let dir = tempfile::tempdir().unwrap();
    let app = common::full_app(state(dir.path(), HTTP).await, peer("127.0.0.1"));
    let (status, _, _) = common::post_json(
        &app,
        "/__test/clock",
        None,
        None,
        &serde_json::json!({"advance_s": 600}),
    )
    .await;
    assert!(!status.is_success(), "{status}");
}

#[cfg(feature = "e2e-test-hooks")]
#[tokio::test]
async fn test_clock_advances_and_persists() {
    use aio_ops_core::Clock as _;
    use aio_ops_server::test_hooks::OffsetClock;
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let db = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
    let key =
        Arc::new(aio_ops_audit::LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
    let clock = Arc::new(OffsetClock::load(dir.path()));
    let st =
        aio_ops_server::AppState::new(common::config(dir.path(), HTTP), db, key, clock.clone())
            .unwrap()
            .with_test_clock(clock);
    let app = app(st, peer("127.0.0.1"));
    let (status, _, before) = get(&app, "/__test/clock").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, after) = common::post_json(
        &app,
        "/__test/clock",
        None,
        None,
        &serde_json::json!({"advance_s": 600}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(after["now"].as_i64().unwrap() - before["now"].as_i64().unwrap() >= 600);
    let saved = std::fs::read_to_string(dir.path().join(".e2e-clock-offset")).unwrap();
    assert_eq!(saved.trim(), "600");
    // A restart picks the offset up again.
    let reloaded = OffsetClock::load(dir.path()).now().unix_timestamp();
    assert!(reloaded >= after["now"].as_i64().unwrap() - 5);
}
