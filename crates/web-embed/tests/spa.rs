use aio_ops_web_embed::{
    immutable_paths, inline_script_hashes, inline_script_hashes_of, is_stub, spa_router,
};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use tower::ServiceExt;

async fn get(uri: &str) -> (StatusCode, axum::http::HeaderMap, String) {
    let res = spa_router()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let (status, headers) = (res.status(), res.headers().clone());
    let body = res.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn deep_link_returns_index() {
    let (status, headers, body) = get("/audit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
    assert!(body.contains("<title>AIO Ops"));
}

#[tokio::test]
async fn root_returns_index() {
    let (status, _, body) = get("/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("<title>AIO Ops"));
}

#[tokio::test]
async fn api_paths_are_never_the_spa() {
    for uri in ["/api", "/api/", "/api/nope"] {
        let (status, _, body) = get(uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert!(!body.contains("<title>"), "{uri}");
    }
    // A sibling prefix is an ordinary client-side route.
    assert_eq!(get("/apix").await.0, StatusCode::OK);
}

#[tokio::test]
async fn immutable_assets_cached() {
    if is_stub() {
        eprintln!("skipping immutable_assets_cached: stub UI embedded (web/build missing)");
        return;
    }
    let paths = immutable_paths();
    assert!(
        !paths.is_empty(),
        "built UI has files under _app/immutable/"
    );
    let (status, headers, _) = get(&format!("/{}", paths[0])).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers[header::CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );
}

#[tokio::test]
async fn other_files_are_not_cached() {
    if is_stub() {
        eprintln!("skipping other_files_are_not_cached: stub UI embedded (web/build missing)");
        return;
    }
    let (status, headers, _) = get("/favicon.svg").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-cache");
}

#[test]
fn script_hash_is_over_exact_text() {
    // sha256(" alert(1) ") in base64, computed independently with python3.
    let html = "<html><script src=\"/x.js\"></script><script> alert(1) </script></html>";
    assert_eq!(
        inline_script_hashes_of(html),
        vec!["'sha256-PbncaE8Y5xNlxvhAoWjU+8lt4Dz3+/OZMt+ToTPg/Rs='".to_owned()]
    );
}

#[test]
fn built_index_has_exactly_one_inline_script() {
    if is_stub() {
        eprintln!("skipping: stub UI embedded");
        return;
    }
    assert_eq!(inline_script_hashes().len(), 1);
}

#[test]
fn stub_has_no_inline_scripts() {
    if !is_stub() {
        return;
    }
    assert!(inline_script_hashes().is_empty());
}

#[tokio::test]
async fn missing_app_asset_is_404_not_index() {
    for uri in [
        "/_app/immutable/chunks/gone.js",
        "/_app/immutable/entry/app.deadbeef.js",
        "/_app/version.json.missing",
        "/_app/anything",
    ] {
        let (status, headers, body) = get(uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert!(
            !headers
                .get(header::CONTENT_TYPE)
                .is_some_and(|v| v.to_str().unwrap().starts_with("text/html")),
            "{uri}"
        );
        assert!(!body.contains("<title>"), "{uri}");
    }
}

#[tokio::test]
async fn non_get_is_405_with_allow_header() {
    let res = spa_router()
        .oneshot(Request::post("/audit").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(res.headers()[header::ALLOW], "GET, HEAD");
}

#[tokio::test]
async fn bare_app_path_is_404() {
    for uri in ["/_app", "/_app/", "/_app/nope.js"] {
        let (status, _, body) = get(uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert!(!body.contains("<title>"), "{uri}");
    }
    // A sibling prefix is an ordinary client-side route.
    assert_eq!(get("/_apps").await.0, StatusCode::OK);
}

#[tokio::test]
async fn index_response_carries_the_status() {
    for status in [StatusCode::OK, StatusCode::NOT_FOUND] {
        let res = aio_ops_web_embed::index_response(status);
        assert_eq!(res.status(), status);
        assert_eq!(res.headers()[header::CACHE_CONTROL], "no-cache");
        let body = res.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("<title>AIO Ops"));
    }
}
