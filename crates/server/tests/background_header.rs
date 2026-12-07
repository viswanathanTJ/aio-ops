//! `X-AIO-Background: 1` reads the session without touching `last_seen_at`,
//! on reads and on state-changing requests alike.

mod common;

use aio_ops_db::sqlx;
use aio_ops_server::extract::AuthSession;
use aio_ops_server::{AppState, middleware};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::middleware::from_fn_with_state;
use axum::routing::post;
use common::acct::{CLIENT, Env, Login, add, env, login};
use common::{peer, probe_app, send};

async fn last_seen(st: &AppState, session_id: &str) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT last_seen_at FROM sessions WHERE id = ?1")
        .bind(session_id)
        .fetch_one(&st.db)
        .await
        .unwrap()
}

fn me(cookie: &str, background: bool) -> Request<Body> {
    let mut b = Request::get("/api/me").header(header::COOKIE, cookie);
    if background {
        b = b.header("x-aio-background", "1");
    }
    b.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn background_request_does_not_touch_the_session() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login(&e, &a).await;
    let created = last_seen(&e.st, &who.session_id).await;

    // Well past the touch interval, well inside the idle limit.
    e.clock.advance(120);
    let (status, ..) = send(&e.app, me(&who.cookie, true)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        last_seen(&e.st, &who.session_id).await,
        created,
        "background read touched"
    );

    let (status, ..) = send(&e.app, me(&who.cookie, false)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        last_seen(&e.st, &who.session_id).await,
        created + 120,
        "plain read did not touch"
    );
}

#[tokio::test]
async fn other_header_values_still_touch() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login(&e, &a).await;
    let created = last_seen(&e.st, &who.session_id).await;

    e.clock.advance(120);
    let req = Request::get("/api/me")
        .header(header::COOKIE, &who.cookie)
        .header("x-aio-background", "0")
        .body(Body::empty())
        .unwrap();
    let (status, ..) = send(&e.app, req).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(last_seen(&e.st, &who.session_id).await, created + 120);
}

async fn behind_session(_: AuthSession) -> &'static str {
    "ok"
}

/// A harmless POST behind `AuthSession` and the CSRF layer. The route exists
/// only in this file (Ruling R2); production mounts none.
fn post_app(e: &Env) -> Router {
    let routes = Router::new()
        .route("/api/t/ping", post(behind_session))
        .layer(from_fn_with_state(e.st.clone(), middleware::csrf));
    probe_app(e.st.clone(), peer(CLIENT), routes)
}

fn ping(who: &Login, csrf: &str, background: bool) -> Request<Body> {
    let mut b = Request::post("/api/t/ping")
        .header(header::COOKIE, &who.cookie)
        .header("x-csrf-token", csrf);
    if background {
        b = b.header("x-aio-background", "1");
    }
    b.body(Body::empty()).unwrap()
}

#[tokio::test]
async fn background_post_does_not_touch_the_session() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login(&e, &a).await;
    let created = last_seen(&e.st, &who.session_id).await;
    let app = post_app(&e);

    e.clock.advance(120);
    // CSRF still applies to a background request, and a refusal touches nothing.
    let (status, _, body) = send(&app, ping(&who, "wrong", true)).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(last_seen(&e.st, &who.session_id).await, created);

    let (status, ..) = send(&app, ping(&who, &who.csrf, true)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        last_seen(&e.st, &who.session_id).await,
        created,
        "background post touched"
    );

    let (status, ..) = send(&app, ping(&who, &who.csrf, false)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        last_seen(&e.st, &who.session_id).await,
        created + 120,
        "plain post did not touch"
    );
}
