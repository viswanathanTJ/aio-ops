//! `X-AIO-Background: 1` reads the session without touching `last_seen_at`.

mod common;

use aio_ops_db::sqlx;
use aio_ops_server::AppState;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::acct::{add, env, login};
use common::send;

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
