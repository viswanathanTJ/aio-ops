//! Shared harness for the server integration tests. It is also compiled into
//! the server lib's unit tests (`signals/signin_tests.rs`), so it must build
//! under the lib crate's lints too.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use aio_ops_audit::LocalKey;
use aio_ops_core::{Clock, Config};
use aio_ops_server::{AppState, api_router, app_router, middleware};
use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::middleware::from_fn_with_state;
use http_body_util::BodyExt;
use serde_json::Value;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

/// A clock that only moves when told to.
pub struct FakeClock(Mutex<OffsetDateTime>);

impl FakeClock {
    pub fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )))
    }

    pub fn advance(&self, secs: i64) {
        let mut t = self.0.lock().unwrap();
        *t += Duration::seconds(secs);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

pub fn config(dir: &Path, public_url: &str) -> Config {
    Config {
        public_url: public_url.parse().unwrap(),
        data_dir: dir.to_owned(),
        agent_socket: dir.join("agent.sock"),
        ..Config::default()
    }
}

pub async fn state(dir: &Path, public_url: &str) -> AppState {
    state_with_clock(dir, public_url, FakeClock::new()).await
}

pub async fn state_with_clock(dir: &Path, public_url: &str, clock: Arc<FakeClock>) -> AppState {
    state_with_config(config(dir, public_url), clock).await
}

/// State for an arbitrary `cfg` (its `data_dir` holds the database and key).
pub async fn state_with_config(cfg: Config, clock: Arc<FakeClock>) -> AppState {
    let db = aio_ops_db::open(&cfg.data_dir.join("t.db")).await.unwrap();
    let key = Arc::new(LocalKey::load_or_create(&cfg.data_dir.join("local.key")).unwrap());
    AppState::new(cfg, db, key, clock).unwrap()
}

/// The API router as seen from `peer`.
pub fn app(state: AppState, peer: SocketAddr) -> Router {
    api_router(state).layer(MockConnectInfo(peer))
}

/// The API plus the embedded UI as seen from `peer`.
pub fn full_app(state: AppState, peer: SocketAddr) -> Router {
    app_router(state).layer(MockConnectInfo(peer))
}

/// Just `routes`, behind the client-IP layer, as seen from `peer`.
pub fn probe_app(state: AppState, peer: SocketAddr, routes: Router<AppState>) -> Router {
    routes
        .with_state(state.clone())
        .layer(from_fn_with_state(state, middleware::client_ip))
        .layer(MockConnectInfo(peer))
}

pub fn peer(ip: &str) -> SocketAddr {
    SocketAddr::new(ip.parse().unwrap(), 40000)
}

pub type Reply = (StatusCode, HeaderMap, Value);

pub async fn send(app: &Router, req: Request<Body>) -> Reply {
    let res = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = res.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (parts.status, parts.headers, json)
}

pub async fn get(app: &Router, uri: &str) -> Reply {
    send(app, Request::get(uri).body(Body::empty()).unwrap()).await
}

/// A request with an optional `Cookie`, an optional `X-CSRF-Token` and an
/// optional JSON body.
pub fn request(
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    json: Option<&Value>,
) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    if let Some(t) = csrf {
        b = b.header("x-csrf-token", t);
    }
    match json {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string())),
        None => b.body(Body::empty()),
    }
    .unwrap()
}

pub async fn post_json(
    app: &Router,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    json: &Value,
) -> Reply {
    send(app, request(Method::POST, uri, cookie, csrf, Some(json))).await
}

pub mod acct;

/// Makes every audit insert fail, so a handler that audits cannot commit.
pub async fn block_audit(db: &aio_ops_db::sqlx::SqlitePool) {
    aio_ops_db::sqlx::query(
        "CREATE TRIGGER block_audit BEFORE INSERT ON audit_log \
         BEGIN SELECT RAISE(ABORT, 'x'); END",
    )
    .execute(db)
    .await
    .unwrap();
}

/// Makes only the `auth.signin` audit insert fail, so a handler's transaction
/// gets as far as the session before it hits the failure. Lifted by
/// [`unblock_audit`].
pub async fn block_signin_audit(db: &aio_ops_db::sqlx::SqlitePool) {
    aio_ops_db::sqlx::query(
        "CREATE TRIGGER block_audit BEFORE INSERT ON audit_log WHEN NEW.action = 'auth.signin' \
         BEGIN SELECT RAISE(ABORT, 'x'); END",
    )
    .execute(db)
    .await
    .unwrap();
}

/// Lifts [`block_audit`].
pub async fn unblock_audit(db: &aio_ops_db::sqlx::SqlitePool) {
    aio_ops_db::sqlx::query("DROP TRIGGER block_audit")
        .execute(db)
        .await
        .unwrap();
}
