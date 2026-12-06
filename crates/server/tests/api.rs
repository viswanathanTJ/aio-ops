use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aio_ops_agent::{AgentConfig, bind, serve};
use aio_ops_audit::{Audit, LocalKey};
use aio_ops_core::{Config, SystemClock};
use aio_ops_proto::{AgentError, Op, OpResult, Outcome, Response, encode_frame};
use aio_ops_server::{
    AgentCallError, AgentClient, AgentStatus, AppState, api_router, app_router, openapi_json,
};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tower::ServiceExt;

async fn state(dir: &Path, public_url: &str) -> AppState {
    let config = Config {
        public_url: public_url.parse().unwrap(),
        data_dir: dir.to_owned(),
        agent_socket: dir.join("agent.sock"),
        ..Config::default()
    };
    let db = aio_ops_db::open(&dir.join("t.db")).await.unwrap();
    let key = Arc::new(LocalKey::load_or_create(&dir.join("local.key")).unwrap());
    let clock = Arc::new(SystemClock);
    AppState {
        audit: Arc::new(Audit::new(db.clone(), key, clock.clone())),
        agent: Arc::new(AgentClient::new(config.agent_socket.clone())),
        config: Arc::new(config),
        db,
        clock,
    }
}

/// Start an agent on the state's socket; dropping the sender stops it.
fn start_agent(dir: &Path) -> oneshot::Sender<()> {
    let cfg = AgentConfig {
        socket: dir.join("agent.sock"),
        allowed_uid: std::fs::metadata(dir).unwrap().uid(),
        socket_gid: None,
    };
    let listener = bind(&cfg).unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve(listener, cfg, async {
            let _ = rx.await;
        })
        .await;
    });
    tx
}

async fn get(app: &axum::Router, uri: &str) -> (StatusCode, axum::http::HeaderMap, Value) {
    let res = app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let (parts, body) = res.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (parts.status, parts.headers, json)
}

const HTTP: &str = "http://localhost:8484";

#[tokio::test]
async fn health_reports_agent_down_without_socket() {
    let dir = tempfile::tempdir().unwrap();
    let app = api_router(state(dir.path(), HTTP).await);
    let (status, _, body) = get(&app, "/api/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["agent"], "down");
    assert!(!body["version"].as_str().unwrap().is_empty());
}

#[tokio::test]
async fn health_flips_to_up_when_agent_starts_later() {
    let dir = tempfile::tempdir().unwrap();
    let app = api_router(state(dir.path(), HTTP).await);
    assert_eq!(get(&app, "/api/health").await.2["agent"], "down");
    // Let the first keepalive ping fail, so only a later ping can flip it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(get(&app, "/api/health").await.2["agent"], "down");

    let _agent = start_agent(dir.path());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        if get(&app, "/api/health").await.2["agent"] == "up" {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "agent never reported up"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn host_returns_hostinfo_when_agent_up() {
    let dir = tempfile::tempdir().unwrap();
    let _agent = start_agent(dir.path());
    let app = api_router(state(dir.path(), HTTP).await);
    let (status, _, body) = get(&app, "/api/host").await;
    assert_eq!(status, StatusCode::OK);
    for k in ["hostname", "os", "kernel", "arch"] {
        assert!(body[k].is_string(), "{k} missing in {body}");
    }
    assert!(body["uptime_s"].is_u64());
    // The same long-lived connection serves a second call and marks it up.
    assert_eq!(get(&app, "/api/host").await.0, StatusCode::OK);
    assert_eq!(get(&app, "/api/health").await.2["agent"], "up");
}

#[tokio::test]
async fn host_503_when_down() {
    let dir = tempfile::tempdir().unwrap();
    let app = api_router(state(dir.path(), HTTP).await);
    let (status, _, body) = get(&app, "/api/host").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"], "agent_unavailable");
    assert!(body["message"].is_string());
}

#[tokio::test]
async fn agent_client_connects_lazily_after_a_failure() {
    let dir = tempfile::tempdir().unwrap();
    let s = state(dir.path(), HTTP).await;
    assert!(s.agent.call(Op::Ping).await.is_err());
    assert_eq!(s.agent.status(), AgentStatus::Down);
    let _agent = start_agent(dir.path());
    assert_eq!(s.agent.call(Op::Ping).await.unwrap(), OpResult::Pong);
    assert_eq!(s.agent.status(), AgentStatus::Up);
}

#[tokio::test]
async fn agent_client_reports_version_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        loop {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut header = [0u8; 4];
            c.read_exact(&mut header).await.unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(header) as usize];
            c.read_exact(&mut body).await.unwrap();
            let r = Response {
                id: 0,
                outcome: Outcome::Err(AgentError::VersionMismatch),
            };
            c.write_all(&encode_frame(&r)).await.unwrap();
        }
    });
    let s = state(dir.path(), HTTP).await;
    let err = s.agent.call(Op::Ping).await.unwrap_err();
    assert!(matches!(err, AgentCallError::VersionMismatch));
    assert_eq!(s.agent.status(), AgentStatus::Mismatch);
    let app = api_router(s);
    assert_eq!(get(&app, "/api/health").await.2["agent"], "mismatch");
}

#[tokio::test]
async fn api_unknown_is_json_404() {
    let dir = tempfile::tempdir().unwrap();
    let app = api_router(state(dir.path(), HTTP).await);
    let (status, headers, body) = get(&app, "/api/nope").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(body["error"], "not_found");
}

#[tokio::test]
async fn security_headers_present() {
    let dir = tempfile::tempdir().unwrap();
    let app = api_router(state(dir.path(), HTTP).await);
    for uri in ["/api/health", "/api/nope"] {
        let (_, h, _) = get(&app, uri).await;
        let csp = h[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("frame-ancestors 'none'"));
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(h[header::REFERRER_POLICY], "same-origin");
        assert_eq!(h["cross-origin-opener-policy"], "same-origin");
        assert!(h.get(header::STRICT_TRANSPORT_SECURITY).is_none());
    }

    let dir = tempfile::tempdir().unwrap();
    let app = api_router(state(dir.path(), "https://ops.example.com").await);
    let (_, h, _) = get(&app, "/api/health").await;
    assert_eq!(h[header::STRICT_TRANSPORT_SECURITY], "max-age=31536000");
}

#[test]
fn csp_includes_script_hashes() {
    let csp = aio_ops_server::csp(&["'sha256-abc='".to_owned()]);
    assert!(csp.starts_with("default-src 'self'; script-src 'self' 'sha256-abc=';"));
    assert!(aio_ops_server::csp(&[]).contains("script-src 'self'; style-src 'self'"));
}

#[test]
fn openapi_lists_routes() {
    let json = openapi_json();
    assert!(json.contains("/api/health"));
    assert!(json.contains("/api/host"));
    let v: Value = serde_json::from_str(&json).unwrap();
    assert!(v["components"]["schemas"]["HealthResponse"].is_object());
    assert!(v["components"]["schemas"]["HostInfoResponse"].is_object());
    assert!(v["components"]["schemas"]["ErrorBody"].is_object());
}

#[tokio::test]
async fn full_router_api_paths_are_json_404_never_spa() {
    let dir = tempfile::tempdir().unwrap();
    let app = app_router(state(dir.path(), HTTP).await);
    for uri in ["/api", "/api/", "/api/nope", "/api/nope/deeper"] {
        let (status, headers, body) = get(&app, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
        assert_eq!(headers[header::CONTENT_TYPE], "application/json", "{uri}");
        assert_eq!(body["error"], "not_found", "{uri}");
    }
}

#[tokio::test]
async fn full_router_serves_spa_and_api_with_headers_once() {
    let dir = tempfile::tempdir().unwrap();
    let app = app_router(state(dir.path(), "https://ops.example.com").await);
    let (status, h, _) = get(&app, "/audit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        h[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    let (_, api, _) = get(&app, "/api/health").await;
    for headers in [&h, &api] {
        assert_eq!(
            headers
                .get_all(header::CONTENT_SECURITY_POLICY)
                .iter()
                .count(),
            1
        );
        assert_eq!(
            headers[header::STRICT_TRANSPORT_SECURITY],
            "max-age=31536000"
        );
    }
    for hash in aio_ops_web_embed::inline_script_hashes() {
        assert!(
            h[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains(&hash)
        );
    }
}

/// An agent on its own runtime, like a separate process: `kill` stops it
/// gracefully, waits until the serve task has returned (listener closed,
/// socket file removed) and then drops the runtime, which closes every
/// open connection. No sleeps: it returns only once the old agent is gone.
struct ProcessLikeAgent {
    rt: Option<tokio::runtime::Runtime>,
    stop: Option<oneshot::Sender<()>>,
    done: Option<std::sync::mpsc::Receiver<()>>,
}

impl ProcessLikeAgent {
    fn start(dir: &Path) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let cfg = AgentConfig {
            socket: dir.join("agent.sock"),
            allowed_uid: std::fs::metadata(dir).unwrap().uid(),
            socket_gid: None,
        };
        // `block_on` is not allowed inside the test's runtime; spawn and wait
        // on std channels instead.
        let (bound_tx, bound_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        rt.spawn(async move {
            let listener = bind(&cfg).unwrap();
            bound_tx.send(()).unwrap();
            let _ = serve(listener, cfg, async {
                let _ = stop_rx.await;
            })
            .await;
            done_tx.send(()).unwrap();
        });
        bound_rx.recv().unwrap();
        Self {
            rt: Some(rt),
            stop: Some(stop_tx),
            done: Some(done_rx),
        }
    }

    fn kill(mut self) {
        self.stop_now();
    }

    fn stop_now(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(done) = self.done.take() {
            done.recv_timeout(Duration::from_secs(10))
                .expect("agent serve task did not finish");
        }
        // Dropping a runtime inside an async context panics, so do it on a
        // plain thread and join it. This cancels the connection tasks, which
        // closes their streams before `kill` returns.
        if let Some(rt) = self.rt.take() {
            std::thread::spawn(move || rt.shutdown_timeout(Duration::from_secs(10)))
                .join()
                .unwrap();
        }
    }
}

impl Drop for ProcessLikeAgent {
    fn drop(&mut self) {
        self.stop_now();
    }
}

#[tokio::test]
async fn agent_restart_is_invisible_to_the_next_call() {
    let dir = tempfile::tempdir().unwrap();
    let s = state(dir.path(), HTTP).await;
    let first = ProcessLikeAgent::start(dir.path());
    assert_eq!(s.agent.call(Op::Ping).await.unwrap(), OpResult::Pong);
    first.kill();
    let _second = ProcessLikeAgent::start(dir.path());
    // The cached stream is dead; the call must reconnect and succeed.
    assert_eq!(s.agent.call(Op::Ping).await.unwrap(), OpResult::Pong);
    assert_eq!(s.agent.status(), AgentStatus::Up);
}
