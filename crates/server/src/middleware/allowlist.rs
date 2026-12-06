//! The IP allowlist, enforced on every request when its scope is the whole panel.
//!
//! The list is read from the database on each request (no cache), so a change
//! made through the CLI applies at once. Blocked requests are audited, but
//! rate-limited so a scanner cannot flood the log (F24).

use aio_ops_audit::AuditResult;
use aio_ops_auth::AuthError;
use aio_ops_auth::allowlist;
use aio_ops_auth::token::now_unix;
use axum::extract::{Request, State};
use axum::http::header::{CONTENT_TYPE, USER_AGENT};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::{ClientIp, exempt};
use crate::extract::ReqMeta;
use crate::{ApiError, AppState, audit_ctx, signals};

pub use super::exempt::core::EXEMPT_PREFIXES;

/// What a blocked browser sees. No inline script or style, so the CSP holds.
pub const BLOCKED_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>AIO Ops</title></head><body><h1>Access from this network isn't allowed.</h1></body></html>";

fn blocked_response(path: &str) -> Response {
    if path == "/api" || path.starts_with("/api/") {
        return ApiError::ip_blocked().into_response();
    }
    let mut res = (StatusCode::FORBIDDEN, BLOCKED_PAGE).into_response();
    res.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    res
}

/// Refuses requests from unlisted addresses when the scope is the whole panel.
/// Must run after [`super::client_ip`].
pub async fn allowlist_gate(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if exempt::allowlist_exempt(&req) {
        return next.run(req).await;
    }
    let Some(ClientIp(ip)) = req.extensions().get::<ClientIp>().copied() else {
        tracing::error!("request without a resolved client ip");
        return ApiError::internal().into_response();
    };
    let allowed = match snapshot(&state).await {
        Ok(snap) => allowlist::permits(&snap, ip, false),
        Err(e) => {
            // Fail closed: if the list cannot be read, nobody gets in.
            tracing::error!(error = %e, "cannot read the allowlist");
            return ApiError::internal().into_response();
        }
    };
    if allowed {
        return next.run(req).await;
    }
    signals::access_blocked(&state, ip);
    let meta = ReqMeta {
        ip,
        user_agent: req
            .headers()
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned),
    };
    audit_blocked(&state, &meta, "panel").await;
    blocked_response(req.uri().path())
}

/// The scope and list as one consistent read.
pub(crate) async fn snapshot(state: &AppState) -> Result<allowlist::Snapshot, AuthError> {
    let mut c = state.db.acquire().await?;
    allowlist::snapshot(&mut c).await
}

/// Writes an `access.blocked` row for a refused request, unless the throttle
/// says this address already has one (or the log is at its cap).
pub(crate) async fn audit_blocked(state: &AppState, meta: &ReqMeta, scope: &str) {
    let now = now_unix(&*state.clock);
    if !state.blocked_log.admit_ip(meta.ip, now) {
        return;
    }
    let entry = audit_ctx::entry(
        "access.blocked",
        None,
        meta,
        None,
        serde_json::json!({ "scope": scope }),
        AuditResult::Denied,
    );
    if let Err(e) = state.audit.append(entry).await {
        tracing::error!(error = %e, "cannot write the access.blocked audit entry");
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use aio_ops_auth::allowlist::{Entry, Snapshot, permits};
    use aio_ops_auth::settings::AllowlistScope;

    fn snap(scope: AllowlistScope, listed: &[&str]) -> Snapshot {
        Snapshot {
            scope,
            entries: listed
                .iter()
                .map(|c| Entry {
                    id: "id".to_owned(),
                    cidr: (*c).to_owned(),
                    note: None,
                    created_by: "t".to_owned(),
                    created_at: 0,
                })
                .collect(),
        }
    }

    #[test]
    fn permits_truth_table() {
        let listed: IpAddr = "203.0.113.5".parse().unwrap();
        let other: IpAddr = "198.51.100.1".parse().unwrap();
        for (scope, sensitive, ip, want) in [
            (AllowlistScope::Panel, false, listed, true),
            (AllowlistScope::Panel, false, other, false),
            (AllowlistScope::Panel, true, other, false),
            (AllowlistScope::SensitiveOnly, false, other, true),
            (AllowlistScope::SensitiveOnly, true, other, false),
            (AllowlistScope::SensitiveOnly, true, listed, true),
        ] {
            let s = snap(scope, &["203.0.113.0/24"]);
            assert_eq!(
                permits(&s, ip, sensitive),
                want,
                "{scope:?} sensitive={sensitive} {ip}"
            );
        }
        for scope in [AllowlistScope::Panel, AllowlistScope::SensitiveOnly] {
            for sensitive in [false, true] {
                assert!(permits(&snap(scope, &[]), other, sensitive), "empty list");
            }
        }
    }

    /// Every refusal reaches the observe lane's `on_access_blocked` hook,
    /// including ones the audit throttle swallows; an allowed request does not.
    #[tokio::test]
    async fn refusals_call_on_access_blocked() {
        use std::net::SocketAddr;
        use std::sync::Arc;

        use aio_ops_audit::LocalKey;
        use aio_ops_auth::allowlist::{add, parse_entry};
        use aio_ops_core::{Config, SystemClock};
        use axum::Router;
        use axum::body::Body;
        use axum::extract::connect_info::MockConnectInfo;
        use axum::http::{Request, StatusCode};
        use axum::middleware::from_fn_with_state;
        use axum::routing::get;
        use tower::ServiceExt;

        use crate::AppState;
        use crate::middleware::{allowlist_gate, client_ip};
        use crate::signals::test_hook;

        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            public_url: "https://ops.example.com".parse().unwrap(),
            data_dir: dir.path().to_owned(),
            agent_socket: dir.path().join("agent.sock"),
            ..Config::default()
        };
        let db = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
        let key = Arc::new(LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
        let state = AppState::new(config, db, key, Arc::new(SystemClock)).unwrap();
        {
            let mut c = state.db.acquire().await.unwrap();
            add(
                &mut c,
                parse_entry("203.0.113.0/24").unwrap(),
                None,
                "cli",
                1,
            )
            .await
            .unwrap();
        }
        let app = |peer: &str| {
            Router::new()
                .route("/api/health", get(|| async { "ok" }))
                .layer(from_fn_with_state(state.clone(), allowlist_gate))
                .layer(from_fn_with_state(state.clone(), client_ip))
                .with_state(state.clone())
                .layer(MockConnectInfo(SocketAddr::new(
                    peer.parse().unwrap(),
                    40000,
                )))
        };
        let send = |peer: &'static str| {
            let app = app(peer);
            async move {
                app.oneshot(Request::get("/api/health").body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status()
            }
        };

        let blocked: IpAddr = "198.51.100.77".parse().unwrap();
        let allowed: IpAddr = "203.0.113.77".parse().unwrap();
        assert_eq!(send("198.51.100.77").await, StatusCode::FORBIDDEN);
        assert_eq!(send("198.51.100.77").await, StatusCode::FORBIDDEN);
        assert_eq!(send("203.0.113.77").await, StatusCode::OK);
        assert_eq!(test_hook::blocked_count(blocked), 2, "one call per refusal");
        assert_eq!(test_hook::blocked_count(allowed), 0);
    }
}
