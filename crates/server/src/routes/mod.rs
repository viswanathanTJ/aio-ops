// Frozen: owned by the orchestrator (contracts §h). Lanes: do not edit.
pub(crate) mod access;
pub(crate) mod allowlist;
pub(crate) mod audit;
pub(crate) mod auth;
pub(crate) mod backup;
pub(crate) mod deploy;
pub(crate) mod enrol;
pub(crate) mod health;
pub(crate) mod host;
pub(crate) mod invite;
pub(crate) mod me;
pub(crate) mod observe;
pub(crate) mod pages;
pub(crate) mod session;
pub(crate) mod settings;
pub(crate) mod setup;
pub(crate) mod sudo;
pub(crate) mod users;
pub(crate) mod vault;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;
use axum::routing::{any, delete, get, patch, post};

use crate::middleware::{allowlist_gate, client_ip, csrf, rate_limit};
use crate::{ApiError, AppState, security_headers};

pub(crate) use health::HealthResponse;
pub(crate) use host::HostInfoResponse;

/// The largest request body any route reads (2 MiB). Larger is 413.
pub(crate) const BODY_LIMIT: usize = 2 * 1024 * 1024;

async fn not_found() -> ApiError {
    ApiError::not_found()
}

/// All API routes under `/api` (including `/api` and `/api/` themselves) with
/// a JSON 404 for anything unknown, and no security headers. Used by
/// [`crate::app_router`], which layers the headers once over API and SPA.
pub fn api_routes(state: AppState) -> Router {
    let router = Router::new()
        .route("/api/health", get(health::health))
        .route("/api/host", get(host::host))
        .route("/api/session", get(session::session))
        .route("/api/auth/logout", post(session::logout))
        .route("/api/me", get(me::get_me))
        .route("/api/me/sessions", get(me::list_sessions))
        .route(
            "/api/me/sessions/{id}",
            axum::routing::delete(me::revoke_session),
        )
        .route("/api/me/passkeys", get(me::list_passkeys))
        .route("/api/me/passkeys/start", post(me::me_passkey_start))
        .route("/api/me/passkeys/finish", post(me::me_passkey_finish))
        .route(
            "/api/me/passkeys/{id}",
            patch(me::passkey_rename).delete(me::passkey_delete),
        )
        .route("/api/me/password", post(me::me_set_password))
        .route("/api/me/totp/start", post(me::me_totp_start))
        .route("/api/me/totp/confirm", post(me::me_totp_confirm))
        .route("/api/me/totp", axum::routing::delete(me::totp_delete))
        .route(
            "/api/me/recovery-codes/regenerate",
            post(me::regenerate_recovery),
        )
        .route(
            "/api/settings/auth",
            get(settings::get_auth).put(settings::put_auth),
        )
        .route("/api/users", get(users::list_users))
        .route(
            "/api/users/{id}",
            patch(users::patch_user).delete(users::delete_user),
        )
        .route(
            "/api/users/{id}/sessions",
            get(users::list_user_sessions).delete(users::revoke_user_sessions),
        )
        .route(
            "/api/invites",
            get(users::list_invites).post(users::create_invite),
        )
        .route("/api/invites/{id}", delete(users::revoke_invite))
        .route("/api/audit", get(audit::list_audit))
        .route("/api/audit/verify", get(audit::verify_audit))
        .route("/api/audit/export", get(audit::export_audit))
        .route("/api/enrol/info", get(enrol::enrol_info))
        .route("/api/enrol/passkey/start", post(enrol::enrol_passkey_start))
        .route(
            "/api/enrol/passkey/finish",
            post(enrol::enrol_passkey_finish),
        )
        .route("/api/enrol/finish", post(enrol::enrol_finish))
        .route("/api/invite/info", get(invite::invite_info))
        .route("/api/invite/claim", post(invite::invite_claim))
        .route(
            "/api/invite/passkey/start",
            post(invite::invite_passkey_start),
        )
        .route(
            "/api/invite/passkey/finish",
            post(invite::invite_passkey_finish),
        )
        .route("/api/invite/password", post(invite::invite_set_password))
        .route("/api/invite/totp/start", post(invite::invite_totp_start))
        .route(
            "/api/invite/totp/confirm",
            post(invite::invite_totp_confirm),
        )
        .route("/api/invite/finish", post(invite::invite_finish))
        // Lane routers (contracts §d.1), before the fallback.
        .merge(access::router())
        .merge(observe::router())
        .merge(deploy::router())
        .merge(vault::router())
        .merge(backup::router())
        .route("/api", any(not_found))
        .route("/api/", any(not_found))
        .route("/api/{*rest}", any(not_found));
    #[cfg(feature = "e2e-test-hooks")]
    let router = router.merge(crate::test_hooks::routes());
    router
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(state.clone())
        .merge(pages::page_routes(state))
}

/// The request layers shared by [`api_router`] and [`crate::app_router`],
/// outermost first: security headers, client IP, allowlist, rate limit, CSRF, then the routes.
pub(crate) fn with_layers(router: Router, state: &AppState, script_hashes: &[String]) -> Router {
    let hsts = state.config.public_url.scheme() == "https";
    router
        .layer(from_fn_with_state(state.clone(), csrf))
        .layer(from_fn_with_state(state.clone(), rate_limit))
        .layer(from_fn_with_state(state.clone(), allowlist_gate))
        .layer(from_fn_with_state(state.clone(), client_ip))
        .layer(security_headers(script_hashes, hsts))
}

/// [`api_routes`] with the security headers (no inline-script hashes).
pub fn api_router(state: AppState) -> Router {
    with_layers(api_routes(state.clone()), &state, &[])
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};
    use std::sync::Arc;

    use aio_ops_audit::LocalKey;
    use aio_ops_auth::allowlist::{add, parse_entry};
    use aio_ops_core::{Config, SystemClock};
    use axum::Router;
    use axum::body::Body;
    use axum::extract::connect_info::MockConnectInfo;
    use axum::http::header::CONTENT_TYPE;
    use axum::http::{Method, Request, StatusCode};
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    use utoipa::OpenApi;

    use super::access::{self, AccessApi};
    use crate::signals::test_hook;
    use crate::{AppState, api_router};

    /// Every operation in the access lane's OpenAPI document, with each path
    /// parameter filled in. The list follows whatever the lane documents.
    fn access_operations() -> Vec<(Method, String)> {
        let mut ops = Vec::new();
        for (path, item) in AccessApi::openapi().paths.paths {
            let uri = path
                .split('/')
                .map(|seg| if seg.starts_with('{') { "x" } else { seg })
                .collect::<Vec<_>>()
                .join("/");
            for (method, op) in [
                (Method::GET, &item.get),
                (Method::PUT, &item.put),
                (Method::POST, &item.post),
                (Method::DELETE, &item.delete),
                (Method::PATCH, &item.patch),
                (Method::OPTIONS, &item.options),
                (Method::HEAD, &item.head),
                (Method::TRACE, &item.trace),
            ] {
                if op.is_some() {
                    ops.push((method, uri.clone()));
                }
            }
        }
        assert!(!ops.is_empty(), "the access lane documents its routes");
        ops
    }

    async fn state(dir: &std::path::Path) -> AppState {
        let config = Config {
            public_url: "https://ops.example.com".parse().unwrap(),
            data_dir: dir.to_owned(),
            agent_socket: dir.join("agent.sock"),
            ..Config::default()
        };
        let db = aio_ops_db::open(&dir.join("t.db")).await.unwrap();
        let key = Arc::new(LocalKey::load_or_create(&dir.join("local.key")).unwrap());
        let state = AppState::new(config, db, key, Arc::new(SystemClock)).unwrap();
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
        drop(c);
        state
    }

    fn request(method: Method, uri: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap()
    }

    async fn send(state: &AppState, peer: IpAddr, method: Method, uri: &str) -> StatusCode {
        send_full(state, peer, method, uri).await.0
    }

    /// The status and whether the answer is the gate's own refusal (a 403
    /// with code `ip_blocked`), so a handler's unrelated 403 never counts.
    async fn send_full(
        state: &AppState,
        peer: IpAddr,
        method: Method,
        uri: &str,
    ) -> (StatusCode, bool) {
        let app = api_router(state.clone()).layer(MockConnectInfo(SocketAddr::new(peer, 40000)));
        let res = app.oneshot(request(method, uri)).await.unwrap();
        let status = res.status();
        let body = axum::body::to_bytes(res.into_body(), 64 * 1024)
            .await
            .unwrap();
        let gate = status == StatusCode::FORBIDDEN
            && serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_owned))
                .as_deref()
                == Some("ip_blocked");
        (status, gate)
    }

    /// Every operation the access lane documents is served by its own router,
    /// with no fallback behind it: no router-level 405, and no router-level
    /// 404 (which has an empty body; a handler's 404 carries a JSON body).
    #[tokio::test]
    async fn access_router_serves_every_documented_operation() {
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path()).await;
        let peer: IpAddr = "203.0.113.134".parse().unwrap();
        for (method, uri) in access_operations() {
            let app: Router = access::router()
                .with_state(state.clone())
                .layer(MockConnectInfo(SocketAddr::new(peer, 40000)));
            let res = app.oneshot(request(method.clone(), &uri)).await.unwrap();
            let status = res.status();
            let body = res.into_body().collect().await.unwrap().to_bytes();
            assert_ne!(status, StatusCode::METHOD_NOT_ALLOWED, "{method} {uri}");
            assert!(
                status != StatusCode::NOT_FOUND || !body.is_empty(),
                "{method} {uri} is not routed by the access router"
            );
        }
    }

    /// The gate guards the routes the access lane registers: every refusal
    /// observed on the full router (the gate's 403 `ip_blocked` to an unlisted
    /// address) reaches
    /// `on_access_blocked` exactly once, and an answer that is not a refusal
    /// (a route the lane exempts) signals nothing. `/hooks/` stays exempt
    /// (contracts §l A4 scaffold guard).
    #[tokio::test]
    async fn gate_signals_every_refusal_and_exempts_hooks_across_the_access_router() {
        let dir = tempfile::tempdir().unwrap();
        let state = state(dir.path()).await;
        let blocked: IpAddr = "198.51.100.133".parse().unwrap();
        let listed: IpAddr = "203.0.113.133".parse().unwrap();

        let mut refusals = 0;
        for (method, uri) in access_operations() {
            let (status, gate) = send_full(&state, blocked, method.clone(), &uri).await;
            if gate {
                refusals += 1;
            }
            assert_eq!(
                test_hook::blocked_count(blocked),
                refusals,
                "one on_access_blocked per refusal, none otherwise ({method} {uri}: {status})"
            );
        }
        assert!(refusals > 0, "the gate guards the access routes");
        for (method, uri) in access_operations() {
            send(&state, listed, method, &uri).await;
        }
        assert_eq!(
            test_hook::blocked_count(listed),
            0,
            "a listed address passes"
        );

        let hooks = send(&state, blocked, Method::POST, "/hooks/x").await;
        assert_ne!(hooks, StatusCode::FORBIDDEN, "/hooks/ is exempt");
        assert_eq!(
            test_hook::blocked_count(blocked),
            refusals,
            "an exempt request is not a refusal"
        );
    }
}
