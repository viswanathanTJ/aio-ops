//! Resolves the real client address once per request.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::header::HeaderName;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::{ApiError, AppState};

/// The client address after trusted-proxy handling, stored as a request extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

const XFF: HeaderName = HeaderName::from_static("x-forwarded-for");

/// Layer function: `from_fn_with_state(state, client_ip)`. A request without
/// `ConnectInfo` means the server was not started with connect info, which is a
/// bug, so it answers 500 rather than guessing an address.
pub async fn client_ip(State(state): State<AppState>, req: Request, next: Next) -> Response {
    // The extractor also understands `MockConnectInfo`, which tests use.
    let (mut parts, body) = req.into_parts();
    let Ok(ConnectInfo(peer)) =
        ConnectInfo::<SocketAddr>::from_request_parts(&mut parts, &()).await
    else {
        tracing::error!(
            "request without connect info; serve with into_make_service_with_connect_info"
        );
        return ApiError::internal().into_response();
    };
    let xff = parts
        .headers
        .get_all(XFF)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join(",");
    let xff = (!xff.is_empty()).then_some(xff);
    let ip = aio_ops_core::client_ip(peer.ip(), xff.as_deref(), &state.config.trusted_proxies);
    let mut req = Request::from_parts(parts, body);
    req.extensions_mut().insert(ClientIp(ip));
    next.run(req).await
}
