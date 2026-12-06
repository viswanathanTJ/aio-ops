//! CSRF check for state-changing API requests that carry a live session.

use aio_ops_auth::csrf;
use axum::extract::{Request, State};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;

use super::exempt;
use crate::extract::{is_background, live_session};
use crate::{ApiError, AppState};

const HEADER: &str = "x-csrf-token";

/// Layer function: `from_fn_with_state(state, csrf)`. Requests without a live
/// session pass through untouched; the handler's extractor answers 401, so a
/// stale cookie never turns into a confusing 403.
pub async fn csrf(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if safe || !req.uri().path().starts_with("/api/") || exempt::csrf_exempt(&req) {
        return next.run(req).await;
    }
    let jar = CookieJar::from_headers(req.headers());
    let session = match live_session(&state, &jar, !is_background(req.headers())).await {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    if let Some((_, session)) = session {
        let presented = req
            .headers()
            .get(HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if !csrf::matches(&state.key, &session.id, presented) {
            return ApiError::forbidden("CSRF token missing or wrong.").into_response();
        }
    }
    next.run(req).await
}
