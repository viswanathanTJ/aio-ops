// Frozen: owned by the orchestrator (contracts §h). Lanes: do not edit.
//! The M0 exemptions. Every lane's `/hooks/*` route is covered here.

use axum::extract::Request;
use axum::http::Method;

use super::RateClass;

/// Paths that skip the allowlist: inbound webhooks come from third parties.
pub const EXEMPT_PREFIXES: &[&str] = &["/hooks/"];

pub(crate) fn allowlist_exempt(req: &Request) -> bool {
    let path = req.uri().path();
    EXEMPT_PREFIXES.iter().any(|p| path.starts_with(p))
}

pub(crate) fn csrf_exempt(_: &Request) -> bool {
    false
}

pub(crate) fn rate_class(_: &Request) -> Option<RateClass> {
    None
}

/// Static SPA files that never count against the General per-IP limiter:
/// content-hashed build chunks, the build version probe and the favicon.
/// They carry no data and a single page load fetches dozens of them, so
/// counting them let ordinary navigation exhaust the bucket (owner-approved,
/// 2026-12-11). API and auth limits are unaffected.
const STATIC_PREFIXES: &[&str] = &["/_app/immutable/"];
const STATIC_FILES: &[&str] = &["/_app/version.json", "/favicon.svg"];

pub(crate) fn rate_exempt(req: &Request) -> bool {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return false;
    }
    let path = req.uri().path();
    if path.contains("..") {
        return false;
    }
    STATIC_PREFIXES.iter().any(|p| path.starts_with(p)) || STATIC_FILES.contains(&path)
}
