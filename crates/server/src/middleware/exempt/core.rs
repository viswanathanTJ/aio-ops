// Frozen: owned by the orchestrator (contracts §h). Lanes: do not edit.
//! The M0 exemptions. Every lane's `/hooks/*` route is covered here.

use axum::extract::Request;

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
