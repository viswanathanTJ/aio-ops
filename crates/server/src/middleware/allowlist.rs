//! The IP allowlist, enforced on every request when its scope is the whole panel.
//!
//! The list is read from the database on each request (no cache), so a change
//! made through the CLI applies at once. Blocked requests are audited, but
//! rate-limited so a scanner cannot flood the log (F24).

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;

use aio_ops_audit::AuditResult;
use aio_ops_auth::allowlist;
use aio_ops_auth::settings::{self, AllowlistScope};
use aio_ops_auth::token::now_unix;
use axum::extract::{Request, State};
use axum::http::header::{CONTENT_TYPE, USER_AGENT};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::ClientIp;
use crate::extract::ReqMeta;
use crate::{ApiError, AppState, audit_ctx};

/// Paths that skip the allowlist: inbound webhooks come from third parties.
pub const EXEMPT_PREFIXES: &[&str] = &["/hooks/"];

/// What a blocked browser sees. No inline script or style, so the CSP holds.
pub const BLOCKED_PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>AIO Ops</title></head><body><h1>Access from this network isn't allowed.</h1></body></html>";

const PER_IP_S: i64 = 600;
const WINDOW_S: i64 = 60;
const MAX_PER_WINDOW: usize = 60;
const PRUNE_ABOVE: usize = 4096;

#[derive(Default)]
struct Seen {
    /// When each IP last got an `access.blocked` row.
    last_logged: HashMap<IpAddr, i64>,
    /// When the rows of the last minute were written.
    recent: VecDeque<i64>,
}

/// Decides which blocked requests get an audit row: one per IP per 600 s and
/// at most 60 per rolling minute overall.
#[derive(Default)]
pub struct BlockedLog {
    seen: Mutex<Seen>,
}

impl BlockedLog {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `true` if this blocked request from `ip` at `now` should be audited.
    pub fn admit(&self, ip: IpAddr, now: i64) -> bool {
        let ip = ip.to_canonical();
        // A poisoned lock only means another thread panicked mid-update; the
        // data is still a valid, if slightly stale, rate-limit record.
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if seen
            .last_logged
            .get(&ip)
            .is_some_and(|t| now - t < PER_IP_S)
        {
            return false;
        }
        while seen.recent.front().is_some_and(|t| now - t >= WINDOW_S) {
            seen.recent.pop_front();
        }
        if seen.recent.len() >= MAX_PER_WINDOW {
            return false;
        }
        if seen.last_logged.len() > PRUNE_ABOVE {
            seen.last_logged.retain(|_, t| now - *t < PER_IP_S);
        }
        seen.last_logged.insert(ip, now);
        seen.recent.push_back(now);
        true
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.seen.lock().unwrap().last_logged.len()
    }
}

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
    let path = req.uri().path();
    if EXEMPT_PREFIXES.iter().any(|p| path.starts_with(p)) {
        return next.run(req).await;
    }
    let Some(ClientIp(ip)) = req.extensions().get::<ClientIp>().copied() else {
        tracing::error!("request without a resolved client ip");
        return ApiError::internal().into_response();
    };
    let allowed = match check(&state, ip).await {
        Ok(a) => a,
        Err(e) => {
            // Fail closed: if the list cannot be read, nobody gets in.
            tracing::error!(error = %e, "cannot read the allowlist");
            return ApiError::internal().into_response();
        }
    };
    if allowed {
        return next.run(req).await;
    }
    let now = now_unix(&*state.clock);
    if state.blocked_log.admit(ip, now) {
        let meta = ReqMeta {
            ip,
            user_agent: req
                .headers()
                .get(USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
        };
        let entry = audit_ctx::entry(
            "access.blocked",
            None,
            &meta,
            None,
            serde_json::json!({ "scope": "panel" }),
            AuditResult::Denied,
        );
        if let Err(e) = state.audit.append(entry).await {
            tracing::error!(error = %e, "cannot write the access.blocked audit entry");
        }
    }
    blocked_response(req.uri().path())
}

/// Whether the whole-panel allowlist lets `ip` through (always, in any other scope).
async fn check(state: &AppState, ip: IpAddr) -> Result<bool, aio_ops_auth::AuthError> {
    let mut c = state.db.acquire().await?;
    if settings::allowlist_scope(&mut c).await? != AllowlistScope::Panel {
        return Ok(true);
    }
    let entries = allowlist::list(&mut c).await?;
    Ok(allowlist::allows(&entries, ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u32) -> IpAddr {
        IpAddr::from(n.to_be_bytes())
    }

    #[test]
    fn one_row_per_ip_per_ten_minutes() {
        let log = BlockedLog::new();
        assert!(log.admit(ip(1), 1000));
        assert!(!log.admit(ip(1), 1599));
        assert!(log.admit(ip(1), 1600));
    }

    #[test]
    fn mapped_and_plain_forms_share_a_slot() {
        let log = BlockedLog::new();
        assert!(log.admit("203.0.113.1".parse().unwrap(), 0));
        assert!(!log.admit("::ffff:203.0.113.1".parse().unwrap(), 1));
    }

    #[test]
    fn sixty_rows_per_rolling_minute() {
        let log = BlockedLog::new();
        for i in 0..60 {
            assert!(log.admit(ip(i), 100), "{i}");
        }
        assert!(!log.admit(ip(1000), 159));
        assert!(log.admit(ip(1000), 160));
    }

    #[test]
    fn a_capped_request_does_not_burn_the_ips_slot() {
        let log = BlockedLog::new();
        for i in 0..60 {
            log.admit(ip(i), 100);
        }
        assert!(!log.admit(ip(5000), 100));
        assert!(log.admit(ip(5000), 160));
    }

    #[test]
    fn old_entries_are_pruned_past_the_cap() {
        let log = BlockedLog::new();
        let mut now = 0;
        for i in 0..5000 {
            // Stay under the per-minute cap by spacing the inserts out.
            now += 2;
            assert!(log.admit(ip(i), now));
        }
        // Without pruning all 5000 would still be there.
        assert!(log.tracked() <= PRUNE_ABOVE + 1, "{}", log.tracked());
    }
}
