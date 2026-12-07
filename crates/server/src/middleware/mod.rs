//! Request layers: client IP resolution, rate limiting and CSRF.

mod allowlist;
mod audit_throttle;
mod client_ip;
mod csrf;
pub(crate) mod exempt;
mod rate_limit;

pub use allowlist::{BLOCKED_PAGE, EXEMPT_PREFIXES, allowlist_gate};
pub(crate) use allowlist::{audit_blocked, snapshot};
pub use audit_throttle::AuditThrottle;
pub use client_ip::{ClientIp, client_ip};
pub use csrf::csrf;
pub use rate_limit::{LimitClass, RateLimiter, rate_limit};
