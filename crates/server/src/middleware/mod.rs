//! Request layers: client IP resolution and rate limiting.

mod client_ip;
mod rate_limit;

pub use client_ip::{ClientIp, client_ip};
pub use rate_limit::{LimitClass, RateLimiter, rate_limit};
