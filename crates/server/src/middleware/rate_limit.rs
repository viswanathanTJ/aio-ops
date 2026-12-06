//! In-house token-bucket rate limiting driven by the injectable [`Clock`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use aio_ops_core::Clock;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::ClientIp;
use crate::{ApiError, AppState};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LimitClass {
    /// `/api/auth/*`: 10 requests/s, burst 30.
    Auth,
    /// Everything else: 50 requests/s, burst 100.
    General,
}

impl LimitClass {
    fn per_second(self) -> i128 {
        match self {
            Self::Auth => 10,
            Self::General => 50,
        }
    }

    fn burst(self) -> i128 {
        match self {
            Self::Auth => 30,
            Self::General => 100,
        }
    }
}

/// Buckets idle for longer than this are dropped once the map is large.
const IDLE_NS: i128 = 600 * 1_000_000_000;
const PRUNE_ABOVE: usize = 10_000;
/// Tokens are counted in millionths so refills are exact integer maths.
const ONE: i128 = 1_000_000;

struct Bucket {
    micro_tokens: i128,
    last_ns: i128,
}

pub struct RateLimiter {
    clock: Arc<dyn Clock>,
    buckets: Mutex<HashMap<(IpAddr, LimitClass), Bucket>>,
}

impl RateLimiter {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one token for `ip`. On refusal returns the seconds to wait (at least 1).
    pub fn check(&self, ip: IpAddr, class: LimitClass) -> Result<(), u64> {
        let now = self.clock.now().unix_timestamp_nanos();
        let rate = class.per_second();
        let mut map = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        if map.len() > PRUNE_ABOVE {
            map.retain(|_, b| now - b.last_ns <= IDLE_NS);
        }
        let b = map.entry((ip, class)).or_insert(Bucket {
            micro_tokens: class.burst() * ONE,
            last_ns: now,
        });
        // elapsed_ns * rate/s / 1e9 tokens = elapsed_ns * rate / 1000 micro-tokens.
        let elapsed = (now - b.last_ns).max(0);
        b.micro_tokens = (b.micro_tokens + elapsed * rate / 1000).min(class.burst() * ONE);
        b.last_ns = now;
        if b.micro_tokens >= ONE {
            b.micro_tokens -= ONE;
            return Ok(());
        }
        let missing = ONE - b.micro_tokens;
        let wait_s = (missing + rate * ONE - 1) / (rate * ONE);
        Err(u64::try_from(wait_s).unwrap_or(1).max(1))
    }
}

/// Layer function: `from_fn_with_state(state, rate_limit)`, after `client_ip`.
pub async fn rate_limit(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(&ClientIp(ip)) = req.extensions().get::<ClientIp>() else {
        tracing::error!("rate_limit ran without the client_ip layer");
        return ApiError::internal().into_response();
    };
    let class = if req.uri().path().starts_with("/api/auth/") {
        LimitClass::Auth
    } else {
        LimitClass::General
    };
    match state.limiter.check(ip, class) {
        Ok(()) => next.run(req).await,
        Err(wait) => ApiError::rate_limited(wait).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use time::{Duration, OffsetDateTime};

    use super::*;

    struct Fake(Mutex<OffsetDateTime>);
    impl Clock for Fake {
        fn now(&self) -> OffsetDateTime {
            *self.0.lock().unwrap()
        }
    }

    fn fake() -> Arc<Fake> {
        Arc::new(Fake(Mutex::new(
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )))
    }

    #[test]
    fn burst_then_refill() {
        let clock = fake();
        let l = RateLimiter::new(clock.clone());
        let ip: IpAddr = "203.0.113.1".parse().unwrap();
        for _ in 0..30 {
            assert!(l.check(ip, LimitClass::Auth).is_ok());
        }
        assert_eq!(l.check(ip, LimitClass::Auth), Err(1));
        *clock.0.lock().unwrap() += Duration::milliseconds(100);
        assert!(l.check(ip, LimitClass::Auth).is_ok());
        assert!(l.check(ip, LimitClass::Auth).is_err());
        // Another address and the other class have their own buckets.
        assert!(
            l.check("203.0.113.2".parse().unwrap(), LimitClass::Auth)
                .is_ok()
        );
        assert!(l.check(ip, LimitClass::General).is_ok());
    }

    #[test]
    fn idle_buckets_are_pruned_when_the_map_is_large() {
        let clock = fake();
        let l = RateLimiter::new(clock.clone());
        for n in 0..=PRUNE_ABOVE as u32 {
            let ip = IpAddr::from(std::net::Ipv4Addr::from(n + 1));
            l.check(ip, LimitClass::General).unwrap();
        }
        assert_eq!(l.buckets.lock().unwrap().len(), PRUNE_ABOVE + 1);
        *clock.0.lock().unwrap() += Duration::seconds(601);
        l.check("203.0.113.9".parse().unwrap(), LimitClass::General)
            .unwrap();
        assert_eq!(l.buckets.lock().unwrap().len(), 1);
    }
}
