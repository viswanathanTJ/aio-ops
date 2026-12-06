//! In-house token-bucket rate limiting driven by the injectable [`Clock`].

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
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
/// A prune sweep runs at most this often.
const PRUNE_EVERY_NS: i128 = 60 * 1_000_000_000;
/// Tokens are counted in millionths so refills are exact integer maths.
const ONE: i128 = 1_000_000;

struct Bucket {
    micro_tokens: i128,
    last_ns: i128,
}

#[derive(Default)]
struct Buckets {
    map: HashMap<(IpAddr, LimitClass), Bucket>,
    last_prune_ns: Option<i128>,
}

pub struct RateLimiter {
    clock: Arc<dyn Clock>,
    buckets: Mutex<Buckets>,
}

/// One bucket per client: IPv6 clients share a bucket per /64, because a
/// single host can use any address in its prefix.
fn bucket_ip(ip: IpAddr) -> IpAddr {
    // `::ffff:a.b.c.d` is an IPv4 client on a dual-stack socket, not a /64.
    match ip.to_canonical() {
        ip @ IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::V6(Ipv6Addr::from(o))
        }
    }
}

/// Whole seconds (at least 1) until `missing` micro-tokens refill at `rate` tokens/s.
fn retry_after_s(missing: i128, rate: i128) -> u64 {
    let per_s = rate * ONE;
    u64::try_from((missing + per_s - 1) / per_s)
        .unwrap_or(1)
        .max(1)
}

impl RateLimiter {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            buckets: Mutex::new(Buckets::default()),
        }
    }

    /// Takes one token for `ip`. On refusal returns the seconds to wait (at least 1).
    pub fn check(&self, ip: IpAddr, class: LimitClass) -> Result<(), u64> {
        let now = self.clock.now().unix_timestamp_nanos();
        let rate = class.per_second();
        let mut guard = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        let Buckets { map, last_prune_ns } = &mut *guard;
        if map.len() > PRUNE_ABOVE && last_prune_ns.is_none_or(|t| now - t >= PRUNE_EVERY_NS) {
            map.retain(|_, b| now - b.last_ns <= IDLE_NS);
            *last_prune_ns = Some(now);
        }
        let b = map.entry((bucket_ip(ip), class)).or_insert(Bucket {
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
        Err(retry_after_s(ONE - b.micro_tokens, rate))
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
        assert_eq!(l.buckets.lock().unwrap().map.len(), PRUNE_ABOVE + 1);
        *clock.0.lock().unwrap() += Duration::seconds(601);
        l.check("203.0.113.9".parse().unwrap(), LimitClass::General)
            .unwrap();
        assert_eq!(l.buckets.lock().unwrap().map.len(), 1);
    }

    #[test]
    fn prune_runs_at_most_once_per_interval() {
        let clock = fake();
        let l = RateLimiter::new(clock.clone());
        let seed = |from: u32| {
            for n in from..from + PRUNE_ABOVE as u32 + 1 {
                l.check(
                    IpAddr::from(std::net::Ipv4Addr::from(n)),
                    LimitClass::General,
                )
                .unwrap();
            }
        };
        let advance = |s: i64| *clock.0.lock().unwrap() += Duration::seconds(s);
        let len = || l.buckets.lock().unwrap().map.len();

        // First sweep (nothing is idle yet) starts the interval at t=590.
        seed(1);
        advance(590);
        l.check("203.0.113.9".parse().unwrap(), LimitClass::General)
            .unwrap();
        assert_eq!(len(), PRUNE_ABOVE + 2);
        // At t=620 the seeded entries are 620 s old (idle) but the sweep ran 30 s ago.
        advance(30);
        l.check("203.0.113.10".parse().unwrap(), LimitClass::General)
            .unwrap();
        assert_eq!(len(), PRUNE_ABOVE + 3, "swept inside the interval");
        // At t=651 the interval has passed and the idle entries go.
        advance(31);
        l.check("203.0.113.11".parse().unwrap(), LimitClass::General)
            .unwrap();
        assert_eq!(len(), 3);
    }

    #[test]
    fn mapped_ipv4_is_keyed_as_ipv4() {
        let l = RateLimiter::new(fake());
        let m1: IpAddr = "::ffff:203.0.113.1".parse().unwrap();
        let m2: IpAddr = "::ffff:203.0.113.2".parse().unwrap();
        let v4_1: IpAddr = "203.0.113.1".parse().unwrap();
        for _ in 0..30 {
            l.check(m1, LimitClass::Auth).unwrap();
        }
        assert!(l.check(m1, LimitClass::Auth).is_err());
        assert!(
            l.check(v4_1, LimitClass::Auth).is_err(),
            "same bucket as its v4 form"
        );
        assert!(
            l.check(m2, LimitClass::Auth).is_ok(),
            "a different mapped client"
        );
    }

    #[test]
    fn just_under_one_refill_is_still_refused() {
        let clock = fake();
        let l = RateLimiter::new(clock.clone());
        let ip: IpAddr = "203.0.113.1".parse().unwrap();
        for _ in 0..30 {
            l.check(ip, LimitClass::Auth).unwrap();
        }
        *clock.0.lock().unwrap() += Duration::milliseconds(99);
        assert!(l.check(ip, LimitClass::Auth).is_err());
    }

    #[test]
    fn long_idle_refills_only_up_to_the_burst() {
        let clock = fake();
        let l = RateLimiter::new(clock.clone());
        let ip: IpAddr = "203.0.113.1".parse().unwrap();
        for _ in 0..30 {
            l.check(ip, LimitClass::Auth).unwrap();
        }
        *clock.0.lock().unwrap() += Duration::hours(1);
        for i in 0..30 {
            assert!(l.check(ip, LimitClass::Auth).is_ok(), "request {i}");
        }
        assert!(l.check(ip, LimitClass::Auth).is_err());
    }

    #[test]
    fn retry_after_rounds_up_to_whole_seconds() {
        assert_eq!(retry_after_s(ONE, 10), 1);
        assert_eq!(retry_after_s(ONE / 2, 1), 1);
        assert_eq!(retry_after_s(ONE * 5 / 2, 1), 3);
        assert_eq!(retry_after_s(ONE * 4, 1), 4);
    }

    #[test]
    fn ipv6_clients_share_a_bucket_per_64() {
        let l = RateLimiter::new(fake());
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let same_64: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let other_64: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        for _ in 0..30 {
            l.check(a, LimitClass::Auth).unwrap();
        }
        assert!(l.check(same_64, LimitClass::Auth).is_err());
        assert!(l.check(other_64, LimitClass::Auth).is_ok());
    }
}
