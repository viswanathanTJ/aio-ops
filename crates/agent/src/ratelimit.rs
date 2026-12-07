// Scaffold-owned and frozen (contracts §c.3). Other lanes: do not edit.
//! Token buckets keyed by op name. Each lane keeps its own buckets in its
//! `State`.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

struct Bucket {
    tokens: u32,
    /// Instant up to which refills have been accounted for.
    refilled: Instant,
}

/// A bucket per key: `burst` tokens at most, one more every `per`.
pub struct TokenBucket {
    per: Duration,
    burst: u32,
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl std::fmt::Debug for TokenBucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenBucket")
            .field("per", &self.per)
            .field("burst", &self.burst)
            .finish_non_exhaustive()
    }
}

impl TokenBucket {
    /// A limiter that refills one token every `per` up to `burst`. A new key
    /// starts full.
    #[must_use]
    pub fn new(per: Duration, burst: u32) -> Self {
        Self::with_clock(per, burst, Instant::now)
    }

    pub(crate) fn with_clock(
        per: Duration,
        burst: u32,
        clock: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        Self {
            per,
            burst,
            clock: Box::new(clock),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Take one token for `key`; false when the bucket is empty.
    pub fn try_take(&self, key: &str) -> bool {
        let now = (self.clock)();
        let mut map = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let b = map.entry(key.to_owned()).or_insert(Bucket {
            tokens: self.burst,
            refilled: now,
        });
        if b.tokens >= self.burst {
            b.tokens = self.burst;
            b.refilled = now;
        } else if !self.per.is_zero() {
            let elapsed = now.saturating_duration_since(b.refilled);
            let gained = elapsed.as_nanos() / self.per.as_nanos();
            if gained > 0 {
                let gained_u32 = u32::try_from(gained).unwrap_or(u32::MAX);
                b.tokens = b.tokens.saturating_add(gained_u32).min(self.burst);
                b.refilled = if b.tokens >= self.burst {
                    now
                } else {
                    b.refilled + self.per * gained_u32
                };
            }
        } else {
            b.tokens = self.burst;
        }
        if b.tokens == 0 {
            return false;
        }
        b.tokens -= 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn fake() -> (Arc<Mutex<Instant>>, impl Fn() -> Instant + Send + Sync) {
        let now = Arc::new(Mutex::new(Instant::now()));
        let n = now.clone();
        (now, move || *n.lock().unwrap())
    }

    #[test]
    fn burst_then_refusal_then_refill() {
        let (now, clock) = fake();
        let tb = TokenBucket::with_clock(Duration::from_secs(1), 3, clock);
        assert!(tb.try_take("a"));
        assert!(tb.try_take("a"));
        assert!(tb.try_take("a"));
        assert!(!tb.try_take("a"));
        *now.lock().unwrap() += Duration::from_millis(999);
        assert!(!tb.try_take("a"));
        *now.lock().unwrap() += Duration::from_millis(1);
        assert!(tb.try_take("a"));
        assert!(!tb.try_take("a"));
        // A long idle period refills to the burst only.
        *now.lock().unwrap() += Duration::from_secs(3600);
        for _ in 0..3 {
            assert!(tb.try_take("a"));
        }
        assert!(!tb.try_take("a"));
    }

    #[test]
    fn keys_are_independent() {
        let (_now, clock) = fake();
        let tb = TokenBucket::with_clock(Duration::from_secs(1), 1, clock);
        assert!(tb.try_take("a"));
        assert!(!tb.try_take("a"));
        assert!(tb.try_take("b"));
    }

    #[test]
    fn partial_refill_is_not_lost() {
        let (now, clock) = fake();
        let tb = TokenBucket::with_clock(Duration::from_secs(10), 2, clock);
        assert!(tb.try_take("a"));
        assert!(tb.try_take("a"));
        *now.lock().unwrap() += Duration::from_secs(6);
        assert!(!tb.try_take("a"));
        *now.lock().unwrap() += Duration::from_secs(6);
        assert!(tb.try_take("a"));
    }

    #[test]
    fn real_clock_constructor_works() {
        let tb = TokenBucket::new(Duration::from_secs(60), 1);
        assert!(tb.try_take("x"));
        assert!(!tb.try_take("x"));
    }
}
