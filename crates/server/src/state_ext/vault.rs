// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The vault lane's state extension (contracts §d.3): builds the real
//! [`VaultStore`] and registers it as the hub's secret store.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use aio_ops_core::Clock;
use aio_ops_hub::Hub;
use aio_ops_secrets::SecretStore;
use aio_ops_vault::import::Pending;
use aio_ops_vault::store::VaultStore;

use crate::state::CoreDeps;

/// The lane's concrete handles, built by [`install`] and handed to [`VaultExt::new`].
pub struct Installed {
    pub store: Arc<VaultStore>,
}

/// Builds the [`VaultStore`] (no I/O; it starts in `NotSetUp` until
/// `tasks::vault::startup`) and sets it as the hub's secret store.
pub fn install(hub: &Arc<Hub>, core: &CoreDeps) -> anyhow::Result<Installed> {
    let store = Arc::new(VaultStore::new(
        core.key.clone(),
        core.db.clone(),
        core.audit.clone(),
        core.clock.clone(),
    ));
    hub.set_secrets(store.clone() as Arc<dyn SecretStore>)
        .map_err(|e| anyhow::anyhow!(e))?;
    Ok(Installed { store })
}

/// What the lane's handlers reach through `AppState`.
pub struct VaultExt {
    pub store: Arc<VaultStore>,
    /// `POST /api/auth/secrets/start`: 10 a minute per session.
    pub stepup_start: KeyedLimiter,
    /// `POST …/keys/{k}/reveal`: 10 a minute per user.
    pub reveal: KeyedLimiter,
    /// `POST …/import/preview`: 10 a minute per user (C39).
    pub import_preview: KeyedLimiter,
    /// `.env` import previews waiting for their apply (one per user, 10 min).
    pub imports: Pending,
}

impl VaultExt {
    pub fn new(core: &CoreDeps, _hub: &Arc<Hub>, installed: Installed) -> anyhow::Result<Self> {
        Ok(Self {
            store: installed.store,
            stepup_start: KeyedLimiter::per_minute(core.clock.clone(), 10),
            reveal: KeyedLimiter::per_minute(core.clock.clone(), 10),
            import_preview: KeyedLimiter::per_minute(core.clock.clone(), 10),
            imports: Pending::default(),
        })
    }
}

/// Buckets idle this long are full again, so they are dropped once the map is large.
const IDLE_NS: i128 = 600 * 1_000_000_000;
const PRUNE_ABOVE: usize = 4_096;
/// Tokens are counted in millionths so refills are exact integer maths.
const ONE: i128 = 1_000_000;
const MINUTE_NS: i128 = 60 * 1_000_000_000;

struct Bucket {
    micro_tokens: i128,
    last_ns: i128,
}

/// A token bucket per key (a session id, a user id), refilled at `per_minute`
/// tokens a minute up to `per_minute`, driven by the injected clock. Unlike
/// the M0 `RateLimiter` (per IP and class) it limits one caller of one action.
pub struct KeyedLimiter {
    clock: Arc<dyn Clock>,
    per_minute: i128,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl KeyedLimiter {
    #[must_use]
    pub fn per_minute(clock: Arc<dyn Clock>, per_minute: u32) -> Self {
        Self {
            clock,
            per_minute: i128::from(per_minute.max(1)),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one token for `key`.
    ///
    /// # Errors
    /// The whole seconds (at least 1) until the next token, when none is left.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        let now = self.clock.now().unix_timestamp_nanos();
        let full = self.per_minute * ONE;
        let mut map = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        if map.len() > PRUNE_ABOVE {
            map.retain(|_, b| now - b.last_ns < IDLE_NS);
        }
        let b = map.entry(key.to_owned()).or_insert(Bucket {
            micro_tokens: full,
            last_ns: now,
        });
        // elapsed_ns * per_minute / 60e9 tokens, in millionths.
        let elapsed = (now - b.last_ns).max(0);
        b.micro_tokens = (b.micro_tokens + elapsed * full / MINUTE_NS).min(full);
        b.last_ns = now;
        if b.micro_tokens >= ONE {
            b.micro_tokens -= ONE;
            return Ok(());
        }
        // missing micro-tokens refill at `full` per 60 s.
        let missing = ONE - b.micro_tokens;
        let secs = (missing * 60 + full - 1) / full;
        Err(u64::try_from(secs).unwrap_or(60).max(1))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use aio_ops_core::Clock;
    use time::{Duration, OffsetDateTime};

    use super::*;

    struct Fixed(Mutex<OffsetDateTime>);

    impl Clock for Fixed {
        fn now(&self) -> OffsetDateTime {
            *self.0.lock().unwrap()
        }
    }

    fn clock() -> Arc<Fixed> {
        Arc::new(Fixed(Mutex::new(
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )))
    }

    #[test]
    fn keyed_limiter_counts_per_key_and_refills() {
        let c = clock();
        let l = KeyedLimiter::per_minute(c.clone(), 10);
        for _ in 0..10 {
            assert_eq!(l.check("a"), Ok(()));
        }
        // One token comes back every 6 s.
        assert_eq!(l.check("a"), Err(6));
        assert_eq!(l.check("b"), Ok(()), "another key has its own bucket");
        *c.0.lock().unwrap() += Duration::seconds(3);
        assert_eq!(l.check("a"), Err(3));
        *c.0.lock().unwrap() += Duration::seconds(3);
        assert_eq!(l.check("a"), Ok(()));
        assert_eq!(l.check("a"), Err(6));
        // A long pause refills to the cap, not beyond.
        *c.0.lock().unwrap() += Duration::hours(1);
        for _ in 0..10 {
            assert_eq!(l.check("a"), Ok(()));
        }
        assert!(l.check("a").is_err());
    }

    #[test]
    fn keyed_limiter_prunes_idle_keys() {
        let c = clock();
        let l = KeyedLimiter::per_minute(c.clone(), 10);
        for i in 0..=PRUNE_ABOVE {
            assert_eq!(l.check(&i.to_string()), Ok(()));
        }
        *c.0.lock().unwrap() += Duration::minutes(11);
        assert_eq!(l.check("fresh"), Ok(()));
        assert_eq!(l.buckets.lock().unwrap().len(), 1);
    }
}
