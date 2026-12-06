use std::sync::Arc;

use aio_ops_audit::{Audit, LocalKey};
use aio_ops_auth::passkeys::PasskeyService;
use aio_ops_auth::password::Passwords;
use aio_ops_core::{Clock, Config};
use aio_ops_db::sqlx::SqlitePool;
use anyhow::Context;

use crate::AgentClient;
use crate::middleware::{AuditThrottle, RateLimiter};

/// Everything a request handler needs, cheap to clone.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: SqlitePool,
    pub audit: Arc<Audit>,
    pub agent: Arc<AgentClient>,
    pub clock: Arc<dyn Clock>,
    pub key: Arc<LocalKey>,
    pub passwords: Arc<Passwords>,
    pub passkeys: Arc<PasskeyService>,
    pub limiter: Arc<RateLimiter>,
    /// Decides which blocked requests get an `access.blocked` audit row.
    pub blocked_log: Arc<AuditThrottle>,
    /// Decides which failed sign-ins, sudo failures and lockouts get an audit row.
    pub failed_auth_log: Arc<AuditThrottle>,
    /// Set only by builds with `e2e-test-hooks`, so the test routes can move the clock.
    #[cfg(feature = "e2e-test-hooks")]
    pub test_clock: Option<Arc<crate::test_hooks::OffsetClock>>,
}

impl AppState {
    /// The only constructor: `run()` and every test use it.
    pub fn new(
        config: Config,
        db: SqlitePool,
        key: Arc<LocalKey>,
        clock: Arc<dyn Clock>,
    ) -> anyhow::Result<Self> {
        let passkeys = PasskeyService::new(&config.public_url)
            .context("cannot set up passkeys for the public URL")?;
        Ok(Self {
            audit: Arc::new(Audit::new(db.clone(), key.clone(), clock.clone())),
            agent: Arc::new(AgentClient::new(config.agent_socket.clone())),
            passwords: Arc::new(Passwords::new()),
            passkeys: Arc::new(passkeys),
            limiter: Arc::new(RateLimiter::new(clock.clone())),
            blocked_log: Arc::new(AuditThrottle::new(1, 600, 60)),
            failed_auth_log: Arc::new(AuditThrottle::new(10, 60, 60)),
            config: Arc::new(config),
            db,
            key,
            clock,
            #[cfg(feature = "e2e-test-hooks")]
            test_clock: None,
        })
    }

    /// Lets the `/__test/clock` routes move this state's clock.
    #[cfg(feature = "e2e-test-hooks")]
    #[must_use]
    pub fn with_test_clock(mut self, clock: Arc<crate::test_hooks::OffsetClock>) -> Self {
        self.test_clock = Some(clock);
        self
    }
}
