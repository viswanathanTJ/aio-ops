// Frozen: owned by the orchestrator (contracts §h). Lanes: do not edit.
use std::sync::Arc;

use aio_ops_audit::{Audit, LocalKey};
use aio_ops_auth::passkeys::PasskeyService;
use aio_ops_auth::password::Passwords;
use aio_ops_core::{Clock, Config};
use aio_ops_db::sqlx::SqlitePool;
use aio_ops_hub::Hub;
use aio_ops_secrets::LocalSealedStore;
use anyhow::Context;

use crate::AgentClient;
use crate::middleware::{AuditThrottle, RateLimiter};
use crate::state_ext::access::AccessExt;
use crate::state_ext::backup::BackupExt;
use crate::state_ext::deploy::DeployExt;
use crate::state_ext::observe::ObserveExt;
use crate::state_ext::vault::VaultExt;
use crate::state_ext::{access, backup, deploy, observe, vault};

/// The M0 services every lane's `install` and `Ext::new` may use (contracts §d.3).
#[derive(Clone)]
pub struct CoreDeps {
    pub config: Arc<Config>,
    pub db: SqlitePool,
    pub audit: Arc<Audit>,
    pub agent: Arc<AgentClient>,
    pub clock: Arc<dyn Clock>,
    pub key: Arc<LocalKey>,
}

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
    /// The cross-lane service registry, sealed before any lane extension is built.
    pub hub: Arc<Hub>,
    pub access: Arc<AccessExt>,
    pub observe: Arc<ObserveExt>,
    pub deploy: Arc<DeployExt>,
    pub vault: Arc<VaultExt>,
    pub backup: Arc<BackupExt>,
}

impl AppState {
    /// The only constructor: `run()` and every test use it. The lanes are
    /// wired in a fixed order (contracts §d.3): every `install`, then the hub
    /// is sealed (stubs fill the unset slots), then every `Ext::new`, so no
    /// extension can see an unsealed hub. A lane error fails startup.
    pub fn new(
        config: Config,
        db: SqlitePool,
        key: Arc<LocalKey>,
        clock: Arc<dyn Clock>,
    ) -> anyhow::Result<Self> {
        let passkeys = PasskeyService::new(&config.public_url)
            .context("cannot set up passkeys for the public URL")?;
        let audit = Arc::new(Audit::new(db.clone(), key.clone(), clock.clone()));
        let agent = Arc::new(AgentClient::new(config.agent_socket.clone()));
        let config = Arc::new(config);

        // 1. The M0 services the lanes build on.
        let core = CoreDeps {
            config: config.clone(),
            db: db.clone(),
            audit: audit.clone(),
            agent: agent.clone(),
            clock: clock.clone(),
            key: key.clone(),
        };
        // 2. The registry.
        let hub = Hub::new();
        // 3. Each lane sets only its own slots. Access goes first, so its
        //    `ip_approvals` slot is set before seal() (contracts §l A1).
        let a = access::install(&hub, &core).context("cannot install the access module")?;
        let o = observe::install(&hub, &core).context("cannot install the observe module")?;
        let d = deploy::install(&hub, &core).context("cannot install the deploy module")?;
        let v = vault::install(&hub, &core).context("cannot install the vault module")?;
        let b = backup::install(&hub, &core).context("cannot install the backup module")?;
        // 4. Stubs fill every slot no lane set.
        hub.seal(Arc::new(LocalSealedStore::new(key.clone(), db.clone())));
        // 5. The lane extensions, on a sealed hub.
        let access = AccessExt::new(&core, &hub, a).context("cannot start the access module")?;
        let observe = ObserveExt::new(&core, &hub, o).context("cannot start the observe module")?;
        let deploy = DeployExt::new(&core, &hub, d).context("cannot start the deploy module")?;
        let vault = VaultExt::new(&core, &hub, v).context("cannot start the vault module")?;
        let backup = BackupExt::new(&core, &hub, b).context("cannot start the backup module")?;

        Ok(Self {
            audit,
            agent,
            passwords: Arc::new(Passwords::new()),
            passkeys: Arc::new(passkeys),
            limiter: Arc::new(RateLimiter::new(clock.clone())),
            blocked_log: Arc::new(AuditThrottle::new(1, 600, 60)),
            failed_auth_log: Arc::new(AuditThrottle::new(10, 60, 60)),
            config,
            db,
            key,
            clock,
            #[cfg(feature = "e2e-test-hooks")]
            test_clock: None,
            hub,
            access: Arc::new(access),
            observe: Arc::new(observe),
            deploy: Arc::new(deploy),
            vault: Arc::new(vault),
            backup: Arc::new(backup),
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
