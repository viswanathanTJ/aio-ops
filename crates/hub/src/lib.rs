// Frozen: owned by the orchestrator (contracts §h). Lanes: do not edit.
//! Service registry (contracts §a.6): one `OnceLock` slot per interface trait.
//!
//! Each lane's install fn sets its own slots; [`Hub::seal`] then fills every
//! slot still unset with its stub. Getters serve only after `seal()`.
//! Implementations that need a peer keep an `Arc<Hub>` and call the getter at
//! use time, never in their constructor, which breaks construction cycles.

use std::sync::{Arc, OnceLock};

use aio_ops_access_api::{IpApprovalActions, NoApprovals, NoChannel, UserNotifier};
use aio_ops_apps_api::{
    AppInventory, AppRegistry, NullAppInventory, NullAppRegistry, NullWorkloadControl,
    WorkloadControl,
};
use aio_ops_backup_api::{BackupQuery, BackupTrigger, NullBackupQuery, NullBackupTrigger};
use aio_ops_deploy_api::{
    AppControl, AppHealth, DeployService, NullAppControl, NullAppHealth, NullDeployService,
};
use aio_ops_observe_api::{EventSink, Inventory, NullInventory, TracingEventSink};
use aio_ops_secrets::SecretStore;

/// A setter was called on a slot that is already filled.
#[derive(Debug, thiserror::Error)]
#[error("hub slot already set")]
pub struct AlreadySet;

pub struct Hub {
    sealed: OnceLock<()>,
    secrets: OnceLock<Arc<dyn SecretStore>>,
    events: OnceLock<Arc<dyn EventSink>>,
    inventory: OnceLock<Arc<dyn Inventory>>,
    app_inventory: OnceLock<Arc<dyn AppInventory>>,
    app_registry: OnceLock<Arc<dyn AppRegistry>>,
    workloads: OnceLock<Arc<dyn WorkloadControl>>,
    deploy: OnceLock<Arc<dyn DeployService>>,
    app_control: OnceLock<Arc<dyn AppControl>>,
    app_health: OnceLock<Arc<dyn AppHealth>>,
    backup_trigger: OnceLock<Arc<dyn BackupTrigger>>,
    backup_query: OnceLock<Arc<dyn BackupQuery>>,
    user_notifier: OnceLock<Arc<dyn UserNotifier>>,
    ip_approvals: OnceLock<Arc<dyn IpApprovalActions>>,
}

fn set<T: ?Sized>(slot: &OnceLock<Arc<T>>, v: Arc<T>) -> Result<(), AlreadySet> {
    slot.set(v).map_err(|_| AlreadySet)
}

impl Hub {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            sealed: OnceLock::new(),
            secrets: OnceLock::new(),
            events: OnceLock::new(),
            inventory: OnceLock::new(),
            app_inventory: OnceLock::new(),
            app_registry: OnceLock::new(),
            workloads: OnceLock::new(),
            deploy: OnceLock::new(),
            app_control: OnceLock::new(),
            app_health: OnceLock::new(),
            backup_trigger: OnceLock::new(),
            backup_query: OnceLock::new(),
            user_notifier: OnceLock::new(),
            ip_approvals: OnceLock::new(),
        })
    }

    fn get<T: ?Sized>(&self, slot: &OnceLock<Arc<T>>, name: &str) -> Arc<T> {
        assert!(
            self.sealed.get().is_some(),
            "hub getter `{name}` called before seal()"
        );
        // seal() fills every slot before it sets `sealed`.
        slot.get()
            .unwrap_or_else(|| panic!("hub slot `{name}` empty after seal()"))
            .clone()
    }

    pub fn set_secrets(&self, v: Arc<dyn SecretStore>) -> Result<(), AlreadySet> {
        set(&self.secrets, v)
    }
    pub fn set_events(&self, v: Arc<dyn EventSink>) -> Result<(), AlreadySet> {
        set(&self.events, v)
    }
    pub fn set_inventory(&self, v: Arc<dyn Inventory>) -> Result<(), AlreadySet> {
        set(&self.inventory, v)
    }
    pub fn set_app_inventory(&self, v: Arc<dyn AppInventory>) -> Result<(), AlreadySet> {
        set(&self.app_inventory, v)
    }
    pub fn set_app_registry(&self, v: Arc<dyn AppRegistry>) -> Result<(), AlreadySet> {
        set(&self.app_registry, v)
    }
    pub fn set_workloads(&self, v: Arc<dyn WorkloadControl>) -> Result<(), AlreadySet> {
        set(&self.workloads, v)
    }
    pub fn set_deploy(&self, v: Arc<dyn DeployService>) -> Result<(), AlreadySet> {
        set(&self.deploy, v)
    }
    pub fn set_app_control(&self, v: Arc<dyn AppControl>) -> Result<(), AlreadySet> {
        set(&self.app_control, v)
    }
    pub fn set_app_health(&self, v: Arc<dyn AppHealth>) -> Result<(), AlreadySet> {
        set(&self.app_health, v)
    }
    pub fn set_backup_trigger(&self, v: Arc<dyn BackupTrigger>) -> Result<(), AlreadySet> {
        set(&self.backup_trigger, v)
    }
    pub fn set_backup_query(&self, v: Arc<dyn BackupQuery>) -> Result<(), AlreadySet> {
        set(&self.backup_query, v)
    }
    /// Set by M1e (contracts §l A8).
    pub fn set_user_notifier(&self, v: Arc<dyn UserNotifier>) -> Result<(), AlreadySet> {
        set(&self.user_notifier, v)
    }
    /// Set by M0d in `state_ext::access::install` (contracts §l A8).
    pub fn set_ip_approvals(&self, v: Arc<dyn IpApprovalActions>) -> Result<(), AlreadySet> {
        set(&self.ip_approvals, v)
    }

    /// Fills every unset slot with its stub (secrets needs the key and pool, so
    /// it is passed in). A second call changes nothing.
    pub fn seal(&self, stub_secrets: Arc<dyn SecretStore>) {
        // An Err here means a lane already filled the slot: keep its value.
        let _ = self.secrets.set(stub_secrets);
        let _ = self.events.set(Arc::new(TracingEventSink));
        let _ = self.inventory.set(Arc::new(NullInventory));
        let _ = self.app_inventory.set(Arc::new(NullAppInventory));
        let _ = self.app_registry.set(Arc::new(NullAppRegistry));
        let _ = self.workloads.set(Arc::new(NullWorkloadControl));
        let _ = self.deploy.set(Arc::new(NullDeployService));
        let _ = self.app_control.set(Arc::new(NullAppControl));
        let _ = self.app_health.set(Arc::new(NullAppHealth));
        let _ = self.backup_trigger.set(Arc::new(NullBackupTrigger));
        let _ = self.backup_query.set(Arc::new(NullBackupQuery));
        let _ = self.user_notifier.set(Arc::new(NoChannel));
        let _ = self.ip_approvals.set(Arc::new(NoApprovals));
        let _ = self.sealed.set(());
    }

    #[must_use]
    pub fn secrets(&self) -> Arc<dyn SecretStore> {
        self.get(&self.secrets, "secrets")
    }
    #[must_use]
    pub fn events(&self) -> Arc<dyn EventSink> {
        self.get(&self.events, "events")
    }
    #[must_use]
    pub fn inventory(&self) -> Arc<dyn Inventory> {
        self.get(&self.inventory, "inventory")
    }
    #[must_use]
    pub fn app_inventory(&self) -> Arc<dyn AppInventory> {
        self.get(&self.app_inventory, "app_inventory")
    }
    #[must_use]
    pub fn app_registry(&self) -> Arc<dyn AppRegistry> {
        self.get(&self.app_registry, "app_registry")
    }
    #[must_use]
    pub fn workloads(&self) -> Arc<dyn WorkloadControl> {
        self.get(&self.workloads, "workloads")
    }
    #[must_use]
    pub fn deploy(&self) -> Arc<dyn DeployService> {
        self.get(&self.deploy, "deploy")
    }
    #[must_use]
    pub fn app_control(&self) -> Arc<dyn AppControl> {
        self.get(&self.app_control, "app_control")
    }
    #[must_use]
    pub fn app_health(&self) -> Arc<dyn AppHealth> {
        self.get(&self.app_health, "app_health")
    }
    #[must_use]
    pub fn backup_trigger(&self) -> Arc<dyn BackupTrigger> {
        self.get(&self.backup_trigger, "backup_trigger")
    }
    #[must_use]
    pub fn backup_query(&self) -> Arc<dyn BackupQuery> {
        self.get(&self.backup_query, "backup_query")
    }
    #[must_use]
    pub fn user_notifier(&self) -> Arc<dyn UserNotifier> {
        self.get(&self.user_notifier, "user_notifier")
    }
    #[must_use]
    pub fn ip_approvals(&self) -> Arc<dyn IpApprovalActions> {
        self.get(&self.ip_approvals, "ip_approvals")
    }
}
