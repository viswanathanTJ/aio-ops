// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The vault lane's state extension (contracts §d.3): builds the real
//! [`VaultStore`] and registers it as the hub's secret store.

use std::sync::Arc;

use aio_ops_hub::Hub;
use aio_ops_secrets::SecretStore;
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
}

impl VaultExt {
    pub fn new(_core: &CoreDeps, _hub: &Arc<Hub>, installed: Installed) -> anyhow::Result<Self> {
        Ok(Self {
            store: installed.store,
        })
    }
}
