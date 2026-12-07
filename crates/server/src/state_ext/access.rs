// Owned by M0d access (contracts §h). Other lanes: do not edit.
//! The access lane's state extension (contracts §d.3, §l A1). Empty until the
//! lane lands. Its `install` runs first among the lane installs, so the
//! `ip_approvals` hub slot is set before `seal`.

use std::sync::Arc;

use aio_ops_hub::Hub;

use crate::state::CoreDeps;

/// The lane's concrete handles, built by [`install`] and handed to [`AccessExt::new`].
pub struct Installed {}

/// Builds the lane's implementations and registers them in the hub. Sets no
/// slot yet.
pub fn install(_hub: &Arc<Hub>, _core: &CoreDeps) -> anyhow::Result<Installed> {
    Ok(Installed {})
}

/// What the lane's handlers reach through `AppState`.
pub struct AccessExt {}

impl AccessExt {
    pub fn new(_core: &CoreDeps, _hub: &Arc<Hub>, _installed: Installed) -> anyhow::Result<Self> {
        Ok(Self {})
    }
}
