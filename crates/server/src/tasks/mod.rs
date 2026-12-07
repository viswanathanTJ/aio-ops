// Frozen: owned by the orchestrator (contracts §h). Lanes: do not edit.
//! Startup hooks and background tasks (contracts §d.4). `run()` calls
//! [`startup`] then [`spawn_all`] before the listener binds.

mod access;
mod backup;
mod deploy;
mod observe;
mod vault;

use crate::AppState;

/// Every lane's startup hook, in lane order.
pub async fn startup(state: &AppState) -> anyhow::Result<()> {
    access::startup(state).await?;
    observe::startup(state).await?;
    deploy::startup(state).await?;
    vault::startup(state).await?;
    backup::startup(state).await?;
    Ok(())
}

/// The M0 retention task, then every lane's background tasks.
pub fn spawn_all(state: &AppState) {
    crate::retention::spawn(state.clone());
    access::spawn(state);
    observe::spawn(state);
    deploy::spawn(state);
    vault::spawn(state);
    backup::spawn(state);
}
