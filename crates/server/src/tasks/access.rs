// Owned by M0d access (contracts §h). Other lanes: do not edit.
//! The access lane's startup hook and background tasks (contracts §d.4). None yet.

use crate::AppState;

/// Runs once before the listener binds.
pub async fn startup(_: &AppState) -> anyhow::Result<()> {
    Ok(())
}

/// Starts the lane's background tasks.
pub fn spawn(_: &AppState) {}
