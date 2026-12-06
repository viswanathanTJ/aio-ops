// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! CLI commands of the backup lane. Empty in the scaffold: the lane adds its
//! subcommands to [`Commands`] and its checks to [`doctor_checks`].

use clap::Subcommand;

use crate::doctor;

/// The backup lane's top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {}

/// The backup lane's `aio-ops doctor` checks.
#[must_use]
pub fn doctor_checks() -> Vec<doctor::Check> {
    Vec::new()
}
