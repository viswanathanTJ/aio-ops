// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! CLI commands of the observe lane. Empty in the scaffold: the lane adds its
//! subcommands to [`Commands`] and its checks to [`doctor_checks`].

use clap::Subcommand;

use crate::doctor;

/// The observe lane's top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {}

/// The observe lane's `aio-ops doctor` checks.
#[must_use]
pub fn doctor_checks() -> Vec<doctor::Check> {
    Vec::new()
}
