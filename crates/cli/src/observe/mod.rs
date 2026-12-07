// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! CLI commands of the observe lane. Empty in the scaffold: the lane adds its
//! subcommands to [`Commands`], handles them in [`run`] and adds its checks
//! to [`doctor_checks`].

use std::process::ExitCode;

use clap::Subcommand;

use crate::doctor;

/// The observe lane's top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {}

/// Runs one of the observe lane's subcommands and returns the process exit code.
pub fn run(c: Commands) -> ExitCode {
    match c {}
}

/// The observe lane's `aio-ops doctor` checks.
#[must_use]
pub fn doctor_checks() -> Vec<doctor::Check> {
    Vec::new()
}
