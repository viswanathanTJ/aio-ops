// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! CLI commands of the backup lane. The lane adds its subcommands to
//! [`Commands`], handles them in [`run`] and adds its checks to
//! [`doctor_checks`].

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;

use crate::doctor;

mod worker;

/// The backup lane's top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run one backup job (started by the agent in a sandboxed unit, with
    /// the job's nonce on stdin).
    #[command(name = "backup-worker", hide = true)]
    BackupWorker {
        /// The server's worker socket.
        #[arg(long, hide = true)]
        socket: Option<PathBuf>,
        /// Set by the worker's own re-exec after pinning the CPUs.
        #[arg(long, hide = true)]
        affinity_set: bool,
    },
}

/// Runs one of the backup lane's subcommands and returns the process exit code.
pub fn run(c: Commands) -> ExitCode {
    match c {
        Commands::BackupWorker {
            socket,
            affinity_set,
        } => worker::run(socket, affinity_set),
    }
}

/// The backup lane's `aio-ops doctor` checks.
#[must_use]
pub fn doctor_checks() -> Vec<doctor::Check> {
    Vec::new()
}
