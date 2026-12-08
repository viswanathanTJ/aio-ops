// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! CLI commands of the vault lane: `aio-ops vault init|status|recover`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;

use crate::db_cmd::Outcome;
use crate::doctor;

mod creds;
mod init;
mod recover;
mod status;

/// The vault lane's top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Manage the Vault (encrypted secrets): its unlock key, state and recovery.
    Vault {
        #[command(subcommand)]
        command: VaultCmd,
    },
}

/// `aio-ops vault …`.
#[derive(Debug, Subcommand)]
pub enum VaultCmd {
    /// Create the Vault's unlock key as a systemd credential and restart the server.
    ///
    /// Run with sudo. The key goes to /etc/credstore.encrypted/aio-ops-vault
    /// (encrypted by systemd-creds), or to /etc/credstore/aio-ops-vault when
    /// systemd cannot encrypt it, and the server reads it at start. An
    /// existing key is kept unless --rotate-unlock is given.
    Init {
        /// Replace the existing unlock key with a new one and rewrap the Vault's keys under it.
        #[arg(long)]
        rotate_unlock: bool,
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Show the Vault's state, mode, recovery kit date and stub row count.
    ///
    /// Reads the database only, as the server user. The running server can
    /// also report `sealed` (GET /api/vault/status).
    Status {
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Open the Vault with its recovery kit and rewrap it under this host's unlock key.
    ///
    /// Run with sudo, with the server stopped, after restoring the database
    /// on a new host or losing the unlock key. The kit is read from standard
    /// input with echo off.
    Recover {
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Internal: the unprivileged half of `init --rotate-unlock`. Reads two
    /// unlock keys (32 bytes each) from standard input and answers with its
    /// exit code.
    #[command(hide = true)]
    RotateUnlockChild {
        /// What to do with the two keys.
        #[arg(long, value_enum)]
        op: init::ChildOp,
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

/// Runs one of the vault lane's subcommands and returns the process exit code.
pub fn run(c: Commands) -> ExitCode {
    let Commands::Vault { command } = c;
    match command {
        VaultCmd::Init {
            rotate_unlock,
            config,
        } => init::run(rotate_unlock, config),
        VaultCmd::Status { config } => status::run(config),
        VaultCmd::Recover { config } => recover::run(config),
        VaultCmd::RotateUnlockChild { op, config } => init::run_child(op, config),
    }
}

/// The vault lane's `aio-ops doctor` checks.
#[must_use]
pub fn doctor_checks() -> Vec<doctor::Check> {
    Vec::new()
}

/// The refusal every root-only vault command prints.
const NEED_ROOT: &str = "Run this with sudo.";

/// True when running as root; otherwise prints [`NEED_ROOT`].
fn require_root() -> bool {
    if nix::unistd::geteuid().is_root() {
        true
    } else {
        eprintln!("{NEED_ROOT}");
        false
    }
}

/// Turns core dumps off before any key is in memory; a refusal is a warning.
fn harden() {
    if let Err(e) = aio_ops_vault::sys::disable_core_dumps() {
        eprintln!("warning: could not turn core dumps off: {e}");
    }
}

/// Prints an [`Outcome`] the way `db_cmd::run_command` does. A copy, not a
/// call: that mapping is private to the frozen `db_cmd.rs`, and `init` and
/// `recover` cannot use `run_command` itself because they must do root-only
/// work (reading the credential, writing units) before or after it drops
/// root for good.
fn finish(name: &str, result: anyhow::Result<Outcome>) -> ExitCode {
    match result {
        Ok(Outcome::Done(text)) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Ok(Outcome::Written) => ExitCode::SUCCESS,
        Ok(Outcome::Usage(msg)) => {
            eprintln!("{msg}");
            ExitCode::from(2)
        }
        Ok(Outcome::Failed(msg)) => {
            eprintln!("{msg}");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("{name}: {e:#}");
            ExitCode::from(1)
        }
    }
}
