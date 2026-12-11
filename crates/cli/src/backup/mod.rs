// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! CLI commands of the backup lane. The lane adds its subcommands to
//! [`Commands`], handles them in [`run`] and adds its checks to
//! [`doctor_checks`].

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;

use crate::db_cmd::run_command;

pub mod cmd;
pub mod doctor;
pub mod kit;
pub mod recover;
pub mod target;
mod worker;

/// The backup lane's top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// List backup plans, take a backup now, list snapshots, recover.
    ///
    /// `ls`, `run` and `snapshots` are break-glass: run as root over SSH;
    /// they work while the server runs. `recover` needs neither the server
    /// nor the agent.
    Backup {
        #[command(subcommand)]
        cmd: BackupCmd,
    },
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

/// `aio-ops backup …`.
#[derive(Debug, Subcommand)]
pub enum BackupCmd {
    /// List the backup plans with their schedule and last run.
    ///
    /// Break-glass: run as root over SSH. Works while the server runs.
    Ls {
        /// Print JSON.
        #[arg(long)]
        json: bool,
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Queue a backup of a plan now; the running server starts it.
    ///
    /// Break-glass: run as root over SSH. With --wait, exits 0 when the run
    /// succeeded (or was skipped) and 1 otherwise.
    Run {
        /// The plan's name (`aio-ops backup ls` lists them).
        plan: String,
        /// Wait until the run has finished.
        #[arg(long)]
        wait: bool,
        /// With --wait: give up after this many seconds (exit 1; the run is
        /// left queued or running).
        #[arg(long, value_name = "SECS", requires = "wait")]
        timeout: Option<u64>,
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// List the snapshots the server knows of, newest first.
    ///
    /// Break-glass: run as root over SSH. Works while the server runs.
    Snapshots {
        /// Only this plan's snapshots.
        #[arg(long)]
        plan: Option<String>,
        /// Only this destination's snapshots (its label).
        #[arg(long)]
        destination: Option<String>,
        /// Print JSON.
        #[arg(long)]
        json: bool,
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Restore AIO Ops's own backup from the recovery kit (disaster
    /// recovery).
    ///
    /// Needs neither the server nor the agent. Reads the kit, asks for the
    /// destination's credentials on the terminal, and restores the
    /// self-backup into an empty directory. Then prints how to put
    /// aio-ops.db and local.key back. Run it as root.
    Recover {
        /// The backup recovery kit file.
        #[arg(long)]
        kit: PathBuf,
        /// The destination to restore from (its label in the kit); needed
        /// when the kit lists several.
        #[arg(long)]
        destination: Option<String>,
        /// `latest`, or a snapshot id.
        #[arg(long, default_value = "latest")]
        snapshot: String,
        /// An empty or new directory to restore into.
        #[arg(long)]
        to: PathBuf,
        /// Set by the command's own re-exec for SFTP.
        #[arg(long, hide = true)]
        ssh_work_dir: Option<PathBuf>,
    },
}

/// Runs one of the backup lane's subcommands and returns the process exit code.
pub fn run(c: Commands) -> ExitCode {
    match c {
        Commands::Backup { cmd } => run_backup(cmd),
        Commands::BackupWorker {
            socket,
            affinity_set,
        } => worker::run(socket, affinity_set),
    }
}

fn run_backup(c: BackupCmd) -> ExitCode {
    match c {
        BackupCmd::Ls { json, config } => {
            run_command(
                "backup ls",
                config,
                |db| async move { cmd::ls(&db, json).await },
            )
        }
        BackupCmd::Run {
            plan,
            wait,
            timeout,
            config,
        } => run_command("backup run", config, |db| async move {
            cmd::run_plan(&db, &plan, wait.then(|| cmd::Wait::cli(timeout))).await
        }),
        BackupCmd::Snapshots {
            plan,
            destination,
            json,
            config,
        } => run_command("backup snapshots", config, |db| async move {
            cmd::snapshots(&db, plan.as_deref(), destination.as_deref(), json).await
        }),
        BackupCmd::Recover {
            kit,
            destination,
            snapshot,
            to,
            ssh_work_dir,
        } => recover::run(
            recover::RecoverArgs {
                kit,
                destination,
                snapshot,
                to,
            },
            ssh_work_dir,
        ),
    }
}

/// The backup lane's `aio-ops doctor` checks.
#[must_use]
pub fn doctor_checks() -> Vec<crate::doctor::Check> {
    doctor::checks()
}
