//! Command-line interface for AIO Ops.
//!
//! `main` only parses arguments and calls [`run`]; each subcommand is filled
//! in by a later task.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod agent_cmd;
mod allowlist_cmd;
mod audit_cmd;
pub mod backup;
pub mod db_cmd;
pub mod deploy;
pub mod doctor;
pub mod observe;
mod server_cmd;
mod setup_cmd;
mod user_cmd;
pub mod vault;

/// Crate version, shared by the whole workspace.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// AIO Ops: one control panel for one Linux server.
#[derive(Debug, Parser)]
#[command(name = "aio-ops", version = VERSION, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Print the version.
    Version,
    /// Run the web server.
    Server {
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Run the privileged root agent.
    Agent {
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Print a fresh first-run setup link.
    ///
    /// The link works for 30 minutes and replaces any earlier link, which
    /// stops working. Run it on the server, with sudo, while setup is open;
    /// once setup is complete it refuses.
    SetupToken {
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Edit the IP allowlist (break-glass).
    ///
    /// Break-glass: run as root over SSH. Works while the server runs.
    Allowlist {
        #[command(subcommand)]
        command: allowlist_cmd::AllowlistCmd,
    },
    /// List users and recover accounts (break-glass).
    ///
    /// Break-glass: run as root over SSH. Works while the server runs.
    User {
        #[command(subcommand)]
        command: user_cmd::UserCmd,
    },
    /// Verify or export the audit log (break-glass).
    ///
    /// Break-glass: run as root over SSH. Works while the server runs.
    Audit {
        #[command(subcommand)]
        command: audit_cmd::AuditCmd,
    },
    /// Print the OpenAPI document.
    #[command(hide = true)]
    Openapi,
    /// Send one operation to the agent (testing aid).
    #[command(hide = true)]
    AgentCall {
        /// Operation name.
        op: String,
        /// Agent socket path.
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    #[command(flatten)]
    Observe(observe::Commands),
    #[command(flatten)]
    Deploy(deploy::Commands),
    #[command(flatten)]
    Vault(vault::Commands),
    #[command(flatten)]
    Backup(backup::Commands),
}

/// Execute a parsed command line and return the process exit code.
pub fn run(cli: Cli) -> ExitCode {
    match cli.command {
        Command::Version => {
            println!("aio-ops {VERSION}");
            ExitCode::SUCCESS
        }
        Command::Agent { config } => agent_cmd::run_agent(config),
        Command::AgentCall { op, socket } => agent_cmd::run_agent_call(&op, socket),
        Command::Openapi => {
            println!("{}", aio_ops_server::openapi_json());
            ExitCode::SUCCESS
        }
        Command::SetupToken { config } => setup_cmd::run_setup_token(config),
        Command::Allowlist { command } => allowlist_cmd::run(command),
        Command::User { command } => user_cmd::run(command),
        Command::Audit { command } => audit_cmd::run(command),
        Command::Server { config } => server_cmd::run_server(config),
        Command::Observe(c) => observe::run(c),
        Command::Deploy(c) => deploy::run(c),
        Command::Vault(c) => vault::run(c),
        Command::Backup(c) => backup::run(c),
    }
}

/// Unix seconds as an RFC 3339 UTC string, for command output.
pub(crate) fn rfc3339(unix: i64) -> anyhow::Result<String> {
    use anyhow::Context;
    time::OffsetDateTime::from_unix_timestamp(unix)
        .context("timestamp out of range")?
        .format(&time::format_description::well_known::Rfc3339)
        .context("cannot format timestamp")
}
