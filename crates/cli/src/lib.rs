//! Command-line interface for AIO Ops.
//!
//! `main` only parses arguments and calls [`run`]; each subcommand is filled
//! in by a later task.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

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
}

/// Execute a parsed command line and return the process exit code.
pub fn run(cli: Cli) -> ExitCode {
    match cli.command {
        Command::Version => {
            println!("aio-ops {VERSION}");
            ExitCode::SUCCESS
        }
        Command::Server { .. }
        | Command::Agent { .. }
        | Command::Openapi
        | Command::AgentCall { .. } => {
            eprintln!("not implemented yet");
            ExitCode::from(1)
        }
    }
}
