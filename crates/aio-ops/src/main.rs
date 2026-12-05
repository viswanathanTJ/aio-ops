use aio_ops_cli::Cli;
use clap::Parser;

fn main() -> std::process::ExitCode {
    aio_ops_cli::run(Cli::parse())
}
