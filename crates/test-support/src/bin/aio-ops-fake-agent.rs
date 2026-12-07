//! `aio-ops-fake-agent SOCKET`: the fake root agent for browser tests.
//!
//! Serves `SOCKET` and `SOCKET.ctl` until SIGTERM or SIGINT, then removes both.

use std::path::PathBuf;
use std::process::ExitCode;

use aio_ops_test_support::FakeAgent;
use tokio::signal::unix::{SignalKind, signal};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let (Some(socket), None) = (args.next(), args.next()) else {
        eprintln!("usage: aio-ops-fake-agent SOCKET_PATH");
        return ExitCode::from(2);
    };
    let agent = FakeAgent::start(&PathBuf::from(socket));
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        eprintln!("cannot install signal handlers");
        return ExitCode::FAILURE;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    drop(agent);
    ExitCode::SUCCESS
}
