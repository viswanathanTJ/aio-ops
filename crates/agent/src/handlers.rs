//! Allowlisted operations. Every arm here is a reviewed allowlist entry.

use aio_ops_proto::{AgentError, HostInfo, Op, OpResult, PROTOCOL_VERSION};
use sysinfo::System;

const UNKNOWN: &str = "unknown";

/// Run one operation.
pub fn handle(op: Op) -> Result<OpResult, AgentError> {
    match op {
        Op::Ping => Ok(OpResult::Pong),
        Op::Version => Ok(OpResult::Version {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol: PROTOCOL_VERSION,
        }),
        Op::HostInfo => Ok(OpResult::HostInfo(host_info())),
        // The lane groups are empty until their lanes land.
        Op::Observe(o) => match o {},
        Op::Deploy(o) => match o {},
        Op::Vault(o) => match o {},
        Op::Backup(o) => match o {},
    }
}

fn host_info() -> HostInfo {
    let os = match (System::name(), System::os_version()) {
        (Ok(n), Ok(v)) => format!("{n} {v}"),
        (Ok(n), Err(_)) => n,
        _ => UNKNOWN.to_owned(),
    };
    HostInfo {
        hostname: System::host_name().unwrap_or_else(|_| UNKNOWN.to_owned()),
        os,
        kernel: System::kernel_version().unwrap_or_else(|_| UNKNOWN.to_owned()),
        arch: std::env::consts::ARCH.to_owned(),
        uptime_s: System::uptime().unwrap_or(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_reports_protocol() {
        match handle(Op::Version).unwrap() {
            OpResult::Version { protocol, .. } => assert_eq!(protocol, PROTOCOL_VERSION),
            other => panic!("unexpected {other:?}"),
        }
    }
}
