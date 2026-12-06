// Scaffold-owned and frozen (contracts §c.3). Other lanes: do not edit.
//! Allowlisted operations. Every arm here is a reviewed allowlist entry.

use aio_ops_proto::{AgentError, HostInfo, Op, OpResult, PROTOCOL_VERSION};
use sysinfo::System;

use crate::ctx::AgentCtx;

const UNKNOWN: &str = "unknown";

/// The connected process, as reported by the kernel (`SO_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
}

/// Run one operation.
pub async fn handle(ctx: &AgentCtx, peer: Peer, op: Op) -> Result<OpResult, AgentError> {
    let name = op.name();
    let idem = op.is_idempotent();
    let out = match op {
        Op::Ping => Ok(OpResult::Pong),
        Op::Version => Ok(OpResult::Version {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol: PROTOCOL_VERSION,
        }),
        Op::HostInfo => Ok(OpResult::HostInfo(host_info())),
        Op::Observe(o) => crate::observe::handle(ctx, &peer, o)
            .await
            .map(OpResult::Observe),
        Op::Deploy(o) => crate::deploy::handle(ctx, &peer, o)
            .await
            .map(OpResult::Deploy),
        Op::Vault(o) => crate::vault::handle(ctx, &peer, o)
            .await
            .map(OpResult::Vault),
        Op::Backup(o) => crate::backup::handle(ctx, &peer, o)
            .await
            .map(OpResult::Backup),
    };
    journal(name, &peer, idem, &out);
    out
}

/// Stable result code for the journal line.
fn result_code(out: &Result<OpResult, AgentError>) -> &'static str {
    match out {
        Ok(_) => "ok",
        Err(AgentError::Denied) => "denied",
        Err(AgentError::BadRequest(_)) => "bad_request",
        Err(AgentError::Internal(_)) => "internal",
        Err(AgentError::Timeout) => "timeout",
        Err(AgentError::VersionMismatch) => "version_mismatch",
        Err(AgentError::Busy) => "busy",
        Err(AgentError::Refused(_)) => "refused",
    }
}

/// The result code to journal, or `None` when the outcome is not journaled:
/// every non-idempotent op, and every denial or refusal.
fn journal_result(idem: bool, out: &Result<OpResult, AgentError>) -> Option<&'static str> {
    (!idem || matches!(out, Err(AgentError::Denied | AgentError::Refused(_))))
        .then(|| result_code(out))
}

/// Agent journal (M1 §6.1): one line per journaled outcome.
fn journal(name: &str, peer: &Peer, idem: bool, out: &Result<OpResult, AgentError>) {
    if let Some(result) = journal_result(idem, out) {
        tracing::info!(target: "aio_ops_agent::audit", op = name, peer = peer.uid, result);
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
    use aio_ops_proto::Refusal;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::SubscriberExt;

    fn refused() -> AgentError {
        AgentError::Refused(Refusal {
            reason: "nope".into(),
            detail: String::new(),
        })
    }

    #[test]
    fn journal_decision() {
        let ok = Ok(OpResult::Pong);
        assert_eq!(journal_result(false, &ok), Some("ok"));
        assert_eq!(journal_result(true, &ok), None);
        assert_eq!(
            journal_result(true, &Err(AgentError::Denied)),
            Some("denied")
        );
        assert_eq!(
            journal_result(false, &Err(AgentError::Denied)),
            Some("denied")
        );
        assert_eq!(journal_result(true, &Err(refused())), Some("refused"));
        // Other idempotent failures are not journaled; non-idempotent ones are.
        assert_eq!(journal_result(true, &Err(AgentError::Busy)), None);
        assert_eq!(journal_result(false, &Err(AgentError::Busy)), Some("busy"));
        assert_eq!(
            journal_result(false, &Err(AgentError::Internal("x".into()))),
            Some("internal")
        );
    }

    /// Records `(target, fields)` of every event.
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<(String, String)>>>);

    struct Fields(String);
    impl tracing::field::Visit for Fields {
        fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={v:?} ", f.name());
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Capture {
        fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            let mut f = Fields(String::new());
            e.record(&mut f);
            self.0
                .lock()
                .unwrap()
                .push((e.metadata().target().to_owned(), f.0));
        }
    }

    #[test]
    fn denied_outcome_emits_audit_line() {
        let cap = Capture::default();
        let sub = tracing_subscriber::registry().with(cap.clone());
        tracing::subscriber::with_default(sub, || {
            journal("Ping", &Peer { uid: 995 }, true, &Err(AgentError::Denied));
            journal("Ping", &Peer { uid: 995 }, true, &Ok(OpResult::Pong));
        });
        let lines = cap.0.lock().unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].0, "aio_ops_agent::audit");
        assert!(lines[0].1.contains("result=\"denied\""), "{}", lines[0].1);
        assert!(lines[0].1.contains("peer=995"));
        assert!(lines[0].1.contains("op=\"Ping\""));
    }

    #[tokio::test]
    async fn version_reports_protocol() {
        let ctx = AgentCtx::new(crate::ctx::AgentRoots::default());
        match handle(&ctx, Peer { uid: 0 }, Op::Version).await.unwrap() {
            OpResult::Version { protocol, .. } => assert_eq!(protocol, PROTOCOL_VERSION),
            other => panic!("unexpected {other:?}"),
        }
    }
}
