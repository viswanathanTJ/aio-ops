// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! Agent side of the `Observe` op group: read-only host observations. Every
//! op passes a per-op-name rate limit kept in [`State`].

pub mod disks;

use std::time::Duration;

use aio_ops_proto::AgentError;
use aio_ops_proto::observe::{ObserveOp, ObserveResult};

use crate::ctx::{AgentCtx, AgentRoots};
use crate::handlers::Peer;

/// Per-lane agent state, built once at startup.
#[derive(Debug)]
pub struct State {
    /// One bucket per op name.
    limiter: crate::ratelimit::TokenBucket,
}

/// One token every 20 ms with a burst of 50: 50 calls per second per op.
const LIMIT_PER: Duration = Duration::from_millis(20);
const LIMIT_BURST: u32 = 50;

impl State {
    pub fn new(_roots: &AgentRoots) -> Self {
        Self {
            limiter: crate::ratelimit::TokenBucket::new(LIMIT_PER, LIMIT_BURST),
        }
    }

    #[cfg(test)]
    fn with_clock(clock: impl Fn() -> std::time::Instant + Send + Sync + 'static) -> Self {
        Self {
            limiter: crate::ratelimit::TokenBucket::with_clock(LIMIT_PER, LIMIT_BURST, clock),
        }
    }

    /// Take a token for `op`; `Busy` when its bucket is empty.
    fn admit(&self, op: &ObserveOp) -> Result<(), AgentError> {
        if self.limiter.try_take(op.name()) {
            Ok(())
        } else {
            Err(AgentError::Busy)
        }
    }
}

pub async fn handle(
    ctx: &AgentCtx,
    _peer: &Peer,
    op: ObserveOp,
) -> Result<ObserveResult, AgentError> {
    ctx.observe.admit(&op)?;
    match op {
        ObserveOp::DiskUsage => disks::disk_usage().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn rate_limit_returns_busy_after_burst() {
        let now = Instant::now();
        let state = State::with_clock(move || now);
        for i in 0..50 {
            assert_eq!(state.admit(&ObserveOp::DiskUsage), Ok(()), "call {i}");
        }
        assert_eq!(state.admit(&ObserveOp::DiskUsage), Err(AgentError::Busy));
    }
}
