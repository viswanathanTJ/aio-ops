//! Daily audit retention: prune old rows, then verify the chain.

use std::time::Duration;

use aio_ops_audit::PruneReport;
use aio_ops_auth::settings;
use anyhow::Context;
use time::Duration as TimeDuration;
use tokio::task::JoinHandle;

use crate::AppState;

const FIRST_RUN_DELAY: Duration = Duration::from_secs(60);
const INTERVAL: Duration = Duration::from_secs(86_400);

/// Prunes rows older than the retention setting, then verifies the chain.
/// A broken chain is logged, not returned: pruning still ran.
pub async fn run_once(state: &AppState) -> anyhow::Result<Option<PruneReport>> {
    let days = {
        let mut c = state.db.acquire().await?;
        settings::audit_retention_days(&mut c).await?
    };
    // The setting is capped, so this cannot leave the calendar; if it ever
    // did, the job reports an error instead of panicking.
    let cutoff = state
        .clock
        .now()
        .checked_sub(TimeDuration::days(days))
        .context("the audit retention cutoff is out of range")?;
    let report = state
        .audit
        .prune(cutoff)
        .await
        .context("cannot prune the audit log")?;
    if let Some(r) = &report {
        tracing::info!(
            deleted = r.deleted,
            anchor_seq = r.anchor_seq,
            "audit log pruned"
        );
    }
    let v = state
        .audit
        .verify()
        .await
        .context("cannot verify the audit log")?;
    if !v.ok {
        tracing::error!(
            first_bad_seq = v.first_bad_seq,
            "audit chain verification failed"
        );
    }
    Ok(report)
}

/// Runs `run_once` 60 seconds after start and then daily. Errors are logged.
pub fn spawn(state: AppState) -> JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_RUN_DELAY).await;
        let mut tick = tokio::time::interval(INTERVAL);
        loop {
            tick.tick().await;
            if let Err(e) = run_once(&state).await {
                tracing::error!("audit retention failed: {e:#}");
            }
        }
    })
}
