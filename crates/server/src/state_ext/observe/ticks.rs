// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! One pass of each observe background loop. `tasks::observe::spawn`
//! schedules them; tests call them directly, one tick at a time. Every tick
//! reads time from `state.clock`, logs its own failures and never panics.

use std::sync::atomic::Ordering;

use aio_ops_metrics::collect::{Sample, UNIT_BYTES, UNIT_PCT};
use aio_ops_metrics::proc::facts::host_facts;
use aio_ops_metrics::{Kind, MAX_SERIES, SeriesKey};
use aio_ops_observe_api::Severity;
use aio_ops_proto::observe::{DiskMount, ObserveOp, ObserveResult};
use aio_ops_proto::{Op, OpResult};
use serde_json::json;

use crate::{AgentStatus, AppState, Lane};

const HOUR_S: i64 = 3600;
/// Facts (uptime, users, updates) refresh on the first host tick and every
/// 6th after it (60 s at the normal 10 s cadence).
const FACTS_EVERY: u64 = 6;
/// A missed rollup is caught up at most this many hours back.
pub const ROLLUP_CATCH_UP_HOURS: i64 = 24;
/// `agent.down` fires once the agent has been unreachable this long.
pub const AGENT_DOWN_AFTER_S: i64 = 60;

/// Unix seconds on the state's clock.
pub fn now(state: &AppState) -> i64 {
    state.clock.now().unix_timestamp()
}

/// Samples `/proc`, feeds the resource guard with the server's RSS and
/// buffers the samples. Refreshes the host facts on every 6th call.
pub async fn host_tick(state: &AppState) {
    let m = &state.observe.metrics;
    let now = now(state);
    let call = m.host_calls.fetch_add(1, Ordering::Relaxed);
    let samples = m
        .collector
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sample(now);
    if call.is_multiple_of(FACTS_EVERY) {
        m.set_facts(host_facts(&m.root));
    }
    let rss = samples
        .iter()
        .find(|s| s.key.as_str() == "self.server_rss")
        .map(|s| s.value as u64);
    if let Some(rss) = rss {
        m.observe_guard(state, now, rss).await;
    }
    m.record(now, samples).await;
}

/// Asks the agent for `DiskUsage` and records `host.disk.<mount>.*`. On an
/// error nothing is recorded and the last mount list is kept.
pub async fn disk_tick(state: &AppState) {
    let reply = state
        .agent
        .call_on(Lane::Fast, Op::Observe(ObserveOp::DiskUsage))
        .await;
    let mounts = match reply {
        Ok(OpResult::Observe(ObserveResult::DiskUsage { mounts, .. })) => mounts,
        Ok(_) => {
            tracing::warn!("unexpected reply to Observe.DiskUsage");
            return;
        }
        Err(e) => {
            let failing = &state.observe.metrics.disk_failing;
            if state.agent.status() != AgentStatus::Up {
                tracing::debug!(error = %e, "Observe.DiskUsage failed; agent unreachable");
            } else if !failing.swap(true, Ordering::Relaxed) {
                tracing::warn!(error = %e, "Observe.DiskUsage failed on a reachable agent");
            } else {
                tracing::debug!(error = %e, "Observe.DiskUsage still failing");
            }
            return;
        }
    };
    let m = &state.observe.metrics;
    m.disk_failing.store(false, Ordering::Relaxed);
    m.record(now(state), disk_samples(&mounts)).await;
    m.set_disks(mounts);
}

/// `host.disk.<mount>.{used,total,used_pct,inodes_pct}` with the mount
/// verbatim. The percentages are skipped when the total is 0 (btrfs and
/// vfat report no inodes).
pub fn disk_samples(mounts: &[DiskMount]) -> Vec<Sample> {
    let mut out = Vec::with_capacity(mounts.len() * 4);
    for d in mounts {
        let mut push = |field: &str, unit: &'static str, value: f64| {
            let key = format!("host.disk.{}.{field}", d.mount);
            match SeriesKey::new(key) {
                Ok(key) => out.push(Sample {
                    key,
                    kind: Kind::Gauge,
                    unit,
                    value: value as f32,
                }),
                Err(e) => tracing::debug!(mount = %d.mount, error = %e, "disk series key skipped"),
            }
        };
        push("used", UNIT_BYTES, d.used_bytes as f64);
        push("total", UNIT_BYTES, d.total_bytes as f64);
        if d.total_bytes > 0 {
            push(
                "used_pct",
                UNIT_PCT,
                d.used_bytes as f64 / d.total_bytes as f64 * 100.0,
            );
        }
        if d.inodes_total > 0 {
            push(
                "inodes_pct",
                UNIT_PCT,
                d.inodes_used as f64 / d.inodes_total as f64 * 100.0,
            );
        }
    }
    out
}

/// Writes the buffered samples. Keys refused by the series cap raise one
/// `metrics.series_limit` event per flush that rejected any.
pub async fn flush_tick(state: &AppState) {
    let Some(result) = state.observe.metrics.flush(now(state)).await else {
        return;
    };
    match result {
        Ok(report) if !report.series_rejected.is_empty() => {
            tracing::warn!(
                rejected = report.series_rejected.len(),
                "metric series cap reached"
            );
            state
                .hub
                .events()
                .emit(
                    "metrics.series_limit",
                    "metrics",
                    Severity::Warning,
                    series_limit_data(&report.series_rejected),
                )
                .await;
        }
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "metrics flush failed; retrying next minute"),
    }
}

/// Rejected keys kept in a `metrics.series_limit` event.
pub const SERIES_LIMIT_KEYS: usize = 20;

/// The `metrics.series_limit` event data: the first
/// [`SERIES_LIMIT_KEYS`] rejected keys and how many there were in all.
pub fn series_limit_data(rejected: &[String]) -> serde_json::Value {
    json!({
        "rejected": &rejected[..rejected.len().min(SERIES_LIMIT_KEYS)],
        "rejected_count": rejected.len(),
        "max_series": MAX_SERIES,
    })
}

/// The hour starts to roll up when the previous hour is `prev_hour` and
/// this process last rolled `last`: every hour after `last` (all of the
/// last [`ROLLUP_CATCH_UP_HOURS`] when `last` is unknown) through
/// `prev_hour`, never further back than the catch-up window.
pub fn rollup_hours(last: Option<i64>, prev_hour: i64) -> impl Iterator<Item = i64> {
    let earliest = prev_hour - (ROLLUP_CATCH_UP_HOURS - 1) * HOUR_S;
    let first = last.map_or(earliest, |l| (l + HOUR_S).max(earliest));
    (first..=prev_hour).step_by(HOUR_S as usize)
}

/// Rolls up the previous hour and any hour a missed tick skipped (see
/// [`rollup_hours`]). Rollups are idempotent, so the full catch-up window
/// after a restart is safe. Stops at the first error; the next tick retries.
pub async fn rollup_tick(state: &AppState) {
    let m = &state.observe.metrics;
    let Some(store) = m.store_opt() else { return };
    let prev_hour = now(state).div_euclid(HOUR_S) * HOUR_S - HOUR_S;
    let last = *m.last_rolled_hour.lock().unwrap_or_else(|e| e.into_inner());
    for hour in rollup_hours(last, prev_hour) {
        if let Err(e) = store.rollup_hour(hour).await {
            tracing::warn!(hour_start = hour, error = %e, "metrics rollup failed");
            return;
        }
        *m.last_rolled_hour.lock().unwrap_or_else(|e| e.into_inner()) = Some(hour);
    }
}

/// Deletes metric rows past the retention windows.
pub async fn retention_tick(state: &AppState) {
    let m = &state.observe.metrics;
    let Some(store) = m.store_opt() else { return };
    match store.apply_retention(m.retention(), now(state)).await {
        Ok(n) => tracing::info!(deleted = n, "metrics retention applied"),
        Err(e) => tracing::warn!(error = %e, "metrics retention failed"),
    }
}

/// Deletes `events` rows older than [`RETENTION_DAYS`](super::events::RETENTION_DAYS).
pub async fn events_retention_tick(state: &AppState) {
    let cutoff = now(state) - super::events::RETENTION_DAYS * 86_400;
    match aio_ops_db::sqlx::query("DELETE FROM events WHERE ts < ?")
        .bind(cutoff)
        .execute(&state.db)
        .await
    {
        Ok(r) => tracing::info!(deleted = r.rows_affected(), "events retention applied"),
        Err(e) => tracing::warn!(error = %e, "events retention failed"),
    }
}

/// Pings the agent on the fast lane, then raises `agent.down` once the
/// agent has been unreachable for [`AGENT_DOWN_AFTER_S`] by `state.clock`.
pub async fn agent_watch_tick(state: &AppState) {
    // The result only matters for the status the call records.
    let _ = state.agent.call(Op::Ping).await;
    let status = state.agent.status();
    let now = now(state);
    let raised = {
        let mut w = state
            .observe
            .metrics
            .agent_watch
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if w.observe(status == AgentStatus::Up, now) {
            w.down_since()
        } else {
            None
        }
    };
    if let Some(since) = raised {
        tracing::warn!(?status, down_for_s = now - since, "agent is down");
        state
            .hub
            .events()
            .emit(
                "agent.down",
                "agent",
                Severity::Critical,
                json!({ "status": status, "down_since": since, "down_for_s": now - since }),
            )
            .await;
    }
}

/// Decides when `agent.down` fires: once per outage of at least
/// [`AGENT_DOWN_AFTER_S`]; one `up` observation re-arms it.
#[derive(Debug, Default, Clone)]
pub struct AgentDownWatch {
    down_since: Option<i64>,
    raised: bool,
}

impl AgentDownWatch {
    /// Records one check; `true` when the event should be raised now.
    pub fn observe(&mut self, up: bool, now: i64) -> bool {
        if up {
            *self = Self::default();
            return false;
        }
        let since = *self.down_since.get_or_insert(now);
        if self.raised || now - since < AGENT_DOWN_AFTER_S {
            return false;
        }
        self.raised = true;
        true
    }

    /// When the current outage was first seen.
    pub fn down_since(&self) -> Option<i64> {
        self.down_since
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_down_watch_fires_once_after_60s_and_rearms() {
        let mut w = AgentDownWatch::default();
        assert!(!w.observe(true, 0));
        let fired: Vec<i64> = (1..=12)
            .map(|i| i * 10)
            .filter(|&t| w.observe(false, t))
            .collect();
        assert_eq!(fired, [70], "first seen at 10, fires at 70 only");
        assert_eq!(w.down_since(), Some(10));
        assert!(!w.observe(true, 130));
        assert_eq!(w.down_since(), None);
        assert!(!w.observe(false, 140));
        assert!(w.observe(false, 200), "re-armed");
    }

    #[test]
    fn series_limit_data_keeps_the_first_20_keys_and_the_count() {
        let keys = |n: usize| {
            (0..n)
                .map(|i| format!("test.cap.{i:02}"))
                .collect::<Vec<_>>()
        };
        let d = series_limit_data(&keys(20));
        assert_eq!(d["rejected"].as_array().unwrap().len(), 20);
        assert_eq!(d["rejected_count"], 20);
        let d = series_limit_data(&keys(21));
        let kept = d["rejected"].as_array().unwrap();
        assert_eq!(kept.len(), 20);
        assert_eq!(
            (kept[0].as_str(), kept[19].as_str()),
            (Some("test.cap.00"), Some("test.cap.19"))
        );
        assert_eq!(d["rejected_count"], 21);
        assert_eq!(d["max_series"], MAX_SERIES);
        assert_eq!(series_limit_data(&[])["rejected_count"], 0);
    }

    #[test]
    fn rollup_hours_catches_up_capped_at_24() {
        let h = |n: i64| n * HOUR_S;
        let p = h(100);
        assert_eq!(rollup_hours(Some(h(99)), p).collect::<Vec<_>>(), [p]);
        assert_eq!(
            rollup_hours(Some(h(96)), p).collect::<Vec<_>>(),
            [h(97), h(98), h(99), h(100)]
        );
        let unknown: Vec<i64> = rollup_hours(None, p).collect();
        assert_eq!(unknown.len(), 24);
        assert_eq!((unknown[0], unknown[23]), (h(77), p));
        assert_eq!(rollup_hours(Some(h(10)), p).count(), 24, "capped");
        assert_eq!(rollup_hours(Some(p), p).count(), 0, "already done");
        assert_eq!(rollup_hours(Some(h(105)), p).count(), 0, "clock went back");
    }

    #[test]
    fn disk_samples_use_verbatim_mount_and_skip_zero_totals() {
        let d = |mount: &str, total, used, inodes_total, inodes_used| DiskMount {
            mount: mount.into(),
            fs_type: "ext4".into(),
            device: "8:1".into(),
            total_bytes: total,
            used_bytes: used,
            avail_bytes: total - used,
            inodes_total,
            inodes_used,
        };
        let s = disk_samples(&[d("/", 160, 58, 100, 25), d("/boot/efi", 0, 0, 0, 0)]);
        let keys: Vec<(&str, &str, f32)> = s
            .iter()
            .map(|s| (s.key.as_str(), s.unit, s.value))
            .collect();
        assert_eq!(
            keys,
            [
                ("host.disk./.used", UNIT_BYTES, 58.0),
                ("host.disk./.total", UNIT_BYTES, 160.0),
                ("host.disk./.used_pct", UNIT_PCT, 36.25),
                ("host.disk./.inodes_pct", UNIT_PCT, 25.0),
                ("host.disk./boot/efi.used", UNIT_BYTES, 0.0),
                ("host.disk./boot/efi.total", UNIT_BYTES, 0.0),
            ]
        );
    }
}
