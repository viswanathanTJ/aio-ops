// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! The observe lane's startup hook and background loops (contracts §d.4).
//! The tick bodies live in `state_ext::observe::ticks`; this file only
//! opens `metrics.db` and schedules them on `state.clock`.

use std::time::Duration;

use aio_ops_metrics::MetricsStore;
use aio_ops_metrics::retention::Retention;
use aio_ops_metrics::schedule::{next_flush, next_retention, next_rollup};

use crate::AppState;
use crate::state_ext::observe::ticks::{self, now};

/// The longest single sleep, so a clock jump is noticed within a minute.
const MAX_SLEEP_S: i64 = 60;
const DISK_EVERY_S: i64 = 60;
const AGENT_WATCH_EVERY_S: i64 = 10;
const RETENTION_KEY: &str = "metrics.retention";

/// Runs once before the listener binds: opens `metrics.db`, loads the
/// retention setting and creates the sampler. No `/proc` scan, rollup or
/// retention pass here, so cold start stays cheap.
pub async fn startup(state: &AppState) -> anyhow::Result<()> {
    let path = state.config.data_dir.join("metrics.db");
    // A broken metrics.db must not keep the panel from booting: the handle
    // stays "not started", so `store()` errors and the ticks do nothing.
    let store = match MetricsStore::open(&path).await {
        Ok(store) => store,
        Err(e) => {
            tracing::error!(path = %path.display(), error = %e, "cannot open or migrate metrics.db; metrics are disabled");
            return Ok(());
        }
    };
    let retention = load_retention(state).await;
    state.observe.metrics.init(store, retention).await;
    Ok(())
}

/// The `metrics.retention` setting (JSON), clamped. Missing, unreadable or
/// invalid means the defaults.
async fn load_retention(state: &AppState) -> Retention {
    let row = aio_ops_db::sqlx::query_scalar::<_, String>(
        "SELECT value FROM settings WHERE key = 'metrics.retention'",
    )
    .fetch_optional(&state.db)
    .await;
    let r = match row {
        Ok(Some(v)) => serde_json::from_str(&v).unwrap_or_else(|e| {
            tracing::warn!(key = RETENTION_KEY, error = %e, "invalid setting; using defaults");
            Retention::default()
        }),
        Ok(None) => Retention::default(),
        Err(e) => {
            tracing::warn!(key = RETENTION_KEY, error = %e, "cannot read setting; using defaults");
            Retention::default()
        }
    };
    r.clamped()
}

/// Starts one loop per tick. Each loop keeps its target across sleeps and
/// fires when the clock reaches it, then schedules the next target strictly
/// after the clock's now, so a forward clock jump fires a tick once.
pub fn spawn(state: &AppState) {
    spawn_every!(
        state,
        |s, now| next_every(now, s.observe.metrics.host_interval_s()),
        |s| ticks::host_tick(&s).await
    );
    spawn_every!(state, |_s, now| next_every(now, DISK_EVERY_S), |s| {
        ticks::disk_tick(&s).await
    });
    spawn_every!(state, |_s, now| next_flush(now), |s| {
        ticks::flush_tick(&s).await
    });
    spawn_every!(state, |_s, now| next_rollup(now), |s| {
        ticks::rollup_tick(&s).await
    });
    spawn_every!(state, |_s, now| next_retention(now), |s| {
        ticks::retention_tick(&s).await;
        ticks::events_retention_tick(&s).await;
    });
    spawn_every!(state, |_s, now| next_every(now, AGENT_WATCH_EVERY_S), |s| {
        ticks::agent_watch_tick(&s).await
    });
}

/// `tokio::spawn`s `loop { wait for target; body; target = next }`. A macro
/// rather than a generic fn: the tick futures borrow the state, which a
/// `Send + 'static` closure bound cannot express.
macro_rules! spawn_every {
    ($state:expr, |$sn:pat_param, $now:ident| $next:expr, |$s:ident| $body:expr) => {{
        let $s = $state.clone();
        tokio::spawn(async move {
            let next = |$sn: &AppState, $now: i64| -> i64 { $next };
            let mut target = next(&$s, now(&$s));
            loop {
                wait_until(&$s, target, |n| next(&$s, n)).await;
                $body;
                target = next(&$s, now(&$s));
            }
        });
    }};
}
use spawn_every;

/// Sleeps in chunks of at most [`MAX_SLEEP_S`] until `state.clock` reaches
/// `target`. See [`recheck`] for how the target moves.
async fn wait_until(state: &AppState, mut target: i64, next: impl Fn(i64) -> i64) {
    loop {
        let n = now(state);
        match recheck(target, n, next(n)) {
            None => return,
            Some((t, secs)) => {
                target = t;
                tokio::time::sleep(Duration::from_secs(secs)).await;
            }
        }
    }
}

/// One check of a waiting loop at clock reading `now`, where `next_now` is
/// the schedule's next point after `now`. `None` when `target` is due, else
/// the target to keep and the seconds to sleep. The target never moves
/// later (so repeated checks cannot push it away), but it moves earlier when
/// the clock stepped back, so a backward step does not stall the loop.
fn recheck(target: i64, now: i64, next_now: i64) -> Option<(i64, u64)> {
    if now >= target {
        return None;
    }
    let target = target.min(next_now);
    Some((target, (target - now).min(MAX_SLEEP_S) as u64))
}

/// The next multiple of `period` strictly after `now`.
fn next_every(now: i64, period: i64) -> i64 {
    let p = period.max(1);
    (now.div_euclid(p) + 1) * p
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Drives the loop's decision logic over a sequence of clock readings
    /// and returns the readings at which the tick fired.
    fn fires(start: i64, readings: &[i64], next: impl Fn(i64) -> i64) -> Vec<i64> {
        let mut target = next(start);
        let mut out = Vec::new();
        for &now in readings {
            match recheck(target, now, next(now)) {
                None => {
                    out.push(now);
                    target = next(now);
                }
                Some((t, _)) => target = t,
            }
        }
        out
    }

    #[test]
    fn sleeps_are_capped_at_60s() {
        assert_eq!(recheck(1000, 0, 1000), Some((1000, 60)));
        assert_eq!(recheck(1000, 990, 1000), Some((1000, 10)));
        assert_eq!(recheck(1000, 1000, 1060), None);
        assert_eq!(recheck(1000, 5000, 5060), None);
    }

    #[test]
    fn backward_clock_step_pulls_the_target_in() {
        let t0 = 1_800_000_000;
        // Target is the 03:30 retention a day ahead; the clock then steps
        // back 2 days. The loop fires at the first 03:30 it reaches.
        let target = next_retention(t0);
        let back = t0 - 2 * 86_400;
        let (t, _) = recheck(target, back, next_retention(back)).unwrap();
        assert_eq!(t, next_retention(back));
        assert!(t < target);
    }

    #[test]
    fn next_every_is_strictly_after_now() {
        assert_eq!(next_every(0, 10), 10);
        assert_eq!(next_every(9, 10), 10);
        assert_eq!(next_every(10, 10), 20);
        assert_eq!(next_every(10, 0), 11, "period floors at 1");
    }

    #[test]
    fn forward_clock_jump_fires_once_then_resumes() {
        let t0 = 1_800_000_000;
        // A 3 h jump in the middle of minute-flush checks.
        let readings = [t0 + 30, t0 + 60, t0 + 10_860, t0 + 10_861, t0 + 10_920];
        assert_eq!(
            fires(t0, &readings, next_flush),
            [t0 + 60, t0 + 10_860, t0 + 10_920]
        );
    }

    #[test]
    fn target_is_kept_across_sleeps() {
        // Rollup at HH:05: checks every 60 s before it must not push it away.
        let t0 = 1_800_000_000;
        let readings: Vec<i64> = (1..=6).map(|i| t0 + i * 60).collect();
        assert_eq!(fires(t0, &readings, next_rollup), [t0 + 300]);
    }
}
