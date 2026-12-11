//! Tick schedules and the resource guard. Pure functions over unix seconds;
//! every schedule is in UTC and returns the first instant strictly after
//! `now`, so a tick that fires exactly on time is not scheduled again at once.

const MINUTE_S: i64 = 60;
const HOUR_S: i64 = 3600;
const DAY_S: i64 = 86_400;
const ROLLUP_OFFSET_S: i64 = 5 * MINUTE_S;
const RETENTION_OFFSET_S: i64 = 3 * HOUR_S + 30 * MINUTE_S;

/// Next whole minute (the 60 s flush).
pub fn next_flush(now: i64) -> i64 {
    (now.div_euclid(MINUTE_S) + 1) * MINUTE_S
}

/// Next `HH:05:00` (hourly rollup, after the hour's last flush).
pub fn next_rollup(now: i64) -> i64 {
    next_at(now, HOUR_S, ROLLUP_OFFSET_S)
}

/// Next `03:30:00` (daily retention).
pub fn next_retention(now: i64) -> i64 {
    next_at(now, DAY_S, RETENTION_OFFSET_S)
}

fn next_at(now: i64, period: i64, offset: i64) -> i64 {
    let t = now.div_euclid(period) * period + offset;
    if t > now { t } else { t + period }
}

const MIB: u64 = 1024 * 1024;
/// Server RSS above this for [`ACTIVATE_AFTER_S`] slows sampling down.
pub const HIGH_RSS_BYTES: u64 = 150 * MIB;
/// Server RSS below this for [`RELEASE_AFTER_S`] restores normal sampling.
pub const LOW_RSS_BYTES: u64 = 100 * MIB;
pub const ACTIVATE_AFTER_S: i64 = 300;
pub const RELEASE_AFTER_S: i64 = 1800;
/// Host sampling interval, normal and while the guard is active.
pub const NORMAL_INTERVAL_S: i64 = 10;
pub const GUARDED_INTERVAL_S: i64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardChange {
    None,
    Activated,
    Released,
}

/// Backs sampling off to 30 s when the server's own RSS stays high.
#[derive(Debug, Clone, Default)]
pub struct ResourceGuard {
    active: bool,
    /// Start of the current uninterrupted run above the high mark (inactive)
    /// or below the low mark (active).
    since: Option<i64>,
}

impl ResourceGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, now: i64, server_rss_bytes: u64) -> GuardChange {
        let in_run = if self.active {
            server_rss_bytes < LOW_RSS_BYTES
        } else {
            server_rss_bytes > HIGH_RSS_BYTES
        };
        if !in_run {
            self.since = None;
            return GuardChange::None;
        }
        let since = *self.since.get_or_insert(now);
        let needed = if self.active {
            RELEASE_AFTER_S
        } else {
            ACTIVATE_AFTER_S
        };
        if now - since < needed {
            return GuardChange::None;
        }
        self.since = None;
        self.active = !self.active;
        if self.active {
            GuardChange::Activated
        } else {
            GuardChange::Released
        }
    }

    pub fn interval_s(&self) -> i64 {
        if self.active {
            GUARDED_INTERVAL_S
        } else {
            NORMAL_INTERVAL_S
        }
    }

    pub fn active(&self) -> bool {
        self.active
    }
}
