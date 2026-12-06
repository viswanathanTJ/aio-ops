//! Keeps an attacker from filling the audit log with rows they can trigger at
//! will: blocked requests and failed sign-ins.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;

/// Keys tracked before old ones are dropped.
const PRUNE_ABOVE: usize = 4096;
/// The global cap counts rows over this many seconds.
const GLOBAL_WINDOW_S: i64 = 60;

#[derive(Default)]
struct Seen {
    /// When each key last got a row, newest last, within its window.
    by_key: HashMap<String, VecDeque<i64>>,
    /// When the rows of the last minute were written.
    recent: VecDeque<i64>,
}

/// Decides which events get an audit row: at most `per_key` per key per
/// `window_s` seconds, and at most `global_per_min` per rolling minute overall.
pub struct AuditThrottle {
    per_key: usize,
    window_s: i64,
    global_per_min: usize,
    seen: Mutex<Seen>,
}

impl AuditThrottle {
    #[must_use]
    pub fn new(per_key: u32, window_s: i64, global_per_min: u32) -> Self {
        Self {
            per_key: per_key as usize,
            window_s,
            global_per_min: global_per_min as usize,
            seen: Mutex::default(),
        }
    }

    /// `true` if the event for `key` at `now` should be audited.
    pub fn admit(&self, key: &str, now: i64) -> bool {
        // A poisoned lock only means another thread panicked mid-update; the
        // data is still a valid, if slightly stale, rate-limit record.
        let mut seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let window_s = self.window_s;
        if seen.by_key.get(key).is_some_and(|times| {
            times.iter().filter(|t| now - **t < window_s).count() >= self.per_key
        }) {
            return false;
        }
        while seen
            .recent
            .front()
            .is_some_and(|t| now - t >= GLOBAL_WINDOW_S)
        {
            seen.recent.pop_front();
        }
        if seen.recent.len() >= self.global_per_min {
            return false;
        }
        if seen.by_key.len() > PRUNE_ABOVE {
            seen.by_key.retain(|_, times| {
                times.retain(|t| now - *t < window_s);
                !times.is_empty()
            });
        }
        let times = seen.by_key.entry(key.to_owned()).or_default();
        times.retain(|t| now - *t < window_s);
        times.push_back(now);
        seen.recent.push_back(now);
        true
    }

    /// [`admit`](Self::admit) keyed by a client address; the IPv4-mapped and
    /// plain forms of one address share a slot.
    pub fn admit_ip(&self, ip: IpAddr, now: i64) -> bool {
        self.admit(&ip.to_canonical().to_string(), now)
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.seen.lock().unwrap().by_key.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u32) -> String {
        n.to_string()
    }

    #[test]
    fn one_row_per_key_per_window() {
        let log = AuditThrottle::new(1, 600, 60);
        assert!(log.admit("a", 1000));
        assert!(!log.admit("a", 1599));
        assert!(log.admit("a", 1600));
    }

    #[test]
    fn several_rows_per_key_then_the_window_slides() {
        let log = AuditThrottle::new(3, 60, 60);
        assert!(log.admit("a", 0));
        assert!(log.admit("a", 10));
        assert!(log.admit("a", 20));
        assert!(!log.admit("a", 59));
        assert!(log.admit("a", 60), "the row from t=0 has left the window");
        assert!(!log.admit("a", 61));
        assert!(log.admit("b", 61), "another key has its own budget");
    }

    #[test]
    fn mapped_and_plain_forms_share_a_slot() {
        let log = AuditThrottle::new(1, 600, 60);
        assert!(log.admit_ip("203.0.113.1".parse().unwrap(), 0));
        assert!(!log.admit_ip("::ffff:203.0.113.1".parse().unwrap(), 1));
    }

    #[test]
    fn sixty_rows_per_rolling_minute() {
        let log = AuditThrottle::new(1, 600, 60);
        for i in 0..60 {
            assert!(log.admit(&key(i), 100), "{i}");
        }
        assert!(!log.admit(&key(1000), 159));
        assert!(log.admit(&key(1000), 160));
    }

    #[test]
    fn a_capped_request_does_not_burn_the_keys_slot() {
        let log = AuditThrottle::new(1, 600, 60);
        for i in 0..60 {
            log.admit(&key(i), 100);
        }
        assert!(!log.admit(&key(5000), 100));
        assert!(log.admit(&key(5000), 160));
    }

    #[test]
    fn old_entries_are_pruned_past_the_cap() {
        let log = AuditThrottle::new(1, 600, 60);
        let mut now = 0;
        for i in 0..5000 {
            // Stay under the per-minute cap by spacing the inserts out.
            now += 2;
            assert!(log.admit(&key(i), now));
        }
        // Without pruning all 5000 would still be there.
        assert!(log.tracked() <= PRUNE_ABOVE + 1, "{}", log.tracked());
    }
}
