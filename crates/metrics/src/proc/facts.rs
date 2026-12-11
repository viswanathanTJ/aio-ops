//! Slow-changing host facts for the summary tiles.

use super::{ProcRoot, meminfo, stat, utmp};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostFacts {
    pub uptime_s: u64,
    /// Logged-in sessions (utmp `USER_PROCESS` records).
    pub users: u32,
    /// Pending package updates; `None` when the file is absent.
    pub updates_pending: Option<u32>,
    pub reboot_required: bool,
    pub cpus: u32,
    pub mem_total: u64,
}

pub fn host_facts(root: &ProcRoot) -> HostFacts {
    HostFacts {
        uptime_s: root
            .read("proc/uptime")
            .and_then(|t| parse_uptime(&t))
            .unwrap_or(0),
        users: utmp::count_users(root),
        updates_pending: root
            .read("var/lib/update-notifier/updates-available")
            .and_then(|t| parse_updates(&t)),
        reboot_required: root.path("run/reboot-required").exists(),
        cpus: stat::read(root).map_or(0, |s| s.cores.len() as u32),
        mem_total: meminfo::read(root).map_or(0, |m| m.total),
    }
}

pub fn parse_uptime(text: &str) -> Option<u64> {
    let secs: f64 = text.split_whitespace().next()?.parse().ok()?;
    (secs >= 0.0).then_some(secs as u64)
}

/// The leading integer of the first non-empty line ("12 updates can be
/// applied immediately."). The file starts with a blank line on Ubuntu.
pub fn parse_updates(text: &str) -> Option<u32> {
    let line = text.lines().find(|l| !l.trim().is_empty())?;
    line.split_whitespace().next()?.parse().ok()
}
