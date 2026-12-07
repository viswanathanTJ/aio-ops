//! Host collector: turns `/proc` snapshots into [`Sample`]s. Counters become
//! per-second rates against the previous call; a counter reset or a long gap
//! yields no sample for that key.

use std::collections::HashMap;

use crate::{
    key::{Kind, SeriesKey},
    proc::{ProcRoot, diskstats, hwmon, kv_first_token, loadavg, meminfo, netdev, selfstat, stat},
};

/// Unit of every percentage series (cpu, mem.used_pct, self cpu).
pub const UNIT_PCT: &str = "pct";
pub const UNIT_LOAD: &str = "load";
pub const UNIT_BYTES: &str = "bytes";
/// Bytes per second (network and disk rates).
pub const UNIT_BPS: &str = "bps";
pub const UNIT_CELSIUS: &str = "celsius";

/// Seconds between host samples.
pub const DEFAULT_INTERVAL_S: i64 = 10;
/// A gap longer than this many intervals between two counter readings drops
/// the sample.
pub const MAX_GAP_INTERVALS: i64 = 3;
/// Temperatures are read on every Nth call.
pub const TEMP_EVERY: u64 = 6;
/// Seconds between scans for the agent process.
pub const AGENT_RESCAN_S: i64 = 300;

/// One value for one series at one timestamp.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub key: SeriesKey,
    pub kind: Kind,
    pub unit: &'static str,
    pub value: f32,
}

pub struct HostCollector {
    root: ProcRoot,
    interval_s: i64,
    calls: u64,
    prev_cpu: Option<(i64, stat::StatSnapshot)>,
    prev_counters: HashMap<String, (i64, u64)>,
    agent_pid: Option<u32>,
    agent_scanned_at: Option<i64>,
}

impl HostCollector {
    pub fn new(root: ProcRoot) -> Self {
        Self {
            root,
            interval_s: DEFAULT_INTERVAL_S,
            calls: 0,
            prev_cpu: None,
            prev_counters: HashMap::new(),
            agent_pid: None,
            agent_scanned_at: None,
        }
    }

    /// Sets the nominal gap between calls (10, or 30 under the resource guard)
    /// so a slower cadence is not mistaken for a gap.
    pub fn set_interval(&mut self, secs: i64) {
        self.interval_s = secs.max(1);
    }

    fn max_gap(&self) -> i64 {
        self.interval_s * MAX_GAP_INTERVALS
    }

    /// Per-second rate of a monotonic counter, `None` on the first reading, a
    /// decrease or a gap over [`MAX_GAP_INTERVALS`] intervals. The reading is
    /// always remembered, so the next call after a reset is normal.
    fn rate(&mut self, id: String, ts: i64, value: u64) -> Option<f64> {
        let prev = self.prev_counters.insert(id, (ts, value))?;
        let dt = ts - prev.0;
        if dt <= 0 || dt > self.max_gap() || value < prev.1 {
            return None;
        }
        Some((value - prev.1) as f64 / dt as f64)
    }

    /// Reads every source once. Missing sources yield no samples.
    pub fn sample(&mut self, ts: i64) -> Vec<Sample> {
        let call = self.calls;
        self.calls += 1;
        let mut out = Vec::new();

        self.cpu(ts, &mut out);
        if let Some([a, b, c]) = loadavg::read(&self.root) {
            push(&mut out, "host.load.1", Kind::Gauge, UNIT_LOAD, a);
            push(&mut out, "host.load.5", Kind::Gauge, UNIT_LOAD, b);
            push(&mut out, "host.load.15", Kind::Gauge, UNIT_LOAD, c);
        }
        if let Some(m) = meminfo::read(&self.root) {
            push(
                &mut out,
                "host.mem.used_pct",
                Kind::Gauge,
                UNIT_PCT,
                m.used_pct(),
            );
            push(
                &mut out,
                "host.mem.used",
                Kind::Gauge,
                UNIT_BYTES,
                m.used as f32,
            );
            push(
                &mut out,
                "host.mem.cache",
                Kind::Gauge,
                UNIT_BYTES,
                m.cache as f32,
            );
            push(
                &mut out,
                "host.mem.swap_used",
                Kind::Gauge,
                UNIT_BYTES,
                m.swap_used as f32,
            );
        }
        for i in netdev::read(&self.root) {
            let rx = self.rate(format!("net.{}.rx", i.name), ts, i.rx_bytes);
            let tx = self.rate(format!("net.{}.tx", i.name), ts, i.tx_bytes);
            if let Some(v) = rx {
                push(
                    &mut out,
                    &format!("host.net.{}.rx_bps", i.name),
                    Kind::Rate,
                    UNIT_BPS,
                    v as f32,
                );
            }
            if let Some(v) = tx {
                push(
                    &mut out,
                    &format!("host.net.{}.tx_bps", i.name),
                    Kind::Rate,
                    UNIT_BPS,
                    v as f32,
                );
            }
        }
        for d in diskstats::read(&self.root) {
            let r = self.rate(format!("disk.{}.r", d.name), ts, d.read_bytes);
            let w = self.rate(format!("disk.{}.w", d.name), ts, d.write_bytes);
            if let Some(v) = r {
                push(
                    &mut out,
                    &format!("host.diskio.{}.read_bps", d.name),
                    Kind::Rate,
                    UNIT_BPS,
                    v as f32,
                );
            }
            if let Some(v) = w {
                push(
                    &mut out,
                    &format!("host.diskio.{}.write_bps", d.name),
                    Kind::Rate,
                    UNIT_BPS,
                    v as f32,
                );
            }
        }
        if call.is_multiple_of(TEMP_EVERY) {
            for t in hwmon::read(&self.root) {
                push(
                    &mut out,
                    &format!("host.temp.{}", t.sensor),
                    Kind::Gauge,
                    UNIT_CELSIUS,
                    t.celsius,
                );
            }
        }
        self.own_process(ts, &mut out);
        out
    }

    fn cpu(&mut self, ts: i64, out: &mut Vec<Sample>) {
        let Some(cur) = stat::read(&self.root) else {
            return;
        };
        let prev = self.prev_cpu.replace((ts, cur.clone()));
        let Some((pts, prev)) = prev else { return };
        let dt = ts - pts;
        if dt <= 0 || dt > self.max_gap() {
            return;
        }
        if let Some((pct, iowait, steal)) = cpu_pcts(&prev.total, &cur.total) {
            push(out, "host.cpu.total", Kind::Gauge, UNIT_PCT, pct);
            push(out, "host.cpu.iowait", Kind::Gauge, UNIT_PCT, iowait);
            push(out, "host.cpu.steal", Kind::Gauge, UNIT_PCT, steal);
        }
        for (n, now) in &cur.cores {
            let before = prev.cores.iter().find(|(m, _)| m == n).map(|(_, t)| t);
            if let Some((pct, _, _)) = before.and_then(|b| cpu_pcts(b, now)) {
                push(
                    out,
                    &format!("host.cpu.core.{n}"),
                    Kind::Gauge,
                    UNIT_PCT,
                    pct,
                );
            }
        }
    }

    fn own_process(&mut self, ts: i64, out: &mut Vec<Sample>) {
        if let Some(rss) = selfstat::self_rss(&self.root) {
            push(out, "self.server_rss", Kind::Gauge, UNIT_BYTES, rss as f32);
        }
        if let Some(ticks) = selfstat::cpu_ticks(&self.root)
            && let Some(per_s) = self.rate("self.cpu".into(), ts, ticks)
        {
            let pct = per_s / selfstat::USER_HZ * 100.0;
            push(
                out,
                "self.server_cpu_pct",
                Kind::Gauge,
                UNIT_PCT,
                pct as f32,
            );
        }
        let stale = self
            .agent_scanned_at
            .is_none_or(|at| ts - at >= AGENT_RESCAN_S || ts < at);
        if stale {
            self.agent_pid = find_agent_pid(&self.root);
            self.agent_scanned_at = Some(ts);
        }
        if let Some(pid) = self.agent_pid {
            match selfstat::pid_rss(&self.root, pid) {
                Some(rss) => push(out, "self.agent_rss", Kind::Gauge, UNIT_BYTES, rss as f32),
                // The process went away: look again on the next call.
                None => self.agent_scanned_at = None,
            }
        }
    }
}

/// `(total busy %, iowait %, steal %)` between two snapshots; `None` on a
/// counter decrease, no elapsed ticks, or deltas that do not add up (idle,
/// iowait or steal exceeding the total delta).
fn cpu_pcts(a: &stat::CpuTimes, b: &stat::CpuTimes) -> Option<(f32, f32, f32)> {
    let total = b.total.checked_sub(a.total).filter(|&t| t > 0)?;
    let idle = b.idle.checked_sub(a.idle)?;
    let iowait = b.iowait.checked_sub(a.iowait)?;
    let steal = b.steal.checked_sub(a.steal)?;
    let busy = total.checked_sub(idle)?;
    if iowait > total || steal > total {
        return None;
    }
    let pct = |d: u64| (d as f64 / total as f64 * 100.0) as f32;
    Some((pct(busy), pct(iowait), pct(steal)))
}

/// Keys that cannot be built (control characters, over 256 bytes) are dropped.
fn push(out: &mut Vec<Sample>, key: &str, kind: Kind, unit: &'static str, value: f32) {
    if let Ok(key) = SeriesKey::new(key.to_string()) {
        out.push(Sample {
            key,
            kind,
            unit,
            value,
        });
    }
}

/// Finds the PID of `aio-ops agent` run by uid 0 by scanning
/// `/proc/<pid>/cmdline` (argv `[.../aio-ops, agent, ...]`).
pub fn find_agent_pid(root: &ProcRoot) -> Option<u32> {
    let mut pids: Vec<u32> = std::fs::read_dir(root.path("proc"))
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    pids.sort_unstable();
    pids.into_iter().find(|&pid| is_agent(root, pid))
}

fn is_agent(root: &ProcRoot, pid: u32) -> bool {
    let Ok(raw) = std::fs::read(root.path(&format!("proc/{pid}/cmdline"))) else {
        return false;
    };
    let mut argv = raw.split(|&b| b == 0);
    let exe_ok = argv
        .next()
        .is_some_and(|a| a.rsplit(|&b| b == b'/').next() == Some(b"aio-ops".as_slice()));
    if !exe_ok || argv.next() != Some(b"agent".as_slice()) {
        return false;
    }
    root.read(&format!("proc/{pid}/status"))
        .and_then(|s| kv_first_token(&s, "Uid")?.parse::<u32>().ok())
        == Some(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(total: u64, idle: u64, iowait: u64, steal: u64) -> stat::CpuTimes {
        stat::CpuTimes {
            total,
            idle,
            iowait,
            steal,
        }
    }

    #[test]
    fn cpu_pcts_rejects_inconsistent_deltas() {
        let a = t(1000, 800, 10, 0);
        // Idle moved by 500 while the total moved by 100.
        assert_eq!(cpu_pcts(&a, &t(1100, 1300, 10, 0)), None);
        assert_eq!(cpu_pcts(&a, &t(1100, 850, 200, 0)), None);
        assert_eq!(cpu_pcts(&a, &t(1100, 850, 10, 200)), None);
        assert_eq!(cpu_pcts(&a, &t(1000, 800, 10, 0)), None);
        assert_eq!(cpu_pcts(&a, &t(1100, 900, 20, 0)), Some((0.0, 10.0, 0.0)));
    }
}
