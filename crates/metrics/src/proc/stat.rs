//! `/proc/stat` CPU counters (jiffies).

use super::ProcRoot;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CpuTimes {
    /// Sum of user, nice, system, idle, iowait, irq, softirq and steal
    /// (guest time is already inside user).
    pub total: u64,
    /// idle + iowait.
    pub idle: u64,
    pub iowait: u64,
    pub steal: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatSnapshot {
    pub total: CpuTimes,
    /// `(core number, times)` in file order.
    pub cores: Vec<(u32, CpuTimes)>,
}

pub fn read(root: &ProcRoot) -> Option<StatSnapshot> {
    parse(&root.read("proc/stat")?)
}

pub fn parse(text: &str) -> Option<StatSnapshot> {
    let mut total = None;
    let mut cores = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let Some(name) = it.next() else { continue };
        let Some(suffix) = name.strip_prefix("cpu") else {
            continue;
        };
        let f: Vec<u64> = it.map_while(|t| t.parse().ok()).collect();
        if f.len() < 8 {
            continue;
        }
        let times = CpuTimes {
            total: f[..8].iter().sum(),
            idle: f[3] + f[4],
            iowait: f[4],
            steal: f[7],
        };
        if suffix.is_empty() {
            total = Some(times);
        } else if let Ok(n) = suffix.parse::<u32>() {
            cores.push((n, times));
        }
    }
    Some(StatSnapshot {
        total: total?,
        cores,
    })
}
