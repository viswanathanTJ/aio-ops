//! `/proc/meminfo` (values converted from kB to bytes).

use super::{ProcRoot, kv_first_token};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemInfo {
    pub total: u64,
    /// `MemTotal - MemAvailable`: cache is not counted as used.
    pub used: u64,
    /// `Cached + SReclaimable`.
    pub cache: u64,
    pub swap_used: u64,
}

impl MemInfo {
    pub fn used_pct(&self) -> f32 {
        if self.total == 0 {
            return 0.0;
        }
        (self.used as f64 / self.total as f64 * 100.0) as f32
    }
}

pub fn read(root: &ProcRoot) -> Option<MemInfo> {
    parse(&root.read("proc/meminfo")?)
}

pub fn parse(text: &str) -> Option<MemInfo> {
    let kb = |key: &str| -> Option<u64> { kv_first_token(text, key)?.parse::<u64>().ok() };
    let total = kb("MemTotal")?;
    let available = kb("MemAvailable")?;
    let cache = kb("Cached").unwrap_or(0) + kb("SReclaimable").unwrap_or(0);
    let swap_used = kb("SwapTotal")
        .unwrap_or(0)
        .saturating_sub(kb("SwapFree").unwrap_or(0));
    Some(MemInfo {
        total: total * 1024,
        used: total.saturating_sub(available) * 1024,
        cache: cache * 1024,
        swap_used: swap_used * 1024,
    })
}
