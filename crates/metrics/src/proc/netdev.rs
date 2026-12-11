//! `/proc/net/dev` byte counters for physical-looking interfaces.

use super::ProcRoot;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceCounters {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Loopback and container plumbing are not worth a series.
pub fn is_virtual(name: &str) -> bool {
    name == "lo" || name == "docker0" || name.starts_with("veth") || name.starts_with("br-")
}

pub fn read(root: &ProcRoot) -> Vec<IfaceCounters> {
    root.read("proc/net/dev")
        .map(|t| parse(&t))
        .unwrap_or_default()
}

pub fn parse(text: &str) -> Vec<IfaceCounters> {
    text.lines()
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let name = name.trim();
            if name.is_empty() || is_virtual(name) {
                return None;
            }
            let f: Vec<u64> = rest
                .split_whitespace()
                .map_while(|t| t.parse().ok())
                .collect();
            if f.len() < 9 {
                return None;
            }
            Some(IfaceCounters {
                name: name.to_string(),
                rx_bytes: f[0],
                tx_bytes: f[8],
            })
        })
        .collect()
}
