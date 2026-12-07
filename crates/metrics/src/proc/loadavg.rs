//! `/proc/loadavg`.

use super::ProcRoot;

/// The 1, 5 and 15 minute load averages.
pub fn read(root: &ProcRoot) -> Option<[f32; 3]> {
    parse(&root.read("proc/loadavg")?)
}

pub fn parse(text: &str) -> Option<[f32; 3]> {
    let mut it = text.split_whitespace();
    Some([
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
        it.next()?.parse().ok()?,
    ])
}
