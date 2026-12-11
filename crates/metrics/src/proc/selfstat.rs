//! Per-process CPU ticks and resident memory (`self` or a pid).

use super::{ProcRoot, kv_first_token};

/// Linux `USER_HZ`: the unit of utime/stime in `/proc/<pid>/stat`. It is 100
/// on every Linux ABI userspace sees, whatever the kernel's internal `HZ`.
pub const USER_HZ: f64 = 100.0;

/// `utime + stime` of this process, in ticks.
pub fn cpu_ticks(root: &ProcRoot) -> Option<u64> {
    parse_ticks(&root.read("proc/self/stat")?)
}

pub fn parse_ticks(text: &str) -> Option<u64> {
    // The comm field may contain spaces and parentheses; skip past the last `)`.
    let after = &text[text.rfind(')')? + 1..];
    let f: Vec<&str> = after.split_whitespace().collect();
    // After the paren: state is field 3, utime 14, stime 15.
    let utime: u64 = f.get(11)?.parse().ok()?;
    let stime: u64 = f.get(12)?.parse().ok()?;
    Some(utime + stime)
}

/// `VmRSS` of this process.
pub fn self_rss(root: &ProcRoot) -> Option<u64> {
    rss_of(root, "self")
}

/// `VmRSS` of `pid`, in bytes.
pub fn pid_rss(root: &ProcRoot, pid: u32) -> Option<u64> {
    rss_of(root, &pid.to_string())
}

fn rss_of(root: &ProcRoot, who: &str) -> Option<u64> {
    let text = root.read(&format!("proc/{who}/status"))?;
    let kb: u64 = kv_first_token(&text, "VmRSS")?.parse().ok()?;
    Some(kb * 1024)
}
