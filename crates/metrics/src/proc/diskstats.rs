//! `/proc/diskstats` byte counters for whole disks.

use super::ProcRoot;

/// Kernel sector unit for `/proc/diskstats`, always 512 bytes.
const SECTOR_BYTES: u64 = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskCounters {
    pub name: String,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

/// True for a whole physical or virtio disk (`sda`, `vda`, `nvme0n1`,
/// `mmcblk0`); false for partitions, the eMMC boot and RPMB areas
/// (`mmcblk0boot0`, `mmcblk0rpmb`) and loop, ram, dm and other devices.
pub fn is_whole_disk(name: &str) -> bool {
    if name.starts_with("mmcblk") && (name.contains("boot") || name.ends_with("rpmb")) {
        return false;
    }
    let digits_end = |s: &str| s.chars().next_back().is_some_and(|c| c.is_ascii_digit());
    if name.starts_with("nvme") || name.starts_with("mmcblk") {
        // Partitions carry a `p<N>` suffix after the disk's own trailing digit.
        if let Some(i) = name.rfind('p') {
            let (head, tail) = (&name[..i], &name[i + 1..]);
            if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) && digits_end(head) {
                return false;
            }
        }
        return digits_end(name);
    }
    ["sd", "vd", "xvd", "hd"]
        .iter()
        .any(|p| name.starts_with(p))
        && !digits_end(name)
}

pub fn read(root: &ProcRoot) -> Vec<DiskCounters> {
    root.read("proc/diskstats")
        .map(|t| parse(&t))
        .unwrap_or_default()
}

pub fn parse(text: &str) -> Vec<DiskCounters> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 10 || !is_whole_disk(f[2]) {
                return None;
            }
            let sectors_read: u64 = f[5].parse().ok()?;
            let sectors_written: u64 = f[9].parse().ok()?;
            Some(DiskCounters {
                name: f[2].to_string(),
                read_bytes: sectors_read.saturating_mul(SECTOR_BYTES),
                write_bytes: sectors_written.saturating_mul(SECTOR_BYTES),
            })
        })
        .collect()
}
