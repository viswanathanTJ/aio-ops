// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! `Observe.DiskUsage`: space and inode usage of the host's real filesystems.
//!
//! Reads `/proc/1/mountinfo` (the host's mount namespace, not the agent's),
//! keeps real filesystems only, one entry per device, and runs `statvfs` on
//! each. All blocking work runs on one `spawn_blocking` thread under a 4.5 s
//! timeout, so a hung mount cannot stall the agent's async workers. At most
//! one such thread exists at a time: a call while the previous one is still
//! running (a hung mount outlives the timeout) is `Busy`, so a stuck
//! filesystem cannot drain the blocking pool one poll at a time.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aio_ops_proto::AgentError;
use aio_ops_proto::observe::{DiskMount, ObserveResult};

/// Filesystem types that hold data on a local block device. Everything else
/// (tmpfs, overlay, proc, network filesystems, ...) is dropped.
pub const REAL_FS: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "vfat", "f2fs",
];

/// Largest serialized size of the `mounts` list; longer lists are cut and
/// reported with `truncated: true`.
pub const MAX_MOUNTS_BYTES: usize = 64 * 1024;

const MOUNTINFO: &str = "/proc/1/mountinfo";
const TIMEOUT: Duration = Duration::from_millis(4_500);

/// One line of `mountinfo`, reduced to what `DiskUsage` needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    /// `"maj:min"`.
    pub device: String,
    /// Mount point, octal escapes decoded.
    pub mount: String,
    pub fs_type: String,
}

/// Parse `mountinfo` text (proc(5)): field 3 is `maj:min`, field 5 the mount
/// point, and the first field after the ` - ` separator the filesystem type.
/// Malformed lines are skipped.
#[must_use]
pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    text.lines().filter_map(parse_line).collect()
}

fn parse_line(line: &str) -> Option<MountEntry> {
    let (left, right) = line.split_once(" - ")?;
    let mut fields = left.split_ascii_whitespace();
    let device = fields.nth(2)?;
    let mount = fields.nth(1)?;
    let fs_type = right.split_ascii_whitespace().next()?;
    Some(MountEntry {
        device: device.to_owned(),
        mount: unescape(mount),
        fs_type: fs_type.to_owned(),
    })
}

/// Decode the kernel's `\ooo` octal escapes (space, tab, newline, backslash).
fn unescape(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && let Some(oct) = bytes.get(i + 1..i + 4)
            && oct.iter().all(|b| (b'0'..=b'7').contains(b))
            && let Ok(v) = u8::from_str_radix(std::str::from_utf8(oct).unwrap_or(""), 8)
        {
            out.push(v);
            i += 4;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Keep real filesystems only and, per device, the shortest mount path (a
/// bind mount of a device already listed is the same space). Sorted by path.
#[must_use]
pub fn select(entries: Vec<MountEntry>) -> Vec<MountEntry> {
    let mut by_device: HashMap<String, MountEntry> = HashMap::new();
    for e in entries {
        if !REAL_FS.contains(&e.fs_type.as_str()) {
            continue;
        }
        match by_device.get(&e.device) {
            Some(kept) if (kept.mount.len(), &kept.mount) <= (e.mount.len(), &e.mount) => {}
            _ => {
                by_device.insert(e.device.clone(), e);
            }
        }
    }
    let mut out: Vec<MountEntry> = by_device.into_values().collect();
    out.sort_by(|a, b| a.mount.cmp(&b.mount));
    out
}

/// Cut `mounts` so its serialized JSON array is at most [`MAX_MOUNTS_BYTES`].
/// Returns the kept prefix and whether anything was cut.
fn cap(mounts: Vec<DiskMount>) -> (Vec<DiskMount>, bool) {
    // `[` and `]`, then each element plus a `,` separator after the first.
    let mut size: usize = 2;
    let mut keep = mounts.len();
    for (i, m) in mounts.iter().enumerate() {
        let len = serde_json::to_vec(m).map_or(usize::MAX, |v| v.len());
        let add = len.saturating_add(usize::from(i > 0));
        if size.saturating_add(add) > MAX_MOUNTS_BYTES {
            keep = i;
            break;
        }
        size += add;
    }
    let truncated = keep < mounts.len();
    let mut mounts = mounts;
    mounts.truncate(keep);
    (mounts, truncated)
}

/// Any unsigned `statvfs` field as `u64` (the libc types differ by target).
fn to_u64<T: Into<u64>>(v: T) -> u64 {
    v.into()
}

fn measure(e: MountEntry) -> Result<DiskMount, nix::Error> {
    let st = nix::sys::statvfs::statvfs(e.mount.as_str())?;
    let frsize = to_u64(st.fragment_size());
    let blocks = to_u64(st.blocks());
    let bfree = to_u64(st.blocks_free());
    let files = to_u64(st.files());
    Ok(DiskMount {
        total_bytes: blocks.saturating_mul(frsize),
        used_bytes: blocks.saturating_sub(bfree).saturating_mul(frsize),
        avail_bytes: to_u64(st.blocks_available()).saturating_mul(frsize),
        inodes_total: files,
        inodes_used: files.saturating_sub(to_u64(st.files_free())),
        mount: e.mount,
        fs_type: e.fs_type,
        device: e.device,
    })
}

/// Measure every selected mount in `mountinfo`. A mount whose `statvfs`
/// fails (unmounted since the read, permission) is skipped and logged; the
/// op fails only when every selected mount fails.
fn collect(mountinfo: &str) -> Result<ObserveResult, AgentError> {
    let selected = select(parse_mountinfo(mountinfo));
    let wanted = selected.len();
    let mut mounts = Vec::with_capacity(wanted);
    for e in selected {
        let path = e.mount.clone();
        match measure(e) {
            Ok(m) => mounts.push(m),
            Err(err) => {
                tracing::warn!(mount = %path, error = %err, "statvfs failed; mount skipped")
            }
        }
    }
    if wanted > 0 && mounts.is_empty() {
        return Err(AgentError::Internal("statvfs failed".into()));
    }
    let (mounts, truncated) = cap(mounts);
    Ok(ObserveResult::DiskUsage { mounts, truncated })
}

/// Set while a `DiskUsage` blocking thread runs, cleared by that thread.
static IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// Read `/proc/1/mountinfo` and measure each real filesystem, off the async
/// workers and within 4.5 s. `Busy` while an earlier call's thread is still
/// running.
pub async fn disk_usage() -> Result<ObserveResult, AgentError> {
    single_flight(&IN_FLIGHT, TIMEOUT, || {
        let text = std::fs::read_to_string(MOUNTINFO)
            .map_err(|e| AgentError::Internal(format!("read {MOUNTINFO}: {e}")))?;
        collect(&text)
    })
    .await
}

/// Clears the in-flight flag when dropped: when the blocking closure ends,
/// or when the closure is dropped without running.
struct InFlight(&'static AtomicBool);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Runs `f` on a blocking thread under `timeout`, at most one at a time per
/// `flag`. On a timeout the thread keeps running and keeps the flag set
/// until it returns; calls meanwhile fail fast with `Busy`.
async fn single_flight<T, F>(
    flag: &'static AtomicBool,
    timeout: Duration,
    f: F,
) -> Result<T, AgentError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, AgentError> + Send + 'static,
{
    if flag
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return Err(AgentError::Busy);
    }
    let guard = InFlight(flag);
    let task = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        f()
    });
    match tokio::time::timeout(timeout, task).await {
        Ok(Ok(result)) => result,
        Ok(Err(join)) => Err(AgentError::Internal(format!("disk usage task: {join}"))),
        Err(_) => Err(AgentError::Timeout),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASIC: &str = include_str!("fixtures/mountinfo/basic.txt");
    const BIND_AND_ESCAPES: &str = include_str!("fixtures/mountinfo/bind_and_escapes.txt");

    fn mounts(entries: &[MountEntry]) -> Vec<&str> {
        entries.iter().map(|e| e.mount.as_str()).collect()
    }

    #[test]
    fn mountinfo_parses_device_mount_and_fs_type() {
        let all = parse_mountinfo(BASIC);
        assert_eq!(all.len(), 10);
        assert_eq!(
            all[0],
            MountEntry {
                device: "252:1".into(),
                mount: "/".into(),
                fs_type: "ext4".into(),
            }
        );
        assert_eq!(all[7].fs_type, "overlay");
        assert_eq!(all[8].fs_type, "nfs");
    }

    #[test]
    fn mountinfo_unescapes_and_dedups_by_device() {
        let all = parse_mountinfo(BIND_AND_ESCAPES);
        assert_eq!(all[3].mount, "/mnt/my disk");
        assert_eq!(all[4].mount, "/srv/my disk/tab\tand\\slash");
        assert_eq!(all[5].mount, "/mnt/zfs\npool");

        let kept = select(all);
        // `/var/lib/docker` and `/srv/api/data` are binds of `/`'s device.
        assert_eq!(mounts(&kept), ["/", "/mnt/my disk", "/mnt/zfs\npool"]);
        assert_eq!(kept[0].device, "252:1");
        assert_eq!(kept[1].device, "8:17");
    }

    #[test]
    fn select_drops_pseudo_fs() {
        let kept = select(parse_mountinfo(BASIC));
        assert_eq!(
            mounts(&kept),
            ["/", "/boot/efi", "/mnt/data", "/srv/scratch"]
        );
        for e in &kept {
            assert!(REAL_FS.contains(&e.fs_type.as_str()), "{e:?}");
        }
    }

    #[test]
    fn parse_skips_malformed_lines() {
        let text = "garbage\n\n1 2 3:4 / /x rw - \n5 6 7:8 / /ok rw - ext4 /dev/x rw\n";
        assert_eq!(mounts(&parse_mountinfo(text)), ["/ok"]);
    }

    fn synthetic(i: usize) -> DiskMount {
        DiskMount {
            mount: format!("/srv/volume-{i:05}"),
            fs_type: "ext4".into(),
            device: format!("8:{i}"),
            total_bytes: 160_000_000_000,
            used_bytes: 58_000_000_000,
            avail_bytes: 102_000_000_000,
            inodes_total: 10_000_000,
            inodes_used: 400_000,
        }
    }

    #[test]
    fn output_is_capped_at_64k() {
        let all: Vec<DiskMount> = (0..2_000).map(synthetic).collect();
        let (kept, truncated) = cap(all);
        assert!(truncated);
        let bytes = serde_json::to_vec(&kept).unwrap().len();
        assert!(bytes <= MAX_MOUNTS_BYTES, "{bytes} bytes");
        // Not cut more than needed: one more mount would not fit.
        let one_more = serde_json::to_vec(&synthetic(0)).unwrap().len() + 1;
        assert!(bytes + one_more > MAX_MOUNTS_BYTES, "{bytes} bytes");
        assert_eq!(kept[0], synthetic(0));
    }

    #[test]
    fn small_output_is_not_truncated() {
        let all: Vec<DiskMount> = (0..3).map(synthetic).collect();
        let (kept, truncated) = cap(all.clone());
        assert!(!truncated);
        assert_eq!(kept, all);
    }

    #[test]
    fn collect_measures_real_mounts_and_skips_missing_ones() {
        // `/` exists everywhere; the second mount point does not.
        let text = "1 0 252:1 / / rw - ext4 /dev/vda1 rw\n\
                    2 1 252:2 / /nonexistent-aio-ops-mount rw - ext4 /dev/vda2 rw\n";
        let ObserveResult::DiskUsage { mounts, truncated } = collect(text).unwrap();
        assert!(!truncated);
        assert_eq!(mounts.len(), 1);
        let m = &mounts[0];
        assert_eq!((m.mount.as_str(), m.device.as_str()), ("/", "252:1"));
        assert!(m.total_bytes > 0);
        assert!(m.used_bytes + m.avail_bytes <= m.total_bytes);
    }

    #[test]
    fn collect_fails_when_every_statvfs_fails() {
        let text = "2 1 252:2 / /nonexistent-aio-ops-mount rw - ext4 /dev/vda2 rw\n";
        assert_eq!(
            collect(text),
            Err(AgentError::Internal("statvfs failed".into()))
        );
    }

    #[tokio::test]
    async fn single_flight_is_busy_while_a_timed_out_call_still_runs() {
        static FLAG: AtomicBool = AtomicBool::new(false);
        let short = Duration::from_millis(50);
        let (release, wait) = std::sync::mpsc::channel::<()>();

        // A hung statvfs: the closure blocks past the timeout.
        let first = single_flight(&FLAG, short, move || {
            wait.recv().ok();
            Ok(1)
        })
        .await;
        assert_eq!(first, Err(AgentError::Timeout));

        // Its thread still runs, so no second thread is started.
        let ran = std::sync::Arc::new(AtomicBool::new(false));
        let r = ran.clone();
        let second = single_flight(&FLAG, short, move || {
            r.store(true, Ordering::SeqCst);
            Ok(2)
        })
        .await;
        assert_eq!(second, Err(AgentError::Busy));
        assert!(!ran.load(Ordering::SeqCst));

        // Once the hung thread returns, the flag clears and calls run again.
        release.send(()).unwrap();
        let mut cleared = false;
        for _ in 0..200 {
            if !FLAG.load(Ordering::Acquire) {
                cleared = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(cleared, "flag cleared by the blocking thread");
        assert_eq!(single_flight(&FLAG, short, || Ok(3)).await, Ok(3));
        assert!(!FLAG.load(Ordering::Acquire), "cleared after a normal call");
    }

    #[tokio::test]
    async fn single_flight_clears_after_an_error() {
        static FLAG: AtomicBool = AtomicBool::new(false);
        let t = Duration::from_secs(5);
        let err = single_flight::<u8, _>(&FLAG, t, || Err(AgentError::Internal("x".into()))).await;
        assert_eq!(err, Err(AgentError::Internal("x".into())));
        assert_eq!(single_flight(&FLAG, t, || Ok(1u8)).await, Ok(1));
    }

    #[test]
    fn collect_with_no_real_mounts_is_empty() {
        let text = "1 0 0:21 / /proc rw - proc proc rw\n";
        assert_eq!(
            collect(text),
            Ok(ObserveResult::DiskUsage {
                mounts: Vec::new(),
                truncated: false
            })
        );
    }
}
