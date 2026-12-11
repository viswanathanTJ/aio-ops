// Owned by M1 (contracts §h). Other lanes: do not edit.
//! Scenario-driven answers for the `Observe` op group.
//!
//! `DiskUsage` scenarios (names mirrored in `e2e/fixtures/scenarios/observe.ts`):
//! - `disk_full`: `/` at 97 % (155.2 of 160 GB), `/mnt/data` as by default;
//! - `error`: `Internal("statvfs failed")`;
//! - anything else, `default` included: `/` 58 of 160 GB and `/mnt/data` 84 of 100 GB.

use aio_ops_proto::AgentError;
use aio_ops_proto::observe::{DiskMount, ObserveOp, ObserveResult};

const GB: u64 = 1_000_000_000;

fn mount(path: &str, device: &str, fs_type: &str, total: u64, used: u64) -> DiskMount {
    let inodes_total = total / 16_384;
    DiskMount {
        mount: path.to_owned(),
        fs_type: fs_type.to_owned(),
        device: device.to_owned(),
        total_bytes: total,
        used_bytes: used,
        avail_bytes: total - used,
        inodes_total,
        inodes_used: inodes_total / 10,
    }
}

fn disk_usage(scenario: &str) -> Result<ObserveResult, AgentError> {
    let root_used = match scenario {
        "error" => return Err(AgentError::Internal("statvfs failed".into())),
        // 97 % exactly: 155.2 GB of 160 GB.
        "disk_full" => 1_552 * GB / 10,
        _ => 58 * GB,
    };
    Ok(ObserveResult::DiskUsage {
        mounts: vec![
            mount("/", "252:1", "ext4", 160 * GB, root_used),
            mount("/mnt/data", "8:16", "xfs", 100 * GB, 84 * GB),
        ],
        truncated: false,
    })
}

/// Answer one `Observe` op as the named scenario says (`"default"` when none is set).
pub fn handle(op: ObserveOp, scenario: &str) -> Result<ObserveResult, AgentError> {
    match op {
        ObserveOp::DiskUsage => disk_usage(scenario),
    }
}
