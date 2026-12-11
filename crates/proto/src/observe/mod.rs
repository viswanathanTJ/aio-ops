// Owned by M1 (contracts §h). Other lanes: do not edit.
//! `Observe` op group: read-only host observations. The lane bumps its own
//! [`REV`] once per PR that changes an op or result.

use serde::{Deserialize, Serialize};

/// Lane revision, summed into `PROTOCOL_VERSION`. 1: `DiskUsage`.
pub const REV: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op")]
pub enum ObserveOp {
    /// Space and inode usage of every real filesystem, one entry per device.
    /// Takes no input.
    DiskUsage,
}

impl ObserveOp {
    /// Whether running the op twice has the same effect as running it once.
    #[must_use]
    pub fn is_idempotent(&self) -> bool {
        match self {
            Self::DiskUsage => true,
        }
    }

    /// Stable op name for the agent journal, qualified with the group
    /// (for example `Observe.SomeOp`), so `Op::name` can return it unchanged.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::DiskUsage => "Observe.DiskUsage",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result")]
pub enum ObserveResult {
    /// `truncated` is true when the agent cut `mounts` to keep the
    /// serialized list within its size cap.
    DiskUsage {
        mounts: Vec<DiskMount>,
        truncated: bool,
    },
}

/// One mounted real filesystem, as `statvfs` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskMount {
    /// Mount point (the shortest one for the device).
    pub mount: String,
    pub fs_type: String,
    /// Device as `"maj:min"`.
    pub device: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    /// Space available to unprivileged users.
    pub avail_bytes: u64,
    pub inodes_total: u64,
    pub inodes_used: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Op, OpResult, PROTOCOL_VERSION};

    fn mount() -> DiskMount {
        DiskMount {
            mount: "/".into(),
            fs_type: "ext4".into(),
            device: "8:1".into(),
            total_bytes: 100,
            used_bytes: 40,
            avail_bytes: 55,
            inodes_total: 10,
            inodes_used: 3,
        }
    }

    #[test]
    fn disk_usage_wire_shape() {
        let op = Op::Observe(ObserveOp::DiskUsage);
        let json = serde_json::to_string(&op).unwrap();
        assert_eq!(json, r#"{"type":"Observe","op":"DiskUsage"}"#);
        assert_eq!(serde_json::from_str::<Op>(&json).unwrap(), op);

        let res = OpResult::Observe(ObserveResult::DiskUsage {
            mounts: vec![mount()],
            truncated: false,
        });
        let json = serde_json::to_string(&res).unwrap();
        assert_eq!(
            json,
            r#"{"type":"Observe","result":"DiskUsage","mounts":[{"mount":"/","fs_type":"ext4","device":"8:1","total_bytes":100,"used_bytes":40,"avail_bytes":55,"inodes_total":10,"inodes_used":3}],"truncated":false}"#
        );
        assert_eq!(serde_json::from_str::<OpResult>(&json).unwrap(), res);
    }

    #[test]
    fn disk_usage_is_idempotent_and_named() {
        assert!(ObserveOp::DiskUsage.is_idempotent());
        assert_eq!(ObserveOp::DiskUsage.name(), "Observe.DiskUsage");
        assert_eq!(
            Op::Observe(ObserveOp::DiskUsage).name(),
            "Observe.DiskUsage"
        );
    }

    #[test]
    fn protocol_version_counts_observe_rev() {
        assert_eq!(REV, 1);
        // Relative to the core and the other lanes' revisions, so a bump of
        // any of them does not break this lane's test.
        assert_eq!(
            PROTOCOL_VERSION,
            crate::CORE_REV + REV + crate::deploy::REV + crate::vault::REV + crate::backup::REV
        );
    }
}
