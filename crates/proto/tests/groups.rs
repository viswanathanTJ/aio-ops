//! Lane op groups are nested under the outer `type` tag with their own inner
//! `op` tag. Lane enums ship empty, so the nested shape is proven with
//! test-only enums that mirror `Op`.

use aio_ops_proto::{Op, OpResult};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op")]
enum TestBackupOp {
    JobStatus { job_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
enum TestOp {
    Ping,
    Backup(TestBackupOp),
}

#[test]
fn nested_group_round_trips() {
    let json = r#"{"type":"Backup","op":"JobStatus","job_id":"j"}"#;
    let op: TestOp = serde_json::from_str(json).unwrap();
    assert_eq!(
        op,
        TestOp::Backup(TestBackupOp::JobStatus { job_id: "j".into() })
    );
    assert_eq!(serde_json::to_string(&op).unwrap(), json);
    assert_eq!(
        serde_json::to_string(&TestOp::Ping).unwrap(),
        r#"{"type":"Ping"}"#
    );
}

#[test]
fn unknown_inner_op_fails() {
    assert!(serde_json::from_str::<TestOp>(r#"{"type":"Backup","op":"Nope"}"#).is_err());
    assert!(serde_json::from_str::<TestOp>(r#"{"type":"Backup"}"#).is_err());
}

#[test]
fn empty_real_groups_reject_everything() {
    for group in ["Observe", "Deploy", "Vault", "Backup"] {
        let bare = format!(r#"{{"type":"{group}"}}"#);
        let with_op = format!(r#"{{"type":"{group}","op":"X"}}"#);
        assert!(serde_json::from_str::<Op>(&bare).is_err(), "{bare}");
        assert!(serde_json::from_str::<Op>(&with_op).is_err(), "{with_op}");
    }
}

#[test]
fn empty_real_results_reject_everything() {
    for group in ["Observe", "Deploy", "Vault", "Backup"] {
        let bare = format!(r#"{{"type":"{group}"}}"#);
        let with_result = format!(r#"{{"type":"{group}","result":"X"}}"#);
        assert!(serde_json::from_str::<OpResult>(&bare).is_err(), "{bare}");
        assert!(
            serde_json::from_str::<OpResult>(&with_result).is_err(),
            "{with_result}"
        );
    }
}

#[test]
fn m0_ops_still_parse() {
    assert_eq!(
        serde_json::from_str::<Op>(r#"{"type":"HostInfo"}"#).unwrap(),
        Op::HostInfo
    );
}
