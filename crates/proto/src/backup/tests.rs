use super::*;
use crate::rooted::RootedPath;
use crate::secret::SecretBytes;
use crate::{Op, OpResult};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::json;

const JOB: &str = "01JF3Q9V7K2M4N6P8R0S1T2W3X";

/// A 32-byte nonce built at run time (never a literal in the source).
fn nonce_bytes() -> Vec<u8> {
    (0u8..32)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect()
}

fn worker_start() -> WorkerStart {
    WorkerStart {
        job_id: JOB.into(),
        kind: WorkerKind::Backup,
        sources: vec![
            Source::Path(RootedPath {
                root_id: 2,
                rel: "app/data".into(),
            }),
            Source::SelfData { job_id: JOB.into() },
        ],
        local_repos: vec![LocalRepo {
            root_id: 0,
            name: "main".into(),
        }],
        include_local_key: false,
        nonce: SecretBytes::from(nonce_bytes()),
    }
}

fn every_op() -> Vec<BackupOp> {
    vec![
        BackupOp::BackupRoots,
        BackupOp::WorkerStart(worker_start()),
        BackupOp::JobStatus { job_id: JOB.into() },
        BackupOp::JobCancel { job_id: JOB.into() },
        BackupOp::StagingRemove { job_id: JOB.into() },
        BackupOp::SelfCopyPrepare { job_id: JOB.into() },
    ]
}

fn every_result() -> Vec<BackupResult> {
    let mut out = vec![
        BackupResult::Roots {
            backup_roots: vec!["/srv".into(), "/opt".into()],
            local_repo_roots: vec!["/var/backups/aio-ops".into()],
            deny: vec!["/etc/aio-ops".into()],
        },
        BackupResult::Started { job_id: JOB.into() },
        BackupResult::Done,
    ];
    for state in [
        JobPhase::Starting,
        JobPhase::Running,
        JobPhase::Succeeded,
        JobPhase::Failed,
        JobPhase::Cancelled,
        JobPhase::Unknown,
    ] {
        out.push(BackupResult::Job(JobState {
            job_id: JOB.into(),
            state,
            exit_status: Some(1),
            memory_peak_bytes: Some(1 << 20),
            stderr_tail: "tail".into(),
        }));
    }
    out
}

#[test]
fn wire_shape_worker_start() {
    let op = Op::Backup(BackupOp::WorkerStart(worker_start()));
    let golden = json!({
        "type": "Backup",
        "op": "WorkerStart",
        "job_id": JOB,
        "kind": "Backup",
        "sources": [
            {"Path": {"root_id": 2, "rel": "app/data"}},
            {"SelfData": {"job_id": JOB}},
        ],
        "local_repos": [{"root_id": 0, "name": "main"}],
        "include_local_key": false,
        "nonce": STANDARD.encode(nonce_bytes()),
    });
    assert_eq!(serde_json::to_value(&op).unwrap(), golden);
    let back: Op = serde_json::from_value(golden).unwrap();
    assert_eq!(back, op);
}

#[test]
fn wire_shape_simple_ops_and_results() {
    assert_eq!(
        serde_json::to_string(&Op::Backup(BackupOp::BackupRoots)).unwrap(),
        r#"{"type":"Backup","op":"BackupRoots"}"#
    );
    assert_eq!(
        serde_json::to_string(&Op::Backup(BackupOp::JobStatus { job_id: JOB.into() })).unwrap(),
        format!(r#"{{"type":"Backup","op":"JobStatus","job_id":"{JOB}"}}"#)
    );
    assert_eq!(
        serde_json::to_string(&OpResult::Backup(BackupResult::Done)).unwrap(),
        r#"{"type":"Backup","result":"Done"}"#
    );
    let job = OpResult::Backup(BackupResult::Job(JobState {
        job_id: JOB.into(),
        state: JobPhase::Running,
        exit_status: None,
        memory_peak_bytes: None,
        stderr_tail: String::new(),
    }));
    assert_eq!(
        serde_json::to_value(&job).unwrap(),
        json!({
            "type": "Backup", "result": "Job", "job_id": JOB, "state": "Running",
            "exit_status": null, "memory_peak_bytes": null, "stderr_tail": "",
        })
    );
}

#[test]
fn nonce_never_in_debug() {
    let op = Op::Backup(BackupOp::WorkerStart(worker_start()));
    let dbg = format!("{op:?}");
    assert!(!dbg.contains(&STANDARD.encode(nonce_bytes())), "{dbg}");
    let raw = format!("{:?}", nonce_bytes());
    assert!(!dbg.contains(&raw[1..raw.len() - 1]), "{dbg}");
}

#[test]
fn unknown_fields_are_rejected() {
    let mut v = serde_json::to_value(Op::Backup(BackupOp::WorkerStart(worker_start()))).unwrap();
    v["extra"] = json!(1);
    assert!(serde_json::from_value::<Op>(v).is_err());
    let mut v = serde_json::to_value(Op::Backup(BackupOp::WorkerStart(worker_start()))).unwrap();
    v["local_repos"][0]["extra"] = json!(1);
    assert!(serde_json::from_value::<Op>(v).is_err());
    let bad = format!(r#"{{"type":"Backup","op":"JobCancel","job_id":"{JOB}","x":1}}"#);
    assert!(serde_json::from_str::<Op>(&bad).is_err());
    assert!(serde_json::from_str::<Op>(r#"{"type":"Backup","op":"Nope"}"#).is_err());
}

/// Serde ignores extra keys on a unit variant of an internally tagged enum
/// even with `deny_unknown_fields` (M0's `{"type":"Ping"}` behaves the same).
/// `BackupRoots` carries no data, so nothing can be smuggled through it.
#[test]
fn unit_op_tolerates_extra_keys() {
    let op: Op = serde_json::from_str(r#"{"type":"Backup","op":"BackupRoots","x":1}"#).unwrap();
    assert_eq!(op, Op::Backup(BackupOp::BackupRoots));
}

/// `RootedPath` is frozen and has no `deny_unknown_fields`: an extra key
/// inside `Source::Path` is ignored (documented on the module).
#[test]
fn rooted_path_tolerates_extra_keys() {
    let mut v = serde_json::to_value(Op::Backup(BackupOp::WorkerStart(worker_start()))).unwrap();
    v["sources"][0]["Path"]["extra"] = json!(1);
    assert!(serde_json::from_value::<Op>(v).is_ok());
}

#[test]
fn roundtrip_every_op_and_result() {
    for op in every_op() {
        let outer = Op::Backup(op);
        let text = serde_json::to_string(&outer).unwrap();
        assert_eq!(serde_json::from_str::<Op>(&text).unwrap(), outer, "{text}");
    }
    for r in every_result() {
        let outer = OpResult::Backup(r);
        let text = serde_json::to_string(&outer).unwrap();
        assert_eq!(
            serde_json::from_str::<OpResult>(&text).unwrap(),
            outer,
            "{text}"
        );
    }
    for kind in [WorkerKind::Backup, WorkerKind::Probe] {
        let text = serde_json::to_string(&kind).unwrap();
        assert_eq!(serde_json::from_str::<WorkerKind>(&text).unwrap(), kind);
    }
}

#[test]
fn idempotency_table() {
    for op in every_op() {
        let want = !matches!(op, BackupOp::WorkerStart(_));
        assert_eq!(op.is_idempotent(), want, "{}", op.name());
        assert_eq!(Op::Backup(op).is_idempotent(), want);
    }
}

#[test]
fn names_are_qualified() {
    let names: Vec<&str> = every_op().iter().map(BackupOp::name).collect();
    assert_eq!(
        names,
        [
            "Backup.BackupRoots",
            "Backup.WorkerStart",
            "Backup.JobStatus",
            "Backup.JobCancel",
            "Backup.StagingRemove",
            "Backup.SelfCopyPrepare",
        ]
    );
    assert_eq!(
        Op::Backup(BackupOp::BackupRoots).name(),
        "Backup.BackupRoots"
    );
}

#[test]
fn job_id_and_repo_name_validators() {
    let job_ids: &[(&str, bool)] = &[
        (JOB, true),
        ("01ARZ3NDEKTSV4RRFFQ69G5FAV", true),
        ("7ZZZZZZZZZZZZZZZZZZZZZZZZZ", true),
        ("8ZZZZZZZZZZZZZZZZZZZZZZZZZ", false), // overflows 128 bits
        ("01ARZ3NDEKTSV4RRFFQ69G5FA", false),  // 25
        ("01ARZ3NDEKTSV4RRFFQ69G5FAVV", false), // 27
        ("01arz3ndektsv4rrffq69g5fav", false), // lower case
        ("01ARZ3NDEKTSV4RRFFQ69G5FAI", false), // I
        ("01ARZ3NDEKTSV4RRFFQ69G5FAL", false), // L
        ("01ARZ3NDEKTSV4RRFFQ69G5FAO", false), // O
        ("01ARZ3NDEKTSV4RRFFQ69G5FAU", false), // U
        ("01ARZ3NDEKTSV4RRFFQ69G5F/V", false),
        ("../ARZ3NDEKTSV4RRFFQ69G5FAV", false),
        ("", false),
    ];
    for (s, ok) in job_ids {
        assert_eq!(validate_job_id(s), *ok, "{s:?}");
    }
    let n63 = format!("a{}", "b".repeat(62));
    let n64 = format!("a{}", "b".repeat(63));
    let names: &[(&str, bool)] = &[
        ("main", true),
        ("a", true),
        ("0", true),
        ("app-1", true),
        ("a-", true),
        (&n63, true),
        (&n64, false),
        ("", false),
        ("-a", false),
        ("Main", false),
        ("a_b", false),
        ("a.b", false),
        ("a/b", false),
        ("..", false),
        ("é", false),
    ];
    for (s, ok) in names {
        assert_eq!(validate_repo_name(s), *ok, "{s:?}");
    }
}
