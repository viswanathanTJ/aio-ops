//! The backup lane's `backup.sock` wiring (Task 9): `BackupExt::serve_on`
//! serves the worker protocol with the state's nonce registry and job
//! specs, and startup without the worker user leaves backups unavailable.

mod common;

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use aio_ops_backup::ids::new_id;
use aio_ops_backup::nonce::NonceRegistry;
use aio_ops_backup::socket::{self, WorkerEvent};
use aio_ops_backup::worker_proto::{
    DestOutcome, DestinationWire, JobDestination, JobKind, JobSpec,
};
use aio_ops_proto::secret::SecretString;
use aio_ops_server::tasks;
use aio_ops_test_support::fake_worker::FakeWorker;

fn spec(job_id: &str, password: &str) -> JobSpec {
    let dest = |id: &str| JobDestination {
        dest_id: id.into(),
        config: DestinationWire::Local {
            path: PathBuf::from(format!("/var/backups/aio-ops/{id}")),
        },
    };
    JobSpec {
        job_id: job_id.into(),
        kind: JobKind::Backup,
        password: SecretString::from(password),
        destinations: vec![dest("local"), dest("second")],
        sources: vec![PathBuf::from("/srv/app")],
        excludes: vec![],
        deny: vec!["/home/*/.ssh".into()],
        tags: vec!["plan:P1".into()],
        keep: None,
    }
}

#[tokio::test]
async fn serve_on_serves_the_worker_protocol() {
    let dir = tempfile::tempdir().unwrap();
    let st = common::state(dir.path(), "https://ops.example.com").await;
    assert!(!st.backup.worker_available());
    let meta = std::fs::metadata(dir.path()).unwrap();
    let path = dir.path().join("backup.sock");
    let listener = socket::bind(&path, meta.gid()).unwrap();
    st.backup.serve_on(listener, meta.uid());
    assert!(st.backup.worker_available());

    let job_id = new_id();
    let password: String = NonceRegistry::generate()
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut link = st.backup.jobs.offer(spec(&job_id, &password)).unwrap();
    let nonce = NonceRegistry::generate().unwrap();
    st.backup.nonces.register(&job_id, *nonce);

    let failed = DestOutcome::Failed {
        auth_expired: true,
        error: "denied".into(),
        saved: None,
    };
    let worker = tokio::spawn({
        let path = path.clone();
        let nonce = nonce.to_vec();
        let failed = failed.clone();
        async move { FakeWorker::connect(&path, &nonce, vec![failed]).await }
    });

    let mut events = Vec::new();
    while let Some(e) = link.recv().await {
        events.push(e);
    }
    let run = worker.await.unwrap().unwrap();
    assert_eq!(run.spec.job_id, job_id);
    assert_eq!(run.spec.password.expose(), password);
    assert!(!run.cancelled);
    let results: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            WorkerEvent::DestResult { dest_id, outcome } => Some((dest_id.as_str(), outcome)),
            _ => None,
        })
        .collect();
    assert_eq!(
        results,
        vec![("local", &failed), ("second", &DestOutcome::Unchanged)]
    );
    assert_eq!(events.first(), Some(&WorkerEvent::Connected));
    assert_eq!(events.last(), Some(&WorkerEvent::Done));

    // The nonce was single use.
    let replay = FakeWorker::connect(&path, &nonce[..], vec![]).await;
    assert_eq!(
        replay.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn startup_without_worker_user_leaves_backups_unavailable() {
    if socket::worker_identity().unwrap().is_some() {
        // A host with the worker user installed binds the real socket path.
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let st = common::state(dir.path(), "https://ops.example.com").await;
    tasks::startup(&st).await.unwrap();
    assert!(!st.backup.worker_available());
}
