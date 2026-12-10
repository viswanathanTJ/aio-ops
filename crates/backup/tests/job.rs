//! The job driver (Task 11): spec offered and nonce registered before
//! `WorkerStart`, every early exit withdraws the spec and the nonce, and
//! every wait is bounded. A scripted [`AgentPort`] stands in for the agent
//! and a hand-rolled worker speaks the real protocol on a temp socket.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aio_ops_backup::agent::{AgentFailure, AgentPort, BoxFuture};
use aio_ops_backup::job::{JobDriver, JobEnd, JobError, JobLimits, StartParams};
use aio_ops_backup::nonce::NonceRegistry;
use aio_ops_backup::socket::{self, ServeOptions, WorkerJobs};
use aio_ops_backup::worker_proto::{
    DestOutcome, DestinationWire, JobDestination, JobKind, JobSpec, ServerMsg, WorkerMsg,
    read_frame, write_frame,
};
use aio_ops_core::SystemClock;
use aio_ops_proto::AgentError;
use aio_ops_proto::backup::{BackupOp, BackupResult, JobPhase, JobState};
use aio_ops_proto::secret::{SecretBytes, SecretString};
use tokio::net::UnixStream;
use tokio::sync::watch;

const FAST: JobLimits = JobLimits {
    connect: Duration::from_millis(400),
    overall: Duration::from_millis(1500),
    poll: Duration::from_millis(50),
    grace: Duration::from_millis(200),
};

/// How the scripted agent answers `WorkerStart`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Start {
    Ok,
    Busy,
    /// Before answering, a worker presents the nonce; the spec must already
    /// be waiting.
    ConnectFirst,
}

struct Agent {
    start: Start,
    sock: PathBuf,
    phase: JobPhase,
    nonce: Mutex<Option<Vec<u8>>>,
    ops: Mutex<Vec<&'static str>>,
    early: Mutex<Option<WorkerRun>>,
}

impl Agent {
    fn new(start: Start, sock: &Path, phase: JobPhase) -> Arc<Self> {
        Arc::new(Self {
            start,
            sock: sock.to_owned(),
            phase,
            nonce: Mutex::new(None),
            ops: Mutex::new(Vec::new()),
            early: Mutex::new(None),
        })
    }

    fn nonce(&self) -> Vec<u8> {
        self.nonce
            .lock()
            .unwrap()
            .clone()
            .expect("WorkerStart seen")
    }

    fn ops(&self) -> Vec<&'static str> {
        self.ops.lock().unwrap().clone()
    }
}

impl AgentPort for Agent {
    fn call(&self, op: BackupOp) -> BoxFuture<'_, Result<BackupResult, AgentFailure>> {
        Box::pin(async move {
            self.ops.lock().unwrap().push(op.name());
            match op {
                BackupOp::WorkerStart(s) => {
                    *self.nonce.lock().unwrap() = Some(s.nonce.expose().to_vec());
                    match self.start {
                        Start::Busy => Err(AgentFailure::Agent(AgentError::Busy)),
                        Start::Ok => Ok(BackupResult::Started { job_id: s.job_id }),
                        Start::ConnectFirst => {
                            let run = worker(&self.sock, s.nonce.expose(), Script::Report).await;
                            *self.early.lock().unwrap() = Some(run);
                            Ok(BackupResult::Started { job_id: s.job_id })
                        }
                    }
                }
                BackupOp::JobStatus { job_id } => Ok(BackupResult::Job(JobState {
                    job_id,
                    state: self.phase,
                    exit_status: None,
                    memory_peak_bytes: None,
                    stderr_tail: String::new(),
                })),
                _ => Ok(BackupResult::Done),
            }
        })
    }
}

/// What the hand-rolled worker does once it has the spec.
#[derive(Clone, Copy)]
enum Script {
    /// One `Unchanged` per destination, then `Done`.
    Report,
    /// Nothing; waits for the server.
    Hang,
}

#[derive(Debug)]
struct WorkerRun {
    got_spec: bool,
    cancelled: bool,
}

async fn worker(sock: &Path, nonce: &[u8], script: Script) -> WorkerRun {
    let mut s = UnixStream::connect(sock).await.unwrap();
    write_frame(
        &mut s,
        &WorkerMsg::Hello {
            nonce: SecretBytes::from(nonce),
        },
    )
    .await
    .unwrap();
    let spec = match tokio::time::timeout(
        Duration::from_secs(5),
        read_frame::<_, ServerMsg>(&mut s),
    )
    .await
    {
        Ok(Ok(Some(ServerMsg::Job(spec)))) => spec,
        _ => {
            return WorkerRun {
                got_spec: false,
                cancelled: false,
            };
        }
    };
    if let Script::Report = script {
        for d in &spec.destinations {
            let m = WorkerMsg::DestResult {
                dest_id: d.dest_id.clone(),
                outcome: DestOutcome::Unchanged,
            };
            write_frame(&mut s, &m).await.unwrap();
        }
        write_frame(&mut s, &WorkerMsg::Done).await.unwrap();
    }
    let mut cancelled = false;
    while let Ok(Ok(Some(m))) =
        tokio::time::timeout(Duration::from_secs(5), read_frame::<_, ServerMsg>(&mut s)).await
    {
        cancelled |= matches!(m, ServerMsg::Cancel);
    }
    WorkerRun {
        got_spec: true,
        cancelled,
    }
}

async fn wait_nonce(a: &Agent) -> Vec<u8> {
    loop {
        let n = a.nonce.lock().unwrap().clone();
        if let Some(n) = n {
            return n;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    sock: PathBuf,
    jobs: Arc<WorkerJobs>,
    nonces: Arc<NonceRegistry>,
}

impl Harness {
    fn driver<'a>(&'a self, agent: &'a dyn AgentPort) -> JobDriver<'a> {
        JobDriver {
            agent,
            jobs: &self.jobs,
            nonces: &self.nonces,
        }
    }
}

async fn harness() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("backup.sock");
    let listener = socket::bind(&sock, nix::unistd::getgid().as_raw()).unwrap();
    let jobs = Arc::new(WorkerJobs::new());
    let nonces = Arc::new(NonceRegistry::new(Arc::new(SystemClock)));
    tokio::spawn(socket::serve(
        listener,
        nonces.clone(),
        jobs.clone(),
        ServeOptions::new(nix::unistd::getuid().as_raw()),
    ));
    Harness {
        _dir: dir,
        sock,
        jobs,
        nonces,
    }
}

fn probe_spec() -> JobSpec {
    let mut pw = [0u8; 16];
    getrandom::fill(&mut pw).unwrap();
    let pw: String = pw.iter().map(|b| format!("{b:02x}")).collect();
    JobSpec {
        job_id: aio_ops_backup::ids::new_id(),
        kind: JobKind::Probe,
        password: SecretString::from(pw),
        destinations: vec![JobDestination {
            dest_id: "D1".into(),
            config: DestinationWire::Local {
                path: PathBuf::from("/var/backups/aio-ops/aio-ops"),
            },
        }],
        sources: vec![],
        excludes: vec![],
        deny: vec![],
        tags: vec![],
        keep: None,
    }
}

#[tokio::test]
async fn spec_and_nonce_ready_before_worker_start() {
    let h = harness().await;
    let agent = Agent::new(Start::ConnectFirst, &h.sock, JobPhase::Running);
    let report = h
        .driver(agent.as_ref())
        .run(probe_spec(), StartParams::default(), FAST, None, |_| {})
        .await
        .unwrap();
    assert!(agent.early.lock().unwrap().as_ref().unwrap().got_spec);
    assert_eq!(report.end, JobEnd::Done);
    assert_eq!(report.outcome("D1"), Some(&DestOutcome::Unchanged));
}

#[tokio::test]
async fn results_collected_until_done() {
    let h = harness().await;
    // The fake agent says the unit already succeeded on the first poll;
    // the driver still waits for the worker's frames.
    let agent = Agent::new(Start::Ok, &h.sock, JobPhase::Succeeded);
    let a = agent.clone();
    let sock = h.sock.clone();
    let w = tokio::spawn(async move {
        let n = wait_nonce(&a).await;
        worker(&sock, &n, Script::Report).await
    });
    let mut events = 0;
    let report = h
        .driver(agent.as_ref())
        .run(probe_spec(), StartParams::default(), FAST, None, |_| {
            events += 1
        })
        .await
        .unwrap();
    assert_eq!(report.end, JobEnd::Done);
    assert_eq!(report.results.len(), 1);
    assert!(events >= 3, "Connected, DestResult and Done reach on_event");
    assert!(!w.await.unwrap().cancelled);
}

#[tokio::test]
async fn busy_start_withdraws_spec_and_nonce() {
    let h = harness().await;
    let agent = Agent::new(Start::Busy, &h.sock, JobPhase::Running);
    let err = h
        .driver(agent.as_ref())
        .run(probe_spec(), StartParams::default(), FAST, None, |_| {})
        .await
        .unwrap_err();
    assert!(matches!(err, JobError::Busy), "{err:?}");
    let late = worker(&h.sock, &agent.nonce(), Script::Report).await;
    assert!(
        !late.got_spec,
        "a worker got the spec after a refused start"
    );
}

#[tokio::test]
async fn never_connected_is_bounded_and_cancels_the_unit() {
    let h = harness().await;
    let agent = Agent::new(Start::Ok, &h.sock, JobPhase::Running);
    let t = std::time::Instant::now();
    let report = h
        .driver(agent.as_ref())
        .run(probe_spec(), StartParams::default(), FAST, None, |_| {})
        .await
        .unwrap();
    assert_eq!(report.end, JobEnd::NeverConnected);
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    assert!(agent.ops().contains(&"Backup.JobCancel"));
    let late = worker(&h.sock, &agent.nonce(), Script::Report).await;
    assert!(!late.got_spec);
}

#[tokio::test]
async fn cancel_before_connect_drops_the_pending_spec() {
    let h = harness().await;
    let agent = Agent::new(Start::Ok, &h.sock, JobPhase::Running);
    let (tx, rx) = watch::channel(false);
    let a = agent.clone();
    let canceller = tokio::spawn(async move {
        wait_nonce(&a).await;
        tx.send(true).unwrap();
        tx
    });
    let report = h
        .driver(agent.as_ref())
        .run(
            probe_spec(),
            StartParams::default(),
            JobLimits {
                connect: Duration::from_secs(10),
                overall: Duration::from_secs(10),
                ..FAST
            },
            Some(rx),
            |_| {},
        )
        .await
        .unwrap();
    let _tx = canceller.await.unwrap();
    assert_eq!(report.end, JobEnd::Cancelled);
    assert!(agent.ops().contains(&"Backup.JobCancel"));
    let late = worker(&h.sock, &agent.nonce(), Script::Report).await;
    assert!(
        !late.got_spec,
        "the worker got secrets after an early cancel"
    );
}

#[tokio::test]
async fn overall_timeout_cancels_a_connected_worker() {
    let h = harness().await;
    let agent = Agent::new(Start::Ok, &h.sock, JobPhase::Running);
    let a = agent.clone();
    let sock = h.sock.clone();
    let w = tokio::spawn(async move {
        let n = wait_nonce(&a).await;
        worker(&sock, &n, Script::Hang).await
    });
    let t = std::time::Instant::now();
    let report = h
        .driver(agent.as_ref())
        .run(probe_spec(), StartParams::default(), FAST, None, |_| {})
        .await
        .unwrap();
    assert_eq!(report.end, JobEnd::TimedOut);
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    let run = w.await.unwrap();
    assert!(run.got_spec);
    assert!(run.cancelled, "the worker was not told to cancel");
}
