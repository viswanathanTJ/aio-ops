//! Test-only driver for the M4 sandbox container test
//! (`deploy/test/m4/run.sh`); never shipped. It speaks the agent protocol on
//! `/run/aio-ops/agent.sock` (run it as uid `aio-ops`) and, for `job`, plays
//! the server's side of `backup.sock` (the server must be stopped; run it
//! with the supplementary group `aio-ops-backup`, as the server unit does).
//!
//! ```text
//! m4-agent-probe start-refused <root_id> <rel>
//!     WorkerStart with that one source; prints `refused <reason>`,
//!     `bad_request` or `started` (and exits 1 on `started`).
//! m4-agent-probe self-symlink <target>
//!     SelfCopyPrepare, then (as the server user) plant `aio-ops.db` in the
//!     job dir as a symlink to <target>, then WorkerStart with that
//!     SelfData source, then SelfCopyPrepare again, then StagingRemove.
//!     Prints `start <answer> again <answer>` and exits 1 when the start
//!     was accepted.
//! m4-agent-probe job --out DIR --repo NAME [--bind ROOT:REL]... SOURCE...
//!     One real backup job: SOURCEs (absolute paths) into the local repo
//!     NAME under local_repo_roots[0]; the WorkerStart binds every --bind.
//!     While the worker runs it writes to DIR: show.txt (`systemctl show`
//!     of the unit), cmdline-hits (how many /proc/*/cmdline hold the
//!     nonce), worker-status.txt (the worker's last /proc status),
//!     memory-events.txt (its cgroup's last memory.events) and nonce.txt
//!     (hex and base64 of the nonce, for the journal check);
//!     at the end result.txt (`key value` lines).
//! ```
//!
//! The nonce and the repository password are random per run.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aio_ops_backup::nonce::NonceRegistry;
use aio_ops_backup::socket::{self, ServeOptions, WorkerEvent, WorkerJobs};
use aio_ops_backup::worker_proto::{
    DestOutcome, DestinationWire, JobDestination, JobKind, JobSpec,
};
use aio_ops_proto::backup::{
    BackupOp, BackupResult, JobPhase, LocalRepo, Source, WorkerKind, WorkerStart,
};
use aio_ops_proto::rooted::RootedPath;
use aio_ops_proto::secret::{SecretBytes, SecretString};
use aio_ops_proto::{
    AgentError, Hello, Op, OpResult, Outcome, PROTOCOL_VERSION, Request, Response, encode_frame,
    frame_len,
};
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const AGENT_SOCKET: &str = "/run/aio-ops/agent.sock";
const LOCAL_REPO_ROOT: &str = "/var/backups/aio-ops";
const JOB_LIMIT: Duration = Duration::from_secs(1800);

type Res<T> = Result<T, String>;

async fn read_frame(s: &mut UnixStream) -> Res<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)
        .await
        .map_err(|e| format!("read: {e}"))?;
    let n = frame_len(len).map_err(|e| format!("frame: {e:?}"))?;
    let mut body = vec![0u8; n];
    s.read_exact(&mut body)
        .await
        .map_err(|e| format!("read: {e}"))?;
    Ok(body)
}

/// One `Backup` op on a fresh agent connection.
async fn call(op: BackupOp) -> Res<Result<BackupResult, AgentError>> {
    let mut s = UnixStream::connect(AGENT_SOCKET)
        .await
        .map_err(|e| format!("connect {AGENT_SOCKET}: {e}"))?;
    let hello = Hello {
        protocol: PROTOCOL_VERSION,
        version: "m4-agent-probe".to_owned(),
    };
    s.write_all(&encode_frame(&hello))
        .await
        .map_err(|e| e.to_string())?;
    let _their: Hello =
        serde_json::from_slice(&read_frame(&mut s).await?).map_err(|e| e.to_string())?;
    let req = Request {
        id: 1,
        op: Op::Backup(op),
    };
    s.write_all(&encode_frame(&req))
        .await
        .map_err(|e| e.to_string())?;
    let resp: Response =
        serde_json::from_slice(&read_frame(&mut s).await?).map_err(|e| e.to_string())?;
    Ok(match resp.outcome {
        Outcome::Ok(OpResult::Backup(r)) => Ok(r),
        Outcome::Ok(other) => return Err(format!("unexpected result {other:?}")),
        Outcome::Err(e) => Err(e),
    })
}

fn new_job_id() -> String {
    aio_ops_backup::ids::new_id()
}

fn unit_name(job_id: &str) -> String {
    format!("aio-ops-backup-{}.service", job_id.to_ascii_lowercase())
}

fn random(n: usize) -> Res<Vec<u8>> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn parse_rooted(s: &str) -> Res<RootedPath> {
    let (root, rel) = s.split_once(':').ok_or("expected ROOT:REL")?;
    Ok(RootedPath {
        root_id: root.parse().map_err(|_| "bad root id")?,
        rel: rel.to_owned(),
    })
}

async fn start_refused(root: &str, rel: &str) -> Res<ExitCode> {
    let start = WorkerStart {
        job_id: new_job_id(),
        kind: WorkerKind::Backup,
        sources: vec![Source::Path(parse_rooted(&format!("{root}:{rel}"))?)],
        local_repos: vec![],
        include_local_key: false,
        nonce: SecretBytes::from(random(32)?),
    };
    match call(BackupOp::WorkerStart(start)).await? {
        Err(AgentError::Refused(r)) => println!("refused {}", r.reason),
        Err(AgentError::BadRequest(_)) => println!("bad_request"),
        Err(e) => println!("error {e:?}"),
        Ok(r) => {
            println!("started {r:?}");
            return Ok(ExitCode::from(1));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn answer(r: &Result<BackupResult, AgentError>) -> String {
    match r {
        Err(AgentError::Refused(r)) => format!("refused:{}", r.reason),
        Err(AgentError::BadRequest(_)) => "bad_request".to_owned(),
        Err(e) => format!("error:{e:?}"),
        Ok(BackupResult::Started { .. }) => "started".to_owned(),
        Ok(r) => format!("ok:{r:?}"),
    }
}

async fn self_symlink(target: &str) -> Res<ExitCode> {
    let job_id = new_job_id();
    let prep = || BackupOp::SelfCopyPrepare {
        job_id: job_id.clone(),
    };
    if let Err(e) = call(prep()).await? {
        return Err(format!("SelfCopyPrepare: {e:?}"));
    }
    let link = PathBuf::from("/var/lib/aio-ops/self-copy")
        .join(&job_id)
        .join("aio-ops.db");
    std::os::unix::fs::symlink(target, &link).map_err(|e| format!("plant symlink: {e}"))?;
    let start = WorkerStart {
        job_id: job_id.clone(),
        kind: WorkerKind::Backup,
        sources: vec![Source::SelfData {
            job_id: job_id.clone(),
        }],
        local_repos: vec![],
        include_local_key: false,
        nonce: SecretBytes::from(random(32)?),
    };
    let started = call(BackupOp::WorkerStart(start)).await?;
    let again = call(prep()).await?;
    let _ = call(BackupOp::StagingRemove {
        job_id: job_id.clone(),
    })
    .await?;
    println!("start {} again {}", answer(&started), answer(&again));
    Ok(if matches!(started, Ok(BackupResult::Started { .. })) {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn cmdline_hits(needles: &[String]) -> usize {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return 0;
    };
    dir.filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter_map(|e| std::fs::read(e.path().join("cmdline")).ok())
        .filter(|c| {
            let text = String::from_utf8_lossy(c);
            needles.iter().any(|n| text.contains(n.as_str()))
        })
        .count()
}

fn show_value(unit: &str, prop: &str) -> Option<String> {
    let out = std::process::Command::new("systemctl")
        .args(["show", "-p", prop, "--value", unit])
        .output()
        .ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!v.is_empty()).then_some(v)
}

fn main_pid(unit: &str) -> Option<u32> {
    show_value(unit, "MainPID")?
        .parse()
        .ok()
        .filter(|p| *p != 0)
}

/// Polls `JobStatus` until the job is terminal.
async fn wait_terminal(job_id: &str) -> Res<Option<aio_ops_proto::backup::JobState>> {
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(120) {
        if let Ok(BackupResult::Job(s)) = call(BackupOp::JobStatus {
            job_id: job_id.to_owned(),
        })
        .await?
            && !matches!(s.state, JobPhase::Starting | JobPhase::Running)
        {
            return Ok(Some(s));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(None)
}

struct JobArgs {
    out: PathBuf,
    repo: String,
    binds: Vec<RootedPath>,
    sources: Vec<PathBuf>,
}

fn parse_job(args: &[String]) -> Res<JobArgs> {
    let mut out = None;
    let mut repo = None;
    let mut binds = Vec::new();
    let mut sources = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--out" => out = it.next().map(PathBuf::from),
            "--repo" => repo = it.next().cloned(),
            "--bind" => binds.push(parse_rooted(it.next().ok_or("--bind needs a value")?)?),
            s => sources.push(PathBuf::from(s)),
        }
    }
    Ok(JobArgs {
        out: out.ok_or("--out is required")?,
        repo: repo.ok_or("--repo is required")?,
        binds,
        sources,
    })
}

async fn job(a: JobArgs) -> Res<ExitCode> {
    let w = |name: &str, text: &str| -> Res<()> {
        std::fs::write(a.out.join(name), text).map_err(|e| format!("write {name}: {e}"))
    };
    let identity = socket::worker_identity()
        .map_err(|e| e.to_string())?
        .ok_or("no aio-ops-backup user")?;
    let listener = socket::bind(Path::new(socket::SOCKET_PATH), identity.gid)
        .map_err(|e| format!("bind {}: {e}", socket::SOCKET_PATH))?;
    let nonces = Arc::new(NonceRegistry::new(Arc::new(aio_ops_core::SystemClock)));
    let jobs = Arc::new(WorkerJobs::new());
    tokio::spawn(socket::serve(
        listener,
        nonces.clone(),
        jobs.clone(),
        ServeOptions::new(identity.uid),
    ));

    let job_id = new_job_id();
    let unit = unit_name(&job_id);
    let password = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random(32)?);
    let spec = JobSpec {
        job_id: job_id.clone(),
        kind: JobKind::Backup,
        password: SecretString::from(password),
        destinations: vec![JobDestination {
            dest_id: "local-probe".to_owned(),
            config: DestinationWire::Local {
                path: Path::new(LOCAL_REPO_ROOT).join(&a.repo),
            },
        }],
        sources: a.sources.clone(),
        excludes: vec![],
        deny: vec![],
        tags: vec!["m4-probe".to_owned()],
        keep: None,
    };
    let mut link = jobs.offer(spec).map_err(|e| format!("offer: {e:?}"))?;
    let nonce = random(32)?;
    let mut fixed = [0u8; 32];
    fixed.copy_from_slice(&nonce);
    nonces.register(&job_id, fixed);
    let needles = vec![
        hex(&nonce),
        base64::engine::general_purpose::STANDARD.encode(&nonce),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&nonce),
    ];
    w("nonce.txt", &(needles.join("\n") + "\n"))?;
    w("unit", &unit)?;

    let start = WorkerStart {
        job_id: job_id.clone(),
        kind: WorkerKind::Backup,
        sources: a.binds.iter().cloned().map(Source::Path).collect(),
        local_repos: vec![LocalRepo {
            root_id: 0,
            name: a.repo.clone(),
        }],
        include_local_key: false,
        nonce: SecretBytes::from(nonce),
    };
    // The agent frees a finished job's slot on its next watch tick: wait
    // out `Busy` as the server's queue would.
    let mut t0 = Instant::now();
    loop {
        match call(BackupOp::WorkerStart(start.clone())).await? {
            Ok(BackupResult::Started { .. }) => break,
            Err(AgentError::Busy) if t0.elapsed() < Duration::from_secs(60) => {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            other => return Err(format!("WorkerStart: {other:?}")),
        }
    }
    t0 = Instant::now();

    let mut captured = false;
    let mut results: Vec<(String, DestOutcome)> = Vec::new();
    let mut done = false;
    let mut hits = 0usize;
    let mut status_text = String::new();
    let mut pid = None;
    let mut cgroup: Option<String> = None;
    let mut events_text = String::new();
    let mut sample = tokio::time::interval(Duration::from_millis(200));
    loop {
        if t0.elapsed() > JOB_LIMIT {
            return Err("job took too long".to_owned());
        }
        tokio::select! {
            ev = link.recv() => match ev {
                Some(WorkerEvent::Connected) => {}
                Some(WorkerEvent::DestResult { dest_id, outcome }) => results.push((dest_id, outcome)),
                Some(WorkerEvent::Progress { .. }) => {}
                Some(WorkerEvent::Done) => { done = true; break; }
                None => break,
            },
            _ = sample.tick() => {
                if pid.is_none() {
                    pid = main_pid(&unit);
                }
                if let Some(p) = pid {
                    if let Ok(s) = std::fs::read_to_string(format!("/proc/{p}/status")) {
                        status_text = s;
                    }
                    if cgroup.is_none() {
                        cgroup = show_value(&unit, "ControlGroup");
                    }
                    if let Some(cg) = &cgroup
                        && let Ok(s) = std::fs::read_to_string(format!("/sys/fs/cgroup{cg}/memory.events"))
                    {
                        events_text = s;
                    }
                    if !captured {
                        let show = std::process::Command::new("systemctl")
                            .args(["show", &unit])
                            .output()
                            .map_err(|e| e.to_string())?;
                        w("show.txt", &String::from_utf8_lossy(&show.stdout))?;
                        hits = cmdline_hits(&needles);
                        captured = true;
                    }
                }
            }
        }
    }
    let elapsed = t0.elapsed();
    w("worker-status.txt", &status_text)?;
    w("memory-events.txt", &events_text)?;
    let state = wait_terminal(&job_id).await?;
    let mut r = String::new();
    let _ = writeln!(r, "job_id {job_id}");
    let _ = writeln!(r, "done {done}");
    let _ = writeln!(r, "captured {captured}");
    let _ = writeln!(r, "cmdline_hits {hits}");
    let _ = writeln!(r, "worker_pid {}", pid.unwrap_or(0));
    let _ = writeln!(r, "elapsed_ms {}", elapsed.as_millis());
    for (id, o) in &results {
        let o = match o {
            DestOutcome::Saved {
                files, bytes_total, ..
            } => format!("saved files={files} bytes={bytes_total}"),
            DestOutcome::Unchanged => "unchanged".to_owned(),
            DestOutcome::Failed { .. } => "failed".to_owned(),
        };
        let _ = writeln!(r, "dest {id} {o}");
    }
    if let Some(s) = state {
        let _ = writeln!(r, "phase {:?}", s.state);
        let _ = writeln!(r, "exit_status {}", s.exit_status.map_or(-1, i64::from));
        let _ = writeln!(r, "memory_peak_bytes {}", s.memory_peak_bytes.unwrap_or(0));
    }
    w("result.txt", &r)?;
    Ok(ExitCode::SUCCESS)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.first().map(String::as_str) {
        Some("start-refused") if args.len() == 3 => start_refused(&args[1], &args[2]).await,
        Some("self-symlink") if args.len() == 2 => self_symlink(&args[1]).await,
        Some("job") => match parse_job(&args[1..]) {
            Ok(a) => job(a).await,
            Err(e) => Err(e),
        },
        _ => Err("usage: m4-agent-probe start-refused ROOT REL | self-symlink TARGET | job --out DIR --repo NAME [--bind ROOT:REL]... SOURCE...".to_owned()),
    };
    match r {
        Ok(c) => c,
        Err(e) => {
            eprintln!("m4-agent-probe: {e}");
            ExitCode::from(2)
        }
    }
}
