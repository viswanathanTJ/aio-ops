//! One worker run: nonce from stdin, job from `backup.sock`, one result per
//! destination.
//!
//! Secrets: the nonce lives in `Zeroizing` buffers and a `SecretBytes`; the
//! job's password and destination credentials stay `SecretString`s, are
//! passed by reference to the engine (which builds rustic's `String`
//! credential at its call site, ruling R-PASSWORD) and are zeroized when the
//! spec and the per-destination configs drop. No log line carries a frame's
//! error text: a serde error can quote the value it rejected.

use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aio_ops_backup::worker_proto::{
    DestOutcome, DestinationWire, JobDestination, JobKind, JobSpec, KeepSpec, NONCE_LEN, SavedInfo,
    ServerMsg, WorkerMsg, read_frame, write_frame,
};
use aio_ops_backup_engine::{
    DestinationConfig, EngineError, KeepPolicy, Progress, RepoEngine, SnapshotOutcome,
    SnapshotRequest,
};
use aio_ops_netguard::{Policy, check_resolved, check_url};
use aio_ops_proto::secret::SecretBytes;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::{debug, info, warn};
use url::{Host, Url};
use zeroize::Zeroizing;

/// The agent writes the nonce before the unit starts; it is there at once.
const STDIN_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The server answers a valid Hello at once.
const JOB_TIMEOUT: Duration = Duration::from_secs(30);
/// Time to flush the last frames after `Done`.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
/// Frames queued for the server; progress beyond this is dropped.
const OUTBOX: usize = 64;
/// The snapshot host of every backup (Task 9 convention).
const SNAPSHOT_HOST: &str = "aio-ops";
/// The tag naming a backup's snapshot group (Task 9 convention).
const GROUP_PREFIX: &str = "plan:";

/// How a worker run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerExit {
    /// Every destination is `Saved` or `Unchanged` (exit 0).
    Ok,
    /// At least one destination failed or was cancelled (exit 3).
    Failed,
    /// No job ran: bad nonce input, no socket, nonce refused, or a malformed
    /// job (exit 2).
    Protocol,
}

impl From<WorkerExit> for u8 {
    fn from(e: WorkerExit) -> Self {
        match e {
            WorkerExit::Ok => 0,
            WorkerExit::Protocol => 2,
            WorkerExit::Failed => 3,
        }
    }
}

impl From<WorkerExit> for ExitCode {
    fn from(e: WorkerExit) -> Self {
        Self::from(u8::from(e))
    }
}

/// Runs one job with the production cache dir
/// ([`crate::CACHE_DIR`]): reads the nonce line from `stdin`, connects to
/// `socket` and works through the job with `engine`.
pub async fn run_worker(
    stdin: impl AsyncRead + Unpin,
    socket: &Path,
    engine: &dyn RepoEngine,
) -> ExitCode {
    // Only in the container test's build: report the sandbox first.
    #[cfg(feature = "m4-sandbox-test")]
    crate::sandbox_test::run();
    run_worker_with(stdin, socket, engine, Path::new(crate::CACHE_DIR))
        .await
        .into()
}

/// [`run_worker`] with an explicit cache dir. Removes this job's ssh dir
/// at the end (the engine's `operator()` sweeps dirs left by dead jobs
/// whenever a destination is opened).
pub async fn run_worker_with(
    stdin: impl AsyncRead + Unpin,
    socket: &Path,
    engine: &dyn RepoEngine,
    cache_dir: &Path,
) -> WorkerExit {
    let exit = run(stdin, socket, engine, cache_dir).await;
    // Fails harmlessly when this process has no ssh environment (tests,
    // or a failed `ssh_env` at entry).
    if aio_ops_backup_engine::ssh_cleanup(cache_dir).is_err() {
        debug!("backup worker: no ssh dir to remove");
    }
    exit
}

async fn run(
    stdin: impl AsyncRead + Unpin,
    socket: &Path,
    engine: &dyn RepoEngine,
    cache_dir: &Path,
) -> WorkerExit {
    let Some(nonce) = timeout(STDIN_TIMEOUT, read_nonce(stdin))
        .await
        .ok()
        .flatten()
    else {
        warn!("backup worker: no valid nonce on stdin");
        return WorkerExit::Protocol;
    };
    let mut stream = match timeout(CONNECT_TIMEOUT, UnixStream::connect(socket)).await {
        Ok(Ok(s)) => s,
        _ => {
            warn!("backup worker: cannot connect to the server socket");
            return WorkerExit::Protocol;
        }
    };
    let hello = WorkerMsg::Hello {
        nonce: SecretBytes::from(&nonce[..]),
    };
    drop(nonce);
    let sent = write_frame(&mut stream, &hello).await;
    drop(hello);
    if sent.is_err() {
        warn!("backup worker: cannot send Hello");
        return WorkerExit::Protocol;
    }
    let spec = match timeout(JOB_TIMEOUT, read_frame::<_, ServerMsg>(&mut stream)).await {
        Ok(Ok(Some(ServerMsg::Job(spec)))) => spec,
        Ok(Ok(None)) => {
            warn!("backup worker: the server refused the nonce");
            return WorkerExit::Protocol;
        }
        // Fixed message: the frame error can quote a secret value.
        _ => {
            warn!("backup worker: no valid job from the server");
            return WorkerExit::Protocol;
        }
    };
    if spec.validate().is_err() {
        warn!("backup worker: the job spec is invalid");
        return WorkerExit::Protocol;
    }
    info!(
        job_id = spec.job_id,
        destinations = spec.destinations.len(),
        "backup worker: job received"
    );
    let exit = run_job(stream, &spec, engine, cache_dir).await;
    // Zeroizes the password and every destination secret.
    drop(spec);
    exit
}

/// Reads one line, `hex(nonce)` plus an optional newline; nothing past it
/// is read. The line
/// buffer and the result are zeroized on drop.
async fn read_nonce(mut r: impl AsyncRead + Unpin) -> Option<Zeroizing<[u8; NONCE_LEN]>> {
    let mut line = Zeroizing::new([0u8; 2 * NONCE_LEN + 1]);
    let mut got = 0;
    while got < line.len() && !line[..got].contains(&b'\n') {
        let n = r.read(&mut line[got..]).await.ok()?;
        if n == 0 {
            break;
        }
        got += n;
    }
    let text = match got {
        n if n == 2 * NONCE_LEN => &line[..n],
        n if n == 2 * NONCE_LEN + 1 && line[n - 1] == b'\n' => &line[..n - 1],
        _ => return None,
    };
    let mut out = Zeroizing::new([0u8; NONCE_LEN]);
    for (i, [hi, lo]) in text.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (hex_val(*hi)? << 4) | hex_val(*lo)?;
    }
    Some(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Sets the cancel flag on `Cancel`, end of stream or a broken stream.
async fn read_server(mut rd: OwnedReadHalf, cancel: Arc<AtomicBool>) {
    loop {
        match read_frame::<_, ServerMsg>(&mut rd).await {
            Ok(Some(ServerMsg::Cancel)) => {
                info!("backup worker: cancel received");
                cancel.store(true, Ordering::SeqCst);
            }
            Ok(Some(ServerMsg::Job(_))) => {
                warn!("backup worker: unexpected second job; cancelling");
                cancel.store(true, Ordering::SeqCst);
                return;
            }
            Ok(None) => {
                cancel.store(true, Ordering::SeqCst);
                return;
            }
            Err(_) => {
                debug!("backup worker: bad frame from the server; cancelling");
                cancel.store(true, Ordering::SeqCst);
                return;
            }
        }
    }
}

/// Writes queued frames in order; a write failure (broken pipe) cancels.
async fn write_server(
    mut wr: OwnedWriteHalf,
    mut rx: mpsc::Receiver<WorkerMsg>,
    cancel: Arc<AtomicBool>,
) {
    while let Some(msg) = rx.recv().await {
        if write_frame(&mut wr, &msg).await.is_err() {
            debug!("backup worker: the server socket is closed; cancelling");
            cancel.store(true, Ordering::SeqCst);
            return;
        }
    }
}

struct WorkerProgress {
    dest_id: String,
    tx: mpsc::Sender<WorkerMsg>,
    cancel: Arc<AtomicBool>,
}

impl Progress for WorkerProgress {
    fn report(&self, files_done: u64, bytes_done: u64) {
        // Dropped when the queue is full; results are never dropped.
        let _ = self.tx.try_send(WorkerMsg::Progress {
            dest_id: self.dest_id.clone(),
            files_done,
            bytes_done,
        });
    }

    fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
}

async fn run_job(
    stream: UnixStream,
    spec: &JobSpec,
    engine: &dyn RepoEngine,
    cache_dir: &Path,
) -> WorkerExit {
    let (rd, wr) = stream.into_split();
    let cancel = Arc::new(AtomicBool::new(false));
    let reader = tokio::spawn(read_server(rd, cancel.clone()));
    let (tx, rx) = mpsc::channel(OUTBOX);
    let writer = tokio::spawn(write_server(wr, rx, cancel.clone()));

    let group = spec
        .tags
        .iter()
        .find(|t| t.starts_with(GROUP_PREFIX))
        .map(String::as_str);
    let req = snapshot_request(spec, group);
    let mut any_failed = false;
    for d in &spec.destinations {
        let outcome = if cancel.load(Ordering::SeqCst) {
            cancelled()
        } else {
            let progress = WorkerProgress {
                dest_id: d.dest_id.clone(),
                tx: tx.clone(),
                cancel: cancel.clone(),
            };
            destination(d, spec, &req, group, engine, cache_dir, &progress).await
        };
        any_failed |= matches!(outcome, DestOutcome::Failed { .. });
        info!(
            dest_id = d.dest_id,
            result = outcome_name(&outcome),
            "backup worker: destination done"
        );
        let _ = tx
            .send(WorkerMsg::DestResult {
                dest_id: d.dest_id.clone(),
                outcome,
            })
            .await;
    }
    let _ = tx.send(WorkerMsg::Done).await;
    drop(tx);
    if timeout(DRAIN_TIMEOUT, writer).await.is_err() {
        debug!("backup worker: the last frames were not flushed in time");
    }
    reader.abort();
    if any_failed {
        WorkerExit::Failed
    } else {
        WorkerExit::Ok
    }
}

/// Sources, excludes plus the deny list, the job's tags, host `aio-ops`, and
/// the snapshot group as the only parent tag. Without a `plan:` tag the
/// parent must carry every tag of the job.
fn snapshot_request(spec: &JobSpec, group: Option<&str>) -> SnapshotRequest {
    let mut excludes = spec.excludes.clone();
    excludes.extend(spec.deny.iter().cloned());
    SnapshotRequest {
        sources: spec.sources.clone(),
        excludes,
        tags: spec.tags.clone(),
        host: SNAPSHOT_HOST.to_owned(),
        parent_by_tags: group.map_or_else(|| spec.tags.clone(), |g| vec![g.to_owned()]),
    }
}

fn keep_policy(k: KeepSpec) -> KeepPolicy {
    KeepPolicy {
        last: k.last,
        daily: k.daily,
        weekly: k.weekly,
        monthly: k.monthly,
        within_days: k.within_days,
    }
}

fn cancelled() -> DestOutcome {
    DestOutcome::Failed {
        auth_expired: false,
        error: "cancelled".into(),
        saved: None,
    }
}

/// Engine messages are redacted when built.
fn failed(e: &EngineError) -> DestOutcome {
    match e {
        EngineError::Cancelled => cancelled(),
        e => DestOutcome::Failed {
            auth_expired: matches!(e, EngineError::Auth(_)),
            error: e.to_string(),
            saved: None,
        },
    }
}

fn outcome_name(o: &DestOutcome) -> &'static str {
    match o {
        DestOutcome::Saved { .. } => "saved",
        DestOutcome::Unchanged => "unchanged",
        DestOutcome::Failed { .. } => "failed",
    }
}

/// One destination: open (or init), then for a backup snapshot, and forget
/// on the snapshot group after a saved snapshot. A probe only opens.
async fn destination(
    d: &JobDestination,
    spec: &JobSpec,
    req: &SnapshotRequest,
    group: Option<&str>,
    engine: &dyn RepoEngine,
    cache_dir: &Path,
    progress: &WorkerProgress,
) -> DestOutcome {
    let cfg = match to_config(&d.config).await {
        Ok(cfg) => cfg,
        Err(error) => {
            return DestOutcome::Failed {
                auth_expired: false,
                error,
                saved: None,
            };
        }
    };
    let repo = match engine.open_or_init(&cfg, &spec.password, cache_dir).await {
        Ok(r) => r,
        Err(e) => return failed(&e),
    };
    drop(cfg);
    if spec.kind == JobKind::Probe {
        // Nothing written: the repository opens (or was initialised).
        return DestOutcome::Unchanged;
    }
    let info = match engine.snapshot(&repo, req, progress).await {
        Ok(SnapshotOutcome::Saved(info)) => info,
        Ok(SnapshotOutcome::Unchanged { .. }) => return DestOutcome::Unchanged,
        Err(e) => return failed(&e),
    };
    // Forget only on a known group: never guess one.
    let forgotten = match (group, spec.keep) {
        (Some(g), Some(k)) => match engine.forget(&repo, g, &keep_policy(k)).await {
            Ok(ids) => ids,
            Err(e) => {
                // The snapshot exists: it travels in `saved` (and its id
                // in the error), so the server still caches it.
                return DestOutcome::Failed {
                    auth_expired: matches!(e, EngineError::Auth(_)),
                    error: format!("snapshot {} saved, but forget failed: {e}", info.restic_id),
                    saved: Some(SavedInfo {
                        restic_id: info.restic_id,
                        bytes_new: info.bytes_new,
                        bytes_total: info.bytes_total,
                        files: info.files,
                        error_count: info.error_count,
                        time: info.time,
                    }),
                };
            }
        },
        _ => Vec::new(),
    };
    DestOutcome::Saved {
        restic_id: info.restic_id,
        bytes_new: info.bytes_new,
        bytes_total: info.bytes_total,
        files: info.files,
        error_count: info.error_count,
        time: info.time,
        forgotten,
    }
}

/// The engine config, after the network checks: an endpoint URL passes
/// netguard's `Destination` policy, and every address its host (or the SFTP
/// host) resolves to passes `check_resolved`. opendal and ssh resolve again
/// when they connect. Messages never echo the endpoint.
async fn to_config(w: &DestinationWire) -> Result<DestinationConfig, String> {
    Ok(match w {
        DestinationWire::Local { path } => DestinationConfig::Local { path: path.clone() },
        DestinationWire::S3 {
            endpoint,
            region,
            bucket,
            prefix,
            access_key,
            secret_key,
        } => DestinationConfig::S3 {
            endpoint: checked_endpoint(endpoint).await?,
            region: region.clone(),
            bucket: bucket.clone(),
            prefix: prefix.clone(),
            access_key: access_key.clone(),
            secret_key: secret_key.clone(),
        },
        DestinationWire::Sftp {
            host,
            port,
            user,
            root,
            private_key,
            host_key,
        } => {
            check_host(host, *port).await?;
            DestinationConfig::Sftp {
                host: host.clone(),
                port: *port,
                user: user.clone(),
                root: root.clone(),
                private_key: private_key.clone(),
                host_key: host_key.clone(),
            }
        }
        DestinationWire::WebDav {
            endpoint,
            root,
            user,
            password,
        } => DestinationConfig::WebDav {
            endpoint: checked_endpoint(endpoint).await?,
            root: root.clone(),
            user: user.clone(),
            password: password.clone(),
        },
    })
}

async fn checked_endpoint(endpoint: &str) -> Result<Url, String> {
    let url = Url::parse(endpoint).map_err(|_| "the endpoint is not a valid URL".to_owned())?;
    check_url(&url, Policy::Destination).map_err(|b| format!("the destination endpoint is {b}"))?;
    if let (Some(Host::Domain(d)), Some(port)) = (url.host(), url.port_or_known_default()) {
        check_host(d, port).await?;
    }
    Ok(url)
}

async fn check_host(host: &str, port: u16) -> Result<(), String> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| "cannot resolve the destination host".to_owned())?
        .collect();
    if addrs.is_empty() {
        return Err("cannot resolve the destination host".into());
    }
    for a in addrs {
        check_resolved(a, "", Policy::Destination)
            .map_err(|b| format!("the destination address is {b}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[tokio::test]
    async fn nonce_line_parsing() {
        let mut n = [0u8; NONCE_LEN];
        sample_bytes(&mut n);
        let hex = line(&n);
        let got = read_nonce(format!("{hex}\n").as_bytes()).await.unwrap();
        assert_eq!(*got, n);
        let got = read_nonce(hex.to_uppercase().as_bytes()).await.unwrap();
        assert_eq!(*got, n);
        for bad in [
            String::new(),
            "\n".to_owned(),
            format!("{}\n", &hex[..62]),
            format!("{hex}x"),
            format!("{}zz\n", &hex[..62]),
        ] {
            assert!(read_nonce(bad.as_bytes()).await.is_none(), "{bad:?}");
        }
    }

    /// Deterministic bytes are enough for a parser test.
    fn sample_bytes(b: &mut [u8]) {
        for (i, x) in b.iter_mut().enumerate() {
            *x = u8::try_from((i * 37 + 11) % 256).unwrap_or(0);
        }
    }

    #[test]
    fn exit_codes() {
        assert_eq!(u8::from(WorkerExit::Ok), 0);
        assert_eq!(u8::from(WorkerExit::Protocol), 2);
        assert_eq!(u8::from(WorkerExit::Failed), 3);
    }

    #[tokio::test]
    async fn literal_link_local_and_metadata_endpoints_are_refused() {
        for e in ["http://169.254.169.254/b", "https://[fe80::1]/b"] {
            let err = checked_endpoint(e).await.unwrap_err();
            assert!(err.contains("blocked"), "{err}");
            assert!(!err.contains("169.254") && !err.contains("fe80"), "{err}");
        }
        assert!(checked_endpoint("not a url").await.is_err());
        assert!(checked_endpoint("http://127.0.0.1:9000/b").await.is_ok());
        assert!(check_host("169.254.169.254", 22).await.is_err());
        assert!(check_host("127.0.0.1", 22).await.is_ok());
    }
}
