//! The server's `backup.sock`: the only path secrets take to the worker
//! (spec M4 §6.1 step 3).
//!
//! Per connection, in this order and before anything is read: the peer uid
//! (`SO_PEERCRED`) must be the worker user's. Then the first frame must be a
//! `Hello` within [`HELLO_TIMEOUT`], its nonce must resolve in the
//! [`NonceRegistry`], and that job must have a spec offered in
//! [`WorkerJobs`]. Any failure closes that stream silently; the accept loop
//! keeps serving. Only then is the spec sent, and the worker's frames are
//! forwarded to the executor's [`JobLink`].

use std::collections::HashMap;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use nix::sys::socket::{AddressFamily, Backlog, SockFlag, SockType, UnixAddr};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, warn};

use crate::nonce::NonceRegistry;
use crate::worker_proto::{DestOutcome, JobSpec, ServerMsg, WorkerMsg, read_frame, write_frame};

/// Where the server listens in production (the unit's `RuntimeDirectory`).
pub const SOCKET_PATH: &str = "/run/aio-ops-server/backup.sock";
/// The system user (and group) the worker runs as.
pub const WORKER_USER: &str = "aio-ops-backup";
/// The first frame must arrive within this time.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// Worker events buffered per job before progress frames are dropped.
const EVENT_BUFFER: usize = 64;

/// The worker user's uid and group's gid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkerIdentity {
    pub uid: u32,
    pub gid: u32,
}

/// Looks up the `aio-ops-backup` user and group. `Ok(None)` when either is
/// missing (the install step has not run).
pub fn worker_identity() -> io::Result<Option<WorkerIdentity>> {
    let user = nix::unistd::User::from_name(WORKER_USER).map_err(io::Error::from)?;
    let group = nix::unistd::Group::from_name(WORKER_USER).map_err(io::Error::from)?;
    Ok(user.zip(group).map(|(u, g)| WorkerIdentity {
        uid: u.uid.as_raw(),
        gid: g.gid.as_raw(),
    }))
}

/// Removes the temp socket file unless disarmed.
struct TempFile(Option<PathBuf>);

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn temp_name(path: &Path) -> io::Result<PathBuf> {
    let mut r = [0u8; 8];
    getrandom::fill(&mut r).map_err(io::Error::other)?;
    let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".tmp-{hex}"));
    Ok(PathBuf::from(name))
}

/// Binds the socket at `path`: bind a temp name beside it, chmod 0660,
/// chown to group `group_gid` (owner stays the server's uid), listen, then
/// rename into place, replacing a stale file. On any error the temp file is
/// removed. Must run inside a tokio runtime.
pub fn bind(path: &Path, group_gid: u32) -> io::Result<UnixListener> {
    let tmp = temp_name(path)?;
    let fd = nix::sys::socket::socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )?;
    let addr = UnixAddr::new(tmp.as_path())?;
    nix::sys::socket::bind(fd.as_raw_fd(), &addr)?;
    let mut guard = TempFile(Some(tmp.clone()));
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o660))?;
    std::os::unix::fs::chown(&tmp, None, Some(group_gid))?;
    nix::sys::socket::listen(&fd, Backlog::MAXCONN)?;
    std::fs::rename(&tmp, path)?;
    guard.0 = None;
    UnixListener::from_std(std::os::unix::net::UnixListener::from(fd))
}

/// What the executor hears from the worker of one job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerEvent {
    /// The worker presented the job's nonce and received the spec.
    Connected,
    Progress {
        dest_id: String,
        files_done: u64,
        bytes_done: u64,
    },
    DestResult {
        dest_id: String,
        outcome: DestOutcome,
    },
    /// The worker reported every destination.
    Done,
}

struct Pending {
    spec: JobSpec,
    events: mpsc::Sender<WorkerEvent>,
    cancel: oneshot::Receiver<()>,
}

type PendingMap = Mutex<HashMap<String, Pending>>;

fn lock(m: &PendingMap) -> MutexGuard<'_, HashMap<String, Pending>> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Why a spec was not offered.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OfferError {
    #[error("invalid job spec: {0}")]
    Invalid(String),
    #[error("a spec for this job is already offered")]
    Duplicate,
}

/// Specs waiting for their worker, keyed by job id.
#[derive(Default)]
pub struct WorkerJobs {
    pending: Arc<PendingMap>,
}

impl WorkerJobs {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Offers `spec` to the worker that presents its job's nonce. The spec
    /// is validated first. Dropping the returned link withdraws the offer
    /// (or, once the worker has it, asks the worker to cancel).
    pub fn offer(&self, spec: JobSpec) -> Result<JobLink, OfferError> {
        spec.validate().map_err(OfferError::Invalid)?;
        let job_id = spec.job_id.clone();
        let mut map = lock(&self.pending);
        if map.contains_key(&job_id) {
            return Err(OfferError::Duplicate);
        }
        let (tx, rx) = mpsc::channel(EVENT_BUFFER);
        let (cancel_tx, cancel_rx) = oneshot::channel();
        map.insert(
            job_id.clone(),
            Pending {
                spec,
                events: tx,
                cancel: cancel_rx,
            },
        );
        Ok(JobLink {
            job_id,
            events: rx,
            cancel: Some(cancel_tx),
            pending: Arc::downgrade(&self.pending),
        })
    }

    fn claim(&self, job_id: &str) -> Option<Pending> {
        lock(&self.pending).remove(job_id)
    }
}

/// The executor's end of one job.
pub struct JobLink {
    job_id: String,
    events: mpsc::Receiver<WorkerEvent>,
    cancel: Option<oneshot::Sender<()>>,
    pending: Weak<PendingMap>,
}

impl std::fmt::Debug for JobLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobLink")
            .field("job_id", &self.job_id)
            .finish_non_exhaustive()
    }
}

impl JobLink {
    #[must_use]
    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    /// The next event; `None` once the worker's stream has ended (after
    /// `Done`, a protocol error or a disconnect).
    pub async fn recv(&mut self) -> Option<WorkerEvent> {
        self.events.recv().await
    }

    /// Sends `Cancel` to the worker once it is connected (at most once).
    pub fn cancel(&mut self) {
        if let Some(tx) = self.cancel.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for JobLink {
    fn drop(&mut self) {
        if let Some(map) = self.pending.upgrade() {
            lock(&map).remove(&self.job_id);
        }
    }
}

/// How [`serve`] checks peers.
#[derive(Debug, Clone, Copy)]
pub struct ServeOptions {
    /// The only uid allowed to talk on the socket.
    pub worker_uid: u32,
    pub hello_timeout: Duration,
}

impl ServeOptions {
    #[must_use]
    pub fn new(worker_uid: u32) -> Self {
        Self {
            worker_uid,
            hello_timeout: HELLO_TIMEOUT,
        }
    }
}

/// Accepts connections forever, one task each.
pub async fn serve(
    listener: UnixListener,
    registry: Arc<NonceRegistry>,
    jobs: Arc<WorkerJobs>,
    opts: ServeOptions,
) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                tokio::spawn(connection(stream, registry.clone(), jobs.clone(), opts));
            }
            Err(e) => {
                warn!(error = %e, "backup socket accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn connection(
    mut stream: UnixStream,
    registry: Arc<NonceRegistry>,
    jobs: Arc<WorkerJobs>,
    opts: ServeOptions,
) {
    match stream.peer_cred() {
        Ok(c) if c.uid() == opts.worker_uid => {}
        Ok(c) => {
            debug!(uid = c.uid(), "backup socket: peer is not the worker user");
            return;
        }
        Err(e) => {
            debug!(error = %e, "backup socket: no peer credentials");
            return;
        }
    }
    let first = tokio::time::timeout(opts.hello_timeout, read_frame::<_, WorkerMsg>(&mut stream));
    let Ok(Ok(Some(WorkerMsg::Hello { nonce }))) = first.await else {
        debug!("backup socket: no valid Hello");
        return;
    };
    let job_id = registry.take(nonce.expose());
    drop(nonce);
    let Some(job_id) = job_id else {
        debug!("backup socket: unknown, used or expired nonce");
        return;
    };
    let Some(Pending {
        spec,
        events,
        cancel,
    }) = jobs.claim(&job_id)
    else {
        debug!(job_id, "backup socket: no spec offered for this job");
        return;
    };
    let sent = write_frame(&mut stream, &ServerMsg::Job(spec)).await;
    if let Err(e) = sent {
        warn!(job_id, error = %e, "backup socket: cannot send the job spec");
        return;
    }
    let _ = events.send(WorkerEvent::Connected).await;

    // Writes happen on their own task, so a cancel never interrupts a
    // half-read frame.
    let (mut rd, mut wr) = stream.into_split();
    let canceller = tokio::spawn(async move {
        // A dropped link also cancels the worker.
        let _ = cancel.await;
        let _ = write_frame(&mut wr, &ServerMsg::Cancel).await;
        wr
    });
    loop {
        let event = match read_frame::<_, WorkerMsg>(&mut rd).await {
            Ok(Some(WorkerMsg::Progress {
                dest_id,
                files_done,
                bytes_done,
            })) => {
                let _ = events.try_send(WorkerEvent::Progress {
                    dest_id,
                    files_done,
                    bytes_done,
                });
                continue;
            }
            Ok(Some(WorkerMsg::DestResult { dest_id, outcome })) => {
                WorkerEvent::DestResult { dest_id, outcome }
            }
            Ok(Some(WorkerMsg::Done)) => {
                let _ = events.send(WorkerEvent::Done).await;
                break;
            }
            Ok(Some(WorkerMsg::Hello { .. })) => {
                debug!(job_id, "backup socket: repeated Hello");
                break;
            }
            Ok(None) => break,
            // A fixed message: a worker frame may quote provider error text,
            // which stays out of the server log (as the worker does).
            Err(_) => {
                debug!(job_id, "backup socket: bad frame from worker");
                break;
            }
        };
        if events.send(event).await.is_err() {
            break;
        }
    }
    canceller.abort();
}
