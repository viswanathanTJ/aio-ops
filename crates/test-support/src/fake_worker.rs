// Owned by M4 (contracts §h, ruling R-FAKEWORKER). Other lanes: do not edit.
//! A scripted stand-in for the sandboxed backup worker.
//!
//! [`FakeWorker::connect`] speaks the real worker protocol on the server's
//! `backup.sock`: it presents a nonce, receives the job spec, answers each
//! destination in order from its script, sends `Done` and returns what it
//! saw. [`FakeWorker::for_job`] takes the nonce the in-process
//! [`crate::FakeAgent`] received in that job's `WorkerStart`, as the real
//! agent hands it to the real worker on stdin.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use aio_ops_backup::worker_proto::{
    DestOutcome, JobSpec, ServerMsg, WorkerMsg, read_frame, write_frame,
};
use aio_ops_proto::secret::SecretBytes;
use tokio::net::UnixStream;

/// How long the fake waits for a nonce or a frame.
const WAIT: Duration = Duration::from_secs(10);

/// Nonces the fake agent saw in `WorkerStart`, by job id.
static NONCES: Mutex<Option<HashMap<String, SecretBytes>>> = Mutex::new(None);

/// Called by the fake agent for every accepted `WorkerStart`.
pub(crate) fn record_nonce(job_id: &str, nonce: &SecretBytes) {
    NONCES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_with(HashMap::new)
        .insert(job_id.to_owned(), nonce.clone());
}

/// Removes and returns the nonce the fake agent saw for `job_id`.
#[must_use]
pub fn take_nonce(job_id: &str) -> Option<SecretBytes> {
    NONCES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_mut()
        .and_then(|m| m.remove(job_id))
}

/// Waits up to `timeout` for the fake agent to see `job_id`'s `WorkerStart`.
pub async fn wait_nonce(job_id: &str, timeout: Duration) -> Option<SecretBytes> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(n) = take_nonce(job_id) {
            return Some(n);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Every nonce the fake agent has seen and nobody has taken yet.
fn pending_nonces() -> Vec<(String, SecretBytes)> {
    NONCES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

/// What one fake worker run saw.
#[derive(Debug)]
pub struct FakeWorkerRun {
    /// The spec the server sent, secrets included.
    pub spec: JobSpec,
    /// Whether the server sent `Cancel` before closing.
    pub cancelled: bool,
}

/// A scripted worker.
pub struct FakeWorker;

impl FakeWorker {
    /// Connects to `socket`, presents `nonce`, then answers destination `i`
    /// with `script[i]` (`Unchanged` past the end of the script), each after
    /// one `Progress` frame, and sends `Done`. Fails with
    /// `PermissionDenied` when the server closes without sending a spec.
    pub async fn connect(
        socket: &Path,
        nonce: &[u8],
        script: Vec<DestOutcome>,
    ) -> io::Result<FakeWorkerRun> {
        let mut s = UnixStream::connect(socket).await?;
        let hello = WorkerMsg::Hello {
            nonce: SecretBytes::from(nonce),
        };
        write_frame(&mut s, &hello)
            .await
            .map_err(io::Error::other)?;
        let spec = match tokio::time::timeout(WAIT, read_frame::<_, ServerMsg>(&mut s)).await {
            Ok(Ok(Some(ServerMsg::Job(spec)))) => spec,
            Ok(Ok(Some(ServerMsg::Cancel))) => {
                return Err(io::Error::other("Cancel before the job spec"));
            }
            Ok(Ok(None) | Err(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the server closed without a job spec",
                ));
            }
            Err(_) => return Err(io::ErrorKind::TimedOut.into()),
        };
        let mut script = script.into_iter();
        for d in &spec.destinations {
            let progress = WorkerMsg::Progress {
                dest_id: d.dest_id.clone(),
                files_done: 1,
                bytes_done: 1,
            };
            write_frame(&mut s, &progress)
                .await
                .map_err(io::Error::other)?;
            let result = WorkerMsg::DestResult {
                dest_id: d.dest_id.clone(),
                outcome: script.next().unwrap_or(DestOutcome::Unchanged),
            };
            write_frame(&mut s, &result)
                .await
                .map_err(io::Error::other)?;
        }
        write_frame(&mut s, &WorkerMsg::Done)
            .await
            .map_err(io::Error::other)?;
        let mut cancelled = false;
        while let Ok(Ok(Some(msg))) =
            tokio::time::timeout(WAIT, read_frame::<_, ServerMsg>(&mut s)).await
        {
            cancelled |= matches!(msg, ServerMsg::Cancel);
        }
        Ok(FakeWorkerRun { spec, cancelled })
    }

    /// [`FakeWorker::connect`] with the nonce the in-process fake agent saw
    /// in `job_id`'s `WorkerStart` (waits up to 10 s for it).
    pub async fn for_job(
        socket: &Path,
        job_id: &str,
        script: Vec<DestOutcome>,
    ) -> io::Result<FakeWorkerRun> {
        let nonce = wait_nonce(job_id, WAIT)
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no WorkerStart seen"))?;
        Self::connect(socket, nonce.expose(), script).await
    }

    /// For a job whose id the test cannot know (the server made it): waits
    /// up to 10 s for a nonce that `socket` accepts, trying every nonce the
    /// in-process fake agent has seen. A nonce another server issued is
    /// refused by this socket without being used up there, and stays in the
    /// inbox; only the accepted one is removed. Parallel tests with their
    /// own sockets therefore never take each other's job.
    pub async fn for_socket(socket: &Path, script: Vec<DestOutcome>) -> io::Result<FakeWorkerRun> {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            for (job_id, nonce) in pending_nonces() {
                match Self::connect(socket, nonce.expose(), script.clone()).await {
                    Ok(run) => {
                        let _ = take_nonce(&job_id);
                        return Ok(run);
                    }
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {}
                    Err(e) => return Err(e),
                }
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no WorkerStart nonce accepted by this socket",
                ));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
