//! Long-lived client for the root agent's Unix socket.
//!
//! One connection is kept open and shared by all callers (serialised by a
//! mutex). It is opened lazily with a Hello exchange; any error drops it and
//! the next call reconnects. A background task pings the agent so that
//! [`AgentClient::status`] stays fresh without traffic.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

use aio_ops_proto::{
    AgentError, Hello, Op, OpResult, Outcome, PROTOCOL_VERSION, Request, Response, encode_frame,
    frame_len,
};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::{MissedTickBehavior, interval, timeout};
use utoipa::ToSchema;

/// Covers connect, Hello, write and read of one call.
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE_EVERY: Duration = Duration::from_secs(5);

/// Whether the agent answered the last attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AgentStatus {
    Up,
    Down,
    /// The agent speaks another protocol version.
    Mismatch,
}

impl AgentStatus {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Up,
            2 => Self::Mismatch,
            _ => Self::Down,
        }
    }
    fn to_u8(self) -> u8 {
        match self {
            Self::Up => 0,
            Self::Down => 1,
            Self::Mismatch => 2,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AgentCallError {
    #[error("agent socket i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("bad reply from agent: {0}")]
    Protocol(String),
    #[error("agent protocol version mismatch")]
    VersionMismatch,
    #[error("agent call timed out")]
    Timeout,
    #[error("agent refused the operation: {0}")]
    Agent(AgentError),
}

struct Shared {
    socket: PathBuf,
    conn: Mutex<Option<UnixStream>>,
    status: AtomicU8,
    next_id: AtomicU64,
}

/// Handle to the agent. Dropping it stops the keepalive task.
pub struct AgentClient {
    shared: Arc<Shared>,
    keepalive: JoinHandle<()>,
}

impl AgentClient {
    /// Create a client for `socket` and start its keepalive task. Must be
    /// called inside a tokio runtime. Nothing connects until the first ping.
    pub fn new(socket: PathBuf) -> Self {
        let shared = Arc::new(Shared {
            socket,
            conn: Mutex::new(None),
            status: AtomicU8::new(AgentStatus::Down.to_u8()),
            next_id: AtomicU64::new(1),
        });
        let task = shared.clone();
        let keepalive = tokio::spawn(async move {
            let mut tick = interval(KEEPALIVE_EVERY);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                // The result only matters for the status `call` records.
                let _ = task.call(Op::Ping).await;
            }
        });
        Self { shared, keepalive }
    }

    /// Send one operation, connecting first if needed.
    pub async fn call(&self, op: Op) -> Result<OpResult, AgentCallError> {
        self.shared.call(op).await
    }

    /// Outcome of the most recent attempt (call or keepalive ping).
    pub fn status(&self) -> AgentStatus {
        AgentStatus::from_u8(self.shared.status.load(Ordering::Relaxed))
    }
}

impl Drop for AgentClient {
    fn drop(&mut self) {
        self.keepalive.abort();
    }
}

impl Shared {
    fn set_status(&self, s: AgentStatus) {
        self.status.store(s.to_u8(), Ordering::Relaxed);
    }

    async fn call(&self, op: Op) -> Result<OpResult, AgentCallError> {
        let mut slot = self.conn.lock().await;
        // The stream leaves the slot for the attempt, so a timeout or error
        // drops it and the next call starts from a fresh connection.
        let cached = slot.take();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let attempt = timeout(
            CALL_TIMEOUT,
            exchange_with_retry(&self.socket, cached, id, op),
        )
        .await;
        match attempt {
            Ok(Ok((stream, outcome))) => {
                self.set_status(AgentStatus::Up);
                *slot = Some(stream);
                match outcome {
                    Outcome::Ok(r) => Ok(r),
                    Outcome::Err(e) => Err(AgentCallError::Agent(e)),
                }
            }
            Ok(Err(e)) => {
                self.set_status(if matches!(e, AgentCallError::VersionMismatch) {
                    AgentStatus::Mismatch
                } else {
                    AgentStatus::Down
                });
                Err(e)
            }
            Err(_) => {
                self.set_status(AgentStatus::Down);
                Err(AgentCallError::Timeout)
            }
        }
    }
}

/// Run one exchange. When it used a cached stream and failed at the
/// transport level (write/read error, EOF, undecodable reply), the stream is
/// presumed stale (agent restarted): reconnect once and retry once. Agent
/// error responses and version mismatches are answers, never retried, and
/// neither is an op that is not idempotent.
async fn exchange_with_retry(
    socket: &Path,
    cached: Option<UnixStream>,
    id: u64,
    op: Op,
) -> Result<(UnixStream, Outcome), AgentCallError> {
    let had_cached = cached.is_some();
    match exchange(socket, cached, id, op.clone()).await {
        Err(e) if had_cached && should_retry(&op, &e) => exchange(socket, None, id, op).await,
        other => other,
    }
}

/// A transport failure on a reused stream may mean the agent restarted, or
/// that it already ran the op and the reply was lost. Only an idempotent op is
/// safe to send again.
fn should_retry(op: &Op, err: &AgentCallError) -> bool {
    matches!(err, AgentCallError::Io(_) | AgentCallError::Protocol(_)) && op.is_idempotent()
}

async fn exchange(
    socket: &Path,
    cached: Option<UnixStream>,
    id: u64,
    op: Op,
) -> Result<(UnixStream, Outcome), AgentCallError> {
    let mut stream = match cached {
        Some(s) => s,
        None => connect(socket).await?,
    };
    write_frame(&mut stream, &Request { id, op }).await?;
    let body = read_frame(&mut stream).await?;
    let resp: Response = serde_json::from_slice(&body)
        .map_err(|e| AgentCallError::Protocol(format!("undecodable response: {e}")))?;
    if resp.id != id {
        return Err(AgentCallError::Protocol(format!(
            "response id {} does not match request id {id}",
            resp.id
        )));
    }
    if matches!(resp.outcome, Outcome::Err(AgentError::VersionMismatch)) {
        return Err(AgentCallError::VersionMismatch);
    }
    Ok((stream, resp.outcome))
}

/// Connect and exchange Hello. A mismatch arrives either as the agent's
/// Hello with another protocol or as a `VersionMismatch` response.
async fn connect(socket: &Path) -> Result<UnixStream, AgentCallError> {
    let mut stream = UnixStream::connect(socket).await?;
    let hello = Hello {
        protocol: PROTOCOL_VERSION,
        version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    write_frame(&mut stream, &hello).await?;
    let reply = read_frame(&mut stream).await?;
    if let Ok(r) = serde_json::from_slice::<Response>(&reply) {
        return Err(match r.outcome {
            Outcome::Err(AgentError::VersionMismatch) => AgentCallError::VersionMismatch,
            Outcome::Err(e) => AgentCallError::Agent(e),
            Outcome::Ok(_) => AgentCallError::Protocol("unexpected response to Hello".into()),
        });
    }
    let theirs: Hello = serde_json::from_slice(&reply)
        .map_err(|e| AgentCallError::Protocol(format!("undecodable Hello: {e}")))?;
    if theirs.protocol != PROTOCOL_VERSION {
        return Err(AgentCallError::VersionMismatch);
    }
    Ok(stream)
}

async fn write_frame<T: Serialize>(s: &mut UnixStream, v: &T) -> std::io::Result<()> {
    s.write_all(&encode_frame(v)).await?;
    s.flush().await
}

async fn read_frame(s: &mut UnixStream) -> Result<Vec<u8>, AgentCallError> {
    let mut header = [0u8; 4];
    s.read_exact(&mut header).await?;
    let len = frame_len(header).map_err(|e| AgentCallError::Protocol(e.to_string()))?;
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_is_gated_on_idempotency() {
        let stale = AgentCallError::Io(std::io::ErrorKind::BrokenPipe.into());
        assert!(should_retry(&Op::Ping, &stale));
        assert!(should_retry(
            &Op::HostInfo,
            &AgentCallError::Protocol("eof".into())
        ));
        assert!(!should_retry(&Op::Ping, &AgentCallError::Timeout));
        assert!(!should_retry(&Op::Ping, &AgentCallError::VersionMismatch));
        assert!(!should_retry(
            &Op::Ping,
            &AgentCallError::Agent(AgentError::Denied)
        ));
    }
}
