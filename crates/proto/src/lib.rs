//! Typed protocol spoken over the root agent's Unix socket.
//!
//! Framing: a 4-byte big-endian length followed by a JSON body, at most
//! [`MAX_FRAME`] bytes. The client sends a [`Hello`] first and the agent
//! answers with its own; after that every [`Request`] gets one [`Response`].
//!
//! Scaffold-owned and frozen (contracts §c.1): lanes edit only their own
//! `observe`, `deploy`, `vault` or `backup` module.

use serde::{Deserialize, Serialize};

pub mod backup;
pub mod deploy;
pub mod observe;
pub mod rooted;
pub mod secret;
pub mod vault;

/// Core revision. M0 was 1; the scaffold added the `Busy` and `Refused` errors.
const CORE_REV: u32 = 2;
/// Protocol version exchanged in [`Hello`]: the core revision plus each lane's
/// own revision, so parallel lanes never edit the same line.
pub const PROTOCOL_VERSION: u32 = CORE_REV + observe::REV + deploy::REV + vault::REV + backup::REV;
/// Largest accepted frame body in bytes.
pub const MAX_FRAME: usize = 1 << 20;

/// Operations the agent will run. Closed set: each addition is a reviewed
/// allowlist change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Op {
    Ping,
    Version,
    HostInfo,
    Observe(observe::ObserveOp),
    Deploy(deploy::DeployOp),
    Vault(vault::VaultOp),
    Backup(backup::BackupOp),
}

impl Op {
    /// Whether running the op twice has the same effect as running it once.
    /// The server client replays an op after a stale stream only when this
    /// holds. An exhaustive match on purpose: a new op must choose.
    #[must_use]
    pub fn is_idempotent(&self) -> bool {
        match self {
            Self::Ping | Self::Version | Self::HostInfo => true,
            Self::Observe(o) => o.is_idempotent(),
            Self::Deploy(o) => o.is_idempotent(),
            Self::Vault(o) => o.is_idempotent(),
            Self::Backup(o) => o.is_idempotent(),
        }
    }

    /// Stable name for the agent journal: `Ping`, or the lane's qualified `Group.Inner`.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::Ping => "Ping",
            Self::Version => "Version",
            Self::HostInfo => "HostInfo",
            Self::Observe(o) => o.name(),
            Self::Deploy(o) => o.name(),
            Self::Vault(o) => o.name(),
            Self::Backup(o) => o.name(),
        }
    }
}

/// First frame in each direction on a new connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub protocol: u32,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    pub op: Op,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "body", rename_all = "snake_case")]
pub enum Outcome {
    Ok(OpResult),
    Err(AgentError),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum OpResult {
    Pong,
    Version { version: String, protocol: u32 },
    HostInfo(HostInfo),
    Observe(observe::ObserveResult),
    Deploy(deploy::DeployResult),
    Vault(vault::VaultResult),
    Backup(backup::BackupResult),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub uptime_s: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "code", content = "message", rename_all = "snake_case")]
pub enum AgentError {
    #[error("denied")]
    Denied,
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("internal error: {0}")]
    Internal(String),
    #[error("timeout")]
    Timeout,
    #[error("agent protocol version mismatch")]
    VersionMismatch,
    /// The agent is at its job or task limit; the caller queues and retries.
    #[error("agent busy")]
    Busy,
    /// A typed domain refusal with a stable snake_case reason code.
    #[error("refused: {}", .0.reason)]
    Refused(Refusal),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub reason: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("frame of {0} bytes exceeds the {MAX_FRAME} byte limit")]
    TooLarge(usize),
}

/// Serialize `v` as one frame: 4-byte big-endian length plus JSON.
///
/// Panics only if `v` cannot be serialized, which the protocol types never
/// fail at.
pub fn encode_frame<T: Serialize>(v: &T) -> Vec<u8> {
    let body = serde_json::to_vec(v).expect("protocol types always serialize");
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Body length announced by a frame header; rejects anything over [`MAX_FRAME`].
pub fn frame_len(header: [u8; 4]) -> Result<usize, FrameError> {
    let n = u32::from_be_bytes(header) as usize;
    if n > MAX_FRAME {
        Err(FrameError::TooLarge(n))
    } else {
        Ok(n)
    }
}

/// Parse a request body. The envelope `{id, op}` is read first so that a
/// rejected op can still be answered with its `id`.
pub fn parse_request(body: &[u8]) -> Result<Request, (Option<u64>, AgentError)> {
    #[derive(Deserialize)]
    struct Envelope {
        id: u64,
        op: serde_json::Value,
    }
    let env: Envelope = serde_json::from_slice(body).map_err(|e| {
        (
            None,
            AgentError::BadRequest(format!("malformed request: {e}")),
        )
    })?;
    let op: Op = serde_json::from_value(env.op).map_err(|e| {
        (
            Some(env.id),
            AgentError::BadRequest(format!("unknown op: {e}")),
        )
    })?;
    Ok(Request { id: env.id, op })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let f = encode_frame(&Request {
            id: 7,
            op: Op::Ping,
        });
        assert_eq!(frame_len(f[..4].try_into().unwrap()).unwrap(), f.len() - 4);
    }

    #[test]
    fn oversized_frame_rejected() {
        assert!(frame_len(((MAX_FRAME as u32) + 1).to_be_bytes()).is_err());
        assert!(frame_len((MAX_FRAME as u32).to_be_bytes()).is_ok());
    }

    #[test]
    fn unknown_op_keeps_id() {
        let (id, e) = parse_request(br#"{"id":9,"op":{"type":"RmRf"}}"#).unwrap_err();
        assert_eq!(id, Some(9));
        assert!(matches!(e, AgentError::BadRequest(_)));
    }

    #[test]
    fn garbage_has_no_id() {
        assert_eq!(parse_request(b"{{{").unwrap_err().0, None);
    }

    #[test]
    fn valid_request_parses() {
        let r = parse_request(br#"{"id":1,"op":{"type":"HostInfo"}}"#).unwrap();
        assert_eq!(
            r,
            Request {
                id: 1,
                op: Op::HostInfo
            }
        );
    }

    #[test]
    fn response_wire_shape() {
        let r = Response {
            id: 2,
            outcome: Outcome::Err(AgentError::Denied),
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["outcome"]["status"], "err");
        assert_eq!(v["outcome"]["body"]["code"], "denied");
        let back: Response = serde_json::from_value(v).unwrap();
        assert_eq!(back, r);
    }

    #[test]
    fn m0_ops_are_idempotent() {
        for op in [Op::Ping, Op::Version, Op::HostInfo] {
            assert!(op.is_idempotent(), "{op:?}");
        }
    }

    #[test]
    fn m0_op_names() {
        assert_eq!(Op::Ping.name(), "Ping");
        assert_eq!(Op::Version.name(), "Version");
        assert_eq!(Op::HostInfo.name(), "HostInfo");
    }
}
