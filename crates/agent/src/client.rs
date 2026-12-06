//! Minimal agent client: Hello plus one request. The server's long-lived
//! client lives with the server.

use std::path::Path;

use aio_ops_proto::{
    AgentError, Hello, Op, OpResult, Outcome, PROTOCOL_VERSION, Request, Response,
};
use tokio::net::UnixStream;

use crate::framing::{FRAME_TIMEOUT, read_frame, write_frame};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("agent socket i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("bad reply from agent: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("agent protocol version mismatch")]
    VersionMismatch,
    #[error("agent refused the operation: {0}")]
    Agent(AgentError),
}

/// Connect, exchange Hello, send one operation and return its result.
pub async fn call(socket: &Path, op: Op) -> Result<OpResult, ClientError> {
    let mut s = UnixStream::connect(socket).await?;
    let hello = Hello {
        protocol: PROTOCOL_VERSION,
        version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    write_frame(&mut s, &hello).await?;

    let reply = read_frame(&mut s, Some(FRAME_TIMEOUT)).await?;
    // A version mismatch arrives as a Response, a good Hello as a Hello.
    if let Ok(r) = serde_json::from_slice::<Response>(&reply) {
        return match r.outcome {
            Outcome::Err(AgentError::VersionMismatch) => Err(ClientError::VersionMismatch),
            Outcome::Err(e) => Err(ClientError::Agent(e)),
            Outcome::Ok(_) => Err(ClientError::Decode(serde::de::Error::custom(
                "unexpected response to Hello",
            ))),
        };
    }
    let agent_hello: Hello = serde_json::from_slice(&reply)?;
    if agent_hello.protocol != PROTOCOL_VERSION {
        return Err(ClientError::VersionMismatch);
    }

    write_frame(&mut s, &Request { id: 1, op }).await?;
    let body = read_frame(&mut s, Some(FRAME_TIMEOUT)).await?;
    let resp: Response = serde_json::from_slice(&body)?;
    match resp.outcome {
        Outcome::Ok(r) => Ok(r),
        Outcome::Err(e) => Err(ClientError::Agent(e)),
    }
}
