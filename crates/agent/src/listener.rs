//! Socket binding, peer check and the per-connection loop.

use std::future::Future;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;

use aio_ops_proto::{AgentError, Hello, Outcome, PROTOCOL_VERSION, Response, parse_request};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::{Gid, Uid, chown};
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, info, warn};

use crate::AgentConfig;
use crate::framing::{FRAME_TIMEOUT, read_frame, write_frame};
use crate::handlers::handle;

/// Only root and the configured server uid may talk to the agent.
pub fn peer_allowed(uid: u32, allowed_uid: u32) -> bool {
    uid == 0 || uid == allowed_uid
}

/// Bind the agent socket.
///
/// A stale socket file (nothing accepts on it) is removed; a live one makes
/// this fail with `AddrInUse`. The file ends up mode `0660`, owned by
/// `0:socket_gid` when a gid is given. Must run inside a tokio runtime.
pub fn bind(cfg: &AgentConfig) -> io::Result<UnixListener> {
    match std::fs::symlink_metadata(&cfg.socket) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a socket", cfg.socket.display()),
                ));
            }
            match StdUnixStream::connect(&cfg.socket) {
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        format!("another agent is running on {}", cfg.socket.display()),
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    info!(socket = %cfg.socket.display(), "removing stale socket");
                    std::fs::remove_file(&cfg.socket)?;
                }
                Err(e) => return Err(e),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(&cfg.socket)?;
    std::fs::set_permissions(&cfg.socket, std::fs::Permissions::from_mode(0o660))?;
    if let Some(gid) = cfg.socket_gid {
        chown(
            &cfg.socket,
            Some(Uid::from_raw(0)),
            Some(Gid::from_raw(gid)),
        )
        .map_err(io::Error::from)?;
    }
    Ok(listener)
}

/// Accept connections until `shutdown` completes; one task per connection.
/// The socket file is removed on the way out.
pub async fn serve(
    listener: UnixListener,
    cfg: AgentConfig,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    tokio::pin!(shutdown);
    let result = loop {
        tokio::select! {
            () = &mut shutdown => break Ok(()),
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let allowed_uid = cfg.allowed_uid;
                    tokio::spawn(async move {
                        if let Err(e) = connection(stream, allowed_uid).await {
                            debug!(error = %e, "connection closed");
                        }
                    });
                }
                Err(e) => warn!(error = %e, "accept failed"),
            },
        }
    };
    let _ = std::fs::remove_file(&cfg.socket);
    result
}

async fn connection(mut stream: UnixStream, allowed_uid: u32) -> io::Result<()> {
    let cred = getsockopt(&stream, PeerCredentials).map_err(io::Error::from)?;
    if !peer_allowed(cred.uid(), allowed_uid) {
        warn!(
            uid = cred.uid(),
            pid = cred.pid(),
            "dropping connection from disallowed uid"
        );
        return Ok(());
    }

    // Hello: the whole first frame is time-bounded.
    let first = read_frame(&mut stream, Some(FRAME_TIMEOUT)).await?;
    let hello: Hello = serde_json::from_slice(&first)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if hello.protocol != PROTOCOL_VERSION {
        warn!(
            client_protocol = hello.protocol,
            "protocol version mismatch"
        );
        let r = Response {
            id: 0,
            outcome: Outcome::Err(AgentError::VersionMismatch),
        };
        return write_frame(&mut stream, &r).await;
    }
    let mine = Hello {
        protocol: PROTOCOL_VERSION,
        version: env!("CARGO_PKG_VERSION").to_owned(),
    };
    write_frame(&mut stream, &mine).await?;

    // Requests: the server's connection is long-lived, so waiting for the
    // next header is unbounded; a started frame must finish within 5 s.
    loop {
        let body = match read_frame(&mut stream, None).await {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let response = match parse_request(&body) {
            Ok(req) => Response {
                id: req.id,
                outcome: match handle(req.op) {
                    Ok(r) => Outcome::Ok(r),
                    Err(e) => Outcome::Err(e),
                },
            },
            Err((id, e)) => Response {
                id: id.unwrap_or(0),
                outcome: Outcome::Err(e),
            },
        };
        write_frame(&mut stream, &response).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_rules() {
        assert!(peer_allowed(0, 995));
        assert!(peer_allowed(995, 995));
        assert!(!peer_allowed(996, 995));
        assert!(!peer_allowed(1000, 995));
    }
}
