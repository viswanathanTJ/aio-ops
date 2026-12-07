//! Socket binding, peer check and the per-connection loop.

use std::future::Future;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::Arc;
use std::time::Duration;

use aio_ops_proto::{AgentError, Hello, Outcome, PROTOCOL_VERSION, Response, parse_request};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::{Gid, Uid, chown};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::sleep;
use tracing::{debug, info, warn};

use crate::AgentConfig;
use crate::ctx::{AgentCtx, AgentRoots};
use crate::framing::{FRAME_TIMEOUT, read_frame, write_frame};
use crate::handlers::{Peer, handle};

/// Only root and the configured server uid may talk to the agent.
pub fn peer_allowed(uid: u32, allowed_uid: u32) -> bool {
    uid == 0 || uid == allowed_uid
}

/// Tunables of the accept loop. The defaults are production values; tests
/// shrink the timeouts so they run fast.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Concurrent connections served at once.
    pub max_connections: usize,
    /// A connection with no request frame for this long is closed.
    pub idle_timeout: Duration,
    /// First delay after a failed `accept`; doubles per failure.
    pub accept_backoff_min: Duration,
    /// Upper bound of the accept backoff.
    pub accept_backoff_max: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 32,
            idle_timeout: Duration::from_secs(60),
            accept_backoff_min: Duration::from_millis(10),
            accept_backoff_max: Duration::from_secs(1),
        }
    }
}

/// Delay after a failed accept: `current` doubled, clamped to the maximum.
fn next_backoff(current: Duration, limits: &Limits) -> Duration {
    (current * 2).min(limits.accept_backoff_max)
}

/// Whether the socket may be chowned: only root can change ownership, so a
/// non-root agent (developer machine, tests) leaves the file as created.
fn can_chown(euid: Uid) -> bool {
    euid.is_root()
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
        if can_chown(Uid::effective()) {
            chown(
                &cfg.socket,
                Some(Uid::from_raw(0)),
                Some(Gid::from_raw(gid)),
            )
            .map_err(io::Error::from)?;
        } else {
            debug!(
                gid,
                "not running as root, leaving socket ownership unchanged"
            );
        }
    }
    Ok(listener)
}

/// Accept connections until `shutdown` completes; one task per connection.
/// The socket file is removed on the way out. Uses [`Limits::default`].
pub async fn serve(
    listener: UnixListener,
    cfg: AgentConfig,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    serve_with(listener, cfg, Limits::default(), shutdown).await
}

/// [`serve`] with explicit [`Limits`].
///
/// Cap policy: a permit is taken *before* `accept`, so at the cap the agent
/// stops accepting and further peers wait in the kernel backlog until a
/// connection ends (no fd or task is spent on them). Accept errors (EMFILE
/// and friends) back off exponentially instead of spinning; the delay resets
/// after the next success.
pub async fn serve_with(
    listener: UnixListener,
    cfg: AgentConfig,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    serve_loop(listener, cfg, limits, shutdown).await
}

/// Source of incoming connections; a seam so tests can inject accept errors.
trait Acceptor: Send {
    fn accept(&self) -> impl Future<Output = io::Result<UnixStream>> + Send;
}

impl Acceptor for UnixListener {
    async fn accept(&self) -> io::Result<UnixStream> {
        UnixListener::accept(self).await.map(|(stream, _)| stream)
    }
}

/// The roots every operation sees: the `[agent]` table plus the top-level
/// `allow_root_apps` key.
fn roots_from(cfg: &AgentConfig) -> AgentRoots {
    let mut roots = AgentRoots::from(&cfg.agent);
    roots.allow_root_apps = cfg.allow_root_apps;
    roots
}

async fn serve_loop<A: Acceptor>(
    acceptor: A,
    cfg: AgentConfig,
    limits: Limits,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    tokio::pin!(shutdown);
    let permits = Arc::new(Semaphore::new(limits.max_connections));
    let ctx = Arc::new(AgentCtx::new(roots_from(&cfg)));
    let mut backoff = limits.accept_backoff_min;
    let result = loop {
        let permit = tokio::select! {
            () = &mut shutdown => break Ok(()),
            p = permits.clone().acquire_owned() => match p {
                Ok(p) => p,
                Err(_) => break Ok(()),
            },
        };
        tokio::select! {
            () = &mut shutdown => break Ok(()),
            accepted = acceptor.accept() => match accepted {
                Ok(stream) => {
                    backoff = limits.accept_backoff_min;
                    let allowed_uid = cfg.allowed_uid;
                    let idle = limits.idle_timeout;
                    let ctx = ctx.clone();
                    tokio::spawn(async move {
                        if let Err(e) = connection(stream, &ctx, allowed_uid, idle).await {
                            debug!(error = %e, "connection closed");
                        }
                        drop(permit);
                    });
                }
                Err(e) => {
                    warn!(error = %e, retry_in = ?backoff, "accept failed");
                    drop(permit);
                    tokio::select! {
                        () = &mut shutdown => break Ok(()),
                        () = sleep(backoff) => {}
                    }
                    backoff = next_backoff(backoff, &limits);
                }
            },
        }
    };
    let _ = std::fs::remove_file(&cfg.socket);
    result
}

async fn connection(
    mut stream: UnixStream,
    ctx: &AgentCtx,
    allowed_uid: u32,
    idle_timeout: Duration,
) -> io::Result<()> {
    let cred = getsockopt(&stream, PeerCredentials).map_err(io::Error::from)?;
    if !peer_allowed(cred.uid(), allowed_uid) {
        warn!(
            uid = cred.uid(),
            pid = cred.pid(),
            "dropping connection from disallowed uid"
        );
        return Ok(());
    }

    let peer = Peer { uid: cred.uid() };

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

    // Requests: the server's connection is long-lived, but its keepalive
    // pings every few seconds, so a peer silent for `idle_timeout` is closed.
    // A started frame must finish within 5 s.
    loop {
        let body = match read_frame(&mut stream, Some(idle_timeout)).await {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e),
        };
        let response = match parse_request(&body) {
            Ok(req) => Response {
                id: req.id,
                outcome: match handle(ctx, peer, req.op).await {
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

    #[test]
    fn backoff_grows_and_caps() {
        let l = Limits::default();
        let mut d = l.accept_backoff_min;
        assert_eq!(d, Duration::from_millis(10));
        d = next_backoff(d, &l);
        assert_eq!(d, Duration::from_millis(20));
        for _ in 0..20 {
            d = next_backoff(d, &l);
        }
        assert_eq!(d, Duration::from_secs(1));
    }

    /// Fake acceptor: fails with EMFILE `errors` times, then yields one real
    /// stream, then fails once more, then pends. Records each accept instant.
    struct Flaky {
        calls: std::sync::Mutex<Vec<tokio::time::Instant>>,
        stream: std::sync::Mutex<Option<UnixStream>>,
    }

    impl Acceptor for Arc<Flaky> {
        async fn accept(&self) -> io::Result<UnixStream> {
            let n = {
                let mut c = self.calls.lock().unwrap();
                c.push(tokio::time::Instant::now());
                c.len()
            };
            match n {
                1..=4 | 6 => Err(io::Error::from_raw_os_error(24)),
                5 => Ok(self.stream.lock().unwrap().take().unwrap()),
                _ => std::future::pending().await,
            }
        }
    }

    /// `serve_loop` builds its context from `roots_from`: the `[agent]` roots
    /// and the top-level `allow_root_apps` both flow through.
    #[test]
    fn roots_come_from_the_agent_table_and_allow_root_apps() {
        let agent = aio_ops_core::AgentConfig {
            log_roots: vec![std::path::PathBuf::from("/srv/logs")],
            backup_protected_containers: vec!["db".to_owned()],
            ..aio_ops_core::AgentConfig::default()
        };
        let mut cfg = AgentConfig {
            socket: std::path::PathBuf::new(),
            allowed_uid: 0,
            socket_gid: None,
            agent: agent.clone(),
            allow_root_apps: true,
        };
        let roots = roots_from(&cfg);
        assert!(roots.allow_root_apps);
        assert_eq!(roots.log_roots, agent.log_roots);
        assert_eq!(roots.env_import_roots, agent.env_import_roots);
        assert_eq!(roots.backup_roots, agent.backup_roots);
        assert_eq!(roots.local_repo_roots, agent.local_repo_roots);
        assert_eq!(roots.backup_protected_containers, ["db"]);
        cfg.allow_root_apps = false;
        assert!(!roots_from(&cfg).allow_root_apps);
    }

    #[tokio::test(start_paused = true)]
    async fn accept_errors_back_off_exponentially() {
        let (server_side, _client) = UnixStream::pair().unwrap();
        let flaky = Arc::new(Flaky {
            calls: Default::default(),
            stream: std::sync::Mutex::new(Some(server_side)),
        });
        let cfg = AgentConfig {
            // Never bound: serve_loop only removes it on exit.
            socket: std::path::PathBuf::new(),
            allowed_uid: 0,
            socket_gid: None,
            agent: aio_ops_core::AgentConfig::default(),
            allow_root_apps: false,
        };
        let task = tokio::spawn(serve_loop(
            flaky.clone(),
            cfg,
            Limits::default(),
            std::future::pending::<()>(),
        ));
        tokio::time::sleep(Duration::from_secs(1)).await;
        task.abort();
        let calls = flaky.calls.lock().unwrap().clone();
        let gaps: Vec<u128> = calls
            .windows(2)
            .map(|w| (w[1] - w[0]).as_millis())
            .collect();
        // 4 errors: waits 10, 20, 40, 80 ms; the 5th call succeeds and the
        // loop re-accepts at once; the error after it waits 10 ms (reset).
        assert_eq!(gaps[..3], [10, 20, 40]);
        assert_eq!(gaps[3], 80);
        assert_eq!(gaps[4], 0);
        assert_eq!(calls.len(), 7);
        // The call after the post-success error comes 10 ms later (reset).
        assert_eq!(gaps[5], 10);
    }

    #[test]
    fn chown_only_as_root() {
        assert!(can_chown(Uid::from_raw(0)));
        assert!(!can_chown(Uid::from_raw(1000)));
    }
}
