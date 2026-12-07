use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aio_ops_agent::{AgentConfig, Limits, bind, serve, serve_with};
use aio_ops_proto::{
    AgentError, Hello, MAX_FRAME, Op, OpResult, Outcome, PROTOCOL_VERSION, Request, Response,
    encode_frame,
};
use nix::unistd::Uid;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::oneshot;

fn current_uid() -> u32 {
    Uid::current().as_raw()
}

fn cfg(dir: &Path, allowed_uid: u32) -> AgentConfig {
    AgentConfig {
        socket: dir.join("agent.sock"),
        allowed_uid,
        socket_gid: None,
        agent: Default::default(),
        allow_root_apps: false,
    }
}

/// Bind and serve in the background; dropping the guard stops the agent.
struct Running {
    socket: PathBuf,
    _stop: oneshot::Sender<()>,
}

fn start(cfg: AgentConfig) -> Running {
    let listener = bind(&cfg).expect("bind");
    let socket = cfg.socket.clone();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve(listener, cfg, async {
            let _ = rx.await;
        })
        .await;
    });
    Running { socket, _stop: tx }
}

fn start_with(cfg: AgentConfig, limits: Limits) -> Running {
    let listener = bind(&cfg).expect("bind");
    let socket = cfg.socket.clone();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_with(listener, cfg, limits, async {
            let _ = rx.await;
        })
        .await;
    });
    Running { socket, _stop: tx }
}

async fn read_frame(s: &mut UnixStream) -> Option<Vec<u8>> {
    let mut h = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut h))
        .await
        .ok()?
        .ok()?;
    let mut b = vec![0u8; u32::from_be_bytes(h) as usize];
    s.read_exact(&mut b).await.ok()?;
    Some(b)
}

async fn send<T: serde::Serialize>(s: &mut UnixStream, v: &T) {
    s.write_all(&encode_frame(v)).await.unwrap();
}

fn hello() -> Hello {
    Hello {
        protocol: PROTOCOL_VERSION,
        version: "test".into(),
    }
}

async fn connect(path: &Path) -> UnixStream {
    let mut s = UnixStream::connect(path).await.unwrap();
    send(&mut s, &hello()).await;
    let reply: Hello =
        serde_json::from_slice(&read_frame(&mut s).await.expect("hello reply")).unwrap();
    assert_eq!(reply.protocol, PROTOCOL_VERSION);
    s
}

async fn call(s: &mut UnixStream, id: u64, op: Op) -> Response {
    send(s, &Request { id, op }).await;
    serde_json::from_slice(&read_frame(s).await.expect("response")).unwrap()
}

/// True when the peer closed the connection without sending more data.
async fn is_eof(s: &mut UnixStream) -> bool {
    let mut b = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::from_secs(5), s.read(&mut b)).await,
        Ok(Ok(0) | Err(_))
    )
}

#[tokio::test]
async fn ping_and_hostinfo_roundtrip() {
    let d = tempfile::tempdir().unwrap();
    let a = start(cfg(d.path(), current_uid()));
    let mut s = connect(&a.socket).await;
    assert_eq!(
        call(&mut s, 1, Op::Ping).await,
        Response {
            id: 1,
            outcome: Outcome::Ok(OpResult::Pong)
        }
    );
    match call(&mut s, 2, Op::HostInfo).await.outcome {
        Outcome::Ok(OpResult::HostInfo(h)) => {
            assert!(!h.hostname.is_empty());
            assert!(!h.kernel.is_empty());
        }
        o => panic!("unexpected {o:?}"),
    }
    match call(&mut s, 3, Op::Version).await.outcome {
        Outcome::Ok(OpResult::Version { protocol, .. }) => assert_eq!(protocol, PROTOCOL_VERSION),
        o => panic!("unexpected {o:?}"),
    }
}

#[tokio::test]
async fn peer_with_other_uid_is_dropped() {
    let d = tempfile::tempdir().unwrap();
    let a = start(cfg(d.path(), current_uid() + 1));
    let mut s = UnixStream::connect(&a.socket).await.unwrap();
    let _ = s.write_all(&encode_frame(&hello())).await;
    assert!(
        read_frame(&mut s).await.is_none(),
        "no Hello reply for a disallowed uid"
    );
}

#[tokio::test]
async fn bad_request_answers_and_agent_survives() {
    let d = tempfile::tempdir().unwrap();
    let a = start(cfg(d.path(), current_uid()));
    let mut s = connect(&a.socket).await;
    s.write_all(&{
        let body = br#"{"id":3,"op":{"type":"RmRf"}}"#;
        let mut f = (body.len() as u32).to_be_bytes().to_vec();
        f.extend_from_slice(body);
        f
    })
    .await
    .unwrap();
    let r: Response = serde_json::from_slice(&read_frame(&mut s).await.unwrap()).unwrap();
    assert_eq!(r.id, 3);
    assert!(matches!(r.outcome, Outcome::Err(AgentError::BadRequest(_))));
    let mut s2 = connect(&a.socket).await;
    assert_eq!(
        call(&mut s2, 4, Op::Ping).await.outcome,
        Outcome::Ok(OpResult::Pong)
    );
}

#[tokio::test]
async fn oversized_frame_drops_connection_only() {
    let d = tempfile::tempdir().unwrap();
    let a = start(cfg(d.path(), current_uid()));
    let mut s = connect(&a.socket).await;
    s.write_all(&((MAX_FRAME as u32) + 1).to_be_bytes())
        .await
        .unwrap();
    assert!(is_eof(&mut s).await);
    let mut s2 = connect(&a.socket).await;
    assert_eq!(
        call(&mut s2, 1, Op::Ping).await.outcome,
        Outcome::Ok(OpResult::Pong)
    );
}

#[tokio::test]
async fn hello_version_mismatch() {
    let d = tempfile::tempdir().unwrap();
    let a = start(cfg(d.path(), current_uid()));
    let mut s = UnixStream::connect(&a.socket).await.unwrap();
    send(
        &mut s,
        &Hello {
            protocol: 99,
            version: "x".into(),
        },
    )
    .await;
    let r: Response = serde_json::from_slice(&read_frame(&mut s).await.unwrap()).unwrap();
    assert_eq!(
        r,
        Response {
            id: 0,
            outcome: Outcome::Err(AgentError::VersionMismatch)
        }
    );
    assert!(is_eof(&mut s).await);
}

#[tokio::test]
async fn stale_socket_is_replaced() {
    let d = tempfile::tempdir().unwrap();
    let c = cfg(d.path(), current_uid());
    // A socket file nobody listens on: bind then drop the listener.
    drop(std::os::unix::net::UnixListener::bind(&c.socket).unwrap());
    assert!(c.socket.exists());
    let a = start(c);
    let mut s = connect(&a.socket).await;
    assert_eq!(
        call(&mut s, 1, Op::Ping).await.outcome,
        Outcome::Ok(OpResult::Pong)
    );
}

#[tokio::test]
async fn live_socket_refuses_second_bind() {
    let d = tempfile::tempdir().unwrap();
    let c = cfg(d.path(), current_uid());
    let a = start(c.clone());
    let err = bind(&c).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    assert!(err.to_string().contains("another agent is running"));
    // The first agent is untouched.
    let mut s = connect(&a.socket).await;
    assert_eq!(
        call(&mut s, 1, Op::Ping).await.outcome,
        Outcome::Ok(OpResult::Pong)
    );
}

#[tokio::test]
async fn socket_mode_is_0660() {
    let d = tempfile::tempdir().unwrap();
    let a = start(cfg(d.path(), current_uid()));
    let mode = std::fs::metadata(&a.socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o660);
}

#[tokio::test]
async fn client_call_works() {
    let d = tempfile::tempdir().unwrap();
    let a = start(cfg(d.path(), current_uid()));
    let r = aio_ops_agent::client::call(&a.socket, Op::Ping)
        .await
        .unwrap();
    assert_eq!(r, OpResult::Pong);
}

#[tokio::test]
async fn idle_connection_is_closed() {
    let d = tempfile::tempdir().unwrap();
    let limits = Limits {
        idle_timeout: Duration::from_millis(200),
        ..Limits::default()
    };
    let a = start_with(cfg(d.path(), current_uid()), limits);
    let mut s = connect(&a.socket).await;
    // Active within the window: still served.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        call(&mut s, 1, Op::Ping).await.outcome,
        Outcome::Ok(OpResult::Pong)
    );
    // Then silent past the timeout: the agent hangs up.
    assert!(is_eof(&mut s).await);
}

#[tokio::test]
async fn connection_cap_queues_and_recovers() {
    let d = tempfile::tempdir().unwrap();
    let limits = Limits {
        max_connections: 2,
        ..Limits::default()
    };
    let a = start_with(cfg(d.path(), current_uid()), limits);
    let c1 = connect(&a.socket).await;
    let mut c2 = connect(&a.socket).await;

    // Third peer is over the cap: it connects (kernel backlog) but is not
    // served while the two slots are held.
    let mut c3 = UnixStream::connect(&a.socket).await.unwrap();
    send(&mut c3, &hello()).await;
    let mut b = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(300), c3.read(&mut b))
            .await
            .is_err(),
        "over-cap peer must not be served"
    );

    // The agent is not wedged: freeing a slot serves the waiting peer.
    drop(c1);
    let reply: Hello = serde_json::from_slice(&read_frame(&mut c3).await.expect("served")).unwrap();
    assert_eq!(reply.protocol, PROTOCOL_VERSION);
    assert_eq!(
        call(&mut c2, 9, Op::Ping).await.outcome,
        Outcome::Ok(OpResult::Pong)
    );
}

#[tokio::test]
async fn bind_with_gid_works_without_root() {
    if Uid::effective().is_root() {
        return; // chown succeeds as root; covered by the container test
    }
    let d = tempfile::tempdir().unwrap();
    let mut c = cfg(d.path(), current_uid());
    c.socket_gid = Some(0);
    let a = start(c);
    assert!(a.socket.exists());
}
