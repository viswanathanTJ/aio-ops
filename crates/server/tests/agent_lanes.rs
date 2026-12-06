//! Lane isolation of `AgentClient`, against a small local fake agent.
//!
//! The fake speaks the real framing and Hello. It tells the lanes apart by op:
//! the tests send `HostInfo` on `Logs` (delayed or dropped) and `Ping` or
//! `Version` on `Fast`.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aio_ops_proto::{
    Hello, HostInfo, Op, OpResult, Outcome, PROTOCOL_VERSION, Request, Response, encode_frame,
    frame_len,
};
use aio_ops_server::{AgentCallError, AgentClient, AgentStatus, Lane};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;

#[derive(Clone, Copy)]
enum HostInfoMode {
    Delay(Duration),
    Drop,
}

struct Fake {
    host_info: HostInfoMode,
    /// `Version` requests seen; the 2nd is dropped without a reply.
    versions: AtomicUsize,
    connections: AtomicUsize,
    /// Signalled when a `HostInfo` request arrives.
    host_info_seen: Notify,
}

async fn read_frame(s: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    s.read_exact(&mut header).await?;
    let mut body = vec![0u8; frame_len(header).expect("frame within limit")];
    s.read_exact(&mut body).await?;
    Ok(body)
}

async fn write_frame<T: Serialize>(s: &mut UnixStream, v: &T) -> std::io::Result<()> {
    s.write_all(&encode_frame(v)).await
}

async fn serve_conn(fake: Arc<Fake>, mut s: UnixStream) -> std::io::Result<()> {
    read_frame(&mut s).await?;
    let hello = Hello {
        protocol: PROTOCOL_VERSION,
        version: "test".into(),
    };
    write_frame(&mut s, &hello).await?;
    loop {
        let req: Request = serde_json::from_slice(&read_frame(&mut s).await?).expect("request");
        let result = match req.op {
            Op::Ping => OpResult::Pong,
            Op::Version => {
                if fake.versions.fetch_add(1, Ordering::SeqCst) == 1 {
                    return Ok(()); // drop the stream, reply never sent
                }
                OpResult::Version {
                    version: "test".into(),
                    protocol: PROTOCOL_VERSION,
                }
            }
            Op::HostInfo => {
                fake.host_info_seen.notify_one();
                match fake.host_info {
                    HostInfoMode::Delay(d) => tokio::time::sleep(d).await,
                    HostInfoMode::Drop => return Ok(()),
                }
                OpResult::HostInfo(HostInfo {
                    hostname: "h".into(),
                    os: "o".into(),
                    kernel: "k".into(),
                    arch: "a".into(),
                    uptime_s: 1,
                })
            }
            other => panic!("unexpected op {other:?}"),
        };
        let resp = Response {
            id: req.id,
            outcome: Outcome::Ok(result),
        };
        write_frame(&mut s, &resp).await?;
    }
}

fn start(dir: &Path, host_info: HostInfoMode) -> (AgentClient, Arc<Fake>) {
    let socket = dir.join("agent.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let fake = Arc::new(Fake {
        host_info,
        versions: AtomicUsize::new(0),
        connections: AtomicUsize::new(0),
        host_info_seen: Notify::new(),
    });
    let f = fake.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = listener.accept().await.unwrap();
            f.connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve_conn(f.clone(), s));
        }
    });
    (AgentClient::new(socket), fake)
}

#[tokio::test]
async fn slow_logs_call_does_not_delay_fast() {
    let dir = tempfile::tempdir().unwrap();
    let (client, fake) = start(dir.path(), HostInfoMode::Delay(Duration::from_secs(2)));
    let client = Arc::new(client);
    // Warm the Fast lane so only the call itself is timed.
    client.call_on(Lane::Fast, Op::Ping).await.unwrap();

    let slow = {
        let c = client.clone();
        tokio::spawn(async move {
            let t = Instant::now();
            c.call_on(Lane::Logs, Op::HostInfo).await.unwrap();
            t.elapsed()
        })
    };
    fake.host_info_seen.notified().await; // Logs call is in flight

    let t = Instant::now();
    assert_eq!(client.call(Op::Ping).await.unwrap(), OpResult::Pong);
    let fast = t.elapsed();
    assert!(fast < Duration::from_millis(500), "fast ping took {fast:?}");

    assert_eq!(
        fake.connections.load(Ordering::SeqCst),
        2,
        "Fast and Logs use distinct connections"
    );
    let slow = slow.await.unwrap();
    assert!(slow >= Duration::from_secs(2), "logs call took {slow:?}");
    eprintln!("lane timings: fast ping {fast:?} while logs call took {slow:?}");
}

#[tokio::test]
async fn status_reflects_fast_only() {
    let dir = tempfile::tempdir().unwrap();
    let (client, _fake) = start(dir.path(), HostInfoMode::Drop);
    client.call(Op::Ping).await.unwrap();
    assert_eq!(client.status(), AgentStatus::Up);

    // A failing Logs call must not mark the agent down.
    let err = client.call_on(Lane::Logs, Op::HostInfo).await.unwrap_err();
    assert!(matches!(err, AgentCallError::Io(_)), "{err:?}");
    assert_eq!(client.status(), AgentStatus::Up);
}

#[tokio::test]
async fn dropped_connection_replays_an_idempotent_op_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let (client, fake) = start(dir.path(), HostInfoMode::Drop);
    client.call_on(Lane::Fast, Op::Version).await.unwrap();
    // Cached stream: the fake drops it on this request, the client replays once.
    let r = client.call_on(Lane::Fast, Op::Version).await.unwrap();
    assert!(matches!(r, OpResult::Version { .. }));
    assert_eq!(
        fake.versions.load(Ordering::SeqCst),
        3,
        "1 + dropped + 1 replay"
    );
}
