//! Lane isolation of `AgentClient`, against the shared `FakeAgent`.
//!
//! The tests send `HostInfo` on `Logs` (delayed or dropped by a core
//! scenario) and `Ping` or `Version` on `Fast`.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aio_ops_proto::{Op, OpResult};
use aio_ops_server::{AgentCallError, AgentClient, AgentStatus, Lane};
use aio_ops_test_support::{FakeAgent, FakeAgentHandle};

fn start(dir: &Path) -> (AgentClient, FakeAgentHandle) {
    let socket = dir.join("agent.sock");
    let fake = FakeAgent::start(&socket);
    (AgentClient::new(socket), fake)
}

#[tokio::test]
async fn slow_logs_call_does_not_delay_fast() {
    let dir = tempfile::tempdir().unwrap();
    let (client, fake) = start(dir.path());
    fake.scenario("core", "delay_ms:2000:HostInfo").unwrap();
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
    fake.wait_for_request("HostInfo", 1).await; // Logs call is in flight

    let t = Instant::now();
    assert_eq!(client.call(Op::Ping).await.unwrap(), OpResult::Pong);
    let fast = t.elapsed();
    assert!(fast < Duration::from_millis(500), "fast ping took {fast:?}");

    assert_eq!(
        fake.connections(),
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
    let (client, fake) = start(dir.path());
    client.call(Op::Ping).await.unwrap();
    assert_eq!(client.status(), AgentStatus::Up);

    // A failing Logs call must not mark the agent down.
    fake.scenario("core", "drop_next:HostInfo").unwrap();
    let err = client.call_on(Lane::Logs, Op::HostInfo).await.unwrap_err();
    assert!(matches!(err, AgentCallError::Io(_)), "{err:?}");
    assert_eq!(client.status(), AgentStatus::Up);
}

#[tokio::test]
async fn dropped_connection_replays_an_idempotent_op_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let (client, fake) = start(dir.path());
    client.call_on(Lane::Fast, Op::Version).await.unwrap();
    // Cached stream: the fake drops it on this request, the client replays once.
    fake.scenario("core", "drop_next:Version").unwrap();
    let r = client.call_on(Lane::Fast, Op::Version).await.unwrap();
    assert!(matches!(r, OpResult::Version { .. }));
    assert_eq!(fake.requests("Version"), 3, "1 + dropped + 1 replay");
}
