//! The server's `AgentClient` against `FakeAgent`: core ops, the `delay_ms`
//! and `drop_next` core scenarios, the control socket and lane dispatch.

use std::sync::Arc;
use std::time::{Duration, Instant};

use aio_ops_proto::{
    AgentError, Hello, Op, OpResult, Outcome, PROTOCOL_VERSION, Response, encode_frame, frame_len,
};
use aio_ops_server::{AgentCallError, AgentClient, AgentStatus, Lane};
use aio_ops_test_support::{FakeAgent, FakeAgentHandle};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

fn start() -> (tempfile::TempDir, FakeAgentHandle, AgentClient) {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("agent.sock");
    let agent = FakeAgent::start(&socket);
    (dir, agent, AgentClient::new(socket))
}

/// One request on the control socket; returns the reply line.
async fn ctl(agent: &FakeAgentHandle, line: &str) -> serde_json::Value {
    let s = UnixStream::connect(agent.ctl_socket()).await.unwrap();
    let mut s = BufReader::new(s);
    s.write_all(format!("{line}\n").as_bytes()).await.unwrap();
    let mut reply = String::new();
    s.read_line(&mut reply).await.unwrap();
    serde_json::from_str(&reply).unwrap()
}

#[tokio::test]
async fn core_ops_are_answered_like_the_real_agent() {
    let (_dir, agent, client) = start();
    assert_eq!(client.call(Op::Ping).await.unwrap(), OpResult::Pong);
    match client.call(Op::Version).await.unwrap() {
        OpResult::Version { version, protocol } => {
            assert_eq!(protocol, PROTOCOL_VERSION);
            assert_eq!(protocol, 2, "scaffold protocol: CORE_REV 2, lanes at 0");
            assert!(!version.is_empty());
        }
        other => panic!("{other:?}"),
    }
    match client.call(Op::HostInfo).await.unwrap() {
        OpResult::HostInfo(h) => {
            assert!(!h.hostname.is_empty() && !h.os.is_empty());
            assert!(!h.kernel.is_empty() && !h.arch.is_empty());
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(client.status(), AgentStatus::Up);
    assert_eq!(agent.requests("Ping"), 1);
    assert_eq!(agent.requests("HostInfo"), 1);
}

#[tokio::test]
async fn a_client_on_another_protocol_gets_version_mismatch() {
    let (_dir, agent, _client) = start();
    let mut s = UnixStream::connect(agent.socket()).await.unwrap();
    let hello = Hello {
        protocol: PROTOCOL_VERSION + 1,
        version: "x".into(),
    };
    s.write_all(&encode_frame(&hello)).await.unwrap();
    let mut header = [0u8; 4];
    s.read_exact(&mut header).await.unwrap();
    let mut body = vec![0u8; frame_len(header).unwrap()];
    s.read_exact(&mut body).await.unwrap();
    let r: Response = serde_json::from_slice(&body).unwrap();
    assert_eq!(r.outcome, Outcome::Err(AgentError::VersionMismatch));
}

#[tokio::test]
async fn delay_ms_on_a_logs_call_does_not_delay_fast() {
    let (_dir, agent, client) = start();
    let client = Arc::new(client);
    // Core lane, scoped to HostInfo; set through the control socket.
    let r = ctl(
        &agent,
        r#"{"lane":"core","scenario":"delay_ms:2000:HostInfo"}"#,
    )
    .await;
    assert_eq!(r["ok"], true, "{r}");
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
    agent.wait_for_request("HostInfo", 1).await; // Logs call is in flight

    let t = Instant::now();
    assert_eq!(client.call(Op::Ping).await.unwrap(), OpResult::Pong);
    let fast = t.elapsed();
    assert!(fast < Duration::from_millis(500), "fast ping took {fast:?}");
    assert_eq!(
        agent.connections(),
        2,
        "Fast and Logs use distinct connections"
    );
    let slow = slow.await.unwrap();
    assert!(slow >= Duration::from_secs(2), "logs call took {slow:?}");
}

#[tokio::test]
async fn drop_next_triggers_exactly_one_idempotent_replay() {
    let (_dir, agent, client) = start();
    client.call_on(Lane::Fast, Op::Version).await.unwrap();
    agent.scenario("core", "drop_next:Version").unwrap();
    // Cached stream: the fake drops it on this request, the client replays once.
    let r = client.call_on(Lane::Fast, Op::Version).await.unwrap();
    assert!(matches!(r, OpResult::Version { .. }));
    assert_eq!(agent.requests("Version"), 3, "1 + dropped + 1 replay");
    // One-shot: the next call is answered at once.
    client.call_on(Lane::Fast, Op::Version).await.unwrap();
    assert_eq!(agent.requests("Version"), 4);
}

#[tokio::test]
async fn drop_next_on_a_fresh_connection_is_an_io_error_and_leaves_status_up() {
    let (_dir, agent, client) = start();
    client.call(Op::Ping).await.unwrap();
    agent.scenario("core", "drop_next:HostInfo").unwrap();
    let err = client.call_on(Lane::Logs, Op::HostInfo).await.unwrap_err();
    assert!(matches!(err, AgentCallError::Io(_)), "{err:?}");
    assert_eq!(client.status(), AgentStatus::Up);
}

#[tokio::test]
async fn control_socket_validates_and_resets() {
    let (_dir, agent, client) = start();
    let bad = ctl(&agent, r#"{"lane":"nope","scenario":"x"}"#).await;
    assert_eq!(bad["ok"], false, "{bad}");
    let bad = ctl(&agent, r#"{"lane":"core","scenario":"explode"}"#).await;
    assert_eq!(bad["ok"], false, "{bad}");
    let bad = ctl(&agent, "not json").await;
    assert_eq!(bad["ok"], false, "{bad}");

    let ok = ctl(&agent, r#"{"lane":"observe","scenario":"busy"}"#).await;
    assert_eq!(ok["ok"], true, "{ok}");
    assert_eq!(agent.lane_scenario("observe"), "busy");
    assert_eq!(agent.lane_scenario("deploy"), "default");

    agent.scenario("core", "delay_ms:5000").unwrap();
    agent.scenario("core", "reset").unwrap();
    assert_eq!(agent.lane_scenario("observe"), "default");
    let t = Instant::now();
    client.call(Op::Ping).await.unwrap();
    assert!(t.elapsed() < Duration::from_secs(2), "reset clears delays");
}
