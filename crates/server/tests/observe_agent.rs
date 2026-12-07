//! `Observe.DiskUsage` through the server's `AgentClient`, against the shared
//! `FakeAgent` and its `observe` scenarios.

mod common;

use aio_ops_proto::observe::{DiskMount, ObserveOp, ObserveResult};
use aio_ops_proto::{AgentError, Op, OpResult};
use aio_ops_server::{AgentCallError, AppState, Lane};
use aio_ops_test_support::{FakeAgent, FakeAgentHandle};

const URL: &str = "https://ops.example.com";

async fn start(dir: &std::path::Path) -> (AppState, FakeAgentHandle) {
    let cfg = common::config(dir, URL);
    let fa = FakeAgent::start(&cfg.agent_socket);
    let state = common::state_with_config(cfg, common::FakeClock::new()).await;
    (state, fa)
}

async fn disk_usage(state: &AppState) -> Result<Vec<DiskMount>, AgentCallError> {
    match state
        .agent
        .call_on(Lane::Fast, Op::Observe(ObserveOp::DiskUsage))
        .await?
    {
        OpResult::Observe(ObserveResult::DiskUsage { mounts, truncated }) => {
            assert!(!truncated);
            Ok(mounts)
        }
        other => panic!("unexpected result {other:?}"),
    }
}

fn used_pct(m: &DiskMount) -> u64 {
    m.used_bytes * 100 / m.total_bytes
}

#[tokio::test]
async fn default_scenario_returns_two_mounts() {
    let dir = tempfile::tempdir().unwrap();
    let (state, _fa) = start(dir.path()).await;
    let mounts = disk_usage(&state).await.unwrap();
    let names: Vec<&str> = mounts.iter().map(|m| m.mount.as_str()).collect();
    assert_eq!(names, ["/", "/mnt/data"]);
    assert_eq!(
        (mounts[0].used_bytes, mounts[0].total_bytes),
        (58_000_000_000, 160_000_000_000)
    );
    assert_eq!(
        (mounts[1].used_bytes, mounts[1].total_bytes),
        (84_000_000_000, 100_000_000_000)
    );
}

#[tokio::test]
async fn disk_full_scenario_reports_root_at_97_percent() {
    let dir = tempfile::tempdir().unwrap();
    let (state, fa) = start(dir.path()).await;
    fa.scenario("observe", "disk_full").unwrap();
    let mounts = disk_usage(&state).await.unwrap();
    let root = mounts.iter().find(|m| m.mount == "/").unwrap();
    assert_eq!(used_pct(root), 97);
    assert_eq!(root.used_bytes * 100, root.total_bytes * 97);
}

#[tokio::test]
async fn error_scenario_is_an_agent_error() {
    let dir = tempfile::tempdir().unwrap();
    let (state, fa) = start(dir.path()).await;
    fa.scenario("observe", "error").unwrap();
    match disk_usage(&state).await {
        Err(AgentCallError::Agent(AgentError::Internal(msg))) => assert_eq!(msg, "statvfs failed"),
        other => panic!("expected an internal agent error, got {other:?}"),
    }
}
