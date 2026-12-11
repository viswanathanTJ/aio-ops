//! Shared helpers for the observe lane's server tests: a started `AppState`
//! with a `FakeClock` and a `FakeAgent`, and a reader of the `events` rows
//! the hub's `DbEventSink` writes.
#![allow(dead_code)]

use std::path::Path;
use std::sync::Arc;

use aio_ops_server::AppState;
use aio_ops_test_support::{FakeAgent, FakeAgentHandle};

use crate::common::{self, FakeClock};

pub const URL: &str = "https://ops.example.com";

/// One stored event: `(kind, subject, severity)`.
pub type Captured = (String, String, String);

pub struct Env {
    pub state: AppState,
    pub clock: Arc<FakeClock>,
    pub agent: Option<FakeAgentHandle>,
}

impl Env {
    /// Unix seconds on the test clock.
    pub fn now(&self) -> i64 {
        use aio_ops_core::Clock;
        self.clock.now().unix_timestamp()
    }

    /// The stored events of `kind`, oldest first.
    pub async fn events_of(&self, kind: &str) -> Vec<Captured> {
        aio_ops_db::sqlx::query_as::<_, Captured>(
            "SELECT kind, subject, severity_hint FROM events WHERE kind = ? ORDER BY id",
        )
        .bind(kind)
        .fetch_all(&self.state.db)
        .await
        .unwrap()
    }

    pub fn stop_agent(&mut self) {
        self.agent = None;
    }

    pub fn start_agent(&mut self) {
        self.agent = Some(FakeAgent::start(&self.state.config.agent_socket));
    }
}

/// State with the fake agent running, before `tasks::startup`.
pub async fn env_unstarted(dir: &Path) -> Env {
    let clock = FakeClock::new();
    let cfg = common::config(dir, URL);
    let agent = FakeAgent::start(&cfg.agent_socket);
    let state = common::state_with_config(cfg, clock.clone()).await;
    Env {
        state,
        clock,
        agent: Some(agent),
    }
}

/// State with the fake agent running and every lane's startup done.
pub async fn env(dir: &Path) -> Env {
    let e = env_unstarted(dir).await;
    aio_ops_server::tasks::startup(&e.state)
        .await
        .expect("startup");
    e
}

/// An `acct::Env` (router, accounts, sessions) whose state has the fake
/// agent running and every lane's startup done, so `metrics.db` is open.
pub struct ApiEnv {
    pub e: common::acct::Env,
    pub agent: FakeAgentHandle,
}

pub async fn api_env() -> ApiEnv {
    api_env_with(|_| {}).await
}

/// Like [`api_env`], but `metrics.db` is a directory, so startup soft-fails
/// and the metrics store never opens.
pub async fn api_env_without_metrics_db() -> ApiEnv {
    api_env_with(|dir| std::fs::create_dir(dir.join("metrics.db")).unwrap()).await
}

/// [`api_env`] with `prepare` run on the data dir before startup.
async fn api_env_with(prepare: impl FnOnce(&Path)) -> ApiEnv {
    let dir = tempfile::tempdir().unwrap();
    prepare(dir.path());
    let clock = FakeClock::new();
    let cfg = common::config(dir.path(), URL);
    let agent = FakeAgent::start(&cfg.agent_socket);
    let st = common::state_with_config(cfg, clock.clone()).await;
    aio_ops_server::tasks::startup(&st).await.expect("startup");
    let app = common::app(st.clone(), common::peer(common::acct::CLIENT));
    ApiEnv {
        e: common::acct::Env {
            _dir: dir,
            st,
            app,
            clock,
        },
        agent,
    }
}
