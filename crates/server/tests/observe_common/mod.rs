//! Shared helpers for the observe lane's server tests: a started `AppState`
//! with a `FakeClock` and a `FakeAgent`, and a capture of the events the
//! hub's sink writes (before Task 7 the sink is `TracingEventSink`, which
//! logs one line with target `aio_ops::events`).
#![allow(dead_code)]

use std::path::Path;
use std::sync::{Arc, Mutex};

use aio_ops_server::AppState;
use aio_ops_test_support::{FakeAgent, FakeAgentHandle};
use tracing::field::{Field, Visit};
use tracing::subscriber::DefaultGuard;
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};

use crate::common::{self, FakeClock};

pub const URL: &str = "https://ops.example.com";

/// One emitted event: `(kind, subject, severity)`.
pub type Captured = (String, String, String);

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<Captured>>>);

#[derive(Default)]
struct Fields {
    kind: String,
    subject: String,
    severity: String,
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "kind" => self.kind = value.to_string(),
            "subject" => self.subject = value.to_string(),
            "severity" => self.severity = value.to_string(),
            _ => {}
        }
    }

    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
}

impl<S: Subscriber> Layer<S> for Capture {
    fn on_event(&self, e: &Event<'_>, _: Context<'_, S>) {
        if e.metadata().target() != "aio_ops::events" {
            return;
        }
        let mut f = Fields::default();
        e.record(&mut f);
        self.0.lock().unwrap().push((f.kind, f.subject, f.severity));
    }
}

/// Events captured on this thread while the guard lives. Tests run on the
/// current-thread tokio runtime, so every emit lands here.
pub struct Events {
    seen: Arc<Mutex<Vec<Captured>>>,
    _guard: DefaultGuard,
}

impl Events {
    pub fn capture() -> Self {
        let cap = Capture::default();
        let seen = cap.0.clone();
        let guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(cap));
        Self {
            seen,
            _guard: guard,
        }
    }

    pub fn of_kind(&self, kind: &str) -> Vec<Captured> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.0 == kind)
            .cloned()
            .collect()
    }
}

pub struct Env {
    pub state: AppState,
    pub clock: Arc<FakeClock>,
    pub agent: Option<FakeAgentHandle>,
    pub events: Events,
}

impl Env {
    /// Unix seconds on the test clock.
    pub fn now(&self) -> i64 {
        use aio_ops_core::Clock;
        self.clock.now().unix_timestamp()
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
    let events = Events::capture();
    let clock = FakeClock::new();
    let cfg = common::config(dir, URL);
    let agent = FakeAgent::start(&cfg.agent_socket);
    let state = common::state_with_config(cfg, clock.clone()).await;
    Env {
        state,
        clock,
        agent: Some(agent),
        events,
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
