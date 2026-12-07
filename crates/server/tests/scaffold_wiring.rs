//! The scaffold's server split points: the merged OpenAPI document is the
//! v0.0.1 one, `AppState::new` leaves a sealed hub full of stubs, and the
//! startup hooks run.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aio_ops_observe_api::Severity;
use aio_ops_secrets::VaultState;
use aio_ops_server::{VERSION, openapi_json, tasks};
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};

/// `openapi_json()` at v0.0.1 (captured before the split), with the info
/// version replaced by `@VERSION@` so a release bump does not break it.
const OPENAPI_V0_0_1: &str = include_str!("fixtures/openapi-v0.0.1.json");

#[test]
fn openapi_is_byte_identical_to_v0_0_1() {
    let want = OPENAPI_V0_0_1.replace(
        "\"version\": \"@VERSION@\"",
        &format!("\"version\": \"{VERSION}\""),
    );
    assert_eq!(openapi_json(), want);
}

#[tokio::test]
async fn app_state_seals_the_hub_with_stubs() {
    let dir = tempfile::tempdir().unwrap();
    let st = common::state(dir.path(), "https://ops.example.com").await;
    assert_eq!(st.hub.secrets().state(), VaultState::NotSetUp);
    // The access slots (contracts §l A8) hold their stubs.
    assert!(!st.hub.user_notifier().installed());
    assert!(!st.hub.user_notifier().any_reachable().await);
    assert!(matches!(
        st.hub
            .ip_approvals()
            .decide_from_channel(
                &secrecy::SecretString::from("t"),
                aio_ops_access_api::Decision::Deny,
                aio_ops_access_api::ChannelKind::Telegram,
            )
            .await,
        Err(aio_ops_access_api::ApprovalError::Unavailable)
    ));
    // The access lane's extension is built.
    let _: &std::sync::Arc<aio_ops_server::state_ext::access::AccessExt> = &st.access;
}

/// Counts events on the stub sink's target.
struct EventsCounter(Arc<AtomicUsize>);

impl<S: Subscriber> Layer<S> for EventsCounter {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        if event.metadata().target() == "aio_ops::events" {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
}

#[tokio::test]
async fn app_state_events_slot_is_the_tracing_sink() {
    let dir = tempfile::tempdir().unwrap();
    let st = common::state(dir.path(), "https://ops.example.com").await;
    let count = Arc::new(AtomicUsize::new(0));
    let subscriber = tracing_subscriber::registry().with(EventsCounter(count.clone()));
    let _guard = tracing::subscriber::set_default(subscriber);
    st.hub
        .events()
        .emit(
            "test.kind",
            "subject",
            Severity::Info,
            serde_json::json!({}),
        )
        .await;
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn startup_hooks_run_without_error() {
    let dir = tempfile::tempdir().unwrap();
    let st = common::state(dir.path(), "https://ops.example.com").await;
    tasks::startup(&st).await.unwrap();
}
