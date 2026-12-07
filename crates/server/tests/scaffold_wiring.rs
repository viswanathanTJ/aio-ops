//! The scaffold's server split points: `AppState::new` seals a hub whose
//! slots all answer, the access lane's extension is built, and the startup
//! hooks run. The assertions hold whatever a lane installs in a slot.

mod common;

use aio_ops_server::tasks;

#[tokio::test]
async fn app_state_seals_the_hub_and_every_getter_answers() {
    let dir = tempfile::tempdir().unwrap();
    let st = common::state(dir.path(), "https://ops.example.com").await;
    let hub = &st.hub;
    let _ = hub.secrets();
    let _ = hub.events();
    let _ = hub.inventory();
    let _ = hub.app_inventory();
    let _ = hub.app_registry();
    let _ = hub.workloads();
    let _ = hub.deploy();
    let _ = hub.app_control();
    let _ = hub.app_health();
    let _ = hub.backup_trigger();
    let _ = hub.backup_query();
    let _ = hub.user_notifier();
    let _ = hub.ip_approvals();
    // The access lane's extension is built.
    let _: &std::sync::Arc<aio_ops_server::state_ext::access::AccessExt> = &st.access;
}

#[tokio::test]
async fn startup_hooks_run_without_error() {
    let dir = tempfile::tempdir().unwrap();
    let st = common::state(dir.path(), "https://ops.example.com").await;
    tasks::startup(&st).await.unwrap();
}
