// Frozen: owned by the orchestrator (contracts §h). Lanes: do not edit.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use aio_ops_access_api::{
    ApprovalError, ChannelKind, Decision, NoApprovals, NoChannel, NotifyError,
};
use aio_ops_audit::LocalKey;
use aio_ops_hub::{AlreadySet, Hub};
use aio_ops_observe_api::{EventSink, InventoryError, NullInventory, Severity, TracingEventSink};
use aio_ops_secrets::{LocalSealedStore, SecretStore};

async fn stub_secrets() -> (tempfile::TempDir, Arc<dyn SecretStore>) {
    let dir = tempfile::tempdir().unwrap();
    let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
    let key = Arc::new(LocalKey::load_or_create(&dir.path().join("local.key")).unwrap());
    (dir, Arc::new(LocalSealedStore::new(key, pool)))
}

#[derive(Default)]
struct CountingSink(AtomicUsize);

#[async_trait::async_trait]
impl EventSink for CountingSink {
    async fn emit(&self, _kind: &str, _subject: &str, _sev: Severity, _data: serde_json::Value) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn hub_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Hub>();
}

#[test]
fn set_twice_is_already_set() {
    let hub = Hub::new();
    assert!(hub.set_events(Arc::new(TracingEventSink)).is_ok());
    let again: Result<(), AlreadySet> = hub.set_events(Arc::new(TracingEventSink));
    assert!(again.is_err());
    assert!(hub.set_inventory(Arc::new(NullInventory)).is_ok());
    assert!(hub.set_inventory(Arc::new(NullInventory)).is_err());
    assert!(hub.set_user_notifier(Arc::new(NoChannel)).is_ok());
    assert!(hub.set_user_notifier(Arc::new(NoChannel)).is_err());
    assert!(hub.set_ip_approvals(Arc::new(NoApprovals)).is_ok());
    assert!(hub.set_ip_approvals(Arc::new(NoApprovals)).is_err());
}

#[tokio::test]
async fn seal_fills_only_unset() {
    let (_dir, secrets) = stub_secrets().await;
    let hub = Hub::new();
    let counting = Arc::new(CountingSink::default());
    hub.set_events(counting.clone()).unwrap();
    hub.seal(secrets);

    hub.events()
        .emit(
            "test.kind",
            "subject",
            Severity::Info,
            serde_json::Value::Null,
        )
        .await;
    assert_eq!(counting.0.load(Ordering::SeqCst), 1);

    assert!(matches!(
        hub.inventory().containers().await,
        Err(InventoryError::Unavailable)
    ));
    assert!(hub.app_inventory().apps().await.unwrap().is_empty());
    assert!(hub.app_registry().list().await.unwrap().is_empty());
    // The access slots serve their stubs.
    let notifier = hub.user_notifier();
    assert!(!notifier.installed());
    assert!(notifier.reachable("user").await.is_empty());
    assert!(!notifier.any_reachable().await);
    let msg = aio_ops_access_api::ApprovalMessage {
        request_id: "r".to_owned(),
        account: "a".to_owned(),
        network: "203.0.113.7".to_owned(),
        device: "d".to_owned(),
        created_at: 0,
        expires_at: 0,
        telegram_buttons: false,
    };
    let url = secrecy::SecretString::from("https://ops.example.com/approve#t");
    assert!(matches!(
        notifier
            .send_ip_approval("user", ChannelKind::Email, &msg, &url)
            .await,
        Err(NotifyError::Unavailable)
    ));
    assert!(matches!(
        hub.ip_approvals()
            .decide_from_channel(
                &secrecy::SecretString::from("t"),
                Decision::Approve,
                ChannelKind::Telegram
            )
            .await,
        Err(ApprovalError::Unavailable)
    ));
    // A slot seal() filled stays filled.
    assert!(hub.set_inventory(Arc::new(NullInventory)).is_err());
    assert!(hub.set_events(Arc::new(TracingEventSink)).is_err());
    assert!(hub.set_user_notifier(Arc::new(NoChannel)).is_err());
    assert!(hub.set_ip_approvals(Arc::new(NoApprovals)).is_err());
    // Every getter answers after seal().
    let _ = (
        hub.secrets(),
        hub.workloads(),
        hub.deploy(),
        hub.app_control(),
        hub.app_health(),
        hub.backup_trigger(),
        hub.backup_query(),
        hub.user_notifier(),
        hub.ip_approvals(),
    );
}

#[test]
#[should_panic(expected = "hub getter `user_notifier` called before seal()")]
fn user_notifier_before_seal_panics() {
    let _ = Hub::new().user_notifier();
}

#[test]
#[should_panic(expected = "hub getter `ip_approvals` called before seal()")]
fn ip_approvals_before_seal_panics() {
    let hub = Hub::new();
    hub.set_ip_approvals(Arc::new(NoApprovals)).unwrap();
    let _ = hub.ip_approvals();
}

/// A slot a lane set before seal() keeps the lane's value.
#[tokio::test]
async fn seal_keeps_a_lane_set_access_slot() {
    struct Installed;
    #[async_trait::async_trait]
    impl aio_ops_access_api::UserNotifier for Installed {
        fn installed(&self) -> bool {
            true
        }
        async fn reachable(&self, _: &str) -> Vec<ChannelKind> {
            vec![ChannelKind::Email]
        }
        async fn any_reachable(&self) -> bool {
            true
        }
        async fn send_ip_approval(
            &self,
            _: &str,
            _: ChannelKind,
            _: &aio_ops_access_api::ApprovalMessage,
            _: &secrecy::SecretString,
        ) -> Result<(), NotifyError> {
            Ok(())
        }
    }
    let (_dir, secrets) = stub_secrets().await;
    let hub = Hub::new();
    hub.set_user_notifier(Arc::new(Installed)).unwrap();
    hub.seal(secrets);
    assert!(hub.user_notifier().installed());
}

#[test]
#[should_panic(expected = "called before seal()")]
fn getter_before_seal_panics() {
    let hub = Hub::new();
    // Even a slot a lane already filled is not served until seal().
    hub.set_events(Arc::new(TracingEventSink)).unwrap();
    let _ = hub.events();
}

struct Deploy {
    hub: Arc<Hub>,
}
impl Deploy {
    async fn backup_is_noop(&self) -> bool {
        let app = aio_ops_apps_api::AppRef::ComposeProject("x".to_owned());
        self.hub
            .backup_trigger()
            .run_for_app(&app, aio_ops_backup_api::BackupReason::PreDeploy)
            .await
            .unwrap()
            .is_none()
    }
}

struct Backup {
    hub: Arc<Hub>,
}
impl Backup {
    async fn workloads_unavailable(&self) -> bool {
        let c = aio_ops_apps_api::ContainerRef::Id("abc".to_owned());
        let actor = aio_ops_audit::Actor::system("backup");
        matches!(
            self.hub.workloads().stop(&c, &actor).await,
            Err(aio_ops_apps_api::AppsError::Unavailable)
        )
    }
}

#[tokio::test]
async fn late_getter_breaks_construction_cycle() {
    let (_dir, secrets) = stub_secrets().await;
    let hub = Hub::new();
    // Both construct before seal(): neither touches a getter in its constructor.
    let deploy = Deploy { hub: hub.clone() };
    let backup = Backup { hub: hub.clone() };
    hub.seal(secrets);
    assert!(deploy.backup_is_noop().await);
    assert!(backup.workloads_unavailable().await);
}
