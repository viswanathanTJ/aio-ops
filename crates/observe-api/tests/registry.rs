use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aio_ops_observe_api::inventory::{Inventory, InventoryError, NullInventory};
use aio_ops_observe_api::kinds::{self, EventKindDef};
use aio_ops_observe_api::rules::{self, BuiltinEventRule};
use aio_ops_observe_api::{EventSink, Severity, TracingEventSink};
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};

const fn kind(k: &'static str) -> EventKindDef {
    EventKindDef {
        kind: k,
        default_severity: Severity::Info,
        summary: "fixture",
    }
}

const fn rule(key: &'static str, event_kind: &'static str) -> BuiltinEventRule {
    BuiltinEventRule {
        builtin_key: key,
        name: "Fixture",
        event_kind,
        min_count: 1,
        window_s: 0,
        severity: Severity::Warning,
        digest_only: false,
    }
}

#[test]
fn kinds_unique_and_well_formed() {
    let registered: Vec<EventKindDef> = kinds::all().cloned().collect();
    kinds::validate(&registered).expect("registered kinds are valid");

    kinds::validate(&[kind("backup.run_failed"), kind("deploy.ok.v2")]).expect("valid fixture");
    for bad in [
        "",
        "nodot",
        "Upper.case",
        "a..b",
        ".a",
        "a.",
        "a b.c",
        "a.b-c",
    ] {
        assert!(
            kinds::validate(&[kind(bad)]).is_err(),
            "{bad:?} must be rejected"
        );
    }
    assert!(
        kinds::validate(&[kind("a.b"), kind("a.b")]).is_err(),
        "duplicate"
    );
    assert!(!kinds::is_registered("nope.nothing"));
}

#[test]
fn rules_reference_registered_kinds() {
    let registered = [kind("backup.run_failed")];
    let all: Vec<BuiltinEventRule> = rules::all_event_rules().cloned().collect();
    rules::validate_rules(&all).expect("builtin rules are valid");

    rules::validate_rules_against(&[rule("backup_failed", "backup.run_failed")], &registered)
        .expect("valid fixture");
    for bad in ["", "Upper", "a-b", "a.b", "a b"] {
        assert!(
            rules::validate_rules_against(&[rule(bad, "backup.run_failed")], &registered).is_err(),
            "{bad:?} must be rejected"
        );
    }
    assert!(
        rules::validate_rules_against(
            &[
                rule("k", "backup.run_failed"),
                rule("k", "backup.run_failed")
            ],
            &registered
        )
        .is_err(),
        "duplicate key"
    );
    assert!(
        rules::validate_rules_against(&[rule("k", "other.unknown")], &registered).is_err(),
        "unregistered kind"
    );
}

#[tokio::test]
async fn null_inventory_unavailable() {
    let inv = NullInventory;
    assert!(matches!(
        inv.containers().await,
        Err(InventoryError::Unavailable)
    ));
    assert!(matches!(
        inv.container("x").await,
        Err(InventoryError::Unavailable)
    ));
    assert!(matches!(
        inv.units().await,
        Err(InventoryError::Unavailable)
    ));
    assert!(matches!(
        inv.listening_ports().await,
        Err(InventoryError::Unavailable)
    ));
    assert!(matches!(
        inv.cron_jobs().await,
        Err(InventoryError::Unavailable)
    ));
    assert!(matches!(
        inv.cron_last_success("j").await,
        Err(InventoryError::Unavailable)
    ));
    assert!(matches!(
        inv.saved_query_matches("q", 0).await,
        Err(InventoryError::Unavailable)
    ));
}

struct Counter(Arc<AtomicUsize>);

impl<S: Subscriber> Layer<S> for Counter {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        if event.metadata().target() == "aio_ops::events" {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
}

#[test]
fn tracing_sink_logs_once() {
    let count = Arc::new(AtomicUsize::new(0));
    let subscriber = tracing_subscriber::registry().with(Counter(count.clone()));
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    tracing::subscriber::with_default(subscriber, || {
        rt.block_on(TracingEventSink.emit(
            "deploy.finished",
            "app:example",
            Severity::Info,
            serde_json::json!({}),
        ));
    });
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

/// The access lane's kinds and rule (contracts §l A8) are in the registries,
/// carry the `access.` prefix and pass the registry checks.
#[test]
fn access_kinds_and_rule_are_registered() {
    let access: Vec<&EventKindDef> = kinds::access::KINDS.iter().collect();
    assert_eq!(
        access
            .iter()
            .map(|k| (k.kind, k.default_severity))
            .collect::<Vec<_>>(),
        [
            ("access.request_created", Severity::Info),
            ("access.request_denied", Severity::Warning),
            ("access.layer_disabled", Severity::Warning),
        ]
    );
    for k in &access {
        assert!(k.kind.starts_with("access."), "{}", k.kind);
        assert!(kinds::is_registered(k.kind), "{}", k.kind);
        assert!(!k.summary.is_empty(), "{}", k.kind);
    }
    let rule = rules::all_event_rules()
        .find(|r| r.builtin_key == "access_layer_disabled")
        .expect("access_layer_disabled is a built-in rule");
    assert_eq!(rule.event_kind, "access.layer_disabled");
    assert_eq!(rule.severity, Severity::Warning);
    assert_eq!((rule.min_count, rule.window_s), (1, 0), "instant");
    assert!(!rule.digest_only);
    assert_eq!(rules::access::RULES.len(), 1);
}
