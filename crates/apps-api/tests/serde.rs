// Owned by M2 (deploy) (contracts §h). Other lanes: do not edit.

use aio_ops_apps_api::{
    AppEnvKind, AppId, AppInventory, AppKind, AppRef, AppRegistry, AppsError, ContainerRef,
    DataMountKind, EnvId, NullAppInventory, NullAppRegistry, NullWorkloadControl, WorkloadControl,
};
use aio_ops_audit::Actor;
use serde_json::json;

#[test]
fn app_ref_compose_project_round_trips() {
    let r = AppRef::ComposeProject("x".to_owned());
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v, json!({"kind": "compose_project", "value": "x"}));
    assert_eq!(serde_json::from_value::<AppRef>(v).unwrap(), r);
}

#[test]
fn app_ref_app_is_a_bare_id() {
    let r = AppRef::App(AppId("01J0000000000000000000000A".to_owned()));
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(
        v,
        json!({"kind": "app", "value": "01J0000000000000000000000A"})
    );
    assert_eq!(serde_json::from_value::<AppRef>(v).unwrap(), r);
}

#[test]
fn container_ref_round_trips() {
    let c = ContainerRef::Name("web-1".to_owned());
    let v = serde_json::to_value(&c).unwrap();
    assert_eq!(v, json!({"kind": "name", "value": "web-1"}));
    assert_eq!(serde_json::from_value::<ContainerRef>(v).unwrap(), c);
}

fn assert_snake<T>(cases: &[(T, &str)])
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    for (value, s) in cases {
        let v = serde_json::to_value(value).unwrap();
        assert_eq!(v, json!(s), "{value:?} serialises as {s}");
        assert_eq!(&serde_json::from_value::<T>(v).unwrap(), value);
    }
}

#[test]
fn app_kind_is_snake_case() {
    assert_snake(&[
        (AppKind::Registry, "registry"),
        (AppKind::ComposeAdopted, "compose_adopted"),
        (AppKind::ContainerAdopted, "container_adopted"),
        (AppKind::Process, "process"),
    ]);
}

#[test]
fn data_mount_kind_is_snake_case() {
    assert_snake(&[
        (DataMountKind::Volume, "volume"),
        (DataMountKind::Bind, "bind"),
    ]);
}

#[test]
fn app_env_kind_is_snake_case() {
    assert_snake(&[
        (AppEnvKind::Compose, "compose"),
        (AppEnvKind::Native, "native"),
    ]);
}

#[tokio::test]
async fn null_app_inventory_is_empty() {
    let inv = NullAppInventory;
    assert!(inv.apps().await.unwrap().is_empty());
    let env = EnvId("01J0000000000000000000000B".to_owned());
    assert!(inv.env(&env).await.unwrap().is_none());
    assert!(inv.data_mounts(&env).await.unwrap().is_empty());
}

#[tokio::test]
async fn null_app_registry_is_empty() {
    assert!(NullAppRegistry.list().await.unwrap().is_empty());
}

#[tokio::test]
async fn null_workload_control_is_unavailable() {
    let w = NullWorkloadControl;
    let actor = Actor::system("backup");
    let c = ContainerRef::Id("abc".to_owned());
    let env = EnvId("01J0000000000000000000000B".to_owned());
    assert!(matches!(
        w.stop(&c, &actor).await,
        Err(AppsError::Unavailable)
    ));
    assert!(matches!(
        w.start(&c, &actor).await,
        Err(AppsError::Unavailable)
    ));
    assert!(matches!(
        w.restart_env(&env, &actor).await,
        Err(AppsError::Unavailable)
    ));
    assert!(matches!(
        w.stop_env(&env, &actor).await,
        Err(AppsError::Unavailable)
    ));
    assert!(matches!(
        w.start_env(&env, &actor).await,
        Err(AppsError::Unavailable)
    ));
}
