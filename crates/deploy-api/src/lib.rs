// Owned by M2 (deploy) (contracts §h). Other lanes: do not edit.
//! Deploy interfaces (contracts §a.4): [`DeployService`], [`AppControl`],
//! [`AppHealth`], their request and outcome types, and the null stubs the hub
//! serves until M2b installs its real implementations.
//!
//! Interface crate: types and traits only; it never depends on an
//! implementation crate (contracts §a.0).

use aio_ops_apps_api::EnvId;
use aio_ops_audit::Actor;
use aio_ops_secrets::EnvTargetRef;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DeploymentId(pub String);

/// M3's name for [`DeploymentId`].
pub type DeployId = DeploymentId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    Hook,
    Release,
    Registry,
    Manual,
    Rollback,
    Restart,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum RefRequest {
    Tag(String),
    Digest(String),
    Version(String),
    Kept(String),
}

/// No `wait` field (§j.13c): the hook returns 202 with a status URL and CI polls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployRequest {
    pub env: EnvId,
    pub trigger: Trigger,
    pub requested: RefRequest,
    pub actor: Actor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthOutcome {
    Healthy,
    Unhealthy,
}

#[derive(Debug, thiserror::Error)]
pub enum DeployError {
    #[error("image not allowed")]
    ImageNotAllowed { allowed: String },
    #[error("tag not allowed")]
    TagNotAllowed { rule: String },
    #[error("environment not found")]
    EnvNotFound,
    #[error("busy")]
    Busy,
    #[error("not available yet")]
    Unavailable,
    #[error("{0}")]
    Internal(String),
}

#[async_trait::async_trait]
pub trait DeployService: Send + Sync {
    async fn enqueue(&self, req: DeployRequest) -> Result<DeploymentId, DeployError>;
}

#[async_trait::async_trait]
pub trait AppControl: Send + Sync {
    /// Enqueues Trigger::Restart of the env's live_ref: render_env -> recreate/restart
    /// -> health -> mark_applied.
    async fn restart(&self, target: &EnvTargetRef, reason: &str) -> Result<DeployId, DeployError>;
}

#[async_trait::async_trait]
pub trait AppHealth: Send + Sync {
    /// Live -> Healthy; RolledBack | Failed | Cancelled -> Unhealthy.
    async fn wait(&self, id: &DeploymentId) -> Result<HealthOutcome, DeployError>;
}

/// Stub until M2b: `enqueue` returns `Err(Unavailable)`.
pub struct NullDeployService;

#[async_trait::async_trait]
impl DeployService for NullDeployService {
    async fn enqueue(&self, _req: DeployRequest) -> Result<DeploymentId, DeployError> {
        Err(DeployError::Unavailable)
    }
}

/// Stub until M2b: `restart` returns `Err(Unavailable)`.
pub struct NullAppControl;

#[async_trait::async_trait]
impl AppControl for NullAppControl {
    async fn restart(
        &self,
        _target: &EnvTargetRef,
        _reason: &str,
    ) -> Result<DeployId, DeployError> {
        Err(DeployError::Unavailable)
    }
}

/// Stub until M2b: `wait` returns `Err(Unavailable)`.
pub struct NullAppHealth;

#[async_trait::async_trait]
impl AppHealth for NullAppHealth {
    async fn wait(&self, _id: &DeploymentId) -> Result<HealthOutcome, DeployError> {
        Err(DeployError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn env() -> EnvId {
        EnvId("01J0000000000000000000000B".to_owned())
    }

    #[test]
    fn trigger_is_snake_case() {
        assert_eq!(
            serde_json::to_value(Trigger::Release).unwrap(),
            json!("release")
        );
        assert_eq!(
            serde_json::from_value::<Trigger>(json!("release")).unwrap(),
            Trigger::Release
        );
    }

    #[test]
    fn ref_request_digest_round_trips() {
        let r = RefRequest::Digest("sha256:abc123".to_owned());
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v, json!({"kind": "digest", "value": "sha256:abc123"}));
        assert_eq!(serde_json::from_value::<RefRequest>(v).unwrap(), r);
    }

    #[tokio::test]
    async fn null_deploy_service_is_unavailable() {
        let req = DeployRequest {
            env: env(),
            trigger: Trigger::Manual,
            requested: RefRequest::Tag("v1".to_owned()),
            actor: Actor::system("test"),
        };
        assert!(matches!(
            NullDeployService.enqueue(req).await,
            Err(DeployError::Unavailable)
        ));
    }

    #[tokio::test]
    async fn null_app_control_and_health_are_unavailable() {
        let id = DeploymentId("01J0000000000000000000000C".to_owned());
        assert!(matches!(
            NullAppHealth.wait(&id).await,
            Err(DeployError::Unavailable)
        ));
        let target = EnvTargetRef {
            app: "shop".to_owned(),
            env: "prod".to_owned(),
        };
        assert!(matches!(
            NullAppControl.restart(&target, "test").await,
            Err(DeployError::Unavailable)
        ));
    }
}
