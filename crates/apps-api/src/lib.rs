// Owned by M2 (deploy) (contracts §h). Other lanes: do not edit.
//! App interfaces (contracts §a.3): app and environment ids, references, the
//! [`AppInventory`], [`AppRegistry`] and [`WorkloadControl`] traits, and the
//! null stubs the hub serves until M2a installs its real implementations.
//!
//! Interface crate: types and traits only; it never depends on an
//! implementation crate (contracts §a.0).

use std::path::PathBuf;

use aio_ops_audit::Actor;
use serde::{Deserialize, Serialize};

/// ULID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AppId(pub String);

/// ULID.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EnvId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AppRef {
    App(AppId),
    ComposeProject(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum ContainerRef {
    Id(String),
    Name(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppSummary {
    pub app_ref: AppRef,
    pub name: String,
    pub environments: Vec<EnvSummary>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnvSummary {
    pub id: Option<EnvId>,
    pub name: String,
    pub production: bool,
    pub containers: Vec<String>,
    pub volumes: Vec<String>,
    pub data_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppKind {
    Registry,
    ComposeAdopted,
    ContainerAdopted,
    Process,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppEnv {
    pub id: EnvId,
    pub app_id: AppId,
    pub app: String,
    pub env: String,
    pub production: bool,
    pub kind: AppKind,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataMountKind {
    Volume,
    Bind,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DataMount {
    pub service: String,
    pub kind: DataMountKind,
    pub source: String,
    pub target: String,
    pub shared: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppEnvKind {
    Compose,
    Native,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppEnvRef {
    pub app: String,
    pub env: String,
    pub kind: AppEnvKind,
    pub container_ids: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum AppsError {
    #[error("not available yet")]
    Unavailable,
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    Internal(String),
}

#[async_trait::async_trait]
pub trait AppInventory: Send + Sync {
    async fn apps(&self) -> Result<Vec<AppSummary>, AppsError>;
    async fn env(&self, id: &EnvId) -> Result<Option<AppEnv>, AppsError>;
    async fn data_mounts(&self, env: &EnvId) -> Result<Vec<DataMount>, AppsError>;
}

#[async_trait::async_trait]
pub trait AppRegistry: Send + Sync {
    async fn list(&self) -> Result<Vec<AppEnvRef>, AppsError>;
}

/// Ruling (§j.2): one signature, with the actor. M2 writes the audit row
/// (container.action / env.action).
#[async_trait::async_trait]
pub trait WorkloadControl: Send + Sync {
    async fn stop(&self, c: &ContainerRef, actor: &Actor) -> Result<(), AppsError>;
    async fn start(&self, c: &ContainerRef, actor: &Actor) -> Result<(), AppsError>;
    async fn restart_env(&self, env: &EnvId, actor: &Actor) -> Result<(), AppsError>;
    async fn stop_env(&self, env: &EnvId, actor: &Actor) -> Result<(), AppsError>;
    async fn start_env(&self, env: &EnvId, actor: &Actor) -> Result<(), AppsError>;
}

/// Stub until M2a: no apps, no envs, no data mounts.
pub struct NullAppInventory;

#[async_trait::async_trait]
impl AppInventory for NullAppInventory {
    async fn apps(&self) -> Result<Vec<AppSummary>, AppsError> {
        Ok(vec![])
    }
    async fn env(&self, _id: &EnvId) -> Result<Option<AppEnv>, AppsError> {
        Ok(None)
    }
    async fn data_mounts(&self, _env: &EnvId) -> Result<Vec<DataMount>, AppsError> {
        Ok(vec![])
    }
}

/// Stub until M2a: no registered app environments.
pub struct NullAppRegistry;

#[async_trait::async_trait]
impl AppRegistry for NullAppRegistry {
    async fn list(&self) -> Result<Vec<AppEnvRef>, AppsError> {
        Ok(vec![])
    }
}

/// Stub until M2a: every method returns `Err(Unavailable)`.
pub struct NullWorkloadControl;

#[async_trait::async_trait]
impl WorkloadControl for NullWorkloadControl {
    async fn stop(&self, _c: &ContainerRef, _actor: &Actor) -> Result<(), AppsError> {
        Err(AppsError::Unavailable)
    }
    async fn start(&self, _c: &ContainerRef, _actor: &Actor) -> Result<(), AppsError> {
        Err(AppsError::Unavailable)
    }
    async fn restart_env(&self, _env: &EnvId, _actor: &Actor) -> Result<(), AppsError> {
        Err(AppsError::Unavailable)
    }
    async fn stop_env(&self, _env: &EnvId, _actor: &Actor) -> Result<(), AppsError> {
        Err(AppsError::Unavailable)
    }
    async fn start_env(&self, _env: &EnvId, _actor: &Actor) -> Result<(), AppsError> {
        Err(AppsError::Unavailable)
    }
}
