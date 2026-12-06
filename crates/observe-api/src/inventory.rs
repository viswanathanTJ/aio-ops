//! Read-only view of M1's inventories for other lanes (they never query M1
//! tables directly, contracts §b.4). Owned by M1 (observe) after the scaffold.

use serde::{Deserialize, Serialize};

#[async_trait::async_trait]
pub trait Inventory: Send + Sync {
    async fn containers(&self) -> Result<Vec<ContainerInfo>, InventoryError>;
    async fn container(&self, id_or_name: &str) -> Result<Option<ContainerDetail>, InventoryError>;
    async fn units(&self) -> Result<Vec<UnitInfo>, InventoryError>;
    async fn listening_ports(&self) -> Result<Vec<ListeningPort>, InventoryError>;
    async fn cron_jobs(&self) -> Result<Vec<CronJobInfo>, InventoryError>;
    async fn cron_last_success(&self, job_id: &str) -> Result<Option<i64>, InventoryError>;
    /// Lines matching an M1 saved log query in one container's logs since `since_unix`.
    async fn saved_query_matches(
        &self,
        query_id: &str,
        since_unix: i64,
    ) -> Result<u64, InventoryError>;
}

#[derive(Debug, thiserror::Error)]
pub enum InventoryError {
    #[error("not available yet")]
    Unavailable,
    #[error("{0}")]
    Internal(String),
}

/// Stub until M1b: every method returns `Err(Unavailable)`.
pub struct NullInventory;

#[async_trait::async_trait]
impl Inventory for NullInventory {
    async fn containers(&self) -> Result<Vec<ContainerInfo>, InventoryError> {
        Err(InventoryError::Unavailable)
    }
    async fn container(
        &self,
        _id_or_name: &str,
    ) -> Result<Option<ContainerDetail>, InventoryError> {
        Err(InventoryError::Unavailable)
    }
    async fn units(&self) -> Result<Vec<UnitInfo>, InventoryError> {
        Err(InventoryError::Unavailable)
    }
    async fn listening_ports(&self) -> Result<Vec<ListeningPort>, InventoryError> {
        Err(InventoryError::Unavailable)
    }
    async fn cron_jobs(&self) -> Result<Vec<CronJobInfo>, InventoryError> {
        Err(InventoryError::Unavailable)
    }
    async fn cron_last_success(&self, _job_id: &str) -> Result<Option<i64>, InventoryError> {
        Err(InventoryError::Unavailable)
    }
    async fn saved_query_matches(
        &self,
        _query_id: &str,
        _since_unix: i64,
    ) -> Result<u64, InventoryError> {
        Err(InventoryError::Unavailable)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContainerInfo {
    pub docker_id: String,
    pub name: String,
    pub image: String,
    pub image_id: String,
    pub state: String,
    pub health: Option<String>,
    pub compose_project: Option<String>,
    pub compose_service: Option<String>,
    pub compose_working_dir: Option<String>,
    pub ports: Vec<PortBinding>,
    pub public_ports: bool,
    pub restart_count: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PortBinding {
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
    pub proto: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContainerDetail {
    pub info: ContainerInfo,
    pub mounts: Vec<MountInfo>,
    pub restart_policy: Option<String>,
    pub memory_limit: Option<u64>,
    pub nano_cpus: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MountKind {
    Volume,
    Bind,
    Tmpfs,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MountInfo {
    pub kind: MountKind,
    pub source: String,
    pub target: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnitInfo {
    pub unit: String,
    pub description: String,
    pub active_state: String,
    pub sub_state: String,
    pub unit_file_state: String,
    pub pinned: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ListeningPort {
    pub proto: String,
    pub addr: String,
    pub port: u16,
    pub comm: Option<String>,
    pub container_id: Option<String>,
    pub public: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CronJobInfo {
    pub id: String,
    pub kind: String,
    pub source: String,
    pub owner_user: String,
    pub schedule: String,
    pub command_redacted: String,
    pub wrapped: bool,
}
