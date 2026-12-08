// Owned by M4 (backup) (contracts §h). Other lanes: do not edit.
//! Backup interfaces (contracts §a.5): [`BackupTrigger`], [`BackupQuery`],
//! their types, and the null stubs the hub serves until M4b installs its real
//! implementations.
//!
//! Interface crate: types and traits only; it never depends on an
//! implementation crate (contracts §a.0).

use aio_ops_apps_api::AppRef;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RunId(pub String);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupReason {
    PreDeploy,
    PreRollback,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunOutcome {
    Succeeded,
    Partial,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageState {
    Covered,
    LocalOnly,
    Stale,
    External,
    NotNeeded,
    NotCovered,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageItem {
    pub item_key: String,
    pub label: String,
    pub state: CoverageState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageSummary {
    pub covered: u32,
    pub total: u32,
    pub items: Vec<CoverageItem>,
}

/// What the setup checklist needs from backups (contracts §l A11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSetupStatus {
    pub plans_enabled: u32,
    pub offsite_destinations: u32,
    pub last_success_at: Option<i64>,
}

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("not available yet")]
    Unavailable,
    #[error("{0}")]
    Internal(String),
}

#[async_trait::async_trait]
pub trait BackupTrigger: Send + Sync {
    /// None when no enabled plan covers the app.
    async fn run_for_app(
        &self,
        app_ref: &AppRef,
        reason: BackupReason,
    ) -> Result<Option<RunId>, BackupError>;
    async fn wait(
        &self,
        run: &RunId,
        timeout: std::time::Duration,
    ) -> Result<RunOutcome, BackupError>;
}

#[async_trait::async_trait]
pub trait BackupQuery: Send + Sync {
    async fn coverage_for_app(&self, app_ref: &AppRef) -> Result<CoverageSummary, BackupError>;

    /// Setup checklist data. Implementations that have it override this.
    async fn setup_status(&self) -> Result<BackupSetupStatus, BackupError> {
        Err(BackupError::Unavailable)
    }
}

/// Stub until M4b: `run_for_app` = `Ok(None)` (no plan covers the app);
/// `wait` = `Err(Unavailable)`.
pub struct NullBackupTrigger;

#[async_trait::async_trait]
impl BackupTrigger for NullBackupTrigger {
    async fn run_for_app(
        &self,
        _app_ref: &AppRef,
        _reason: BackupReason,
    ) -> Result<Option<RunId>, BackupError> {
        Ok(None)
    }
    async fn wait(
        &self,
        _run: &RunId,
        _timeout: std::time::Duration,
    ) -> Result<RunOutcome, BackupError> {
        Err(BackupError::Unavailable)
    }
}

/// Stub until M4b: `coverage_for_app` = `Err(Unavailable)`.
pub struct NullBackupQuery;

#[async_trait::async_trait]
impl BackupQuery for NullBackupQuery {
    async fn coverage_for_app(&self, _app_ref: &AppRef) -> Result<CoverageSummary, BackupError> {
        Err(BackupError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn null_query_setup_status_unavailable() {
        assert!(matches!(
            NullBackupQuery.setup_status().await,
            Err(BackupError::Unavailable)
        ));
    }

    fn app() -> AppRef {
        AppRef::ComposeProject("x".to_owned())
    }

    #[test]
    fn enums_are_snake_case() {
        assert_eq!(
            serde_json::to_value(BackupReason::PreDeploy).unwrap(),
            json!("pre_deploy")
        );
        assert_eq!(
            serde_json::to_value(CoverageState::NotCovered).unwrap(),
            json!("not_covered")
        );
    }

    #[tokio::test]
    async fn null_backup_trigger_runs_nothing() {
        let t = NullBackupTrigger;
        assert!(
            t.run_for_app(&app(), BackupReason::Manual)
                .await
                .unwrap()
                .is_none()
        );
        let run = RunId("01J0000000000000000000000D".to_owned());
        assert!(matches!(
            t.wait(&run, std::time::Duration::from_secs(1)).await,
            Err(BackupError::Unavailable)
        ));
    }

    #[tokio::test]
    async fn null_backup_query_is_unavailable() {
        assert!(matches!(
            NullBackupQuery.coverage_for_app(&app()).await,
            Err(BackupError::Unavailable)
        ));
    }
}
