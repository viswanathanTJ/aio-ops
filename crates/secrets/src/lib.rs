// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Secret-store interface (contracts §a.1): the [`SecretStore`] trait, its
//! types, and the [`LocalSealedStore`] stub every lane uses until the vault
//! installs its real store.
//!
//! The real store (`aio_ops_vault::store::VaultStore`) keeps the stub inside it:
//! while the Vault is `NotSetUp` (no unlock key and no keyring) system secrets
//! still go to the stub table. Once the Vault's system key exists the stub
//! rows are rewrapped under it through the stub-migration API
//! ([`LocalSealedStore::stub_groups`], [`LocalSealedStore::stub_versions`],
//! [`LocalSealedStore::delete_stub_group`]) and the stub is never written again.

mod stub;

use aio_ops_db::sqlx::SqliteConnection;
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};

pub use stub::{LocalSealedStore, StubGroup, StubVersion};

/// A secret in memory. Redacted Debug, no Serialize, no Clone, zeroized on drop.
pub struct SecretValue(SecretBox<Vec<u8>>);

impl SecretValue {
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(SecretBox::new(Box::new(bytes)))
    }

    // Contract name (§a.1); it is infallible, so `FromStr` does not fit.
    #[allow(clippy::should_implement_trait)]
    #[must_use]
    pub fn from_str(s: &str) -> Self {
        Self::new(s.as_bytes().to_vec())
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose_secret()
    }
}

impl std::fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretValue(<redacted>)")
    }
}

/// Every module that keeps a system credential. Stored as `as_str()`; never renamed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerKind {
    /// M1e channel credentials, owner_id = channel id, field "secret_json".
    AlertChannel,
    /// M4 destination creds, owner_id = destination id, fields
    /// access_key|secret_key|password|private_key|refresh_token.
    BackupDestination,
    /// M4c DB passwords, owner_id = credential id, field "password".
    BackupDbCredential,
    /// M4 instance repo password, owner_id = "instance", field "password".
    BackupRepoKey,
    /// M4e per-install OAuth apps, owner_id = provider (gdrive|dropbox|onedrive),
    /// fields client_id|client_secret.
    #[serde(rename = "backup_oauth_app")]
    BackupOAuthApp,
    /// M3d, owner_id = connector id, fields token | app_private_key | webhook_secret | client_secret.
    Connector,
    /// M2 registry logins, owner_id = registry host, field "auth".
    Registry,
    /// M3d platform deploy-hook URLs, owner_id = connector project id, field "url".
    DeployHook,
    /// M2f ACME account keys, owner_id = account id, field "key".
    AcmeAccount,
    /// M2f DNS-01 provider tokens, owner_id = dns provider id, field "api_token".
    DnsProvider,
}

/// A stored owner kind string that names no [`OwnerKind`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown owner kind")]
pub struct UnknownOwnerKind;

impl OwnerKind {
    /// Every kind, in declaration order.
    pub const ALL: [Self; 10] = [
        Self::AlertChannel,
        Self::BackupDestination,
        Self::BackupDbCredential,
        Self::BackupRepoKey,
        Self::BackupOAuthApp,
        Self::Connector,
        Self::Registry,
        Self::DeployHook,
        Self::AcmeAccount,
        Self::DnsProvider,
    ];

    /// The stored form; equals the serde form.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AlertChannel => "alert_channel",
            Self::BackupDestination => "backup_destination",
            Self::BackupDbCredential => "backup_db_credential",
            Self::BackupRepoKey => "backup_repo_key",
            Self::BackupOAuthApp => "backup_oauth_app",
            Self::Connector => "connector",
            Self::Registry => "registry",
            Self::DeployHook => "deploy_hook",
            Self::AcmeAccount => "acme_account",
            Self::DnsProvider => "dns_provider",
        }
    }
}

impl std::str::FromStr for OwnerKind {
    type Err = UnknownOwnerKind;

    /// Parses the stored form ([`OwnerKind::as_str`]); exact match only.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or(UnknownOwnerKind)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SystemSecretRef {
    pub owner_kind: OwnerKind,
    pub owner_id: String,
    pub field: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultState {
    NotSetUp,
    NeedsRecoveryKit,
    Sealed,
    Unlocked,
}

/// An M2 app environment, by its immutable names (M2 §6.2 regexes).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EnvTargetRef {
    pub app: String,
    pub env: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderReceipt {
    pub r#gen: u64,
    pub files: Vec<String>,
    pub dotenv_path: String,
    pub file_dir: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnvTargetState {
    pub sealed: bool,
    pub r#gen: Option<u64>,
    pub rendered_at: Option<i64>,
    pub applied_gen: Option<u64>,
    pub not_applied: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultEvent {
    ValueChanged {
        project: String,
        key: String,
        env: Option<String>,
    },
    Rendered {
        target: EnvTargetRef,
        r#gen: u64,
    },
    Sealed,
    Unlocked,
}

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("vault is sealed")]
    Sealed,
    #[error("not found")]
    NotFound,
    #[error("vault is not set up")]
    NotSetUp,
    #[error("exposure: {0}")]
    Exposure(String),
    #[error("crypto failure")]
    Crypto,
    #[error("database: {0}")]
    Db(String),
    #[error("agent: {0}")]
    Agent(String),
}

#[async_trait::async_trait]
pub trait SecretStore: Send + Sync {
    fn state(&self) -> VaultState;
    /// True while system credentials can be read, including when project secrets are sealed.
    fn system_available(&self) -> bool;
    /// Caller holds BEGIN IMMEDIATE on `db` and appends its own AuditEntry in the same tx.
    /// Returns the version.
    async fn put_system(
        &self,
        db: &mut SqliteConnection,
        r: &SystemSecretRef,
        v: SecretValue,
        created_by: &str,
    ) -> Result<u32, SecretError>;
    /// Server-internal; never routed to an API response.
    async fn get_system(&self, r: &SystemSecretRef) -> Result<SecretValue, SecretError>;
    async fn delete_system(
        &self,
        db: &mut SqliteConnection,
        owner_kind: OwnerKind,
        owner_id: &str,
    ) -> Result<(), SecretError>;
    async fn has_system(&self, r: &SystemSecretRef) -> Result<bool, SecretError>;
    async fn render_env(&self, target: &EnvTargetRef) -> Result<RenderReceipt, SecretError>;
    async fn mark_applied(
        &self,
        target: &EnvTargetRef,
        r#gen: u64,
        by: &str,
    ) -> Result<(), SecretError>;
    async fn env_state(&self, target: &EnvTargetRef) -> Result<EnvTargetState, SecretError>;
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<VaultEvent>;
}
