// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Response bodies of the Vault status and system-credential routes. None of
//! them can carry a secret value.

use serde::Serialize;
use utoipa::ToSchema;

/// The Vault's state, for the lock chip, banners and the setup flow.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultStatus {
    /// `not_set_up`, `needs_recovery_kit`, `sealed` or `unlocked`.
    pub state: String,
    /// How the Vault unlocks: `auto` (the systemd credential).
    pub mode: String,
    /// Set only when `state` is `sealed`: `wrong_unlock_key` (fix with
    /// `aio-ops vault recover`), `no_unlock_key`, `keyring_damaged` or
    /// `starting` (the server has not finished starting the Vault).
    pub sealed_reason: Option<String>,
    /// When the recovery kit was last generated (RFC 3339).
    pub recovery_kit_at: Option<String>,
    /// True while any system credential is still held by the pre-Vault stub,
    /// i.e. not yet protected by the Vault key.
    pub system_on_stub: bool,
}

/// One credential AIO Ops itself uses. Never its value.
#[derive(Debug, Serialize, ToSchema)]
pub struct SystemCredential {
    /// The owning module's kind, e.g. `alert_channel`, `backup_destination`.
    pub owner_kind: String,
    pub owner_id: String,
    pub field: String,
    /// When the newest version was written (RFC 3339).
    pub updated_at: String,
}
