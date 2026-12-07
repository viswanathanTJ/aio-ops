// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Request and response bodies of the Vault routes, and the Vault's error
//! answers. None of the bodies can carry a secret value, except
//! [`RecoveryKit`], the one-time kit download.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use webauthn_rs_proto::{PublicKeyCredential, RequestChallengeResponse};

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

/// How to answer the secrets step-up: a user-verifying passkey assertion.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecretsStart {
    pub challenge_id: String,
    /// WebAuthn `PublicKeyCredentialRequestOptions` for `navigator.credentials.get`.
    #[schema(value_type = Object)]
    pub options: RequestChallengeResponse,
}

/// The passkey answer to a [`SecretsStart`] challenge.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretsFinish {
    pub challenge_id: String,
    /// The browser's `PublicKeyCredential` from `navigator.credentials.get`.
    #[schema(value_type = Object)]
    pub credential: PublicKeyCredential,
    /// Also start a sudo window with the same assertion. The session rotates:
    /// the response sets a new cookie and carries the new CSRF token.
    pub with_sudo: bool,
}

/// The windows the step-up opened.
#[derive(Debug, Serialize, ToSchema)]
pub struct SecretsGranted {
    /// RFC 3339 end of the secrets window (5 minutes).
    pub secrets_until: String,
    /// RFC 3339 end of the sudo window, present only for `with_sudo`.
    pub sudo_until: Option<String>,
    /// The CSRF token of the rotated session, present only for `with_sudo`
    /// (the old token no longer works).
    pub csrf_token: Option<String>,
}

/// The recovery kit, shown once (`Cache-Control: no-store`). Not `Debug`; the
/// text is wiped when the body has been serialised.
#[derive(Serialize, ToSchema)]
pub struct RecoveryKit {
    /// 54 base32 characters (the key and a 2-character checksum) in
    /// hyphenated groups of 4. Its only copy: store it in a password manager.
    pub kit: String,
    /// When the kit was made (RFC 3339).
    pub created_at: String,
}

impl Drop for RecoveryKit {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.kit);
    }
}

/// What a Vault project holds keys for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VaultProjectKind {
    /// An app on this server.
    ServerApp,
    /// An app elsewhere: an Android app, a Vercel site, a PC backend.
    External,
}

impl From<aio_ops_vault::model::ProjectKind> for VaultProjectKind {
    fn from(k: aio_ops_vault::model::ProjectKind) -> Self {
        use aio_ops_vault::model::ProjectKind;
        match k {
            ProjectKind::ServerApp => Self::ServerApp,
            ProjectKind::External => Self::External,
        }
    }
}

impl From<VaultProjectKind> for aio_ops_vault::model::ProjectKind {
    fn from(k: VaultProjectKind) -> Self {
        match k {
            VaultProjectKind::ServerApp => Self::ServerApp,
            VaultProjectKind::External => Self::External,
        }
    }
}

/// Who may write where in a project. Sent whole on a change.
#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VaultProjectPolicy {
    /// Environments an Operator may write (with a secrets step-up). Each
    /// must be one of the project's environments.
    pub operator_write_envs: Vec<String>,
    /// The remote CLI also needs sudo for `prod`.
    pub cli_prod_requires_sudo: bool,
}

/// A project in the Vault's project list.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultProjectSummary {
    pub slug: String,
    pub name: String,
    pub kind: VaultProjectKind,
    /// Environment slugs in display order; `development` is always there.
    pub environments: Vec<String>,
    /// Keys that are not deleted.
    pub key_count: u32,
}

/// One project, with its policy.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultProjectDetail {
    pub slug: String,
    pub name: String,
    pub kind: VaultProjectKind,
    /// Environment slugs in display order; `development` is always there.
    pub environments: Vec<String>,
    /// Keys that are not deleted.
    pub key_count: u32,
    pub policy: VaultProjectPolicy,
    /// When the project was created (RFC 3339).
    pub created_at: String,
}

/// A new project. It starts with the `development` environment.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VaultNewProject {
    /// `^[a-z0-9][a-z0-9-]{0,62}$`; never changes, and stays taken after the
    /// project is archived.
    pub slug: String,
    /// 1 to 80 characters.
    pub name: String,
    pub kind: VaultProjectKind,
}

/// A change to a project. A policy change also needs sudo.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VaultProjectChange {
    pub name: Option<String>,
    pub policy: Option<VaultProjectPolicy>,
}

/// A new environment of a project.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VaultNewEnvironment {
    /// `^[a-z0-9][a-z0-9-]{0,62}$`, not `shared`.
    pub slug: String,
}

/// The Vault's error answers (spec §13), built with [`ApiError::new`].
pub(crate) mod errors {
    use axum::http::StatusCode;

    use crate::ApiError;

    /// 403: the action needs a fresh secrets step-up (passkey, 5 minutes).
    pub(crate) fn secrets_required() -> ApiError {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "secrets_required",
            "Confirm it's you with your passkey to work with secrets.",
        )
    }

    /// 403: the secrets step-up is passkey-only and the user has none.
    pub(crate) fn passkey_required() -> ApiError {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "passkey_required",
            "Add a passkey in My account to work with secrets.",
        )
    }

    /// 403: a write-only secret is never revealed, not even to the owner.
    #[allow(dead_code, reason = "used by the Vault write routes (Tasks 7-11)")]
    pub(crate) fn not_revealable() -> ApiError {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "not_revealable",
            "This secret is write-only and can't be revealed.",
        )
    }

    /// 423: the Vault is sealed (or still starting).
    pub(crate) fn vault_sealed() -> ApiError {
        ApiError::new(
            StatusCode::LOCKED,
            "vault_sealed",
            "The Vault is sealed, so secrets can't be used right now.",
        )
    }

    /// 409: the Vault has no keyring yet.
    pub(crate) fn vault_not_set_up() -> ApiError {
        ApiError::new(
            StatusCode::CONFLICT,
            "vault_not_set_up",
            "The Vault isn't set up yet.",
        )
    }

    /// 409: project secrets wait until the recovery kit is downloaded.
    pub(crate) fn recovery_kit_required() -> ApiError {
        ApiError::new(
            StatusCode::CONFLICT,
            "recovery_kit_required",
            "Download the recovery kit before saving secrets.",
        )
    }

    /// 422: a server-only key cannot reach a client target (spec §7.2).
    #[allow(dead_code, reason = "used by the Vault write routes (Tasks 7-11)")]
    pub(crate) fn server_only_to_client(key: &str) -> ApiError {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "server_only_to_client",
            format!(
                "`{key}` is server-only. Anything in an app or web bundle can be read by anyone who has it."
            ),
        )
    }

    /// 422: the upload is not a `.env` file.
    #[allow(dead_code, reason = "used by the Vault write routes (Tasks 7-11)")]
    pub(crate) fn not_dotenv() -> ApiError {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "not_dotenv",
            "That doesn't look like a .env file.",
        )
    }
}
