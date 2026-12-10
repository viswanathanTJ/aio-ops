// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Request and response bodies of the Vault routes, and the Vault's error
//! answers. None of the bodies can carry a secret value, except
//! [`RecoveryKit`], the one-time kit download, and [`RevealedValue`], the
//! only answer that carries a stored value. [`VaultKeyView`] carries a
//! `plain` key's value (a setting, never a secret) for Owners and Operators.
//! [`VaultValueSet`] is the one request body that carries a value.

use serde::{Deserialize, Deserializer, Serialize};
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

/// A key's kind (spec §7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VaultKeyKind {
    /// A credential: never shown; revealed only when revealable.
    Secret,
    /// A setting, URL or flag: shown to Owners and Operators.
    Plain,
}

impl From<aio_ops_vault::model::KeyKind> for VaultKeyKind {
    fn from(k: aio_ops_vault::model::KeyKind) -> Self {
        use aio_ops_vault::model::KeyKind;
        match k {
            KeyKind::Secret => Self::Secret,
            KeyKind::Plain => Self::Plain,
        }
    }
}

impl From<VaultKeyKind> for aio_ops_vault::model::KeyKind {
    fn from(k: VaultKeyKind) -> Self {
        match k {
            VaultKeyKind::Secret => Self::Secret,
            VaultKeyKind::Plain => Self::Plain,
        }
    }
}

/// Where a key's value may go (spec §7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VaultKeyExposure {
    /// Any target, client builds included.
    Public,
    /// Never an Android or web target.
    ServerOnly,
}

impl From<aio_ops_vault::model::Exposure> for VaultKeyExposure {
    fn from(e: aio_ops_vault::model::Exposure) -> Self {
        use aio_ops_vault::model::Exposure;
        match e {
            Exposure::Public => Self::Public,
            Exposure::ServerOnly => Self::ServerOnly,
        }
    }
}

impl From<VaultKeyExposure> for aio_ops_vault::model::Exposure {
    fn from(e: VaultKeyExposure) -> Self {
        match e {
            VaultKeyExposure::Public => Self::Public,
            VaultKeyExposure::ServerOnly => Self::ServerOnly,
        }
    }
}

/// The current version of one layer of a key. Never its value.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultKeyLayer {
    /// The environment slug; `null` is the shared layer.
    pub env: Option<String>,
    pub version: u32,
    /// When the version was written (RFC 3339).
    pub updated_at: String,
    /// Who wrote it: a username, or the stored actor (`user:{id}`,
    /// `system:vault`) when no user matches.
    pub updated_by: String,
    pub is_empty: bool,
    pub is_placeholder: bool,
    /// The override was removed: the key is hidden in this environment.
    pub tombstone: bool,
}

/// A key in a project's key list. Not `Debug`: it may carry a plain value,
/// which is wiped when the body has been serialised.
#[derive(Serialize, ToSchema)]
pub struct VaultKeyView {
    pub name: String,
    pub kind: VaultKeyKind,
    pub exposure: VaultKeyExposure,
    /// Only a secret can be revealable.
    pub revealable: bool,
    /// Days between rotation reminders; `null` is off.
    pub rotate_after_days: Option<u32>,
    pub note: Option<String>,
    /// The shared layer first, then each live environment's, in display
    /// order. With `?env=`, only the shared layer and that environment's.
    pub layers: Vec<VaultKeyLayer>,
    /// A `plain` key's value, for Owners and Operators only (never a
    /// Viewer, never a secret): with `?env=`, the value that environment
    /// gets (its override, else the shared value; a tombstone hides it);
    /// without, the shared value. `null` while the Vault is sealed.
    pub value: Option<String>,
    /// `true` when this key's plain value is stored but did not open (it is
    /// then `null`); absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_error: Option<bool>,
}

impl Drop for VaultKeyView {
    fn drop(&mut self) {
        if let Some(v) = self.value.as_mut() {
            zeroize::Zeroize::zeroize(v);
        }
    }
}

/// `Some(None)` for an explicit `null`, so a change can tell "clear it" from
/// "leave it" (with `#[serde(default)]` giving `None` when absent).
fn present<'de, T, D>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// A new key, with no value yet. Owner and a secrets step-up; a revealable
/// key also needs sudo.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VaultNewKey {
    /// `^[A-Za-z][A-Za-z0-9_]{0,127}$`, unique among the project's live keys.
    pub name: String,
    pub kind: VaultKeyKind,
    pub exposure: VaultKeyExposure,
    /// Only for a `secret` (needs sudo).
    pub revealable: bool,
    /// 1 to 3650 days; `null` turns reminders off; absent takes the
    /// `vault.rotation_default_days` setting (365).
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<u32>)]
    pub rotate_after_days: Option<Option<u32>>,
    /// Up to 200 characters, and never a value: anything that looks like a
    /// token or credential is refused.
    pub note: Option<String>,
}

/// A change to a key; absent fields stay. A kind change or turning
/// `revealable` on also needs sudo.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VaultKeyChange {
    /// `secret` → `plain` also turns `revealable` off.
    pub kind: Option<VaultKeyKind>,
    /// `server_only` is refused (422 `server_only_to_client`) while the key
    /// is assigned to an Android or web target.
    pub exposure: Option<VaultKeyExposure>,
    pub revealable: Option<bool>,
    /// 1 to 3650 days; `null` turns reminders off.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<u32>)]
    pub rotate_after_days: Option<Option<u32>>,
    /// Up to 200 characters, never a value; `null` or blank clears it.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<String>)]
    pub note: Option<Option<String>>,
}

/// The key list's environment filter.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct VaultKeysQuery {
    /// A live environment slug: only the shared layer and that
    /// environment's, and plain values as that environment gets them.
    /// Empty means no filter.
    pub env: Option<String>,
}

/// A value to store. Not `Debug` or `Clone`: the handler moves the text into
/// a `SecretValue` at once.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VaultValueSet {
    /// At most 64 KiB (UTF-8 bytes).
    pub value: String,
}

/// A version was written.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultValueSaved {
    /// The layer's new version.
    pub version: u32,
    /// What to tell the user, e.g. "`PAYMENT_KEY` saved.".
    pub message: String,
}

/// One version of a layer of a key. Never its value.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultValueVersion {
    pub version: u32,
    /// When it was written (RFC 3339).
    pub created_at: String,
    /// Who wrote it: a username, or the stored actor (`user:{id}`,
    /// `system:vault`) when no user matches.
    pub created_by: String,
    /// `ui`, `cli`, `import`, `restore`, `rotate` or `connector_import`.
    pub source: String,
    pub is_empty: bool,
    pub is_placeholder: bool,
    /// The version removed the value (an override tombstone).
    pub tombstone: bool,
    /// For `source = restore`: the version it copied.
    pub restored_from_version: Option<u32>,
}

/// Which layer of a key: an environment slug, or `shared`.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct VaultLayerQuery {
    /// A live environment slug, or `shared`.
    pub env: String,
}

/// Which stored version to reveal.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct VaultRevealQuery {
    /// The layer: a live environment slug, or `shared`. It names the layer
    /// itself, not what the environment gets through the shared value.
    pub env: String,
    /// A version of that layer; the current one when absent.
    pub version: Option<u32>,
}

/// A revealed value, shown for `expires_in_s` seconds (`Cache-Control:
/// no-store`). The only answer that carries a stored value. Not `Debug` or
/// `Clone`; the text is wiped when the body has been serialised.
#[derive(Serialize, ToSchema)]
pub struct RevealedValue {
    pub value: String,
    /// How long the UI shows it: 30.
    pub expires_in_s: u32,
}

impl Drop for RevealedValue {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.value);
    }
}

/// Where an import's text came from. A file on this server is a separate,
/// later route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VaultImportSource {
    /// Pasted into the dialog.
    Paste,
    /// A file the browser read (at most 256 KiB).
    Upload,
}

/// A `.env` text to preview. Not `Debug` or `Clone`: the handler moves the
/// text into a wiped buffer at once, and the rest is wiped on drop.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VaultImportPreviewRequest {
    /// The file's text, at most 256 KiB (UTF-8 bytes); over that is 413.
    pub text: String,
    /// Name prefix → environment slug, e.g. `{"PRE_": "pre"}`: `PRE_X`
    /// becomes key `X` with an override in `pre`. At most 32.
    #[serde(default)]
    pub prefix_map: std::collections::BTreeMap<String, String>,
    pub source: VaultImportSource,
}

impl Drop for VaultImportPreviewRequest {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.text);
    }
}

/// What applying an item does to its layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum VaultImportOp {
    /// The layer has no value yet.
    Add,
    /// The layer holds a different value.
    Change,
    /// The layer already holds this value: nothing is written.
    Same,
}

/// One key and layer of an import. Never its value.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultImportItem {
    pub key: String,
    /// The environment slug of an override; `null` is the shared layer.
    pub env: Option<String>,
    pub op: VaultImportOp,
    /// The key's kind: as stored for a known key, else as classified.
    pub kind: VaultKeyKind,
    /// The key's exposure: as stored for a known key, else as classified.
    pub exposure: VaultKeyExposure,
    /// The import creates the key.
    pub new_key: bool,
    /// The line the value came from.
    pub line: u32,
}

/// The preview of an import. Never a value, a length or a fingerprint.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultImportPreview {
    /// Send it to `…/import/apply` within `expires_in_s` seconds.
    pub preview_id: String,
    pub expires_in_s: u32,
    pub items: Vec<VaultImportItem>,
    /// Lines that were not read (a NUL, not `KEY=VALUE`, a bad key name or
    /// a value over 64 KiB). They are skipped on apply.
    pub refused_lines: Vec<u32>,
    /// Keys only an owner may create (the caller is not one): skipped on
    /// apply, their lines also in `refused_lines`.
    pub refused_keys: Vec<VaultImportRefusedKey>,
    /// Keys given more than once for one layer: the last one wins.
    pub duplicates: Vec<String>,
    /// Environments the prefix map names that the project does not have.
    /// Apply refuses while an item lands in one.
    pub unknown_envs: Vec<String>,
}

/// A line the caller may not import as it stands. Never its value.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultImportRefusedKey {
    pub key: String,
    pub line: u32,
    /// Why, e.g. "An owner must create this key first.".
    pub reason: String,
}

/// The `multipart/form-data` form of an upload (documentation only: the
/// handler reads the stream itself).
#[derive(ToSchema)]
#[allow(
    dead_code,
    reason = "an OpenAPI schema; the form is read field by field"
)]
pub struct VaultImportUpload {
    /// The raw file, at most 256 KiB, UTF-8.
    #[schema(value_type = String, format = Binary)]
    pub file: Vec<u8>,
    /// Optional JSON object, prefix → environment slug.
    pub prefix_map: Option<String>,
}

/// Applies a preview.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct VaultImportApply {
    pub preview_id: String,
}

/// An import was applied.
#[derive(Debug, Serialize, ToSchema)]
pub struct VaultImportApplied {
    pub import_id: String,
    pub added: u32,
    pub changed: u32,
    pub same: u32,
    /// Keys in the text that were not written because only an owner can
    /// create them, including keys deleted since the preview. Each once.
    pub skipped_keys: Vec<String>,
    /// What to tell the user.
    pub message: String,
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
    pub(crate) fn not_dotenv() -> ApiError {
        ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "not_dotenv",
            "That doesn't look like a .env file.",
        )
    }
}
