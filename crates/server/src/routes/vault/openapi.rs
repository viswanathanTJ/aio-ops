// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The vault lane's OpenAPI document (contracts §d.2), merged by `openapi_json()`.

use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    paths(
        super::status::status,
        super::system::list,
        super::stepup::start,
        super::stepup::finish,
        super::kit::generate,
        super::projects::list,
        super::projects::get,
        super::projects::create,
        super::projects::update,
        super::projects::archive,
        super::projects::add_environment,
        super::projects::remove_environment,
        super::keys::list,
        super::keys::create,
        super::keys::update,
        super::keys::delete,
        super::values::set,
        super::values::remove,
        super::values::versions,
        super::values::restore,
        super::values::reveal,
        super::import::preview,
        super::import::apply
    ),
    components(schemas(
        super::dto::VaultStatus,
        super::dto::SystemCredential,
        super::dto::SecretsStart,
        super::dto::SecretsFinish,
        super::dto::SecretsGranted,
        super::dto::RecoveryKit,
        super::dto::VaultProjectKind,
        super::dto::VaultProjectPolicy,
        super::dto::VaultProjectSummary,
        super::dto::VaultProjectDetail,
        super::dto::VaultNewProject,
        super::dto::VaultProjectChange,
        super::dto::VaultNewEnvironment,
        super::dto::VaultKeyKind,
        super::dto::VaultKeyExposure,
        super::dto::VaultKeyLayer,
        super::dto::VaultKeyView,
        super::dto::VaultNewKey,
        super::dto::VaultKeyChange,
        super::dto::VaultValueSet,
        super::dto::VaultValueSaved,
        super::dto::VaultValueVersion,
        super::dto::RevealedValue,
        super::dto::VaultImportSource,
        super::dto::VaultImportPreviewRequest,
        super::dto::VaultImportUpload,
        super::dto::VaultImportRefusedKey,
        super::dto::VaultImportOp,
        super::dto::VaultImportItem,
        super::dto::VaultImportPreview,
        super::dto::VaultImportApply,
        super::dto::VaultImportApplied
    ))
)]
pub(crate) struct VaultApi;
