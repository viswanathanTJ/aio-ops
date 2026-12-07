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
        super::keys::delete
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
        super::dto::VaultKeyChange
    ))
)]
pub(crate) struct VaultApi;
