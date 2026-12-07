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
        super::kit::generate
    ),
    components(schemas(
        super::dto::VaultStatus,
        super::dto::SystemCredential,
        super::dto::SecretsStart,
        super::dto::SecretsFinish,
        super::dto::SecretsGranted,
        super::dto::RecoveryKit
    ))
)]
pub(crate) struct VaultApi;
