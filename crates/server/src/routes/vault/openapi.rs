// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The vault lane's OpenAPI document (contracts §d.2), merged by `openapi_json()`.

use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    paths(super::status::status, super::system::list),
    components(schemas(super::dto::VaultStatus, super::dto::SystemCredential))
)]
pub(crate) struct VaultApi;
