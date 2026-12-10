// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The backup lane's OpenAPI document (contracts §d.2), merged by `openapi_json()`.
//! Schema names carry the `Backup` prefix so they never meet another lane's.

use utoipa::OpenApi;

use super::destinations;

#[derive(OpenApi)]
#[openapi(
    paths(
        destinations::list,
        destinations::create,
        destinations::patch,
        destinations::delete,
        destinations::test,
    ),
    components(schemas(
        destinations::BackupDestinationInput,
        destinations::BackupDestinationSecrets,
        destinations::BackupDestinationView,
        destinations::BackupDestinationTest,
        crate::error::ErrorBody,
    ))
)]
pub(crate) struct BackupApi;
