//! Small helpers shared by routes and flows.

use crate::ApiError;

/// Logs `e` against `what` and answers the generic 500.
pub(crate) fn internal(e: impl std::fmt::Display, what: &str) -> ApiError {
    tracing::error!(error = %e, "{what}");
    ApiError::internal()
}

/// Unix seconds as an RFC 3339 UTC string.
pub(crate) fn rfc3339(unix: i64) -> Result<String, ApiError> {
    time::OffsetDateTime::from_unix_timestamp(unix)
        .map_err(|e| internal(e, "bad timestamp"))?
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|e| internal(e, "cannot format timestamp"))
}
