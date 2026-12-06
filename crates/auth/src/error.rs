//! The error type shared by every auth repository function.

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("database error: {0}")]
    Db(#[from] aio_ops_db::sqlx::Error),
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Conflict(String),
    #[error("not found")]
    NotFound,
    #[error("credentials did not match")]
    Mismatch,
    #[error("locked until {until}")]
    Locked { until: i64 },
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("webauthn error: {0}")]
    Webauthn(String),
}
