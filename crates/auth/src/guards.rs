//! Lock-out guards: is at least one enabled sign-in method still usable?

use aio_ops_db::sqlx::{self, SqliteConnection};

use crate::{AuthError, settings::AuthMethods, users};

/// What a user can sign in with. Recovery codes are deliberately absent: they
/// recover an account, they are not a sign-in method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Factors {
    pub passkeys: i64,
    pub has_password: bool,
    pub totp_enabled: bool,
}

/// `true` if the user could still sign in under `methods` with `f`.
#[must_use]
pub fn usable(methods: AuthMethods, f: Factors) -> bool {
    (methods.passkey && f.passkeys > 0)
        || (methods.password_totp && f.has_password && f.totp_enabled)
}

pub async fn factors(db: &mut SqliteConnection, user_id: &str) -> Result<Factors, AuthError> {
    let user = users::by_id(db, user_id)
        .await?
        .ok_or(AuthError::NotFound)?;
    let passkeys = sqlx::query_scalar!("SELECT COUNT(*) FROM passkeys WHERE user_id = ?", user_id)
        .fetch_one(db)
        .await?;
    Ok(Factors {
        passkeys,
        has_password: user.has_password,
        totp_enabled: user.totp_enabled,
    })
}
