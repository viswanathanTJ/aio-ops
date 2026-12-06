//! Pending TOTP enrolment: the seed waits, sealed, in a challenge row until the
//! user proves their authenticator holds it.

use aio_ops_audit::LocalKey;
use aio_ops_db::sqlx::{self, SqliteConnection};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use crate::{
    AuthError,
    challenges::{self, ChallengeKind},
    seal,
    totp::{self, TotpSecret},
    users,
};

const TTL_S: i64 = 300;

/// A started enrolment: show `secret` once, then send `id` back with a code.
#[derive(Debug)]
pub struct PendingTotp {
    pub id: String,
    pub secret: TotpSecret,
}

fn data_fault(msg: &str) -> AuthError {
    AuthError::Db(sqlx::Error::Decode(msg.into()))
}

/// Generates a seed and parks it, sealed to `user_id`, for five minutes.
pub async fn start(
    db: &mut SqliteConnection,
    key: &LocalKey,
    user_id: &str,
    now: i64,
) -> Result<PendingTotp, AuthError> {
    let secret = TotpSecret::generate();
    let sealed = URL_SAFE_NO_PAD.encode(seal::seal(key, user_id.as_bytes(), secret.as_bytes()));
    let id = challenges::put(
        db,
        ChallengeKind::TotpEnrol,
        Some(user_id),
        &json!({ "sealed": sealed }),
        TTL_S,
        now,
    )
    .await?;
    Ok(PendingTotp { id, secret })
}

fn unseal(key: &LocalKey, user_id: &str, state: &Value) -> Result<TotpSecret, AuthError> {
    let sealed = state
        .get("sealed")
        .and_then(Value::as_str)
        .ok_or_else(|| data_fault("pending totp state has no sealed seed"))?;
    let sealed = URL_SAFE_NO_PAD
        .decode(sealed)
        .map_err(|_| data_fault("pending totp seed is not base64url"))?;
    let seed = seal::open(key, user_id.as_bytes(), &sealed)?;
    Ok(TotpSecret::from_bytes(seed.to_vec()))
}

/// Verifies `code` against the pending seed and, on success, enrols it.
///
/// A missing, expired or foreign enrolment is `NotFound`. A wrong code is
/// `Mismatch` and leaves the enrolment usable until its TTL. On success the
/// challenge is consumed (one caller wins a race), the seed is stored on the
/// user and the confirming code's step is spent, so it cannot also sign in.
/// Pass a transaction so the writes land together.
pub async fn confirm(
    db: &mut SqliteConnection,
    key: &LocalKey,
    user_id: &str,
    id: &str,
    code: &str,
    now: i64,
) -> Result<(), AuthError> {
    let (owner, state) = challenges::get(db, id, ChallengeKind::TotpEnrol, now)
        .await?
        .ok_or(AuthError::NotFound)?;
    if owner.as_deref() != Some(user_id) {
        return Err(AuthError::NotFound);
    }
    let secret = unseal(key, user_id, &state)?;
    let step = totp::verify_code(&secret, code, now, None).ok_or(AuthError::Mismatch)?;
    if challenges::take(db, id, ChallengeKind::TotpEnrol, now)
        .await?
        .is_none()
    {
        return Err(AuthError::NotFound);
    }
    users::set_totp(db, key, user_id, &secret).await?;
    users::record_totp_step(db, user_id, step).await?;
    Ok(())
}
