//! Passkeys (WebAuthn) on top of webauthn-rs.
//!
//! Ceremony state lives in `auth_challenges` (single use, 300 s). Passkeys are
//! stored as the serde JSON of webauthn-rs's `Passkey`, with the credential id
//! in its own unique column so a discoverable sign-in can find its row.

use aio_ops_db::sqlx::{self, SqliteConnection, SqlitePool};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use ulid::Ulid;
use url::Url;
use webauthn_rs::{
    Webauthn, WebauthnBuilder,
    prelude::{
        AuthenticationResult, CreationChallengeResponse, DiscoverableAuthentication, Passkey,
        PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
        RegisterPublicKeyCredential, RequestChallengeResponse, WebauthnError,
    },
};
use webauthn_rs_proto::ResidentKeyRequirement;

use crate::{
    AuthError, User,
    challenges::{self, ChallengeKind},
    users,
};

/// How long a registration, sign-in or re-auth challenge stays valid.
const CHALLENGE_TTL_S: i64 = 300;
const NAME_MAX_CHARS: usize = 64;
const DEFAULT_NAME: &str = "Passkey";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PasskeyInfo {
    pub id: String,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

fn webauthn_err(e: impl std::fmt::Display) -> AuthError {
    AuthError::Webauthn(e.to_string())
}

/// The bare variant name of a webauthn-rs error: its `Debug` text up to the
/// first `(` or `{`. Payloads and `Display` strings can echo browser input,
/// so they are never logged.
fn variant_name(e: &WebauthnError) -> String {
    let debug = format!("{e:?}");
    let end = debug.find(['(', '{']).unwrap_or(debug.len());
    debug[..end].trim().to_owned()
}

/// Logs a rejected ceremony by operation and variant name only: never the
/// credential, client data, challenge or user handle.
fn log_webauthn(op: &'static str, e: &WebauthnError) {
    tracing::warn!(target: "aio_ops::webauthn", op, variant = %variant_name(e), "passkey check failed");
}

/// Drops the transports hint from every allowed credential, so the browser
/// offers every transport (hybrid, security key, a third-party provider)
/// rather than only the one recorded at registration.
pub(crate) fn strip_transports(rcr: &mut RequestChallengeResponse) {
    for c in &mut rcr.public_key.allow_credentials {
        c.transports = None;
    }
}

fn to_state<T: Serialize>(state: &T) -> Result<Value, AuthError> {
    serde_json::to_value(state).map_err(webauthn_err)
}

fn from_state<T: DeserializeOwned>(state: Value) -> Result<T, AuthError> {
    serde_json::from_value(state).map_err(webauthn_err)
}

/// An attestation that passed [`PasskeyService::verify_registration`] and is
/// ready to be stored with [`PasskeyService::finish_registration_in`].
pub struct VerifiedRegistration(Passkey);

/// A stored passkey with the row ids around it.
struct Stored {
    id: String,
    info: PasskeyInfo,
    passkey: Passkey,
}

struct Row {
    id: String,
    name: String,
    passkey: String,
    created_at: i64,
    last_used_at: Option<i64>,
}

impl TryFrom<Row> for Stored {
    type Error = AuthError;

    fn try_from(r: Row) -> Result<Self, AuthError> {
        let passkey = serde_json::from_str(&r.passkey)
            .map_err(|e| AuthError::Db(sqlx::Error::Decode(Box::new(e))))?;
        Ok(Self {
            info: PasskeyInfo {
                id: r.id.clone(),
                name: r.name,
                created_at: r.created_at,
                last_used_at: r.last_used_at,
            },
            id: r.id,
            passkey,
        })
    }
}

async fn stored_for_user(
    db: &mut SqliteConnection,
    user_id: &str,
) -> Result<Vec<Stored>, AuthError> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id!", name, passkey, created_at, last_used_at
           FROM passkeys WHERE user_id = ? ORDER BY created_at, id"#,
        user_id
    )
    .fetch_all(db)
    .await?
    .into_iter()
    .map(Stored::try_from)
    .collect()
}

async fn stored_by_credential(
    db: &mut SqliteConnection,
    user_id: &str,
    credential_id: &[u8],
) -> Result<Option<Stored>, AuthError> {
    sqlx::query_as!(
        Row,
        r#"SELECT id AS "id!", name, passkey, created_at, last_used_at
           FROM passkeys WHERE user_id = ? AND credential_id = ?"#,
        user_id,
        credential_id
    )
    .fetch_optional(db)
    .await?
    .map(Stored::try_from)
    .transpose()
}

/// Applies the authenticator's counter and backup flags and stamps `last_used_at`.
async fn record_use(
    db: &mut SqliteConnection,
    stored: &mut Stored,
    result: &AuthenticationResult,
    now: i64,
) -> Result<(), AuthError> {
    stored.passkey.update_credential(result);
    let json = serde_json::to_string(&stored.passkey)
        .map_err(|e| AuthError::Db(sqlx::Error::Decode(Box::new(e))))?;
    sqlx::query!(
        "UPDATE passkeys SET passkey = ?, last_used_at = ? WHERE id = ?",
        json,
        now,
        stored.id
    )
    .execute(db)
    .await?;
    stored.info.last_used_at = Some(now);
    Ok(())
}

fn clean_name(raw: &str) -> String {
    raw.trim().chars().take(NAME_MAX_CHARS).collect()
}

pub struct PasskeyService {
    wa: Webauthn,
}

impl PasskeyService {
    /// The relying party id is the host of `public_url` and the origin is its origin.
    pub fn new(public_url: &Url) -> Result<Self, AuthError> {
        let rp_id = public_url
            .host_str()
            .ok_or_else(|| AuthError::Validation("the public URL needs a host".to_owned()))?;
        let wa = WebauthnBuilder::new(rp_id, public_url)
            .and_then(|b| b.rp_name("AIO Ops").build())
            .map_err(webauthn_err)?;
        Ok(Self { wa })
    }

    /// Starts adding a passkey for `user`, excluding the ones they already have.
    pub async fn start_registration(
        &self,
        pool: &SqlitePool,
        user: &User,
        now: i64,
    ) -> Result<(String, CreationChallengeResponse), AuthError> {
        let handle = users::user_handle(&user.id)?;
        let mut db = pool.acquire().await?;
        let exclude: Vec<_> = stored_for_user(&mut db, &user.id)
            .await?
            .iter()
            .map(|s| s.passkey.cred_id().clone())
            .collect();
        let (mut ccr, state) = self
            .wa
            .start_passkey_registration(
                handle,
                &user.username,
                &user.display_name,
                (!exclude.is_empty()).then_some(exclude),
            )
            .map_err(webauthn_err)?;
        // Ask for a discoverable credential without insisting on one. webauthn-rs-core
        // ignores the stored flag at finish and already requires user verification.
        if let Some(sel) = ccr.public_key.authenticator_selection.as_mut() {
            sel.resident_key = Some(ResidentKeyRequirement::Preferred);
            sel.require_resident_key = false;
        }
        let id = challenges::put(
            &mut db,
            ChallengeKind::PasskeyRegister,
            Some(&user.id),
            &to_state(&state)?,
            CHALLENGE_TTL_S,
            now,
        )
        .await?;
        Ok((id, ccr))
    }

    /// Verifies the browser's attestation and stores the new passkey.
    ///
    /// The challenge is consumed whatever the outcome. A challenge that is
    /// unknown, expired, or started for another user is `Mismatch`.
    pub async fn finish_registration(
        &self,
        pool: &SqlitePool,
        challenge_id: &str,
        user_id: &str,
        cred: &RegisterPublicKeyCredential,
        name: Option<&str>,
        now: i64,
    ) -> Result<PasskeyInfo, AuthError> {
        let verified = self
            .verify_registration(pool, challenge_id, user_id, cred, now)
            .await?;
        let mut db = pool.acquire().await?;
        self.finish_registration_in(&mut db, verified, user_id, name, now)
            .await
    }

    /// Step one of a registration inside a handler transaction: consumes the
    /// challenge and verifies the attestation, on `pool`, in a committed step
    /// of its own. Call it BEFORE opening the transaction that stores the
    /// passkey and its audit row. The challenge is single use, so it must stay
    /// consumed when that transaction rolls back; consuming it inside would let
    /// the rollback bring it back and make the attestation replayable.
    ///
    /// The challenge is consumed whatever the outcome. A challenge that is
    /// unknown, expired, or started for another user is `Mismatch`.
    pub async fn verify_registration(
        &self,
        pool: &SqlitePool,
        challenge_id: &str,
        user_id: &str,
        cred: &RegisterPublicKeyCredential,
        now: i64,
    ) -> Result<VerifiedRegistration, AuthError> {
        let mut db = pool.acquire().await?;
        let (owner, state) =
            challenges::take(&mut db, challenge_id, ChallengeKind::PasskeyRegister, now)
                .await?
                .ok_or(AuthError::Mismatch)?;
        drop(db);
        if owner.as_deref() != Some(user_id) {
            return Err(AuthError::Mismatch);
        }
        let state: PasskeyRegistration = from_state(state).map_err(|_| AuthError::Mismatch)?;
        let passkey = self
            .wa
            .finish_passkey_registration(cred, &state)
            .map_err(|e| {
                log_webauthn("verify_registration", &e);
                AuthError::Mismatch
            })?;
        Ok(VerifiedRegistration(passkey))
    }

    /// Step two: stores a passkey that [`Self::verify_registration`] verified,
    /// on the caller's connection, so a handler can commit it together with its
    /// audit row. It writes on `db` without opening a transaction of its own.
    ///
    /// Contract: the challenge has already been consumed in its own committed
    /// step. This function never touches `auth_challenges`, so rolling back the
    /// caller's transaction cannot make the challenge usable again.
    pub async fn finish_registration_in(
        &self,
        db: &mut SqliteConnection,
        verified: VerifiedRegistration,
        user_id: &str,
        name: Option<&str>,
        now: i64,
    ) -> Result<PasskeyInfo, AuthError> {
        let passkey = verified.0;
        let name = Some(clean_name(name.unwrap_or_default()))
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| DEFAULT_NAME.to_owned());
        let id = Ulid::generate().to_string();
        let credential_id = passkey.cred_id().as_slice();
        let json = serde_json::to_string(&passkey)
            .map_err(|e| AuthError::Db(sqlx::Error::Decode(Box::new(e))))?;
        sqlx::query!(
            "INSERT INTO passkeys (id, user_id, credential_id, passkey, name, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
            id,
            user_id,
            credential_id,
            json,
            name,
            now
        )
        .execute(&mut *db)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(d) if d.is_unique_violation() => {
                AuthError::Conflict("That passkey is already registered.".to_owned())
            }
            _ => AuthError::Db(e),
        })?;
        Ok(PasskeyInfo {
            id,
            name,
            created_at: now,
            last_used_at: None,
        })
    }

    /// Starts a sign-in. With a `username` that names a known, enabled user with
    /// passkeys, the challenge lists their credential ids; anything else gets a
    /// discoverable (usernameless) challenge.
    ///
    /// The username path is NOT enumeration-safe: its answer differs for an
    /// account that exists and has passkeys, and it reveals real credential
    /// ids. Discoverable is the primary flow (spec section 9.2), and the server
    /// only passes a username here in test builds (`e2e-test-hooks`).
    pub async fn start_authentication(
        &self,
        pool: &SqlitePool,
        username: Option<&str>,
        now: i64,
    ) -> Result<(String, RequestChallengeResponse), AuthError> {
        let mut db = pool.acquire().await?;
        if let Some(name) = username {
            // An invalid name is just an unknown one: no distinct error to probe.
            let user = users::by_username(&mut db, name)
                .await
                .ok()
                .flatten()
                .filter(|u| u.disabled_at.is_none());
            if let Some(user) = user {
                let keys: Vec<Passkey> = stored_for_user(&mut db, &user.id)
                    .await?
                    .into_iter()
                    .map(|s| s.passkey)
                    .collect();
                if !keys.is_empty() {
                    let (rcr, state) = self
                        .wa
                        .start_passkey_authentication(&keys)
                        .map_err(webauthn_err)?;
                    let id = challenges::put(
                        &mut db,
                        ChallengeKind::PasskeyAuth,
                        Some(&user.id),
                        &to_state(&state)?,
                        CHALLENGE_TTL_S,
                        now,
                    )
                    .await?;
                    return Ok((id, rcr));
                }
            }
        }
        let (mut rcr, state) = self
            .wa
            .start_discoverable_authentication()
            .map_err(webauthn_err)?;
        // webauthn-rs forces conditional UI; this is the explicit "Use a passkey" button.
        rcr.mediation = None;
        let id = challenges::put(
            &mut db,
            ChallengeKind::PasskeyDiscover,
            None,
            &to_state(&state)?,
            CHALLENGE_TTL_S,
            now,
        )
        .await?;
        Ok((id, rcr))
    }

    /// Completes either flavour of sign-in. Every failure is `Mismatch`.
    pub async fn finish_authentication(
        &self,
        pool: &SqlitePool,
        challenge_id: &str,
        cred: &PublicKeyCredential,
        now: i64,
    ) -> Result<(User, PasskeyInfo), AuthError> {
        let mut db = pool.acquire().await?;
        let (user_id, mut stored, result) = if let Some((user_id, state)) =
            challenges::take(&mut db, challenge_id, ChallengeKind::PasskeyAuth, now).await?
        {
            let user_id = user_id.ok_or(AuthError::Mismatch)?;
            let state: PasskeyAuthentication =
                from_state(state).map_err(|_| AuthError::Mismatch)?;
            let result = self
                .wa
                .finish_passkey_authentication(cred, &state)
                .map_err(|e| {
                    log_webauthn("finish_authentication", &e);
                    AuthError::Mismatch
                })?;
            let stored = stored_by_credential(&mut db, &user_id, result.cred_id())
                .await?
                .ok_or(AuthError::Mismatch)?;
            (user_id, stored, result)
        } else if let Some((_, state)) =
            challenges::take(&mut db, challenge_id, ChallengeKind::PasskeyDiscover, now).await?
        {
            let state: DiscoverableAuthentication =
                from_state(state).map_err(|_| AuthError::Mismatch)?;
            let (handle, credential_id) = self
                .wa
                .identify_discoverable_authentication(cred)
                .map_err(|e| {
                    log_webauthn("finish_authentication", &e);
                    AuthError::Mismatch
                })?;
            let user_id = users::id_from_handle(handle);
            let stored = stored_by_credential(&mut db, &user_id, credential_id)
                .await?
                .ok_or(AuthError::Mismatch)?;
            let result = self
                .wa
                .finish_discoverable_authentication_v2(cred, state, &stored.passkey)
                .map_err(|e| {
                    log_webauthn("finish_authentication", &e);
                    AuthError::Mismatch
                })?;
            (user_id, stored, result)
        } else {
            return Err(AuthError::Mismatch);
        };

        let user = users::by_id(&mut db, &user_id)
            .await?
            .filter(|u| u.disabled_at.is_none())
            .ok_or(AuthError::Mismatch)?;
        record_use(&mut db, &mut stored, &result, now).await?;
        Ok((user, stored.info))
    }

    /// Starts a fresh user-verifying assertion from one of `user_id`'s own passkeys.
    pub async fn start_reauth(
        &self,
        pool: &SqlitePool,
        user_id: &str,
        now: i64,
    ) -> Result<(String, RequestChallengeResponse), AuthError> {
        let mut db = pool.acquire().await?;
        let keys: Vec<Passkey> = stored_for_user(&mut db, user_id)
            .await?
            .into_iter()
            .map(|s| s.passkey)
            .collect();
        if keys.is_empty() {
            return Err(AuthError::NotFound);
        }
        let (mut rcr, state) = self
            .wa
            .start_passkey_authentication(&keys)
            .map_err(webauthn_err)?;
        // A transports filter would hide hybrid and third-party providers.
        strip_transports(&mut rcr);
        let id = challenges::put(
            &mut db,
            ChallengeKind::PasskeyReauth,
            Some(user_id),
            &to_state(&state)?,
            CHALLENGE_TTL_S,
            now,
        )
        .await?;
        Ok((id, rcr))
    }

    /// Verifies the re-auth assertion. The challenge must have been started for `user_id`.
    pub async fn finish_reauth(
        &self,
        pool: &SqlitePool,
        challenge_id: &str,
        user_id: &str,
        cred: &PublicKeyCredential,
        now: i64,
    ) -> Result<(), AuthError> {
        let mut db = pool.acquire().await?;
        let (owner, state) =
            challenges::take(&mut db, challenge_id, ChallengeKind::PasskeyReauth, now)
                .await?
                .ok_or(AuthError::Mismatch)?;
        if owner.as_deref() != Some(user_id) {
            return Err(AuthError::Mismatch);
        }
        let state: PasskeyAuthentication = from_state(state).map_err(|_| AuthError::Mismatch)?;
        let result = self
            .wa
            .finish_passkey_authentication(cred, &state)
            .map_err(|e| {
                log_webauthn("finish_reauth", &e);
                AuthError::Mismatch
            })?;
        let mut stored = stored_by_credential(&mut db, user_id, result.cred_id())
            .await?
            .ok_or(AuthError::Mismatch)?;
        record_use(&mut db, &mut stored, &result, now).await
    }
}

pub async fn list(db: &mut SqliteConnection, user_id: &str) -> Result<Vec<PasskeyInfo>, AuthError> {
    Ok(sqlx::query_as!(
        PasskeyInfo,
        r#"SELECT id AS "id!", name, created_at, last_used_at
           FROM passkeys WHERE user_id = ? ORDER BY created_at, id"#,
        user_id
    )
    .fetch_all(db)
    .await?)
}

pub async fn count(db: &mut SqliteConnection, user_id: &str) -> Result<i64, AuthError> {
    Ok(
        sqlx::query_scalar!("SELECT COUNT(*) FROM passkeys WHERE user_id = ?", user_id)
            .fetch_one(db)
            .await?,
    )
}

/// Renames one of the user's passkeys. A blank or over-long name is `Validation`.
pub async fn rename(
    db: &mut SqliteConnection,
    user_id: &str,
    id: &str,
    name: &str,
) -> Result<PasskeyInfo, AuthError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > NAME_MAX_CHARS {
        return Err(AuthError::Validation(format!(
            "Use 1–{NAME_MAX_CHARS} characters for the name."
        )));
    }
    sqlx::query_as!(
        PasskeyInfo,
        r#"UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ?
           RETURNING id AS "id!", name, created_at, last_used_at"#,
        name,
        id,
        user_id
    )
    .fetch_optional(db)
    .await?
    .ok_or(AuthError::NotFound)
}

/// Removes one passkey. `false` when it is not this user's. Keeping a last
/// passkey is the caller's rule.
pub async fn delete(db: &mut SqliteConnection, user_id: &str, id: &str) -> Result<bool, AuthError> {
    let done = sqlx::query!(
        "DELETE FROM passkeys WHERE id = ? AND user_id = ?",
        id,
        user_id
    )
    .execute(db)
    .await?;
    Ok(done.rows_affected() > 0)
}

pub async fn delete_all_for_user(
    db: &mut SqliteConnection,
    user_id: &str,
) -> Result<(), AuthError> {
    sqlx::query!("DELETE FROM passkeys WHERE user_id = ?", user_id)
        .execute(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variant_name_cuts_the_payload() {
        // A tuple variant whose payload (a serde_json error) would echo input.
        let json = serde_json::from_str::<u8>("\"secret\"").unwrap_err();
        let e = WebauthnError::ParseJSONFailure(json);
        assert!(format!("{e:?}").starts_with("ParseJSONFailure("));
        assert_eq!(variant_name(&e), "ParseJSONFailure");
        // A unit variant is returned as is.
        assert_eq!(
            variant_name(&WebauthnError::UserNotVerified),
            "UserNotVerified"
        );
        // webauthn-rs-core 0.6 has no struct-like variant; the `{` cut is a guard.
    }
}
