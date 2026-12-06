//! Credential flows shared by setup, enrolment and the account page. This is
//! the only place they meet HTTP, so each route adds its own gate and audit
//! entry around the same behaviour (F13).

use aio_ops_auth::passkeys::{PasskeyInfo, VerifiedRegistration};
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{User, recovery, totp, totp_enrol, users};
use aio_ops_db::sqlx::SqliteConnection;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use webauthn_rs_proto::{CreationChallengeResponse, RegisterPublicKeyCredential};

use crate::util::rfc3339;
use crate::{ApiError, AppState};

/// A started passkey registration: hand `options` to the browser.
#[derive(Debug, Serialize, ToSchema)]
pub struct PasskeyChallenge {
    pub challenge_id: String,
    /// WebAuthn `PublicKeyCredentialCreationOptions`, as the browser expects them.
    #[schema(value_type = Object)]
    pub options: CreationChallengeResponse,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct PasskeyFinishBody {
    pub challenge_id: String,
    /// The browser's `PublicKeyCredential` from `navigator.credentials.create`.
    #[schema(value_type = Object)]
    pub credential: RegisterPublicKeyCredential,
    /// A label for the device; blank becomes "Passkey".
    pub name: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct PasskeyView {
    pub id: String,
    pub name: String,
    /// RFC 3339.
    pub created_at: String,
    /// RFC 3339.
    pub last_used_at: Option<String>,
}

impl PasskeyView {
    pub(crate) fn of(p: &PasskeyInfo) -> Result<Self, ApiError> {
        Ok(Self {
            id: p.id.clone(),
            name: p.name.clone(),
            created_at: rfc3339(p.created_at)?,
            last_used_at: p.last_used_at.map(rfc3339).transpose()?,
        })
    }

    pub(crate) fn all(list: &[PasskeyInfo]) -> Result<Vec<Self>, ApiError> {
        list.iter().map(Self::of).collect()
    }
}

/// A started authenticator-app enrolment. The secret is shown once.
#[derive(Serialize, ToSchema)]
pub struct TotpEnrolment {
    pub enrolment_id: String,
    /// Base32 seed for manual entry.
    pub secret: String,
    pub otpauth_uri: String,
    /// The URI as a QR code: one `<svg>` with no script or style.
    pub qr_svg: String,
}

impl std::fmt::Debug for TotpEnrolment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpEnrolment")
            .field("enrolment_id", &self.enrolment_id)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize, ToSchema)]
pub struct TotpConfirmBody {
    pub enrolment_id: String,
    pub code: String,
}

/// A fresh set of recovery codes. Shown once.
#[derive(Serialize, ToSchema)]
pub struct RecoveryCodes {
    /// Ten codes, `XXXXX-XXXXX`.
    pub codes: Vec<String>,
}

impl std::fmt::Debug for RecoveryCodes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryCodes")
            .field("codes", &format_args!("[{} redacted]", self.codes.len()))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_never_shows_secrets() {
        let codes = RecoveryCodes {
            codes: vec!["ABCDE-FGHIJ".to_owned()],
        };
        assert!(!format!("{codes:?}").contains("ABCDE"));
        let totp = TotpEnrolment {
            enrolment_id: "id1".to_owned(),
            secret: "JBSWY3DPEHPK3PXP".to_owned(),
            otpauth_uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".to_owned(),
            qr_svg: "<svg/>".to_owned(),
        };
        let shown = format!("{totp:?}");
        assert!(!shown.contains("JBSWY3") && shown.contains("id1"));
    }
}

/// An allowlist entry as the API shows it.
#[derive(Debug, Serialize, ToSchema)]
pub struct EntryView {
    pub id: String,
    pub cidr: String,
    pub note: Option<String>,
    /// RFC 3339.
    pub created_at: String,
}

impl EntryView {
    pub(crate) fn of(e: &aio_ops_auth::allowlist::Entry) -> Result<Self, ApiError> {
        Ok(Self {
            id: e.id.clone(),
            cidr: e.cidr.clone(),
            note: e.note.clone(),
            created_at: rfc3339(e.created_at)?,
        })
    }

    pub(crate) fn all(list: &[aio_ops_auth::allowlist::Entry]) -> Result<Vec<Self>, ApiError> {
        list.iter().map(Self::of).collect()
    }
}

pub async fn passkey_register_start(
    state: &AppState,
    user: &User,
) -> Result<PasskeyChallenge, ApiError> {
    let now = now_unix(&*state.clock);
    let (challenge_id, options) = state
        .passkeys
        .start_registration(&state.db, user, now)
        .await?;
    Ok(PasskeyChallenge {
        challenge_id,
        options,
    })
}

/// Step one of finishing a registration: consumes the challenge and verifies
/// the browser's answer in a committed step of its own. Run it BEFORE opening
/// the handler's transaction (T4a-1): a rollback must not bring the single-use
/// challenge back.
pub async fn passkey_register_verify(
    state: &AppState,
    user_id: &str,
    body: &PasskeyFinishBody,
) -> Result<VerifiedRegistration, ApiError> {
    let now = now_unix(&*state.clock);
    Ok(state
        .passkeys
        .verify_registration(
            &state.db,
            &body.challenge_id,
            user_id,
            &body.credential,
            now,
        )
        .await?)
}

/// Step two: stores the verified passkey on the caller's transaction, so it
/// commits together with the handler's audit row.
pub async fn passkey_register_finish_in(
    state: &AppState,
    db: &mut SqliteConnection,
    user_id: &str,
    verified: VerifiedRegistration,
    name: Option<&str>,
) -> Result<PasskeyView, ApiError> {
    let now = now_unix(&*state.clock);
    let info = state
        .passkeys
        .finish_registration_in(db, verified, user_id, name, now)
        .await?;
    PasskeyView::of(&info)
}

/// Starts an authenticator-app enrolment on the caller's connection.
pub async fn totp_start_in(
    state: &AppState,
    db: &mut SqliteConnection,
    user_id: &str,
) -> Result<TotpEnrolment, ApiError> {
    let now = now_unix(&*state.clock);
    let user = users::by_id(db, user_id)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let pending = totp_enrol::start(db, &state.key, user_id, now).await?;
    let otpauth_uri = pending.secret.otpauth_uri(&user.username);
    Ok(TotpEnrolment {
        enrolment_id: pending.id,
        secret: pending.secret.base32(),
        qr_svg: totp::qr_svg(&otpauth_uri),
        otpauth_uri,
    })
}

/// Confirms the enrolment on the caller's transaction. A wrong code is 401
/// `unauthorized`; the enrolment stays usable until it expires.
pub async fn totp_confirm_in(
    state: &AppState,
    db: &mut SqliteConnection,
    user_id: &str,
    body: TotpConfirmBody,
) -> Result<(), ApiError> {
    let now = now_unix(&*state.clock);
    totp_enrol::confirm(db, &state.key, user_id, &body.enrolment_id, &body.code, now).await?;
    Ok(())
}

/// Replaces the user's recovery codes with a new set and returns it, inside the
/// caller's transaction so the swap commits together with other state (setup's
/// acknowledgement reset) and a failure leaves the old set in place.
pub async fn recovery_new_set_in(
    state: &AppState,
    db: &mut SqliteConnection,
    user_id: &str,
) -> Result<RecoveryCodes, ApiError> {
    let now = now_unix(&*state.clock);
    let codes = recovery::generate();
    recovery::replace_in(db, &state.key, user_id, &codes, now).await?;
    Ok(RecoveryCodes { codes })
}
