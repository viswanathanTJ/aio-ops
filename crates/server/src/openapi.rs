use utoipa::OpenApi;

use crate::error::ErrorBody;
use crate::routes::{HealthResponse, HostInfoResponse};

#[derive(OpenApi)]
#[openapi(
    paths(
        crate::routes::health::health,
        crate::routes::host::host,
        crate::routes::session::session,
        crate::routes::session::logout,
        crate::routes::auth::signin_passkey_start,
        crate::routes::auth::signin_passkey_finish,
        crate::routes::auth::signin_password,
        crate::routes::auth::signin_totp,
        crate::routes::auth::signin_recovery,
        crate::routes::sudo::sudo_start,
        crate::routes::sudo::sudo_finish,
        crate::routes::me::get_me,
        crate::routes::me::list_sessions,
        crate::routes::me::revoke_session,
        crate::routes::me::list_passkeys,
        crate::routes::me::me_passkey_start,
        crate::routes::me::me_passkey_finish,
        crate::routes::me::passkey_rename,
        crate::routes::me::passkey_delete,
        crate::routes::me::me_set_password,
        crate::routes::me::me_totp_start,
        crate::routes::me::me_totp_confirm,
        crate::routes::me::totp_delete,
        crate::routes::me::regenerate_recovery,
        crate::routes::allowlist::list,
        crate::routes::allowlist::add,
        crate::routes::allowlist::remove,
        crate::routes::settings::get_auth,
        crate::routes::settings::put_auth,
        crate::routes::enrol::enrol_info,
        crate::routes::enrol::enrol_passkey_start,
        crate::routes::enrol::enrol_passkey_finish,
        crate::routes::enrol::enrol_finish,
        crate::routes::setup::get_state,
        crate::routes::setup::owner,
        crate::routes::setup::passkey_start,
        crate::routes::setup::passkey_finish,
        crate::routes::setup::recovery_generate,
        crate::routes::setup::recovery_ack,
        crate::routes::setup::kit_downloaded,
        crate::routes::setup::set_allowlist,
        crate::routes::setup::set_password,
        crate::routes::setup::totp_start,
        crate::routes::setup::totp_confirm,
        crate::routes::setup::finish
    ),
    components(schemas(
        HealthResponse,
        HostInfoResponse,
        ErrorBody,
        crate::AgentStatus,
        crate::routes::session::SessionInfo,
        crate::routes::session::UserSummary,
        crate::routes::session::SignedIn,
        crate::routes::auth::PasskeyStartBody,
        crate::routes::auth::PasskeySigninChallenge,
        crate::routes::auth::PasskeySigninBody,
        crate::routes::auth::PasswordSigninBody,
        crate::routes::auth::PasswordStep,
        crate::routes::auth::TotpSigninBody,
        crate::routes::auth::RecoverySigninBody,
        crate::routes::sudo::SudoStart,
        crate::routes::sudo::SudoFinish,
        crate::routes::sudo::SudoGranted,
        crate::routes::me::Me,
        crate::routes::me::SessionView,
        crate::routes::me::PasskeyRename,
        crate::routes::me::PasswordChange,
        crate::routes::allowlist::AllowlistView,
        crate::routes::allowlist::AddEntryBody,
        crate::routes::settings::AuthSettings,
        crate::routes::settings::AuthMethods,
        crate::routes::settings::AllowlistScope,
        crate::routes::enrol::EnrolInfo,
        crate::routes::enrol::EnrolPasskeys,
        crate::routes::setup::SetupStateResponse,
        crate::routes::setup::OwnerInfo,
        crate::routes::setup::OwnerBody,
        crate::routes::setup::PasskeyList,
        crate::routes::setup::AllowlistBody,
        crate::routes::setup::AllowlistEntries,
        crate::routes::setup::PasswordBody,
        crate::flows::PasskeyChallenge,
        crate::flows::PasskeyFinishBody,
        crate::flows::PasskeyView,
        crate::flows::TotpEnrolment,
        crate::flows::TotpConfirmBody,
        crate::flows::RecoveryCodes,
        crate::flows::EntryView
    ))
)]
struct ApiDoc;

/// The OpenAPI document as pretty-printed JSON.
pub fn openapi_json() -> String {
    ApiDoc::openapi()
        .to_pretty_json()
        .expect("OpenAPI document serializes")
}
