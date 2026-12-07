// Owned by M0d access (contracts §h). Other lanes: do not edit.
//! The access lane's OpenAPI document (contracts §d.2, §l A4), merged by
//! `openapi_json()`. It lists the sign-in, sudo, setup and allowlist paths
//! and their schemas.

use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    paths(
        crate::routes::auth::signin_passkey_start,
        crate::routes::auth::signin_passkey_finish,
        crate::routes::auth::signin_password,
        crate::routes::auth::signin_totp,
        crate::routes::auth::signin_recovery,
        crate::routes::sudo::sudo_start,
        crate::routes::sudo::sudo_finish,
        crate::routes::allowlist::list,
        crate::routes::allowlist::add,
        crate::routes::allowlist::remove,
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
        crate::routes::allowlist::AllowlistView,
        crate::routes::allowlist::AddEntryBody,
        crate::routes::setup::SetupStateResponse,
        crate::routes::setup::OwnerInfo,
        crate::routes::setup::OwnerBody,
        crate::routes::setup::PasskeyList,
        crate::routes::setup::AllowlistBody,
        crate::routes::setup::AllowlistEntries,
        crate::routes::setup::PasswordBody
    ))
)]
pub(crate) struct AccessApi;
