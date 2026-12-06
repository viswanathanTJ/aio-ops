// Frozen: owned by the orchestrator (contracts §h). Lanes: do not edit.
//! The OpenAPI document: the M0 routes plus one document per lane (contracts §d.2).

use utoipa::OpenApi;

use crate::error::ErrorBody;
use crate::routes::{HealthResponse, HostInfoResponse, backup, deploy, observe, vault};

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
        crate::routes::users::list_users,
        crate::routes::users::patch_user,
        crate::routes::users::delete_user,
        crate::routes::users::list_user_sessions,
        crate::routes::users::revoke_user_sessions,
        crate::routes::users::create_invite,
        crate::routes::users::list_invites,
        crate::routes::users::revoke_invite,
        crate::routes::audit::list_audit,
        crate::routes::audit::verify_audit,
        crate::routes::audit::export_audit,
        crate::routes::enrol::enrol_info,
        crate::routes::enrol::enrol_passkey_start,
        crate::routes::enrol::enrol_passkey_finish,
        crate::routes::enrol::enrol_finish,
        crate::routes::invite::invite_info,
        crate::routes::invite::invite_claim,
        crate::routes::invite::invite_passkey_start,
        crate::routes::invite::invite_passkey_finish,
        crate::routes::invite::invite_set_password,
        crate::routes::invite::invite_totp_start,
        crate::routes::invite::invite_totp_confirm,
        crate::routes::invite::invite_finish,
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
        crate::routes::users::RoleName,
        crate::routes::users::InviteRole,
        crate::routes::users::UserView,
        crate::routes::users::UserPatch,
        crate::routes::users::InviteCreate,
        crate::routes::users::InviteCreated,
        crate::routes::users::InviteView,
        crate::routes::audit::AuditRow,
        crate::routes::audit::AuditPage,
        crate::routes::audit::VerifyView,
        crate::routes::audit::ExportFormat,
        crate::routes::enrol::EnrolInfo,
        crate::routes::enrol::EnrolPasskeys,
        crate::routes::invite::InviteInfo,
        crate::routes::invite::ClaimedView,
        crate::routes::invite::InviteClaim,
        crate::routes::invite::InvitePassword,
        crate::routes::invite::InviteFinished,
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

/// The M0 document with every lane's document merged in.
fn merged() -> utoipa::openapi::OpenApi {
    let mut doc = ApiDoc::openapi();
    doc.merge(observe::ObserveApi::openapi());
    doc.merge(deploy::DeployApi::openapi());
    doc.merge(vault::VaultApi::openapi());
    doc.merge(backup::BackupApi::openapi());
    doc
}

/// The OpenAPI document as pretty-printed JSON.
pub fn openapi_json() -> String {
    merged()
        .to_pretty_json()
        .expect("OpenAPI document serializes")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use utoipa::OpenApi;

    use crate::routes::{
        backup::BackupApi, deploy::DeployApi, observe::ObserveApi, vault::VaultApi,
    };

    use super::ApiDoc;

    /// No path appears in more than one of the core and lane documents, so a
    /// merge can never silently replace another lane's operation.
    #[test]
    fn lane_docs_never_collide() {
        let docs = [
            ("core", ApiDoc::openapi()),
            ("observe", ObserveApi::openapi()),
            ("deploy", DeployApi::openapi()),
            ("vault", VaultApi::openapi()),
            ("backup", BackupApi::openapi()),
        ];
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut total = 0;
        for (name, doc) in &docs {
            for path in doc.paths.paths.keys() {
                total += 1;
                assert!(
                    seen.insert(path.clone()),
                    "{path} is declared again by {name}"
                );
            }
        }
        let merged = super::merged();
        let merged_keys: BTreeSet<String> = merged.paths.paths.keys().cloned().collect();
        assert_eq!(merged_keys, seen);
        assert_eq!(merged_keys.len(), total);
    }
}
