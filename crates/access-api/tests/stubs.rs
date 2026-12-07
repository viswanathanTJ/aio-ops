// Owned by M0d access (contracts §h). Other lanes: do not edit.
//! The stubs the hub serves until a lane installs its own implementation.

use aio_ops_access_api::{
    ApprovalError, ApprovalMessage, ChannelKind, Decision, IpApprovalActions, NoApprovals,
    NoChannel, NotifyError, UserNotifier,
};
use secrecy::SecretString;

fn message() -> ApprovalMessage {
    ApprovalMessage {
        request_id: "01J0000000000000000000000".to_owned(),
        account: "owner".to_owned(),
        network: "203.0.113.7".to_owned(),
        device: "Firefox on Linux".to_owned(),
        created_at: 1,
        expires_at: 2,
        telegram_buttons: true,
    }
}

#[tokio::test]
async fn no_channel_is_not_installed_and_reaches_nobody() {
    let n = NoChannel;
    assert!(!n.installed());
    assert!(n.reachable("user").await.is_empty());
    assert!(!n.any_reachable().await);
    let url = SecretString::from("https://ops.example.com/approve#t");
    for channel in [ChannelKind::Email, ChannelKind::Telegram] {
        assert!(matches!(
            n.send_ip_approval("user", channel, &message(), &url).await,
            Err(NotifyError::Unavailable)
        ));
    }
}

#[tokio::test]
async fn no_approvals_is_unavailable() {
    let a = NoApprovals;
    let token = SecretString::from("raw-token");
    for decision in [Decision::Approve, Decision::Deny] {
        assert!(matches!(
            a.decide_from_channel(&token, decision, ChannelKind::Telegram)
                .await,
            Err(ApprovalError::Unavailable)
        ));
    }
}

#[test]
fn channel_kind_is_snake_case_json() {
    assert_eq!(
        serde_json::to_string(&ChannelKind::Email).unwrap(),
        "\"email\""
    );
    assert_eq!(
        serde_json::from_str::<ChannelKind>("\"telegram\"").unwrap(),
        ChannelKind::Telegram
    );
}

#[test]
fn errors_display() {
    assert_eq!(NotifyError::Unavailable.to_string(), "not available yet");
    assert_eq!(NotifyError::Failed("x".to_owned()).to_string(), "x");
    assert_eq!(ApprovalError::Unavailable.to_string(), "not available yet");
    assert_eq!(ApprovalError::Internal("y".to_owned()).to_string(), "y");
}

#[test]
fn stubs_are_object_safe_and_shareable() {
    let _: std::sync::Arc<dyn UserNotifier> = std::sync::Arc::new(NoChannel);
    let _: std::sync::Arc<dyn IpApprovalActions> = std::sync::Arc::new(NoApprovals);
}
