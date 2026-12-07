// Owned by M0d access (contracts §h). Other lanes: do not edit.
//! Access interfaces (contracts §l A8, M0d spec §9.1): [`UserNotifier`] (set
//! by M1e) and [`IpApprovalActions`] (set by M0d), their types, and the
//! [`NoChannel`] / [`NoApprovals`] stubs the hub serves until a lane installs
//! its own implementation.
//!
//! Interface crate: types and traits only, no sqlx; it never depends on an
//! implementation crate (contracts §a.0).

use secrecy::SecretString;
use serde::{Deserialize, Serialize};

/// A channel that can reach a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Email,
    Telegram,
}

/// Everything a channel renders for an IP approval request. No secrets: the
/// approval link is passed to [`UserNotifier::send_ip_approval`] separately.
pub struct ApprovalMessage {
    pub request_id: String,
    pub account: String,
    /// The requesting IP address.
    pub network: String,
    pub device: String,
    pub created_at: i64,
    pub expires_at: i64,
    /// False under `always_passkey`: the channel then offers only "Review".
    pub telegram_buttons: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error("not available yet")]
    Unavailable,
    /// The message is already redacted.
    #[error("{0}")]
    Failed(String),
}

#[async_trait::async_trait]
pub trait UserNotifier: Send + Sync {
    /// Whether a notification module is installed. [`NoChannel`]: false.
    fn installed(&self) -> bool;
    /// The verified, enabled channels that reach `user_id`. [`NoChannel`]: none.
    async fn reachable(&self, user_id: &str) -> Vec<ChannelKind>;
    /// Whether any user is reachable on any channel. [`NoChannel`]: false.
    async fn any_reachable(&self) -> bool;
    /// One message on one channel. `approve_url` is the full fragment link; never logged.
    async fn send_ip_approval(
        &self,
        user_id: &str,
        channel: ChannelKind,
        msg: &ApprovalMessage,
        approve_url: &SecretString,
    ) -> Result<(), NotifyError>;
}

/// The stub [`UserNotifier`]: nothing installed, nobody reachable.
pub struct NoChannel;

#[async_trait::async_trait]
impl UserNotifier for NoChannel {
    fn installed(&self) -> bool {
        false
    }

    async fn reachable(&self, _user_id: &str) -> Vec<ChannelKind> {
        Vec::new()
    }

    async fn any_reachable(&self) -> bool {
        false
    }

    async fn send_ip_approval(
        &self,
        _user_id: &str,
        _channel: ChannelKind,
        _msg: &ApprovalMessage,
        _approve_url: &SecretString,
    ) -> Result<(), NotifyError> {
        Err(NotifyError::Unavailable)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionOutcome {
    Approved { network: String, until: Option<i64> },
    Denied,
    PasskeyRequired,
    Expired,
    Used,
    Invalid,
}

#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error("not available yet")]
    Unavailable,
    #[error("{0}")]
    Internal(String),
}

#[async_trait::async_trait]
pub trait IpApprovalActions: Send + Sync {
    /// Link-only decision from a channel button: scope this IP, 24 h. `token` is the raw token from the button payload.
    async fn decide_from_channel(
        &self,
        token: &SecretString,
        decision: Decision,
        channel: ChannelKind,
    ) -> Result<DecisionOutcome, ApprovalError>;
}

/// The stub [`IpApprovalActions`]: every decision is `Err(Unavailable)`.
pub struct NoApprovals;

#[async_trait::async_trait]
impl IpApprovalActions for NoApprovals {
    async fn decide_from_channel(
        &self,
        _token: &SecretString,
        _decision: Decision,
        _channel: ChannelKind,
    ) -> Result<DecisionOutcome, ApprovalError> {
        Err(ApprovalError::Unavailable)
    }
}
