//! Builds audit entries from the request context.

use aio_ops_audit::{ActorKind, AuditEntry, AuditResult};
use aio_ops_auth::User;

use crate::extract::ReqMeta;

/// An audit entry for `action`, attributed to `actor` or to `anonymous`.
pub fn entry(
    action: &str,
    actor: Option<&User>,
    meta: &ReqMeta,
    target: Option<String>,
    summary: serde_json::Value,
    result: AuditResult,
) -> AuditEntry {
    AuditEntry {
        actor_kind: if actor.is_some() {
            ActorKind::User
        } else {
            ActorKind::Anonymous
        },
        actor_id: actor.map(|u| u.id.clone()),
        ip: Some(meta.ip.to_string()),
        user_agent: meta.user_agent.clone(),
        action: action.to_owned(),
        target,
        summary,
        result,
    }
}
