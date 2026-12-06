//! Builds audit entries from the request context.

use aio_ops_audit::{ActorKind, AuditEntry, AuditResult};
use aio_ops_auth::{User, sessions};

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
        user_agent: meta.user_agent.as_deref().map(sessions::cap_user_agent),
        action: action.to_owned(),
        target,
        summary,
        result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_agent_is_capped_at_256_characters_on_a_char_boundary() {
        let meta = ReqMeta {
            ip: "192.0.2.1".parse().unwrap(),
            user_agent: Some("é".repeat(1000)),
        };
        let e = entry(
            "x.y",
            None,
            &meta,
            None,
            serde_json::json!({}),
            AuditResult::Ok,
        );
        assert_eq!(e.user_agent.unwrap().chars().count(), 256);
        let short = ReqMeta {
            user_agent: Some("curl/8".to_owned()),
            ..meta
        };
        let e = entry(
            "x.y",
            None,
            &short,
            None,
            serde_json::json!({}),
            AuditResult::Ok,
        );
        assert_eq!(e.user_agent.as_deref(), Some("curl/8"));
    }
}
