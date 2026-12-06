//! Who caused an action.

use serde::{Deserialize, Serialize};

use crate::ActorKind;

/// Who caused an action, mapped 1:1 onto the audit row's actor_kind / actor_id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub kind: ActorKind,
    pub id: Option<String>,
}

impl Actor {
    /// A signed-in user, by user id.
    pub fn user(id: impl Into<String>) -> Self {
        Self {
            kind: ActorKind::User,
            id: Some(id.into()),
        }
    }

    /// The local CLI, by Unix user name.
    pub fn cli(unix_user: impl Into<String>) -> Self {
        Self {
            kind: ActorKind::Cli,
            id: Some(unix_user.into()),
        }
    }

    /// A server component acting on its own (a scheduler, a worker).
    #[must_use]
    pub fn system(component: &'static str) -> Self {
        Self {
            kind: ActorKind::System,
            id: Some(component.to_owned()),
        }
    }

    /// A machine token (deploy or CLI token), recorded as `token:<id>`.
    pub fn token(token_id: impl Into<String>) -> Self {
        Self {
            kind: ActorKind::System,
            id: Some(format!("token:{}", token_id.into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructors_map_onto_audit_columns() {
        let a = Actor::system("backup");
        assert_eq!(
            (a.kind, a.id.as_deref()),
            (ActorKind::System, Some("backup"))
        );
        let a = Actor::token("x");
        assert_eq!(
            (a.kind, a.id.as_deref()),
            (ActorKind::System, Some("token:x"))
        );
        let a = Actor::user("01HUSER");
        assert_eq!(
            (a.kind, a.id.as_deref()),
            (ActorKind::User, Some("01HUSER"))
        );
        let a = Actor::cli("root");
        assert_eq!((a.kind, a.id.as_deref()), (ActorKind::Cli, Some("root")));
    }
}
