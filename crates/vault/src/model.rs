// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The Vault's domain model (spec §7.1): project kinds, the project policy and
//! the slug rules shared by the API and the CLI.

use serde::{Deserialize, Serialize};

/// The environment every project has and that can never be removed.
pub const DEVELOPMENT: &str = "development";

/// A new row id (a ULID), for the Vault tables.
#[must_use]
pub fn new_id() -> String {
    ulid::Ulid::generate().to_string()
}

/// What a project holds keys for (`vault_projects.kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectKind {
    /// An app on this server (linked to an M2 app when M2 exists).
    ServerApp,
    /// An app elsewhere: an Android app, a Vercel site, a PC backend.
    External,
}

impl ProjectKind {
    /// The database and API spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ServerApp => "server_app",
            Self::External => "external",
        }
    }

    /// Parses the database spelling.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "server_app" => Some(Self::ServerApp),
            "external" => Some(Self::External),
            _ => None,
        }
    }
}

/// A project's policy (`vault_projects.policy`, JSON).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    /// Environments an Operator may write (with a secrets step-up).
    pub operator_write_envs: Vec<String>,
    /// The remote CLI needs sudo as well for `prod` (M3c).
    pub cli_prod_requires_sudo: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            operator_write_envs: vec![DEVELOPMENT.to_owned()],
            cli_prod_requires_sudo: true,
        }
    }
}

impl Policy {
    /// Parses the stored JSON.
    ///
    /// # Errors
    /// When the JSON is malformed.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }

    /// The stored JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        // A struct of a Vec<String> and a bool always serialises.
        serde_json::to_string(self).unwrap_or_else(|_| "{}".to_owned())
    }

    /// The names of the fields that differ between `self` and `other`, in
    /// declaration order.
    #[must_use]
    pub fn changed_fields(&self, other: &Self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.operator_write_envs != other.operator_write_envs {
            out.push("operator_write_envs");
        }
        if self.cli_prod_requires_sudo != other.cli_prod_requires_sudo {
            out.push("cli_prod_requires_sudo");
        }
        out
    }
}

/// A project slug: `^[a-z0-9][a-z0-9-]{0,62}$` (checked on bytes, so no
/// trailing newline slips through as a regex `$` would let it).
#[must_use]
pub fn valid_slug(s: &str) -> bool {
    let b = s.as_bytes();
    let Some((first, rest)) = b.split_first() else {
        return false;
    };
    b.len() <= 63
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && rest
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// An environment slug: the same pattern as [`valid_slug`].
#[must_use]
pub fn valid_env_slug(s: &str) -> bool {
    valid_slug(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_rules() {
        for ok in ["shop", "a", "0", "my-app-2", "x-", &"a".repeat(63)] {
            assert!(valid_slug(ok), "{ok:?}");
            assert!(valid_env_slug(ok), "{ok:?}");
        }
        for bad in [
            "",
            "Shop",
            "-x",
            "shop\n",
            "sh op",
            "shop_1",
            "café",
            &"a".repeat(64),
        ] {
            assert!(!valid_slug(bad), "{bad:?}");
            assert!(!valid_env_slug(bad), "{bad:?}");
        }
    }

    #[test]
    fn policy_default_and_json() {
        let p = Policy::default();
        assert_eq!(p.operator_write_envs, vec!["development".to_owned()]);
        assert!(p.cli_prod_requires_sudo);
        assert_eq!(Policy::from_json(&p.to_json()).unwrap(), p);
        // Missing fields take the defaults.
        assert_eq!(Policy::from_json("{}").unwrap(), p);
    }

    #[test]
    fn policy_changed_fields() {
        let a = Policy::default();
        assert!(a.changed_fields(&a.clone()).is_empty());
        let b = Policy {
            operator_write_envs: vec!["development".into(), "pre".into()],
            cli_prod_requires_sudo: false,
        };
        assert_eq!(
            a.changed_fields(&b),
            vec!["operator_write_envs", "cli_prod_requires_sudo"]
        );
    }

    #[test]
    fn kind_round_trip() {
        for k in [ProjectKind::ServerApp, ProjectKind::External] {
            assert_eq!(ProjectKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(ProjectKind::parse("android"), None);
    }
}
