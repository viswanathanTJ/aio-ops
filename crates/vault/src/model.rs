// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The Vault's domain model (spec §7.1–§7.3): project kinds, the project
//! policy, key kinds and exposure, target kinds, and the slug, key-name and
//! note rules shared by the API and the CLI.

use std::borrow::Cow;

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
        serde_json::to_string(self).expect("a Vec<String> and a bool always serialise")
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

/// A key's kind (`vault_keys.kind`, spec §7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    /// A credential: never shown, revealed only when revealable.
    Secret,
    /// A setting, URL or flag: shown to Owners and Operators.
    Plain,
}

impl KeyKind {
    /// The database and API spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Plain => "plain",
        }
    }

    /// Parses the database spelling.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "secret" => Some(Self::Secret),
            "plain" => Some(Self::Plain),
            _ => None,
        }
    }
}

/// Where a key's value may go (`vault_keys.exposure`, spec §7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exposure {
    /// Any target, client builds included.
    Public,
    /// Never an Android or web target.
    ServerOnly,
}

impl Exposure {
    /// The database and API spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::ServerOnly => "server_only",
        }
    }

    /// Parses the database spelling.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "public" => Some(Self::Public),
            "server_only" => Some(Self::ServerOnly),
            _ => None,
        }
    }
}

/// How a value version was written (`vault_values.source`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// The web UI or the HTTP API.
    Ui,
    /// The remote CLI (M3c).
    Cli,
    /// A `.env` import.
    Import,
    /// A copy of an older version (`restored_from_version` is set).
    Restore,
    /// The rotate wizard (M3e).
    Rotate,
    /// A value pulled from a connector (M3d).
    ConnectorImport,
}

impl Source {
    /// The database and API spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ui => "ui",
            Self::Cli => "cli",
            Self::Import => "import",
            Self::Restore => "restore",
            Self::Rotate => "rotate",
            Self::ConnectorImport => "connector_import",
        }
    }
}

/// Where values are delivered (`vault_targets.kind`, spec §7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// One environment of an app on this server.
    ServerEnv,
    /// A developer machine or PC backend (`env pull`/`run`).
    Machine,
    /// An Android client build.
    Android,
    /// A web client build.
    Web,
}

impl TargetKind {
    /// The database and API spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ServerEnv => "server_env",
            Self::Machine => "machine",
            Self::Android => "android",
            Self::Web => "web",
        }
    }

    /// Parses the database spelling.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "server_env" => Some(Self::ServerEnv),
            "machine" => Some(Self::Machine),
            "android" => Some(Self::Android),
            "web" => Some(Self::Web),
            _ => None,
        }
    }

    /// A client build: anything in it can be read by anyone who has it.
    #[must_use]
    pub fn is_client(self) -> bool {
        matches!(self, Self::Android | Self::Web)
    }
}

/// Spec §7.2: `exposure ≠ server_only ∨ target ∉ {android, web}`.
#[must_use]
pub fn allowed(e: Exposure, t: TargetKind) -> bool {
    e != Exposure::ServerOnly || !t.is_client()
}

/// A key name: `^[A-Za-z][A-Za-z0-9_]{0,127}$` (checked on bytes, so no
/// trailing newline slips through).
#[must_use]
pub fn valid_key_name(s: &str) -> bool {
    let b = s.as_bytes();
    let Some((first, rest)) = b.split_first() else {
        return false;
    };
    b.len() <= 128
        && first.is_ascii_alphabetic()
        && rest.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// A character no key note may hold (T9): a control character, a line or
/// paragraph separator (U+2028, U+2029), or a bidi control (every
/// Bidi_Control character: U+061C, U+200E, U+200F, U+202A–U+202E,
/// U+2066–U+2069) that could make a note display other than it reads. Key
/// names are ASCII-only ([`valid_key_name`]), so they never hold one.
#[must_use]
pub fn unsafe_text_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// The longest key note, in characters (SQLite `length()`).
pub const NOTE_MAX: usize = 200;

/// A key note is at most [`NOTE_MAX`] characters and holds nothing the
/// redaction patterns recognise (a note never holds a value). Anything but an
/// untouched, borrowed input counts as a match, so the redactor's fail-closed
/// marker refuses the note too.
#[must_use]
pub fn note_ok(note: &str) -> bool {
    note.chars().count() <= NOTE_MAX
        && match aio_ops_redact::redact(note) {
            Cow::Borrowed(b) => std::ptr::eq(b, note),
            Cow::Owned(_) => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// T9: line/paragraph separators and bidi controls are refused like
    /// control characters, in notes; key names never hold them.
    #[test]
    fn unsafe_text_chars() {
        for c in [
            '\n', '\t', '\u{7f}', '\u{061C}', '\u{200E}', '\u{200F}', '\u{2028}', '\u{2029}',
            '\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}',
        ] {
            assert!(unsafe_text_char(c), "{c:?}");
            assert!(!valid_key_name(&format!("API{c}KEY")), "{c:?}");
        }
        for c in [
            'a', ' ', 'é', '\u{2027}', '\u{202F}', '\u{2065}', '\u{206A}',
        ] {
            assert!(!unsafe_text_char(c), "{c:?}");
        }
    }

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
    fn exposure_table() {
        use Exposure::{Public, ServerOnly};
        use TargetKind::{Android, Machine, ServerEnv, Web};
        for (e, t, ok) in [
            (Public, ServerEnv, true),
            (Public, Machine, true),
            (Public, Android, true),
            (Public, Web, true),
            (ServerOnly, ServerEnv, true),
            (ServerOnly, Machine, true),
            (ServerOnly, Android, false),
            (ServerOnly, Web, false),
        ] {
            assert_eq!(allowed(e, t), ok, "{e:?} -> {t:?}");
        }
    }

    #[test]
    fn key_name_rules() {
        let longest = format!("A{}", "b".repeat(127));
        for ok in ["PAYMENT_KEY", "a", "Z9", "db_url_2", longest.as_str()] {
            assert!(valid_key_name(ok), "{ok:?}");
        }
        let too_long = format!("A{}", "b".repeat(128));
        for bad in [
            "",
            "_KEY",
            "9KEY",
            "PAYMENT-KEY",
            "PAYMENT KEY",
            "KEY\n",
            "KÉY",
            too_long.as_str(),
        ] {
            assert!(!valid_key_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn note_rules() {
        assert!(note_ok("Used by the checkout page."));
        assert!(note_ok(&"é".repeat(NOTE_MAX)));
        assert!(!note_ok(&"a".repeat(NOTE_MAX + 1)));
        // A token-looking note is refused (built at run time).
        let token = format!("ghp_{}", "A1b2C3d4E5".repeat(4));
        assert!(!note_ok(&format!("old value {token}")));
    }

    #[test]
    fn key_enums_round_trip() {
        for k in [KeyKind::Secret, KeyKind::Plain] {
            assert_eq!(KeyKind::parse(k.as_str()), Some(k));
        }
        for x in [Exposure::Public, Exposure::ServerOnly] {
            assert_eq!(Exposure::parse(x.as_str()), Some(x));
        }
        for t in [
            TargetKind::ServerEnv,
            TargetKind::Machine,
            TargetKind::Android,
            TargetKind::Web,
        ] {
            assert_eq!(TargetKind::parse(t.as_str()), Some(t));
        }
        assert_eq!(KeyKind::parse("secrets"), None);
        assert_eq!(Exposure::parse("private"), None);
        assert_eq!(TargetKind::parse("ios"), None);
    }

    #[test]
    fn kind_round_trip() {
        for k in [ProjectKind::ServerApp, ProjectKind::External] {
            assert_eq!(ProjectKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(ProjectKind::parse("android"), None);
    }
}
