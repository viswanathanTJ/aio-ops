//! The IP allowlist: parsing, storage and the one containment check.

use std::net::IpAddr;

use aio_ops_db::sqlx::{self, SqliteConnection};
use ipnet::{IpNet, Ipv4Net};
use ulid::Ulid;

use crate::AuthError;
use crate::settings::{self, AllowlistScope};

const ENTRY_RULE: &str = "Enter an IP address or CIDR range, like 203.0.113.7 or 203.0.113.0/24.";

/// One allowlist row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    /// The canonical range, e.g. `203.0.113.0/24`.
    pub cidr: String,
    pub note: Option<String>,
    pub created_by: String,
    pub created_at: i64,
}

/// The longest note an entry can carry, in characters.
pub const NOTE_MAX: usize = 200;

/// Trims a note; a blank one is no note. Over [`NOTE_MAX`] characters is a
/// `Validation`. Every way of adding an entry (API, CLI) goes through this.
pub fn clean_note(note: Option<&str>) -> Result<Option<&str>, AuthError> {
    let note = note.map(str::trim).filter(|n| !n.is_empty());
    if note.is_some_and(|n| n.chars().count() > NOTE_MAX) {
        return Err(AuthError::Validation(format!(
            "A note can be at most {NOTE_MAX} characters."
        )));
    }
    Ok(note)
}

fn invalid() -> AuthError {
    AuthError::Validation(ENTRY_RULE.to_owned())
}

/// An IPv4-mapped IPv6 range of at least `/96` as the IPv4 range it names.
fn canonical_net(net: IpNet) -> IpNet {
    if let IpNet::V6(v6) = net
        && let IpAddr::V4(v4) = v6.addr().to_canonical()
        && v6.prefix_len() >= 96
        && let Ok(v4net) = Ipv4Net::new(v4, v6.prefix_len() - 96)
    {
        return IpNet::V4(v4net);
    }
    net
}

/// A bare address becomes a `/32` or `/128`; addresses are canonicalised
/// (IPv4-mapped IPv6 becomes IPv4) and host bits are cleared.
pub fn parse_entry(s: &str) -> Result<IpNet, AuthError> {
    let s = s.trim();
    let net = if let Ok(net) = s.parse::<IpNet>() {
        canonical_net(net)
    } else {
        let ip = s.parse::<IpAddr>().map_err(|_| invalid())?.to_canonical();
        IpNet::from(ip)
    };
    Ok(net.trunc())
}

struct Row {
    id: String,
    cidr: String,
    note: Option<String>,
    created_by: String,
    created_at: i64,
}

impl From<Row> for Entry {
    fn from(r: Row) -> Self {
        Self {
            id: r.id,
            cidr: r.cidr,
            note: r.note,
            created_by: r.created_by,
            created_at: r.created_at,
        }
    }
}

/// Adds a range. The same range twice is a `Conflict`.
pub async fn add(
    db: &mut SqliteConnection,
    net: IpNet,
    note: Option<&str>,
    created_by: &str,
    now: i64,
) -> Result<Entry, AuthError> {
    let id = Ulid::generate().to_string();
    let cidr = net.trunc().to_string();
    sqlx::query!(
        "INSERT INTO allowlist (id, cidr, note, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
        id,
        cidr,
        note,
        created_by,
        now
    )
    .execute(db)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(d) if d.is_unique_violation() => {
            AuthError::Conflict("That range is already on the list.".to_owned())
        }
        _ => AuthError::Db(e),
    })?;
    Ok(Entry {
        id,
        cidr,
        note: note.map(str::to_owned),
        created_by: created_by.to_owned(),
        created_at: now,
    })
}

pub async fn list(db: &mut SqliteConnection) -> Result<Vec<Entry>, AuthError> {
    Ok(sqlx::query_as!(
        Row,
        r#"SELECT id AS "id!", cidr, note, created_by, created_at
           FROM allowlist ORDER BY created_at, id"#
    )
    .fetch_all(db)
    .await?
    .into_iter()
    .map(Entry::from)
    .collect())
}

/// The scope and the list, read together so a request sees one consistent state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub scope: AllowlistScope,
    pub entries: Vec<Entry>,
}

/// Reads the scope and every entry in one statement. A list with no entries
/// still yields one row (all entry columns NULL), so the scope always arrives.
pub async fn snapshot(db: &mut SqliteConnection) -> Result<Snapshot, AuthError> {
    let scope_key = settings::SCOPE_KEY;
    let rows = sqlx::query!(
        r#"SELECT (SELECT value FROM settings WHERE key = ?) AS "scope?: String",
                  a.id AS "id?", a.cidr AS "cidr?", a.note AS "note?",
                  a.created_by AS "created_by?", a.created_at AS "created_at?"
           FROM (SELECT 1) LEFT JOIN allowlist a
           ORDER BY a.created_at, a.id"#,
        scope_key
    )
    .fetch_all(db)
    .await?;
    let scope = settings::decode_scope(rows.first().and_then(|r| r.scope.as_deref()))?;
    let entries = rows
        .into_iter()
        .filter_map(|r| {
            Some(Entry {
                id: r.id?,
                cidr: r.cidr?,
                note: r.note,
                created_by: r.created_by?,
                created_at: r.created_at?,
            })
        })
        .collect();
    Ok(Snapshot { scope, entries })
}

/// Whether `ip` may make a request. An empty list lets everyone in. With the
/// whole-panel scope the list guards every request; with `SensitiveOnly` it
/// guards only `sensitive` ones. The one check behind both the middleware and
/// the sensitive-action gate.
#[must_use]
pub fn permits(snap: &Snapshot, ip: IpAddr, sensitive: bool) -> bool {
    match snap.scope {
        AllowlistScope::Panel => allows(&snap.entries, ip),
        AllowlistScope::SensitiveOnly => !sensitive || allows(&snap.entries, ip),
    }
}

/// Removes one entry by id; `false` if there was none.
pub async fn remove(db: &mut SqliteConnection, id: &str) -> Result<bool, AuthError> {
    let done = sqlx::query!("DELETE FROM allowlist WHERE id = ?", id)
        .execute(db)
        .await?;
    Ok(done.rows_affected() > 0)
}

/// Removes one entry by range; `false` if there was none.
pub async fn remove_cidr(db: &mut SqliteConnection, net: IpNet) -> Result<bool, AuthError> {
    let cidr = net.trunc().to_string();
    let done = sqlx::query!("DELETE FROM allowlist WHERE cidr = ?", cidr)
        .execute(db)
        .await?;
    Ok(done.rows_affected() > 0)
}

/// Removes every entry added by `created_by` (setup re-posts replace their own).
pub async fn remove_created_by(
    db: &mut SqliteConnection,
    created_by: &str,
) -> Result<u64, AuthError> {
    let done = sqlx::query!("DELETE FROM allowlist WHERE created_by = ?", created_by)
        .execute(db)
        .await?;
    Ok(done.rows_affected())
}

/// An empty list lets everyone in; otherwise `ip` (canonicalised) must be in a range.
#[must_use]
pub fn allows(entries: &[Entry], ip: IpAddr) -> bool {
    if entries.is_empty() {
        return true;
    }
    let ip = ip.to_canonical();
    entries
        .iter()
        .filter_map(|e| e.cidr.parse::<IpNet>().ok())
        .any(|net| net.contains(&ip))
}

/// Whether `ip` would be shut out by `entries_after`. The single self-block
/// check: every route that edits the list asks this before it commits.
#[must_use]
pub fn would_block(entries_after: &[Entry], ip: IpAddr) -> bool {
    !allows(entries_after, ip)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;

    fn entry(cidr: &str) -> Entry {
        Entry {
            id: "id".to_owned(),
            cidr: cidr.to_owned(),
            note: None,
            created_by: "t".to_owned(),
            created_at: 0,
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parse_entry_accepts_ips_and_ranges() {
        for (input, want) in [
            ("203.0.113.7", "203.0.113.7/32"),
            ("2001:db8::1", "2001:db8::1/128"),
            ("203.0.113.9/24", "203.0.113.0/24"),
            ("::ffff:203.0.113.7", "203.0.113.7/32"),
            ("  203.0.113.7  ", "203.0.113.7/32"),
            ("::ffff:203.0.113.0/120", "203.0.113.0/24"),
            ("2001:db8::ff/64", "2001:db8::/64"),
        ] {
            assert_eq!(parse_entry(input).unwrap().to_string(), want, "{input}");
        }
    }

    #[test]
    fn parse_entry_rejects_junk_with_the_fixed_copy() {
        for bad in ["nope", "", "203.0.113.7/33", "1.2.3", "203.0.113.0/-1"] {
            match parse_entry(bad) {
                Err(crate::AuthError::Validation(m)) => assert_eq!(
                    m,
                    "Enter an IP address or CIDR range, like 203.0.113.7 or 203.0.113.0/24."
                ),
                other => panic!("{bad}: {other:?}"),
            }
        }
    }

    #[test]
    fn clean_note_trims_blanks_and_caps() {
        assert_eq!(clean_note(None).unwrap(), None);
        assert_eq!(clean_note(Some("  \t ")).unwrap(), None);
        assert_eq!(clean_note(Some("  hi ")).unwrap(), Some("hi"));
        let ok = "é".repeat(NOTE_MAX);
        assert_eq!(clean_note(Some(&ok)).unwrap(), Some(ok.as_str()));
        let long = "é".repeat(NOTE_MAX + 1);
        assert!(matches!(
            clean_note(Some(&long)),
            Err(crate::AuthError::Validation(m)) if m.contains("200")
        ));
    }

    #[test]
    fn empty_list_allows_everyone() {
        assert!(allows(&[], ip("198.51.100.1")));
        assert!(!would_block(&[], ip("198.51.100.1")));
    }

    #[test]
    fn allows_checks_containment_on_canonical_addresses() {
        let list = [entry("203.0.113.0/24"), entry("2001:db8::/32")];
        assert!(allows(&list, ip("203.0.113.200")));
        assert!(allows(&list, ip("::ffff:203.0.113.200")));
        assert!(allows(&list, ip("2001:db8::5")));
        assert!(!allows(&list, ip("198.51.100.1")));
        assert!(!allows(&list, ip("2001:db9::1")));
    }

    #[test]
    fn would_block_is_the_negation() {
        let list = [entry("203.0.113.0/24")];
        assert!(!would_block(&list, ip("203.0.113.5")));
        assert!(would_block(&list, ip("198.51.100.1")));
    }
}
