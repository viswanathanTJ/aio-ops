//! The redaction feed (spec §5.5): the decrypted values of every current
//! `secret`-kind value and every latest system secret, for the known-value
//! matcher. Deleted keys' values stay in it (deleting a key from the Vault
//! revokes nothing, and masking too much is harmless) but rank below live
//! ones when the caps bite. Plain settings are never fed. Values stay in
//! `Zeroizing` buffers and are never logged.

use std::pin::pin;

use aio_ops_db::sqlx::SqliteConnection;
use aio_ops_redact::{MIN_VALUE_LEN, Zeroizing};
use aio_ops_secrets::{LocalSealedStore, SecretError, StubGroup};
use futures_util::TryStreamExt;

use crate::crypto::Key32;
use crate::keyring::Keys;
use crate::repo::{system, values};
use crate::store::open_system;

/// The source name used with `KnownValues::replace_source`.
pub const SOURCE: &str = "vault";
/// At most this many values are fed.
pub const MAX_VALUES: usize = 10_000;
/// At most this many bytes are fed in total.
pub const MAX_BYTES: usize = 1 << 20;
/// The longest value fed (ruling C25). A longer value is never fed, so log
/// redaction masks Vault secrets of [`MIN_VALUE_LEN`]..=8192 bytes only:
/// rebuilding the matcher with one 64 KiB secret took about 160 s in a debug
/// build, and every later rebuild would carry it.
pub const MAX_VALUE_LEN: usize = 8 * 1024;

/// Whether the feed ever takes `plain`: [`MIN_VALUE_LEN`] to
/// [`MAX_VALUE_LEN`] bytes of UTF-8.
pub(crate) fn eligible(plain: &[u8]) -> bool {
    (MIN_VALUE_LEN..=MAX_VALUE_LEN).contains(&plain.len()) && std::str::from_utf8(plain).is_ok()
}

/// Bounded collector, fed newest first: values under [`MIN_VALUE_LEN`] bytes,
/// over [`MAX_VALUE_LEN`] bytes or not UTF-8 are skipped, a value larger than
/// the remaining byte budget is skipped, and collection stops at
/// [`MAX_VALUES`] values or once the byte budget cannot hold another value.
/// The full refresh, `VaultStore::feed_one` and `VaultStore::feed_many` go
/// through it, for
/// project values, system secrets and stub secrets alike.
#[derive(Default)]
pub(crate) struct Collector {
    values: Vec<Zeroizing<String>>,
    bytes: usize,
}

impl Collector {
    pub(crate) fn full(&self) -> bool {
        self.values.len() >= MAX_VALUES || MAX_BYTES - self.bytes < MIN_VALUE_LEN
    }

    pub(crate) fn push(&mut self, plain: &[u8]) {
        if !eligible(plain) {
            return;
        }
        if self.full() || plain.len() > MAX_BYTES - self.bytes {
            return;
        }
        // `from_utf8` on the borrowed buffer: no unzeroized copy on the error path.
        let Ok(s) = std::str::from_utf8(plain) else {
            return;
        };
        self.bytes += s.len();
        self.values.push(Zeroizing::new(s.to_owned()));
    }

    pub(crate) fn into_values(self) -> Vec<Zeroizing<String>> {
        self.values
    }
}

fn db_err(e: aio_ops_db::sqlx::Error) -> SecretError {
    SecretError::Db(e.to_string())
}

/// Opens and pushes one project value unless the collector is already full
/// (a value the caps exclude is never opened).
fn push_value(out: &mut Collector, kek: &Key32, row: &values::FeedRow) {
    if out.full() {
        return;
    }
    match crate::values::open(kek, &row.into()) {
        Ok(plain) => out.push(&plain),
        Err(_) => tracing::warn!(value_id = %row.id, "vault value did not open; not fed"),
    }
}

/// [`push_value`] for a system secret.
fn push_system(out: &mut Collector, skek: &Key32, row: &system::SysRow) {
    if out.full() {
        return;
    }
    match open_system(skek, row) {
        Ok(plain) => out.push(&plain),
        Err(_) => tracing::warn!(
            owner_kind = %row.owner_kind,
            owner_id = %row.owner_id,
            field = %row.field,
            "system secret did not open; not fed"
        ),
    }
}

/// Collects the feed in its order:
/// 1. live keys' values and the latest system secrets, newest `created_at`
///    first (a value before a system secret of the same time);
/// 2. groups the rewrap had to leave in the stub (still credentials);
/// 3. deleted keys' values, newest first.
///
/// Project values stream from the database one row at a time and each is
/// opened straight into the [`Collector`], so neither every sealed row nor
/// any plaintext outside the collector is held. Rows that fail to open are
/// skipped and logged by id.
///
/// Live and deleted keys' values (and the stub groups between them) are
/// read in separate statements, not one snapshot: a write that commits in
/// between can show in one part and not the other. That is harmless here:
/// the next refresh corrects it, a value written meanwhile is fed by its own
/// `feed_one`, and a key deleted in between is fed either way (deleted keys
/// stay in the feed).
pub(crate) async fn collect(
    db: &mut SqliteConnection,
    keys: &Keys,
    stub: &LocalSealedStore,
) -> Result<Vec<Zeroizing<String>>, SecretError> {
    let (kek, skek) = (keys.kek(), keys.skek());
    let mut out = Collector::default();
    // Few rows, newest first like the values they merge into.
    let mut system = system::latest_all(db)
        .await
        .map_err(db_err)?
        .into_iter()
        .peekable();
    {
        let mut live = pin!(values::feed_rows(db, false));
        while !out.full() {
            let Some(row) = live.try_next().await.map_err(db_err)? else {
                break;
            };
            while let Some(s) = system.next_if(|s| s.created_at > row.created_at) {
                push_system(&mut out, &skek, &s);
            }
            push_value(&mut out, &kek, &row);
        }
    }
    for s in system {
        push_system(&mut out, &skek, &s);
    }
    if out.full() {
        return Ok(out.into_values());
    }
    for group in LocalSealedStore::stub_groups(db).await? {
        if out.full() {
            break;
        }
        let Some(r) = StubGroup::to_ref(&group) else {
            continue;
        };
        match stub.stub_versions(db, &r).await {
            Ok(versions) => {
                if let Some(v) = versions.last() {
                    out.push(v.value.expose());
                }
            }
            Err(_) => tracing::warn!(
                owner_kind = r.owner_kind.as_str(),
                owner_id = %r.owner_id,
                field = %r.field,
                "stub secret did not open; not fed"
            ),
        }
    }
    let mut deleted = pin!(values::feed_rows(db, true));
    while !out.full() {
        let Some(row) = deleted.try_next().await.map_err(db_err)? else {
            break;
        };
        push_value(&mut out, &kek, &row);
    }
    Ok(out.into_values())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val(n: usize, tag: usize) -> Vec<u8> {
        let mut v = format!("{tag:08}").into_bytes();
        v.resize(n.max(8), b'x');
        v
    }

    #[test]
    fn count_cap_keeps_the_first_pushed() {
        let mut c = Collector::default();
        for i in 0..=MAX_VALUES {
            c.push(&val(8, i));
        }
        assert!(c.full());
        let out = c.into_values();
        assert_eq!(out.len(), MAX_VALUES);
        assert_eq!(out[0].as_str(), "00000000");
        assert_eq!(
            out[MAX_VALUES - 1].as_str(),
            format!("{:08}", MAX_VALUES - 1)
        );
    }

    #[test]
    fn byte_cap_skips_what_does_not_fit_and_continues() {
        let mut c = Collector::default();
        let fill = MAX_BYTES / MAX_VALUE_LEN;
        // The first leaves 100 bytes short of a full value, so the budget
        // ends with 100 bytes free.
        c.push(&val(MAX_VALUE_LEN - 100, 0));
        for i in 1..fill {
            c.push(&val(MAX_VALUE_LEN, i));
        }
        // A full-size value no longer fits; a small one still does.
        c.push(&val(MAX_VALUE_LEN, fill));
        c.push(&val(8, fill + 1));
        assert!(!c.full());
        let out = c.into_values();
        assert_eq!(out.len(), fill + 1);
        assert_eq!(&out[fill][..8], format!("{:08}", fill + 1));
        assert!(out.iter().map(|v| v.len()).sum::<usize>() <= MAX_BYTES);
    }

    #[test]
    fn exhausted_budget_is_full() {
        let mut c = Collector::default();
        for i in 0..MAX_BYTES / MAX_VALUE_LEN {
            c.push(&val(MAX_VALUE_LEN, i));
        }
        assert!(c.full());
        c.push(&val(8, 999));
        assert_eq!(c.into_values().len(), MAX_BYTES / MAX_VALUE_LEN);
    }

    /// Ruling C25: a value over 8 KiB is skipped and spends no budget; one of
    /// exactly 8 KiB is kept.
    #[test]
    fn values_over_the_length_cap_are_skipped() {
        let mut c = Collector::default();
        c.push(&val(64 * 1024, 0));
        c.push(&val(MAX_VALUE_LEN + 1, 1));
        c.push(&val(MAX_VALUE_LEN, 2));
        c.push(&val(8, 3));
        let out = c.into_values();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].len(), MAX_VALUE_LEN);
        assert_eq!(&out[0][..8], "00000002");
        assert_eq!(out[1].as_str(), "00000003");
    }

    #[test]
    fn short_and_non_utf8_are_skipped() {
        let mut c = Collector::default();
        c.push(b"seven77");
        c.push(&[0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8]);
        c.push(b"eight888");
        let out = c.into_values();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].as_str(), "eight888");
    }
}
