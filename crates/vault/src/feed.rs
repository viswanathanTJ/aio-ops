//! The redaction feed (spec §5.5): the decrypted values of every current
//! `secret`-kind value and every latest system secret, for the known-value
//! matcher. Deleted keys' values stay in it (deleting a key from the Vault
//! revokes nothing, and masking too much is harmless) but rank below live
//! ones when the caps bite. Plain settings are never fed. Values stay in
//! `Zeroizing` buffers and are never logged.

use aio_ops_db::sqlx::SqliteConnection;
use aio_ops_redact::{MIN_VALUE_LEN, Zeroizing};
use aio_ops_secrets::{LocalSealedStore, SecretError, StubGroup};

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

/// Bounded collector, fed newest first: values under [`MIN_VALUE_LEN`] bytes,
/// over [`MAX_VALUE_LEN`] bytes or not UTF-8 are skipped, a value larger than
/// the remaining byte budget is skipped, and collection stops at
/// [`MAX_VALUES`] values or once the byte budget cannot hold another value.
/// Both the full refresh and `VaultStore::feed_one` go through it, for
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
        if self.full()
            || plain.len() < MIN_VALUE_LEN
            || plain.len() > MAX_VALUE_LEN
            || plain.len() > MAX_BYTES - self.bytes
        {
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

/// Feed order: live before deleted, then newest `created_at` first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Tier {
    Live,
    Deleted,
}

/// Sorts `((tier, created_at), item)` pairs: live first, each newest first;
/// ties keep their order.
fn feed_order<T>(items: &mut [((Tier, i64), T)]) {
    items.sort_by_key(|c| (c.0.0, std::cmp::Reverse(c.0.1)));
}

enum Candidate {
    Value(values::ValueRow),
    System(system::SysRow),
    Stub(aio_ops_secrets::SystemSecretRef),
}

fn open_value(kek: &Key32, row: &values::ValueRow) -> Option<Zeroizing<Vec<u8>>> {
    crate::values::open(kek, &row.into()).ok()
}

fn db_err(e: aio_ops_db::sqlx::Error) -> SecretError {
    SecretError::Db(e.to_string())
}

/// Collects the feed. Rows that fail to open are skipped and logged by id.
pub(crate) async fn collect(
    db: &mut SqliteConnection,
    keys: &Keys,
    stub: &LocalSealedStore,
) -> Result<Vec<Zeroizing<String>>, SecretError> {
    let mut candidates: Vec<((Tier, i64), Candidate)> = Vec::new();
    for s in values::current_secrets(db).await.map_err(db_err)? {
        let tier = if s.key_deleted {
            Tier::Deleted
        } else {
            Tier::Live
        };
        candidates.push(((tier, s.value.created_at), Candidate::Value(s.value)));
    }
    for row in system::latest_all(db).await.map_err(db_err)? {
        candidates.push(((Tier::Live, row.created_at), Candidate::System(row)));
    }
    // Groups the rewrap had to leave in the stub are still credentials.
    for group in LocalSealedStore::stub_groups(db).await? {
        if let Some(r) = StubGroup::to_ref(&group) {
            candidates.push(((Tier::Live, i64::MIN), Candidate::Stub(r)));
        }
    }
    feed_order(&mut candidates);

    let (kek, skek) = (keys.kek(), keys.skek());
    let mut out = Collector::default();
    for (_, c) in candidates {
        if out.full() {
            break;
        }
        match c {
            Candidate::Value(row) => match open_value(&kek, &row) {
                Some(plain) => out.push(&plain),
                None => tracing::warn!(value_id = %row.id, "vault value did not open; not fed"),
            },
            Candidate::System(row) => match open_system(&skek, &row) {
                Ok(plain) => out.push(&plain),
                Err(_) => tracing::warn!(
                    owner_kind = %row.owner_kind,
                    owner_id = %row.owner_id,
                    field = %row.field,
                    "system secret did not open; not fed"
                ),
            },
            Candidate::Stub(r) => match stub.stub_versions(db, &r).await {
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
            },
        }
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

    #[test]
    fn feed_order_is_newest_first_stably() {
        let live = |t| (Tier::Live, t);
        let mut items = vec![
            (live(5), 'a'),
            (live(i64::MIN), 's'),
            (live(9), 'b'),
            (live(5), 'c'),
            (live(7), 'd'),
        ];
        feed_order(&mut items);
        let order: String = items.iter().map(|i| i.1).collect();
        assert_eq!(order, "bdacs");
    }

    #[test]
    fn deleted_keys_rank_below_every_live_value() {
        let mut items = vec![
            ((Tier::Deleted, 100), 'x'),
            ((Tier::Live, 5), 'a'),
            ((Tier::Live, i64::MIN), 's'),
            ((Tier::Deleted, 50), 'y'),
            ((Tier::Live, 9), 'b'),
        ];
        feed_order(&mut items);
        let order: String = items.iter().map(|i| i.1).collect();
        assert_eq!(order, "basxy");
    }
}
