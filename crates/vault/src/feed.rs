//! The redaction feed (spec §5.5): the decrypted values of every current
//! `secret`-kind value and every latest system secret, for the known-value
//! matcher. Plain settings are never fed. Values stay in `Zeroizing` buffers
//! and are never logged.

use aio_ops_db::sqlx::SqliteConnection;
use aio_ops_redact::{MIN_VALUE_LEN, Zeroizing};
use aio_ops_secrets::{LocalSealedStore, SecretError, StubGroup};

use crate::aad;
use crate::crypto::{Envelope, Key32, envelope_open};
use crate::keyring::Keys;
use crate::repo::{system, values};

/// The source name used with `KnownValues::replace_source`.
pub const SOURCE: &str = "vault";
/// At most this many values are fed.
pub const MAX_VALUES: usize = 10_000;
/// At most this many bytes are fed in total.
pub const MAX_BYTES: usize = 1 << 20;

/// Bounded collector: newest first, values under [`MIN_VALUE_LEN`] bytes or
/// not UTF-8 skipped, stops at [`MAX_VALUES`] / [`MAX_BYTES`].
#[derive(Default)]
struct Collector {
    values: Vec<Zeroizing<String>>,
    bytes: usize,
    full: bool,
}

impl Collector {
    fn push(&mut self, plain: &[u8]) {
        if self.full || plain.len() < MIN_VALUE_LEN {
            return;
        }
        // `from_utf8` on the borrowed buffer: no unzeroized copy on the error path.
        let Ok(s) = std::str::from_utf8(plain) else {
            return;
        };
        if self.values.len() >= MAX_VALUES || self.bytes + s.len() > MAX_BYTES {
            self.full = true;
            return;
        }
        self.bytes += s.len();
        self.values.push(Zeroizing::new(s.to_owned()));
    }
}

enum Candidate {
    Value(values::ValueRow),
    System(system::SysRow),
    Stub(aio_ops_secrets::SystemSecretRef),
}

fn open_value(kek: &Key32, row: &values::ValueRow) -> Option<Zeroizing<Vec<u8>>> {
    let dek_aad = aad::dek(&row.id, &row.mk_id).ok()?;
    let value_aad = aad::value(&row.key_id, row.env_id.as_deref(), row.version).ok()?;
    let env = Envelope {
        ciphertext: row.ciphertext.clone(),
        wrapped_dek: row.wrapped_dek.clone(),
    };
    envelope_open(kek, &dek_aad, &value_aad, &env).ok()
}

/// Opens a `vault_system_secrets` row under the SKEK.
pub(crate) fn open_system(
    skek: &Key32,
    row: &system::SysRow,
) -> Result<Zeroizing<Vec<u8>>, SecretError> {
    let version = u32::try_from(row.version).map_err(|_| SecretError::Crypto)?;
    let dek_aad = aad::dek(&row.id, &row.sk_id).map_err(|_| SecretError::Crypto)?;
    let value_aad = aad::sys(&row.owner_kind, &row.owner_id, &row.field, version)
        .map_err(|_| SecretError::Crypto)?;
    let env = Envelope {
        ciphertext: row.ciphertext.clone(),
        wrapped_dek: row.wrapped_dek.clone(),
    };
    envelope_open(skek, &dek_aad, &value_aad, &env).map_err(|_| SecretError::Crypto)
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
    let mut candidates: Vec<(i64, Candidate)> = Vec::new();
    for row in values::current_secrets(db).await.map_err(db_err)? {
        candidates.push((row.created_at, Candidate::Value(row)));
    }
    for row in system::latest_all(db).await.map_err(db_err)? {
        candidates.push((row.created_at, Candidate::System(row)));
    }
    // Groups the rewrap had to leave in the stub are still credentials.
    for group in LocalSealedStore::stub_groups(db).await? {
        if let Some(r) = StubGroup::to_ref(&group) {
            candidates.push((i64::MIN, Candidate::Stub(r)));
        }
    }
    // Newest first; the stable sort keeps the queries' own order on ties.
    candidates.sort_by_key(|c| std::cmp::Reverse(c.0));

    let (kek, skek) = (keys.kek(), keys.skek());
    let mut out = Collector::default();
    for (_, c) in candidates {
        if out.full {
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
    Ok(out.values)
}
