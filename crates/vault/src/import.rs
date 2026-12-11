// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `.env` import planning (spec §7.5): classification, prefix mapping, the
//! add / change / same plan, pending previews, the sealed original and the
//! 90-day purge.
//!
//! Nothing here holds a value outside a `Zeroizing` buffer, and no plan,
//! error or `Debug` output carries one: a plan names keys, environments and
//! line numbers only. "Same" is decided by the keyed fingerprint, compared in
//! constant time.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use aio_ops_audit::{Actor, Audit, AuditEntry, AuditResult};
use aio_ops_db::sqlx::{self, SqlitePool};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub use aio_ops_proto::vault::dotenv;

use crate::aad;
use crate::crypto::{CryptoError, Key32, open, pad, seal, unpad};
use crate::model::{Exposure, KeyKind, valid_key_name};
use crate::repo::imports as repo;

/// The largest pasted or uploaded file, in bytes (spec §7.5).
pub const TEXT_MAX: usize = 256 * 1024;
/// The largest single value, in bytes (the values API's limit).
pub const VALUE_MAX: usize = 64 * 1024;
/// How long a preview waits for its apply, in seconds.
pub const PENDING_TTL_S: i64 = 600;
/// How long the sealed original is kept, in days.
pub const KEEP_DAYS: i64 = 90;
/// The most prefix mappings one import may give.
pub const PREFIX_MAX: usize = 32;

/// Build-time names whose values end up in a client bundle.
pub const PUBLIC_PREFIXES: [&str; 3] = ["NEXT_PUBLIC_", "VITE_", "EXPO_PUBLIC_"];

/// Name fragments that make a key a secret (spec §7.5, matched without case):
/// `(SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE|KEY$|_KEY_|CREDENTIAL|DSN|DATABASE_URL|SMTP_PASS)`.
const SECRET_PARTS: [&str; 9] = [
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "TOKEN",
    "PRIVATE",
    "_KEY_",
    "CREDENTIAL",
    "DSN",
    "DATABASE_URL",
];

/// Whether the redaction patterns recognise anything in `value`.
fn looks_secret(value: &str) -> bool {
    match aio_ops_redact::redact(value) {
        Cow::Borrowed(b) => !std::ptr::eq(b, value),
        Cow::Owned(_) => true,
    }
}

/// Spec §7.5: `secret` when the name matches the secret pattern or the value
/// matches a redaction pattern, else `plain`. A secret is `server_only`; a
/// plain name with a public build-time prefix is `public`; anything else is
/// `server_only` (fail closed).
#[must_use]
pub fn classify(name: &str, value: &str) -> (KeyKind, Exposure) {
    let upper = name.to_ascii_uppercase();
    let secret_name = upper.ends_with("KEY")
        || upper.contains("SMTP_PASS")
        || SECRET_PARTS.iter().any(|p| upper.contains(p));
    if secret_name || looks_secret(value) {
        return (KeyKind::Secret, Exposure::ServerOnly);
    }
    if PUBLIC_PREFIXES.iter().any(|p| name.starts_with(p)) {
        (KeyKind::Plain, Exposure::Public)
    } else {
        (KeyKind::Plain, Exposure::ServerOnly)
    }
}

/// Prefix → environment slug (`PRE_` → `pre`). A line whose name starts with
/// a prefix becomes an override of the rest of the name in that environment;
/// the longest matching prefix wins.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrefixMap(pub Vec<(String, String)>);

impl PrefixMap {
    /// `(key, Some(env))` for a mapped name, `(name, None)` (the shared
    /// layer) otherwise.
    #[must_use]
    pub fn route<'a>(&'a self, name: &'a str) -> (&'a str, Option<&'a str>) {
        self.0
            .iter()
            .filter(|(p, _)| !p.is_empty() && name.starts_with(p.as_str()))
            .max_by_key(|(p, _)| p.len())
            .map_or((name, None), |(p, env)| {
                (&name[p.len()..], Some(env.as_str()))
            })
    }

    /// The environments the map names, sorted, each once.
    #[must_use]
    pub fn envs(&self) -> Vec<String> {
        let mut out: Vec<String> = self.0.iter().map(|(_, e)| e.clone()).collect();
        out.sort();
        out.dedup();
        out
    }
}

/// What applying an item does to its layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// The layer has no value yet (or the key is new).
    Add,
    /// The layer holds a different value.
    Change,
    /// The layer already holds this value (same keyed fingerprint).
    Same,
}

impl Op {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Change => "change",
            Self::Same => "same",
        }
    }
}

/// One key and layer an import writes. Never its value: `entry` indexes the
/// parsed entries it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanItem {
    pub key: String,
    /// The environment slug; `None` is the shared layer.
    pub env: Option<String>,
    pub op: Op,
    /// The classification of the name and value (spec §7.5).
    pub kind: KeyKind,
    pub exposure: Exposure,
    /// The line the value came from.
    pub line: u32,
    /// Index into `Parsed::entries`.
    pub entry: usize,
}

/// The plan of an import. No values.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportPlan {
    pub items: Vec<PlanItem>,
    /// Lines refused by the codec, or whose key name (after the prefix) is
    /// not a valid key name, or whose value is over [`VALUE_MAX`]; ascending.
    pub refused_lines: Vec<u32>,
    /// Environments the prefix map names that the project does not have.
    pub unknown_envs: Vec<String>,
    /// Keys given more than once for the same layer (the last one wins).
    pub duplicates: Vec<String>,
}

impl ImportPlan {
    /// `(add, change, same)`.
    #[must_use]
    pub fn counts(&self) -> (usize, usize, usize) {
        let n = |op| self.items.iter().filter(|i| i.op == op).count();
        (n(Op::Add), n(Op::Change), n(Op::Same))
    }

    /// Whether an item writes into an environment the project lacks.
    #[must_use]
    pub fn targets_unknown_env(&self) -> bool {
        self.items.iter().any(|i| {
            i.env
                .as_ref()
                .is_some_and(|e| self.unknown_envs.contains(e))
        })
    }
}

/// `existing(key, env)` of [`plan`].
pub type Existing<'a> = dyn Fn(&str, Option<&str>) -> Option<[u8; 32]> + 'a;
/// `fp(key, value)` of [`plan`].
pub type Fingerprint<'a> = dyn Fn(&str, &[u8]) -> [u8; 32] + 'a;

/// Plans an import of `parsed` with `map` into a project whose live
/// environments are `envs`.
///
/// - `existing(key, env)`: the fingerprint of that layer's current value, or
///   `None` when the key or the layer holds none;
/// - `fp(key, value)`: the keyed fingerprint `value` would get under `key`.
///   Called only for a key `existing` knows.
#[must_use]
pub fn plan(
    parsed: &dotenv::Parsed,
    map: &PrefixMap,
    envs: &[String],
    existing: &Existing<'_>,
    fp: &Fingerprint<'_>,
) -> ImportPlan {
    let mut out = ImportPlan {
        refused_lines: parsed.refused.clone(),
        unknown_envs: map
            .envs()
            .into_iter()
            .filter(|e| !envs.contains(e))
            .collect(),
        duplicates: parsed.duplicates.clone(),
        ..ImportPlan::default()
    };
    let mut named: HashSet<String> = out.duplicates.iter().cloned().collect();
    let mut at: HashMap<(String, Option<String>), usize> = HashMap::new();
    let mut slots: Vec<Option<PlanItem>> = Vec::new();
    for (i, e) in parsed.entries.iter().enumerate() {
        let (key, env) = map.route(&e.key);
        if !valid_key_name(key) || e.value.len() > VALUE_MAX {
            out.refused_lines.push(e.line);
            continue;
        }
        let op = match existing(key, env) {
            None => Op::Add,
            Some(old) if bool::from(fp(key, e.value.as_bytes()).ct_eq(&old)) => Op::Same,
            Some(_) => Op::Change,
        };
        let (kind, exposure) = classify(key, &e.value);
        let slot = (key.to_owned(), env.map(str::to_owned));
        if let Some(old) = at.insert(slot, slots.len()) {
            slots[old] = None;
            if named.insert(key.to_owned()) {
                out.duplicates.push(key.to_owned());
            }
        }
        slots.push(Some(PlanItem {
            key: key.to_owned(),
            env: env.map(str::to_owned),
            op,
            kind,
            exposure,
            line: e.line,
            entry: i,
        }));
    }
    out.items = slots.into_iter().flatten().collect();
    out.refused_lines.sort_unstable();
    out.refused_lines.dedup();
    out
}

/// Where an import came from (`vault_imports.source`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportSource {
    Paste,
    Upload,
}

impl ImportSource {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Paste => "paste",
            Self::Upload => "upload",
        }
    }
}

/// A preview waiting for its apply. Not `Debug`: it holds the text.
pub struct PendingImport {
    pub id: String,
    pub project_id: String,
    pub source: ImportSource,
    pub text: Zeroizing<String>,
    pub map: PrefixMap,
    /// Unix seconds.
    pub created_at: i64,
}

/// Why a pending preview could not be taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakeError {
    /// No preview with that id for this user (or a newer one replaced it).
    NotFound,
    /// The preview is older than [`PENDING_TTL_S`]; it is gone now.
    Expired,
}

/// Pending previews, one per user (a newer preview replaces the older).
#[derive(Default)]
pub struct Pending {
    by_user: Mutex<HashMap<String, PendingImport>>,
}

impl Pending {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, PendingImport>> {
        self.by_user.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Keeps `p` as `user_id`'s preview, dropping any older one and every
    /// expired preview.
    pub fn put(&self, user_id: &str, p: PendingImport, now: i64) {
        let mut m = self.map();
        m.retain(|_, v| now - v.created_at < PENDING_TTL_S);
        m.insert(user_id.to_owned(), p);
    }

    /// Drops (and wipes) every expired preview; how many went.
    pub fn sweep(&self, now: i64) -> usize {
        let mut m = self.map();
        let before = m.len();
        m.retain(|_, v| now - v.created_at < PENDING_TTL_S);
        before - m.len()
    }

    /// Takes `user_id`'s preview `id` out (an apply consumes it), and drops
    /// every expired preview on the way.
    ///
    /// # Errors
    /// [`TakeError::NotFound`] when the user has no preview with that id (a
    /// newer one stays); [`TakeError::Expired`] when it is older than
    /// [`PENDING_TTL_S`] (it is dropped).
    pub fn take(&self, user_id: &str, id: &str, now: i64) -> Result<PendingImport, TakeError> {
        let mut m = self.map();
        let mine = if m.get(user_id).is_some_and(|p| p.id == id) {
            m.remove(user_id)
        } else {
            None
        };
        m.retain(|_, v| now - v.created_at < PENDING_TTL_S);
        drop(m);
        let p = mine.ok_or(TakeError::NotFound)?;
        if now - p.created_at >= PENDING_TTL_S {
            return Err(TakeError::Expired);
        }
        Ok(p)
    }

    /// How many previews are held (expired ones included until the next put).
    #[must_use]
    pub fn len(&self) -> usize {
        self.map().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Seals the original text of import `id` under the KEK, padded, with
/// `aad::import(id)`.
///
/// # Errors
/// [`CryptoError::BadAad`] for an empty or `|`-containing id.
pub fn seal_original(kek: &Key32, id: &str, text: &str) -> Result<Vec<u8>, CryptoError> {
    let aad = aad::import(id)?;
    Ok(seal(kek, &aad, &pad(text.as_bytes())))
}

/// Opens what [`seal_original`] sealed for import `id`.
///
/// # Errors
/// [`CryptoError`] for a wrong key or id, tampering or bad padding.
pub fn open_original(
    kek: &Key32,
    id: &str,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let aad = aad::import(id)?;
    unpad(&open(kek, &aad, sealed)?)
}

/// The purge's result.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Purged {
    pub deleted: usize,
    pub failed: usize,
}

/// Deletes every import older than [`KEEP_DAYS`] at `now` (unix seconds):
/// one `BEGIN IMMEDIATE` transaction per row, holding its delete and its
/// `vault.import_purged` audit row (actor `system:vault`). A row that fails
/// is logged by id and left for the next run.
///
/// # Errors
/// When the due rows cannot be listed.
pub async fn purge_expired(
    pool: &SqlitePool,
    audit: &Audit,
    now: i64,
) -> Result<Purged, sqlx::Error> {
    let cutoff = now - KEEP_DAYS * 86_400;
    let due = {
        let mut c = pool.acquire().await?;
        repo::older_than(&mut c, cutoff).await?
    };
    let mut out = Purged::default();
    for row in due {
        match purge_one(pool, audit, &row, cutoff).await {
            Ok(true) => out.deleted += 1,
            Ok(false) => {}
            Err(e) => {
                out.failed += 1;
                tracing::warn!(import_id = %row.id, error = %e, "vault import purge failed");
            }
        }
    }
    Ok(out)
}

async fn purge_one(
    pool: &SqlitePool,
    audit: &Audit,
    row: &repo::Expired,
    cutoff: i64,
) -> Result<bool, String> {
    let mut tx = pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| e.to_string())?;
    if !repo::delete_older(&mut tx, &row.id, cutoff)
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(false);
    }
    let actor = Actor::system("vault");
    audit
        .append_in(
            &mut tx,
            AuditEntry {
                actor_kind: actor.kind,
                actor_id: actor.id,
                ip: None,
                user_agent: None,
                action: "vault.import_purged".to_owned(),
                target: Some(row.id.clone()),
                summary: serde_json::json!({
                    "project": row.project_slug,
                    "source": row.source,
                    "key_count": row.key_count,
                }),
                result: AuditResult::Ok,
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val(tag: &str) -> String {
        format!("{tag}-{}", 6 * 7)
    }

    fn pending(id: &str, at: i64) -> PendingImport {
        PendingImport {
            id: id.to_owned(),
            project_id: "p1".to_owned(),
            source: ImportSource::Paste,
            text: Zeroizing::new(format!("A={}", val("a"))),
            map: PrefixMap::default(),
            created_at: at,
        }
    }

    #[test]
    fn classify_rules() {
        let v = val("v");
        for (name, kind, exposure) in [
            ("DATABASE_URL", KeyKind::Secret, Exposure::ServerOnly),
            ("PAYMENT_KEY", KeyKind::Secret, Exposure::ServerOnly),
            ("my_key_id", KeyKind::Secret, Exposure::ServerOnly),
            ("SENTRY_DSN", KeyKind::Secret, Exposure::ServerOnly),
            ("SMTP_PASSWORD", KeyKind::Secret, Exposure::ServerOnly),
            ("NEXT_PUBLIC_API_KEY", KeyKind::Secret, Exposure::ServerOnly),
            ("NEXT_PUBLIC_API_URL", KeyKind::Plain, Exposure::Public),
            ("VITE_TITLE", KeyKind::Plain, Exposure::Public),
            ("EXPO_PUBLIC_HOST", KeyKind::Plain, Exposure::Public),
            ("LOG_LEVEL", KeyKind::Plain, Exposure::ServerOnly),
            ("KEYBOARD_LAYOUT", KeyKind::Plain, Exposure::ServerOnly),
        ] {
            assert_eq!(classify(name, &v), (kind, exposure), "{name}");
        }
        // A value the redaction patterns know makes any name a secret.
        let token = format!("ghp_{}", "A1b2C3d4E5".repeat(4));
        assert_eq!(
            classify("VITE_TITLE", &token),
            (KeyKind::Secret, Exposure::ServerOnly)
        );
    }

    #[test]
    fn prefix_route_longest_wins() {
        let m = PrefixMap(vec![
            ("PRE_".into(), "pre".into()),
            ("PRE_PROD_".into(), "prod".into()),
            (String::new(), "ignored".into()),
        ]);
        assert_eq!(m.route("PRE_PAYMENT_KEY"), ("PAYMENT_KEY", Some("pre")));
        assert_eq!(m.route("PRE_PROD_X"), ("X", Some("prod")));
        assert_eq!(m.route("OTHER"), ("OTHER", None));
        assert_eq!(m.envs(), vec!["ignored", "pre", "prod"]);
    }

    #[test]
    fn plan_ops_dupes_and_refusals() {
        let (a, b) = (val("a"), val("b"));
        let big = "x".repeat(VALUE_MAX + 1);
        let text = format!(
            "SAME={a}\nCHANGED={b}\nNEW={a}\nPRE_NEW={a}\nPRE_1BAD={a}\nBIG={big}\nDEV_NEW={b}\nSTG_X={a}\n=bad"
        );
        let parsed = dotenv::parse(&text);
        let map = PrefixMap(vec![
            ("PRE_".into(), "pre".into()),
            ("DEV_".into(), "pre".into()),
            ("STG_".into(), "staging".into()),
        ]);
        let envs = vec!["development".to_owned(), "pre".to_owned()];
        let fp = |k: &str, v: &[u8]| {
            let mut o = [0u8; 32];
            for (i, b) in k.bytes().chain(v.iter().copied()).enumerate() {
                o[i % 32] ^= b;
            }
            o
        };
        let existing = |k: &str, env: Option<&str>| match (k, env) {
            ("SAME", None) => Some(fp("SAME", a.as_bytes())),
            ("CHANGED", None) => Some(fp("CHANGED", a.as_bytes())),
            _ => None,
        };
        let p = plan(&parsed, &map, &envs, &existing, &fp);
        let got: Vec<(&str, Option<&str>, Op, u32)> = p
            .items
            .iter()
            .map(|i| (i.key.as_str(), i.env.as_deref(), i.op, i.line))
            .collect();
        assert_eq!(
            got,
            vec![
                ("SAME", None, Op::Same, 1),
                ("CHANGED", None, Op::Change, 2),
                ("NEW", None, Op::Add, 3),
                ("NEW", Some("pre"), Op::Add, 7),
                ("X", Some("staging"), Op::Add, 8),
            ]
        );
        assert_eq!(p.refused_lines, vec![5, 6, 9]);
        assert_eq!(p.duplicates, vec!["NEW".to_owned()]);
        assert_eq!(p.unknown_envs, vec!["staging".to_owned()]);
        assert!(p.targets_unknown_env());
        assert_eq!(p.counts(), (3, 1, 1));
        assert!(!format!("{p:?}").contains(&a));
    }

    #[test]
    fn pending_one_per_user_with_ttl() {
        let p = Pending::default();
        p.put("u1", pending("a", 100), 100);
        p.put("u1", pending("b", 110), 110);
        assert_eq!(p.len(), 1);
        assert_eq!(p.take("u1", "a", 120).err(), Some(TakeError::NotFound));
        assert_eq!(p.take("u2", "b", 120).err(), Some(TakeError::NotFound));
        assert_eq!(p.take("u1", "b", 120).unwrap().id, "b");
        assert_eq!(p.take("u1", "b", 120).err(), Some(TakeError::NotFound));
        p.put("u1", pending("c", 200), 200);
        assert_eq!(
            p.take("u1", "c", 200 + PENDING_TTL_S).err(),
            Some(TakeError::Expired)
        );
        assert!(p.is_empty());
        // Expired previews are dropped on the next put, take or sweep.
        p.put("u1", pending("d", 300), 300);
        p.put("u2", pending("e", 300 + PENDING_TTL_S), 300 + PENDING_TTL_S);
        assert_eq!(p.len(), 1);
        p.put("u1", pending("f", 1000), 1000);
        assert_eq!(
            p.take("u3", "x", 1000 + PENDING_TTL_S).err(),
            Some(TakeError::NotFound)
        );
        assert!(p.is_empty(), "take swept the others");
        p.put("u1", pending("g", 2000), 2000);
        assert_eq!(p.sweep(2000 + PENDING_TTL_S - 1), 0);
        assert_eq!(p.sweep(2000 + PENDING_TTL_S), 1);
        assert!(p.is_empty());
    }

    #[test]
    fn original_is_bound_to_its_import() {
        let kek = Key32::random();
        let text = format!("A={}\n", val("a"));
        let sealed = seal_original(&kek, "imp1", &text).unwrap();
        assert_eq!(
            open_original(&kek, "imp1", &sealed).unwrap().as_slice(),
            text.as_bytes()
        );
        assert!(open_original(&kek, "imp2", &sealed).is_err());
        assert!(open_original(&Key32::random(), "imp1", &sealed).is_err());
        assert!(seal_original(&kek, "a|b", &text).is_err());
    }
}
