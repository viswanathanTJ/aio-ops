// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Vault-lane test helpers (R4), shared by the `vault_*.rs` tests on top of
//! the frozen `common` harness: unlock key files built at run time, a state
//! whose config points at one, a capturing tracing `Layer` and a capturing
//! `EventSink`.
#![allow(dead_code)]

use std::collections::hash_map::RandomState;
use std::fmt::Write as _;
use std::hash::{BuildHasher, Hasher};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aio_ops_auth::sessions::{self, StepUp};
use aio_ops_observe_api::{EventSink, Severity};
use aio_ops_secrets::{SecretStore, VaultState};
use aio_ops_server::{AppState, tasks};
use aio_ops_vault::store::{REASON_NO_UNLOCK_KEY, REASON_STARTING};
use tempfile::TempDir;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

use crate::common::acct::{self, Acct, Env, Login};
use crate::common::{self, FakeClock};

/// 32 random bytes, built at run time (never a committed literal).
pub fn random_key() -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, chunk) in out.chunks_mut(8).enumerate() {
        let mut h = RandomState::new().build_hasher();
        h.write_usize(i);
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Writes `key` to `dir/<name>` with exactly `mode` (set after writing, so
/// the umask cannot change it).
pub fn write_key(dir: &Path, name: &str, key: &[u8], mode: u32) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, key).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

/// A state over `data_dir` whose config names `key_file` as the unlock key,
/// and the fake clock that state reads (advance it to move the state's time).
pub async fn state_with_key(
    data_dir: &Path,
    key_file: Option<&Path>,
) -> (AppState, Arc<FakeClock>) {
    let mut cfg = common::config(data_dir, acct::URL);
    cfg.vault.unlock_key_file = key_file.map(Path::to_owned);
    let clock = FakeClock::new();
    (common::state_with_config(cfg, clock.clone()).await, clock)
}

/// An `acct::Env` over `st`, sharing `clock` (the one `st` reads) and keeping
/// `dir` alive.
pub fn env_of(st: AppState, clock: Arc<FakeClock>, dir: TempDir) -> Env {
    let app = common::app(st.clone(), common::peer(acct::CLIENT));
    Env {
        _dir: dir,
        st,
        app,
        clock,
    }
}

/// Where a [`vault_env`] leaves the Vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultSetup {
    /// No unlock key and no keyring.
    NotSetUp,
    /// A key was given and startup created the keyring.
    NeedsRecoveryKit,
    /// A keyring exists, no key is given and startup ran (`no_unlock_key`).
    SealedNoKey,
    /// A keyring exists and startup has not run yet (`starting`).
    SealedStarting,
}

/// A fresh `Env` whose Vault is in `setup`. The data and the key file live in
/// separate directories under one temporary root, so the key is never inside
/// `data_dir`.
pub async fn vault_env(setup: VaultSetup) -> Env {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let keys = root.path().join("keys");
    std::fs::create_dir(&data).unwrap();
    std::fs::create_dir(&keys).unwrap();
    if setup == VaultSetup::NotSetUp {
        let (st, clock) = state_with_key(&data, None).await;
        tasks::startup(&st).await.unwrap();
        return env_of(st, clock, root);
    }
    let key = write_key(&keys, "uk", &random_key(), 0o600);
    let (st, clock) = state_with_key(&data, Some(&key)).await;
    tasks::startup(&st).await.unwrap();
    if setup == VaultSetup::NeedsRecoveryKit {
        assert_eq!(st.vault.store.state(), VaultState::NeedsRecoveryKit);
        return env_of(st, clock, root);
    }
    st.db.close().await;
    // The same database again, with no unlock key.
    let (st, clock) = state_with_key(&data, None).await;
    if setup == VaultSetup::SealedNoKey {
        tasks::startup(&st).await.unwrap();
        assert_eq!(st.vault.store.sealed_reason(), Some(REASON_NO_UNLOCK_KEY));
    } else {
        assert_eq!(
            st.vault.store.effective_sealed_reason().await.unwrap(),
            Some(REASON_STARTING)
        );
    }
    assert_eq!(
        st.vault.store.effective_state().await.unwrap(),
        VaultState::Sealed
    );
    env_of(st, clock, root)
}

/// Gives `who`'s session `level` from now.
pub async fn grant(e: &Env, who: &Login, level: StepUp) {
    let mut c = e.st.db.acquire().await.unwrap();
    sessions::grant(&mut c, &who.session_id, level, e.now())
        .await
        .unwrap();
}

/// Starts a session for `a` with a secrets window (and no sudo).
pub async fn login_secrets(e: &Env, a: &Acct) -> Login {
    let who = acct::login(e, a).await;
    grant(e, &who, StepUp::Secrets).await;
    who
}

/// Starts a session for `a` with both a sudo and a secrets window.
pub async fn login_sudo_secrets(e: &Env, a: &Acct) -> Login {
    let who = acct::login_sudo(e, a).await;
    grant(e, &who, StepUp::Secrets).await;
    who
}

/// The session row's `(sudo_until, secrets_until)`.
pub async fn stepups(e: &Env, session_id: &str) -> (Option<i64>, Option<i64>) {
    aio_ops_db::sqlx::query_as::<_, (Option<i64>, Option<i64>)>(
        "SELECT sudo_until, secrets_until FROM sessions WHERE id = ?",
    )
    .bind(session_id)
    .fetch_one(&e.st.db)
    .await
    .unwrap()
}

/// Every log event as `target message field=value …`.
#[derive(Clone, Default)]
pub struct LogCapture(Arc<Mutex<Vec<String>>>);

impl LogCapture {
    pub fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    pub fn joined(&self) -> String {
        self.lines().join("\n")
    }
}

struct Fields(String);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, " {}={value:?}", field.name());
    }
}

impl<S: Subscriber> Layer<S> for LogCapture {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut f = Fields(event.metadata().target().to_owned());
        event.record(&mut f);
        self.0.lock().unwrap().push(f.0);
    }
}

/// One emitted event.
#[derive(Debug, Clone, PartialEq)]
pub struct Emitted {
    pub kind: String,
    pub subject: String,
    pub severity: Severity,
    pub data: serde_json::Value,
}

/// An `EventSink` that keeps every event.
#[derive(Default)]
pub struct CaptureSink(Mutex<Vec<Emitted>>);

impl CaptureSink {
    pub fn events(&self) -> Vec<Emitted> {
        self.0.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl EventSink for CaptureSink {
    async fn emit(&self, kind: &str, subject: &str, severity: Severity, data: serde_json::Value) {
        self.0.lock().unwrap().push(Emitted {
            kind: kind.to_owned(),
            subject: subject.to_owned(),
            severity,
            data,
        });
    }
}
