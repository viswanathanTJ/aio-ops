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

use aio_ops_observe_api::{EventSink, Severity};
use aio_ops_server::AppState;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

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

/// A state over `data_dir` whose config names `key_file` as the unlock key.
pub async fn state_with_key(data_dir: &Path, key_file: Option<&Path>) -> AppState {
    let mut cfg = common::config(data_dir, "https://ops.example.com");
    cfg.vault.unlock_key_file = key_file.map(Path::to_owned);
    common::state_with_config(cfg, FakeClock::new()).await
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
