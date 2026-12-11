// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! [`DbEventSink`]: the real `EventSink`. Redacts, caps the rate per kind and
//! stores one `events` row per accepted emit.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use aio_ops_core::Clock;
use aio_ops_db::sqlx::SqlitePool;
use aio_ops_observe_api::{EventSink, Severity, kinds};
use serde_json::Value;

/// Events stored per kind per UTC minute; the rest are dropped.
pub const MAX_PER_KIND_PER_MINUTE: u32 = 60;
/// Rows older than this are pruned by the daily retention tick.
pub const RETENTION_DAYS: i64 = 30;
/// Above this many tracked kinds, counters of past minutes are discarded.
const CAPS_PRUNE_AT: usize = 256;

/// What the cap decided for one emit.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Store,
    /// Dropped; the first drop of the kind in this minute (log it).
    DropFirst,
    Drop,
}

pub struct DbEventSink {
    db: SqlitePool,
    clock: Arc<dyn Clock>,
    /// kind -> (UTC minute, events seen in it).
    caps: Mutex<HashMap<String, (i64, u32)>>,
    /// Unregistered kinds already warned about.
    unregistered: Mutex<HashSet<String>>,
    /// Malformed kinds already warned about (capped at [`CAPS_PRUNE_AT`]).
    malformed: Mutex<HashSet<String>>,
}

impl DbEventSink {
    pub fn new(db: SqlitePool, clock: Arc<dyn Clock>) -> Self {
        Self {
            db,
            clock,
            caps: Mutex::new(HashMap::new()),
            unregistered: Mutex::new(HashSet::new()),
            malformed: Mutex::new(HashSet::new()),
        }
    }

    /// Counts one emit of `kind` in `minute`. Never held across an await.
    fn admit(&self, kind: &str, minute: i64) -> Verdict {
        let mut caps = self.caps.lock().unwrap_or_else(|e| e.into_inner());
        if caps.len() > CAPS_PRUNE_AT {
            caps.retain(|_, (m, _)| *m == minute);
        }
        let slot = caps.entry(kind.to_owned()).or_insert((minute, 0));
        if slot.0 != minute {
            *slot = (minute, 0);
        }
        slot.1 = slot.1.saturating_add(1);
        match slot.1 {
            n if n <= MAX_PER_KIND_PER_MINUTE => Verdict::Store,
            n if n == MAX_PER_KIND_PER_MINUTE + 1 => Verdict::DropFirst,
            _ => Verdict::Drop,
        }
    }

    fn warn_malformed_once(&self, kind: &str) {
        let mut seen = self.malformed.lock().unwrap_or_else(|e| e.into_inner());
        if seen.len() < CAPS_PRUNE_AT && seen.insert(kind.to_owned()) {
            let kind = aio_ops_redact::redact_all(kind);
            tracing::warn!(kind, "event kind is malformed; dropping its events");
        }
    }

    fn warn_unregistered_once(&self, kind: &str) {
        let first = self
            .unregistered
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(kind.to_owned());
        if first {
            tracing::warn!(kind, "event kind is not registered; storing it anyway");
        }
    }
}

/// Redacts every string in `v` recursively, object keys included.
fn redact_value(v: Value) -> Value {
    match v {
        Value::String(s) => Value::String(aio_ops_redact::redact_all(&s)),
        Value::Array(a) => Value::Array(a.into_iter().map(redact_value).collect()),
        Value::Object(o) => Value::Object(
            o.into_iter()
                .map(|(k, v)| (aio_ops_redact::redact_all(&k), redact_value(v)))
                .collect(),
        ),
        other => other,
    }
}

#[aio_ops_observe_api::async_trait]
impl EventSink for DbEventSink {
    async fn emit(&self, kind: &str, subject: &str, severity_hint: Severity, data: Value) {
        // Before the cap, so a bad kind never takes a counter slot.
        if !kinds::is_well_formed(kind) {
            self.warn_malformed_once(kind);
            return;
        }
        if !kinds::is_registered(kind) {
            self.warn_unregistered_once(kind);
        }
        let ts = self.clock.now().unix_timestamp();
        match self.admit(kind, ts.div_euclid(60)) {
            Verdict::Store => {}
            Verdict::DropFirst => {
                tracing::warn!(
                    kind,
                    cap = MAX_PER_KIND_PER_MINUTE,
                    "event rate cap reached; dropping events of this kind until the next minute"
                );
                return;
            }
            Verdict::Drop => return,
        }
        let subject = aio_ops_redact::redact_all(subject);
        let data = redact_value(data).to_string();
        let res = aio_ops_db::sqlx::query(
            "INSERT INTO events (ts, kind, subject, severity_hint, data) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(ts)
        .bind(kind)
        .bind(subject)
        .bind(severity_hint.as_str())
        .bind(data)
        .execute(&self.db)
        .await;
        if let Err(e) = res {
            tracing::warn!(kind, error = %e, "cannot store an event");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_value_reaches_nested_strings_and_keeps_other_types() {
        let secret = format!("pass{}={}", "word", "zq".repeat(6));
        let v = serde_json::json!({"a": {"b": [secret.clone(), 3, null]}, "n": 1.5});
        let out = redact_value(v).to_string();
        assert!(!out.contains("zqzqzqzqzqzq"), "{out}");
        assert!(out.contains("1.5"));
    }

    #[test]
    fn redact_value_reaches_object_keys() {
        let secret = format!("pass{}={}", "word", "zq".repeat(6));
        let mut m = serde_json::Map::new();
        m.insert(secret.clone(), serde_json::json!({ secret.clone(): true }));
        let out = redact_value(Value::Object(m)).to_string();
        assert!(!out.contains("zqzqzqzqzqzq"), "{out}");
        assert!(out.contains("true"), "{out}");
    }
}
