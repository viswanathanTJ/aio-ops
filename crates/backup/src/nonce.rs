//! One-time worker nonces (spec M4 §6.1 step 3).
//!
//! The executor registers a fresh 256-bit nonce for a job before it asks the
//! agent for `WorkerStart`; the agent hands it to the worker on stdin and the
//! worker presents it in its `Hello`. A nonce resolves to its job once, only
//! within [`NONCE_TTL`] of registration, and is compared in constant time.

use std::sync::{Arc, Mutex, PoisonError};

use aio_ops_core::Clock;
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::worker_proto::NONCE_LEN;

/// How long a registered nonce stays usable.
pub const NONCE_TTL: Duration = Duration::seconds(60);

struct Entry {
    job_id: String,
    nonce: Zeroizing<[u8; NONCE_LEN]>,
    registered: OffsetDateTime,
}

/// Registered nonces, at most one per job.
pub struct NonceRegistry {
    clock: Arc<dyn Clock>,
    entries: Mutex<Vec<Entry>>,
}

impl NonceRegistry {
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            entries: Mutex::new(Vec::new()),
        }
    }

    /// A fresh random nonce, in a buffer zeroized on drop.
    pub fn generate() -> std::io::Result<Zeroizing<[u8; NONCE_LEN]>> {
        let mut n = Zeroizing::new([0u8; NONCE_LEN]);
        getrandom::fill(&mut n[..]).map_err(std::io::Error::other)?;
        Ok(n)
    }

    /// Registers `nonce` for `job_id`, replacing any earlier nonce of that
    /// job. Expired entries are dropped.
    pub fn register(&self, job_id: &str, nonce: [u8; NONCE_LEN]) {
        let nonce = Zeroizing::new(nonce);
        let now = self.clock.now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|e| e.job_id != job_id && live(e, now));
        entries.push(Entry {
            job_id: job_id.to_owned(),
            nonce,
            registered: now,
        });
    }

    /// The job of a live `nonce`, removing it (single use). Every live entry
    /// is compared, each in constant time.
    pub fn take(&self, nonce: &[u8]) -> Option<String> {
        let now = self.clock.now();
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.retain(|e| live(e, now));
        if nonce.len() != NONCE_LEN {
            return None;
        }
        let mut found = None;
        for (i, e) in entries.iter().enumerate() {
            if bool::from(e.nonce[..].ct_eq(nonce)) {
                found = Some(i);
            }
        }
        found.map(|i| entries.swap_remove(i).job_id)
    }

    /// Drops the nonce of `job_id`, if any (the job ended or never started).
    pub fn remove(&self, job_id: &str) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|e| e.job_id != job_id);
    }
}

fn live(e: &Entry, now: OffsetDateTime) -> bool {
    now - e.registered < NONCE_TTL
}
