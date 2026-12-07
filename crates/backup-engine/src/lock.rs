//! restic-compatible repository locks. rustic_core 0.14 has no lock files
//! at all, so the engine keeps restic's protocol itself on `locks/`:
//!
//! - A lock is a repo file `locks/<sha256 of the file>`: a random 16-byte
//!   nonce, then AES-256-CTR + Poly1305-AES (the repo master key) over JSON
//!   `{time, exclusive, hostname, username, pid, uid, gid}`. restic 0.17
//!   writes that JSON zstd-compressed behind a `0x02` byte (repo v2); both
//!   forms are read, the plain form is written.
//! - Snapshot and restore hold a shared lock, forget an exclusive one; a
//!   shared lock conflicts with live exclusive locks, an exclusive lock with
//!   any live lock. The lock is refreshed every 5 minutes (new file, old one
//!   removed) and removed on every exit path.
//! - A lock older than 2 h (by its JSON `time`; by the file's modification
//!   time when it cannot be read; live when neither is known) is stale and
//!   removed.

use std::{
    sync::{Mutex, PoisonError, mpsc},
    time::{Duration, SystemTime},
};

use aes256ctr_poly1305aes::{Aes256CtrPoly1305Aes, aead::Aead};
use rustic_core::{jiff, repofile::MasterKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{backend::LockDir, error::EngineError};

/// A lock this old is left over from a dead process.
pub(crate) const STALE_AFTER: Duration = Duration::from_secs(2 * 3600);
/// How often a held lock is rewritten with a fresh time.
const REFRESH_EVERY: Duration = Duration::from_secs(5 * 60);
/// Lock files are tiny; anything bigger is not a lock.
const MAX_LOCK_BYTES: usize = 64 * 1024;

#[derive(Debug, Serialize, Deserialize)]
struct LockJson {
    time: String,
    #[serde(default)]
    exclusive: bool,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    pid: i64,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gid: u32,
}

/// One lock found in `locks/`.
#[derive(Debug)]
struct Found {
    name: String,
    /// `None`: no usable time; treated as live.
    time: Option<SystemTime>,
    /// Unreadable locks count as exclusive.
    exclusive: bool,
}

impl Found {
    fn stale(&self, now: SystemTime) -> bool {
        self.time
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age > STALE_AFTER)
    }
}

/// The 64-byte AEAD key (encrypt ‖ mac k ‖ mac r), as rustic_core's `Key`.
pub(crate) fn lock_key(key: &MasterKey) -> Result<Zeroizing<Vec<u8>>, EngineError> {
    if key.encrypt.len() != 32 || key.mac.k.len() != 16 || key.mac.r.len() != 16 {
        return Err(EngineError::Format("unexpected master key size".into()));
    }
    let mut k = Zeroizing::new(Vec::with_capacity(64));
    k.extend_from_slice(&key.encrypt);
    k.extend_from_slice(&key.mac.k);
    k.extend_from_slice(&key.mac.r);
    Ok(k)
}

fn cipher(key: &[u8]) -> Aes256CtrPoly1305Aes {
    Aes256CtrPoly1305Aes::new(aes256ctr_poly1305aes::Key::from_slice(key))
}

/// Encrypts a lock; returns its file name and bytes.
fn encode(key: &[u8], lock: &LockJson) -> Result<(String, Vec<u8>), EngineError> {
    let json = serde_json::to_vec(lock).map_err(|e| EngineError::io(e.to_string()))?;
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|e| EngineError::io(e.to_string()))?;
    let ct = cipher(key)
        .encrypt(
            aes256ctr_poly1305aes::Nonce::from_slice(&nonce),
            json.as_slice(),
        )
        .map_err(|_| EngineError::Io("encrypting the lock failed".into()))?;
    let mut file = nonce.to_vec();
    file.extend(ct);
    let name = Sha256::digest(&file)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((name, file))
}

/// Decrypts and parses a lock; `None` when it is not a readable lock.
fn decode(key: &[u8], data: &[u8]) -> Option<(SystemTime, bool)> {
    if data.len() < 32 || data.len() > MAX_LOCK_BYTES {
        return None;
    }
    let plain = cipher(key)
        .decrypt(
            aes256ctr_poly1305aes::Nonce::from_slice(&data[..16]),
            &data[16..],
        )
        .ok()?;
    let json = match plain.first()? {
        b'{' => plain,
        2 => {
            let mut out = Vec::new();
            let dec = zstd::stream::read::Decoder::new(&plain[1..]).ok()?;
            std::io::Read::read_to_end(
                &mut std::io::Read::take(dec, MAX_LOCK_BYTES as u64),
                &mut out,
            )
            .ok()?;
            out
        }
        _ => return None,
    };
    let lock: LockJson = serde_json::from_slice(&json).ok()?;
    let ts: jiff::Timestamp = lock.time.parse().ok()?;
    Some((SystemTime::from(ts), lock.exclusive))
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_string())
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "aio-ops".to_string())
}

/// Locks of one repository. No `Debug`: it holds the key.
pub(crate) struct Locks {
    dir: LockDir,
    key: Zeroizing<Vec<u8>>,
}

impl Locks {
    pub(crate) fn new(dir: LockDir, key: Zeroizing<Vec<u8>>) -> Self {
        Self { dir, key }
    }

    fn found(&self, skip: Option<&str>) -> Result<Vec<Found>, EngineError> {
        let mut out = Vec::new();
        for (name, mtime) in self.dir.list()? {
            if Some(name.as_str()) == skip {
                continue;
            }
            let data = match self.dir.read(&name) {
                Ok(d) => Some(d),
                // Removed between list and read: gone.
                Err(EngineError::NotFound) => continue,
                Err(_) => None,
            };
            let (time, exclusive) = match data.as_deref().and_then(|d| decode(&self.key, d)) {
                Some((t, x)) => (Some(t), x),
                None => (mtime, true),
            };
            out.push(Found {
                name,
                time,
                exclusive,
            });
        }
        Ok(out)
    }

    /// Removes stale locks; any live lock is `Locked`.
    pub(crate) fn sweep(&self) -> Result<(), EngineError> {
        let now = SystemTime::now();
        for f in self.found(None)? {
            if f.stale(now) {
                self.dir.delete(&f.name)?;
            } else {
                return Err(EngineError::Locked);
            }
        }
        Ok(())
    }

    /// Removes stale locks; `Locked` when a live one conflicts.
    fn check(&self, exclusive: bool, ours: Option<&str>) -> Result<(), EngineError> {
        let now = SystemTime::now();
        for f in self.found(ours)? {
            if f.stale(now) {
                self.dir.delete(&f.name)?;
            } else if exclusive || f.exclusive {
                return Err(EngineError::Locked);
            }
        }
        Ok(())
    }

    fn write_new(&self, exclusive: bool) -> Result<String, EngineError> {
        let lock = LockJson {
            time: jiff::Timestamp::now().to_string(),
            exclusive,
            hostname: hostname(),
            username: "aio-ops".to_string(),
            pid: i64::from(std::process::id()),
            uid: rustix::process::getuid().as_raw(),
            gid: rustix::process::getgid().as_raw(),
        };
        let (name, data) = encode(&self.key, &lock)?;
        self.dir.write(&name, data)?;
        Ok(name)
    }

    /// Runs `f` holding a lock (refreshed while it runs, removed after).
    /// A failed release does not hide `f`'s result (a saved snapshot stays
    /// reported); the leftover lock goes stale after [`STALE_AFTER`].
    pub(crate) fn with_lock<R>(
        &self,
        exclusive: bool,
        f: impl FnOnce() -> Result<R, EngineError>,
    ) -> Result<R, EngineError> {
        self.check(exclusive, None)?;
        let name = self.write_new(exclusive)?;
        // restic's re-check: another process may have locked meanwhile.
        if let Err(e) = self.check(exclusive, Some(&name)) {
            let _ = self.dir.delete(&name);
            return Err(e);
        }
        let current = Mutex::new(name);
        let (stop, stopped) = mpsc::channel::<()>();
        let current_ref = &current;
        let res = std::thread::scope(|s| {
            s.spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(REFRESH_EVERY)
                {
                    // Best effort: on failure the old lock stays in place.
                    if let Ok(new) = self.write_new(exclusive) {
                        let mut cur = current_ref.lock().unwrap_or_else(PoisonError::into_inner);
                        let old = std::mem::replace(&mut *cur, new);
                        let _ = self.dir.delete(&old);
                    }
                }
            });
            let res = f();
            drop(stop);
            res
        });
        let name = current.into_inner().unwrap_or_else(PoisonError::into_inner);
        let _ = self.dir.delete(&name);
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> Vec<u8> {
        let mut k = vec![0u8; 64];
        getrandom::fill(&mut k).unwrap();
        k
    }

    fn lock(time: String, exclusive: bool) -> LockJson {
        LockJson {
            time,
            exclusive,
            hostname: "h".into(),
            username: "u".into(),
            pid: 1,
            uid: 0,
            gid: 0,
        }
    }

    #[test]
    fn round_trip_and_name_is_content_hash() {
        let k = key();
        let (name, data) = encode(&k, &lock("2026-12-07T10:00:00.5+05:30".into(), true)).unwrap();
        let hash: String = Sha256::digest(&data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(name, hash);
        let (t, x) = decode(&k, &data).unwrap();
        assert!(x);
        let want: jiff::Timestamp = "2026-12-07T04:30:00.5Z".parse().unwrap();
        assert_eq!(t, SystemTime::from(want));
        // Another key cannot read it.
        assert!(decode(&key(), &data).is_none());
    }

    #[test]
    fn reads_restic_v2_compressed_json() {
        let k = key();
        let json = serde_json::to_vec(&lock("2026-12-07T10:00:00Z".into(), false)).unwrap();
        let mut plain = vec![2u8];
        plain.extend(zstd::encode_all(json.as_slice(), 3).unwrap());
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let mut data = nonce.to_vec();
        data.extend(
            cipher(&k)
                .encrypt(
                    aes256ctr_poly1305aes::Nonce::from_slice(&nonce),
                    plain.as_slice(),
                )
                .unwrap(),
        );
        let (_, x) = decode(&k, &data).unwrap();
        assert!(!x);
    }

    #[test]
    fn staleness() {
        let now = SystemTime::now();
        let f = |age: u64| Found {
            name: String::new(),
            time: Some(now - Duration::from_secs(age)),
            exclusive: false,
        };
        assert!(!f(3600).stale(now));
        assert!(f(2 * 3600 + 1).stale(now));
        let unknown = Found {
            name: String::new(),
            time: None,
            exclusive: true,
        };
        assert!(!unknown.stale(now));
        let future = Found {
            name: String::new(),
            time: Some(now + Duration::from_secs(9999)),
            exclusive: true,
        };
        assert!(!future.stale(now));
    }
}
