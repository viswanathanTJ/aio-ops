//! The local audit HMAC key file.

use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use hmac::{Hmac, KeyInit, Mac};
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha256;
use zeroize::Zeroizing;

const KEY_LEN: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("key file {path} has mode {mode:o}; group/other access is not allowed")]
    Permissions { path: PathBuf, mode: u32 },
    #[error(
        "key file {path} has {len} bytes, expected 32 (an interrupted first start can leave \
         a short file). If the audit log is still empty, delete {path} and start again; \
         otherwise restore the original key from a backup"
    )]
    Length { path: PathBuf, len: u64 },
    #[error("key file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("could not read system randomness: {0}")]
    Random(String),
}

/// 32-byte HMAC key, zeroized on drop and never printed.
pub struct LocalKey(SecretBox<[u8; KEY_LEN]>);

impl std::fmt::Debug for LocalKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalKey(<redacted>)")
    }
}

impl LocalKey {
    /// Loads the key at `path`, creating it (mode 0600) when absent.
    ///
    /// A new key is written to a temp file in the same directory, fsynced and
    /// linked into place, so `path` never exists half-written; a racing
    /// creator's key is never overwritten. An existing file is refused if
    /// group/other bits are set or its length is not 32 bytes.
    pub fn load_or_create(path: &Path) -> Result<Self, KeyError> {
        match Self::load(path) {
            Err(KeyError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {}
            other => return other,
        }
        Self::sweep_stray_temps(path);
        let mut bytes = Box::new([0u8; KEY_LEN]);
        getrandom::fill(bytes.as_mut_slice()).map_err(|e| KeyError::Random(e.to_string()))?;
        match Self::create_atomically(path, bytes.as_slice()) {
            Ok(()) => Ok(Self(SecretBox::new(bytes))),
            // Someone else created it between our check and the link.
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Self::load(path),
            Err(source) => Err(KeyError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// Removes `.<name>.<pid>.tmp` files a crashed earlier creation left beside
    /// `path`. A file is stale when its PID is not alive or it is older than
    /// 60 s; a concurrent starter's fresh temp file is left alone. Best effort.
    fn sweep_stray_temps(path: &Path) {
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
        let dir = dir.unwrap_or(Path::new("."));
        let prefix = format!(
            ".{}.",
            path.file_name().unwrap_or_default().to_string_lossy()
        );
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(pid) = name
                .strip_prefix(&prefix)
                .and_then(|r| r.strip_suffix(".tmp"))
                .and_then(|p| p.parse::<u32>().ok())
            else {
                continue;
            };
            let alive = Path::new(&format!("/proc/{pid}")).exists();
            let old = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > Duration::from_secs(60));
            if !alive || old {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    fn create_atomically(path: &Path, key: &[u8]) -> io::Result<()> {
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
        let dir = dir.unwrap_or(Path::new("."));
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let result = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(key)?;
            f.sync_all()?;
            // `link` fails with AlreadyExists instead of replacing `path`.
            std::fs::hard_link(&tmp, path)
        })();
        let _ = std::fs::remove_file(&tmp);
        result?;
        // Persist the directory entry too.
        std::fs::File::open(dir)?.sync_all()
    }

    fn load(path: &Path) -> Result<Self, KeyError> {
        let io_err = |source| KeyError::Io {
            path: path.to_path_buf(),
            source,
        };
        let mut f = OpenOptions::new().read(true).open(path).map_err(io_err)?;
        let meta = f.metadata().map_err(io_err)?;
        let mode = meta.mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Err(KeyError::Permissions {
                path: path.to_path_buf(),
                mode,
            });
        }
        if meta.len() != KEY_LEN as u64 {
            return Err(KeyError::Length {
                path: path.to_path_buf(),
                len: meta.len(),
            });
        }
        let mut bytes = Box::new([0u8; KEY_LEN]);
        f.read_exact(bytes.as_mut_slice()).map_err(io_err)?;
        Ok(Self(SecretBox::new(bytes)))
    }

    /// HMAC-SHA256 over the concatenation of `parts`.
    #[must_use]
    pub fn hmac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.0.expose_secret())
            .expect("HMAC accepts any key length");
        for p in parts {
            mac.update(p);
        }
        mac.finalize().into_bytes().into()
    }
}

impl LocalKey {
    /// A 32-byte subkey for `label`, so one purpose's key never doubles as another's.
    #[must_use]
    pub fn derive(&self, label: &str) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.hmac(&[b"aio-ops/derive/v1/", label.as_bytes()]))
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use super::*;

    #[test]
    fn key_created_0600_and_reloaded_equal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.key");
        let a = LocalKey::load_or_create(&path).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let b = LocalKey::load_or_create(&path).unwrap();
        assert_eq!(a.hmac(&[b"x", b"y"]), b.hmac(&[b"xy"]));
        assert_ne!(a.hmac(&[b"x"]), a.hmac(&[b"z"]));
    }

    #[test]
    fn key_with_group_read_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.key");
        LocalKey::load_or_create(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let err = LocalKey::load_or_create(&path).unwrap_err();
        assert!(matches!(err, KeyError::Permissions { mode: 0o640, .. }));
    }

    #[test]
    fn key_with_wrong_length_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.key");
        fs::write(&path, b"short").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let err = LocalKey::load_or_create(&path).unwrap_err();
        assert!(matches!(err, KeyError::Length { len: 5, .. }));
        let msg = err.to_string();
        assert!(msg.contains(path.to_str().unwrap()), "{msg}");
        assert!(msg.contains("5 bytes") && msg.contains("delete"), "{msg}");
    }

    #[test]
    fn creation_leaves_no_temp_file_and_never_clobbers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.key");
        let a = LocalKey::load_or_create(&path).unwrap();
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["local.key"]);
        // A second creation attempt (lost race) keeps the first key.
        let err = LocalKey::create_atomically(&path, &[9u8; 32]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        let b = LocalKey::load_or_create(&path).unwrap();
        assert_eq!(a.hmac(&[b"x"]), b.hmac(&[b"x"]));
    }

    #[test]
    fn debug_does_not_print_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = LocalKey::load_or_create(&dir.path().join("k")).unwrap();
        assert_eq!(format!("{key:?}"), "LocalKey(<redacted>)");
    }

    #[test]
    fn derive_matches_fixed_vector() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.key");
        let bytes: Vec<u8> = (0u8..=0x1f).collect();
        fs::write(&path, &bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let key = LocalKey::load_or_create(&path).unwrap();

        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&bytes).unwrap();
        mac.update(b"aio-ops/derive/v1/totp-seal/v1");
        let expected = hex::encode(mac.finalize().into_bytes());
        assert_eq!(hex::encode(*key.derive("totp-seal/v1")), expected);
        assert_ne!(*key.derive("a"), *key.derive("b"));
    }

    #[test]
    fn stray_tmp_is_swept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.key");
        let stray = dir.path().join(".local.key.4294967295.tmp");
        let other = dir.path().join(".other.key.4294967295.tmp");
        fs::write(&stray, b"partial").unwrap();
        fs::write(&other, b"unrelated").unwrap();
        LocalKey::load_or_create(&path).unwrap();
        assert!(path.exists());
        assert!(!stray.exists());
        assert!(other.exists(), "only this key's temp files are swept");
    }

    #[test]
    fn live_fresh_tmp_survives_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("local.key");
        let mine = dir
            .path()
            .join(format!(".local.key.{}.tmp", std::process::id()));
        fs::write(&mine, b"in flight").unwrap();
        LocalKey::sweep_stray_temps(&path);
        assert!(mine.exists());
    }
}
