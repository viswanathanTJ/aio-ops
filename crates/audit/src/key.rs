//! The local audit HMAC key file.

use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use hmac::{Hmac, KeyInit, Mac};
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha256;

const KEY_LEN: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("key file {path} has mode {mode:o}; group/other access is not allowed")]
    Permissions { path: PathBuf, mode: u32 },
    #[error("key file {path} has {len} bytes, expected 32")]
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
    /// An existing file is refused if group/other bits are set or its length
    /// is not 32 bytes.
    pub fn load_or_create(path: &Path) -> Result<Self, KeyError> {
        let io_err = |source| KeyError::Io {
            path: path.to_path_buf(),
            source,
        };
        let mut bytes = Box::new([0u8; KEY_LEN]);
        getrandom::fill(bytes.as_mut_slice()).map_err(|e| KeyError::Random(e.to_string()))?;
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(mut f) => {
                f.write_all(bytes.as_slice()).map_err(io_err)?;
                f.sync_all().map_err(io_err)?;
                return Ok(Self(SecretBox::new(bytes)));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io_err(e)),
        }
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
    }

    #[test]
    fn debug_does_not_print_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = LocalKey::load_or_create(&dir.path().join("k")).unwrap();
        assert_eq!(format!("{key:?}"), "LocalKey(<redacted>)");
    }
}
