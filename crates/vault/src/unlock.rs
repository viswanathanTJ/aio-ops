//! Loading the unlock key (UK) from the credentials directory or the configured file.
//!
//! No error here carries key bytes; each names the reason and the path only.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use aio_ops_core::Config;
use zeroize::Zeroizing;

use crate::crypto::Key32;

/// File name looked up inside `$CREDENTIALS_DIRECTORY`.
pub const CREDENTIAL_NAME: &str = "aio-ops-vault";

/// The unlock key could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum UnlockKeyError {
    /// The file could not be opened or read.
    #[error("cannot read the unlock key file {path}: {kind}")]
    Io {
        /// Offending path.
        path: PathBuf,
        /// What went wrong.
        kind: std::io::ErrorKind,
    },
    /// Group or other can access the file.
    #[error("the unlock key file {path} is readable by group or others; use mode 0600")]
    TooOpen {
        /// Offending path.
        path: PathBuf,
    },
    /// The file lives inside the data directory, next to the database it protects.
    #[error("the unlock key file {path} is inside the data directory; move it elsewhere")]
    InsideDataDir {
        /// Offending path.
        path: PathBuf,
    },
    /// The file is not exactly 32 bytes.
    #[error("the unlock key file {path} must be exactly 32 bytes")]
    WrongSize {
        /// Offending path.
        path: PathBuf,
    },
}

fn io_err(path: &Path, e: &std::io::Error) -> UnlockKeyError {
    UnlockKeyError::Io {
        path: path.to_owned(),
        kind: e.kind(),
    }
}

/// Reads exactly 32 bytes from an open file; anything else is `WrongSize`.
fn read_key(mut file: File, path: &Path) -> Result<Key32, UnlockKeyError> {
    let mut buf = Zeroizing::new(Vec::with_capacity(33));
    (&mut file)
        .take(33)
        .read_to_end(&mut buf)
        .map_err(|e| io_err(path, &e))?;
    Key32::from_slice(&buf).map_err(|_| UnlockKeyError::WrongSize {
        path: path.to_owned(),
    })
}

/// Loads the unlock key: `<credentials_dir>/aio-ops-vault` wins when the file exists,
/// else `cfg.vault.unlock_key_file`, else `Ok(None)`.
///
/// The configured file must not be group/other accessible (checked on the opened
/// descriptor) and must not resolve, symlinks included, into the data directory.
///
/// # Errors
/// [`UnlockKeyError`] naming the reason and path.
pub fn load_unlock_key(
    cfg: &Config,
    credentials_dir: Option<&Path>,
) -> Result<Option<Key32>, UnlockKeyError> {
    if let Some(dir) = credentials_dir {
        let path = dir.join(CREDENTIAL_NAME);
        match File::open(&path) {
            Ok(file) => return read_key(file, &path).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&path, &e)),
        }
    }
    let Some(path) = cfg.vault.unlock_key_file.as_deref() else {
        return Ok(None);
    };
    let file = File::open(path).map_err(|e| io_err(path, &e))?;
    let meta = file.metadata().map_err(|e| io_err(path, &e))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(UnlockKeyError::TooOpen {
            path: path.to_owned(),
        });
    }
    let real = path.canonicalize().map_err(|e| io_err(path, &e))?;
    let data = cfg
        .data_dir
        .canonicalize()
        .unwrap_or_else(|_| cfg.data_dir.clone());
    if real.starts_with(&data) {
        return Err(UnlockKeyError::InsideDataDir {
            path: path.to_owned(),
        });
    }
    read_key(file, path).map(Some)
}
