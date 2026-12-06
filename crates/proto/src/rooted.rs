// Scaffold-owned and frozen (contracts §c.1). Other lanes: do not edit.
//! A path relative to one of the agent's configured roots, as sent over the
//! socket. `validate` is the shared syntactic check; the agent still resolves
//! it beneath the root without following symlinks.

use serde::{Deserialize, Serialize};

/// Longest accepted `rel`, in bytes.
pub const MAX_REL_BYTES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootedPath {
    /// Index into the root list for the lane that receives this path.
    pub root_id: u16,
    pub rel: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RootedPathError {
    #[error("path is empty")]
    Empty,
    #[error("path is longer than {MAX_REL_BYTES} bytes")]
    TooLong,
    #[error("path is absolute")]
    Absolute,
    #[error("path contains a NUL byte")]
    Nul,
    #[error("path contains a '..' component")]
    ParentComponent,
}

impl RootedPath {
    /// Syntactic check: non-empty, at most [`MAX_REL_BYTES`], relative, no
    /// NUL and no `..` component.
    ///
    /// `.` components and repeated slashes are accepted: they cannot leave
    /// the root and the agent resolves the path beneath the root anyway.
    pub fn validate(&self) -> Result<(), RootedPathError> {
        let rel = self.rel.as_str();
        if rel.is_empty() {
            return Err(RootedPathError::Empty);
        }
        if rel.len() > MAX_REL_BYTES {
            return Err(RootedPathError::TooLong);
        }
        if rel.contains('\0') {
            return Err(RootedPathError::Nul);
        }
        if rel.starts_with('/') {
            return Err(RootedPathError::Absolute);
        }
        if rel.split('/').any(|c| c == "..") {
            return Err(RootedPathError::ParentComponent);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rp(rel: &str) -> RootedPath {
        RootedPath {
            root_id: 0,
            rel: rel.into(),
        }
    }

    #[test]
    fn accepts_plain_relative_paths() {
        assert_eq!(rp("a/b.log").validate(), Ok(()));
        assert_eq!(rp("a..b/c").validate(), Ok(()));
        assert_eq!(rp("./a").validate(), Ok(()));
        assert_eq!(rp(&"a".repeat(MAX_REL_BYTES)).validate(), Ok(()));
    }

    #[test]
    fn refuses_bad_paths() {
        assert_eq!(rp("").validate(), Err(RootedPathError::Empty));
        assert_eq!(rp("/etc/passwd").validate(), Err(RootedPathError::Absolute));
        assert_eq!(rp("..").validate(), Err(RootedPathError::ParentComponent));
        assert_eq!(
            rp("a/../b").validate(),
            Err(RootedPathError::ParentComponent)
        );
        assert_eq!(rp("a/..").validate(), Err(RootedPathError::ParentComponent));
        assert_eq!(rp("a\0b").validate(), Err(RootedPathError::Nul));
        assert_eq!(
            rp(&"a".repeat(MAX_REL_BYTES + 1)).validate(),
            Err(RootedPathError::TooLong)
        );
    }

    #[test]
    fn wire_shape() {
        let json = serde_json::to_string(&rp("a/b.log")).unwrap();
        assert_eq!(json, r#"{"root_id":0,"rel":"a/b.log"}"#);
    }
}
