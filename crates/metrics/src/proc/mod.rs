//! `/proc`, `/sys` and `/run` parsers. Every path is read under a [`ProcRoot`]
//! so tests point at fixture trees.

use std::path::{Path, PathBuf};

pub mod diskstats;
pub mod facts;
pub mod hwmon;
pub mod loadavg;
pub mod meminfo;
pub mod netdev;
pub mod selfstat;
pub mod stat;
pub mod utmp;

/// Filesystem root the parsers read under. Defaults to `/`.
#[derive(Debug, Clone)]
pub struct ProcRoot(pub PathBuf);

impl Default for ProcRoot {
    fn default() -> Self {
        Self(PathBuf::from("/"))
    }
}

impl ProcRoot {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self(root.into())
    }

    /// `rel` joined under the root (a leading `/` is ignored).
    pub fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel.trim_start_matches('/'))
    }

    /// Reads a text file under the root; `None` when missing or unreadable.
    pub fn read(&self, rel: &str) -> Option<String> {
        std::fs::read_to_string(self.path(rel)).ok()
    }

    pub fn root(&self) -> &Path {
        &self.0
    }
}

/// Value of `key:` in a `/proc/<pid>/status` or `/proc/meminfo` style file,
/// the first whitespace-separated token after the colon.
pub(crate) fn kv_first_token<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .and_then(|rest| rest.split_whitespace().next())
}
