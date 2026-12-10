//! The self-backup's inputs (spec §8.3): a `VACUUM INTO` copy of the
//! database in the job's self-copy dir, the config file, the local key only
//! on the owner's opt-in, and the audit chain head as snapshot tags.
//!
//! The agent creates `<data_dir>/self-copy/<job>/` (`SelfCopyPrepare`,
//! owner `aio-ops`, 0700), binds exactly these files into the worker's
//! namespace for a `SelfData` source and deletes the dir again
//! (`StagingRemove`). The paths here must match the agent's: they are built
//! from the validated job id only.

use std::path::{Path, PathBuf};

use aio_ops_proto::backup::validate_job_id;
use sqlx::{SqliteConnection, SqlitePool};

use crate::{Error, Result};

/// The self-copy dirs, under the data dir.
pub const SELF_COPY_DIR: &str = "self-copy";
/// The database copy inside a job's self-copy dir.
pub const SELF_COPY_DB: &str = "aio-ops.db";
/// The local key, under the data dir.
pub const LOCAL_KEY_FILE: &str = "local.key";
/// The config file a `SelfData` source binds.
pub const CONFIG_PATH: &str = aio_ops_core::config::DEFAULT_CONFIG_PATH;
/// The owner's opt-in to ship the local key (JSON `true`); default false.
pub const INCLUDE_LOCAL_KEY_SETTING: &str = "backup.self_include_local_key";

/// `<data_dir>/self-copy/<job_id>/aio-ops.db`, for a valid job id only.
pub fn copy_path(data_dir: &Path, job_id: &str) -> Result<PathBuf> {
    if !validate_job_id(job_id) {
        return Err(Error::Invalid("invalid job id".to_owned()));
    }
    Ok(data_dir.join(SELF_COPY_DIR).join(job_id).join(SELF_COPY_DB))
}

/// Writes a consistent copy of the database to `path` with `VACUUM INTO`.
/// It runs on a pooled connection outside any transaction (`VACUUM` cannot
/// run inside one), with the path bound as a parameter.
pub async fn vacuum_into(db: &SqlitePool, path: &Path) -> Result<()> {
    let p = path
        .to_str()
        .ok_or_else(|| Error::Invalid("the self-copy path is not UTF-8".to_owned()))?;
    sqlx::query("VACUUM INTO ?").bind(p).execute(db).await?;
    Ok(())
}

/// The audit chain head: the last row's `seq` and `hash` (lower-case hex),
/// or `None` while the log is empty.
pub async fn audit_head(db: &mut SqliteConnection) -> Result<Option<(i64, String)>> {
    let row: Option<(i64, Vec<u8>)> =
        sqlx::query_as("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1")
            .fetch_optional(db)
            .await?;
    Ok(row.map(|(seq, hash)| {
        let hex = hash.iter().map(|b| format!("{b:02x}")).collect();
        (seq, hex)
    }))
}

/// The snapshot tags for an audit head: `audit-seq:<n>`, `audit-head:<hex>`.
#[must_use]
pub fn audit_tags(head: Option<&(i64, String)>) -> Vec<String> {
    head.map_or_else(Vec::new, |(seq, hash)| {
        vec![format!("audit-seq:{seq}"), format!("audit-head:{hash}")]
    })
}

/// Whether the owner opted in to ship the local key. Absent or unreadable
/// is `false`.
pub async fn include_local_key(db: &mut SqliteConnection) -> Result<bool> {
    let raw: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
        .bind(INCLUDE_LOCAL_KEY_SETTING)
        .fetch_optional(db)
        .await?;
    Ok(raw.is_some_and(|v| serde_json::from_str::<bool>(&v).unwrap_or(false)))
}

/// The worker's sources for a self run, as the agent binds them: the
/// database copy, the config file and, on opt-in, the local key.
pub fn sources(data_dir: &Path, job_id: &str, include_local_key: bool) -> Result<Vec<PathBuf>> {
    let mut out = vec![copy_path(data_dir, job_id)?, PathBuf::from(CONFIG_PATH)];
    if include_local_key {
        out.push(data_dir.join(LOCAL_KEY_FILE));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOB: &str = "01JF3Q9V7K2M4N6P8R0S1T2W3X";

    #[test]
    fn copy_path_needs_a_valid_job_id() {
        let d = Path::new("/var/lib/aio-ops");
        assert_eq!(
            copy_path(d, JOB).unwrap(),
            Path::new("/var/lib/aio-ops/self-copy/01JF3Q9V7K2M4N6P8R0S1T2W3X/aio-ops.db")
        );
        for bad in ["", "../etc", "01JF3Q9V7K2M4N6P8R0S1T2W3/", "j1"] {
            assert!(copy_path(d, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn sources_match_the_agent_binds() {
        let d = Path::new("/var/lib/aio-ops");
        let s = sources(d, JOB, false).unwrap();
        assert_eq!(
            s,
            vec![
                copy_path(d, JOB).unwrap(),
                PathBuf::from("/etc/aio-ops/config.toml")
            ]
        );
        let s = sources(d, JOB, true).unwrap();
        assert_eq!(s.last().unwrap(), Path::new("/var/lib/aio-ops/local.key"));
    }

    #[test]
    fn audit_tags_shape() {
        assert!(audit_tags(None).is_empty());
        assert_eq!(
            audit_tags(Some(&(42, "ab01".to_owned()))),
            ["audit-seq:42", "audit-head:ab01"]
        );
    }
}
