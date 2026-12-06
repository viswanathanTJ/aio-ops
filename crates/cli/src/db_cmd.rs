//! What every command that touches the database shares: dropping root, opening
//! the database as the server user and writing audit entries as the operator.

use std::os::unix::fs::DirBuilderExt;
use std::sync::Arc;

use aio_ops_audit::{Audit, LocalKey};
use aio_ops_core::{Clock, Config};
use aio_ops_db::sqlx::{Sqlite, SqlitePool, Transaction};
use anyhow::Context;
use nix::unistd::{Group, User, geteuid, getgid, getgroups, getuid, setgid, setgroups, setuid};

/// An open database plus what a CLI command needs to write to it.
pub struct CliDb {
    pub pool: SqlitePool,
    pub key: Arc<LocalKey>,
    pub audit: Audit,
    /// Who is running the command: `SUDO_USER`, else the invoking user.
    pub actor: String,
    pub clock: Arc<dyn Clock>,
    pub config: Config,
}

impl CliDb {
    /// Starts a write transaction that takes the write lock up front (F7).
    /// A command makes its data writes in one of these, commits, and only then
    /// appends its audit entry.
    pub async fn tx(&self) -> anyhow::Result<Transaction<'_, Sqlite>> {
        self.pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .context("cannot start a write transaction")
    }
}

/// The name of whoever started the command, resolved while still root.
fn invoking_actor() -> String {
    if let Some(name) = std::env::var("SUDO_USER")
        .ok()
        .filter(|n| !n.trim().is_empty())
    {
        return name;
    }
    let uid = getuid();
    match User::from_uid(uid) {
        Ok(Some(u)) => u.name,
        _ => format!("uid:{uid}"),
    }
}

/// When running as root, becomes `server_user` with no supplementary groups:
/// the groups first, then the gid, then the uid (F8), because the last step
/// gives up the right to do the others. Any other user is left as is.
pub fn drop_privileges(server_user: &str) -> anyhow::Result<()> {
    if !geteuid().is_root() {
        return Ok(());
    }
    let user = User::from_name(server_user)
        .context("cannot look up the server user")?
        .with_context(|| format!("user {server_user} not found; run the installer first"))?;
    Group::from_gid(user.gid)
        .context("cannot look up the server user's group")?
        .with_context(|| format!("group {} not found; run the installer first", user.gid))?;
    setgroups(&[]).context("cannot clear supplementary groups")?;
    setgid(user.gid).context("cannot switch group")?;
    setuid(user.uid).context("cannot switch user")?;
    anyhow::ensure!(
        geteuid() == user.uid && getuid() == user.uid,
        "still not {server_user} after switching user"
    );
    tracing::debug!(
        uid = %user.uid,
        gid = %getgid(),
        groups = ?getgroups(),
        "dropped privileges"
    );
    Ok(())
}

/// Break-glass commands log to stderr (stdout carries their answer): `warn`
/// unless `RUST_LOG` says otherwise.
pub fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .try_init();
}

fn create_data_dir(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

/// Resolves the actor, drops root, then opens the key and database in the
/// data directory as the server user.
pub async fn open(config: Config) -> anyhow::Result<CliDb> {
    let actor = invoking_actor();
    drop_privileges(&config.server_user)?;
    create_data_dir(&config.data_dir)
        .with_context(|| format!("cannot create data dir {}", config.data_dir.display()))?;
    let key_path = config.data_dir.join("local.key");
    let key = Arc::new(
        LocalKey::load_or_create(&key_path)
            .with_context(|| format!("cannot use key file {}", key_path.display()))?,
    );
    let db_path = config.data_dir.join("aio-ops.db");
    let pool = aio_ops_db::open(&db_path)
        .await
        .with_context(|| format!("cannot open database {}", db_path.display()))?;
    #[cfg(feature = "e2e-test-hooks")]
    let clock: Arc<dyn Clock> = Arc::new(aio_ops_server::test_hooks::OffsetClock::load(
        &config.data_dir,
    ));
    #[cfg(not(feature = "e2e-test-hooks"))]
    let clock: Arc<dyn Clock> = Arc::new(aio_ops_core::SystemClock);
    let audit = Audit::new(pool.clone(), key.clone(), clock.clone());
    Ok(CliDb {
        pool,
        key,
        audit,
        actor,
        clock,
        config,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_root_drop_is_noop() {
        if geteuid().is_root() {
            eprintln!("skipping non_root_drop_is_noop: running as root");
            return;
        }
        let (uid, gid) = (getuid(), getgid());
        drop_privileges("no-such-user-for-this-test").unwrap();
        assert_eq!((getuid(), getgid()), (uid, gid));
    }

    #[tokio::test]
    async fn tx_takes_the_write_lock_up_front() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().join("data"),
            ..Config::default()
        };
        let db = open(config).await.unwrap();
        let tx = db.tx().await.unwrap();
        // A second writer cannot even begin while the first transaction is open.
        let second = tokio::time::timeout(
            std::time::Duration::from_millis(300),
            db.pool.begin_with("BEGIN IMMEDIATE"),
        )
        .await;
        assert!(second.is_err(), "the lock was not held");
        tx.commit().await.unwrap();
        db.tx().await.unwrap().commit().await.unwrap();
    }
}
