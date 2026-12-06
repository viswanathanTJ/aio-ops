//! What every command that touches the database shares: dropping root, opening
//! the database as the server user and writing audit entries as the operator.

use std::future::Future;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use aio_ops_audit::{Audit, LocalKey};
use aio_ops_core::{Clock, Config};
use aio_ops_db::sqlx::{Sqlite, SqliteConnection, SqlitePool, Transaction};
use anyhow::Context;
use nix::unistd::{Group, User, geteuid, getgid, getgroups, getuid, setgid, setgroups, setuid};

/// An open database plus what a CLI command needs to write to it.
pub struct CliDb {
    pub pool: SqlitePool,
    pub key: Arc<LocalKey>,
    pub audit: Arc<Audit>,
    /// Who is running the command: `SUDO_USER`, else the invoking user.
    pub actor: String,
    pub clock: Arc<dyn Clock>,
    pub config: Config,
}

impl CliDb {
    /// Starts a write transaction that takes the write lock up front (F7).
    /// A command makes its data writes and its audit entry ([`CliDb::record_in`])
    /// in one of these, then commits.
    pub async fn tx(&self) -> anyhow::Result<Transaction<'_, Sqlite>> {
        self.pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .context("cannot start a write transaction")
    }
}

/// What a break-glass command answers with.
pub enum Outcome {
    /// Printed to stdout; exit 0.
    Done(String),
    /// The command already wrote its output to stdout; exit 0, nothing more.
    Written,
    /// The input was not acceptable; printed to stderr, exit 2.
    Usage(String),
    /// The command could not do what was asked; printed to stderr, exit 1.
    Failed(String),
}

/// Runs one break-glass command: loads the config, opens the database as the
/// server user, runs `f` and turns its [`Outcome`] into output and an exit code.
pub fn run_command<F, Fut>(name: &str, config: Option<PathBuf>, f: F) -> ExitCode
where
    F: FnOnce(CliDb) -> Fut,
    Fut: Future<Output = anyhow::Result<Outcome>>,
{
    let cfg = match crate::server_cmd::load_config(config.as_deref()) {
        Ok(c) => c,
        Err(code) => return code,
    };
    init_tracing();
    // Drop root before any worker thread exists: setgroups, setgid and setuid
    // must reach every thread of the process, and libc is not trusted to
    // broadcast them (musl).
    let actor = match prepare(&cfg) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{name}: {e:#}");
            return ExitCode::from(1);
        }
    };
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|rt| {
            rt.block_on(async {
                let db = open_as(cfg, actor).await?;
                f(db).await
            })
        });
    match result {
        Ok(Outcome::Done(text)) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Ok(Outcome::Written) => ExitCode::SUCCESS,
        Ok(Outcome::Usage(msg)) => {
            eprintln!("{msg}");
            ExitCode::from(2)
        }
        Ok(Outcome::Failed(msg)) => {
            eprintln!("{msg}");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("{name}: {e:#}");
            ExitCode::from(1)
        }
    }
}

impl CliDb {
    fn entry(
        &self,
        action: &str,
        target: Option<String>,
        summary: serde_json::Value,
    ) -> aio_ops_audit::AuditEntry {
        aio_ops_audit::AuditEntry {
            actor_kind: aio_ops_audit::ActorKind::Cli,
            actor_id: Some(self.actor.clone()),
            ip: None,
            user_agent: None,
            action: action.to_owned(),
            target,
            summary,
            result: aio_ops_audit::AuditResult::Ok,
        }
    }

    /// Appends an audit entry for a command that changes no data, attributed
    /// to the operator, in its own transaction.
    pub async fn record(
        &self,
        action: &str,
        target: Option<String>,
        summary: serde_json::Value,
    ) -> anyhow::Result<()> {
        self.audit
            .append(self.entry(action, target, summary))
            .await
            .context("cannot write the audit entry")?;
        Ok(())
    }

    /// Appends the audit entry inside the command's write transaction (from
    /// [`CliDb::tx`]), so the change and its entry commit or roll back together.
    pub async fn record_in(
        &self,
        db: &mut SqliteConnection,
        action: &str,
        target: Option<String>,
        summary: serde_json::Value,
    ) -> anyhow::Result<()> {
        self.audit
            .append_in(db, self.entry(action, target, summary))
            .await
            .context("cannot write the audit entry")?;
        Ok(())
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
/// unless `RUST_LOG` says otherwise. Colour only when stderr is a terminal, so
/// redirected logs stay plain text.
pub fn init_tracing() {
    use std::io::IsTerminal;
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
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

/// Resolves the actor, then drops root. Call it before starting a runtime, so
/// no other thread exists while the credentials change.
pub fn prepare(config: &Config) -> anyhow::Result<String> {
    let actor = invoking_actor();
    drop_privileges(&config.server_user)?;
    Ok(actor)
}

/// [`prepare`] and [`open_as`] in one step, for callers already in a runtime.
pub async fn open(config: Config) -> anyhow::Result<CliDb> {
    let actor = prepare(&config)?;
    open_as(config, actor).await
}

/// Opens the key and database in the data directory as the server user (root
/// already dropped by [`prepare`]).
pub async fn open_as(config: Config, actor: String) -> anyhow::Result<CliDb> {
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
    let audit = Arc::new(Audit::new(pool.clone(), key.clone(), clock.clone()));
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
