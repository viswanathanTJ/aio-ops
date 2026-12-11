// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `aio-ops vault init [--rotate-unlock]` and its unprivileged half.
//!
//! Rotation needs root before and after the database work (to read the old
//! credential, then to swap in the new one and restart the server) and the
//! server user for the database work itself. Dropping root cannot be undone
//! and `fork` needs `unsafe`, so the parent runs this binary again as
//! `vault rotate-unlock-child`, which drops root; both keys go over standard
//! input (never argv or the environment).
//!
//! The protocol never loses the key that opens the vault:
//! - the whole rotation holds an exclusive lock on the credential's store
//!   directory;
//! - the new key is staged as `.aio-ops-vault.new` (directory synced) before
//!   the child runs, and a staged key is never overwritten;
//! - the staged key replaces the credential once the child reports a commit,
//!   or once the child confirms the vault now opens with it;
//! - it is deleted only after the child reports "nothing written", or
//!   confirms the vault still opens with the old key;
//! - otherwise it stays, and a re-run finishes the job: it first asks the
//!   child which key opens the vault, then promotes or deletes the leftover.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

use aio_ops_core::Config;
use aio_ops_db::sqlx::{Connection, SqliteConnection};
use aio_ops_vault::crypto::Key32;
use aio_ops_vault::db as vault_db;
use aio_ops_vault::keyring::{self, KeyringError};
use aio_ops_vault::repo::meta::{self, MetaState};
use anyhow::{Context, bail};
use clap::ValueEnum;
use serde_json::json;
use zeroize::Zeroizing;

use super::creds::{self, Credential, Paths, SERVER_UNIT};
use super::{finish, harden, require_root};
use crate::db_cmd::{CliDb, Outcome, open_as, prepare};

/// Audit action of a rotation (accepted ruling C35).
pub(crate) const ROTATED: &str = "vault.unlock_key_rotated";
/// C37: rotation waits for the recovery kit.
pub(crate) const KIT_FIRST: &str = "Download the recovery kit first, then rotate.";

/// What the child is asked to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ChildOp {
    /// Rewrap the unlock slot from the first key to the second.
    Rotate,
    /// Report which of the two keys opens the vault; writes nothing.
    Which,
}

// Child exit codes. Anything else (a crash, a signal, an error) is unknown.
const EXIT_COMMITTED: u8 = 0;
const EXIT_NOTHING_WRITTEN: u8 = 10;
const EXIT_FIRST_OPENS: u8 = 20;
const EXIT_SECOND_OPENS: u8 = 21;
const EXIT_NEITHER_OPENS: u8 = 22;
const EXIT_NO_VAULT: u8 = 23;

/// The child's answer to [`ChildOp::Rotate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rotated {
    /// The new key is committed.
    Committed,
    /// It refused before writing anything.
    NothingWritten,
    /// No usable answer: it may or may not have committed.
    Unknown,
}

/// The child's answer to [`ChildOp::Which`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Opens {
    First,
    Second,
    Neither,
    NoVault,
    Unknown,
}

/// The unprivileged database half of a rotation.
pub(crate) trait Rewrapper {
    fn rotate(&mut self, old: &Key32, new: &Key32) -> Rotated;
    fn which(&mut self, a: &Key32, b: &Key32) -> Opens;
}

pub fn run(rotate: bool, config: Option<PathBuf>) -> ExitCode {
    if !require_root() {
        return ExitCode::from(1);
    }
    harden();
    let cfg = match crate::server_cmd::load_config(config.as_deref()) {
        Ok(c) => c,
        Err(code) => return code,
    };
    crate::db_cmd::init_tracing();
    let mut child = ChildProcess {
        config: config.clone(),
    };
    finish(
        "vault init",
        init(
            &cfg,
            &mut child,
            rotate,
            &rerun_hint(config.as_deref()),
            &Paths::system(),
        ),
    )
}

/// The command a user re-runs to finish or retry a rotation, keeping
/// `--config` when it was given (another config may name another database).
pub(crate) fn rerun_hint(config: Option<&std::path::Path>) -> String {
    match config {
        Some(c) => format!(
            "sudo aio-ops vault init --rotate-unlock --config {}",
            shell_quote(&c.to_string_lossy())
        ),
        None => "sudo aio-ops vault init --rotate-unlock".to_owned(),
    }
}

/// `s` as one shell word for a copy and paste: as written when it holds only
/// characters no shell treats specially, else in single quotes (a `'` inside
/// written as `'\''`).
fn shell_quote(s: &str) -> String {
    let plain = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+=:@,%".contains(&b));
    if plain {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn init(
    cfg: &Config,
    rw: &mut dyn Rewrapper,
    rotate: bool,
    rerun: &str,
    paths: &Paths,
) -> anyhow::Result<Outcome> {
    let mut out = Vec::new();
    let cred = match creds::existing(paths) {
        None => {
            if let Some(file) = &cfg.vault.unlock_key_file {
                return Ok(Outcome::Failed(format!(
                    "The config sets vault.unlock_key_file ({}), and the server reads the key \
                     from there. Remove that setting first if you want a systemd credential \
                     instead.",
                    file.display()
                )));
            }
            let cred = creds::create(paths, &Key32::random())?;
            out.push(format!(
                "Created the unlock key {} ({}).",
                cred.path.display(),
                cred.describe()
            ));
            cred
        }
        Some(cred) if !rotate => {
            out.push(format!(
                "Kept the unlock key {}. To replace it, run: aio-ops vault init --rotate-unlock",
                cred.path.display()
            ));
            cred
        }
        Some(cred) => match rotate_credential(rw, &cred, rerun)? {
            Some(msg) => {
                out.push(msg);
                cred
            }
            None => {
                return Ok(Outcome::Failed(
                    "The unlock key was not rotated; nothing changed.".to_owned(),
                ));
            }
        },
    };
    // From here on the key is in place: a failure says what was already done.
    if let Err(e) = apply_units(paths, cred.kind, &mut out) {
        out.push(format!(
            "{e:#}. The unlock key is in place; restart the server by hand: \
             systemctl daemon-reload && systemctl restart {SERVER_UNIT}"
        ));
        return Ok(Outcome::Failed(out.join("\n")));
    }
    Ok(Outcome::Done(out.join("\n")))
}

/// Writes the drop-ins, reloads systemd and restarts a running server.
fn apply_units(paths: &Paths, kind: creds::Kind, out: &mut Vec<String>) -> anyhow::Result<()> {
    creds::write_dropins(paths, kind)?;
    out.push(format!(
        "Wrote {}.",
        paths.dropin_dir.join(creds::DROPIN_NAME).display()
    ));
    if !creds::systemctl(&["daemon-reload"])? {
        bail!("systemctl daemon-reload failed");
    }
    // try-restart: a server left stopped on purpose (install.sh does not
    // start one with the placeholder public_url) stays stopped.
    if !creds::systemctl(&["try-restart", SERVER_UNIT])? {
        bail!("systemctl try-restart {SERVER_UNIT} failed");
    }
    if creds::systemctl(&["is-active", "--quiet", SERVER_UNIT])? {
        out.push(format!("Restarted {SERVER_UNIT}; it reads the key now."));
    } else {
        out.push(format!(
            "{SERVER_UNIT} is not running; it reads the key when it starts: \
             systemctl enable --now {SERVER_UNIT}"
        ));
    }
    Ok(())
}

/// Rotates `cred` under the store lock (see the module docs). `Some(message)`
/// when the credential now holds a key that opens the vault and differs from
/// before; `None` when nothing changed (the child printed why).
///
/// "No vault" is never proof here: the child creates an empty database when
/// the config points somewhere else, so it never leads to a promote or to a
/// staged key being deleted.
pub(crate) fn rotate_credential(
    rw: &mut dyn Rewrapper,
    cred: &Credential,
    rerun: &str,
) -> anyhow::Result<Option<String>> {
    let _lock = creds::lock_store(cred)?;
    let old = creds::read(cred).context("cannot read the current unlock key")?;
    if let Some(left) = creds::leftover_stage(cred) {
        let interrupted = || {
            format!(
                "{} is left from an interrupted rotation, and it could not be checked \
                 against the vault. Nothing was changed and both files are kept. Check the \
                 database is in place (and the same --config is used), then run `{rerun}` \
                 again; if the vault is sealed, stop the server and run \
                 `sudo aio-ops vault recover` with your recovery kit.",
                left.path.display()
            )
        };
        let staged_key = match creds::read(&left) {
            Ok(k) => k,
            Err(_) => bail!(interrupted()),
        };
        match rw.which(&old, &staged_key) {
            Opens::Second => {
                creds::promote(&left, cred)?;
                return Ok(Some(format!(
                    "Finished an interrupted rotation: {} now holds the key that opens the \
                     vault ({}).",
                    cred.path.display(),
                    cred.describe()
                )));
            }
            // The vault does not depend on the leftover: drop it, rotate afresh.
            Opens::First => creds::discard(&left)?,
            Opens::NoVault => bail!(
                "{} is left from an interrupted rotation, and the database this command \
                 opened has no vault, so it cannot tell whether the vault needs that key. \
                 Nothing was changed and both files are kept. Check the data directory and \
                 --config are the server's, then run `{rerun}` again. The leftover is safe \
                 to delete by hand only once the server, restarted so it reads the current \
                 key (systemctl restart {SERVER_UNIT}), reports a vault state other than \
                 sealed (GET /api/vault/status or the Vault page): then the current key \
                 opens the vault. While it reports sealed, keep the leftover: it may be \
                 the key the vault needs.",
                left.path.display()
            ),
            Opens::Neither | Opens::Unknown => bail!(interrupted()),
        }
    }
    let new = Key32::random();
    let staged = creds::stage(cred, &new)?;
    let rotated = match rw.rotate(&old, &new) {
        Rotated::Committed => true,
        Rotated::NothingWritten => false,
        Rotated::Unknown => match rw.which(&old, &new) {
            Opens::Second => true,
            Opens::First => false,
            Opens::NoVault | Opens::Neither | Opens::Unknown => bail!(
                "The rotation did not report back and its result could not be checked. \
                 {} is kept; run `{rerun}` again to finish or undo it.",
                staged.path.display()
            ),
        },
    };
    if !rotated {
        creds::discard(&staged)?;
        return Ok(None);
    }
    creds::promote(&staged, cred).with_context(|| {
        format!(
            "the vault now opens with the key in {}; run `{rerun}` again to move it \
             into place",
            staged.path.display()
        )
    })?;
    Ok(Some(format!(
        "Rotated the unlock key {} ({}).",
        cred.path.display(),
        cred.describe()
    )))
}

/// [`Rewrapper`] that runs `aio-ops vault rotate-unlock-child`.
struct ChildProcess {
    config: Option<PathBuf>,
}

impl ChildProcess {
    /// The child's exit code, `None` when it gave none.
    fn call(&self, op: &str, a: &Key32, b: &Key32) -> Option<u8> {
        let exe = std::env::current_exe().ok()?;
        let mut cmd = Command::new(exe);
        cmd.args(["vault", "rotate-unlock-child", "--op", op]);
        if let Some(c) = &self.config {
            cmd.arg("--config").arg(c);
        }
        let mut child = cmd.stdin(Stdio::piped()).spawn().ok()?;
        if let Some(mut stdin) = child.stdin.take() {
            // A failed write leaves the child short of 64 bytes: it writes
            // nothing and exits 2, which reads as unknown.
            let _ = stdin
                .write_all(a.expose())
                .and_then(|()| stdin.write_all(b.expose()));
        }
        let status = child.wait().ok()?;
        status.code().and_then(|c| u8::try_from(c).ok())
    }
}

impl Rewrapper for ChildProcess {
    fn rotate(&mut self, old: &Key32, new: &Key32) -> Rotated {
        match self.call("rotate", old, new) {
            Some(EXIT_COMMITTED) => Rotated::Committed,
            Some(EXIT_NOTHING_WRITTEN) => Rotated::NothingWritten,
            _ => Rotated::Unknown,
        }
    }

    fn which(&mut self, a: &Key32, b: &Key32) -> Opens {
        match self.call("which", a, b) {
            Some(EXIT_FIRST_OPENS) => Opens::First,
            Some(EXIT_SECOND_OPENS) => Opens::Second,
            Some(EXIT_NEITHER_OPENS) => Opens::Neither,
            Some(EXIT_NO_VAULT) => Opens::NoVault,
            _ => Opens::Unknown,
        }
    }
}

/// `aio-ops vault rotate-unlock-child --op …`: reads two 32-byte keys from
/// standard input, drops root and answers with an exit code.
pub fn run_child(op: ChildOp, config: Option<PathBuf>) -> ExitCode {
    harden();
    let (a, b) = match read_two_keys() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("vault rotate-unlock-child: {e:#}");
            return ExitCode::from(2);
        }
    };
    let cfg = match crate::server_cmd::load_config(config.as_deref()) {
        Ok(c) => c,
        Err(code) => return code,
    };
    crate::db_cmd::init_tracing();
    let result = prepare(&cfg).and_then(|actor| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(anyhow::Error::from)?
            .block_on(async {
                let db = open_as(cfg, actor).await?;
                Ok(match op {
                    ChildOp::Rotate => match rotate_in(&db, &a, &b).await? {
                        (Rotated::Committed, _) => EXIT_COMMITTED,
                        (Rotated::NothingWritten, msg) => {
                            eprintln!("{msg}");
                            EXIT_NOTHING_WRITTEN
                        }
                        // Never claim "nothing written" without knowing it.
                        (Rotated::Unknown, _) => 1,
                    },
                    ChildOp::Which => match which_in(&db, &a, &b).await? {
                        Opens::First => EXIT_FIRST_OPENS,
                        Opens::Second => EXIT_SECOND_OPENS,
                        Opens::Neither => EXIT_NEITHER_OPENS,
                        Opens::NoVault => EXIT_NO_VAULT,
                        Opens::Unknown => 1,
                    },
                })
            })
    });
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("vault rotate-unlock-child: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn read_two_keys() -> anyhow::Result<(Key32, Key32)> {
    let fd = std::io::stdin().as_fd().try_clone_to_owned()?;
    let mut buf = Zeroizing::new([0u8; 65]);
    let mut n = 0;
    let mut file = File::from(fd);
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e).context("cannot read the keys"),
        }
    }
    anyhow::ensure!(n == 64, "expected two 32-byte keys on standard input");
    let a = Key32::from_slice(&buf[..32]).map_err(|_| anyhow::anyhow!("bad key"))?;
    let b = Key32::from_slice(&buf[32..64]).map_err(|_| anyhow::anyhow!("bad key"))?;
    Ok((a, b))
}

/// Rewraps the unlock slot from `old` to `new` and audits it, in one
/// `BEGIN IMMEDIATE` transaction. `NothingWritten` (with the reason) when it
/// refuses; an error before the commit rolls back, an error from the commit
/// itself leaves the outcome unknown (the parent checks with [`which_in`]).
pub(crate) async fn rotate_in(
    db: &CliDb,
    old: &Key32,
    new: &Key32,
) -> anyhow::Result<(Rotated, String)> {
    let mut conn = db.pool.acquire().await?;
    rotate_on(db, &mut conn, old, new).await
}

/// [`rotate_in`] on one connection: made [`durable`] for the transaction,
/// handed back at the pool's `synchronous=NORMAL` on every path, and after a
/// commit the WAL is checkpointed so the old slot's bytes leave the files.
async fn rotate_on(
    db: &CliDb,
    conn: &mut SqliteConnection,
    old: &Key32,
    new: &Key32,
) -> anyhow::Result<(Rotated, String)> {
    durable(conn).await?;
    let result = rotate_tx(db, conn, old, new).await;
    // Outside any transaction here: a refusal rolled back, and a dropped
    // transaction's rollback runs before this statement on the connection.
    let _ = aio_ops_db::sqlx::query("PRAGMA synchronous=NORMAL")
        .execute(&mut *conn)
        .await;
    if matches!(result, Ok((Rotated::Committed, _))) {
        // Best effort (C42): the commit stands whatever the checkpoint does.
        let _ = vault_db::checkpoint_truncate(conn).await;
    }
    result
}

async fn rotate_tx(
    db: &CliDb,
    conn: &mut SqliteConnection,
    old: &Key32,
    new: &Key32,
) -> anyhow::Result<(Rotated, String)> {
    let now = db.clock.now().unix_timestamp();
    let by = format!("cli:{}", db.actor);
    let mut tx = conn
        .begin_with("BEGIN IMMEDIATE")
        .await
        .context("cannot start a write transaction")?;
    let refused = match meta::get(&mut tx).await?.map(|r| r.state) {
        // An empty database is no proof the old key is unused: this child
        // may have opened (and created) another database than the server's.
        None => Some(
            "This database has no vault, so there is nothing to rewrap. Check the data \
             directory and --config; the existing unlock key is kept.",
        ),
        Some(MetaState::NeedsRecoveryKit) => Some(KIT_FIRST),
        Some(_) => match keyring::rotate_unlock(&mut tx, old, new, now, &by).await {
            Ok(Some(_keys)) => None,
            Ok(None) => Some("The vault disappeared while rotating."),
            Err(KeyringError::WrongUnlockKey) => Some(
                "The current unlock key does not open this vault, so it cannot be rotated. \
                 Stop the server and run `sudo aio-ops vault recover` with your recovery kit.",
            ),
            Err(e) => return Err(anyhow::Error::from(e).context("cannot rotate the unlock key")),
        },
    };
    if let Some(msg) = refused {
        tx.rollback().await.context("cannot roll back")?;
        return Ok((Rotated::NothingWritten, msg.to_owned()));
    }
    db.record_in(&mut tx, ROTATED, None, json!({ "slot": "unlock" }))
        .await?;
    // With synchronous=FULL the commit reaches the disk before this returns,
    // so the parent's rename (fsynced) never outlives a lost commit.
    tx.commit().await.context("cannot commit")?;
    Ok((
        Rotated::Committed,
        "Rewrapped the vault keys under the new unlock key.".to_owned(),
    ))
}

/// Readies a connection for the rotation's transaction:
/// - `synchronous=FULL`: the pool runs WAL with `synchronous=NORMAL`, where a
///   commit can be lost on power failure, and the rotation's commit must be
///   durable before the old key file is replaced;
/// - `secure_delete=ON` (C42, [`vault_db::enable_secure_delete`]): the
///   replaced unlock slot's bytes are zeroed, not left in free space. It
///   stays on for the connection's life (only slower).
pub(crate) async fn durable(conn: &mut SqliteConnection) -> anyhow::Result<()> {
    aio_ops_db::sqlx::query("PRAGMA synchronous=FULL")
        .execute(&mut *conn)
        .await
        .context("cannot make the commit durable")?;
    vault_db::enable_secure_delete(conn)
        .await
        .context("cannot turn on secure delete")?;
    Ok(())
}

/// Which of `a` and `b` opens the vault. Reads only.
pub(crate) async fn which_in(db: &CliDb, a: &Key32, b: &Key32) -> anyhow::Result<Opens> {
    let mut c = db.pool.acquire().await?;
    if meta::get(&mut c).await?.is_none() {
        return Ok(Opens::NoVault);
    }
    for (key, answer) in [(a, Opens::First), (b, Opens::Second)] {
        match keyring::load(&mut c, key).await {
            Ok(Some(_)) => return Ok(answer),
            Ok(None) => return Ok(Opens::NoVault),
            Err(KeyringError::WrongUnlockKey) => {}
            Err(e) => return Err(anyhow::Error::from(e).context("cannot read the keyring")),
        }
    }
    Ok(Opens::Neither)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    use super::scrub_tests::{files_contain, unlock_blobs};
    use crate::vault::creds::{Kind, existing};

    async fn audit_rows(db: &CliDb, action: &str) -> Vec<(String, Option<String>)> {
        aio_ops_db::sqlx::query_as(
            "SELECT actor_kind, actor_id FROM audit_log WHERE action = ? ORDER BY rowid",
        )
        .bind(action)
        .fetch_all(&db.pool)
        .await
        .unwrap()
    }

    /// The child's work done in-process on a temporary database, with fault
    /// injection.
    struct InProcess {
        rt: tokio::runtime::Runtime,
        db: CliDb,
        /// Commit, then answer as if the child died before reporting.
        commit_then_vanish: bool,
    }

    impl InProcess {
        fn new(dir: &Path) -> Self {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let db = rt
                .block_on(crate::db_cmd::open(Config {
                    data_dir: dir.join("data"),
                    ..Config::default()
                }))
                .unwrap();
            Self {
                rt,
                db,
                commit_then_vanish: false,
            }
        }

        fn init_ready(&self, uk: &Key32) {
            self.rt.block_on(async {
                let mut c = self.db.pool.acquire().await.unwrap();
                let keys = keyring::init(&mut c, uk, 1, "system").await.unwrap();
                keyring::add_recovery(&mut c, &keys, &Key32::random(), 2, "owner")
                    .await
                    .unwrap();
            });
        }

        fn opens(&self, uk: &Key32) -> bool {
            self.rt.block_on(async {
                let mut c = self.db.pool.acquire().await.unwrap();
                keyring::load(&mut c, uk).await.unwrap_or(None).is_some()
            })
        }
    }

    impl Rewrapper for InProcess {
        fn rotate(&mut self, old: &Key32, new: &Key32) -> Rotated {
            match self.rt.block_on(rotate_in(&self.db, old, new)) {
                Ok((Rotated::Committed, _)) if self.commit_then_vanish => Rotated::Unknown,
                Ok((r, _)) => r,
                Err(_) => Rotated::Unknown,
            }
        }

        fn which(&mut self, a: &Key32, b: &Key32) -> Opens {
            self.rt
                .block_on(which_in(&self.db, a, b))
                .unwrap_or(Opens::Unknown)
        }
    }

    /// A plain credential holding `key` in a temporary store.
    fn plain_cred(dir: &Path, key: &Key32) -> Credential {
        let p = Paths {
            encrypted_dir: dir.join("credstore.encrypted"),
            plain_dir: dir.join("credstore"),
            dropin_dir: dir.join("dropins"),
        };
        std::fs::create_dir_all(&p.plain_dir).unwrap();
        let path = p.plain_dir.join(aio_ops_vault::unlock::CREDENTIAL_NAME);
        std::fs::write(&path, key.expose()).unwrap();
        existing(&p).unwrap()
    }

    const RERUN: &str = "sudo aio-ops vault init --rotate-unlock";

    fn held(cred: &Credential) -> Key32 {
        creds::read(cred).unwrap()
    }

    #[test]
    fn rotate_in_rewraps_and_audits_as_cli() {
        let dir = tempfile::tempdir().unwrap();
        let w = InProcess::new(dir.path());
        let (uk1, uk2) = (Key32::random(), Key32::random());
        w.init_ready(&uk1);
        w.rt.block_on(async {
            let (r, msg) = rotate_in(&w.db, &Key32::random(), &uk2).await.unwrap();
            assert_eq!(r, Rotated::NothingWritten);
            assert!(msg.contains("vault recover"), "{msg}");
            assert!(audit_rows(&w.db, ROTATED).await.is_empty());
            let (r, _) = rotate_in(&w.db, &uk1, &uk2).await.unwrap();
            assert_eq!(r, Rotated::Committed);
            assert_eq!(
                audit_rows(&w.db, ROTATED).await,
                [("cli".to_owned(), Some(w.db.actor.clone()))]
            );
        });
        assert!(w.opens(&uk2) && !w.opens(&uk1));
    }

    #[test]
    fn rotate_refuses_before_the_recovery_kit() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = InProcess::new(dir.path());
        let uk = Key32::random();
        w.rt.block_on(async {
            let mut c = w.db.pool.acquire().await.unwrap();
            keyring::init(&mut c, &uk, 1, "system").await.unwrap();
        });
        let cred = plain_cred(dir.path(), &uk);
        assert_eq!(rotate_credential(&mut w, &cred, RERUN).unwrap(), None);
        assert_eq!(held(&cred).expose(), uk.expose(), "credential untouched");
        assert_eq!(creds::leftover_stage(&cred), None, "staged key deleted");
        assert!(w.opens(&uk));
        let (r, msg) =
            w.rt.block_on(rotate_in(&w.db, &uk, &Key32::random()))
                .unwrap();
        assert_eq!((r, msg.as_str()), (Rotated::NothingWritten, KIT_FIRST));
    }

    #[test]
    fn rotation_promotes_on_commit() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = InProcess::new(dir.path());
        let uk = Key32::random();
        w.init_ready(&uk);
        let cred = plain_cred(dir.path(), &uk);
        let msg = rotate_credential(&mut w, &cred, RERUN).unwrap().unwrap();
        assert!(msg.starts_with("Rotated"), "{msg}");
        let now = held(&cred);
        assert_ne!(now.expose(), uk.expose());
        assert!(w.opens(&now));
        assert_eq!(creds::leftover_stage(&cred), None);
    }

    /// The child commits but its answer is lost: the parent checks which key
    /// opens the vault and promotes, never deleting the only good key.
    #[test]
    fn unknown_child_answer_after_commit_still_promotes() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = InProcess::new(dir.path());
        let uk = Key32::random();
        w.init_ready(&uk);
        w.commit_then_vanish = true;
        let cred = plain_cred(dir.path(), &uk);
        assert!(rotate_credential(&mut w, &cred, RERUN).unwrap().is_some());
        assert!(w.opens(&held(&cred)));
        assert_eq!(creds::leftover_stage(&cred), None);
    }

    /// The parent dies after the child's commit and before the rename: the
    /// re-run finds the staged key, sees it opens the vault and promotes it.
    #[test]
    fn crash_after_commit_then_rerun_finishes_the_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = InProcess::new(dir.path());
        let uk = Key32::random();
        w.init_ready(&uk);
        let cred = plain_cred(dir.path(), &uk);
        // The first run, up to the crash: staged, child committed, no rename.
        let new = Key32::random();
        let staged = creds::stage(&cred, &new).unwrap();
        assert_eq!(w.rotate(&uk, &new), Rotated::Committed);
        assert!(w.opens(&new) && !w.opens(&uk));
        // The re-run.
        let msg = rotate_credential(&mut w, &cred, RERUN).unwrap().unwrap();
        assert!(msg.starts_with("Finished an interrupted rotation"), "{msg}");
        assert_eq!(held(&cred).expose(), new.expose());
        assert!(!staged.path.exists());
        assert!(w.opens(&held(&cred)));
    }

    /// A staged key left before any commit is dropped (the old key still
    /// opens the vault) and a fresh rotation runs.
    #[test]
    fn crash_before_commit_then_rerun_rotates_afresh() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = InProcess::new(dir.path());
        let uk = Key32::random();
        w.init_ready(&uk);
        let cred = plain_cred(dir.path(), &uk);
        let stale = Key32::random();
        creds::stage(&cred, &stale).unwrap();
        let msg = rotate_credential(&mut w, &cred, RERUN).unwrap().unwrap();
        assert!(msg.starts_with("Rotated"), "{msg}");
        let now = held(&cred);
        assert_ne!(now.expose(), uk.expose());
        assert_ne!(now.expose(), stale.expose());
        assert!(w.opens(&now));
        assert_eq!(creds::leftover_stage(&cred), None);
    }

    /// Neither key opens the vault: refuse, touch nothing.
    #[test]
    fn leftover_that_cannot_be_checked_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = InProcess::new(dir.path());
        let uk = Key32::random();
        w.init_ready(&uk);
        let cred = plain_cred(dir.path(), &Key32::random());
        let staged = creds::stage(&cred, &Key32::random()).unwrap();
        let before = held(&staged);
        let err = rotate_credential(&mut w, &cred, RERUN)
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("interrupted rotation"), "{err}");
        assert_eq!(held(&staged).expose(), before.expose());
        assert_eq!(cred.kind, Kind::Plain);
    }

    /// An empty database (another --config, say) is no proof: the existing
    /// credential is kept and the staged key is dropped unused.
    #[test]
    fn rotate_without_keyring_keeps_the_credential() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = InProcess::new(dir.path());
        let uk = Key32::random();
        let cred = plain_cred(dir.path(), &uk);
        assert_eq!(rotate_credential(&mut w, &cred, RERUN).unwrap(), None);
        assert_eq!(held(&cred).expose(), uk.expose());
        assert_eq!(creds::leftover_stage(&cred), None);
        let (r, msg) =
            w.rt.block_on(rotate_in(&w.db, &uk, &Key32::random()))
                .unwrap();
        assert_eq!(r, Rotated::NothingWritten);
        assert!(msg.contains("no vault"), "{msg}");
        w.rt.block_on(async {
            assert!(audit_rows(&w.db, ROTATED).await.is_empty());
        });
    }

    /// A leftover checked against an empty database is kept, never deleted.
    #[test]
    fn leftover_against_an_empty_database_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let mut w = InProcess::new(dir.path());
        let uk = Key32::random();
        let cred = plain_cred(dir.path(), &uk);
        let staged = creds::stage(&cred, &Key32::random()).unwrap();
        let before = held(&staged);
        let err = rotate_credential(
            &mut w,
            &cred,
            "sudo aio-ops vault init --rotate-unlock --config /etc/aio-ops/other.toml",
        )
        .err()
        .unwrap()
        .to_string();
        assert!(err.contains("interrupted rotation"), "{err}");
        assert!(err.contains("--config /etc/aio-ops/other.toml"), "{err}");
        // It says exactly when deleting the leftover by hand is safe.
        assert!(err.contains("has no vault"), "{err}");
        assert!(err.contains("safe to delete"), "{err}");
        assert!(err.contains("other than sealed"), "{err}");
        assert!(err.contains(&staged.path.display().to_string()), "{err}");
        assert_eq!(held(&staged).expose(), before.expose());
        assert_eq!(held(&cred).expose(), uk.expose());
    }

    #[test]
    fn rerun_hint_keeps_the_config() {
        assert_eq!(rerun_hint(None), RERUN);
        assert_eq!(
            rerun_hint(Some(Path::new("/etc/aio-ops/x.toml"))),
            "sudo aio-ops vault init --rotate-unlock --config /etc/aio-ops/x.toml"
        );
        // Quoted for a shell paste: a space, and a single quote escaped.
        assert_eq!(
            rerun_hint(Some(Path::new("/etc/aio ops/it's.toml"))),
            "sudo aio-ops vault init --rotate-unlock --config '/etc/aio ops/it'\\''s.toml'"
        );
        assert_eq!(
            rerun_hint(Some(Path::new("/tmp/$(id);x"))),
            "sudo aio-ops vault init --rotate-unlock --config '/tmp/$(id);x'"
        );
    }

    async fn pragma(c: &mut aio_ops_db::sqlx::SqliteConnection, name: &str) -> i64 {
        let q = match name {
            "synchronous" => "PRAGMA synchronous",
            "secure_delete" => "PRAGMA secure_delete",
            other => panic!("{other}"),
        };
        aio_ops_db::sqlx::query_scalar(q)
            .fetch_one(c)
            .await
            .unwrap()
    }

    #[test]
    fn rotation_commits_on_a_full_synchronous_connection() {
        let dir = tempfile::tempdir().unwrap();
        let w = InProcess::new(dir.path());
        w.rt.block_on(async {
            let mut c = w.db.pool.acquire().await.unwrap();
            durable(&mut c).await.unwrap();
            assert_eq!(pragma(&mut c, "synchronous").await, 2, "FULL");
            assert_eq!(pragma(&mut c, "secure_delete").await, 1, "C42");
            let mut other = w.db.pool.acquire().await.unwrap();
            assert_eq!(
                pragma(&mut other, "synchronous").await,
                1,
                "the pool itself stays NORMAL"
            );
        });
    }

    /// Refusals and commits alike hand the connection back at NORMAL.
    #[test]
    fn rotation_returns_the_connection_at_normal() {
        let dir = tempfile::tempdir().unwrap();
        let w = InProcess::new(dir.path());
        let uk = Key32::random();
        w.rt.block_on(async {
            let mut c = w.db.pool.acquire().await.unwrap();
            // No vault, then the kit is missing, then a commit.
            let (r, _) = rotate_on(&w.db, &mut c, &uk, &Key32::random())
                .await
                .unwrap();
            assert_eq!(r, Rotated::NothingWritten);
            assert_eq!(pragma(&mut c, "synchronous").await, 1);
            let keys = keyring::init(&mut c, &uk, 1, "system").await.unwrap();
            let (r, _) = rotate_on(&w.db, &mut c, &uk, &Key32::random())
                .await
                .unwrap();
            assert_eq!(r, Rotated::NothingWritten);
            assert_eq!(pragma(&mut c, "synchronous").await, 1);
            keyring::add_recovery(&mut c, &keys, &Key32::random(), 2, "owner")
                .await
                .unwrap();
            let (r, _) = rotate_on(&w.db, &mut c, &uk, &Key32::random())
                .await
                .unwrap();
            assert_eq!(r, Rotated::Committed);
            assert_eq!(pragma(&mut c, "synchronous").await, 1);
        });
    }

    /// C42: the old unlock slot's wrapped keys leave the database files (the
    /// freed space is zeroed and the WAL checkpointed away).
    #[test]
    fn rotation_scrubs_the_old_unlock_slot_from_the_files() {
        let dir = tempfile::tempdir().unwrap();
        let w = InProcess::new(dir.path());
        let uk = Key32::random();
        w.init_ready(&uk);
        let data = dir.path().join("data");
        let old = w.rt.block_on(unlock_blobs(&w.db));
        assert_eq!(old.len(), 2);
        for b in &old {
            assert!(files_contain(&data, b), "the blob is on disk before");
        }
        let (r, _) =
            w.rt.block_on(rotate_in(&w.db, &uk, &Key32::random()))
                .unwrap();
        assert_eq!(r, Rotated::Committed);
        for b in &old {
            assert!(
                !files_contain(&data, b),
                "an old unlock blob is still on disk"
            );
        }
    }
}

/// Test helpers shared with `recover`'s tests.
#[cfg(test)]
pub(crate) mod scrub_tests {
    use std::path::Path;

    use crate::db_cmd::CliDb;

    /// The unlock slot's wrapped keys.
    pub(crate) async fn unlock_blobs(db: &CliDb) -> Vec<Vec<u8>> {
        aio_ops_db::sqlx::query_scalar("SELECT wrapped FROM vault_keyring WHERE slot = 'unlock'")
            .fetch_all(&db.pool)
            .await
            .unwrap()
    }

    /// True when any file in `dir` (the database, its WAL and SHM) holds `needle`.
    pub(crate) fn files_contain(dir: &Path, needle: &[u8]) -> bool {
        std::fs::read_dir(dir).unwrap().any(|e| {
            let path = e.unwrap().path();
            path.is_file()
                && std::fs::read(&path)
                    .unwrap()
                    .windows(needle.len())
                    .any(|w| w == needle)
        })
    }
}
