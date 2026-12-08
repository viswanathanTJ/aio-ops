// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `aio-ops vault init [--rotate-unlock]` and its unprivileged half.
//!
//! Rotation needs root before and after the database work (to read the old
//! credential, then to swap in the new one and restart the server) and the
//! server user for the database work itself. Dropping root cannot be undone
//! and `fork` needs `unsafe`, so the parent runs this binary again as
//! `vault rotate-unlock-child`, which drops root and passes both keys over
//! standard input (never argv or the environment). The new credential is
//! staged first and moved into place only once the child has rewrapped the
//! keys; if the child fails, the staged file is deleted and nothing changed.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use aio_ops_core::Config;
use aio_ops_vault::crypto::Key32;
use aio_ops_vault::keyring::{self, KeyringError};
use anyhow::{Context, bail};
use serde_json::json;
use zeroize::Zeroizing;

use super::creds::{self, Credential, Paths, SERVER_UNIT};
use super::{finish, harden, require_root};
use crate::db_cmd::{CliDb, Outcome, run_command};

/// Audit action of a rotation (not in the plan's list; see the task report).
pub(crate) const ROTATED: &str = "vault.unlock_key_rotated";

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
    finish(
        "vault init",
        init(&cfg, config.as_deref(), rotate, &Paths::system()),
    )
}

fn init(
    cfg: &Config,
    config: Option<&Path>,
    rotate: bool,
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
        Some(cred) => match rotate_credential(config, &cred)? {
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
    creds::write_dropins(paths, cred.kind)?;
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
    Ok(Outcome::Done(out.join("\n")))
}

/// Stages a new key, has the child rewrap the keyring, then moves the new
/// key into place. `None` when the child refused (its message is printed).
fn rotate_credential(config: Option<&Path>, cred: &Credential) -> anyhow::Result<Option<String>> {
    let old = creds::read(cred).context("cannot read the current unlock key")?;
    let new = Key32::random();
    let staged = creds::stage(cred, &new)?;
    let child = run_child_process(config, &old, &new);
    drop((old, new));
    match child {
        Ok(true) => {}
        Ok(false) => {
            let _ = std::fs::remove_file(&staged);
            return Ok(None);
        }
        Err(e) => {
            let _ = std::fs::remove_file(&staged);
            return Err(e);
        }
    }
    std::fs::rename(&staged, &cred.path).with_context(|| {
        format!(
            "the vault now opens with the key in {}, but it could not be moved to {}; \
             move it there by hand",
            staged.display(),
            cred.path.display()
        )
    })?;
    Ok(Some(format!(
        "Rotated the unlock key {} ({}).",
        cred.path.display(),
        cred.describe()
    )))
}

/// Runs `aio-ops vault rotate-unlock-child` with both keys on its standard
/// input. True when it succeeded.
fn run_child_process(config: Option<&Path>, old: &Key32, new: &Key32) -> anyhow::Result<bool> {
    let exe = std::env::current_exe().context("cannot find this program")?;
    let mut cmd = Command::new(exe);
    cmd.args(["vault", "rotate-unlock-child"]);
    if let Some(c) = config {
        cmd.arg("--config").arg(c);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .spawn()
        .context("cannot start the rotation")?;
    let fed = {
        let mut stdin = child.stdin.take().context("no pipe to the rotation")?;
        stdin
            .write_all(old.expose())
            .and_then(|()| stdin.write_all(new.expose()))
    };
    let status = child.wait().context("the rotation did not finish")?;
    fed.context("cannot pass the keys to the rotation")?;
    Ok(status.success())
}

/// `aio-ops vault rotate-unlock-child`: reads the old and new key (64 bytes)
/// from standard input, drops root and rewraps the unlock slot.
pub fn run_child(config: Option<PathBuf>) -> ExitCode {
    harden();
    let (old, new) = match read_two_keys() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("vault rotate-unlock-child: {e:#}");
            return ExitCode::from(2);
        }
    };
    run_command("vault init", config, move |db| async move {
        rotate_in(&db, &old, &new).await
    })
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
    let old = Key32::from_slice(&buf[..32]).map_err(|_| anyhow::anyhow!("bad key"))?;
    let new = Key32::from_slice(&buf[32..64]).map_err(|_| anyhow::anyhow!("bad key"))?;
    Ok((old, new))
}

/// Rewraps the unlock slot from `old` to `new` and audits it, in one
/// `BEGIN IMMEDIATE` transaction.
pub(crate) async fn rotate_in(db: &CliDb, old: &Key32, new: &Key32) -> anyhow::Result<Outcome> {
    let now = db.clock.now().unix_timestamp();
    let by = format!("cli:{}", db.actor);
    let mut tx = db.tx().await?;
    match keyring::rotate_unlock(&mut tx, old, new, now, &by).await {
        Ok(Some(_keys)) => {
            db.record_in(&mut tx, ROTATED, None, json!({ "slot": "unlock" }))
                .await?;
            tx.commit().await.context("cannot commit")?;
            Ok(Outcome::Done(
                "Rewrapped the vault keys under the new unlock key.".to_owned(),
            ))
        }
        Ok(None) => Ok(Outcome::Done(
            "The vault has no keys yet; the server creates them under the new key.".to_owned(),
        )),
        Err(KeyringError::WrongUnlockKey) => Ok(Outcome::Failed(
            "The current unlock key does not open this vault, so it cannot be rotated. \
             Stop the server and run `sudo aio-ops vault recover` with your recovery kit."
                .to_owned(),
        )),
        Err(e) => Err(anyhow::Error::from(e).context("cannot rotate the unlock key")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn cli_db(dir: &Path) -> CliDb {
        crate::db_cmd::open(Config {
            data_dir: dir.join("data"),
            ..Config::default()
        })
        .await
        .unwrap()
    }

    async fn audit_rows(db: &CliDb, action: &str) -> Vec<(String, Option<String>)> {
        aio_ops_db::sqlx::query_as(
            "SELECT actor_kind, actor_id FROM audit_log WHERE action = ? ORDER BY rowid",
        )
        .bind(action)
        .fetch_all(&db.pool)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn rotate_in_rewraps_and_audits_as_cli() {
        let dir = tempfile::tempdir().unwrap();
        let db = cli_db(dir.path()).await;
        let (uk1, uk2) = (Key32::random(), Key32::random());
        let mut c = db.pool.acquire().await.unwrap();
        keyring::init(&mut c, &uk1, 1, "system").await.unwrap();
        drop(c);

        let wrong = rotate_in(&db, &Key32::random(), &uk2).await.unwrap();
        assert!(matches!(wrong, Outcome::Failed(m) if m.contains("vault recover")));
        assert!(audit_rows(&db, ROTATED).await.is_empty());

        let done = rotate_in(&db, &uk1, &uk2).await.unwrap();
        assert!(matches!(done, Outcome::Done(_)));
        let mut c = db.pool.acquire().await.unwrap();
        assert!(keyring::load(&mut c, &uk2).await.unwrap().is_some());
        assert!(matches!(
            keyring::load(&mut c, &uk1).await,
            Err(KeyringError::WrongUnlockKey)
        ));
        let rows = audit_rows(&db, ROTATED).await;
        assert_eq!(rows, [("cli".to_owned(), Some(db.actor.clone()))]);
    }

    #[tokio::test]
    async fn rotate_in_without_keyring_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let db = cli_db(dir.path()).await;
        let out = rotate_in(&db, &Key32::random(), &Key32::random())
            .await
            .unwrap();
        assert!(matches!(out, Outcome::Done(_)));
        assert!(audit_rows(&db, ROTATED).await.is_empty());
    }
}
