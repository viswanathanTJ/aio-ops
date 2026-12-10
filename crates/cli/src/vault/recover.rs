// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `aio-ops vault recover`: opens the recovery slot with the kit and rewraps
//! the Vault's keys under this host's unlock key.
//!
//! Order: root, server stopped (R12), this host's unlock key (root-only
//! files), the kit (echo off), then drop to the server user and write the new
//! unlock slot plus `vault.recovered` in one `BEGIN IMMEDIATE` transaction.

use std::path::PathBuf;
use std::process::ExitCode;

use aio_ops_db::sqlx::Connection;
use aio_ops_vault::crypto::Key32;
use aio_ops_vault::db as vault_db;
use aio_ops_vault::keyring::{self, KeyringError};
use aio_ops_vault::kit::{KitError, decode_kit};
use aio_ops_vault::tty;
use anyhow::Context;
use serde_json::json;

use super::creds::{self, Paths, SERVER_UNIT};
use super::{finish, harden, require_root};
use crate::db_cmd::{CliDb, Outcome, open_as, prepare};

const ACTION: &str = "vault.recovered";

/// Printed when the server still answers.
pub(crate) const STOP_FIRST: &str = "Stop the server first: systemctl stop aio-ops-server";
/// Printed when this host has no unlock key.
const NO_UNLOCK_KEY: &str = "This host has no vault unlock key yet. Run `sudo aio-ops vault init`, \
     stop the server (systemctl stop aio-ops-server), then run this again.";

pub fn run(config: Option<PathBuf>) -> ExitCode {
    if !require_root() {
        return ExitCode::from(1);
    }
    harden();
    let cfg = match crate::server_cmd::load_config(config.as_deref()) {
        Ok(c) => c,
        Err(code) => return code,
    };
    crate::db_cmd::init_tracing();
    if creds::server_running(&cfg) {
        eprintln!("{STOP_FIRST}");
        return ExitCode::from(1);
    }
    let uk = match creds::host_unlock_key(&Paths::system(), &cfg) {
        Ok(Some(k)) => k,
        Ok(None) => {
            eprintln!("{NO_UNLOCK_KEY}");
            return ExitCode::from(1);
        }
        Err(e) => {
            eprintln!("vault recover: {e:#}");
            return ExitCode::from(1);
        }
    };
    let rk = {
        let line = match tty::read_line_no_echo("Recovery kit: ") {
            Ok(l) => l,
            Err(e) => {
                eprintln!("vault recover: {e}");
                return ExitCode::from(1);
            }
        };
        match parse_kit(&line) {
            Ok(k) => k,
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(1);
            }
        }
    };
    let actor = match prepare(&cfg) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("vault recover: {e:#}");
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
                recover_in(&db, &rk, &uk).await
            })
        });
    finish("vault recover", result)
}

/// The kit as a key, or what to tell the user. The message never repeats
/// the input.
pub(crate) fn parse_kit(s: &str) -> Result<Key32, &'static str> {
    decode_kit(s).map_err(|e| match e {
        KitError::Checksum => {
            "That recovery kit has a typo: its checksum does not match. Check it and try again."
        }
        KitError::Format => {
            "That is not a recovery kit: expected 54 letters and digits in groups of 4."
        }
    })
}

/// Opens the recovery slot with `rk`, rewraps the unlock slot under `uk` and
/// audits `vault.recovered` (actor `cli`, the operator), in one transaction.
pub(crate) async fn recover_in(db: &CliDb, rk: &Key32, uk: &Key32) -> anyhow::Result<Outcome> {
    let now = db.clock.now().unix_timestamp();
    let by = format!("cli:{}", db.actor);
    // C42: the replaced unlock slot's bytes are zeroed, then checkpointed
    // out of the WAL after the commit.
    let mut conn = db.pool.acquire().await?;
    vault_db::enable_secure_delete(&mut conn)
        .await
        .context("cannot turn on secure delete")?;
    let mut tx = conn
        .begin_with("BEGIN IMMEDIATE")
        .await
        .context("cannot start a write transaction")?;
    let refused = match keyring::recover(&mut tx, rk, uk, now, &by).await {
        Ok(_keys) => None,
        Err(KeyringError::NotSetUp) => Some("This database has no vault to recover."),
        Err(KeyringError::NoRecoveryKit) => {
            Some("This vault never had a recovery kit, so it cannot be recovered with one.")
        }
        Err(KeyringError::WrongRecoveryKey) => Some(
            "That recovery kit does not open this vault. Check that it belongs to this database.",
        ),
        Err(KeyringError::Corrupt) => Some("The vault keyring in this database is damaged."),
        Err(e) => return Err(anyhow::Error::from(e).context("cannot recover the vault")),
    };
    if let Some(msg) = refused {
        tx.rollback().await.context("cannot roll back")?;
        return Ok(Outcome::Failed(msg.to_owned()));
    }
    db.record_in(&mut tx, ACTION, None, json!({ "slot": "unlock" }))
        .await?;
    tx.commit().await.context("cannot commit")?;
    // Best effort: the commit stands whatever the checkpoint does.
    let _ = vault_db::checkpoint_truncate(&mut conn).await;
    Ok(Outcome::Done(format!(
        "Recovered: the vault keys are wrapped under this host's unlock key.\n\
         Next: systemctl start {SERVER_UNIT}"
    )))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use aio_ops_core::Config;
    use aio_ops_vault::kit::encode_kit;

    use super::*;

    async fn cli_db(dir: &Path) -> CliDb {
        crate::db_cmd::open(Config {
            data_dir: dir.join("data"),
            ..Config::default()
        })
        .await
        .unwrap()
    }

    async fn audit_rows(db: &CliDb) -> Vec<(String, Option<String>, String)> {
        aio_ops_db::sqlx::query_as(
            "SELECT actor_kind, actor_id, summary FROM audit_log WHERE action = ? ORDER BY rowid",
        )
        .bind(ACTION)
        .fetch_all(&db.pool)
        .await
        .unwrap()
    }

    /// Changes one checksum character so the checksum, and only it, fails.
    fn with_bad_checksum(kit: &str) -> String {
        let mut chars: Vec<char> = kit.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == 'A' { 'B' } else { 'A' };
        chars.into_iter().collect()
    }

    #[test]
    fn recover_rejects_bad_kit_checksum() {
        let kit = encode_kit(&Key32::random());
        let bad = with_bad_checksum(&kit);
        let msg = parse_kit(&bad).err().unwrap();
        assert!(msg.contains("checksum"), "{msg}");
        assert!(
            !msg.contains(bad.as_str()) && !msg.contains(&bad[..9]),
            "{msg}"
        );
        let msg = parse_kit("not a kit").err().unwrap();
        assert!(msg.contains("not a recovery kit"), "{msg}");
        assert!(parse_kit(&kit.to_lowercase()).is_ok());
    }

    #[tokio::test]
    async fn recover_in_rewraps_under_host_key_and_audits_as_cli() {
        let dir = tempfile::tempdir().unwrap();
        let db = cli_db(dir.path()).await;
        let (old_uk, new_uk, rk) = (Key32::random(), Key32::random(), Key32::random());
        let mut c = db.pool.acquire().await.unwrap();
        let keys = keyring::init(&mut c, &old_uk, 1, "system").await.unwrap();
        keyring::add_recovery(&mut c, &keys, &rk, 2, "owner")
            .await
            .unwrap();
        drop(c);

        let wrong = recover_in(&db, &Key32::random(), &new_uk).await.unwrap();
        assert!(matches!(wrong, Outcome::Failed(m) if m.contains("does not open")));
        assert!(audit_rows(&db).await.is_empty(), "a refusal writes nothing");

        let done = recover_in(&db, &rk, &new_uk).await.unwrap();
        assert!(matches!(&done, Outcome::Done(m) if m.contains("systemctl start")));
        let mut c = db.pool.acquire().await.unwrap();
        let loaded = keyring::load(&mut c, &new_uk).await.unwrap().unwrap();
        assert_eq!(loaded.verifier(), keys.verifier());
        assert!(matches!(
            keyring::load(&mut c, &old_uk).await,
            Err(KeyringError::WrongUnlockKey)
        ));
        let rows = audit_rows(&db).await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "cli");
        assert_eq!(rows[0].1.as_deref(), Some(db.actor.as_str()));
        assert_eq!(rows[0].2, r#"{"slot":"unlock"}"#);
    }

    /// C42: the replaced unlock slot leaves the database files.
    #[tokio::test]
    async fn recover_scrubs_the_old_unlock_slot_from_the_files() {
        use crate::vault::init::scrub_tests::{files_contain, unlock_blobs};
        let dir = tempfile::tempdir().unwrap();
        let db = cli_db(dir.path()).await;
        let rk = Key32::random();
        let mut c = db.pool.acquire().await.unwrap();
        let keys = keyring::init(&mut c, &Key32::random(), 1, "system")
            .await
            .unwrap();
        keyring::add_recovery(&mut c, &keys, &rk, 2, "owner")
            .await
            .unwrap();
        drop(c);
        let data = dir.path().join("data");
        let old = unlock_blobs(&db).await;
        assert_eq!(old.len(), 2);
        assert!(old.iter().all(|b| files_contain(&data, b)));
        let done = recover_in(&db, &rk, &Key32::random()).await.unwrap();
        assert!(matches!(done, Outcome::Done(_)));
        for b in &old {
            assert!(
                !files_contain(&data, b),
                "an old unlock blob is still on disk"
            );
        }
    }

    #[tokio::test]
    async fn recover_in_refuses_without_vault_or_kit() {
        let dir = tempfile::tempdir().unwrap();
        let db = cli_db(dir.path()).await;
        let out = recover_in(&db, &Key32::random(), &Key32::random())
            .await
            .unwrap();
        assert!(matches!(out, Outcome::Failed(m) if m.contains("no vault")));
        let uk = Key32::random();
        let mut c = db.pool.acquire().await.unwrap();
        keyring::init(&mut c, &uk, 1, "system").await.unwrap();
        drop(c);
        let out = recover_in(&db, &Key32::random(), &uk).await.unwrap();
        assert!(matches!(out, Outcome::Failed(m) if m.contains("never had a recovery kit")));
        assert!(audit_rows(&db).await.is_empty());
    }
}
