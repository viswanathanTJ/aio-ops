//! `aio-ops user`: break-glass account recovery.

use std::path::PathBuf;
use std::process::ExitCode;

use aio_ops_auth::token::now_unix;
use aio_ops_auth::{breakglass, enrol, passkeys, users};
use clap::Subcommand;

use crate::db_cmd::{CliDb, Outcome, run_command};
use crate::rfc3339;

#[derive(Debug, Subcommand)]
pub enum UserCmd {
    /// List the users.
    ///
    /// Break-glass: run as root over SSH. Works while the server runs.
    List {
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Reset a user's passkeys and print a link to enrol new ones.
    ///
    /// Break-glass: run as root over SSH. Works while the server runs. It
    /// deletes the user's passkeys and recovery codes, signs them out
    /// everywhere and prints a single-use link, valid 30 minutes, where they
    /// register a new passkey. Any earlier link stops working.
    ResetPasskeys {
        /// The user's username.
        username: String,
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

pub fn run(cmd: UserCmd) -> ExitCode {
    match cmd {
        UserCmd::List { config } => run_command("user list", config, list),
        UserCmd::ResetPasskeys { username, config } => {
            run_command("user reset-passkeys", config, |db| {
                reset_passkeys(db, username)
            })
        }
    }
}

fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

async fn list(db: CliDb) -> anyhow::Result<Outcome> {
    let mut c = db.pool.acquire().await?;
    let mut rows = vec![[
        "USERNAME".to_owned(),
        "ROLE".to_owned(),
        "PASSKEYS".to_owned(),
        "PASSWORD".to_owned(),
        "TOTP".to_owned(),
        "CREATED".to_owned(),
    ]];
    for u in users::list(&mut c).await? {
        rows.push([
            u.username.clone(),
            u.role.as_str().to_owned(),
            passkeys::count(&mut c, &u.id).await?.to_string(),
            yes_no(u.has_password).to_owned(),
            yes_no(u.totp_enabled).to_owned(),
            rfc3339(u.created_at)?,
        ]);
    }
    let mut widths = [0usize; 6];
    for row in &rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let lines: Vec<String> = rows
        .iter()
        .map(|row| {
            let cells: Vec<String> = row
                .iter()
                .zip(widths)
                .map(|(cell, w)| format!("{cell:<w$}"))
                .collect();
            cells.join("  ").trim_end().to_owned()
        })
        .collect();
    Ok(Outcome::Done(lines.join("\n")))
}

async fn reset_passkeys(db: CliDb, username: String) -> anyhow::Result<Outcome> {
    let user = {
        let mut c = db.pool.acquire().await?;
        users::by_username(&mut c, &username).await?
    };
    let Some(user) = user else {
        return Ok(Outcome::Failed(format!("No user named {username}.")));
    };
    let now = now_unix(&*db.clock);
    let token = breakglass::reset_passkeys(&db.pool, &user.id, &db.actor, now).await?;
    // The reset has committed: a failed audit must not hide the only copy of the
    // link, so it is reported on stderr and the link is still printed.
    if let Err(e) = db
        .record(
            "user.passkeys_reset",
            Some(user.id.clone()),
            serde_json::json!({ "username": user.username }),
        )
        .await
    {
        eprintln!("warning: the reset is done but its audit entry was not written: {e:#}");
    }
    let url = enrol::link(&db.config.public_url, &token);
    Ok(Outcome::Done(format!(
        "Enrolment link (valid 30 minutes, single use): {url}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aio_ops_auth::Role;
    use aio_ops_core::Config;

    #[tokio::test]
    async fn reset_prints_the_link_even_when_the_audit_entry_fails() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().join("data"),
            ..Config::default()
        };
        let db = crate::db_cmd::open(config).await.unwrap();
        let now = now_unix(&*db.clock);
        {
            let mut c = db.pool.acquire().await.unwrap();
            users::create(&mut c, "alice", "Alice", None, Role::Owner, now)
                .await
                .unwrap();
            // Make the audit append fail after the reset has committed.
            aio_ops_db::sqlx::query("DROP TABLE audit_log")
                .execute(&mut *c)
                .await
                .unwrap();
        }
        match reset_passkeys(db, "alice".to_owned()).await.unwrap() {
            Outcome::Done(text) => assert!(text.contains("Enrolment link"), "{text}"),
            _ => panic!("the link must still be printed"),
        }
    }
}
