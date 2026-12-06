//! `aio-ops allowlist`: break-glass editing of the IP allowlist.

use std::path::PathBuf;
use std::process::ExitCode;

use aio_ops_auth::token::now_unix;
use aio_ops_auth::{AuthError, allowlist};
use anyhow::Context;
use clap::Subcommand;

use crate::db_cmd::{CliDb, Outcome, run_command};
use crate::rfc3339;

#[derive(Debug, Subcommand)]
pub enum AllowlistCmd {
    /// Add an IP address or CIDR range to the allowlist.
    ///
    /// Break-glass: run as root over SSH. Works while the server runs; the
    /// change applies to the next request.
    Add {
        /// An IP address or CIDR range, like 203.0.113.7 or 203.0.113.0/24.
        ip_or_cidr: String,
        /// A note shown next to the entry (at most 200 characters).
        #[arg(long)]
        note: Option<String>,
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// List the allowlist.
    ///
    /// Break-glass: run as root over SSH. Works while the server runs. An
    /// empty list lets every IP in.
    List {
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Remove an entry, by range or by id.
    ///
    /// Break-glass: run as root over SSH. Works while the server runs. Use it
    /// to get back in after a self-block: removing the last entry opens the
    /// panel to every IP.
    Remove {
        /// The range (any form that names it) or the entry id shown in the panel.
        ip_or_cidr_or_id: String,
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

pub fn run(cmd: AllowlistCmd) -> ExitCode {
    match cmd {
        AllowlistCmd::Add {
            ip_or_cidr,
            note,
            config,
        } => run_command("allowlist add", config, |db| add(db, ip_or_cidr, note)),
        AllowlistCmd::List { config } => run_command("allowlist list", config, list),
        AllowlistCmd::Remove {
            ip_or_cidr_or_id,
            config,
        } => run_command("allowlist remove", config, |db| {
            remove(db, ip_or_cidr_or_id)
        }),
    }
}

async fn add(db: CliDb, input: String, note: Option<String>) -> anyhow::Result<Outcome> {
    let net = match allowlist::parse_entry(&input) {
        Ok(n) => n,
        Err(AuthError::Validation(m)) => return Ok(Outcome::Usage(m)),
        Err(e) => return Err(e.into()),
    };
    let note = match allowlist::clean_note(note.as_deref()) {
        Ok(n) => n,
        Err(AuthError::Validation(m)) => return Ok(Outcome::Usage(m)),
        Err(e) => return Err(e.into()),
    };
    let now = now_unix(&*db.clock);
    let mut tx = db.tx().await?;
    let entry = match allowlist::add(&mut tx, net, note, &db.actor, now).await {
        Ok(e) => e,
        Err(AuthError::Conflict(m)) => return Ok(Outcome::Failed(m)),
        Err(e) => return Err(e.into()),
    };
    tx.commit().await.context("cannot commit the change")?;
    db.record(
        "allowlist.added",
        Some(entry.id.clone()),
        serde_json::json!({ "cidr": entry.cidr }),
    )
    .await?;
    Ok(Outcome::Done(format!("Added {}", entry.cidr)))
}

async fn list(db: CliDb) -> anyhow::Result<Outcome> {
    let mut c = db.pool.acquire().await?;
    let entries = allowlist::list(&mut c).await?;
    if entries.is_empty() {
        return Ok(Outcome::Done(
            "The allowlist is empty: every IP is allowed.".to_owned(),
        ));
    }
    let lines = entries
        .iter()
        .map(|e| {
            Ok(format!(
                "{}\t{}\t{}",
                e.cidr,
                e.note.as_deref().unwrap_or_default(),
                rfc3339(e.created_at)?
            ))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(Outcome::Done(lines.join("\n")))
}

async fn remove(db: CliDb, input: String) -> anyhow::Result<Outcome> {
    let net = allowlist::parse_entry(&input).ok().map(|n| n.to_string());
    let mut tx = db.tx().await?;
    let entries = allowlist::list(&mut tx).await?;
    let Some(entry) = entries
        .iter()
        .find(|e| e.id == input || net.as_deref() == Some(e.cidr.as_str()))
    else {
        return Ok(Outcome::Failed(format!(
            "No allowlist entry matches {input}."
        )));
    };
    if !allowlist::remove(&mut tx, &entry.id).await? {
        return Ok(Outcome::Failed(format!(
            "No allowlist entry matches {input}."
        )));
    }
    tx.commit().await.context("cannot commit the change")?;
    db.record(
        "allowlist.removed",
        Some(entry.id.clone()),
        serde_json::json!({ "cidr": entry.cidr }),
    )
    .await?;
    Ok(Outcome::Done(format!("Removed {}", entry.cidr)))
}
