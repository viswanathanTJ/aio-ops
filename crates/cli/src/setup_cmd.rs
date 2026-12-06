//! `aio-ops setup-token`: a fresh first-run setup link, from the server's shell.

use std::path::PathBuf;
use std::process::ExitCode;

use aio_ops_audit::{ActorKind, AuditEntry, AuditResult};
use aio_ops_auth::{AuthError, setup, token::now_unix};
use aio_ops_core::Config;
use anyhow::Context;

use crate::db_cmd::{self, init_tracing};
use crate::server_cmd::load_config;

pub fn run_setup_token(config: Option<PathBuf>) -> ExitCode {
    let cfg = match load_config(config.as_deref()) {
        Ok(c) => c,
        Err(code) => return code,
    };
    init_tracing();
    // Drop root before any worker thread exists (see `db_cmd::run_command`).
    let actor = match db_cmd::prepare(&cfg) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("setup-token: {e:#}");
            return ExitCode::from(1);
        }
    };
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|rt| rt.block_on(issue(cfg, actor)));
    match result {
        Ok(Outcome::Issued(line)) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Ok(Outcome::AlreadyComplete) => {
            eprintln!("Setup is already complete.");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("setup-token: {e:#}");
            ExitCode::from(1)
        }
    }
}

enum Outcome {
    Issued(String),
    AlreadyComplete,
}

async fn issue(config: Config, actor: String) -> anyhow::Result<Outcome> {
    let db = db_cmd::open_as(config, actor).await?;
    let now = now_unix(&*db.clock);
    // One IMMEDIATE transaction: it checks that setup is open, retires every
    // earlier link and stores the new one.
    let token = match setup::issue_token(&db.pool, now).await {
        Ok(t) => t,
        Err(AuthError::Conflict(_)) => return Ok(Outcome::AlreadyComplete),
        Err(e) => return Err(anyhow::Error::new(e).context("cannot issue the setup link")),
    };
    db.audit
        .append(AuditEntry {
            actor_kind: ActorKind::Cli,
            actor_id: Some(db.actor.clone()),
            ip: None,
            user_agent: None,
            action: "setup.token_issued".to_owned(),
            target: None,
            summary: serde_json::json!({}),
            result: AuditResult::Ok,
        })
        .await
        .context("cannot write the audit entry")?;
    let url = setup::link(&db.config.public_url, &token);
    Ok(Outcome::Issued(format!(
        "Setup link (valid 30 minutes): {url}"
    )))
}
