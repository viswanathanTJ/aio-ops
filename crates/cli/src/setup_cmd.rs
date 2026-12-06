//! `aio-ops setup-token`: a fresh first-run setup link, from the server's shell.

use std::path::PathBuf;
use std::process::ExitCode;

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
    // earlier link, stores the new one and writes the audit entry. If the entry
    // cannot be written, no link is issued.
    let mut tx = db.tx().await?;
    let token = match setup::issue_token_in(&mut tx, now).await {
        Ok(t) => t,
        Err(AuthError::Conflict(_)) => return Ok(Outcome::AlreadyComplete),
        Err(e) => return Err(anyhow::Error::new(e).context("cannot issue the setup link")),
    };
    db.record_in(&mut tx, "setup.token_issued", None, serde_json::json!({}))
        .await?;
    tx.commit().await.context("cannot commit the setup link")?;
    let url = setup::link(&db.config.public_url, &token);
    Ok(Outcome::Issued(format!(
        "Setup link (valid 30 minutes): {url}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aio_ops_db::sqlx;

    #[tokio::test]
    async fn issue_rolls_back_when_the_audit_entry_fails() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().join("data"),
            ..Config::default()
        };
        let db = db_cmd::open(config.clone()).await.unwrap();
        let now = now_unix(&*db.clock);
        let earlier = setup::issue_token(&db.pool, now).await.unwrap();
        sqlx::query(
            "CREATE TRIGGER block_audit BEFORE INSERT ON audit_log \
             BEGIN SELECT RAISE(ABORT, 'blocked'); END",
        )
        .execute(&db.pool)
        .await
        .unwrap();
        let err = issue(config, "tester".to_owned()).await.err();
        let text = format!(
            "{:#}",
            err.expect("the command must fail, printing no link")
        );
        assert!(text.contains("audit entry"), "{text}");
        let mut c = db.pool.acquire().await.unwrap();
        assert!(
            setup::check_token(&mut c, &earlier, now).await.unwrap(),
            "the earlier link is not retired"
        );
        let tokens: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM setup_tokens")
            .fetch_one(&mut *c)
            .await
            .unwrap();
        assert_eq!(tokens, 1, "no new link was stored");
    }
}
