// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `aio-ops vault status`: the Vault's state from the database alone (as the
//! server user). Only the running server knows whether its unlock key opens
//! the keyring, so `sealed` never shows here.

use std::path::PathBuf;
use std::process::ExitCode;

use aio_ops_vault::repo::meta;

use crate::db_cmd::{CliDb, Outcome, run_command};

pub fn run(config: Option<PathBuf>) -> ExitCode {
    run_command("vault status", config, |db| async move {
        status_text(&db).await.map(Outcome::Done)
    })
}

async fn status_text(db: &CliDb) -> anyhow::Result<String> {
    let mut c = db.pool.acquire().await?;
    let row = meta::get(&mut c).await?;
    // Only the stub's rows: other formats in the table are not the stub's.
    let stub: i64 = aio_ops_db::sqlx::query_scalar(
        "SELECT COUNT(*) FROM sealed_secrets WHERE format = 'stub/v1'",
    )
    .fetch_one(&mut *c)
    .await?;
    let (state, mode, kit) = match row {
        None => ("not_set_up", "auto".to_owned(), "none".to_owned()),
        Some(r) => (
            r.state.as_str(),
            r.mode,
            match r.recovery_kit_at {
                Some(at) => crate::rfc3339(at)?,
                None => "none".to_owned(),
            },
        ),
    };
    Ok(format!(
        "State: {state}\nMode: {mode}\nRecovery kit: {kit}\nStub rows: {stub}"
    ))
}
