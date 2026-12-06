//! `aio-ops audit`: break-glass verification and export of the audit log.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use aio_ops_audit::AuditFilter;
use aio_ops_audit::export::{CSV_HEADER, JsonArrayWriter, csv_row};
use anyhow::Context;
use clap::{Subcommand, ValueEnum};
use futures_util::StreamExt;

use crate::db_cmd::{CliDb, Outcome, run_command};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    Json,
    Csv,
}

impl ExportFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum AuditCmd {
    /// Check the audit log's hash chain.
    ///
    /// Break-glass: run as root over SSH. Works while the server runs. Read
    /// only, writes no audit entry. Exits 0 when the chain is intact, 1 when
    /// it is broken.
    Verify {
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Write the whole audit log to stdout.
    ///
    /// Break-glass: run as root over SSH. Works while the server runs. The
    /// export is itself recorded in the audit log.
    Export {
        /// Output format.
        #[arg(long, value_enum)]
        format: ExportFormat,
        /// Path to the config file.
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

pub fn run(cmd: AuditCmd) -> ExitCode {
    match cmd {
        AuditCmd::Verify { config } => run_command("audit verify", config, verify),
        AuditCmd::Export { format, config } => {
            run_command("audit export", config, |db| async move {
                let stdout = std::io::stdout();
                let mut out = std::io::BufWriter::new(stdout.lock());
                export_to(&db, format, &mut out).await?;
                out.flush().context("cannot write to stdout")?;
                Ok(Outcome::Written)
            })
        }
    }
}

async fn verify(db: CliDb) -> anyhow::Result<Outcome> {
    let r = db
        .audit
        .verify()
        .await
        .context("cannot verify the audit log")?;
    if !r.ok {
        let seq = r
            .first_bad_seq
            .context("a broken audit report names no entry")?;
        return Ok(Outcome::Failed(format!(
            "Audit chain broken at entry #{seq} ({} entries checked). Entries from there on can't be trusted.",
            r.checked
        )));
    }
    let mut text = format!("Audit chain intact: {} entries checked.", r.checked);
    if let Some(anchor) = r.anchor_seq {
        text.push_str(&format!(
            " Verified from the retention anchor at entry #{anchor}."
        ));
    }
    Ok(Outcome::Done(text))
}

/// Records `audit.exported`, then streams the whole log to `out`. The record
/// comes first so a failed or cut-off export (broken pipe) is still audited.
async fn export_to(db: &CliDb, format: ExportFormat, out: &mut impl Write) -> anyhow::Result<()> {
    db.record(
        "audit.exported",
        None,
        serde_json::json!({ "format": format.as_str(), "filters": {} }),
    )
    .await?;
    let werr = "cannot write the export";
    let mut entries = db.audit.stream(AuditFilter::default());
    let mut json = JsonArrayWriter::default();
    match format {
        ExportFormat::Csv => out.write_all(CSV_HEADER.as_bytes()).context(werr)?,
        ExportFormat::Json => out.write_all(json.open().as_bytes()).context(werr)?,
    }
    while let Some(entry) = entries.next().await {
        let entry = entry.context("cannot read the audit log")?;
        let text = match format {
            ExportFormat::Csv => csv_row(&entry),
            ExportFormat::Json => json.row(&entry),
        };
        out.write_all(text.as_bytes()).context(werr)?;
    }
    if format == ExportFormat::Json {
        out.write_all(json.close().as_bytes()).context(werr)?;
    }
    out.flush().context(werr)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aio_ops_audit::{ActorKind, AuditEntry, AuditResult};
    use aio_ops_core::Config;
    use aio_ops_db::sqlx;
    use clap::CommandFactory;

    async fn open_db() -> (tempfile::TempDir, CliDb) {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: dir.path().join("data"),
            ..Config::default()
        };
        let db = crate::db_cmd::open(config).await.unwrap();
        (dir, db)
    }

    async fn add(db: &CliDb, action: &str) {
        db.audit
            .append(AuditEntry {
                actor_kind: ActorKind::System,
                actor_id: None,
                ip: None,
                user_agent: None,
                action: action.to_owned(),
                target: None,
                summary: serde_json::json!({}),
                result: AuditResult::Ok,
            })
            .await
            .unwrap();
    }

    fn done(o: Outcome) -> String {
        match o {
            Outcome::Done(t) => t,
            _ => panic!("expected Done"),
        }
    }

    #[tokio::test]
    async fn verify_intact_prints_count() {
        let (_d, db) = open_db().await;
        add(&db, "a.one").await;
        add(&db, "a.two").await;
        assert_eq!(
            done(verify(db).await.unwrap()),
            "Audit chain intact: 2 entries checked."
        );
    }

    #[tokio::test]
    async fn verify_writes_no_audit_row() {
        let (_d, db) = open_db().await;
        add(&db, "a.one").await;
        let count = |db: &CliDb| {
            let pool = db.pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_log")
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };
        let before = count(&db).await;
        let pool = db.pool.clone();
        verify(db).await.unwrap();
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_log")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(before, n);
    }

    #[tokio::test]
    async fn verify_broken_fails_with_seq() {
        let (_d, db) = open_db().await;
        for a in ["a.one", "a.two", "a.three"] {
            add(&db, a).await;
        }
        sqlx::query("DROP TRIGGER audit_no_update")
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE audit_log SET action = 'x.edited' WHERE seq = 2")
            .execute(&db.pool)
            .await
            .unwrap();
        match verify(db).await.unwrap() {
            Outcome::Failed(t) => {
                assert!(t.contains("#2"), "{t}");
                assert!(t.contains("can't be trusted"), "{t}");
            }
            _ => panic!("expected Failed"),
        }
    }

    #[tokio::test]
    async fn verify_after_prune_mentions_anchor() {
        let (_d, db) = open_db().await;
        for a in ["a.one", "a.two", "a.three"] {
            add(&db, a).await;
        }
        let cutoff = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
        let report = db.audit.prune(cutoff).await.unwrap().unwrap();
        let text = done(verify(db).await.unwrap());
        assert!(text.starts_with("Audit chain intact: "), "{text}");
        assert!(
            text.ends_with(&format!(
                " Verified from the retention anchor at entry #{}.",
                report.anchor_seq
            )),
            "{text}"
        );
    }

    #[tokio::test]
    async fn export_csv_writes_header_and_rows() {
        let (_d, db) = open_db().await;
        add(&db, "a.one").await;
        add(&db, "a.two").await;
        let mut out = Vec::new();
        export_to(&db, ExportFormat::Csv, &mut out).await.unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.split("\r\n").filter(|l| !l.is_empty()).collect();
        assert_eq!(format!("{}\r\n", lines[0]), CSV_HEADER);
        assert_eq!(lines.len(), 4);
        assert!(lines[3].contains(",audit.exported,"));
        assert!(lines[1].starts_with("1,") && lines[1].contains(",a.one,"));
        assert!(lines[2].starts_with("2,") && lines[2].contains(",a.two,"));
    }

    #[tokio::test]
    async fn export_json_is_an_array_and_records_exported() {
        let (_d, db) = open_db().await;
        add(&db, "a.one").await;
        let mut out = Vec::new();
        export_to(&db, ExportFormat::Json, &mut out).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let rows = v.as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["action"], "a.one");
        assert_eq!(rows[1]["action"], "audit.exported");
        let (action, kind, summary): (String, String, String) = sqlx::query_as(
            "SELECT action, actor_kind, summary FROM audit_log ORDER BY seq DESC LIMIT 1",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(action, "audit.exported");
        assert_eq!(kind, "cli");
        let s: serde_json::Value = serde_json::from_str(&summary).unwrap();
        assert_eq!(s["format"], "json");
    }

    #[test]
    fn help_lists_audit_commands() {
        let help = crate::Cli::command()
            .find_subcommand_mut("audit")
            .unwrap()
            .render_long_help()
            .to_string();
        assert!(help.contains("verify") && help.contains("export"), "{help}");
        let top = crate::Cli::command().render_long_help().to_string();
        assert!(top.contains("audit"), "{top}");
    }
}
