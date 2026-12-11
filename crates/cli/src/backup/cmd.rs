// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! `aio-ops backup ls|run|snapshots`: break-glass commands on the database
//! (M0 §6): run as root, they drop to the server user, open the database
//! directly and audit as the operator.

use std::collections::HashMap;
use std::time::Duration;

use aio_ops_backup::repo::{destinations, plans, runs, snapshots};
use aio_ops_backup::{PlanRow, RunRow, RunState, RunTrigger, run};
use anyhow::Context;
use serde_json::{Value, json};

use crate::db_cmd::{CliDb, Outcome};
use crate::rfc3339;

/// How often `run --wait` reads the run.
pub const WAIT_POLL: Duration = Duration::from_secs(2);
/// After this long still `queued`, `run --wait` hints that the server may
/// not be running.
pub const QUEUED_HINT_AFTER: Duration = Duration::from_secs(60);

/// How `run --wait` waits.
#[derive(Debug, Clone, Copy)]
pub struct Wait {
    /// Time between reads of the run.
    pub every: Duration,
    /// Give up (exit 1) after this long; the run itself is left as is.
    pub timeout: Option<Duration>,
    /// Print the "server may not be running" hint once the run has been
    /// queued this long.
    pub hint_after: Duration,
}

impl Wait {
    /// `--wait [--timeout <secs>]` as the command line gives it.
    #[must_use]
    pub fn cli(timeout_secs: Option<u64>) -> Self {
        Self {
            every: WAIT_POLL,
            timeout: timeout_secs.map(Duration::from_secs),
            hint_after: QUEUED_HINT_AFTER,
        }
    }
}

fn time_or_dash(t: Option<i64>) -> anyhow::Result<String> {
    t.map_or_else(|| Ok("-".to_owned()), rfc3339)
}

fn schedule(p: &PlanRow) -> String {
    match (p.schedule_kind.as_str(), &p.cron, p.interval_min) {
        ("cron", Some(c), _) => format!("cron {c} {}", p.timezone),
        ("changed", _, Some(m)) => format!("when changed (every {m} min)"),
        (k, _, _) => k.to_owned(),
    }
}

/// Columns padded to their widest cell, two spaces apart.
fn table<const N: usize>(rows: &[[String; N]]) -> String {
    let mut widths = [0usize; N];
    for row in rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    rows.iter()
        .map(|row| {
            let cells: Vec<String> = row
                .iter()
                .zip(widths)
                .map(|(cell, w)| format!("{cell:<w$}"))
                .collect();
            cells.join("  ").trim_end().to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn run_json(r: &RunRow) -> Value {
    json!({
        "id": r.id,
        "trigger": r.trigger.as_str(),
        "state": r.state.as_str(),
        "skip_reason": r.skip_reason,
        "queued_at": r.queued_at,
        "started_at": r.started_at,
        "ended_at": r.ended_at,
        "error": r.error,
    })
}

/// `aio-ops backup ls`: the plans, their schedule and their last run.
///
/// # Errors
/// When the database cannot be read.
pub async fn ls(db: &CliDb, as_json: bool) -> anyhow::Result<Outcome> {
    let mut c = db.pool.acquire().await?;
    let mut items = Vec::new();
    for p in plans::list(&mut c).await? {
        let dests: Vec<String> = plans::destinations_of(&mut c, &p.id)
            .await?
            .into_iter()
            .map(|d| d.label)
            .collect();
        let last = runs::last_for_plan(&mut c, &p.id).await?;
        items.push((p, dests, last));
    }
    if as_json {
        let v: Vec<Value> = items
            .iter()
            .map(|(p, dests, last)| {
                json!({
                    "id": p.id,
                    "name": p.name,
                    "kind": p.kind,
                    "enabled": p.enabled,
                    "schedule": schedule(p),
                    "next_run_at": p.next_run_at,
                    "destinations": dests,
                    "last_run": last.as_ref().map(run_json),
                })
            })
            .collect();
        return Ok(Outcome::Done(serde_json::to_string_pretty(&v)?));
    }
    let mut rows = vec![[
        "NAME".to_owned(),
        "KIND".to_owned(),
        "ENABLED".to_owned(),
        "SCHEDULE".to_owned(),
        "NEXT RUN".to_owned(),
        "LAST RUN".to_owned(),
        "DESTINATIONS".to_owned(),
    ]];
    for (p, dests, last) in &items {
        let last = match last {
            Some(r) => format!(
                "{} {}",
                r.state.as_str(),
                time_or_dash(r.ended_at.or(r.started_at).or(Some(r.queued_at)))?
            ),
            None => "never".to_owned(),
        };
        rows.push([
            p.name.clone(),
            p.kind.clone(),
            if p.enabled { "yes" } else { "no" }.to_owned(),
            schedule(p),
            time_or_dash(p.next_run_at)?,
            last,
            if dests.is_empty() {
                "none".to_owned()
            } else {
                dests.join(", ")
            },
        ]);
    }
    Ok(Outcome::Done(table(&rows)))
}

fn is_final(s: RunState) -> bool {
    !matches!(s, RunState::Queued | RunState::Running)
}

/// `aio-ops backup run <plan>`: queues a run with trigger `cli` and audits
/// `backup.run_requested` in one `BEGIN IMMEDIATE` transaction. The
/// server's scheduler starts it. With `wait`, reads the run every
/// `wait.every` until it is final: `Done` for succeeded or skipped,
/// `Failed` otherwise, and `Failed` when `wait.timeout` passes first (the
/// run is left queued or running).
///
/// # Errors
/// When the database cannot be written (nothing is left queued).
pub async fn run_plan(db: &CliDb, plan: &str, wait: Option<Wait>) -> anyhow::Result<Outcome> {
    let found = {
        let mut c = db.pool.acquire().await?;
        plans::get_by_name(&mut c, plan).await?
    };
    let Some(plan) = found else {
        return Ok(Outcome::Failed(format!(
            "No plan named {plan}. `aio-ops backup ls` lists them."
        )));
    };
    let now = db.clock.now().unix_timestamp();
    let mut tx = db.tx().await?;
    let row = run::enqueue_in(&mut tx, &plan.id, RunTrigger::Cli, Some(&db.actor), now)
        .await
        .context("cannot queue the run")?;
    db.record_in(
        &mut tx,
        "backup.run_requested",
        Some(plan.id.clone()),
        json!({
            "plan": plan.name,
            "run_id": row.id,
            "trigger": RunTrigger::Cli.as_str(),
            "state": row.state.as_str(),
        }),
    )
    .await?;
    tx.commit().await.context("cannot commit the run")?;

    if row.state == RunState::Skipped {
        return Ok(Outcome::Done(format!(
            "Plan {} already has a run queued or running; run {} was recorded as skipped.",
            plan.name, row.id
        )));
    }
    let Some(wait) = wait else {
        return Ok(Outcome::Done(format!(
            "Queued run {} of plan {}. The server starts it within a minute; \
             `aio-ops backup ls` shows how it went.",
            row.id, plan.name
        )));
    };
    eprintln!(
        "Queued run {} of plan {}; waiting for it.",
        row.id, plan.name
    );
    let started = tokio::time::Instant::now();
    let mut hinted = false;
    loop {
        tokio::time::sleep(wait.every).await;
        let r = {
            let mut c = db.pool.acquire().await?;
            runs::get(&mut c, &row.id)
                .await?
                .context("the run disappeared")?
        };
        if !is_final(r.state) {
            let waited = started.elapsed();
            if !hinted && r.state == RunState::Queued && waited >= wait.hint_after {
                hinted = true;
                eprintln!(
                    "Run {} is still queued after {} s; is the AIO Ops server running \
                     (systemctl status aio-ops-server)?",
                    r.id,
                    waited.as_secs()
                );
            }
            if wait.timeout.is_some_and(|t| waited >= t) {
                return Ok(Outcome::Failed(format!(
                    "Gave up waiting after {} s; run {} is still {}.",
                    waited.as_secs(),
                    r.id,
                    r.state.as_str()
                )));
            }
            continue;
        }
        let detail = r
            .error
            .as_deref()
            .or(r.skip_reason.as_deref())
            .map(|d| format!(": {d}"))
            .unwrap_or_default();
        let text = format!("Run {} {}{detail}", r.id, r.state.as_str());
        return Ok(match r.state {
            RunState::Succeeded | RunState::Skipped => Outcome::Done(text),
            _ => Outcome::Failed(text),
        });
    }
}

fn human_bytes(b: Option<i64>) -> String {
    let Some(b) = b else {
        return "-".to_owned();
    };
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < units.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", units[u])
    }
}

/// `aio-ops backup snapshots`: the snapshot cache (refreshed by the server
/// after each run), newest first, optionally of one plan and destination.
///
/// # Errors
/// When the database cannot be read.
pub async fn snapshots(
    db: &CliDb,
    plan: Option<&str>,
    destination: Option<&str>,
    as_json: bool,
) -> anyhow::Result<Outcome> {
    let mut c = db.pool.acquire().await?;
    let plan_names: HashMap<String, String> = plans::list(&mut c)
        .await?
        .into_iter()
        .map(|p| (p.id, p.name))
        .collect();
    let dest_labels: HashMap<String, String> = destinations::list(&mut c)
        .await?
        .into_iter()
        .map(|d| (d.id, d.label))
        .collect();
    let plan_id = match plan {
        None => None,
        Some(name) => match plan_names.iter().find(|(_, n)| *n == name) {
            Some((id, _)) => Some(id.clone()),
            None => return Ok(Outcome::Failed(format!("No plan named {name}."))),
        },
    };
    let dest_id = match destination {
        None => None,
        Some(label) => match dest_labels.iter().find(|(_, l)| *l == label) {
            Some((id, _)) => Some(id.clone()),
            None => return Ok(Outcome::Failed(format!("No destination named {label}."))),
        },
    };
    let rows: Vec<_> = snapshots::list(&mut c)
        .await?
        .into_iter()
        .filter(|s| plan_id.is_none() || s.plan_id == plan_id)
        .filter(|s| dest_id.as_ref().is_none_or(|d| *d == s.destination_id))
        .collect();
    let plan_of = |s: &aio_ops_backup::SnapshotRow| {
        s.plan_id
            .as_ref()
            .and_then(|id| plan_names.get(id).cloned())
    };
    let dest_of = |s: &aio_ops_backup::SnapshotRow| {
        dest_labels
            .get(&s.destination_id)
            .cloned()
            .unwrap_or_else(|| s.destination_id.clone())
    };
    if as_json {
        let v: Vec<Value> = rows
            .iter()
            .map(|s| {
                json!({
                    "id": s.id,
                    "restic_id": s.restic_id,
                    "time": s.time,
                    "plan": plan_of(s),
                    "destination": dest_of(s),
                    "paths": serde_json::from_str::<Value>(&s.paths).unwrap_or(Value::Null),
                    "tags": serde_json::from_str::<Value>(&s.tags).unwrap_or(Value::Null),
                    "bytes_total": s.bytes_total,
                    "bytes_new": s.bytes_new,
                    "files": s.files,
                    "error_count": s.error_count,
                    "pinned": s.pinned,
                })
            })
            .collect();
        return Ok(Outcome::Done(serde_json::to_string_pretty(&v)?));
    }
    if rows.is_empty() {
        return Ok(Outcome::Done("No snapshots.".to_owned()));
    }
    let mut out = vec![[
        "ID".to_owned(),
        "TIME".to_owned(),
        "PLAN".to_owned(),
        "DESTINATION".to_owned(),
        "SIZE".to_owned(),
        "FILES".to_owned(),
        "PINNED".to_owned(),
    ]];
    for s in &rows {
        out.push([
            s.restic_id.chars().take(8).collect(),
            rfc3339(s.time)?,
            plan_of(s).unwrap_or_else(|| "-".to_owned()),
            dest_of(s),
            human_bytes(s.bytes_total),
            s.files.map_or_else(|| "-".to_owned(), |f| f.to_string()),
            if s.pinned { "yes" } else { "no" }.to_owned(),
        ]);
    }
    Ok(Outcome::Done(table(&out)))
}
