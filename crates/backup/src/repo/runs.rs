use sqlx::SqliteConnection;

use crate::{DestState, Result, RunState, RunTrigger};

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RunRow {
    pub id: String,
    pub plan_id: String,
    pub trigger: RunTrigger,
    pub requested_by: Option<String>,
    pub state: RunState,
    pub skip_reason: Option<String>,
    pub queued_at: i64,
    pub started_at: Option<i64>,
    pub ended_at: Option<i64>,
    pub bytes_new: Option<i64>,
    pub bytes_total: Option<i64>,
    pub files: Option<i64>,
    pub error: Option<String>,
    pub agent_job_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct RunDestinationRow {
    pub run_id: String,
    pub destination_id: String,
    pub state: DestState,
    pub snapshot_id: Option<String>,
    pub bytes_new: Option<i64>,
    pub duration_ms: Option<i64>,
    pub error: Option<String>,
}

/// The terminal values of a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunFinish {
    pub state: RunState,
    pub ended_at: i64,
    pub bytes_new: Option<i64>,
    pub bytes_total: Option<i64>,
    pub files: Option<i64>,
    /// Redacted by the caller; the column holds at most 2 KB.
    pub error: Option<String>,
    pub skip_reason: Option<String>,
}

const COLS: &str = "id, plan_id, \"trigger\", requested_by, state, skip_reason, queued_at, \
    started_at, ended_at, bytes_new, bytes_total, files, error, agent_job_id";

/// Queues a run and a `pending` row for each enabled destination of the plan.
pub async fn insert_queued(
    db: &mut SqliteConnection,
    plan_id: &str,
    trigger: RunTrigger,
    requested_by: Option<&str>,
    now: i64,
) -> Result<RunRow> {
    let id = crate::ids::new_id();
    sqlx::query(
        "INSERT INTO backup_runs (id, plan_id, \"trigger\", requested_by, state, queued_at) \
         VALUES (?, ?, ?, ?, 'queued', ?)",
    )
    .bind(&id)
    .bind(plan_id)
    .bind(trigger)
    .bind(requested_by)
    .bind(now)
    .execute(&mut *db)
    .await?;
    sqlx::query(
        "INSERT INTO backup_run_destinations (run_id, destination_id, state) \
         SELECT ?, destination_id, 'pending' FROM backup_plan_destinations \
         WHERE plan_id = ? AND enabled = 1",
    )
    .bind(&id)
    .bind(plan_id)
    .execute(&mut *db)
    .await?;
    Ok(get(db, &id).await?.expect("run just inserted"))
}

pub async fn get(db: &mut SqliteConnection, id: &str) -> Result<Option<RunRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM backup_runs WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?)
}

/// Atomically takes the next queued run and marks it `running` at `now`.
/// Requested runs (manual, cli, pre_deploy, pre_restore) go before scheduled
/// ones, each group oldest first.
pub async fn claim_next_queued(db: &mut SqliteConnection, now: i64) -> Result<Option<RunRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "UPDATE backup_runs SET state = 'running', started_at = ? WHERE id = ( \
           SELECT id FROM backup_runs WHERE state = 'queued' \
           ORDER BY (\"trigger\" IN ('schedule', 'changed', 'restore_test')), queued_at, id LIMIT 1) \
         RETURNING {COLS}"
    )))
    .bind(now)
    .fetch_optional(db)
    .await?)
}

/// Records the agent job of a claimed (`running`) run. Returns whether a
/// running run matched.
pub async fn set_running(
    db: &mut SqliteConnection,
    run_id: &str,
    agent_job_id: &str,
) -> Result<bool> {
    let n =
        sqlx::query("UPDATE backup_runs SET agent_job_id = ? WHERE id = ? AND state = 'running'")
            .bind(agent_job_id)
            .bind(run_id)
            .execute(db)
            .await?
            .rows_affected();
    Ok(n > 0)
}

/// Writes the terminal state of a queued or running run.
pub async fn finish(db: &mut SqliteConnection, run_id: &str, f: &RunFinish) -> Result<bool> {
    let n = sqlx::query(
        "UPDATE backup_runs SET state = ?, ended_at = ?, bytes_new = ?, bytes_total = ?, \
         files = ?, error = ?, skip_reason = ? WHERE id = ? AND state IN ('queued', 'running')",
    )
    .bind(f.state)
    .bind(f.ended_at)
    .bind(f.bytes_new)
    .bind(f.bytes_total)
    .bind(f.files)
    .bind(&f.error)
    .bind(&f.skip_reason)
    .bind(run_id)
    .execute(db)
    .await?
    .rows_affected();
    Ok(n > 0)
}

/// Records one destination's outcome, creating its row when absent.
#[allow(clippy::too_many_arguments)]
pub async fn set_destination_result(
    db: &mut SqliteConnection,
    run_id: &str,
    destination_id: &str,
    state: DestState,
    snapshot_id: Option<&str>,
    bytes_new: Option<i64>,
    duration_ms: Option<i64>,
    error: Option<&str>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO backup_run_destinations \
         (run_id, destination_id, state, snapshot_id, bytes_new, duration_ms, error) \
         VALUES (?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT (run_id, destination_id) DO UPDATE SET state = excluded.state, \
         snapshot_id = excluded.snapshot_id, bytes_new = excluded.bytes_new, \
         duration_ms = excluded.duration_ms, error = excluded.error",
    )
    .bind(run_id)
    .bind(destination_id)
    .bind(state)
    .bind(snapshot_id)
    .bind(bytes_new)
    .bind(duration_ms)
    .bind(error)
    .execute(db)
    .await?;
    Ok(())
}

pub async fn destinations_of_run(
    db: &mut SqliteConnection,
    run_id: &str,
) -> Result<Vec<RunDestinationRow>> {
    Ok(sqlx::query_as(
        "SELECT run_id, destination_id, state, snapshot_id, bytes_new, duration_ms, error \
         FROM backup_run_destinations WHERE run_id = ? ORDER BY destination_id",
    )
    .bind(run_id)
    .fetch_all(db)
    .await?)
}

/// Runs still `running`: after a restart these were interrupted.
pub async fn interrupted(db: &mut SqliteConnection) -> Result<Vec<RunRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM backup_runs WHERE state = 'running' ORDER BY started_at, id"
    )))
    .fetch_all(db)
    .await?)
}
