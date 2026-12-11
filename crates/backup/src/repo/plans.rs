use sqlx::SqliteConnection;

use super::destinations::DestinationRow;
use crate::{Result, SELF_PLAN_ID};

#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct PlanRow {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub app_ref: Option<String>,
    pub protects_production: bool,
    pub enabled: bool,
    pub schedule_kind: String,
    pub cron: Option<String>,
    pub interval_min: Option<i64>,
    pub timezone: String,
    pub keep_last: i64,
    pub keep_daily: i64,
    pub keep_weekly: i64,
    pub keep_monthly: i64,
    pub keep_within_days: Option<i64>,
    pub stop_containers: bool,
    pub next_run_at: Option<i64>,
    pub created_by: String,
    pub updated_at: i64,
}

const COLS: &str = "id, name, kind, app_ref, protects_production, enabled, schedule_kind, \
    cron, interval_min, timezone, keep_last, keep_daily, keep_weekly, keep_monthly, \
    keep_within_days, stop_containers, next_run_at, created_by, updated_at";

pub async fn get(db: &mut SqliteConnection, id: &str) -> Result<Option<PlanRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM backup_plans WHERE id = ?"
    )))
    .bind(id)
    .fetch_optional(db)
    .await?)
}

/// Every plan, the self plan first, then by name.
pub async fn list(db: &mut SqliteConnection) -> Result<Vec<PlanRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM backup_plans ORDER BY kind != 'self', name"
    )))
    .fetch_all(db)
    .await?)
}

/// The plan with this (unique) name.
pub async fn get_by_name(db: &mut SqliteConnection, name: &str) -> Result<Option<PlanRow>> {
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM backup_plans WHERE name = ?"
    )))
    .bind(name)
    .fetch_optional(db)
    .await?)
}

/// The seeded `kind = self` plan.
pub async fn self_plan(db: &mut SqliteConnection) -> Result<Option<PlanRow>> {
    get(db, SELF_PLAN_ID).await
}

/// Links a destination to a plan, or sets `enabled` when already linked.
pub async fn add_destination(
    db: &mut SqliteConnection,
    plan_id: &str,
    destination_id: &str,
    enabled: bool,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO backup_plan_destinations (plan_id, destination_id, enabled) \
         VALUES (?, ?, ?) ON CONFLICT (plan_id, destination_id) DO UPDATE SET enabled = excluded.enabled",
    )
    .bind(plan_id)
    .bind(destination_id)
    .bind(enabled)
    .execute(db)
    .await?;
    Ok(())
}

/// Enabled destinations of a plan, default local first, then oldest first
/// (the fixed run order of spec §8.2).
pub async fn destinations_of(
    db: &mut SqliteConnection,
    plan_id: &str,
) -> Result<Vec<DestinationRow>> {
    Ok(sqlx::query_as(
        "SELECT d.id, d.provider, d.label, d.account_hint, d.config, d.secret_fields, \
         d.is_default_local, d.auth_state, d.auth_error, d.created_by, d.created_at \
         FROM backup_destinations d JOIN backup_plan_destinations pd ON pd.destination_id = d.id \
         WHERE pd.plan_id = ? AND pd.enabled = 1 \
         ORDER BY d.is_default_local DESC, d.created_at, d.id",
    )
    .bind(plan_id)
    .fetch_all(db)
    .await?)
}

/// Sets (or clears) the scheduler's next due time, unix seconds.
pub async fn set_next_run_at(
    db: &mut SqliteConnection,
    plan_id: &str,
    next_run_at: Option<i64>,
) -> Result<bool> {
    let n = sqlx::query("UPDATE backup_plans SET next_run_at = ? WHERE id = ?")
        .bind(next_run_at)
        .bind(plan_id)
        .execute(db)
        .await?
        .rows_affected();
    Ok(n > 0)
}

pub async fn next_run_at(db: &mut SqliteConnection, plan_id: &str) -> Result<Option<i64>> {
    let v: Option<Option<i64>> =
        sqlx::query_scalar("SELECT next_run_at FROM backup_plans WHERE id = ?")
            .bind(plan_id)
            .fetch_optional(db)
            .await?;
    Ok(v.flatten())
}
