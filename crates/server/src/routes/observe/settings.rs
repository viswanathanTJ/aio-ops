// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! `GET`/`PUT /api/settings/metrics`: the metrics retention windows, stored
//! as JSON in the `metrics.retention` setting.

use aio_ops_audit::AuditResult;
use aio_ops_metrics::retention::Retention;
use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;

use crate::extract::{ApiJson, AuthSession, ReqMeta, RequireOwnerSudo};
use crate::util::{actor_still_owner, audit_in, commit, immediate, internal};
use crate::{ApiError, AppState, ErrorBody, audit_ctx};

/// How long each resolution is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RetentionBody {
    /// Hours of 10 s samples, 1 to 72.
    pub raw_h: u32,
    /// Days of 1 minute aggregates, 1 to 30.
    pub m1_d: u32,
    /// Days of 1 hour aggregates, 7 to 730.
    pub h1_d: u32,
}

impl From<Retention> for RetentionBody {
    fn from(r: Retention) -> Self {
        Self {
            raw_h: r.raw_h,
            m1_d: r.m1_d,
            h1_d: r.h1_d,
        }
    }
}

impl From<RetentionBody> for Retention {
    fn from(b: RetentionBody) -> Self {
        Self {
            raw_h: b.raw_h,
            m1_d: b.m1_d,
            h1_d: b.h1_d,
        }
    }
}

/// Field names that differ between `a` and `b`, in `raw_h, m1_d, h1_d` order.
fn changed(a: Retention, b: Retention) -> Vec<&'static str> {
    let mut out = Vec::new();
    if a.raw_h != b.raw_h {
        out.push("raw_h");
    }
    if a.m1_d != b.m1_d {
        out.push("m1_d");
    }
    if a.h1_d != b.h1_d {
        out.push("h1_d");
    }
    out
}

/// The stored setting, clamped; the defaults when missing or unreadable
/// (as `tasks::observe::startup` loads it).
async fn stored(tx: &mut crate::util::Tx) -> Result<Retention, ApiError> {
    let row = aio_ops_db::sqlx::query_scalar::<_, String>(
        "SELECT value FROM settings WHERE key = 'metrics.retention'",
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| internal(e, "cannot read the metrics setting"))?;
    Ok(row
        .and_then(|v| serde_json::from_str::<Retention>(&v).ok())
        .unwrap_or_default()
        .clamped())
}

/// The metrics retention windows. Any signed-in role.
#[utoipa::path(
    get,
    path = "/api/settings/metrics",
    responses(
        (status = 200, description = "The retention windows", body = RetentionBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn get_metrics(
    State(state): State<AppState>,
    _auth: AuthSession,
) -> Json<RetentionBody> {
    Json(state.observe.metrics.retention().into())
}

/// Replaces the retention windows. Owner with sudo. An unchanged body
/// writes nothing and is not audited.
#[utoipa::path(
    put,
    path = "/api/settings/metrics",
    request_body = RetentionBody,
    responses(
        (status = 200, description = "The stored retention windows", body = RetentionBody),
        (status = 400, description = "A window out of range (the message names it), or a bad body", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner (`forbidden`), or sudo needed (`sudo_required`)", body = ErrorBody),
    )
)]
pub(crate) async fn put_metrics(
    State(state): State<AppState>,
    owner: RequireOwnerSudo,
    meta: ReqMeta,
    ApiJson(body): ApiJson<RetentionBody>,
) -> Result<Json<RetentionBody>, ApiError> {
    let new = Retention::from(body);
    new.validate().map_err(ApiError::validation)?;
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &owner.0.user).await?;
    let changed = changed(stored(&mut tx).await?, new);
    if changed.is_empty() {
        // Dropping the transaction rolls it back: nothing was written.
        return Ok(Json(new.into()));
    }
    let value = serde_json::to_string(&new).map_err(|e| internal(e, "cannot encode retention"))?;
    aio_ops_db::sqlx::query(
        "INSERT INTO settings (key, value) VALUES ('metrics.retention', ?) \
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(value)
    .execute(&mut *tx)
    .await
    .map_err(|e| internal(e, "cannot store the metrics setting"))?;
    audit_in(
        &state,
        &mut tx,
        audit_ctx::entry(
            "settings.metrics_updated",
            Some(&owner.0.user),
            &meta,
            None,
            json!({ "changed": changed }),
            AuditResult::Ok,
        ),
    )
    .await?;
    commit(tx).await?;
    state.observe.metrics.set_retention(new);
    Ok(Json(new.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_lists_fields_in_order() {
        let d = Retention::default();
        assert!(changed(d, d).is_empty());
        let all = Retention {
            raw_h: 1,
            m1_d: 1,
            h1_d: 7,
        };
        assert_eq!(changed(d, all), ["raw_h", "m1_d", "h1_d"]);
        assert_eq!(changed(d, Retention { h1_d: 8, ..d }), ["h1_d"]);
    }
}
