// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! `GET /api/events`: the stored observation events, newest first.

use aio_ops_observe_api::kinds;
use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::extract::AuthSession;
use crate::util::internal;
use crate::{ApiError, AppState, ErrorBody};

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EventsQuery {
    /// Only events of this kind (`a.b` form).
    kind: Option<String>,
    /// The `next_cursor` of the previous page (last seen id, exclusive).
    cursor: Option<i64>,
    /// Rows per page: 1 to 200, default 50.
    limit: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EventItem {
    pub id: i64,
    /// Unix seconds.
    pub ts: i64,
    pub kind: String,
    pub subject: String,
    /// `info`, `warning` or `critical`.
    pub severity: String,
    /// Always a JSON object (`{}` when the stored data is not one).
    #[schema(value_type = std::collections::HashMap<String, serde_json::Value>)]
    pub data: serde_json::Value,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct EventsPage {
    pub items: Vec<EventItem>,
    /// Pass as `cursor` for the next page; null on the last page.
    pub next_cursor: Option<i64>,
}

/// `id, ts, kind, subject, severity_hint, data`.
type EventRow = (i64, i64, String, String, String, String);

/// The stored `data` if it parses to a JSON object, else `{}`.
fn as_object(data: &str) -> serde_json::Value {
    match serde_json::from_str(data) {
        Ok(v @ serde_json::Value::Object(_)) => v,
        _ => serde_json::json!({}),
    }
}

fn query_err(_: QueryRejection) -> ApiError {
    ApiError::validation("A query parameter is not valid.")
}

/// Stored events, newest first, in pages. Any signed-in role.
#[utoipa::path(
    get,
    path = "/api/events",
    params(EventsQuery),
    responses(
        (status = 200, description = "One page of events", body = EventsPage),
        (status = 400, description = "A bad kind or limit", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn list_events(
    State(state): State<AppState>,
    _auth: AuthSession,
    query: Result<Query<EventsQuery>, QueryRejection>,
) -> Result<Json<EventsPage>, ApiError> {
    let Query(q) = query.map_err(query_err)?;
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(ApiError::validation("limit must be from 1 to 200."));
    }
    if let Some(kind) = &q.kind
        && !kinds::is_well_formed(kind)
    {
        return Err(ApiError::validation("kind is not a valid event kind."));
    }
    // One extra row tells whether another page follows.
    // Two static statements rather than `?1 IS NULL OR kind = ?1`, so the
    // planner can use the `events_kind_id` index when a kind is given.
    let sql = if q.kind.is_some() {
        "SELECT id, ts, kind, subject, severity_hint, data FROM events \
         WHERE kind = ?1 AND (?2 IS NULL OR id < ?2) \
         ORDER BY id DESC LIMIT ?3"
    } else {
        "SELECT id, ts, kind, subject, severity_hint, data FROM events \
         WHERE (?2 IS NULL OR id < ?2) \
         ORDER BY id DESC LIMIT ?3"
    };
    let rows = aio_ops_db::sqlx::query_as::<_, EventRow>(sql)
        .bind(q.kind.as_deref())
        .bind(q.cursor)
        .bind(i64::from(limit) + 1)
        .fetch_all(&state.db)
        .await
        .map_err(|e| internal(e, "cannot read events"))?;
    let more = rows.len() > limit as usize;
    let items: Vec<EventItem> = rows
        .into_iter()
        .take(limit as usize)
        .map(|(id, ts, kind, subject, severity, data)| EventItem {
            id,
            ts,
            kind,
            subject,
            severity,
            data: as_object(&data),
        })
        .collect();
    let next_cursor = if more {
        items.last().map(|i| i.id)
    } else {
        None
    };
    Ok(Json(EventsPage { items, next_cursor }))
}
