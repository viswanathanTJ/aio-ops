//! The audit log API: a filtered list, a chain check and a streamed export.
//!
//! Every signed-in role may read the log and check it; exporting a copy needs
//! sudo. Filters are shared by the list and the export ([`AuditFilters`]).

use std::collections::HashSet;

use aio_ops_audit::export::{CSV_HEADER, JsonArrayWriter, csv_row};
use aio_ops_audit::{ActorKind, AuditFilter, AuditResult, StoredEntry};
use aio_ops_auth::{settings, users};
use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::{StreamExt, TryStreamExt, stream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use utoipa::{IntoParams, ToSchema};

use crate::audit_ctx;
use crate::extract::{AuthSession, ReqMeta, RequireSudo};
use crate::util::{audit_in, commit, immediate, internal};
use crate::{ApiError, AppState, ErrorBody};

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;
/// Longest filter value accepted; the export echoes them into the audit row.
const MAX_FILTER_LEN: usize = 256;

/// Filters shared by the list and the export. An empty value means "not set".
#[derive(Debug, Default, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditFilters {
    /// A username, or one of `system`, `cli`, `anonymous`. A name nobody has
    /// gives an empty result.
    actor: Option<String>,
    /// Comma-separated categories, each `word` or `word.word` (lowercase
    /// letters and `_`): `auth,user` or `user.role_changed`.
    action: Option<String>,
    /// RFC 3339 with an offset; rows at or after this time. Inclusive.
    from: Option<String>,
    /// RFC 3339 with an offset; rows before this time. Exclusive.
    to: Option<String>,
}

fn clean(v: &Option<String>) -> Result<Option<&str>, ApiError> {
    let Some(v) = v.as_deref().map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if v.len() > MAX_FILTER_LEN {
        return Err(ApiError::validation("A filter value is too long."));
    }
    Ok(Some(v))
}

fn parse_time(v: Option<&str>, name: &str) -> Result<Option<OffsetDateTime>, ApiError> {
    v.map(|v| {
        OffsetDateTime::parse(v, &Rfc3339).map_err(|_| {
            ApiError::validation(format!(
                "{name} must be an RFC 3339 time with an offset, like 2026-12-06T10:00:00Z."
            ))
        })
    })
    .transpose()
}

impl AuditFilters {
    /// The filter to run. `None` means the actor names no user, so the result
    /// is empty and no query is needed. A bad category or time is a 400.
    async fn to_filter(&self, state: &AppState) -> Result<Option<AuditFilter>, ApiError> {
        let mut f = AuditFilter::default();
        if let Some(actor) = clean(&self.actor)? {
            match actor {
                "system" => f.actor_kind = Some(ActorKind::System),
                "cli" => f.actor_kind = Some(ActorKind::Cli),
                "anonymous" => f.actor_kind = Some(ActorKind::Anonymous),
                name => {
                    let mut c = state
                        .db
                        .acquire()
                        .await
                        .map_err(|e| internal(e, "cannot get a database connection"))?;
                    let Some(user) = users::by_username(&mut c, name).await? else {
                        return Ok(None);
                    };
                    f.actor_kind = Some(ActorKind::User);
                    f.actor_id = Some(user.id);
                }
            }
        }
        if let Some(action) = clean(&self.action)? {
            for p in action.split(',') {
                if !AuditFilter::valid_prefix(p) {
                    return Err(ApiError::validation(
                        "action must be comma-separated categories like auth or user.role_changed.",
                    ));
                }
                f.action_prefixes.push(p.to_owned());
            }
        }
        f.from = parse_time(clean(&self.from)?, "from")?;
        f.to = parse_time(clean(&self.to)?, "to")?;
        Ok(Some(f))
    }

    /// The filters as given, for the `audit.exported` row.
    fn echo(&self) -> Result<Value, ApiError> {
        Ok(json!({
            "actor": clean(&self.actor)?,
            "action": clean(&self.action)?,
            "from": clean(&self.from)?,
            "to": clean(&self.to)?,
        }))
    }
}

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct AuditQuery {
    /// The `next_cursor` of the previous page.
    cursor: Option<i64>,
    /// Rows per page: 1 to 200, default 50.
    limit: Option<u32>,
    #[serde(flatten)]
    #[param(ignore)]
    filters: AuditFilters,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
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

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExportQuery {
    format: ExportFormat,
    #[serde(flatten)]
    #[param(ignore)]
    filters: AuditFilters,
}

/// One audit row. `actor_name` and `target_name` are looked up for user ids
/// and are null when the account is gone or the id is not a user's.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditRow {
    pub seq: i64,
    /// RFC 3339, UTC, microseconds.
    pub ts: String,
    /// `user`, `cli`, `system` or `anonymous`.
    pub actor_kind: String,
    pub actor_id: Option<String>,
    pub actor_name: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub target_name: Option<String>,
    #[schema(value_type = Object)]
    pub summary: Value,
    /// `ok`, `denied` or `error`.
    pub result: String,
    /// Hex.
    pub prev_hash: String,
    /// Hex.
    pub hash: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AuditPage {
    /// Newest first.
    pub entries: Vec<AuditRow>,
    /// Pass as `cursor` for the next page; null on the last page.
    pub next_cursor: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct VerifyView {
    pub ok: bool,
    /// Rows examined.
    pub checked: u64,
    pub first_bad_seq: Option<i64>,
    /// The `seq` the check started from after pruning; null if never pruned.
    pub anchor_seq: Option<i64>,
    pub retention_days: i64,
}

fn query_err(_: QueryRejection) -> ApiError {
    ApiError::validation("A query parameter is not valid.")
}

async fn rows_with_names(
    state: &AppState,
    entries: Vec<StoredEntry>,
) -> Result<Vec<AuditRow>, ApiError> {
    let ids: Vec<String> = entries
        .iter()
        .flat_map(|e| {
            let actor = (e.actor_kind == "user")
                .then(|| e.actor_id.clone())
                .flatten();
            [actor, e.target.clone()]
        })
        .flatten()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let names = {
        let mut c = state
            .db
            .acquire()
            .await
            .map_err(|e| internal(e, "cannot get a database connection"))?;
        users::names_by_ids(&mut c, &ids).await?
    };
    Ok(entries
        .into_iter()
        .map(|e| AuditRow {
            actor_name: (e.actor_kind == "user")
                .then(|| e.actor_id.as_ref().and_then(|id| names.get(id)).cloned())
                .flatten(),
            target_name: e.target.as_ref().and_then(|id| names.get(id)).cloned(),
            seq: e.seq,
            ts: e.ts,
            actor_kind: e.actor_kind,
            actor_id: e.actor_id,
            ip: e.ip,
            user_agent: e.user_agent,
            action: e.action,
            target: e.target,
            summary: e.summary,
            result: e.result,
            prev_hash: hex::encode(&e.prev_hash),
            hash: hex::encode(&e.hash),
        })
        .collect())
}

/// The audit log, newest first, in pages. Any signed-in role.
#[utoipa::path(
    get,
    path = "/api/audit",
    params(AuditQuery, AuditFilters),
    responses(
        (status = 200, description = "One page of rows", body = AuditPage),
        (status = 400, description = "A bad filter, time or limit", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn list_audit(
    State(state): State<AppState>,
    _auth: AuthSession,
    query: Result<Query<AuditQuery>, QueryRejection>,
) -> Result<Json<AuditPage>, ApiError> {
    let Query(q) = query.map_err(query_err)?;
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(ApiError::validation("limit must be from 1 to 200."));
    }
    let Some(mut filter) = q.filters.to_filter(&state).await? else {
        return Ok(Json(AuditPage {
            entries: Vec::new(),
            next_cursor: None,
        }));
    };
    filter.before_seq = q.cursor;
    let page = state
        .audit
        .page(&filter, limit)
        .await
        .map_err(|e| internal(e, "cannot read the audit log"))?;
    Ok(Json(AuditPage {
        entries: rows_with_names(&state, page.entries).await?,
        next_cursor: page.next_cursor,
    }))
}

/// Recomputes the hash chain. Any signed-in role.
#[utoipa::path(
    get,
    path = "/api/audit/verify",
    responses(
        (status = 200, description = "The chain check", body = VerifyView),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn verify_audit(
    State(state): State<AppState>,
    _auth: AuthSession,
) -> Result<Json<VerifyView>, ApiError> {
    let report = state
        .audit
        .verify()
        .await
        .map_err(|e| internal(e, "cannot verify the audit log"))?;
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    Ok(Json(VerifyView {
        ok: report.ok,
        checked: report.checked,
        first_bad_seq: report.first_bad_seq,
        anchor_seq: report.anchor_seq,
        retention_days: settings::audit_retention_days(&mut c).await?,
    }))
}

/// Downloads the log, oldest first, as JSON or CSV, honouring the list
/// filters. The export is recorded (`audit.exported`) before the first byte
/// is sent. Any signed-in role with sudo.
///
/// The body is streamed. A JSON export that is cut off by a server error has
/// no closing `]`, so it does not parse; a CSV export just stops, with no end
/// marker, so compare its last `seq` with the log before trusting it as complete.
#[utoipa::path(
    get,
    path = "/api/audit/export",
    params(ExportQuery, AuditFilters),
    responses(
        (status = 200, description = "The rows, as an attachment", content(
            (String = "application/json"),
            (String = "text/csv; charset=utf-8"),
        )),
        (status = 400, description = "A bad format, filter or time", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Sudo needed (`sudo_required`)", body = ErrorBody),
    )
)]
pub(crate) async fn export_audit(
    State(state): State<AppState>,
    RequireSudo(auth): RequireSudo,
    meta: ReqMeta,
    query: Result<Query<ExportQuery>, QueryRejection>,
) -> Result<Response, ApiError> {
    let Query(q) = query.map_err(query_err)?;
    let filter = q.filters.to_filter(&state).await?;
    let summary = json!({ "format": q.format.as_str(), "filters": q.filters.echo()? });
    let mut tx = immediate(&state).await?;
    audit_in(
        &state,
        &mut tx,
        audit_ctx::entry(
            "audit.exported",
            Some(&auth.user),
            &meta,
            None,
            summary,
            AuditResult::Ok,
        ),
    )
    .await?;
    commit(tx).await?;

    let stamp = state
        .clock
        .now()
        .format(format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .map_err(|e| internal(e, "cannot format the export time"))?;
    let (content_type, ext) = match q.format {
        ExportFormat::Json => ("application/json", "json"),
        ExportFormat::Csv => ("text/csv; charset=utf-8", "csv"),
    };
    let disposition = format!("attachment; filename=\"aio-ops-audit-{stamp}.{ext}\"");
    let entries = match filter {
        Some(f) => state.audit.stream(f).left_stream(),
        None => stream::empty().right_stream(),
    }
    .map_err(|e| {
        tracing::error!(error = %e, "cannot read the audit log for export");
        std::io::Error::other("cannot read the audit log")
    });
    let body = match q.format {
        ExportFormat::Json => {
            let mut w = JsonArrayWriter::default();
            let (open, close) = (w.open(), w.close());
            let rows = entries.map_ok(move |e| Bytes::from(w.row(&e)));
            Body::from_stream(
                stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(open)) })
                    .chain(rows)
                    .chain(stream::once(async move { Ok(Bytes::from(close)) })),
            )
        }
        ExportFormat::Csv => {
            let head = stream::once(async { Ok::<_, std::io::Error>(Bytes::from(CSV_HEADER)) });
            Body::from_stream(head.chain(entries.map_ok(|e| Bytes::from(csv_row(&e)))))
        }
    };
    let mut res = body.into_response();
    *res.status_mut() = StatusCode::OK;
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&disposition).map_err(|e| internal(e, "bad export filename"))?,
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}
