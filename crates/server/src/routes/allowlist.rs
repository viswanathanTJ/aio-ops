//! The IP allowlist, managed by an owner after a sudo step-up.
//!
//! Every change is checked with `would_block` against the list as it would be
//! afterwards. The change runs in one `IMMEDIATE` transaction and is rolled
//! back when it would lock the caller out and they did not confirm.

use aio_ops_audit::AuditResult;
use aio_ops_auth::allowlist::{self, parse_entry};
use aio_ops_auth::settings::{self, AllowlistScope as Scope};
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{AuthError, setup};
use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::audit_ctx;
use crate::extract::{ApiJson, ReqMeta, RequireOwner, RequireSudo};
use crate::flows::EntryView;
use crate::routes::settings::AllowlistScope;
use crate::util::internal;
use crate::{ApiError, AppState, ErrorBody};

const NOTE_MAX: usize = 200;

#[derive(Debug, Serialize, ToSchema)]
pub struct AllowlistView {
    pub entries: Vec<EntryView>,
    /// The address this request came from, as the server sees it.
    pub your_ip: String,
    /// What was chosen in setup: `allow_current`, `ranges` or `skipped`; null before then.
    pub decision: Option<String>,
    pub scope: AllowlistScope,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct AddEntryBody {
    /// An IP address or CIDR range.
    pub cidr: String,
    pub note: Option<String>,
    /// Proceed even though the list would no longer include the caller.
    pub confirm_self_block: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct RemoveQuery {
    confirm_self_block: Option<bool>,
}

type Tx = aio_ops_db::sqlx::Transaction<'static, aio_ops_db::sqlx::Sqlite>;

async fn immediate(state: &AppState) -> Result<Tx, ApiError> {
    state
        .db
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(|e| internal(e, "cannot start a transaction"))
}

fn self_block(meta: &ReqMeta) -> ApiError {
    ApiError::conflict(format!(
        "This change would block your current IP address ({}). Confirm to continue.",
        meta.ip
    ))
}

async fn record(
    state: &AppState,
    action: &str,
    owner: &RequireOwner,
    meta: &ReqMeta,
    target: String,
    cidr: &str,
) -> Result<(), ApiError> {
    state
        .audit
        .append(audit_ctx::entry(
            action,
            Some(&owner.0.user),
            meta,
            Some(target),
            serde_json::json!({ "cidr": cidr }),
            AuditResult::Ok,
        ))
        .await
        .map_err(|e| internal(e, "cannot write the allowlist audit entry"))?;
    Ok(())
}

/// The allowlist, with the caller's own address and what the setup decided.
#[utoipa::path(
    get,
    path = "/api/allowlist",
    responses(
        (status = 200, description = "The allowlist", body = AllowlistView),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner", body = ErrorBody),
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    _owner: RequireOwner,
    meta: ReqMeta,
) -> Result<Json<AllowlistView>, ApiError> {
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot get a database connection"))?;
    let entries = allowlist::list(&mut c).await?;
    let scope = settings::allowlist_scope(&mut c).await?;
    let decision = setup::state(&mut c).await?.allowlist_decision;
    Ok(Json(AllowlistView {
        entries: EntryView::all(&entries)?,
        your_ip: meta.ip.to_string(),
        decision: decision.map(|d| d.as_str().to_owned()),
        scope: scope.into(),
    }))
}

/// Adds an address or range. Refused (409) if the list would no longer include
/// the caller, unless `confirm_self_block` is true.
#[utoipa::path(
    post,
    path = "/api/allowlist",
    request_body = AddEntryBody,
    responses(
        (status = 201, description = "The new entry", body = EntryView),
        (status = 400, description = "Not an IP address or range", body = ErrorBody),
        (status = 403, description = "Not an owner, or sudo needed", body = ErrorBody),
        (status = 409, description = "Already on the list, or it would block the caller", body = ErrorBody),
    )
)]
pub(crate) async fn add(
    State(state): State<AppState>,
    owner: RequireOwner,
    _sudo: RequireSudo,
    meta: ReqMeta,
    ApiJson(body): ApiJson<AddEntryBody>,
) -> Result<(StatusCode, Json<EntryView>), ApiError> {
    let net = parse_entry(&body.cidr)?;
    let note = body
        .note
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty());
    if note.is_some_and(|n| n.chars().count() > NOTE_MAX) {
        return Err(ApiError::validation(format!(
            "A note can be at most {NOTE_MAX} characters."
        )));
    }
    let now = now_unix(&*state.clock);
    let mut tx = immediate(&state).await?;
    let entry = allowlist::add(&mut tx, net, note, &owner.0.user.id, now).await?;
    let after = allowlist::list(&mut tx).await?;
    if allowlist::would_block(&after, meta.ip) && body.confirm_self_block != Some(true) {
        // Dropping `tx` rolls the insert back.
        return Err(self_block(&meta));
    }
    tx.commit()
        .await
        .map_err(|e| internal(e, "cannot commit the allowlist change"))?;
    record(
        &state,
        "allowlist.added",
        &owner,
        &meta,
        entry.id.clone(),
        &entry.cidr,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(EntryView::of(&entry)?)))
}

/// Removes an entry. Refused (409) if the list would no longer include the
/// caller, unless `confirm_self_block=true`.
#[utoipa::path(
    delete,
    path = "/api/allowlist/{id}",
    params(
        ("id" = String, Path, description = "Entry id"),
        ("confirm_self_block" = Option<bool>, Query, description = "Proceed even if this blocks the caller"),
    ),
    responses(
        (status = 204, description = "Removed"),
        (status = 403, description = "Not an owner, or sudo needed", body = ErrorBody),
        (status = 404, description = "No such entry", body = ErrorBody),
        (status = 409, description = "It would block the caller", body = ErrorBody),
    )
)]
pub(crate) async fn remove(
    State(state): State<AppState>,
    owner: RequireOwner,
    _sudo: RequireSudo,
    meta: ReqMeta,
    Path(id): Path<String>,
    query: Result<Query<RemoveQuery>, QueryRejection>,
) -> Result<StatusCode, ApiError> {
    let Query(query) =
        query.map_err(|_| ApiError::validation("confirm_self_block must be true or false."))?;
    let mut tx = immediate(&state).await?;
    let before = allowlist::list(&mut tx).await?;
    let Some(gone) = before.iter().find(|e| e.id == id) else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "No such entry.",
        ));
    };
    let cidr = gone.cidr.clone();
    if !allowlist::remove(&mut tx, &id).await? {
        return Err(AuthError::NotFound.into());
    }
    let after = allowlist::list(&mut tx).await?;
    if allowlist::would_block(&after, meta.ip) && query.confirm_self_block != Some(true) {
        return Err(self_block(&meta));
    }
    tx.commit()
        .await
        .map_err(|e| internal(e, "cannot commit the allowlist change"))?;
    record(&state, "allowlist.removed", &owner, &meta, id, &cidr).await?;
    Ok(StatusCode::NO_CONTENT)
}

impl From<Scope> for AllowlistScope {
    fn from(s: Scope) -> Self {
        match s {
            Scope::Panel => Self::Panel,
            Scope::SensitiveOnly => Self::SensitiveOnly,
        }
    }
}
