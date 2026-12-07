// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Vault projects and their environments (spec §7.1, §13).
//!
//! Reads are open to every signed-in role. Writes need an owner with a
//! secrets step-up (a policy change also sudo) and a ready Vault; each write
//! and its audit row share one `BEGIN IMMEDIATE` transaction.
//!
//! An archived project disappears from every route, but its slug stays taken
//! (its keys and history still name it), so creating it again is 409. An
//! environment that values or targets still reference cannot be removed: its
//! secrets are never deleted as a side effect.

use aio_ops_audit::AuditResult;
use aio_ops_auth::Role;
use aio_ops_auth::token::now_unix;
use aio_ops_db::sqlx::{self, SqliteConnection};
use aio_ops_vault::model::{self, DEVELOPMENT, Policy, ProjectKind};
use aio_ops_vault::repo::projects::{self, EnvRow, ProjectRow, environments};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;

use super::dto::{
    NewEnvironment, NewProject, ProjectChange, ProjectDetail, ProjectPolicy, ProjectSummary,
};
use super::require_ready;
use crate::audit_ctx;
use crate::extract::{ApiJson, AuthSession, ReqMeta, RequireSecrets, require_sudo_too};
use crate::util::{Tx, actor_still_owner, audit_in, commit, immediate, internal, rfc3339};
use crate::{ApiError, AppState, ErrorBody};

/// The longest project name, in characters.
const NAME_MAX: usize = 80;

/// The value layer every environment shares (`…/values/shared`), so no
/// environment may take its name.
const SHARED: &str = "shared";

const SLUG_RULE: &str =
    "Use up to 63 lowercase letters, numbers and hyphens, starting with a letter or number.";

fn db_err(what: &'static str) -> impl Fn(sqlx::Error) -> ApiError {
    move |e| internal(e, what)
}

fn exists(slug: &str) -> ApiError {
    ApiError::conflict(format!("`{slug}` already exists."))
}

/// 403 unless the caller is an owner. Checked again inside each transaction.
fn owner_only(auth: &AuthSession) -> Result<(), ApiError> {
    if auth.user.role == Role::Owner {
        Ok(())
    } else {
        Err(ApiError::forbidden("Only an owner can do this."))
    }
}

/// The trimmed name, or 400.
fn clean_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > NAME_MAX || name.chars().any(char::is_control) {
        return Err(ApiError::validation(format!(
            "Enter a name of 1 to {NAME_MAX} characters."
        )));
    }
    Ok(name.to_owned())
}

/// The project `slug`, 404 when it does not exist or is archived.
async fn live_project(db: &mut SqliteConnection, slug: &str) -> Result<ProjectRow, ApiError> {
    projects::by_slug(db, slug)
        .await
        .map_err(db_err("vault project: read"))?
        .filter(|p| p.archived_at.is_none())
        .ok_or_else(ApiError::not_found)
}

fn kind_of(row: &ProjectRow) -> Result<ProjectKind, ApiError> {
    ProjectKind::parse(&row.kind)
        .ok_or_else(|| internal("unknown project kind", "vault project: kind"))
}

fn policy_of(row: &ProjectRow) -> Result<Policy, ApiError> {
    Policy::from_json(&row.policy).map_err(|e| internal(e, "vault project: policy"))
}

/// The environments and live key count of `row`.
async fn parts(
    db: &mut SqliteConnection,
    row: &ProjectRow,
) -> Result<(Vec<String>, u32), ApiError> {
    let envs = environments::list_for(&mut *db, &row.id)
        .await
        .map_err(db_err("vault project: environments"))?
        .into_iter()
        .map(|e| e.slug)
        .collect();
    let keys = projects::live_key_count(db, &row.id)
        .await
        .map_err(db_err("vault project: keys"))?;
    let keys = u32::try_from(keys).map_err(|e| internal(e, "vault project: key count"))?;
    Ok((envs, keys))
}

async fn detail(db: &mut SqliteConnection, row: &ProjectRow) -> Result<ProjectDetail, ApiError> {
    let (environments, key_count) = parts(db, row).await?;
    let policy = policy_of(row)?;
    Ok(ProjectDetail {
        slug: row.slug.clone(),
        name: row.name.clone(),
        kind: kind_of(row)?.into(),
        environments,
        key_count,
        policy: ProjectPolicy {
            operator_write_envs: policy.operator_write_envs,
            cli_prod_requires_sudo: policy.cli_prod_requires_sudo,
        },
        created_at: rfc3339(row.created_at)?,
    })
}

async fn audit(
    state: &AppState,
    tx: &mut Tx,
    auth: &AuthSession,
    meta: &ReqMeta,
    action: &str,
    project_id: &str,
    summary: serde_json::Value,
) -> Result<(), ApiError> {
    audit_in(
        state,
        tx,
        audit_ctx::entry(
            action,
            Some(&auth.user),
            meta,
            Some(project_id.to_owned()),
            summary,
            AuditResult::Ok,
        ),
    )
    .await
}

/// The owner, step-up and Vault checks every write passes before its body is
/// looked at.
async fn write_gate(state: &AppState, auth: &AuthSession) -> Result<(), ApiError> {
    owner_only(auth)?;
    require_ready(state).await
}

/// Every live project, by slug.
#[utoipa::path(
    get,
    path = "/api/vault/projects",
    responses(
        (status = 200, description = "Projects that are not archived", body = [ProjectSummary]),
        (status = 401, description = "Not signed in", body = ErrorBody),
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    _auth: AuthSession,
) -> Result<Json<Vec<ProjectSummary>>, ApiError> {
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(db_err("vault projects: db"))?;
    let rows = projects::list(&mut c, false)
        .await
        .map_err(db_err("vault projects: list"))?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let (environments, key_count) = parts(&mut c, &row).await?;
        out.push(ProjectSummary {
            kind: kind_of(&row)?.into(),
            slug: row.slug,
            name: row.name,
            environments,
            key_count,
        });
    }
    Ok(Json(out))
}

/// One live project and its policy.
#[utoipa::path(
    get,
    path = "/api/vault/projects/{p}",
    params(("p" = String, Path, description = "Project slug")),
    responses(
        (status = 200, description = "The project", body = ProjectDetail),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 404, description = "No such project, or archived", body = ErrorBody),
    )
)]
pub(crate) async fn get(
    State(state): State<AppState>,
    _auth: AuthSession,
    Path(p): Path<String>,
) -> Result<Json<ProjectDetail>, ApiError> {
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(db_err("vault project: db"))?;
    let row = live_project(&mut c, &p).await?;
    Ok(Json(detail(&mut c, &row).await?))
}

/// Creates a project with the `development` environment and the default
/// policy. Owner and a secrets step-up.
#[utoipa::path(
    post,
    path = "/api/vault/projects",
    request_body = NewProject,
    responses(
        (status = 201, description = "The new project", body = ProjectDetail),
        (status = 400, description = "`validation`: a bad slug, name or kind", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `forbidden` (not an owner) or `ip_blocked`", body = ErrorBody),
        (status = 409, description = "`conflict` (the slug is taken, archived projects included), `recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
    )
)]
pub(crate) async fn create(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    ApiJson(body): ApiJson<NewProject>,
) -> Result<(StatusCode, Json<ProjectDetail>), ApiError> {
    let now = now_unix(&*state.clock);
    write_gate(&state, &auth).await?;
    if !model::valid_slug(&body.slug) {
        return Err(ApiError::validation(SLUG_RULE));
    }
    let name = clean_name(&body.name)?;
    let kind = ProjectKind::from(body.kind);

    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    // Archived projects keep their slug.
    if projects::by_slug(&mut tx, &body.slug)
        .await
        .map_err(db_err("vault project: read"))?
        .is_some()
    {
        return Err(exists(&body.slug));
    }
    let row = ProjectRow {
        id: model::new_id(),
        slug: body.slug,
        name,
        kind: kind.as_str().to_owned(),
        app_ref: None,
        policy: Policy::default().to_json(),
        created_at: now,
        archived_at: None,
    };
    projects::insert(&mut tx, &row).await.map_err(|e| {
        if is_unique(&e) {
            exists(&row.slug)
        } else {
            internal(e, "vault project: insert")
        }
    })?;
    environments::insert(
        &mut tx,
        &EnvRow {
            id: model::new_id(),
            project_id: row.id.clone(),
            slug: DEVELOPMENT.to_owned(),
            position: 0,
        },
    )
    .await
    .map_err(db_err("vault project: development"))?;
    audit(
        &state,
        &mut tx,
        &auth,
        &meta,
        "vault.project_created",
        &row.id,
        serde_json::json!({ "project": row.slug, "kind": kind.as_str() }),
    )
    .await?;
    let out = detail(&mut tx, &row).await?;
    commit(tx).await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// Renames a project or replaces its policy. Owner and a secrets step-up; a
/// policy change also needs sudo. A change that changes nothing writes nothing.
#[utoipa::path(
    patch,
    path = "/api/vault/projects/{p}",
    params(("p" = String, Path, description = "Project slug")),
    request_body = ProjectChange,
    responses(
        (status = 200, description = "The project after the change", body = ProjectDetail),
        (status = 400, description = "`validation`: a bad name, or a policy naming an environment the project lacks", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `sudo_required` (policy), `forbidden` (not an owner) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project, or archived", body = ErrorBody),
        (status = 409, description = "`recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
    )
)]
pub(crate) async fn update(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    Path(p): Path<String>,
    ApiJson(body): ApiJson<ProjectChange>,
) -> Result<Json<ProjectDetail>, ApiError> {
    let now = now_unix(&*state.clock);
    owner_only(&auth)?;
    if body.policy.is_some() {
        require_sudo_too(&auth, now)?;
    }
    require_ready(&state).await?;
    let name = body.name.as_deref().map(clean_name).transpose()?;

    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    let mut row = live_project(&mut tx, &p).await?;
    let mut fields: Vec<&'static str> = Vec::new();
    if let Some(name) = name
        && name != row.name
    {
        row.name = name;
        fields.push("name");
    }
    let mut policy_changed = false;
    if let Some(asked) = body.policy {
        let envs = environments::list_for(&mut tx, &row.id)
            .await
            .map_err(db_err("vault project: environments"))?;
        let mut write_envs: Vec<String> = Vec::new();
        for e in asked.operator_write_envs {
            if !envs.iter().any(|x| x.slug == e) {
                return Err(ApiError::validation(format!(
                    "`{e}` isn't an environment of this project."
                )));
            }
            if !write_envs.contains(&e) {
                write_envs.push(e);
            }
        }
        let new = Policy {
            operator_write_envs: write_envs,
            cli_prod_requires_sudo: asked.cli_prod_requires_sudo,
        };
        let changed = policy_of(&row)?.changed_fields(&new);
        if !changed.is_empty() {
            policy_changed = true;
            fields.extend(changed);
            row.policy = new.to_json();
        }
    }
    if fields.is_empty() {
        // Nothing to write: the transaction rolls back when dropped.
        return Ok(Json(detail(&mut tx, &row).await?));
    }
    projects::update(&mut tx, &row)
        .await
        .map_err(db_err("vault project: update"))?;
    let action = if policy_changed {
        "vault.policy_changed"
    } else {
        "vault.project_updated"
    };
    audit(
        &state,
        &mut tx,
        &auth,
        &meta,
        action,
        &row.id,
        serde_json::json!({ "project": row.slug, "fields": fields }),
    )
    .await?;
    let out = detail(&mut tx, &row).await?;
    commit(tx).await?;
    Ok(Json(out))
}

/// Archives a project: it leaves every list and route, and its slug stays
/// taken. Owner and a secrets step-up.
#[utoipa::path(
    delete,
    path = "/api/vault/projects/{p}",
    params(("p" = String, Path, description = "Project slug")),
    responses(
        (status = 204, description = "Archived"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `forbidden` (not an owner) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project, or already archived", body = ErrorBody),
        (status = 409, description = "`recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
    )
)]
pub(crate) async fn archive(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    Path(p): Path<String>,
) -> Result<StatusCode, ApiError> {
    let now = now_unix(&*state.clock);
    write_gate(&state, &auth).await?;
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    let row = live_project(&mut tx, &p).await?;
    projects::archive(&mut tx, &row.id, now)
        .await
        .map_err(db_err("vault project: archive"))?;
    audit(
        &state,
        &mut tx,
        &auth,
        &meta,
        "vault.project_archived",
        &row.id,
        serde_json::json!({ "project": row.slug }),
    )
    .await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Adds an environment after the project's others. Owner and a secrets
/// step-up.
#[utoipa::path(
    post,
    path = "/api/vault/projects/{p}/environments",
    params(("p" = String, Path, description = "Project slug")),
    request_body = NewEnvironment,
    responses(
        (status = 201, description = "The project with the new environment", body = ProjectDetail),
        (status = 400, description = "`validation`: a bad slug, or `shared`", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `forbidden` (not an owner) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project, or archived", body = ErrorBody),
        (status = 409, description = "`conflict` (the environment exists), `recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
    )
)]
pub(crate) async fn add_environment(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    Path(p): Path<String>,
    ApiJson(body): ApiJson<NewEnvironment>,
) -> Result<(StatusCode, Json<ProjectDetail>), ApiError> {
    write_gate(&state, &auth).await?;
    if !model::valid_env_slug(&body.slug) {
        return Err(ApiError::validation(SLUG_RULE));
    }
    if body.slug == SHARED {
        return Err(ApiError::validation(
            "`shared` names the values every environment shares. Pick another name.",
        ));
    }
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    let row = live_project(&mut tx, &p).await?;
    if environments::by_slug(&mut tx, &row.id, &body.slug)
        .await
        .map_err(db_err("vault environment: read"))?
        .is_some()
    {
        return Err(exists(&body.slug));
    }
    let position = environments::next_position(&mut tx, &row.id)
        .await
        .map_err(db_err("vault environment: position"))?;
    environments::insert(
        &mut tx,
        &EnvRow {
            id: model::new_id(),
            project_id: row.id.clone(),
            slug: body.slug.clone(),
            position,
        },
    )
    .await
    .map_err(|e| {
        if is_unique(&e) {
            exists(&body.slug)
        } else {
            internal(e, "vault environment: insert")
        }
    })?;
    audit(
        &state,
        &mut tx,
        &auth,
        &meta,
        "vault.environment_added",
        &row.id,
        serde_json::json!({ "project": row.slug, "env": body.slug }),
    )
    .await?;
    let out = detail(&mut tx, &row).await?;
    commit(tx).await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// Removes an environment that nothing references. `development` stays.
/// The environment also leaves the policy, so adding it again never restores
/// an Operator's write access. Owner and a secrets step-up.
#[utoipa::path(
    delete,
    path = "/api/vault/projects/{p}/environments/{e}",
    params(
        ("p" = String, Path, description = "Project slug"),
        ("e" = String, Path, description = "Environment slug"),
    ),
    responses(
        (status = 204, description = "Removed"),
        (status = 400, description = "`validation`: `development` can't be removed", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `forbidden` (not an owner) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project or environment", body = ErrorBody),
        (status = 409, description = "`conflict` (values or targets still use it), `recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
    )
)]
pub(crate) async fn remove_environment(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    Path((p, e)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    write_gate(&state, &auth).await?;
    if e == DEVELOPMENT {
        return Err(ApiError::validation(
            "Every project keeps its development environment.",
        ));
    }
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    let mut row = live_project(&mut tx, &p).await?;
    let env = environments::by_slug(&mut tx, &row.id, &e)
        .await
        .map_err(db_err("vault environment: read"))?
        .ok_or_else(ApiError::not_found)?;
    let deps = environments::dependents(&mut tx, &env.id)
        .await
        .map_err(db_err("vault environment: dependents"))?;
    if deps.values > 0 {
        return Err(values_first());
    }
    if deps.targets > 0 {
        return Err(ApiError::conflict("Remove its targets first."));
    }
    // A reference the check above does not know is still a conflict, not 500.
    environments::remove(&mut tx, &env.id)
        .await
        .map_err(|err| {
            if is_foreign_key(&err) {
                values_first()
            } else {
                internal(err, "vault environment: remove")
            }
        })?;
    let mut policy = policy_of(&row)?;
    let before = policy.operator_write_envs.len();
    policy.operator_write_envs.retain(|x| *x != env.slug);
    let policy_pruned = policy.operator_write_envs.len() != before;
    if policy_pruned {
        row.policy = policy.to_json();
        projects::update(&mut tx, &row)
            .await
            .map_err(db_err("vault project: update"))?;
    }
    audit(
        &state,
        &mut tx,
        &auth,
        &meta,
        "vault.environment_removed",
        &row.id,
        serde_json::json!({ "project": row.slug, "env": env.slug, "policy_pruned": policy_pruned }),
    )
    .await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn values_first() -> ApiError {
    ApiError::conflict("Remove its values first.")
}

fn is_unique(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_unique_violation)
}

fn is_foreign_key(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .is_some_and(sqlx::error::DatabaseError::is_foreign_key_violation)
}
