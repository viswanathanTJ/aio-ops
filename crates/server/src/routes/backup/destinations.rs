// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! `/api/backups/destinations` (spec §14.1, M4a subset). Secrets are write
//! only: a view says which fields are set, never a value or a prefix.
//!
//! Every write runs in one `BEGIN IMMEDIATE` transaction with its audit
//! rows: `immediate` → the backup service on the transaction → `audit_in`
//! → `commit`. Checks that need DNS or the agent run before it.

use std::collections::BTreeMap;

use aio_ops_audit::AuditResult;
use aio_ops_auth::Role;
use aio_ops_auth::token::now_unix;
use aio_ops_backup::DestinationRow;
use aio_ops_backup::destinations::{
    self as svc, Checked, DestError, DestinationInput, ProbeDeps, SecretInput,
};
use aio_ops_backup::repo::destinations as rows;
use aio_ops_proto::secret::SecretString;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use utoipa::ToSchema;

use crate::audit_ctx;
use crate::error::ErrorBody;
use crate::extract::{ApiJson, AuthSession, ReqMeta, RequireOwnerSudo};
use crate::util::{actor_still_owner, audit_in, commit, immediate, internal};
use crate::{ApiError, AppState};

/// A destination to create or the new state of one to edit.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct BackupDestinationInput {
    /// `local`, `s3`, `sftp` or `webdav`. Cannot change on edit.
    provider: String,
    /// 1 to 128 characters.
    label: String,
    /// Per provider, non-secret:
    /// - `local`: `{root_id, name}` (a root from `local_repo_roots`, name `^[a-z0-9][a-z0-9-]{0,62}$`);
    /// - `s3`: `{endpoint, region, bucket, prefix?}`;
    /// - `sftp`: `{host, port, user, root?, host_key}` where `host_key` is the
    ///   server's full public key line `<keytype> <base64>` (key-only sign-in);
    /// - `webdav`: `{endpoint, root?, user}`.
    #[schema(value_type = Object)]
    config: Value,
    #[serde(default)]
    secrets: BackupDestinationSecrets,
}

/// Write-only secret fields. Blank or absent on edit keeps the stored value.
/// `s3` needs `access_key` and `secret_key`, `sftp` `private_key` (a
/// `password` is refused), `webdav` `password`, `local` none.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct BackupDestinationSecrets {
    #[schema(value_type = Option<String>)]
    access_key: Option<SecretString>,
    #[schema(value_type = Option<String>)]
    secret_key: Option<SecretString>,
    #[schema(value_type = Option<String>)]
    password: Option<SecretString>,
    #[schema(value_type = Option<String>)]
    private_key: Option<SecretString>,
}

impl From<BackupDestinationInput> for DestinationInput {
    fn from(b: BackupDestinationInput) -> Self {
        Self {
            provider: b.provider,
            label: b.label,
            config: b.config,
            secrets: SecretInput {
                access_key: b.secrets.access_key,
                secret_key: b.secrets.secret_key,
                password: b.secrets.password,
                private_key: b.secrets.private_key,
            },
        }
    }
}

/// A destination as the API shows it: never a secret value or prefix.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct BackupDestinationView {
    id: String,
    provider: String,
    label: String,
    /// Display only: the bucket and host, or `user@host`.
    account_hint: Option<String>,
    /// The non-secret config (see the input). An `sftp` config also carries
    /// `host_key_fingerprint` (`SHA256:…`), derived from `host_key`.
    #[schema(value_type = Object)]
    config: Value,
    /// For each secret field of the provider, whether a value is stored.
    secret_set: BTreeMap<String, bool>,
    /// The default local destination: in every plan, cannot be removed.
    is_default_local: bool,
    /// `ok`, `expired` or `error`.
    auth_state: String,
    /// The last test's error, redacted.
    auth_error: Option<String>,
}

/// The answer of a destination test.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct BackupDestinationTest {
    ok: bool,
    /// Why it failed, redacted.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn view(row: &DestinationRow) -> Result<BackupDestinationView, ApiError> {
    let (config, secret_set) = svc::view_parts(row).map_err(dest_err)?;
    Ok(BackupDestinationView {
        id: row.id.clone(),
        provider: row.provider.as_str().to_owned(),
        label: row.label.clone(),
        account_hint: row.account_hint.clone(),
        config,
        secret_set,
        is_default_local: row.is_default_local,
        auth_state: row.auth_state.clone(),
        auth_error: row.auth_error.clone(),
    })
}

fn unprocessable(msg: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation", msg)
}

/// Each service error to its answer. Agent `Busy` and `Refused` are matched
/// here rather than through `From<AgentCallError>` (which would say 503
/// `agent_busy` / 409 `refused`).
fn dest_err(e: DestError) -> ApiError {
    match e {
        DestError::Validation(m) => unprocessable(m),
        DestError::Conflict(code, m) => ApiError::new(StatusCode::CONFLICT, code, m),
        DestError::NotFound => {
            ApiError::new(StatusCode::NOT_FOUND, "not_found", "No such destination.")
        }
        DestError::Sealed => ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "vault_sealed",
            "The secret store is sealed; unseal it and try again.",
        ),
        DestError::WorkerBusy => ApiError::new(
            StatusCode::CONFLICT,
            "worker_busy",
            "A backup job is already running; try again when it finishes.",
        ),
        DestError::PathDenied => ApiError::new(
            StatusCode::FORBIDDEN,
            "path_denied",
            "The agent refused that path.",
        ),
        DestError::Refused(reason) => ApiError::refused(&reason),
        DestError::AgentUnavailable(m) => {
            tracing::warn!(error = %m, "backup: agent call failed");
            ApiError::agent_unavailable()
        }
        DestError::Internal(m) => internal(m, "backup destination operation failed"),
    }
}

fn owner_or_operator(auth: &AuthSession) -> Result<(), ApiError> {
    if auth.user.role == Role::Viewer {
        return Err(ApiError::forbidden(
            "Only an owner or an operator can do this.",
        ));
    }
    Ok(())
}

/// The input checks that need no database, before the transaction: the
/// agent's local roots for a local destination, DNS for SFTP.
async fn checked(state: &AppState, input: BackupDestinationInput) -> Result<Checked, ApiError> {
    let input = DestinationInput::from(input);
    let roots = if input.provider.trim() == "local" {
        Some(
            svc::local_roots(state.backup.agent.as_ref())
                .await
                .map_err(dest_err)?,
        )
    } else {
        None
    };
    svc::check(input, roots.as_deref()).await.map_err(dest_err)
}

fn summary(row: &DestinationRow, secret_changed: bool) -> Value {
    json!({
        "id": row.id,
        "provider": row.provider.as_str(),
        "secret_changed": secret_changed,
    })
}

/// Lists destinations, the default local one first.
#[utoipa::path(
    get,
    path = "/api/backups/destinations",
    operation_id = "backup_destinations_list",
    responses(
        (status = 200, description = "The destinations", body = Vec<BackupDestinationView>),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "A viewer (`forbidden`)", body = ErrorBody),
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    auth: AuthSession,
) -> Result<Json<Vec<BackupDestinationView>>, ApiError> {
    owner_or_operator(&auth)?;
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(|e| internal(e, "cannot open a connection"))?;
    let all = rows::list(&mut c).await.map_err(|e| dest_err(e.into()))?;
    Ok(Json(all.iter().map(view).collect::<Result<_, _>>()?))
}

/// Adds a destination. The first one also creates the instance repository
/// key and the default local destination, in the same transaction.
#[utoipa::path(
    post,
    path = "/api/backups/destinations",
    operation_id = "backup_destination_create",
    request_body = BackupDestinationInput,
    responses(
        (status = 201, description = "The new destination", body = BackupDestinationView),
        (status = 400, description = "Not valid JSON, or an unknown field (`validation`)", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner (`forbidden`), or sudo needed (`sudo_required`)", body = ErrorBody),
        (status = 409, description = "That local repository is already a destination (`conflict`)", body = ErrorBody),
        (status = 422, description = "A bad field, a blocked endpoint or a missing secret (`validation`)", body = ErrorBody),
        (status = 503, description = "The secret store is sealed (`vault_sealed`) or the agent is down (`agent_unavailable`)", body = ErrorBody),
    )
)]
pub(crate) async fn create(
    State(state): State<AppState>,
    RequireOwnerSudo(auth): RequireOwnerSudo,
    meta: ReqMeta,
    ApiJson(body): ApiJson<BackupDestinationInput>,
) -> Result<(StatusCode, Json<BackupDestinationView>), ApiError> {
    let checked = checked(&state, body).await?;
    let now = now_unix(&*state.clock);
    let store = state.hub.secrets();
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    let created = svc::create(&mut tx, store.as_ref(), checked, &auth.user.id, now)
        .await
        .map_err(dest_err)?;
    for w in &created.inserted {
        let entry = audit_ctx::entry(
            "backup.destination_created",
            Some(&auth.user),
            &meta,
            Some(w.row.id.clone()),
            summary(&w.row, w.secret_changed),
            AuditResult::Ok,
        );
        audit_in(&state, &mut tx, entry).await?;
    }
    let out = view(&created.requested().row)?;
    commit(tx).await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// Edits a destination. Blank or absent secret fields keep their value.
#[utoipa::path(
    patch,
    path = "/api/backups/destinations/{id}",
    operation_id = "backup_destination_patch",
    params(("id" = String, Path, description = "Destination id")),
    request_body = BackupDestinationInput,
    responses(
        (status = 200, description = "The destination after the change", body = BackupDestinationView),
        (status = 400, description = "Not valid JSON, or an unknown field (`validation`)", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner (`forbidden`), or sudo needed (`sudo_required`)", body = ErrorBody),
        (status = 404, description = "No such destination", body = ErrorBody),
        (status = 409, description = "The default local destination must stay in place (`local_required`), or a duplicate local repository (`conflict`)", body = ErrorBody),
        (status = 422, description = "A bad field, a changed provider or a blocked endpoint (`validation`)", body = ErrorBody),
        (status = 503, description = "The secret store is sealed (`vault_sealed`) or the agent is down (`agent_unavailable`)", body = ErrorBody),
    )
)]
pub(crate) async fn patch(
    State(state): State<AppState>,
    RequireOwnerSudo(auth): RequireOwnerSudo,
    meta: ReqMeta,
    Path(id): Path<String>,
    ApiJson(body): ApiJson<BackupDestinationInput>,
) -> Result<Json<BackupDestinationView>, ApiError> {
    let checked = checked(&state, body).await?;
    let store = state.hub.secrets();
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    let w = svc::update(&mut tx, store.as_ref(), &id, checked, &auth.user.id)
        .await
        .map_err(dest_err)?;
    let entry = audit_ctx::entry(
        "backup.destination_updated",
        Some(&auth.user),
        &meta,
        Some(id),
        summary(&w.row, w.secret_changed),
        AuditResult::Ok,
    );
    audit_in(&state, &mut tx, entry).await?;
    let out = view(&w.row)?;
    commit(tx).await?;
    Ok(Json(out))
}

/// Removes a destination and its secrets. The repository data stays.
#[utoipa::path(
    delete,
    path = "/api/backups/destinations/{id}",
    operation_id = "backup_destination_delete",
    params(("id" = String, Path, description = "Destination id")),
    responses(
        (status = 204, description = "Removed"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "Not an owner (`forbidden`), or sudo needed (`sudo_required`)", body = ErrorBody),
        (status = 404, description = "No such destination", body = ErrorBody),
        (status = 409, description = "The default local destination (`local_required`)", body = ErrorBody),
        (status = 503, description = "The secret store is sealed (`vault_sealed`)", body = ErrorBody),
    )
)]
pub(crate) async fn delete(
    State(state): State<AppState>,
    RequireOwnerSudo(auth): RequireOwnerSudo,
    meta: ReqMeta,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let store = state.hub.secrets();
    let mut tx = immediate(&state).await?;
    actor_still_owner(&mut tx, &auth.user).await?;
    let row = svc::delete(&mut tx, store.as_ref(), &id)
        .await
        .map_err(dest_err)?;
    let had_secrets = row.secret_fields != "[]";
    let entry = audit_ctx::entry(
        "backup.destination_deleted",
        Some(&auth.user),
        &meta,
        Some(id),
        summary(&row, had_secrets),
        AuditResult::Ok,
    );
    audit_in(&state, &mut tx, entry).await?;
    commit(tx).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Tests a destination: a worker opens (or initialises) its repository and
/// nothing else. Answers within 30 s. The result is recorded as the
/// destination's auth state and audited as `backup.destination_tested`.
#[utoipa::path(
    post,
    path = "/api/backups/destinations/{id}/test",
    operation_id = "backup_destination_test",
    params(("id" = String, Path, description = "Destination id")),
    responses(
        (status = 200, description = "The test ran; `ok` says whether the repository opened", body = BackupDestinationTest),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "A viewer (`forbidden`), or the agent refused the path (`path_denied`)", body = ErrorBody),
        (status = 404, description = "No such destination", body = ErrorBody),
        (status = 409, description = "A backup job is running (`worker_busy`), or the agent refused (`refused`)", body = ErrorBody),
        (status = 503, description = "No backup worker can connect (`worker_unavailable`), the secret store is sealed (`vault_sealed`), or the agent is down (`agent_unavailable`)", body = ErrorBody),
    )
)]
pub(crate) async fn test(
    State(state): State<AppState>,
    auth: AuthSession,
    meta: ReqMeta,
    Path(id): Path<String>,
) -> Result<Json<BackupDestinationTest>, ApiError> {
    owner_or_operator(&auth)?;
    let row = {
        let mut c = state
            .db
            .acquire()
            .await
            .map_err(|e| internal(e, "cannot open a connection"))?;
        rows::get(&mut c, &id)
            .await
            .map_err(|e| dest_err(e.into()))?
            .ok_or_else(|| dest_err(DestError::NotFound))?
    };
    if !state.backup.worker_available() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "worker_unavailable",
            "The backup worker cannot reach the server; check the install.",
        ));
    }
    let store = state.hub.secrets();
    let deps = ProbeDeps {
        store: store.as_ref(),
        agent: state.backup.agent.as_ref(),
        jobs: &state.backup.jobs,
        nonces: &state.backup.nonces,
    };
    let outcome = svc::probe(&deps, &row).await.map_err(dest_err)?;

    let mut tx = immediate(&state).await?;
    // A destination the worker never reached keeps its auth state.
    if let Some(auth_state) = outcome.auth_state() {
        svc::set_auth(&mut tx, &id, auth_state, outcome.error.as_deref())
            .await
            .map_err(dest_err)?;
    }
    let entry = audit_ctx::entry(
        "backup.destination_tested",
        Some(&auth.user),
        &meta,
        Some(id.clone()),
        json!({"id": id, "result": outcome.result()}),
        AuditResult::Ok,
    );
    audit_in(&state, &mut tx, entry).await?;
    commit(tx).await?;
    Ok(Json(BackupDestinationTest {
        ok: outcome.ok,
        error: outcome.error,
    }))
}
