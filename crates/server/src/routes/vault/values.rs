// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Vault values (spec §5.1, §7.1–§7.4, §13, §15): set, override tombstone,
//! the version list, restore and reveal, for one layer of a key at a time.
//! A layer is an environment slug or `shared`.
//!
//! - **Writes** (set, tombstone, restore) need a secrets step-up and a ready
//!   Vault. Owners write every layer; Operators only the environments in the
//!   project's `operator_write_envs`, never `shared`; Viewers nothing. The
//!   role and the policy are read again inside the write's transaction. A
//!   removed or unknown environment is 404.
//! - **Rows are append-only:** a restore seals version n's value again as a
//!   new version (`source = restore`); history is never rewritten. A
//!   tombstone version cannot be restored. Restoring a `plain` key needs an
//!   Owner (C40): its history may hold values from while it was a secret.
//! - **Reveal** is the only answer carrying a stored value
//!   ([`RevealedValue`], `Cache-Control: no-store`). A `plain` key's current
//!   value needs no step-up (Owner or Operator); an earlier version of a
//!   plain key is 400 (C40: it may date from while the key was a secret);
//!   a revealable secret needs the
//!   step-up and the right to write that layer; a write-only secret is 403
//!   `not_revealable` for everyone, audited `vault.reveal_denied`. 10 a minute
//!   per user. A value that does not open is 500 with no plaintext, and
//!   nothing is audited as revealed.
//!
//! Each write and its audit row share one `BEGIN IMMEDIATE` transaction.
//! After commit a secret value is masked at once (redaction feed) and
//! `VaultEvent::ValueChanged` goes out through the store.

use std::collections::HashMap;

use aio_ops_audit::AuditResult;
use aio_ops_auth::token::now_unix;
use aio_ops_auth::{Role, User};
use aio_ops_db::sqlx::SqliteConnection;
use aio_ops_observe_api::Severity;
use aio_ops_secrets::{SecretError, SecretValue, VaultEvent};
use aio_ops_vault::keyring::Keys;
use aio_ops_vault::model::{KeyKind, Policy, Source};
use aio_ops_vault::repo::keys::{self as key_repo, KeyRow};
use aio_ops_vault::repo::projects::{EnvRow, ProjectRow, environments};
use aio_ops_vault::repo::values::{self as value_repo, ValueMeta, ValueRow};
use aio_ops_vault::values::{self as vault_values, Origin, ValueError};
use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};

use super::dto::{
    RevealedValue, VaultLayerQuery, VaultRevealQuery, VaultValueSaved, VaultValueSet,
    VaultValueVersion, errors,
};
use super::keys::live_key;
use super::projects::{SHARED, db_err, live_project};
use super::require_ready;
use crate::audit_ctx;
use crate::extract::{ApiJson, AuthSession, GatedSession, ReqMeta, RequireSecrets};
use crate::util::{Tx, audit_in, commit, immediate, internal, rfc3339};
use crate::{ApiError, AppState, ErrorBody};

/// The largest value, in bytes.
pub(crate) const VALUE_MAX: usize = 64 * 1024;
/// How long the UI shows a revealed value.
const REVEAL_SECONDS: u32 = 30;

const VIEWER_NO: &str = "Viewers can't see or change values.";
const SHARED_NO: &str = "Only an owner can change shared values.";
const SHARED_REVEAL_NO: &str = "Only an owner can reveal shared values.";
const PLAIN_RESTORE_NO: &str = "Only an owner can restore an earlier value of a plain key.";
const PLAIN_OLD_NO: &str = "Only the current value of a plain key can be revealed. Leave out `version`, or pick the newest one.";

/// What a layer check is for; it picks the refusal copy.
#[derive(Clone, Copy)]
enum Act {
    Change,
    Reveal,
}

fn shared_no(act: Act) -> ApiError {
    ApiError::forbidden(match act {
        Act::Change => SHARED_NO,
        Act::Reveal => SHARED_REVEAL_NO,
    })
}

fn env_no(act: Act, env: &str) -> ApiError {
    ApiError::forbidden(match act {
        Act::Change => format!("You can't change values in `{env}`."),
        Act::Reveal => format!("You can't reveal values in `{env}`."),
    })
}

/// The coarse role check every write makes before anything else:
/// Viewers never; Operators never on the shared layer. The policy is checked
/// in the transaction ([`may_write`]).
fn may_try(auth: &AuthSession, env: &str) -> Result<(), ApiError> {
    match auth.user.role {
        Role::Owner => Ok(()),
        Role::Operator if env != SHARED => Ok(()),
        Role::Operator => Err(shared_no(Act::Change)),
        Role::Viewer => Err(ApiError::forbidden(VIEWER_NO)),
    }
}

/// The actor's role read again inside the transaction (the extractor read it
/// on another connection); 403 when they are gone or disabled.
async fn fresh_role(tx: &mut Tx, user: &User) -> Result<Role, ApiError> {
    match aio_ops_auth::users::by_id(tx, &user.id).await? {
        Some(u) if u.disabled_at.is_none() => Ok(u.role),
        _ => Err(ApiError::forbidden(VIEWER_NO)),
    }
}

/// Spec §7.4: an Owner writes every layer, an Operator the environments of
/// `operator_write_envs` only, a Viewer nothing.
fn may_write(role: Role, policy: &Policy, layer: Option<&EnvRow>) -> Result<(), ApiError> {
    may_act(Act::Change, role, policy, layer)
}

/// [`may_write`] for a reveal of a revealable secret (the same rule), with
/// the reveal copy.
fn may_reveal(role: Role, policy: &Policy, layer: Option<&EnvRow>) -> Result<(), ApiError> {
    may_act(Act::Reveal, role, policy, layer)
}

fn may_act(act: Act, role: Role, policy: &Policy, layer: Option<&EnvRow>) -> Result<(), ApiError> {
    match (role, layer) {
        (Role::Owner, _) => Ok(()),
        (Role::Operator, None) => Err(shared_no(act)),
        (Role::Operator, Some(e)) if policy.operator_write_envs.contains(&e.slug) => Ok(()),
        (Role::Operator, Some(e)) => Err(env_no(act, &e.slug)),
        (Role::Viewer, _) => Err(ApiError::forbidden(VIEWER_NO)),
    }
}

fn policy_of(row: &ProjectRow) -> Result<Policy, ApiError> {
    Policy::from_json(&row.policy).map_err(|e| internal(e, "vault value: policy"))
}

fn kind_of(row: &KeyRow) -> Result<KeyKind, ApiError> {
    KeyKind::parse(&row.kind).ok_or_else(|| internal("unknown key kind", "vault value: kind"))
}

/// The loaded keys; 423 while sealed, 409 before set-up.
fn loaded_keys(state: &AppState) -> Result<std::sync::Arc<Keys>, ApiError> {
    state.vault.store.keys().map_err(|e| match e {
        SecretError::Sealed => errors::vault_sealed(),
        SecretError::NotSetUp => errors::vault_not_set_up(),
        other => internal(other, "vault value: keys"),
    })
}

fn value_err(what: &'static str) -> impl Fn(ValueError) -> ApiError {
    move |e| internal(e, what)
}

/// A layer: `None` for `shared`, else the live environment (404 when it is
/// unknown or removed).
async fn layer_of(
    db: &mut SqliteConnection,
    project: &ProjectRow,
    env: &str,
) -> Result<Option<EnvRow>, ApiError> {
    if env == SHARED {
        return Ok(None);
    }
    environments::by_slug(db, &project.id, env)
        .await
        .map_err(db_err("vault value: environment"))?
        .map(Some)
        .ok_or_else(ApiError::not_found)
}

/// The live project, live key and layer a route names (404 for any missing).
async fn target(
    db: &mut SqliteConnection,
    p: &str,
    k: &str,
    env: &str,
) -> Result<(ProjectRow, KeyRow, Option<EnvRow>), ApiError> {
    let project = live_project(db, p).await?;
    let key = live_key(db, &project, k).await?;
    let layer = layer_of(db, &project, env).await?;
    Ok((project, key, layer))
}

fn layer_name(layer: Option<&EnvRow>) -> &str {
    layer.map_or(SHARED, |e| e.slug.as_str())
}

/// Appends the audit row of a value change (`target` = the value row id).
#[allow(
    clippy::too_many_arguments,
    reason = "one call shape for the three writes"
)]
async fn audit_value(
    state: &AppState,
    tx: &mut Tx,
    auth: &AuthSession,
    meta: &ReqMeta,
    action: &str,
    target: Option<String>,
    summary: serde_json::Value,
    result: AuditResult,
) -> Result<(), ApiError> {
    audit_in(
        state,
        tx,
        audit_ctx::entry(action, Some(&auth.user), meta, target, summary, result),
    )
    .await
}

fn summary(
    project: &ProjectRow,
    key: &KeyRow,
    layer: Option<&EnvRow>,
    version: u32,
) -> serde_json::Value {
    serde_json::json!({
        "project": project.slug,
        "key": key.name,
        "env": layer_name(layer),
        "version": version,
    })
}

/// After commit: a secret value is masked at once (spec §5.5), and the
/// change goes out to subscribers.
async fn after_change(
    state: &AppState,
    project: &ProjectRow,
    key: &KeyRow,
    layer: Option<&EnvRow>,
    plain: Option<&SecretValue>,
) {
    if let Some(v) = plain
        && key.kind == KeyKind::Secret.as_str()
    {
        state.vault.store.feed_one(v.expose()).await;
    }
    state.vault.store.emit(VaultEvent::ValueChanged {
        project: project.slug.clone(),
        key: key.name.clone(),
        env: layer.map(|e| e.slug.clone()),
    });
}

fn origin<'a>(source: Source, from: Option<u32>, by: &'a str, now: i64) -> Origin<'a> {
    Origin {
        source,
        restored_from_version: from,
        by,
        now,
    }
}

/// Stores a new version of one layer of a key.
#[utoipa::path(
    put,
    operation_id = "vault_values_set",
    path = "/api/vault/projects/{p}/keys/{k}/values/{env}",
    params(
        ("p" = String, Path, description = "Project slug"),
        ("k" = String, Path, description = "Key name"),
        ("env" = String, Path, description = "Environment slug, or `shared`"),
    ),
    request_body = VaultValueSet,
    responses(
        (status = 200, description = "The new version", body = VaultValueSaved),
        (status = 400, description = "`validation`: a bad body", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `forbidden` (role or environment) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project, key or environment", body = ErrorBody),
        (status = 409, description = "`recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 413, description = "`validation`: the value is over 64 KiB", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
    )
)]
pub(crate) async fn set(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    Path((p, k, env)): Path<(String, String, String)>,
    ApiJson(body): ApiJson<VaultValueSet>,
) -> Result<Json<VaultValueSaved>, ApiError> {
    let VaultValueSet { value } = body;
    let plain = SecretValue::new(value.into_bytes());
    let now = now_unix(&*state.clock);
    may_try(&auth, &env)?;
    require_ready(&state).await?;
    if plain.expose().len() > VALUE_MAX {
        return Err(ApiError::payload_too_large());
    }
    let keys = loaded_keys(&state)?;

    let mut tx = immediate(&state).await?;
    let (project, key, layer) = target(&mut tx, &p, &k, &env).await?;
    may_write(
        fresh_role(&mut tx, &auth.user).await?,
        &policy_of(&project)?,
        layer.as_ref(),
    )?;
    let by = format!("user:{}", auth.user.id);
    let written = vault_values::set_value(
        &mut tx,
        &keys,
        &key.id,
        layer.as_ref().map(|e| e.id.as_str()),
        &plain,
        &origin(Source::Ui, None, &by, now),
    )
    .await
    .map_err(value_err("vault value: set"))?;
    audit_value(
        &state,
        &mut tx,
        &auth,
        &meta,
        "vault.value_set",
        Some(written.id.clone()),
        summary(&project, &key, layer.as_ref(), written.version),
        AuditResult::Ok,
    )
    .await?;
    commit(tx).await?;
    after_change(&state, &project, &key, layer.as_ref(), Some(&plain)).await;
    Ok(Json(VaultValueSaved {
        version: written.version,
        message: format!("`{}` saved.", key.name),
    }))
}

/// Removes a layer's value with a tombstone: an environment's tombstone hides
/// the shared value there. Removing an already removed value writes nothing.
#[utoipa::path(
    delete,
    operation_id = "vault_values_remove",
    path = "/api/vault/projects/{p}/keys/{k}/values/{env}",
    params(
        ("p" = String, Path, description = "Project slug"),
        ("k" = String, Path, description = "Key name"),
        ("env" = String, Path, description = "Environment slug, or `shared`"),
    ),
    responses(
        (status = 204, description = "Removed"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `forbidden` (role or environment) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project, key or environment", body = ErrorBody),
        (status = 409, description = "`recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
    )
)]
pub(crate) async fn remove(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    Path((p, k, env)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let now = now_unix(&*state.clock);
    may_try(&auth, &env)?;
    require_ready(&state).await?;
    let keys = loaded_keys(&state)?;

    let mut tx = immediate(&state).await?;
    let (project, key, layer) = target(&mut tx, &p, &k, &env).await?;
    may_write(
        fresh_role(&mut tx, &auth.user).await?,
        &policy_of(&project)?,
        layer.as_ref(),
    )?;
    let by = format!("user:{}", auth.user.id);
    let Some(written) = vault_values::tombstone(
        &mut tx,
        &keys,
        &key.id,
        layer.as_ref().map(|e| e.id.as_str()),
        &origin(Source::Ui, None, &by, now),
    )
    .await
    .map_err(value_err("vault value: tombstone"))?
    else {
        // Already removed: the transaction rolls back when dropped.
        return Ok(StatusCode::NO_CONTENT);
    };
    audit_value(
        &state,
        &mut tx,
        &auth,
        &meta,
        "vault.value_removed",
        Some(written.id.clone()),
        summary(&project, &key, layer.as_ref(), written.version),
        AuditResult::Ok,
    )
    .await?;
    commit(tx).await?;
    after_change(&state, &project, &key, layer.as_ref(), None).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `n` from the path, or 404 (no such version can exist).
fn version_of(n: &str) -> Result<u32, ApiError> {
    n.parse::<u32>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(ApiError::not_found)
}

/// Opens `row`, logging (by key and row id, never the value) and answering
/// 500 when it does not open.
fn open_row(keys: &Keys, row: &ValueRow) -> Result<SecretValue, ApiError> {
    vault_values::decrypt(keys, row).map_err(|_| {
        tracing::warn!(
            key_id = %row.key_id,
            value_id = %row.id,
            "vault value: a stored value did not open"
        );
        ApiError::internal()
    })
}

/// Writes version `n`'s value again as the layer's next version
/// (`source = restore`). History is never rewritten.
#[utoipa::path(
    post,
    operation_id = "vault_values_restore",
    path = "/api/vault/projects/{p}/keys/{k}/versions/{n}/restore",
    params(
        ("p" = String, Path, description = "Project slug"),
        ("k" = String, Path, description = "Key name"),
        ("n" = u32, Path, description = "The version to restore"),
        VaultLayerQuery,
    ),
    responses(
        (status = 200, description = "The new version", body = VaultValueSaved),
        (status = 400, description = "`validation`: a bad query, or version `n` is a removal", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `forbidden` (role, environment, or a plain key and not an owner) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project, key, environment or version", body = ErrorBody),
        (status = 409, description = "`recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
        (status = 500, description = "`internal`: the stored value does not open", body = ErrorBody),
    )
)]
pub(crate) async fn restore(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    Path((p, k, n)): Path<(String, String, String)>,
    query: Result<Query<VaultLayerQuery>, QueryRejection>,
) -> Result<Json<VaultValueSaved>, ApiError> {
    let now = now_unix(&*state.clock);
    let Query(q) =
        query.map_err(|_| ApiError::validation("Say which environment, or `shared`."))?;
    may_try(&auth, &q.env)?;
    require_ready(&state).await?;
    let from = version_of(&n)?;
    let keys = loaded_keys(&state)?;

    let mut tx = immediate(&state).await?;
    let (project, key, layer) = target(&mut tx, &p, &k, &q.env).await?;
    let role = fresh_role(&mut tx, &auth.user).await?;
    may_write(role, &policy_of(&project)?, layer.as_ref())?;
    // C40: a plain key's history may hold values from while it was a
    // secret, so bringing one back is the owner's call.
    if kind_of(&key)? == KeyKind::Plain && role != Role::Owner {
        return Err(ApiError::forbidden(PLAIN_RESTORE_NO));
    }
    let env_id = layer.as_ref().map(|e| e.id.as_str());
    let old = value_repo::at_version(&mut tx, &key.id, env_id, from)
        .await
        .map_err(db_err("vault value: read"))?
        .ok_or_else(ApiError::not_found)?;
    if old.tombstone {
        return Err(ApiError::validation(format!(
            "Version {from} removed the value. Restore a version that holds one."
        )));
    }
    let plain = open_row(&keys, &old)?;
    let by = format!("user:{}", auth.user.id);
    let written = vault_values::set_value(
        &mut tx,
        &keys,
        &key.id,
        env_id,
        &plain,
        &origin(Source::Restore, Some(from), &by, now),
    )
    .await
    .map_err(value_err("vault value: restore"))?;
    let mut s = summary(&project, &key, layer.as_ref(), written.version);
    s["from_version"] = serde_json::json!(from);
    audit_value(
        &state,
        &mut tx,
        &auth,
        &meta,
        "vault.value_restored",
        Some(written.id.clone()),
        s,
        AuditResult::Ok,
    )
    .await?;
    commit(tx).await?;
    after_change(&state, &project, &key, layer.as_ref(), Some(&plain)).await;
    Ok(Json(VaultValueSaved {
        version: written.version,
        message: format!("`{}` restored from version {from}.", key.name),
    }))
}

/// `created_by` as a username when it names a known user.
async fn writer_names(
    db: &mut SqliteConnection,
    rows: &[ValueMeta],
) -> Result<HashMap<String, String>, ApiError> {
    let mut out = HashMap::new();
    for r in rows {
        if out.contains_key(&r.created_by) {
            continue;
        }
        if let Some(id) = r.created_by.strip_prefix("user:")
            && let Some(u) = aio_ops_auth::users::by_id(db, id).await?
        {
            out.insert(r.created_by.clone(), u.username);
        }
    }
    Ok(out)
}

/// The versions of one layer of a key, newest first. Every role; never a
/// value.
#[utoipa::path(
    get,
    operation_id = "vault_values_versions",
    path = "/api/vault/projects/{p}/keys/{k}/versions",
    params(
        ("p" = String, Path, description = "Project slug"),
        ("k" = String, Path, description = "Key name"),
        VaultLayerQuery,
    ),
    responses(
        (status = 200, description = "Versions, newest first", body = [VaultValueVersion]),
        (status = 400, description = "`validation`: no or a bad `env`", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 404, description = "No such project, key or environment", body = ErrorBody),
    )
)]
pub(crate) async fn versions(
    State(state): State<AppState>,
    _auth: AuthSession,
    Path((p, k)): Path<(String, String)>,
    query: Result<Query<VaultLayerQuery>, QueryRejection>,
) -> Result<Json<Vec<VaultValueVersion>>, ApiError> {
    let Query(q) =
        query.map_err(|_| ApiError::validation("Say which environment, or `shared`."))?;
    let mut c = state
        .db
        .acquire()
        .await
        .map_err(db_err("vault value: db"))?;
    let (_, key, layer) = target(&mut c, &p, &k, &q.env).await?;
    let rows = value_repo::versions(&mut c, &key.id, layer.as_ref().map(|e| e.id.as_str()))
        .await
        .map_err(db_err("vault value: versions"))?;
    let names = writer_names(&mut c, &rows).await?;
    let out = rows
        .into_iter()
        .map(|r| {
            Ok(VaultValueVersion {
                version: r.version,
                created_at: rfc3339(r.created_at)?,
                created_by: names.get(&r.created_by).cloned().unwrap_or(r.created_by),
                source: r.source,
                is_empty: r.is_empty,
                is_placeholder: r.is_placeholder,
                tombstone: r.tombstone,
                restored_from_version: r.restored_from_version,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(Json(out))
}

/// Reveals one stored version of one layer (spec §7.3). See the module docs
/// for who may.
#[utoipa::path(
    post,
    operation_id = "vault_values_reveal",
    path = "/api/vault/projects/{p}/keys/{k}/reveal",
    params(
        ("p" = String, Path, description = "Project slug"),
        ("k" = String, Path, description = "Key name"),
        VaultRevealQuery,
    ),
    responses(
        (status = 200, description = "The value, for 30 s", body = RevealedValue,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        (status = 400, description = "`validation`: a bad query, or an earlier `version` of a plain key", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`not_revealable` (even for the owner), `secrets_required`, `forbidden` (role or environment) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project, key, environment or version, or the value was removed", body = ErrorBody),
        (status = 409, description = "`vault_not_set_up`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
        (status = 429, description = "`rate_limited`: 10 reveals a minute", body = ErrorBody),
        (status = 500, description = "`internal`: the stored value does not open", body = ErrorBody),
    )
)]
pub(crate) async fn reveal(
    State(state): State<AppState>,
    parts: Parts,
    GatedSession(auth): GatedSession,
    meta: ReqMeta,
    Path((p, k)): Path<(String, String)>,
    query: Result<Query<VaultRevealQuery>, QueryRejection>,
) -> Result<(HeaderMap, Json<RevealedValue>), ApiError> {
    let now = now_unix(&*state.clock);
    // Spec §7.3: Viewers never see values, plain ones included.
    if auth.user.role == Role::Viewer {
        return Err(ApiError::forbidden(VIEWER_NO));
    }
    state
        .vault
        .reveal
        .check(&auth.user.id)
        .map_err(ApiError::rate_limited)?;
    let Query(q) = query.map_err(|_| ApiError::validation("That query isn't valid."))?;
    let keys = loaded_keys(&state)?;
    // The access hook is asked before the transaction opens, as the
    // `RequireSecrets` extractor asks it first; its answer only binds a
    // revealable secret (below), so plain and write-only reveals are unchanged.
    let stepup = crate::signals::stepup_allowed(&parts);

    let mut tx = immediate(&state).await?;
    let (project, key, layer) = target(&mut tx, &p, &k, &q.env).await?;
    let role = fresh_role(&mut tx, &auth.user).await?;
    if role == Role::Viewer {
        return Err(ApiError::forbidden(VIEWER_NO));
    }
    let kind = kind_of(&key)?;
    let secret = kind == KeyKind::Secret;
    if secret && key.revealable {
        // The step-up checks `RequireSecrets` makes, for secrets only.
        stepup?;
        crate::extract::require_secrets_window(&auth, now)?;
        may_reveal(role, &policy_of(&project)?, layer.as_ref())?;
    }
    let env_id = layer.as_ref().map(|e| e.id.as_str());
    let row = match q.version {
        // C40: a plain key reveals its current value only.
        Some(v) if !secret => {
            let current = value_repo::current(&mut tx, &key.id, env_id)
                .await
                .map_err(db_err("vault value: read"))?;
            if current.as_ref().is_some_and(|c| c.version != v) {
                return Err(ApiError::validation(PLAIN_OLD_NO));
            }
            Ok(current)
        }
        Some(v) => value_repo::at_version(&mut tx, &key.id, env_id, v).await,
        None => value_repo::current(&mut tx, &key.id, env_id).await,
    }
    .map_err(db_err("vault value: read"))?
    .filter(|r| !r.tombstone)
    .ok_or_else(ApiError::not_found)?;
    let s = summary(&project, &key, layer.as_ref(), row.version);

    if secret && !key.revealable {
        audit_value(
            &state,
            &mut tx,
            &auth,
            &meta,
            "vault.reveal_denied",
            Some(row.id.clone()),
            s,
            AuditResult::Denied,
        )
        .await?;
        commit(tx).await?;
        return Err(errors::not_revealable());
    }

    let plain = open_row(&keys, &row)?;
    // `from_utf8` on the borrowed buffer: no unzeroized copy on the error path.
    // The text goes straight into the answer, which wipes it on drop, so an
    // audit or commit failure below never leaves it behind.
    let revealed = RevealedValue {
        value: std::str::from_utf8(plain.expose())
            .map_err(|_| internal("a stored value is not UTF-8", "vault value: reveal"))?
            .to_owned(),
        expires_in_s: REVEAL_SECONDS,
    };
    drop(plain);
    let alert = secret
        && key_repo::reveal_alert(&mut tx)
            .await
            .map_err(db_err("vault value: settings"))?;
    audit_value(
        &state,
        &mut tx,
        &auth,
        &meta,
        "vault.revealed",
        Some(row.id.clone()),
        s.clone(),
        AuditResult::Ok,
    )
    .await?;
    commit(tx).await?;
    if alert {
        let mut data = s;
        data["by"] = serde_json::json!(auth.user.username);
        state
            .hub
            .events()
            .emit("secret.revealed", &project.slug, Severity::Info, data)
            .await;
    }
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok((headers, Json(revealed)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;

    fn status(e: ApiError) -> StatusCode {
        e.into_response().status()
    }

    /// The extractor read an Operator; the role changed to Viewer before the
    /// write's transaction opened. The in-transaction re-read sees Viewer and
    /// the layer check refuses, whatever the policy allows.
    #[tokio::test]
    async fn fresh_role_sees_a_demotion_the_extractor_missed() {
        let dir = tempfile::tempdir().unwrap();
        let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
        let mut c = pool.acquire().await.unwrap();
        let stale = aio_ops_auth::users::create(&mut c, "olga", "Olga", None, Role::Operator, 1)
            .await
            .unwrap();
        aio_ops_auth::users::set_role(&mut c, &stale.id, Role::Viewer)
            .await
            .unwrap();
        drop(c);

        let mut tx: Tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        assert_eq!(stale.role, Role::Operator);
        let role = fresh_role(&mut tx, &stale).await.unwrap();
        assert_eq!(role, Role::Viewer);
        let dev = EnvRow {
            id: "env-dev".to_owned(),
            project_id: "p".to_owned(),
            slug: "development".to_owned(),
            position: 0,
        };
        let policy = Policy::default();
        assert!(policy.operator_write_envs.contains(&dev.slug));
        assert!(may_write(stale.role, &policy, Some(&dev)).is_ok());
        let refused = may_write(role, &policy, Some(&dev)).unwrap_err();
        assert_eq!(status(refused), StatusCode::FORBIDDEN);

        // A user who is gone is refused by the re-read itself.
        aio_ops_auth::users::set_disabled(&mut tx, &stale.id, Some(2))
            .await
            .unwrap();
        let gone = fresh_role(&mut tx, &stale).await.unwrap_err();
        assert_eq!(status(gone), StatusCode::FORBIDDEN);
    }
}
