// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Vault keys (spec §7.2–§7.4, §13): a key's name, kind, exposure,
//! revealable flag, rotation reminder and note. Never a secret's value.
//!
//! - **List** (every role): one query for the keys and one for the current
//!   version of each layer. Only `plain` keys' values are decrypted, and only
//!   for Owners and Operators; a sealed Vault lists them as `null`. A plain
//!   value that does not open is `null` with `value_error: true` (logged by
//!   key and row id); the rest of the list still answers.
//! - **Writes** are the shared layer's rule (spec §7.4): an owner with a
//!   secrets step-up and a ready Vault. A kind change, or turning
//!   `revealable` on, also needs sudo; turning it off does not. Whether a
//!   change needs sudo depends on the stored row, so `PATCH` decides it inside
//!   its transaction, after the readiness check.
//! - **Exposure:** `server_only` is refused while the key is assigned to an
//!   Android or web target (422 `server_only_to_client`, nothing saved). The
//!   database trigger is the second line and maps to the same answer.
//!
//! Each write and its audit row share one `BEGIN IMMEDIATE` transaction; the
//! audit summary names fields, never a note's text.

use std::collections::HashMap;

use aio_ops_auth::Role;
use aio_ops_auth::token::now_unix;
use aio_ops_db::sqlx::SqliteConnection;
use aio_ops_observe_api::Severity;
use aio_ops_vault::crypto::Key32;
use aio_ops_vault::model::{self, Exposure, KeyKind};
use aio_ops_vault::repo::keys::{self, KeyRow};
use aio_ops_vault::repo::projects::{EnvRow, ProjectRow, environments};
use aio_ops_vault::repo::values::{self, LayerRow};
use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;

use super::dto::{
    VaultKeyChange, VaultKeyLayer, VaultKeyView, VaultKeysQuery, VaultNewKey, errors,
};
use super::projects::{audit, db_err, is_unique, live_project, owner_only};
use super::require_ready;
use crate::extract::{ApiJson, AuthSession, ReqMeta, RequireSecrets, require_sudo_too};
use crate::util::{commit, immediate, internal, rfc3339};
use crate::{ApiError, AppState, ErrorBody};

/// Rotation reminders: 1 to this many days.
const DAYS_MAX: u32 = 3650;
/// The reminder interval when the setting is missing (spec §6.1).
const DEFAULT_DAYS: i64 = 365;

const NAME_RULE: &str = "Use letters, numbers and underscores, starting with a letter.";
const ONLY_SECRET_REVEALABLE: &str = "Only a secret can be revealable.";

/// 409 with the spec §13 copy; the scope is the project slug.
fn exists(key: &str, project: &str) -> ApiError {
    ApiError::conflict(format!("`{key}` already exists in {project}."))
}

/// The trimmed note, `None` when blank; 400 when too long or when it looks
/// like it holds a credential. The error never repeats the note.
fn clean_note(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(note) = raw.map(str::trim).filter(|n| !n.is_empty()) else {
        return Ok(None);
    };
    if note.chars().any(model::unsafe_text_char) {
        return Err(ApiError::validation(
            "Keep the note to one line, with no control characters.",
        ));
    }
    if note.chars().count() > model::NOTE_MAX {
        return Err(ApiError::validation(format!(
            "Keep the note to {} characters.",
            model::NOTE_MAX
        )));
    }
    if !model::note_ok(note) {
        return Err(ApiError::validation(
            "That note looks like it holds a token or password. Notes never hold values.",
        ));
    }
    Ok(Some(note.to_owned()))
}

/// A reminder interval (`None` = off), or 400.
fn days(v: Option<u32>) -> Result<Option<i64>, ApiError> {
    match v {
        None => Ok(None),
        Some(d) if (1..=DAYS_MAX).contains(&d) => Ok(Some(i64::from(d))),
        Some(_) => Err(ApiError::validation(format!(
            "Enter 1 to {DAYS_MAX} days, or turn rotation reminders off."
        ))),
    }
}

fn kind_of(row: &KeyRow) -> Result<KeyKind, ApiError> {
    KeyKind::parse(&row.kind).ok_or_else(|| internal("unknown key kind", "vault key: kind"))
}

fn exposure_of(row: &KeyRow) -> Result<Exposure, ApiError> {
    Exposure::parse(&row.exposure)
        .ok_or_else(|| internal("unknown key exposure", "vault key: exposure"))
}

/// The live key `name` of the project, or 404.
pub(super) async fn live_key(
    db: &mut SqliteConnection,
    project: &ProjectRow,
    name: &str,
) -> Result<KeyRow, ApiError> {
    keys::by_name(db, &project.id, name)
        .await
        .map_err(db_err("vault key: read"))?
        .ok_or_else(ApiError::not_found)
}

/// The view of one layer, taking the row's strings rather than copying them.
/// `stamps` caches each `created_at`'s RFC 3339 text: an import writes every
/// layer with one timestamp, so a list formats a handful, not one per layer.
fn layer_view(r: LayerRow, stamps: &mut HashMap<i64, String>) -> Result<VaultKeyLayer, ApiError> {
    let updated_at = match stamps.get(&r.created_at) {
        Some(s) => s.clone(),
        None => {
            let s = rfc3339(r.created_at)?;
            stamps.insert(r.created_at, s.clone());
            s
        }
    };
    Ok(VaultKeyLayer {
        env: r.env_slug,
        version: r.version,
        updated_at,
        updated_by: r.created_by_name.unwrap_or(r.created_by),
        is_empty: r.is_empty,
        is_placeholder: r.is_placeholder,
        tombstone: r.tombstone,
    })
}

/// A plain value that does not open: no plaintext, only the row it came from.
struct OpenFailed;

/// The value a `plain` key shows: with `env`, what that environment gets
/// (spec §7.1 layering); without, the shared layer's. A value that does not
/// open is logged by key and row id and fails closed for that key only.
fn plain_value(
    kek: &Key32,
    layers: &[LayerRow],
    env: Option<&EnvRow>,
) -> Result<Option<String>, OpenFailed> {
    let shared = layers.iter().find(|r| r.env_id.is_none());
    let row = match env {
        Some(e) => {
            let over = layers
                .iter()
                .find(|r| r.env_id.as_deref() == Some(e.id.as_str()));
            aio_ops_vault::values::final_layer(shared, over)
        }
        None => shared,
    };
    let Some(row) = row else {
        return Ok(None);
    };
    let text = aio_ops_vault::values::decrypt_plain(kek, row).map_err(|_| {
        tracing::warn!(
            key_id = %row.key_id,
            value_id = %row.id,
            "vault key: plain value did not open; listed without it"
        );
        OpenFailed
    })?;
    Ok(text.map(|t| String::clone(&t)))
}

/// The views of `rows` (keys of `project`), with their current layers (only
/// `env`'s and the shared one when `env` is given; only `only_key`'s when
/// that is given). With `show_plain`, and while the Vault's keys are loaded,
/// `plain` keys carry their value.
async fn views(
    state: &AppState,
    db: &mut SqliteConnection,
    project: &ProjectRow,
    env: Option<&EnvRow>,
    only_key: Option<&str>,
    show_plain: bool,
    rows: Vec<KeyRow>,
) -> Result<Vec<VaultKeyView>, ApiError> {
    // Sealed (or not set up): no key, so no plain value; the list still works.
    let kek = if show_plain {
        state.vault.store.keys().ok().map(|k| k.kek())
    } else {
        None
    };
    let all = values::current_layers(
        db,
        &project.id,
        env.map(|e| e.id.as_str()),
        only_key,
        kek.is_some(),
    )
    .await
    .map_err(db_err("vault keys: layers"))?;
    // The layers arrive ordered by key id: one map entry (and one id copy)
    // per key, not per layer.
    let mut by_key: HashMap<String, Vec<LayerRow>> = HashMap::with_capacity(rows.len());
    for r in all {
        match by_key.get_mut(r.key_id.as_str()) {
            Some(v) => v.push(r),
            None => {
                by_key.insert(r.key_id.clone(), vec![r]);
            }
        }
    }
    let mut stamps = HashMap::new();
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let kind = kind_of(&row)?;
        let layers = by_key.remove(&row.id).unwrap_or_default();
        let (value, value_error) = match (&kek, kind) {
            (Some(kek), KeyKind::Plain) => match plain_value(kek, &layers, env) {
                Ok(v) => (v, None),
                Err(OpenFailed) => (None, Some(true)),
            },
            _ => (None, None),
        };
        out.push(VaultKeyView {
            kind: kind.into(),
            exposure: exposure_of(&row)?.into(),
            revealable: row.revealable,
            rotate_after_days: row
                .rotate_after_days
                .map(u32::try_from)
                .transpose()
                .map_err(|e| internal(e, "vault key: rotate_after_days"))?,
            layers: layers
                .into_iter()
                .map(|l| layer_view(l, &mut stamps))
                .collect::<Result<_, _>>()?,
            value,
            value_error,
            name: row.name,
            note: row.note,
        });
    }
    Ok(out)
}

/// The view of one key after a write: its layers, never a value (the list is
/// the only place a value is decrypted, so a value that does not open never
/// blocks a metadata change).
async fn one_view(
    state: &AppState,
    db: &mut SqliteConnection,
    project: &ProjectRow,
    row: KeyRow,
) -> Result<VaultKeyView, ApiError> {
    let id = row.id.clone();
    views(state, db, project, None, Some(&id), false, vec![row])
        .await?
        .pop()
        .ok_or_else(|| internal("no view", "vault key: view"))
}

/// The project's live keys by name, each with the current version of its
/// layers. `plain` values for Owners and Operators only.
#[utoipa::path(
    get,
    operation_id = "vault_keys_list",
    path = "/api/vault/projects/{p}/keys",
    params(("p" = String, Path, description = "Project slug"), VaultKeysQuery),
    responses(
        (status = 200, description = "Live keys, by name", body = [VaultKeyView]),
        (status = 400, description = "`validation`: a bad query", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 404, description = "No such project or environment", body = ErrorBody),
        (status = 500, description = "`internal`: the database failed", body = ErrorBody),
    )
)]
pub(crate) async fn list(
    State(state): State<AppState>,
    auth: AuthSession,
    Path(p): Path<String>,
    query: Result<Query<VaultKeysQuery>, QueryRejection>,
) -> Result<Json<Vec<VaultKeyView>>, ApiError> {
    let Query(q) = query.map_err(|_| ApiError::validation("That query isn't valid."))?;
    let mut c = state.db.acquire().await.map_err(db_err("vault keys: db"))?;
    let project = live_project(&mut c, &p).await?;
    // `?env=` with nothing after it means no filter.
    let env = match q.env.as_deref().filter(|x| !x.is_empty()) {
        Some(slug) => Some(
            environments::by_slug(&mut c, &project.id, slug)
                .await
                .map_err(db_err("vault keys: environment"))?
                .ok_or_else(ApiError::not_found)?,
        ),
        None => None,
    };
    let rows = keys::list_for_project(&mut c, &project.id)
        .await
        .map_err(db_err("vault keys: list"))?;
    // Spec §7.3: Viewers never see values, plain ones included.
    let show_plain = matches!(auth.user.role, Role::Owner | Role::Operator);
    Ok(Json(
        views(
            &state,
            &mut c,
            &project,
            env.as_ref(),
            None,
            show_plain,
            rows,
        )
        .await?,
    ))
}

/// Creates a key with no value. Owner and a secrets step-up; a revealable
/// key also needs sudo.
#[utoipa::path(
    post,
    operation_id = "vault_keys_create",
    path = "/api/vault/projects/{p}/keys",
    params(("p" = String, Path, description = "Project slug")),
    request_body = VaultNewKey,
    responses(
        (status = 201, description = "The new key", body = VaultKeyView),
        (status = 400, description = "`validation`: a bad name, note or reminder, or a revealable plain key", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `sudo_required` (revealable), `forbidden` (not an owner) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project, or archived", body = ErrorBody),
        (status = 409, description = "`conflict` (the name is taken), `recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
    )
)]
pub(crate) async fn create(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    Path(p): Path<String>,
    ApiJson(body): ApiJson<VaultNewKey>,
) -> Result<(StatusCode, Json<VaultKeyView>), ApiError> {
    let now = now_unix(&*state.clock);
    owner_only(&auth)?;
    if body.revealable {
        require_sudo_too(&auth, now)?;
    }
    require_ready(&state).await?;
    if !model::valid_key_name(&body.name) {
        return Err(ApiError::validation(NAME_RULE));
    }
    let kind = KeyKind::from(body.kind);
    let exposure = Exposure::from(body.exposure);
    if body.revealable && kind != KeyKind::Secret {
        return Err(ApiError::validation(ONLY_SECRET_REVEALABLE));
    }
    let note = clean_note(body.note.as_deref())?;
    let asked_days = body.rotate_after_days.map(days).transpose()?;

    let mut tx = immediate(&state).await?;
    let project = live_project(&mut tx, &p).await?;
    if keys::by_name(&mut tx, &project.id, &body.name)
        .await
        .map_err(db_err("vault key: read"))?
        .is_some()
    {
        return Err(exists(&body.name, &project.slug));
    }
    let rotate_after_days = match asked_days {
        Some(d) => d,
        None => keys::default_rotation_days(&mut tx)
            .await
            .map_err(db_err("vault key: settings"))?
            .unwrap_or(Some(DEFAULT_DAYS)),
    };
    let row = KeyRow {
        id: model::new_id(),
        project_id: project.id.clone(),
        name: body.name,
        kind: kind.as_str().to_owned(),
        exposure: exposure.as_str().to_owned(),
        revealable: body.revealable,
        rotate_after_days,
        note,
        created_at: now,
        created_by: format!("user:{}", auth.user.id),
        deleted_at: None,
    };
    keys::insert(&mut tx, &row).await.map_err(|e| {
        if is_unique(&e) {
            exists(&row.name, &project.slug)
        } else {
            internal(e, "vault key: insert")
        }
    })?;
    audit(
        &state,
        &mut tx,
        &auth,
        &meta,
        "vault.key_created",
        &row.id,
        serde_json::json!({
            "project": project.slug,
            "key": row.name,
            "kind": kind.as_str(),
            "exposure": exposure.as_str(),
            "revealable": row.revealable,
        }),
    )
    .await?;
    let out = one_view(&state, &mut tx, &project, row).await?;
    commit(tx).await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// Changes a key's kind, exposure, revealable flag, reminder or note. Owner
/// and a secrets step-up; a kind change or turning `revealable` on also
/// needs sudo. A change that changes nothing writes nothing.
#[utoipa::path(
    patch,
    operation_id = "vault_keys_update",
    path = "/api/vault/projects/{p}/keys/{k}",
    params(
        ("p" = String, Path, description = "Project slug"),
        ("k" = String, Path, description = "Key name"),
    ),
    request_body = VaultKeyChange,
    responses(
        (status = 200, description = "The key after the change", body = VaultKeyView),
        (status = 400, description = "`validation`: a bad note or reminder, or a revealable plain key", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `sudo_required` (kind, revealable on), `forbidden` (not an owner) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project or key", body = ErrorBody),
        (status = 409, description = "`recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 422, description = "`server_only_to_client`: the key is assigned to an Android or web target", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
    )
)]
pub(crate) async fn update(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    Path((p, k)): Path<(String, String)>,
    ApiJson(body): ApiJson<VaultKeyChange>,
) -> Result<Json<VaultKeyView>, ApiError> {
    let now = now_unix(&*state.clock);
    owner_only(&auth)?;
    require_ready(&state).await?;
    let note = body
        .note
        .as_ref()
        .map(|n| clean_note(n.as_deref()))
        .transpose()?;
    let asked_days = body.rotate_after_days.map(days).transpose()?;

    let mut tx = immediate(&state).await?;
    let project = live_project(&mut tx, &p).await?;
    let mut row = live_key(&mut tx, &project, &k).await?;
    let old_kind = kind_of(&row)?;
    let old_revealable = row.revealable;

    let mut kind = old_kind;
    if let Some(asked) = body.kind {
        kind = asked.into();
    }
    let mut revealable = body.revealable.unwrap_or(old_revealable);
    if kind == KeyKind::Plain && revealable {
        if body.revealable == Some(true) {
            return Err(ApiError::validation(ONLY_SECRET_REVEALABLE));
        }
        // secret → plain: only a secret can be revealable.
        revealable = false;
    }
    let mut exposure = exposure_of(&row)?;
    let old_exposure = exposure;
    if let Some(asked) = body.exposure {
        exposure = asked.into();
    }

    // Spec §7.3: a kind change or making a secret revealable is sudo too.
    if kind != old_kind || (revealable && !old_revealable) {
        require_sudo_too(&auth, now)?;
    }
    // Spec §7.2: never a server-only key on a client target.
    if exposure != old_exposure
        && exposure == Exposure::ServerOnly
        && keys::client_assignments(&mut tx, &row.id)
            .await
            .map_err(db_err("vault key: assignments"))?
            > 0
    {
        return Err(errors::server_only_to_client(&row.name));
    }

    let mut changed: Vec<&'static str> = Vec::new();
    if kind != old_kind {
        row.kind = kind.as_str().to_owned();
        changed.push("kind");
    }
    if exposure != old_exposure {
        row.exposure = exposure.as_str().to_owned();
        changed.push("exposure");
    }
    if revealable != old_revealable {
        row.revealable = revealable;
        changed.push("revealable");
    }
    if let Some(d) = asked_days
        && d != row.rotate_after_days
    {
        row.rotate_after_days = d;
        changed.push("rotate_after_days");
    }
    if let Some(n) = note
        && n != row.note
    {
        row.note = n;
        changed.push("note");
    }
    if changed.is_empty() {
        // Nothing to write: the transaction rolls back when dropped.
        return Ok(Json(one_view(&state, &mut tx, &project, row).await?));
    }
    let mut summary =
        serde_json::json!({ "project": project.slug, "key": row.name, "changed": changed });
    if kind != old_kind {
        // Enum names only: which way the key went (secret → plain makes a
        // stored value readable on the next list).
        summary["kind"] = serde_json::json!({ "from": old_kind.as_str(), "to": kind.as_str() });
    }
    keys::update(&mut tx, &row).await.map_err(|e| {
        if keys::is_exposure_refusal(&e) {
            errors::server_only_to_client(&row.name)
        } else {
            internal(e, "vault key: update")
        }
    })?;
    audit(
        &state,
        &mut tx,
        &auth,
        &meta,
        "vault.key_updated",
        &row.id,
        summary,
    )
    .await?;
    let out = one_view(&state, &mut tx, &project, row).await?;
    commit(tx).await?;
    if kind != old_kind {
        // Only secret-kind values feed the redaction matcher (spec §5.5).
        state.vault.store.refresh_feed().await;
    }
    if old_kind == KeyKind::Secret && kind == KeyKind::Plain {
        // A stored secret is now readable on the list: warn in the feed.
        // Names only, never a value.
        let data = serde_json::json!({
            "project": project.slug,
            "key": out.name,
            "from": old_kind.as_str(),
            "to": kind.as_str(),
            "by": auth.user.username,
        });
        state
            .hub
            .events()
            .emit(
                "secret.exposure_changed",
                &project.slug,
                Severity::Warning,
                data,
            )
            .await;
    }
    Ok(Json(out))
}

/// Deletes a key softly: it leaves the list and its name is free again; its
/// value history stays. Owner and a secrets step-up.
#[utoipa::path(
    delete,
    operation_id = "vault_keys_delete",
    path = "/api/vault/projects/{p}/keys/{k}",
    params(
        ("p" = String, Path, description = "Project slug"),
        ("k" = String, Path, description = "Key name"),
    ),
    responses(
        (status = 204, description = "Deleted"),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `forbidden` (not an owner) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project or key", body = ErrorBody),
        (status = 409, description = "`recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
    )
)]
pub(crate) async fn delete(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    Path((p, k)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let now = now_unix(&*state.clock);
    owner_only(&auth)?;
    require_ready(&state).await?;
    let mut tx = immediate(&state).await?;
    let project = live_project(&mut tx, &p).await?;
    let row = live_key(&mut tx, &project, &k).await?;
    keys::soft_delete(&mut tx, &row.id, now)
        .await
        .map_err(db_err("vault key: delete"))?;
    audit(
        &state,
        &mut tx,
        &auth,
        &meta,
        "vault.key_deleted",
        &row.id,
        serde_json::json!({ "project": project.slug, "key": row.name }),
    )
    .await?;
    commit(tx).await?;
    // The redaction feed is unchanged: a deleted key's secret values stay
    // masked (deleting a key revokes nothing).
    Ok(StatusCode::NO_CONTENT)
}
