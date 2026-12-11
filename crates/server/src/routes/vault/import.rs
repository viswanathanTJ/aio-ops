// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `.env` import (spec §7.5, §13, §15): a pasted or uploaded text is
//! previewed, then applied by its preview id.
//!
//! - **Preview** parses the text (`aio_ops_vault::import::dotenv`), maps name
//!   prefixes to environments, classifies new keys and marks each layer
//!   `add`, `change` or `same` (keyed fingerprint, constant-time compare).
//!   `same` is shown only where the actor could see the stored value anyway
//!   (C39): a plain key, or a revealable secret on a layer they may reveal.
//!   Everywhere else an identical value reads `change`, and the apply writes
//!   it again as a new version, so neither step is a guessing oracle for a
//!   write-only secret. 10 previews a minute per user (429), each audited
//!   `vault.import_previewed` with counts only.
//!   The answer holds key names, layers and line numbers, never a value, a
//!   length or a fingerprint. The text waits in [`Pending`] (one per user,
//!   10 minutes, wiped buffers). A paste is JSON `{text, prefix_map,
//!   source}`; an upload is `multipart/form-data` with the raw file as
//!   `file` (and an optional JSON `prefix_map` field). Over 256 KiB is 413;
//!   a file that is not UTF-8, or a text with no readable line, is 422
//!   `not_dotenv`.
//! - **Apply** takes the pending preview and, in one `BEGIN IMMEDIATE`
//!   transaction, plans it again against the database, re-reads the role and
//!   the project policy, refuses an item in an unknown environment (400) or a
//!   server-only value for a key delivered to a client build (422
//!   `server_only_to_client`), then writes the sealed original
//!   (`vault_imports`), creates new keys, sets every `add`/`change` layer
//!   through the shared value path (`source = import`) and appends one
//!   `vault.imported` audit row. After commit, the secret values are masked
//!   at once with one matcher rebuild (C41) and each written layer is
//!   announced. Keys dropped since the preview (deleted, so only an owner
//!   could create them again) are listed in `skipped_keys`.
//! - **Who:** an Owner, or an Operator when every item lands in one of the
//!   project's `operator_write_envs` (never `shared`); both with a secrets
//!   step-up and a ready Vault. Viewers never. Only an Owner creates keys:
//!   an Operator's lines for unknown keys are refused by line and listed in
//!   `refused_keys` (checked again in the apply transaction).
//! - **Exposure (C27):** only a value the classifier calls a secret (an
//!   explicit name or value rule) is refused for a key already delivered to a
//!   client build. The fail-closed default for an unknown plain name never
//!   refuses: an existing key keeps its stored exposure.
//!
//! [`Pending`]: aio_ops_vault::import::Pending

use std::collections::{BTreeMap, BTreeSet, HashMap};

use aio_ops_auth::token::now_unix;
use aio_ops_auth::{Role, User};
use aio_ops_db::sqlx::SqliteConnection;
use aio_ops_secrets::{SecretError, SecretValue, VaultEvent};
use aio_ops_vault::crypto::fingerprint;
use aio_ops_vault::import::{
    self, ImportPlan, ImportSource, Op, PendingImport, PrefixMap, TakeError, dotenv,
};
use aio_ops_vault::keyring::Keys;
use aio_ops_vault::model::{self, Exposure, KeyKind, Policy, Source};
use aio_ops_vault::repo::imports::{self as import_repo, ImportRow};
use aio_ops_vault::repo::keys::{self as key_repo, KeyRow};
use aio_ops_vault::repo::projects::{EnvRow, ProjectRow, environments};
use aio_ops_vault::values::{self as vault_values, Origin};
use axum::Json;
use axum::extract::{FromRequest, Path, Request, State};
use axum::http::{StatusCode, header};
use zeroize::Zeroizing;

use super::dto::{
    VaultImportApplied, VaultImportApply, VaultImportItem, VaultImportOp, VaultImportPreview,
    VaultImportPreviewRequest, VaultImportRefusedKey, VaultImportSource, VaultImportUpload, errors,
};
use super::projects::{db_err, live_project};
use super::require_ready;
use crate::audit_ctx;
use crate::extract::{ApiJson, AuthSession, ReqMeta, RequireSecrets};
use crate::util::{Tx, audit_in, commit, immediate, internal};
use crate::{ApiError, AppState, ErrorBody};

// The import's per-value limit is the values API's.
const _: () = assert!(import::VALUE_MAX == super::values::VALUE_MAX);

/// The reminder interval when the setting is missing (spec §6.1).
const DEFAULT_DAYS: i64 = 365;

const VIEWER_NO: &str = "Viewers can't import values.";
const OWNER_CREATES: &str = "An owner must create this key first.";
const SHARED_NO: &str =
    "Only an owner can import shared values. Map each line to an environment you can change.";

fn env_no(env: &str) -> ApiError {
    ApiError::forbidden(format!("You can't change values in `{env}`."))
}

fn gone() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        "That preview isn't there any more. Preview the file again.",
    )
}

/// Viewers never import; the rest is checked against the plan.
fn not_viewer(auth: &AuthSession) -> Result<(), ApiError> {
    if auth.user.role == Role::Viewer {
        Err(ApiError::forbidden(VIEWER_NO))
    } else {
        Ok(())
    }
}

/// The actor's role read again inside the transaction; 403 when gone or
/// disabled.
async fn fresh_role(tx: &mut Tx, user: &User) -> Result<Role, ApiError> {
    match aio_ops_auth::users::by_id(tx, &user.id).await? {
        Some(u) if u.disabled_at.is_none() => Ok(u.role),
        _ => Err(ApiError::forbidden(VIEWER_NO)),
    }
}

fn policy_of(row: &ProjectRow) -> Result<Policy, ApiError> {
    Policy::from_json(&row.policy).map_err(|e| internal(e, "vault import: policy"))
}

/// C26 for a revealable secret: an Owner reveals every layer, an Operator
/// the environments of `operator_write_envs`, a Viewer nothing.
fn may_reveal_layer(role: Role, policy: &Policy, env: Option<&str>) -> bool {
    match (role, env) {
        (Role::Owner, _) => true,
        (Role::Operator, Some(e)) => policy.operator_write_envs.iter().any(|w| w == e),
        _ => false,
    }
}

/// C39: `same` only where the actor could read the stored value anyway (a
/// plain key, or a revealable secret on a layer they may reveal); every
/// other identical value becomes `change` and is written again. Preview and
/// apply both call it, so the counts, the audit row and the version list
/// agree and none of them tells a write-only value apart.
fn hide_same(role: Role, policy: &Policy, known: &Known, plan: &mut ImportPlan) {
    for item in plan.items.iter_mut().filter(|i| i.op == Op::Same) {
        let visible =
            known
                .keys
                .get(&item.key)
                .is_some_and(|row| match KeyKind::parse(&row.kind) {
                    Some(KeyKind::Plain) => true,
                    Some(KeyKind::Secret) => {
                        row.revealable && may_reveal_layer(role, policy, item.env.as_deref())
                    }
                    None => false,
                });
        if !visible {
            item.op = Op::Change;
        }
    }
}

/// Spec §7.4: an Owner imports anywhere; an Operator only when every item
/// lands in one of `operator_write_envs`; a Viewer never.
fn may_import(role: Role, policy: &Policy, plan: &ImportPlan) -> Result<(), ApiError> {
    match role {
        Role::Owner => Ok(()),
        Role::Viewer => Err(ApiError::forbidden(VIEWER_NO)),
        Role::Operator => {
            for item in &plan.items {
                match &item.env {
                    None => return Err(ApiError::forbidden(SHARED_NO)),
                    Some(e) if !policy.operator_write_envs.contains(e) => return Err(env_no(e)),
                    Some(_) => {}
                }
            }
            Ok(())
        }
    }
}

/// The loaded keys; 423 while sealed, 409 before set-up.
fn loaded_keys(state: &AppState) -> Result<std::sync::Arc<Keys>, ApiError> {
    state.vault.store.keys().map_err(|e| match e {
        SecretError::Sealed => errors::vault_sealed(),
        SecretError::NotSetUp => errors::vault_not_set_up(),
        other => internal(other, "vault import: keys"),
    })
}

/// The prefix map as given: each prefix non-empty and at most 128
/// characters, each environment a slug; at most [`import::PREFIX_MAX`].
fn prefix_map(raw: std::collections::BTreeMap<String, String>) -> Result<PrefixMap, ApiError> {
    if raw.len() > import::PREFIX_MAX {
        return Err(ApiError::validation(format!(
            "Map at most {} prefixes.",
            import::PREFIX_MAX
        )));
    }
    for (prefix, env) in &raw {
        if prefix.is_empty() || prefix.len() > 128 || prefix.chars().any(char::is_control) {
            return Err(ApiError::validation(
                "Each prefix is 1 to 128 characters, like `PRE_`.",
            ));
        }
        if !model::valid_env_slug(env) {
            return Err(ApiError::validation(format!(
                "`{env}` isn't an environment name."
            )));
        }
    }
    Ok(PrefixMap(raw.into_iter().collect()))
}

/// What the plan needs from the database: the live environments, the live
/// keys and each layer's current fingerprint.
struct Known {
    envs: Vec<EnvRow>,
    keys: HashMap<String, KeyRow>,
    fps: HashMap<(String, Option<String>), [u8; 32]>,
}

impl Known {
    async fn load(db: &mut SqliteConnection, project: &ProjectRow) -> Result<Self, ApiError> {
        let envs = environments::list_for(&mut *db, &project.id)
            .await
            .map_err(db_err("vault import: environments"))?;
        let keys = key_repo::list_for_project(&mut *db, &project.id)
            .await
            .map_err(db_err("vault import: keys"))?
            .into_iter()
            .map(|k| (k.name.clone(), k))
            .collect();
        let fps = import_repo::current_fps(db, &project.id)
            .await
            .map_err(db_err("vault import: fingerprints"))?
            .into_iter()
            .filter_map(|(name, env, fp)| Some(((name, env), <[u8; 32]>::try_from(fp).ok()?)))
            .collect();
        Ok(Self { envs, keys, fps })
    }

    fn plan(&self, parsed: &dotenv::Parsed, map: &PrefixMap, keys: &Keys) -> ImportPlan {
        let fpk = keys.fpk();
        let slugs: Vec<String> = self.envs.iter().map(|e| e.slug.clone()).collect();
        let existing = |k: &str, env: Option<&str>| {
            self.fps
                .get(&(k.to_owned(), env.map(str::to_owned)))
                .copied()
        };
        // Only called for a key `existing` knows. A key id never holds a
        // NUL, so the fingerprint cannot fail; if it did, a zero
        // fingerprint reads as a change, never as "same".
        let fp = |k: &str, v: &[u8]| {
            self.keys
                .get(k)
                .and_then(|row| fingerprint(&fpk, &row.id, v).ok())
                .unwrap_or([0; 32])
        };
        import::plan(parsed, map, &slugs, &existing, &fp)
    }

    fn env_id(&self, slug: &str) -> Option<&str> {
        self.envs
            .iter()
            .find(|e| e.slug == slug)
            .map(|e| e.id.as_str())
    }
}

/// Spec §7.2 (C27): a value the classifier calls a secret (an explicit
/// name or value rule, so `server_only`) never goes to a key already
/// delivered to an Android or web target (422, nothing saved). The
/// fail-closed `server_only` default of an unknown plain name does not count.
/// One query for every key the plan writes.
async fn exposure_guard(
    db: &mut SqliteConnection,
    known: &Known,
    plan: &ImportPlan,
) -> Result<(), ApiError> {
    let suspects: Vec<(&str, &str)> = plan
        .items
        .iter()
        .filter(|i| i.op != Op::Same && i.kind == KeyKind::Secret)
        .filter_map(|i| {
            known
                .keys
                .get(&i.key)
                .map(|r| (i.key.as_str(), r.id.as_str()))
        })
        .collect();
    let ids: Vec<String> = suspects.iter().map(|(_, id)| (*id).to_owned()).collect();
    let assigned = import_repo::client_assigned(db, &ids)
        .await
        .map_err(db_err("vault import: assignments"))?;
    match suspects.iter().find(|(_, id)| assigned.contains(*id)) {
        Some((key, _)) => Err(errors::server_only_to_client(key)),
        None => Ok(()),
    }
}

/// C28: only an Owner creates keys. For anyone else, items for keys the
/// project lacks leave the plan: their lines join `refused_lines`, and they
/// are returned to be listed.
fn owner_creates(role: Role, known: &Known, plan: &mut ImportPlan) -> Vec<(String, u32)> {
    if role == Role::Owner {
        return Vec::new();
    }
    let mut out = Vec::new();
    plan.items.retain(|i| {
        let ok = known.keys.contains_key(&i.key);
        if !ok {
            out.push((i.key.clone(), i.line));
        }
        ok
    });
    plan.refused_lines.extend(out.iter().map(|(_, l)| *l));
    plan.refused_lines.sort_unstable();
    plan.refused_lines.dedup();
    out
}

/// After [`owner_creates`]: 403 when only new keys were left, 422
/// `not_dotenv` when nothing was readable at all.
fn nothing_left(plan: &ImportPlan, needs_owner: &[(String, u32)]) -> Result<(), ApiError> {
    if !plan.items.is_empty() {
        Ok(())
    } else if needs_owner.is_empty() {
        Err(errors::not_dotenv())
    } else {
        Err(ApiError::forbidden(
            "An owner must create these keys first.",
        ))
    }
}

fn kind_of(row: &KeyRow) -> Result<KeyKind, ApiError> {
    KeyKind::parse(&row.kind).ok_or_else(|| internal("unknown key kind", "vault import: kind"))
}

fn exposure_of(row: &KeyRow) -> Result<Exposure, ApiError> {
    Exposure::parse(&row.exposure)
        .ok_or_else(|| internal("unknown key exposure", "vault import: exposure"))
}

fn source_of(s: VaultImportSource) -> ImportSource {
    match s {
        VaultImportSource::Paste => ImportSource::Paste,
        VaultImportSource::Upload => ImportSource::Upload,
    }
}

fn op_of(op: Op) -> VaultImportOp {
    match op {
        Op::Add => VaultImportOp::Add,
        Op::Change => VaultImportOp::Change,
        Op::Same => VaultImportOp::Same,
    }
}

/// The keys of `needs_owner`, each once, in line order.
fn skipped_keys(needs_owner: Vec<(String, u32)>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    needs_owner
        .into_iter()
        .filter_map(|(k, _)| seen.insert(k.clone()).then_some(k))
        .collect()
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Reads and checks an import's text: 413 over 256 KiB, 422 `not_dotenv`
/// when no line is readable.
fn parse_text(text: &str) -> Result<dotenv::Parsed, ApiError> {
    if text.len() > import::TEXT_MAX {
        return Err(ApiError::payload_too_large());
    }
    let parsed = dotenv::parse(text);
    if parsed.entries.is_empty() {
        return Err(errors::not_dotenv());
    }
    Ok(parsed)
}

/// The limit of an upload's `prefix_map` field, in bytes.
const MAP_FIELD_MAX: u64 = 16 * 1024;

fn upload_err(e: &multer::Error) -> ApiError {
    match e {
        multer::Error::FieldSizeExceeded { .. } | multer::Error::StreamSizeExceeded { .. } => {
            ApiError::payload_too_large()
        }
        _ => {
            ApiError::validation("Send the upload as multipart/form-data with the file as `file`.")
        }
    }
}

/// The text, prefix map and source of a preview request: JSON (a paste, or
/// an upload the browser read), or `multipart/form-data` with the raw file
/// as `file` (≤ 256 KiB, else 413; not UTF-8 is 422 `not_dotenv`).
async fn read_preview(
    req: Request,
    state: &AppState,
) -> Result<(Zeroizing<String>, BTreeMap<String, String>, ImportSource), ApiError> {
    let multipart = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .filter(|ct| ct.to_ascii_lowercase().starts_with("multipart/form-data"))
        .map(str::to_owned);
    let Some(ct) = multipart else {
        let ApiJson(mut body) =
            ApiJson::<VaultImportPreviewRequest>::from_request(req, state).await?;
        let text = Zeroizing::new(std::mem::take(&mut body.text));
        let map = std::mem::take(&mut body.prefix_map);
        return Ok((text, map, source_of(body.source)));
    };
    let boundary = multer::parse_boundary(&ct).map_err(|e| upload_err(&e))?;
    let max = u64::try_from(import::TEXT_MAX).unwrap_or(u64::MAX);
    let limits = multer::SizeLimit::new()
        .whole_stream(max + MAP_FIELD_MAX + 4096)
        .per_field(max)
        .for_field("prefix_map", MAP_FIELD_MAX);
    let constraints = multer::Constraints::new()
        .allowed_fields(vec!["file", "prefix_map"])
        .size_limit(limits);
    let mut form = multer::Multipart::with_constraints(
        req.into_body().into_data_stream(),
        boundary,
        constraints,
    );
    let mut file: Option<Zeroizing<Vec<u8>>> = None;
    let mut map = BTreeMap::new();
    while let Some(mut field) = form.next_field().await.map_err(|e| upload_err(&e))? {
        if field.name() == Some("file") {
            if file.is_some() {
                return Err(ApiError::validation("Send one file."));
            }
            // Room for the largest file up front: the buffer never grows,
            // so no unwiped copy is left behind.
            let mut buf = Zeroizing::new(Vec::with_capacity(import::TEXT_MAX));
            while let Some(chunk) = field.chunk().await.map_err(|e| upload_err(&e))? {
                if buf.len() + chunk.len() > import::TEXT_MAX {
                    return Err(ApiError::payload_too_large());
                }
                buf.extend_from_slice(&chunk);
            }
            file = Some(buf);
        } else {
            let raw = field.text().await.map_err(|e| upload_err(&e))?;
            map = serde_json::from_str(&raw).map_err(|_| {
                ApiError::validation("`prefix_map` must be a JSON object of prefix to environment.")
            })?;
        }
    }
    let mut bytes = file.ok_or_else(|| ApiError::validation("Choose a file to upload."))?;
    if std::str::from_utf8(&bytes).is_err() {
        return Err(errors::not_dotenv());
    }
    // The same allocation moves into the String (checked above, so no copy).
    let text = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|_| errors::not_dotenv())?;
    Ok((Zeroizing::new(text), map, ImportSource::Upload))
}

/// Previews a pasted or uploaded `.env` text. No value is written, and none
/// comes back.
#[utoipa::path(
    post,
    operation_id = "vault_import_preview",
    path = "/api/vault/projects/{p}/import/preview",
    params(("p" = String, Path, description = "Project slug")),
    request_body(content(
        (VaultImportPreviewRequest = "application/json"),
        (VaultImportUpload = "multipart/form-data"),
    )),
    responses(
        (status = 200, description = "The plan, without values", body = VaultImportPreview),
        (status = 400, description = "`validation`: a bad body, form or prefix map", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `forbidden` (role, environment, or only keys an owner must create) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project, or archived", body = ErrorBody),
        (status = 409, description = "`recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 413, description = "`validation`: the text or file is over 256 KiB", body = ErrorBody),
        (status = 422, description = "`not_dotenv` (not UTF-8, or no readable line) or `server_only_to_client`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
        (status = 429, description = "`rate_limited`: 10 previews a minute", body = ErrorBody),
    )
)]
pub(crate) async fn preview(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    Path(p): Path<String>,
    req: Request,
) -> Result<Json<VaultImportPreview>, ApiError> {
    let now = now_unix(&*state.clock);
    not_viewer(&auth)?;
    state
        .vault
        .import_preview
        .check(&auth.user.id)
        .map_err(ApiError::rate_limited)?;
    require_ready(&state).await?;
    let (text, raw_map, source) = read_preview(req, &state).await?;
    let parsed = parse_text(&text)?;
    let map = prefix_map(raw_map)?;
    let keys = loaded_keys(&state)?;

    let mut c = state
        .db
        .acquire()
        .await
        .map_err(db_err("vault import: db"))?;
    let project = live_project(&mut c, &p).await?;
    let known = Known::load(&mut c, &project).await?;
    let mut plan = known.plan(&parsed, &map, &keys);
    drop(parsed);
    let needs_owner = owner_creates(auth.user.role, &known, &mut plan);
    nothing_left(&plan, &needs_owner)?;
    let policy = policy_of(&project)?;
    may_import(auth.user.role, &policy, &plan)?;
    hide_same(auth.user.role, &policy, &known, &mut plan);
    exposure_guard(&mut c, &known, &plan).await?;
    drop(c);

    let items = plan
        .items
        .iter()
        .map(|i| {
            let stored = known.keys.get(&i.key);
            let (kind, exposure) = match stored {
                Some(row) => (kind_of(row)?, exposure_of(row)?),
                None => (i.kind, i.exposure),
            };
            Ok(VaultImportItem {
                key: i.key.clone(),
                env: i.env.clone(),
                op: op_of(i.op),
                kind: kind.into(),
                exposure: exposure.into(),
                new_key: stored.is_none(),
                line: i.line,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;
    let (added, changed, same) = plan.counts();
    let mut tx = immediate(&state).await?;
    audit_in(
        &state,
        &mut tx,
        audit_ctx::entry(
            "vault.import_previewed",
            Some(&auth.user),
            &meta,
            None,
            serde_json::json!({
                "project": project.slug,
                "source": source.as_str(),
                "counts": { "add": added, "change": changed, "same": same },
                "refused_lines": plan.refused_lines.len(),
                "refused_keys": needs_owner.len(),
            }),
            aio_ops_audit::AuditResult::Ok,
        ),
    )
    .await?;
    commit(tx).await?;
    let id = model::new_id();
    state.vault.imports.put(
        &auth.user.id,
        PendingImport {
            id: id.clone(),
            project_id: project.id.clone(),
            source,
            text,
            map,
            created_at: now,
        },
        now,
    );
    Ok(Json(VaultImportPreview {
        preview_id: id,
        expires_in_s: u32::try_from(import::PENDING_TTL_S).unwrap_or(600),
        items,
        refused_lines: plan.refused_lines,
        refused_keys: needs_owner
            .into_iter()
            .map(|(key, line)| VaultImportRefusedKey {
                key,
                line,
                reason: OWNER_CREATES.to_owned(),
            })
            .collect(),
        duplicates: plan.duplicates,
        unknown_envs: plan.unknown_envs,
    }))
}

/// Applies a preview in one transaction with one audit row. The preview is
/// used up whatever the outcome.
#[utoipa::path(
    post,
    operation_id = "vault_import_apply",
    path = "/api/vault/projects/{p}/import/apply",
    params(("p" = String, Path, description = "Project slug")),
    request_body = VaultImportApply,
    responses(
        (status = 200, description = "Applied", body = VaultImportApplied),
        (status = 400, description = "`validation`: a bad body, or an item lands in an environment the project lacks", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 403, description = "`secrets_required`, `forbidden` (role or environment) or `ip_blocked`", body = ErrorBody),
        (status = 404, description = "No such project, or no such preview for this user and project", body = ErrorBody),
        (status = 409, description = "`recovery_kit_required` or `vault_not_set_up`", body = ErrorBody),
        (status = 410, description = "`expired`: the preview is over 10 minutes old", body = ErrorBody),
        (status = 422, description = "`server_only_to_client` or `not_dotenv`", body = ErrorBody),
        (status = 423, description = "`vault_sealed`", body = ErrorBody),
    )
)]
pub(crate) async fn apply(
    State(state): State<AppState>,
    RequireSecrets(auth): RequireSecrets,
    meta: ReqMeta,
    Path(p): Path<String>,
    ApiJson(body): ApiJson<VaultImportApply>,
) -> Result<Json<VaultImportApplied>, ApiError> {
    let now = now_unix(&*state.clock);
    not_viewer(&auth)?;
    require_ready(&state).await?;
    let pending = state
        .vault
        .imports
        .take(&auth.user.id, &body.preview_id, now)
        .map_err(|e| match e {
            TakeError::NotFound => gone(),
            TakeError::Expired => {
                ApiError::expired("That preview is over 10 minutes old. Preview the file again.")
            }
        })?;
    let keys = loaded_keys(&state)?;
    let parsed = dotenv::parse(&pending.text);

    let mut tx = immediate(&state).await?;
    let project = live_project(&mut tx, &p).await?;
    if project.id != pending.project_id {
        return Err(gone());
    }
    let role = fresh_role(&mut tx, &auth.user).await?;
    let known = Known::load(&mut tx, &project).await?;
    let mut plan = known.plan(&parsed, &pending.map, &keys);
    let needs_owner = owner_creates(role, &known, &mut plan);
    nothing_left(&plan, &needs_owner)?;
    if let Some(env) = plan
        .items
        .iter()
        .filter_map(|i| i.env.as_ref())
        .find(|e| plan.unknown_envs.contains(e))
    {
        return Err(ApiError::validation(format!(
            "`{env}` isn't an environment of {}. Add it first, or remove its lines.",
            project.slug
        )));
    }
    let policy = policy_of(&project)?;
    may_import(role, &policy, &plan)?;
    hide_same(role, &policy, &known, &mut plan);
    exposure_guard(&mut tx, &known, &plan).await?;

    let by = format!("user:{}", auth.user.id);
    let import_id = model::new_id();
    let original = import::seal_original(&keys.kek(), &import_id, &pending.text)
        .map_err(|e| internal(e, "vault import: seal"))?;
    let (added, changed, same) = plan.counts();
    import_repo::insert(
        &mut tx,
        &ImportRow {
            id: import_id.clone(),
            project_id: project.id.clone(),
            source: pending.source.as_str().to_owned(),
            original,
            key_count: i64::try_from(added + changed).unwrap_or(i64::MAX),
            created_at: now,
            created_by: by.clone(),
        },
    )
    .await
    .map_err(db_err("vault import: insert"))?;

    let default_days = key_repo::default_rotation_days(&mut tx)
        .await
        .map_err(db_err("vault import: settings"))?
        .unwrap_or(Some(DEFAULT_DAYS));
    // Keys this import creates: name → (id, kind).
    let mut created: HashMap<String, (String, KeyKind)> = HashMap::new();
    let mut names = BTreeSet::new();
    let mut to_mask: Vec<SecretValue> = Vec::new();
    let mut events = Vec::new();
    let origin = Origin {
        source: Source::Import,
        restored_from_version: None,
        by: &by,
        now,
    };
    for item in plan.items.iter().filter(|i| i.op != Op::Same) {
        let (key_id, kind) = match known.keys.get(&item.key) {
            Some(row) => (row.id.clone(), kind_of(row)?),
            None => match created.get(&item.key) {
                Some(k) => k.clone(),
                None => {
                    if role != Role::Owner {
                        return Err(ApiError::forbidden(OWNER_CREATES));
                    }
                    let row = KeyRow {
                        id: model::new_id(),
                        project_id: project.id.clone(),
                        name: item.key.clone(),
                        kind: item.kind.as_str().to_owned(),
                        exposure: item.exposure.as_str().to_owned(),
                        revealable: false,
                        rotate_after_days: default_days,
                        note: None,
                        created_at: now,
                        created_by: by.clone(),
                        deleted_at: None,
                    };
                    key_repo::insert(&mut tx, &row)
                        .await
                        .map_err(db_err("vault import: key"))?;
                    let k = (row.id, item.kind);
                    created.insert(item.key.clone(), k.clone());
                    k
                }
            },
        };
        let env_id = match &item.env {
            Some(slug) => Some(
                known
                    .env_id(slug)
                    .ok_or_else(|| internal("unknown environment", "vault import: env"))?,
            ),
            None => None,
        };
        let entry = parsed
            .entries
            .get(item.entry)
            .ok_or_else(|| internal("no such entry", "vault import: entry"))?;
        let plain = SecretValue::new(entry.value.as_bytes().to_vec());
        vault_values::set_value(&mut tx, &keys, &key_id, env_id, &plain, &origin)
            .await
            .map_err(|e| internal(e, "vault import: set"))?;
        if kind == KeyKind::Secret {
            to_mask.push(plain);
        }
        names.insert(item.key.clone());
        events.push(VaultEvent::ValueChanged {
            project: project.slug.clone(),
            key: item.key.clone(),
            env: item.env.clone(),
        });
    }
    audit_in(
        &state,
        &mut tx,
        audit_ctx::entry(
            "vault.imported",
            Some(&auth.user),
            &meta,
            Some(import_id.clone()),
            serde_json::json!({
                "project": project.slug,
                "source": pending.source.as_str(),
                "counts": { "add": added, "change": changed, "same": same },
                "keys": names,
            }),
            aio_ops_audit::AuditResult::Ok,
        ),
    )
    .await?;
    commit(tx).await?;
    drop(pending);
    // One matcher rebuild for the whole import (C41).
    state
        .vault
        .store
        .feed_many(to_mask.iter().map(SecretValue::expose))
        .await;
    drop(to_mask);
    for e in events {
        state.vault.store.emit(e);
    }
    let written = added + changed;
    Ok(Json(VaultImportApplied {
        import_id,
        added: count(added),
        changed: count(changed),
        same: count(same),
        skipped_keys: skipped_keys(needs_owner),
        message: format!(
            "Imported {written} value{} into {}.",
            if written == 1 { "" } else { "s" },
            project.slug
        ),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aio_ops_vault::import::PlanItem;

    fn plan_into(envs: &[Option<&str>]) -> ImportPlan {
        ImportPlan {
            items: envs
                .iter()
                .enumerate()
                .map(|(i, e)| PlanItem {
                    key: format!("K{i}"),
                    env: e.map(str::to_owned),
                    op: Op::Add,
                    kind: KeyKind::Plain,
                    exposure: Exposure::ServerOnly,
                    line: 1,
                    entry: i,
                })
                .collect(),
            ..ImportPlan::default()
        }
    }

    #[test]
    fn who_may_import() {
        let policy = Policy::default();
        let dev = plan_into(&[Some("development")]);
        let shared = plan_into(&[Some("development"), None]);
        let prod = plan_into(&[Some("prod")]);
        for p in [&dev, &shared, &prod] {
            assert!(may_import(Role::Owner, &policy, p).is_ok());
            assert!(may_import(Role::Viewer, &policy, p).is_err());
        }
        assert!(may_import(Role::Operator, &policy, &dev).is_ok());
        assert!(may_import(Role::Operator, &policy, &shared).is_err());
        assert!(may_import(Role::Operator, &policy, &prod).is_err());
    }

    #[test]
    fn prefix_map_rules() {
        let ok = std::collections::BTreeMap::from([("PRE_".to_owned(), "pre".to_owned())]);
        assert_eq!(
            prefix_map(ok).unwrap(),
            PrefixMap(vec![("PRE_".to_owned(), "pre".to_owned())])
        );
        for (p, e) in [("", "pre"), ("PRE_", "Pre"), ("PRE_", ""), ("A\n", "pre")] {
            let bad = std::collections::BTreeMap::from([(p.to_owned(), e.to_owned())]);
            assert!(prefix_map(bad).is_err(), "{p:?} -> {e:?}");
        }
        let many = (0..=import::PREFIX_MAX)
            .map(|i| (format!("P{i}_"), "pre".to_owned()))
            .collect();
        assert!(prefix_map(many).is_err());
    }
}
