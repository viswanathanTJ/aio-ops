//! The destinations service (spec §8.5, §14.1): input checks, write-only
//! secrets, the first-destination transaction and the destination test.
//!
//! Checks that need the network or the agent ([`check`], [`local_roots`])
//! run before the caller opens its transaction. The writes ([`create`],
//! [`update`], [`delete`]) run on the caller's `BEGIN IMMEDIATE`
//! transaction, which also carries the caller's audit rows.
//!
//! Secret values go only to the [`SecretStore`] and to the worker spec of a
//! test. They never reach a row, a view, a log line or an error.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use aio_ops_netguard::{Policy, check_resolved, check_url};
use aio_ops_proto::AgentError;
use aio_ops_proto::backup::{BackupOp, BackupResult, LocalRepo, validate_repo_name};
use aio_ops_proto::secret::SecretString;
use aio_ops_redact::{KnownValues, Zeroizing};
use aio_ops_secrets::{OwnerKind, SecretError, SecretStore, SecretValue, SystemSecretRef};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::SqliteConnection;
use url::Url;
use zeroize::Zeroize;

use crate::agent::{AgentFailure, AgentPort};
use crate::job::{JobDriver, JobEnd, JobError, JobLimits, StartParams};
use crate::nonce::NonceRegistry;
use crate::repo::{destinations as rows, plans};
use crate::socket::{OfferError, WorkerJobs};
use crate::worker_proto::{DestOutcome, DestinationWire, JobDestination, JobKind, JobSpec};
use crate::{DestinationRow, Provider, SELF_PLAN_ID, ids};

/// Label of the default local destination the first create makes.
pub const DEFAULT_LOCAL_LABEL: &str = "local-default";
/// Where the default local destination lives: the first local repo root.
pub const DEFAULT_LOCAL_ROOT: u16 = 0;
pub const DEFAULT_LOCAL_NAME: &str = "aio-ops";
/// Longest provider error kept (spec §7.2: redacted, ≤ 2 KB).
pub const ERROR_MAX: usize = 2048;
/// How long resolving an SFTP host may take.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const LABEL_MAX: usize = 128;
const TEXT_MAX: usize = 1024;
/// SSH host key types accepted in `host_key`.
const HOST_KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// The repository password: one per instance (spec §8.5).
#[must_use]
pub fn repo_key_ref() -> SystemSecretRef {
    SystemSecretRef {
        owner_kind: OwnerKind::BackupRepoKey,
        owner_id: "instance".to_owned(),
        field: "password".to_owned(),
    }
}

fn secret_ref(dest_id: &str, field: &str) -> SystemSecretRef {
    SystemSecretRef {
        owner_kind: OwnerKind::BackupDestination,
        owner_id: dest_id.to_owned(),
        field: field.to_owned(),
    }
}

/// The secret fields a provider uses, all required.
#[must_use]
pub fn secret_fields_of(p: Provider) -> &'static [&'static str] {
    match p {
        Provider::Local => &[],
        Provider::S3 => &["access_key", "secret_key"],
        Provider::Sftp => &["private_key"],
        Provider::Webdav => &["password"],
    }
}

/// Why a destination call failed. The server maps each to its HTTP answer.
#[derive(Debug, thiserror::Error)]
pub enum DestError {
    /// 422 `validation`.
    #[error("{0}")]
    Validation(String),
    /// 409 with a stable code (`local_required`, `conflict`).
    #[error("{1}")]
    Conflict(&'static str, String),
    #[error("no such destination")]
    NotFound,
    /// 503 `vault_sealed`.
    #[error("the secret store is sealed")]
    Sealed,
    /// 409 `worker_busy`.
    #[error("the backup worker is busy")]
    WorkerBusy,
    /// 403 `path_denied`.
    #[error("the agent refused the path")]
    PathDenied,
    /// 409 `refused` with the agent's stable reason.
    #[error("the agent refused: {0}")]
    Refused(String),
    /// 503 `agent_unavailable`. The text is for the log.
    #[error("the agent is unavailable: {0}")]
    AgentUnavailable(String),
    /// 500. The text is for the log and never holds a secret.
    #[error("{0}")]
    Internal(String),
}

impl From<crate::Error> for DestError {
    fn from(e: crate::Error) -> Self {
        match e {
            crate::Error::Invalid(m) => Self::Validation(m),
            crate::Error::Db(e) => Self::Internal(format!("database: {e}")),
        }
    }
}

fn secret_err(e: SecretError) -> DestError {
    match e {
        SecretError::Sealed => DestError::Sealed,
        // The variant only: payloads can carry detail.
        other => DestError::Internal(format!(
            "secret store: {}",
            match other {
                SecretError::NotFound => "not_found",
                SecretError::NotSetUp => "not_set_up",
                SecretError::Exposure(_) => "exposure",
                SecretError::Crypto => "crypto",
                SecretError::Db(_) => "db",
                SecretError::Agent(_) => "agent",
                SecretError::Sealed => "sealed",
            }
        )),
    }
}

fn invalid(msg: impl Into<String>) -> DestError {
    DestError::Validation(msg.into())
}

fn agent_err(e: AgentFailure) -> DestError {
    match e {
        AgentFailure::Agent(AgentError::Busy) => DestError::WorkerBusy,
        AgentFailure::Agent(AgentError::Refused(r)) if r.reason == "path_denied" => {
            DestError::PathDenied
        }
        AgentFailure::Agent(AgentError::Refused(r)) => DestError::Refused(r.reason),
        AgentFailure::Agent(e) => DestError::Internal(format!("agent error: {e}")),
        AgentFailure::Unavailable(m) => DestError::AgentUnavailable(m),
    }
}

// ---------------------------------------------------------------- input --

/// Secret fields of a request. Blank and absent are the same: on create the
/// provider's fields are required, on edit a blank field keeps its value.
#[derive(Debug, Default, Clone)]
pub struct SecretInput {
    pub access_key: Option<SecretString>,
    pub secret_key: Option<SecretString>,
    pub password: Option<SecretString>,
    pub private_key: Option<SecretString>,
}

impl SecretInput {
    /// The non-blank fields, by name. A value of only whitespace is blank.
    fn given(self) -> Vec<(&'static str, SecretString)> {
        [
            ("access_key", self.access_key),
            ("secret_key", self.secret_key),
            ("password", self.password),
            ("private_key", self.private_key),
        ]
        .into_iter()
        .filter_map(|(k, v)| v.filter(|v| !v.expose().trim().is_empty()).map(|v| (k, v)))
        .collect()
    }
}

/// A create or edit request, as the route parsed it.
#[derive(Debug, Clone)]
pub struct DestinationInput {
    pub provider: String,
    pub label: String,
    /// Per provider; see [`ProviderConfig`].
    pub config: Value,
    pub secrets: SecretInput,
}

/// The local repository `name` under `local_repo_roots[root_id]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConfig {
    pub root_id: u16,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SftpConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub root: String,
    /// The server's full public key line, `<keytype> <base64>` (R-SFTP).
    pub host_key: String,
}

/// The SFTP input: the port is checked as a number, then narrowed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SftpIn {
    host: String,
    port: i64,
    user: String,
    #[serde(default)]
    root: String,
    host_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebdavConfig {
    pub endpoint: String,
    #[serde(default)]
    pub root: String,
    pub user: String,
}

/// A destination's non-secret config, as stored in `backup_destinations.config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderConfig {
    Local(LocalConfig),
    S3(S3Config),
    Sftp(SftpConfig),
    Webdav(WebdavConfig),
}

impl ProviderConfig {
    #[must_use]
    pub fn provider(&self) -> Provider {
        match self {
            Self::Local(_) => Provider::Local,
            Self::S3(_) => Provider::S3,
            Self::Sftp(_) => Provider::Sftp,
            Self::Webdav(_) => Provider::Webdav,
        }
    }

    fn to_json(&self) -> Result<String, DestError> {
        match self {
            Self::Local(c) => serde_json::to_string(c),
            Self::S3(c) => serde_json::to_string(c),
            Self::Sftp(c) => serde_json::to_string(c),
            Self::Webdav(c) => serde_json::to_string(c),
        }
        .map_err(|e| DestError::Internal(format!("config json: {e}")))
    }

    /// Reads a stored config back.
    pub fn from_row(row: &DestinationRow) -> Result<Self, DestError> {
        let bad = |e: serde_json::Error| DestError::Internal(format!("stored config: {e}"));
        Ok(match row.provider {
            Provider::Local => Self::Local(serde_json::from_str(&row.config).map_err(bad)?),
            Provider::S3 => Self::S3(serde_json::from_str(&row.config).map_err(bad)?),
            Provider::Sftp => Self::Sftp(serde_json::from_str(&row.config).map_err(bad)?),
            Provider::Webdav => Self::Webdav(serde_json::from_str(&row.config).map_err(bad)?),
        })
    }

    /// Whether `next` points somewhere else than `self`: the S3 endpoint,
    /// region or bucket, the SFTP host, port, user or host key, or the
    /// WebDAV endpoint or user (both configs as normalised by the checks).
    /// The stored credentials would go there, so they must be given again.
    fn target_changed(&self, next: &Self) -> bool {
        match (self, next) {
            (Self::Local(_), Self::Local(_)) => false,
            (Self::S3(a), Self::S3(b)) => {
                a.endpoint != b.endpoint || a.region != b.region || a.bucket != b.bucket
            }
            (Self::Sftp(a), Self::Sftp(b)) => {
                a.host != b.host || a.port != b.port || a.user != b.user || a.host_key != b.host_key
            }
            (Self::Webdav(a), Self::Webdav(b)) => a.endpoint != b.endpoint || a.user != b.user,
            _ => true,
        }
    }

    fn is_default_spot(&self) -> bool {
        matches!(self, Self::Local(c) if c.root_id == DEFAULT_LOCAL_ROOT && c.name == DEFAULT_LOCAL_NAME)
    }

    /// For display: the bucket and its host, `user@host`, or nothing.
    fn account_hint(&self) -> Option<String> {
        let host = |e: &str| {
            Url::parse(e)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_default()
        };
        match self {
            Self::Local(_) => None,
            Self::S3(c) => Some(format!("{} @ {}", c.bucket, host(&c.endpoint))),
            Self::Sftp(c) => Some(format!("{}@{}", c.user, c.host)),
            Self::Webdav(c) => Some(format!("{}@{}", c.user, host(&c.endpoint))),
        }
    }
}

/// A request that passed every check that needs no database.
#[derive(Debug)]
pub struct Checked {
    pub label: String,
    pub config: ProviderConfig,
    secrets: Vec<(&'static str, SecretString)>,
}

impl Checked {
    #[must_use]
    pub fn provider(&self) -> Provider {
        self.config.provider()
    }
}

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn check_text(what: &str, s: &str) -> Result<(), DestError> {
    if s.len() > TEXT_MAX || has_control(s) {
        return Err(invalid(format!("The {what} is not valid.")));
    }
    Ok(())
}

fn check_label(label: &str) -> Result<String, DestError> {
    let label = label.trim();
    if label.is_empty() || label.chars().count() > LABEL_MAX || has_control(label) {
        return Err(invalid(format!(
            "The label must be 1 to {LABEL_MAX} characters."
        )));
    }
    Ok(label.to_owned())
}

/// An S3 or WebDAV endpoint: an http(s) URL with a host, no userinfo, query
/// or fragment, allowed by the destination SSRF policy. Returned normalised.
fn check_endpoint(endpoint: &str) -> Result<String, DestError> {
    let u = Url::parse(endpoint.trim()).map_err(|_| invalid("The endpoint is not a valid URL."))?;
    if u.host_str().is_none_or(str::is_empty) {
        return Err(invalid("The endpoint needs a host."));
    }
    check_url(&u, Policy::Destination)
        .map_err(|b| invalid(format!("The endpoint is not allowed ({}).", b.reason)))?;
    if u.query().is_some() || u.fragment().is_some() {
        return Err(invalid("The endpoint must not have a query or fragment."));
    }
    Ok(u.to_string())
}

fn check_host(host: &str) -> Result<(), DestError> {
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let ok = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['-', '.'])
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    if ok {
        Ok(())
    } else {
        Err(invalid("The SFTP host is not valid."))
    }
}

/// Resolves the SFTP host; every address must pass the destination policy.
async fn check_sftp_target(host: &str, port: u16) -> Result<(), DestError> {
    let lookup = tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| invalid("The SFTP host could not be resolved in time."))?
        .map_err(|_| invalid("The SFTP host could not be resolved."))?;
    let mut any = false;
    for addr in lookup {
        any = true;
        check_resolved(addr, "", Policy::Destination)
            .map_err(|b| invalid(format!("The SFTP host is not allowed ({}).", b.reason)))?;
    }
    if any {
        Ok(())
    } else {
        Err(invalid("The SFTP host could not be resolved."))
    }
}

/// Parses `<keytype> <base64> [comment]`; returns the stored two-part line
/// and the key blob.
fn parse_host_key(line: &str) -> Result<(String, Vec<u8>), DestError> {
    let bad =
        || invalid("The host key must be the server's public key line, `<keytype> <base64>`.");
    let mut parts = line.split_whitespace();
    let (Some(kind), Some(b64)) = (parts.next(), parts.next()) else {
        return Err(bad());
    };
    if !HOST_KEY_TYPES.contains(&kind) || has_control(line) {
        return Err(bad());
    }
    let blob = STANDARD.decode(b64).map_err(|_| bad())?;
    // The blob starts with the key type as an SSH string.
    let name_ok = blob.len() > 4 && {
        let n = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
        blob.get(4..4 + n) == Some(kind.as_bytes())
    };
    if !name_ok {
        return Err(bad());
    }
    Ok((format!("{kind} {b64}"), blob))
}

/// `SHA256:<base64>` of a host key line, as `ssh-keygen -l` prints it.
#[must_use]
pub fn host_key_fingerprint(line: &str) -> Option<String> {
    let (_, blob) = parse_host_key(line).ok()?;
    Some(format!(
        "SHA256:{}",
        STANDARD_NO_PAD.encode(Sha256::digest(&blob))
    ))
}

fn parse_config<T: serde::de::DeserializeOwned>(
    provider: Provider,
    v: Value,
) -> Result<T, DestError> {
    serde_json::from_value(v)
        .map_err(|_| invalid(format!("The {} config is not valid.", provider.as_str())))
}

/// The roots local destinations may use, from the agent (`BackupRoots`).
pub async fn local_roots(agent: &dyn AgentPort) -> Result<Vec<String>, DestError> {
    match agent.call(BackupOp::BackupRoots).await.map_err(agent_err)? {
        BackupResult::Roots {
            local_repo_roots, ..
        } => Ok(local_repo_roots),
        _ => Err(DestError::Internal(
            "unexpected reply to BackupRoots".to_owned(),
        )),
    }
}

/// Checks a request without the database: provider, label, config and
/// which secret fields apply. S3 and WebDAV endpoints pass the destination
/// SSRF policy; an SFTP host is resolved and every address checked (the
/// worker checks again when it connects). A local destination needs
/// `local_roots` (from [`local_roots`]).
pub async fn check(
    input: DestinationInput,
    local_roots: Option<&[String]>,
) -> Result<Checked, DestError> {
    let provider = Provider::parse(input.provider.trim())?;
    let label = check_label(&input.label)?;
    let secrets = input.secrets.given();
    let allowed = secret_fields_of(provider);
    if let Some((field, _)) = secrets.iter().find(|(f, _)| !allowed.contains(f)) {
        return Err(invalid(match (provider, *field) {
            (Provider::Sftp, "password") => {
                "SFTP uses key-file sign-in only; remove the password and give a private key."
                    .to_owned()
            }
            (p, f) => format!("A {} destination takes no {f}.", p.as_str()),
        }));
    }
    let config = match provider {
        Provider::Local => {
            let c: LocalConfig = parse_config(provider, input.config)?;
            let roots = local_roots
                .ok_or_else(|| DestError::Internal("local roots not loaded".to_owned()))?;
            if roots.get(usize::from(c.root_id)).is_none() {
                return Err(invalid("No local repository root has that id."));
            }
            if !validate_repo_name(&c.name) {
                return Err(invalid(
                    "The repository name must be lower-case letters, digits and dashes, at most 63.",
                ));
            }
            ProviderConfig::Local(c)
        }
        Provider::S3 => {
            let mut c: S3Config = parse_config(provider, input.config)?;
            c.endpoint = check_endpoint(&c.endpoint)?;
            check_text("region", &c.region)?;
            check_text("prefix", &c.prefix)?;
            if c.bucket.trim().is_empty() || c.bucket.contains(char::is_whitespace) {
                return Err(invalid("The bucket is not valid."));
            }
            check_text("bucket", &c.bucket)?;
            ProviderConfig::S3(c)
        }
        Provider::Sftp => {
            let c: SftpIn = parse_config(provider, input.config)?;
            let port = u16::try_from(c.port)
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| invalid("The SFTP port must be 1 to 65535."))?;
            let host = c.host.trim().to_owned();
            check_host(&host)?;
            // The engine's rule (`backup-engine` `config::check_user`), so a
            // saved destination never fails every run on its user name.
            let user_ok = !c.user.is_empty()
                && c.user.len() <= 64
                && !c.user.starts_with('-')
                && c.user
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'));
            if !user_ok {
                return Err(invalid("The SFTP user is not valid."));
            }
            check_text("root", &c.root)?;
            let (host_key, _) = parse_host_key(&c.host_key)?;
            check_sftp_target(&host, port).await?;
            ProviderConfig::Sftp(SftpConfig {
                host,
                port,
                user: c.user,
                root: c.root,
                host_key,
            })
        }
        Provider::Webdav => {
            let mut c: WebdavConfig = parse_config(provider, input.config)?;
            c.endpoint = check_endpoint(&c.endpoint)?;
            check_text("root", &c.root)?;
            if c.user.is_empty() || has_control(&c.user) {
                return Err(invalid("The WebDAV user is not valid."));
            }
            ProviderConfig::Webdav(c)
        }
    };
    Ok(Checked {
        label,
        config,
        secrets,
    })
}

// --------------------------------------------------------------- writes --

/// A destination row with whether this call stored a secret for it.
#[derive(Debug, Clone)]
pub struct Written {
    pub row: DestinationRow,
    pub secret_changed: bool,
}

/// What [`create`] inserted: the default local destination when this was
/// the first create, then the requested one (last).
#[derive(Debug, Clone)]
pub struct Created {
    pub inserted: Vec<Written>,
}

impl Created {
    /// The requested destination.
    #[must_use]
    pub fn requested(&self) -> &Written {
        self.inserted
            .last()
            .expect("create inserts the requested row")
    }
}

fn parse_fields(row: &DestinationRow) -> Result<Vec<String>, DestError> {
    serde_json::from_str(&row.secret_fields)
        .map_err(|e| DestError::Internal(format!("stored secret_fields: {e}")))
}

fn fields_json(fields: &[String]) -> Result<String, DestError> {
    serde_json::to_string(fields).map_err(|e| DestError::Internal(format!("fields json: {e}")))
}

async fn local_spot_taken(
    db: &mut SqliteConnection,
    c: &LocalConfig,
    except: Option<&str>,
) -> Result<bool, DestError> {
    for row in rows::list(db).await? {
        if row.provider != Provider::Local || Some(row.id.as_str()) == except {
            continue;
        }
        if let ProviderConfig::Local(o) = ProviderConfig::from_row(&row)?
            && o == *c
        {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn put_secret(
    db: &mut SqliteConnection,
    store: &dyn SecretStore,
    r: &SystemSecretRef,
    v: &SecretString,
    actor: &str,
) -> Result<(), DestError> {
    store
        .put_system(
            db,
            r,
            SecretValue::new(v.expose().as_bytes().to_vec()),
            actor,
        )
        .await
        .map_err(secret_err)?;
    Ok(())
}

/// The first-destination transaction (ruling R4) and every later create, on
/// the caller's `BEGIN IMMEDIATE` transaction:
/// 1. the instance repo key, if none exists yet (32 random bytes, base64url);
/// 2. the default local destination, if none exists (the request itself
///    when it is local at root 0 named `aio-ops`);
/// 3. the requested destination and its secrets;
/// 4. every inserted destination joins the self plan.
///
/// The caller writes one `backup.destination_created` audit row per
/// inserted destination, then commits.
pub async fn create(
    db: &mut SqliteConnection,
    store: &dyn SecretStore,
    checked: Checked,
    actor: &str,
    now: i64,
) -> Result<Created, DestError> {
    let provider = checked.provider();
    let missing: Vec<&str> = secret_fields_of(provider)
        .iter()
        .copied()
        .filter(|f| !checked.secrets.iter().any(|(g, _)| g == f))
        .collect();
    if !missing.is_empty() {
        return Err(invalid(format!(
            "A {} destination needs: {}.",
            provider.as_str(),
            missing.join(", ")
        )));
    }
    if let ProviderConfig::Local(c) = &checked.config
        && local_spot_taken(db, c, None).await?
    {
        return Err(DestError::Conflict(
            "conflict",
            "That local repository is already a destination.".to_owned(),
        ));
    }

    // 1. The repo key. The store reads through its own pool connection, so
    //    check once while this transaction holds the write lock and never
    //    re-read in it (our own insert is not visible there).
    let key = repo_key_ref();
    if !store.has_system(&key).await.map_err(secret_err)? {
        let mut raw = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut raw[..]).map_err(|e| DestError::Internal(format!("random: {e}")))?;
        let mut text = URL_SAFE_NO_PAD.encode(&raw[..]);
        let v = SecretValue::new(text.as_bytes().to_vec());
        text.zeroize();
        store
            .put_system(db, &key, v, actor)
            .await
            .map_err(secret_err)?;
    }

    // 2. The default local destination.
    let mut inserted = Vec::new();
    let have_default = rows::default_local(db).await?.is_some();
    let request_is_default = !have_default && checked.config.is_default_spot();
    if !have_default && !request_is_default {
        let cfg = ProviderConfig::Local(LocalConfig {
            root_id: DEFAULT_LOCAL_ROOT,
            name: DEFAULT_LOCAL_NAME.to_owned(),
        });
        let row = DestinationRow {
            id: ids::new_id(),
            provider: Provider::Local,
            label: DEFAULT_LOCAL_LABEL.to_owned(),
            account_hint: None,
            config: cfg.to_json()?,
            secret_fields: "[]".to_owned(),
            is_default_local: true,
            auth_state: "ok".to_owned(),
            auth_error: None,
            created_by: actor.to_owned(),
            created_at: now,
        };
        rows::insert(db, &row).await?;
        inserted.push(Written {
            row,
            secret_changed: false,
        });
    }

    // 3. The requested destination.
    let id = ids::new_id();
    let fields: Vec<String> = checked
        .secrets
        .iter()
        .map(|(f, _)| (*f).to_owned())
        .collect();
    let row = DestinationRow {
        id: id.clone(),
        provider,
        label: checked.label,
        account_hint: checked.config.account_hint(),
        config: checked.config.to_json()?,
        secret_fields: fields_json(&fields)?,
        is_default_local: request_is_default,
        auth_state: "ok".to_owned(),
        auth_error: None,
        created_by: actor.to_owned(),
        created_at: now,
    };
    rows::insert(db, &row).await?;
    for (field, value) in &checked.secrets {
        put_secret(db, store, &secret_ref(&id, field), value, actor).await?;
    }
    inserted.push(Written {
        row,
        secret_changed: !checked.secrets.is_empty(),
    });

    // 4. The self plan writes to every destination.
    for w in &inserted {
        plans::add_destination(db, SELF_PLAN_ID, &w.row.id, true).await?;
    }
    Ok(Created { inserted })
}

/// Edits a destination on the caller's transaction. The provider cannot
/// change; blank secret fields keep their stored value; the default local
/// destination stays at root 0 named `aio-ops` (409 `local_required`).
/// A changed config or secret resets the auth state to `ok`.
pub async fn update(
    db: &mut SqliteConnection,
    store: &dyn SecretStore,
    id: &str,
    checked: Checked,
    actor: &str,
) -> Result<Written, DestError> {
    let mut row = rows::get(db, id).await?.ok_or(DestError::NotFound)?;
    let provider = checked.provider();
    if provider != row.provider {
        return Err(invalid(
            "The provider of a destination cannot change; add a new destination instead.",
        ));
    }
    if row.is_default_local && !checked.config.is_default_spot() {
        return Err(DestError::Conflict(
            "local_required",
            "The default local destination stays in the first local root as `aio-ops`.".to_owned(),
        ));
    }
    if let ProviderConfig::Local(c) = &checked.config
        && local_spot_taken(db, c, Some(id)).await?
    {
        return Err(DestError::Conflict(
            "conflict",
            "That local repository is already a destination.".to_owned(),
        ));
    }
    if ProviderConfig::from_row(&row)?.target_changed(&checked.config) {
        let again: Vec<&str> = secret_fields_of(provider)
            .iter()
            .copied()
            .filter(|f| !checked.secrets.iter().any(|(g, _)| g == f))
            .collect();
        if !again.is_empty() {
            return Err(invalid(format!(
                "Re-enter the credentials when the destination's target changes: {}.",
                again.join(", ")
            )));
        }
    }
    let mut fields = parse_fields(&row)?;
    let missing: Vec<&str> = secret_fields_of(provider)
        .iter()
        .copied()
        .filter(|f| !fields.iter().any(|s| s == f) && !checked.secrets.iter().any(|(g, _)| g == f))
        .collect();
    if !missing.is_empty() {
        return Err(invalid(format!(
            "A {} destination needs: {}.",
            provider.as_str(),
            missing.join(", ")
        )));
    }
    for (field, value) in &checked.secrets {
        put_secret(db, store, &secret_ref(id, field), value, actor).await?;
        if !fields.iter().any(|f| f == field) {
            fields.push((*field).to_owned());
        }
    }
    let config = checked.config.to_json()?;
    let secret_changed = !checked.secrets.is_empty();
    if secret_changed || config != row.config {
        row.auth_state = "ok".to_owned();
        row.auth_error = None;
    }
    row.label = checked.label;
    row.account_hint = checked.config.account_hint();
    row.config = config;
    row.secret_fields = fields_json(&fields)?;
    rows::update(db, &row).await?;
    Ok(Written {
        row,
        secret_changed,
    })
}

/// Deletes a destination and its secrets on the caller's transaction. The
/// repository data is not touched. The default local destination is 409
/// `local_required`.
pub async fn delete(
    db: &mut SqliteConnection,
    store: &dyn SecretStore,
    id: &str,
) -> Result<DestinationRow, DestError> {
    let row = rows::get(db, id).await?.ok_or(DestError::NotFound)?;
    if row.is_default_local {
        return Err(DestError::Conflict(
            "local_required",
            "The default local destination is in every plan and cannot be removed.".to_owned(),
        ));
    }
    store
        .delete_system(db, OwnerKind::BackupDestination, id)
        .await
        .map_err(secret_err)?;
    rows::delete(db, id).await?;
    Ok(row)
}

/// Records a test result on the destination (`ok`, `expired` or `error`).
pub async fn set_auth(
    db: &mut SqliteConnection,
    id: &str,
    state: &str,
    error: Option<&str>,
) -> Result<bool, DestError> {
    let n =
        sqlx::query("UPDATE backup_destinations SET auth_state = ?, auth_error = ? WHERE id = ?")
            .bind(state)
            .bind(error)
            .bind(id)
            .execute(db)
            .await
            .map_err(|e| DestError::Internal(format!("database: {e}")))?
            .rows_affected();
    Ok(n > 0)
}

// ----------------------------------------------------------------- view --

/// The non-secret parts of a destination's view: its config (an SFTP host
/// key also as its `SHA256:` fingerprint) and which secret fields are set.
pub fn view_parts(row: &DestinationRow) -> Result<(Value, BTreeMap<String, bool>), DestError> {
    let mut config: Value = serde_json::from_str(&row.config)
        .map_err(|e| DestError::Internal(format!("stored config: {e}")))?;
    if row.provider == Provider::Sftp
        && let Some(obj) = config.as_object_mut()
    {
        let fp = obj
            .get("host_key")
            .and_then(Value::as_str)
            .and_then(host_key_fingerprint);
        obj.insert(
            "host_key_fingerprint".to_owned(),
            fp.map_or(Value::Null, Value::String),
        );
    }
    let stored = parse_fields(row)?;
    let set = secret_fields_of(row.provider)
        .iter()
        .map(|f| ((*f).to_owned(), stored.iter().any(|s| s == f)))
        .collect();
    Ok((config, set))
}

// ------------------------------------------------------------ redaction --

/// The URL in `token` without userinfo, query or fragment, or `[url]`.
fn bare_url(token: &str) -> String {
    match Url::parse(token) {
        Ok(u) => {
            let host = u.host_str().unwrap_or_default();
            match u.port() {
                Some(p) => format!("{}://{host}:{p}{}", u.scheme(), u.path()),
                None => format!("{}://{host}{}", u.scheme(), u.path()),
            }
        }
        Err(_) => "[url]".to_owned(),
    }
}

/// Replaces every URL in `s` with its scheme, host, port and path (spec
/// §14.1: "URLs stripped"), so userinfo and signed query strings go.
fn strip_urls(s: &str) -> String {
    const SCHEMES: &[&str] = &["https://", "http://", "sftp://", "s3://", "webdav://"];
    let lower = s.to_ascii_lowercase();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let hit = SCHEMES
            .iter()
            .filter_map(|p| lower[i..].find(p).map(|at| i + at))
            .min();
        let Some(start) = hit else {
            out.push_str(&s[i..]);
            break;
        };
        out.push_str(&s[i..start]);
        let end = s[start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
            .map_or(s.len(), |n| start + n);
        out.push_str(&bare_url(&s[start..end]));
        i = end;
    }
    out
}

fn cap(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// A provider or worker error made safe to store and show: URLs stripped,
/// the given secret values masked, the M1 pattern rules applied, then cut
/// to [`ERROR_MAX`] bytes.
#[must_use]
pub fn redact_error(s: &str, known: &[&SecretString]) -> String {
    let stripped = strip_urls(s);
    let values = KnownValues::new();
    values.replace_source(
        "backup_destination",
        known
            .iter()
            .map(|v| Zeroizing::new(v.expose().to_owned()))
            .collect(),
    );
    let masked = values.redact_known(&stripped);
    let redacted = aio_ops_redact::redact(&masked).into_owned();
    cap(redacted, ERROR_MAX)
}

// ----------------------------------------------------------------- test --

/// The answer of a destination test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub ok: bool,
    pub auth_expired: bool,
    /// Redacted, at most [`ERROR_MAX`] bytes.
    pub error: Option<String>,
    /// Whether the worker reported on the destination. When false (a
    /// timeout, a worker that never started or ended without a result) the
    /// destination was never reached, so its auth state stays as it was.
    pub reached: bool,
}

impl ProbeOutcome {
    fn failed(error: String, auth_expired: bool, reached: bool) -> Self {
        Self {
            ok: false,
            auth_expired,
            error: Some(error),
            reached,
        }
    }

    /// The `auth_state` this result records, or `None` when the destination
    /// was not reached.
    #[must_use]
    pub fn auth_state(&self) -> Option<&'static str> {
        if !self.reached {
            return None;
        }
        Some(match (self.ok, self.auth_expired) {
            (true, _) => "ok",
            (false, true) => "expired",
            (false, false) => "error",
        })
    }

    /// The `result` of the `backup.destination_tested` audit row.
    #[must_use]
    pub fn result(&self) -> &'static str {
        self.auth_state().unwrap_or("not_reached")
    }
}

/// What a destination test needs from the server.
pub struct ProbeDeps<'a> {
    pub store: &'a dyn SecretStore,
    pub agent: &'a dyn AgentPort,
    pub jobs: &'a WorkerJobs,
    pub nonces: &'a NonceRegistry,
}

async fn load_secret(
    store: &dyn SecretStore,
    r: &SystemSecretRef,
) -> Result<SecretString, DestError> {
    let v = store.get_system(r).await.map_err(secret_err)?;
    let s = std::str::from_utf8(v.expose())
        .map_err(|_| DestError::Internal("stored secret is not UTF-8".to_owned()))?;
    Ok(SecretString::from(s))
}

/// The instance repository password.
pub async fn load_password(store: &dyn SecretStore) -> Result<SecretString, DestError> {
    load_secret(store, &repo_key_ref()).await
}

/// A destination ready for a worker spec.
pub struct LoadedDestination {
    pub job: JobDestination,
    /// The repo a local destination writes, for `WorkerStart.local_repos`.
    pub local_repo: Option<LocalRepo>,
    /// The destination's secret values, to redact its errors with.
    pub secrets: Vec<SecretString>,
}

/// Loads `row`'s stored secrets and builds its wire config. A local
/// destination's path is `local_roots[root_id]/name` (`local_roots` from
/// [`local_roots`]; unused for other providers).
pub async fn load_destination(
    store: &dyn SecretStore,
    row: &DestinationRow,
    local_roots: &[String],
) -> Result<LoadedDestination, DestError> {
    let mut secrets: BTreeMap<&str, SecretString> = BTreeMap::new();
    for f in parse_fields(row)? {
        if let Some(name) = secret_fields_of(row.provider).iter().find(|n| **n == f) {
            secrets.insert(name, load_secret(store, &secret_ref(&row.id, name)).await?);
        }
    }
    let take = |secrets: &BTreeMap<&str, SecretString>, f: &str| {
        secrets
            .get(f)
            .cloned()
            .ok_or_else(|| DestError::Internal(format!("secret {f} is not stored")))
    };
    let mut local_repo = None;
    let wire = match ProviderConfig::from_row(row)? {
        ProviderConfig::Local(c) => {
            let root = local_roots
                .get(usize::from(c.root_id))
                .ok_or(DestError::PathDenied)?;
            let path = std::path::Path::new(root).join(&c.name);
            local_repo = Some(LocalRepo {
                root_id: c.root_id,
                name: c.name,
            });
            DestinationWire::Local { path }
        }
        ProviderConfig::S3(c) => DestinationWire::S3 {
            endpoint: c.endpoint,
            region: c.region,
            bucket: c.bucket,
            prefix: c.prefix,
            access_key: take(&secrets, "access_key")?,
            secret_key: take(&secrets, "secret_key")?,
        },
        ProviderConfig::Sftp(c) => DestinationWire::Sftp {
            host: c.host,
            port: c.port,
            user: c.user,
            root: c.root,
            private_key: take(&secrets, "private_key")?,
            host_key: c.host_key,
        },
        ProviderConfig::Webdav(c) => DestinationWire::WebDav {
            endpoint: c.endpoint,
            root: c.root,
            user: c.user,
            password: take(&secrets, "password")?,
        },
    };
    Ok(LoadedDestination {
        job: JobDestination {
            dest_id: row.id.clone(),
            config: wire,
        },
        local_repo,
        secrets: secrets.into_values().collect(),
    })
}

/// Tests a destination: a `Probe` worker job that opens or initialises its
/// repository only, bounded by [`JobLimits::PROBE`] (≤ 30 s). `Unchanged`
/// (the probe's success) and `Saved` are ok. A provider error comes back
/// redacted with this destination's secrets and the repo key.
pub async fn probe(deps: &ProbeDeps<'_>, row: &DestinationRow) -> Result<ProbeOutcome, DestError> {
    let password = load_password(deps.store).await?;
    let roots = if row.provider == Provider::Local {
        local_roots(deps.agent).await?
    } else {
        Vec::new()
    };
    let loaded = load_destination(deps.store, row, &roots).await?;
    let mut start = StartParams::default();
    start.local_repos.extend(loaded.local_repo);
    let mut known: Vec<&SecretString> = loaded.secrets.iter().collect();
    known.push(&password);
    let redact = |s: &str| redact_error(s, &known);

    let spec = JobSpec {
        job_id: ids::new_id(),
        kind: JobKind::Probe,
        password: password.clone(),
        destinations: vec![loaded.job],
        sources: vec![],
        excludes: vec![],
        deny: vec![],
        tags: vec![],
        keep: None,
    };
    let driver = JobDriver {
        agent: deps.agent,
        jobs: deps.jobs,
        nonces: deps.nonces,
    };
    let report = match driver
        .run(spec, start, JobLimits::PROBE, None, |_| {})
        .await
    {
        Ok(r) => r,
        Err(JobError::Offer(OfferError::Invalid(m))) => {
            return Ok(ProbeOutcome::failed(redact(&m), false, true));
        }
        Err(JobError::Offer(OfferError::Duplicate)) => {
            return Err(DestError::Internal("duplicate probe job id".to_owned()));
        }
        Err(JobError::Nonce(e)) => return Err(DestError::Internal(format!("nonce: {e}"))),
        Err(JobError::Busy) => return Err(DestError::WorkerBusy),
        Err(JobError::Refused(r)) if r.reason == "path_denied" => {
            return Err(DestError::PathDenied);
        }
        Err(JobError::Refused(r)) => return Err(DestError::Refused(r.reason)),
        Err(JobError::Agent(e)) => return Err(agent_err(e)),
    };
    Ok(match report.outcome(&row.id) {
        Some(DestOutcome::Unchanged | DestOutcome::Saved { .. }) => ProbeOutcome {
            ok: true,
            auth_expired: false,
            error: None,
            reached: true,
        },
        Some(DestOutcome::Failed {
            auth_expired,
            error,
            ..
        }) => ProbeOutcome::failed(redact(error), *auth_expired, true),
        None => {
            let tail = report
                .status
                .as_ref()
                .map(|s| s.stderr_tail.trim())
                .filter(|t| !t.is_empty());
            let msg = match report.end {
                JobEnd::TimedOut => "The destination test timed out after 30 s.".to_owned(),
                JobEnd::NeverConnected => "The backup worker did not start.".to_owned(),
                JobEnd::Cancelled => "The destination test was cancelled.".to_owned(),
                JobEnd::Done | JobEnd::WorkerExited(_) => match tail {
                    Some(t) => format!("The backup worker ended without a result: {t}"),
                    None => "The backup worker ended without a result.".to_owned(),
                },
            };
            ProbeOutcome::failed(redact(&msg), false, false)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An agent that answers every op with `Done`.
    struct OddAgent;

    impl AgentPort for OddAgent {
        fn call(
            &self,
            _op: BackupOp,
        ) -> crate::agent::BoxFuture<'_, Result<BackupResult, AgentFailure>> {
            Box::pin(async { Ok(BackupResult::Done) })
        }
    }

    /// I2: an unexpected reply is a failure, not "the agent is unavailable"
    /// (which callers retry or answer 503).
    #[tokio::test]
    async fn unexpected_backup_roots_reply_is_internal() {
        let e = local_roots(&OddAgent).await.unwrap_err();
        assert!(matches!(e, DestError::Internal(_)), "{e:?}");
    }

    #[test]
    fn strip_urls_drops_userinfo_and_query() {
        let (user, pass) = (format!("u{}", 7), format!("p{}", 9));
        let s = format!("GET https://{user}:{pass}@dav.example.com:8443/a/b?sig=1#f failed");
        assert_eq!(
            strip_urls(&s),
            "GET https://dav.example.com:8443/a/b failed"
        );
        assert_eq!(strip_urls("no url here"), "no url here");
        assert_eq!(strip_urls("bad http://[::1"), "bad [url]");
    }

    #[test]
    fn agent_refusals_map_explicitly() {
        let refused = |reason: &str| {
            AgentFailure::Agent(AgentError::Refused(aio_ops_proto::Refusal {
                reason: reason.into(),
                detail: String::new(),
            }))
        };
        assert!(matches!(
            agent_err(refused("path_denied")),
            DestError::PathDenied
        ));
        assert!(matches!(
            agent_err(refused("rate_limited")),
            DestError::Refused(r) if r == "rate_limited"
        ));
        assert!(matches!(
            agent_err(AgentFailure::Agent(AgentError::Busy)),
            DestError::WorkerBusy
        ));
        assert!(matches!(
            agent_err(AgentFailure::Unavailable("down".into())),
            DestError::AgentUnavailable(_)
        ));
    }

    #[test]
    fn redact_error_caps_on_a_char_boundary() {
        let s = "é".repeat(ERROR_MAX);
        let r = redact_error(&s, &[]);
        assert!(r.len() <= ERROR_MAX);
        assert!(r.chars().all(|c| c == 'é'));
    }

    #[test]
    fn netguard_allows_documentation_addresses_for_destinations() {
        let a: std::net::SocketAddr = "203.0.113.10:23".parse().unwrap();
        assert!(check_resolved(a, "", Policy::Destination).is_ok());
        let m: std::net::SocketAddr = "169.254.169.254:22".parse().unwrap();
        assert!(check_resolved(m, "", Policy::Destination).is_err());
    }

    #[test]
    fn host_key_parsing_and_fingerprint() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend_from_slice(&[9u8; 32]);
        let line = format!("ssh-ed25519 {} comment", STANDARD.encode(&blob));
        let (stored, _) = parse_host_key(&line).unwrap();
        assert_eq!(stored.split_whitespace().count(), 2);
        let fp = host_key_fingerprint(&stored).unwrap();
        assert_eq!(fp.len(), "SHA256:".len() + 43);
        assert!(parse_host_key("SHA256:abc").is_err());
        // The blob must name the same key type.
        let other = format!("ssh-rsa {}", STANDARD.encode(&blob));
        assert!(parse_host_key(&other).is_err());
    }
}
