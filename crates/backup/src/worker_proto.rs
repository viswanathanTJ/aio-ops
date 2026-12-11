//! The protocol between the server and the sandboxed backup worker over
//! `backup.sock` (spec M4 §6.1 step 3).
//!
//! Framing is the agent's: a 4-byte big-endian length, then a JSON body of
//! at most [`MAX_FRAME`] bytes. The worker sends [`WorkerMsg::Hello`] with
//! its one-time nonce first; the server answers with [`ServerMsg::Job`]
//! (secrets included), then the worker streams progress and one result per
//! destination and ends with [`WorkerMsg::Done`]. The server may send
//! [`ServerMsg::Cancel`] at any time after the job.
//!
//! Every secret is a [`SecretString`] or [`SecretBytes`]: `Debug` is
//! redacted and the buffer is zeroized on drop. Frame buffers that hold a
//! secret are zeroized too ([`write_frame`], [`read_frame`]).
//!
//! [`DestinationWire`] mirrors the engine's `DestinationConfig` field by
//! field (endpoints as text), so this crate never depends on the engine and
//! the worker's conversion is mechanical.

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};

use aio_ops_proto::secret::{SecretBytes, SecretString};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub use aio_ops_proto::MAX_FRAME;

/// Length of the worker nonce in bytes (256 bits).
pub const NONCE_LEN: usize = 32;

/// Longest exclude or deny pattern, and most of either per job.
const PATTERN_MAX: usize = 4096;
const PATTERNS_MAX: usize = 1024;
/// Longest tag and destination id.
const TAG_MAX: usize = 256;
const DEST_ID_MAX: usize = 64;

/// Worker → server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum WorkerMsg {
    /// First frame, within 5 s of connecting.
    Hello { nonce: SecretBytes },
    /// Progress of the destination being written.
    Progress {
        dest_id: String,
        files_done: u64,
        bytes_done: u64,
    },
    /// The final result of one destination.
    DestResult {
        dest_id: String,
        outcome: DestOutcome,
    },
    /// Every destination has a result; the worker exits next.
    Done,
}

/// Server → worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ServerMsg {
    Job(JobSpec),
    /// Stop at the next safe point and report the rest as failed.
    Cancel,
}

/// What the worker does with the job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobKind {
    /// One snapshot per destination, then `forget` with [`JobSpec::keep`].
    Backup,
    /// Open or initialise each destination's repository only.
    Probe,
}

/// Everything the worker needs for one job, secrets included.
///
/// The snapshot group of a backup is its `plan:<id>` tag: the worker passes
/// it as the `forget` group tag and as the only parent tag, with the
/// snapshot host `aio-ops`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobSpec {
    pub job_id: String,
    pub kind: JobKind,
    /// The repository password (one per instance, spec §8.5).
    pub password: SecretString,
    /// In the order the worker writes them (the server puts local first).
    pub destinations: Vec<JobDestination>,
    /// Absolute source paths as the worker sees them in its namespace.
    pub sources: Vec<PathBuf>,
    /// Glob patterns (gitignore syntax) left out of the snapshot. A pattern
    /// holding `/` matches at any depth, so a negation (`!`) is refused.
    pub excludes: Vec<String>,
    /// The agent's deny list (absolute paths or globs), which the worker
    /// also applies as excludes.
    pub deny: Vec<String>,
    pub tags: Vec<String>,
    /// Retention applied after a saved snapshot; `None` forgets nothing.
    pub keep: Option<KeepSpec>,
}

/// Retention for one snapshot group; mirrors the engine's `KeepPolicy`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepSpec {
    pub last: u32,
    pub daily: u32,
    pub weekly: u32,
    pub monthly: u32,
    pub within_days: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobDestination {
    pub dest_id: String,
    pub config: DestinationWire,
}

/// A destination as the worker receives it; mirrors the engine's
/// `DestinationConfig` (SFTP is key-only with the full host key line,
/// ruling R-SFTP). `Debug` redacts secrets and shows endpoints without
/// userinfo, query or fragment.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case", deny_unknown_fields)]
pub enum DestinationWire {
    Local {
        path: PathBuf,
    },
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        prefix: String,
        access_key: SecretString,
        secret_key: SecretString,
    },
    Sftp {
        host: String,
        port: u16,
        user: String,
        root: String,
        private_key: SecretString,
        /// `<keytype> <base64>`.
        host_key: String,
    },
    #[serde(rename = "webdav")]
    WebDav {
        endpoint: String,
        root: String,
        user: String,
        password: SecretString,
    },
}

/// The result of one destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum DestOutcome {
    Saved {
        restic_id: String,
        bytes_new: u64,
        bytes_total: u64,
        files: u64,
        /// Entries the engine could not read (the snapshot is still saved).
        error_count: u64,
        /// Unix seconds.
        time: i64,
        /// Snapshot ids removed by `forget`.
        forgotten: Vec<String>,
    },
    /// The tree equals the parent's; nothing was written.
    Unchanged,
    Failed {
        auth_expired: bool,
        /// Already redacted by the worker; the server redacts it again.
        error: String,
        /// Set when the snapshot was saved and a later step (`forget`)
        /// failed: the snapshot exists and is cached, the destination
        /// still counts as failed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        saved: Option<SavedInfo>,
    },
}

/// A saved snapshot, reported with a failure that came after it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedInfo {
    pub restic_id: String,
    pub bytes_new: u64,
    pub bytes_total: u64,
    pub files: u64,
    pub error_count: u64,
    /// Unix seconds.
    pub time: i64,
}

impl fmt::Debug for DestinationWire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local { path } => f.debug_struct("Local").field("path", path).finish(),
            Self::S3 {
                endpoint,
                region,
                bucket,
                prefix,
                access_key,
                secret_key,
            } => f
                .debug_struct("S3")
                .field("endpoint", &display_endpoint(endpoint))
                .field("region", region)
                .field("bucket", bucket)
                .field("prefix", prefix)
                .field("access_key", access_key)
                .field("secret_key", secret_key)
                .finish(),
            Self::Sftp {
                host,
                port,
                user,
                root,
                private_key,
                host_key,
            } => f
                .debug_struct("Sftp")
                .field("host", host)
                .field("port", port)
                .field("user", user)
                .field("root", root)
                .field("private_key", private_key)
                .field("host_key", host_key)
                .finish(),
            Self::WebDav {
                endpoint,
                root,
                user,
                password,
            } => f
                .debug_struct("WebDav")
                .field("endpoint", &display_endpoint(endpoint))
                .field("root", root)
                .field("user", user)
                .field("password", password)
                .finish(),
        }
    }
}

/// `scheme://host[:port]/path` with any userinfo, query or fragment cut.
fn display_endpoint(endpoint: &str) -> String {
    let cut = endpoint.find(['?', '#']).unwrap_or(endpoint.len());
    let s = &endpoint[..cut];
    let Some((scheme, rest)) = s.split_once("://") else {
        return s.rsplit('@').next().unwrap_or_default().to_owned();
    };
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let host = authority.rsplit('@').next().unwrap_or_default();
    format!("{scheme}://{host}{path}")
}

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

fn check_text(what: &str, s: &str) -> Result<(), String> {
    if has_control(s) {
        Err(format!("{what} contains control characters"))
    } else {
        Ok(())
    }
}

/// An absolute UTF-8 path without NUL or control characters (a non-UTF-8
/// path cannot be encoded as JSON).
fn check_abs_path(what: &str, p: &Path) -> Result<(), String> {
    let Some(s) = p.to_str() else {
        return Err(format!("{what} is not UTF-8"));
    };
    if !s.starts_with('/') {
        return Err(format!("{what} must be absolute"));
    }
    check_text(what, s)
}

/// An http(s) endpoint without userinfo, query or fragment.
fn check_endpoint(endpoint: &str) -> Result<(), String> {
    let rest = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .ok_or("the endpoint must be an http or https URL")?;
    let authority = &rest[..rest.find('/').unwrap_or(rest.len())];
    if authority.is_empty() {
        return Err("the endpoint has no host".into());
    }
    if authority.contains('@') {
        return Err("the endpoint must not contain credentials".into());
    }
    if endpoint.contains(['?', '#']) {
        return Err("the endpoint must not contain a query or fragment".into());
    }
    check_text("endpoint", endpoint)
}

fn check_patterns(what: &str, list: &[String], absolute: bool) -> Result<(), String> {
    if list.len() > PATTERNS_MAX {
        return Err(format!("too many {what} patterns"));
    }
    for p in list {
        if p.is_empty() || p.len() > PATTERN_MAX {
            return Err(format!("an {what} pattern is empty or too long"));
        }
        if p.contains('\0') || has_control(p) {
            return Err(format!("an {what} pattern contains control characters"));
        }
        if p.starts_with('!') {
            return Err(format!("an {what} pattern must not be a negation"));
        }
        if absolute && !p.starts_with('/') {
            return Err(format!("a {what} entry must be an absolute path"));
        }
    }
    Ok(())
}

impl DestinationWire {
    fn validate(&self) -> Result<(), String> {
        match self {
            Self::Local { path } => check_abs_path("the local path", path),
            Self::S3 {
                endpoint,
                region,
                bucket,
                prefix,
                access_key,
                secret_key,
            } => {
                check_endpoint(endpoint)?;
                check_text("region", region)?;
                check_text("prefix", prefix)?;
                if bucket.is_empty() || has_control(bucket) {
                    return Err("invalid bucket".into());
                }
                if access_key.expose().is_empty() || secret_key.expose().is_empty() {
                    return Err("the S3 keys must not be empty".into());
                }
                Ok(())
            }
            Self::Sftp {
                host,
                user,
                root,
                private_key,
                host_key,
                ..
            } => {
                let bad = |s: &str| s.is_empty() || s.starts_with('-') || has_control(s);
                if bad(host) || host.contains(char::is_whitespace) {
                    return Err("invalid SFTP host".into());
                }
                if bad(user) || user.contains(char::is_whitespace) {
                    return Err("invalid SFTP user".into());
                }
                check_text("root", root)?;
                if host_key.split_whitespace().count() != 2 || has_control(host_key) {
                    return Err("the host key must be `<keytype> <base64>`".into());
                }
                if private_key.expose().is_empty() {
                    return Err("the SFTP private key must not be empty".into());
                }
                Ok(())
            }
            Self::WebDav {
                endpoint,
                root,
                user,
                ..
            } => {
                check_endpoint(endpoint)?;
                check_text("root", root)?;
                check_text("user", user)
            }
        }
    }
}

impl JobSpec {
    /// Checks the spec before it is offered to a worker. Every path must be
    /// UTF-8 (the spec travels as JSON), excludes and deny entries must be
    /// plain patterns, and the kind must match the sources.
    pub fn validate(&self) -> Result<(), String> {
        if self.job_id.len() != 26 || ulid::Ulid::from_string(&self.job_id).is_err() {
            return Err("invalid job id".into());
        }
        if self.password.expose().is_empty() {
            return Err("the repository password must not be empty".into());
        }
        if self.destinations.is_empty() {
            return Err("a job needs at least one destination".into());
        }
        let mut seen = HashSet::new();
        for d in &self.destinations {
            let id_ok = !d.dest_id.is_empty()
                && d.dest_id.len() <= DEST_ID_MAX
                && d.dest_id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
            if !id_ok {
                return Err("invalid destination id".into());
            }
            if !seen.insert(d.dest_id.as_str()) {
                return Err("duplicate destination id".into());
            }
            d.config.validate()?;
        }
        for s in &self.sources {
            check_abs_path("a source", s)?;
        }
        match self.kind {
            JobKind::Backup if self.sources.is_empty() => {
                return Err("a backup needs at least one source".into());
            }
            JobKind::Probe if !self.sources.is_empty() => {
                return Err("a probe takes no sources".into());
            }
            _ => {}
        }
        check_patterns("exclude", &self.excludes, false)?;
        check_patterns("deny", &self.deny, true)?;
        for t in &self.tags {
            if t.is_empty() || t.len() > TAG_MAX || has_control(t) || t.contains(',') {
                return Err("invalid tag".into());
            }
        }
        Ok(())
    }
}

/// Errors reading or writing a frame.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame of {0} bytes exceeds the {MAX_FRAME} byte limit")]
    TooLarge(usize),
    #[error("malformed frame: {0}")]
    Malformed(String),
}

/// Encodes `msg` as one frame in a buffer that is zeroized on drop.
pub fn encode<T: Serialize>(msg: &T) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    let mut out = Zeroizing::new(vec![0u8; 4]);
    serde_json::to_writer(&mut *out, msg).map_err(|e| FrameError::Malformed(e.to_string()))?;
    let n = out.len() - 4;
    if n > MAX_FRAME {
        return Err(FrameError::TooLarge(n));
    }
    let n32 = u32::try_from(n).map_err(|_| FrameError::TooLarge(n))?;
    out[..4].copy_from_slice(&n32.to_be_bytes());
    Ok(out)
}

/// Writes `msg` as one frame. A message over [`MAX_FRAME`] is refused, not
/// sent.
pub async fn write_frame<W, T>(w: &mut W, msg: &T) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let frame = encode(msg)?;
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one frame. `Ok(None)` on a clean end of stream before a header.
/// The body buffer is zeroized on drop.
pub async fn read_frame<R, T>(r: &mut R) -> Result<Option<T>, FrameError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut header = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        let n = r.read(&mut header[got..]).await?;
        if n == 0 {
            return if got == 0 {
                Ok(None)
            } else {
                Err(FrameError::Io(std::io::ErrorKind::UnexpectedEof.into()))
            };
        }
        got += n;
    }
    let len = aio_ops_proto::frame_len(header).map_err(|e| match e {
        aio_ops_proto::FrameError::TooLarge(n) => FrameError::TooLarge(n),
    })?;
    let mut body = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut body).await?;
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|e| FrameError::Malformed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Userinfo built at run time, so no credential-shaped literal is
    /// committed.
    fn userinfo() -> String {
        let mut r = [0u8; 2];
        getrandom::fill(&mut r).unwrap();
        format!("u{}:p{}", r[0], r[1])
    }

    #[test]
    fn endpoint_display_cuts_userinfo_and_query() {
        let ui = userinfo();
        assert_eq!(
            display_endpoint(&format!("https://{ui}@s3.example.com:9000/p/q?x=1#f")),
            "https://s3.example.com:9000/p/q"
        );
        assert_eq!(
            display_endpoint("https://dav.example.com"),
            "https://dav.example.com"
        );
        assert_eq!(display_endpoint(&format!("{ui}@host/x?y")), "host/x");
    }

    #[test]
    fn endpoint_checks() {
        assert!(check_endpoint("https://s3.example.com:9000/b").is_ok());
        assert!(check_endpoint("http://203.0.113.5").is_ok());
        assert!(check_endpoint("ftp://s3.example.com").is_err());
        assert!(check_endpoint("https://").is_err());
        assert!(check_endpoint("https://s3.example.com/?a=1").is_err());
        assert!(check_endpoint(&format!("https://{}@s3.example.com", userinfo())).is_err());
    }

    #[test]
    fn oversized_message_is_refused() {
        let big = "a".repeat(MAX_FRAME + 1);
        assert!(matches!(encode(&big), Err(FrameError::TooLarge(_))));
    }

    #[tokio::test]
    async fn frame_roundtrip_and_eof() {
        let (mut a, mut b) = tokio::io::duplex(64);
        write_frame(&mut a, &WorkerMsg::Done).await.unwrap();
        drop(a);
        let got: Option<WorkerMsg> = read_frame(&mut b).await.unwrap();
        assert_eq!(got, Some(WorkerMsg::Done));
        let end: Option<WorkerMsg> = read_frame(&mut b).await.unwrap();
        assert_eq!(end, None);
    }
}
