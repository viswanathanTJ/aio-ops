//! opendal operators for the four M4a destinations, and the `rustic_core`
//! backend over them.
//!
//! `OpendalBackend` is ported from `rustic_backend` 0.8.0 `src/opendal.rs`
//! (Copyright the rustic-rs contributors, licensed Apache-2.0 OR MIT; used
//! here under Apache-2.0, see NOTICE). Changes from upstream: no option-map
//! parsing, throttle, read source or service registry (one typed builder per
//! service); listing propagates lister errors and oversize lengths instead of
//! dropping them; ranges are computed in u64; errors carry a redacted
//! `EngineError`; the HTTP client has timeouts; fs writes are atomic; SFTP
//! has a concurrency cap.

use std::{
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    sync::{Arc, Condvar, Mutex, OnceLock},
    time::{Duration, SystemTime},
};

use bytes::Bytes;
use opendal::{
    HttpTransporter, OperationContext, Operator, blocking,
    layers::RetryLayer,
    options::{ListOptions, ReadOptions},
    services,
};
use opendal_http_transport_reqwest::ReqwestTransport;
use rustic_core::{
    ALL_FILE_TYPES, BytesList, ErrorKind, FileType, Id, ReadBackend, RusticError, RusticResult,
    WriteBackend,
};

use crate::{
    config::{self, DestinationConfig},
    error::EngineError,
    ssh,
};

/// The fs temp dir inside the repo root: same filesystem, so the final
/// rename is atomic (R-FSATOMIC).
pub(crate) const FS_TMP_DIR: &str = ".tmp";

/// fs temp files older than this are left over from a crash and removed.
const FS_TMP_MAX_AGE: Duration = Duration::from_secs(24 * 3600);

/// In-flight operations allowed per SFTP backend (sshd `MaxStartups`
/// defaults to 10; opendal's pool would open up to 64 connections).
pub(crate) const SFTP_MAX_CONCURRENT: usize = 4;

/// HTTP client and retry settings (R-HTTP).
#[derive(Clone, Copy, Debug)]
pub(crate) struct HttpOptions {
    pub(crate) connect_timeout: Duration,
    /// Whole-request limit; sized for 128 MiB packs on a slow uplink, as
    /// upstream rustic_backend's 10 minutes.
    pub(crate) timeout: Duration,
    /// Retries of temporary errors on remote services (0: no retry layer).
    pub(crate) retries: usize,
}

impl HttpOptions {
    pub(crate) const DEFAULT: Self = Self {
        connect_timeout: Duration::from_secs(30),
        timeout: Duration::from_secs(600),
        retries: 5,
    };
}

/// Builds the opendal operator for one destination. For SFTP the process
/// must have been started with [`crate::ssh_env`]'s variables; the job's ssh
/// dir is written under `cache_dir/ssh/`. Every call also sweeps ssh dirs
/// left by dead jobs.
///
/// # Errors
/// `EngineError::Io` for an invalid configuration, a missing ssh
/// environment, or a local directory that cannot be created.
pub fn operator(cfg: &DestinationConfig, cache_dir: &Path) -> Result<Operator, EngineError> {
    operator_with(cfg, cache_dir, &HttpOptions::DEFAULT)
}

pub(crate) fn operator_with(
    cfg: &DestinationConfig,
    cache_dir: &Path,
    opts: &HttpOptions,
) -> Result<Operator, EngineError> {
    ssh::sweep_stale(cache_dir);
    let op = match cfg {
        DestinationConfig::Local { path } => {
            let (root, tmp) = local_root(path)?;
            Operator::new(services::Fs::default().root(&root).atomic_write_dir(&tmp))?
        }
        DestinationConfig::S3 {
            endpoint,
            region,
            bucket,
            prefix,
            access_key,
            secret_key,
        } => {
            config::check_endpoint(endpoint)?;
            for (what, v) in [("region", region), ("bucket", bucket), ("prefix", prefix)] {
                config::check_text(what, v)?;
            }
            if bucket.is_empty() {
                return Err(EngineError::Io(
                    "invalid destination: the bucket is empty".into(),
                ));
            }
            let op = Operator::new(
                services::S3::default()
                    .endpoint(endpoint.as_str().trim_end_matches('/'))
                    .region(region)
                    .bucket(bucket)
                    .root(&format!("/{}", prefix.trim_matches('/')))
                    .access_key_id(access_key.expose())
                    .secret_access_key(secret_key.expose())
                    .disable_config_load(),
            )?;
            op.with_context(OperationContext::new().with_http_transport(http_transport(opts)?))
        }
        DestinationConfig::Sftp {
            host,
            port,
            user,
            root,
            private_key,
            host_key,
        } => {
            config::check_host(host)?;
            config::check_user(user)?;
            config::check_text("root", root)?;
            let prep = ssh::prepare(cache_dir, host, *port, private_key, host_key)?;
            let key = prep
                .key
                .to_str()
                .ok_or_else(|| EngineError::Io("the ssh key path is not UTF-8".into()))?;
            Operator::new(
                services::Sftp::default()
                    .endpoint(&prep.endpoint)
                    .user(user)
                    .key(key)
                    .root(root)
                    .known_hosts_strategy("strict"),
            )?
        }
        DestinationConfig::WebDav {
            endpoint,
            root,
            user,
            password,
        } => {
            config::check_endpoint(endpoint)?;
            config::check_text("root", root)?;
            config::check_text("user", user)?;
            let op = Operator::new(
                services::Webdav::default()
                    .endpoint(endpoint.as_str().trim_end_matches('/'))
                    .username(user)
                    .password(password.expose())
                    .root(root),
            )?;
            op.with_context(OperationContext::new().with_http_transport(http_transport(opts)?))
        }
    };
    // Local fs errors (ENOSPC, EIO, EFBIG) are not transient: no retry.
    let remote = !matches!(cfg, DestinationConfig::Local { .. });
    Ok(if remote && opts.retries > 0 {
        op.layer(RetryLayer::new().with_max_times(opts.retries).with_jitter())
    } else {
        op
    })
}

/// Creates the repo dir (0700, parents too) and its temp dir; sweeps temp
/// files a crash left behind.
fn local_root(path: &Path) -> Result<(String, String), EngineError> {
    if !path.is_absolute() {
        return Err(EngineError::Io(
            "invalid destination: the local path must be absolute".into(),
        ));
    }
    let root = path.to_str().ok_or_else(|| {
        EngineError::Io("invalid destination: the local path is not UTF-8".into())
    })?;
    config::check_text("path", root)?;
    let io = |what: &str, e: std::io::Error| EngineError::io(format!("{what}: {e}"));
    if !path.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|e| io("creating the repo dir failed", e))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| io("setting the repo dir mode failed", e))?;
    } else if !path.is_dir() {
        return Err(EngineError::Io(
            "the local repo path is not a directory".into(),
        ));
    }
    let tmp = path.join(FS_TMP_DIR);
    match std::fs::DirBuilder::new().mode(0o700).create(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => sweep_tmp(&tmp),
        Err(e) => return Err(io("creating the repo temp dir failed", e)),
    }
    let tmp = tmp
        .to_str()
        .ok_or_else(|| EngineError::Io("the temp path is not UTF-8".into()))?
        .to_string();
    Ok((root.to_string(), tmp))
}

/// Best effort: removes temp files older than a day (a crash or a killed
/// worker leaves partial writes there, never under a final name).
fn sweep_tmp(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let Ok(meta) = e.metadata() else { continue };
        if meta.is_dir() {
            sweep_tmp(&e.path());
            let _ = std::fs::remove_dir(e.path());
        } else if meta
            .modified()
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .is_some_and(|age| age > FS_TMP_MAX_AGE)
        {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// One multi-thread runtime for every blocking operator. Callers must not
/// be inside an async context (blocking calls `block_on`): the worker calls
/// the engine from a plain thread or `spawn_blocking`.
fn runtime() -> Result<&'static tokio::runtime::Runtime, EngineError> {
    static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("aio-ops-opendal")
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| EngineError::Io(format!("starting the I/O runtime failed: {e}")))
}

/// The workspace reqwest (rustls, no built-in provider) with ring installed
/// as the process provider first, and with timeouts (R-HTTP). Redirects are
/// never followed: netguard checked only the configured host, so a 3xx to
/// another address (link-local metadata, a private service) would bypass
/// it. A 3xx comes back as an error response, redacted like any other.
fn http_transport(opts: &HttpOptions) -> Result<HttpTransporter, EngineError> {
    // Err means a provider is installed already; only ring is linked.
    // rustls 0.23.48 deprecates the ring default provider (no post-quantum
    // key exchange); see ADR 0010.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::Client::builder()
        .connect_timeout(opts.connect_timeout)
        .timeout(opts.timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| EngineError::io(format!("building the HTTP client failed: {e}")))?;
    Ok(HttpTransporter::new(ReqwestTransport::new(client)))
}

/// A counting semaphore shared by clones of one backend.
#[derive(Debug)]
pub(crate) struct Limit {
    max: usize,
    used: Mutex<usize>,
    freed: Condvar,
}

pub(crate) struct Permit<'a>(&'a Limit);

impl Limit {
    pub(crate) fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            used: Mutex::new(0),
            freed: Condvar::new(),
        }
    }

    pub(crate) fn acquire(&self) -> Permit<'_> {
        let mut used = self
            .used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *used >= self.max {
            used = self
                .freed
                .wait(used)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *used += 1;
        Permit(self)
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut used = self
            .0
            .used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *used -= 1;
        self.0.freed.notify_one();
    }
}

/// The concurrency cap for an opendal scheme.
pub(crate) fn limit_for(scheme: &str) -> Option<usize> {
    (scheme == "sftp").then_some(SFTP_MAX_CONCURRENT)
}

/// Wraps an operator (from [`operator`], or any other opendal service in
/// tests) as a `rustic_core` backend.
///
/// # Errors
/// If the I/O runtime or the blocking operator cannot be created.
pub fn backend(op: Operator) -> Result<Arc<dyn WriteBackend>, EngineError> {
    Ok(Arc::new(opendal_backend(op)?))
}

fn opendal_backend(op: Operator) -> Result<OpendalBackend, EngineError> {
    let limit = limit_for(op.info().scheme()).map(|n| Arc::new(Limit::new(n)));
    let _guard = runtime()?.enter();
    let operator = blocking::Operator::new(op)?;
    Ok(OpendalBackend { operator, limit })
}

/// [`backend`] plus access to the repo's `locks/` dir (rustic_core has no
/// lock file type), sharing the same blocking operator and SFTP cap. The
/// engine's only storage access besides the rustic_core backend.
///
/// # Errors
/// As [`backend`].
pub(crate) fn backend_with_locks(
    op: Operator,
) -> Result<(Arc<dyn WriteBackend>, LockDir), EngineError> {
    let be = opendal_backend(op)?;
    let locks = LockDir {
        operator: be.operator.clone(),
        limit: be.limit.clone(),
    };
    Ok((Arc::new(be), locks))
}

/// The repo's `locks/` directory.
#[derive(Clone, Debug)]
pub(crate) struct LockDir {
    operator: blocking::Operator,
    limit: Option<Arc<Limit>>,
}

/// A lock file name and its backend modification time, if known.
pub(crate) type LockEntry = (String, Option<SystemTime>);

impl LockDir {
    fn permit(&self) -> Option<Permit<'_>> {
        self.limit.as_deref().map(Limit::acquire)
    }

    /// Lock names (64 hex) with their modification times. A missing dir is
    /// empty.
    pub(crate) fn list(&self) -> Result<Vec<LockEntry>, EngineError> {
        let _permit = self.permit();
        let lister = match self
            .operator
            .lister_options("locks/", ListOptions::default())
        {
            Ok(l) => l,
            Err(err) if err.kind() == opendal::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(EngineError::from_opendal(&err)),
        };
        let mut out = Vec::new();
        for entry in lister {
            let entry = entry.map_err(|e| EngineError::from_opendal(&e))?;
            let name = entry.name().to_string();
            if !entry.metadata().is_file()
                || name.len() != 64
                || !name.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            let mut mtime = entry.metadata().last_modified().map(SystemTime::from);
            if mtime.is_none() {
                // Listings of some services carry no times; stat has them.
                mtime = self
                    .operator
                    .stat(&format!("locks/{name}"))
                    .ok()
                    .and_then(|m| m.last_modified())
                    .map(SystemTime::from);
            }
            out.push((name, mtime));
        }
        Ok(out)
    }

    pub(crate) fn read(&self, name: &str) -> Result<Vec<u8>, EngineError> {
        let _permit = self.permit();
        Ok(self.operator.read(&format!("locks/{name}"))?.to_vec())
    }

    pub(crate) fn write(&self, name: &str, data: Vec<u8>) -> Result<(), EngineError> {
        let _permit = self.permit();
        self.operator.write(&format!("locks/{name}"), data)?;
        Ok(())
    }

    /// Deleting a missing lock is not an error.
    pub(crate) fn delete(&self, name: &str) -> Result<(), EngineError> {
        let _permit = self.permit();
        match self.operator.delete(&format!("locks/{name}")) {
            Err(err) if err.kind() != opendal::ErrorKind::NotFound => Err(err.into()),
            _ => Ok(()),
        }
    }
}

fn be_err(msg: &'static str, err: &opendal::Error) -> Box<RusticError> {
    RusticError::with_source(ErrorKind::Backend, msg, EngineError::from_opendal(err))
}

/// A `rustic_core` backend over a blocking opendal operator.
#[derive(Clone, Debug)]
pub(crate) struct OpendalBackend {
    operator: blocking::Operator,
    limit: Option<Arc<Limit>>,
}

impl OpendalBackend {
    fn permit(&self) -> Option<Permit<'_>> {
        self.limit.as_deref().map(Limit::acquire)
    }

    fn path(tpe: FileType, id: &Id) -> String {
        let hex = id.to_hex();
        match tpe {
            FileType::Config => "config".to_string(),
            FileType::Pack => format!("data/{}/{}", &hex[0..2], &*hex),
            _ => format!("{}/{}", tpe.dirname(), &*hex),
        }
    }
}

impl ReadBackend for OpendalBackend {
    fn location(&self) -> String {
        let info = self.operator.info();
        format!("opendal:{}:{}", info.scheme(), info.name())
    }

    fn list_with_size(&self, tpe: FileType) -> RusticResult<Vec<(Id, u32)>> {
        let _permit = self.permit();
        if tpe == FileType::Config {
            return match self.operator.stat("config") {
                Ok(meta) => Ok(vec![(
                    Id::default(),
                    u32::try_from(meta.content_length()).unwrap_or_default(),
                )]),
                Err(err) if err.kind() == opendal::ErrorKind::NotFound => Ok(Vec::new()),
                Err(err) => Err(be_err("Reading the config metadata failed.", &err)),
            };
        }
        let opts = ListOptions {
            recursive: true,
            ..Default::default()
        };
        let lister = match self
            .operator
            .lister_options(&format!("{}/", tpe.dirname()), opts)
        {
            Ok(l) => l,
            Err(err) if err.kind() == opendal::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(be_err("Listing failed.", &err)),
        };
        let mut out = Vec::new();
        for entry in lister {
            let entry = entry.map_err(|err| be_err("Listing failed.", &err))?;
            let meta = entry.metadata();
            if !meta.is_file() {
                continue;
            }
            let Some(id) = Id::parse_some(entry.name(), tpe) else {
                continue;
            };
            let len = u32::try_from(meta.content_length()).map_err(|err| {
                RusticError::with_source(
                    ErrorKind::Backend,
                    "File too large for the repo format.",
                    err,
                )
            })?;
            out.push((id, len));
        }
        Ok(out)
    }

    fn read_full(&self, tpe: FileType, id: &Id) -> RusticResult<Bytes> {
        let _permit = self.permit();
        Ok(self
            .operator
            .read(&Self::path(tpe, id))
            .map_err(|err| be_err("Reading a file failed.", &err))?
            .to_bytes())
    }

    fn read_partial(
        &self,
        tpe: FileType,
        id: &Id,
        _cacheable: bool,
        offset: u32,
        length: u32,
    ) -> RusticResult<Bytes> {
        let _permit = self.permit();
        let range = u64::from(offset)..u64::from(offset) + u64::from(length);
        let opts = ReadOptions {
            range: range.into(),
            ..Default::default()
        };
        Ok(self
            .operator
            .read_options(&Self::path(tpe, id), opts)
            .map_err(|err| be_err("Partially reading a file failed.", &err))?
            .to_bytes())
    }

    fn warmup_path(&self, tpe: FileType, id: &Id) -> String {
        let info = self.operator.info();
        let root = info.root();
        let root = root.trim_matches('/');
        let rel = Self::path(tpe, id);
        if root.is_empty() {
            rel
        } else {
            format!("{root}/{rel}")
        }
    }
}

impl WriteBackend for OpendalBackend {
    fn create(&self) -> RusticResult<()> {
        let _permit = self.permit();
        for tpe in ALL_FILE_TYPES {
            self.operator
                .create_dir(&format!("{}/", tpe.dirname()))
                .map_err(|err| be_err("Creating a repo directory failed.", &err))?;
        }
        for i in 0u8..=255 {
            self.operator
                .create_dir(&format!("data/{i:02x}/"))
                .map_err(|err| be_err("Creating a data directory failed.", &err))?;
        }
        Ok(())
    }

    fn write_bytes(
        &self,
        tpe: FileType,
        id: &Id,
        _cacheable: bool,
        content: BytesList,
    ) -> RusticResult<()> {
        let _permit = self.permit();
        self.operator
            .write(&Self::path(tpe, id), content.into_vec())
            .map_err(|err| be_err("Writing a file failed.", &err))?;
        Ok(())
    }

    fn remove(&self, tpe: FileType, id: &Id, _cacheable: bool) -> RusticResult<()> {
        let _permit = self.permit();
        self.operator
            .delete(&Self::path(tpe, id))
            .map_err(|err| be_err("Deleting a file failed.", &err))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::TcpListener,
        sync::atomic::{AtomicUsize, Ordering},
        time::Instant,
    };

    use aio_ops_proto::secret::SecretString;

    use super::*;

    #[test]
    fn default_http_timeouts() {
        let d = HttpOptions::DEFAULT;
        assert_eq!(d.connect_timeout, Duration::from_secs(30));
        assert_eq!(d.timeout, Duration::from_secs(600));
        assert!(d.retries > 0);
    }

    /// R-HTTP: a server that accepts and never answers ends in an error
    /// within the configured timeout instead of hanging.
    #[test]
    fn silent_server_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for c in listener.incoming() {
                held.push(c);
            }
        });
        let tmp = tempfile::tempdir().unwrap();
        let opts = HttpOptions {
            connect_timeout: Duration::from_secs(1),
            timeout: Duration::from_millis(1500),
            retries: 0,
        };
        for cfg in [
            DestinationConfig::WebDav {
                endpoint: format!("http://127.0.0.1:{port}/").parse().unwrap(),
                root: "/r".into(),
                user: "u".into(),
                password: SecretString::from("p".repeat(3)),
            },
            DestinationConfig::S3 {
                endpoint: format!("http://127.0.0.1:{port}").parse().unwrap(),
                region: "us-east-1".into(),
                bucket: "b".into(),
                prefix: String::new(),
                access_key: SecretString::from("a".repeat(3)),
                secret_key: SecretString::from("s".repeat(3)),
            },
        ] {
            let be = backend(operator_with(&cfg, tmp.path(), &opts).unwrap()).unwrap();
            let t0 = Instant::now();
            let err = be.list_with_size(FileType::Snapshot).unwrap_err();
            let took = t0.elapsed();
            let err = EngineError::from_rustic(&err);
            assert!(matches!(err, EngineError::Io(_)), "{err:?}");
            assert!(
                took >= Duration::from_millis(1400) && took < Duration::from_secs(10),
                "took {took:?}"
            );
        }
    }

    /// Serves every connection with `response` after reading the request
    /// head, counting connections.
    fn serve(listener: TcpListener, response: String, hits: Arc<AtomicUsize>) {
        use std::io::{Read as _, Write as _};
        std::thread::spawn(move || {
            for c in listener.incoming() {
                let Ok(mut c) = c else { continue };
                hits.fetch_add(1, Ordering::SeqCst);
                let mut buf = Vec::new();
                let mut b = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match c.read(&mut b) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&b[..n]),
                    }
                }
                let _ = c.write_all(response.as_bytes());
            }
        });
    }

    /// I4: a destination that answers with a redirect (here to a second
    /// local server standing in for 169.254.169.254) is not followed: the
    /// call fails and the redirect target sees no request. The error text
    /// is redacted like any other (no query string of the `Location`).
    #[test]
    fn redirects_are_not_followed() {
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_port = target.local_addr().unwrap().port();
        let target_hits = Arc::new(AtomicUsize::new(0));
        serve(
            target,
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
            target_hits.clone(),
        );
        let marker = format!("redirect-body-{}", "m".repeat(8));
        let sig = format!("X-Amz-Signature={}", "f".repeat(16));
        let redirect = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = redirect.local_addr().unwrap().port();
        serve(
            redirect,
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{target_port}/latest/meta-data/?{sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{marker}",
                marker.len()
            ),
            Arc::new(AtomicUsize::new(0)),
        );
        let tmp = tempfile::tempdir().unwrap();
        let opts = HttpOptions {
            connect_timeout: Duration::from_secs(2),
            timeout: Duration::from_secs(5),
            retries: 0,
        };
        for cfg in [
            DestinationConfig::WebDav {
                endpoint: format!("http://127.0.0.1:{port}/").parse().unwrap(),
                root: "/r".into(),
                user: "u".into(),
                password: SecretString::from("p".repeat(3)),
            },
            DestinationConfig::S3 {
                endpoint: format!("http://127.0.0.1:{port}").parse().unwrap(),
                region: "us-east-1".into(),
                bucket: "b".into(),
                prefix: String::new(),
                access_key: SecretString::from("a".repeat(3)),
                secret_key: SecretString::from("s".repeat(3)),
            },
        ] {
            let be = backend(operator_with(&cfg, tmp.path(), &opts).unwrap()).unwrap();
            let r = be.list_with_size(FileType::Snapshot);
            assert_eq!(
                target_hits.load(Ordering::SeqCst),
                0,
                "the redirect was followed"
            );
            let text = EngineError::from_rustic(&r.unwrap_err()).to_string();
            assert!(!text.contains(&sig), "redirect query in {text}");
        }
    }

    #[test]
    fn sftp_gets_the_cap_others_do_not() {
        assert_eq!(limit_for("sftp"), Some(SFTP_MAX_CONCURRENT));
        const { assert!(SFTP_MAX_CONCURRENT <= 4) };
        assert_eq!(limit_for("s3"), None);
        assert_eq!(limit_for("fs"), None);
    }

    /// The cap holds: never more than `max` permits at once.
    #[test]
    fn limit_bounds_in_flight() {
        let limit = Arc::new(Limit::new(SFTP_MAX_CONCURRENT));
        let (now, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        std::thread::scope(|s| {
            for _ in 0..24 {
                let (limit, now, peak) = (limit.clone(), now.clone(), peak.clone());
                s.spawn(move || {
                    let _p = limit.acquire();
                    let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(n, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(15));
                    now.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        assert_eq!(peak.load(Ordering::SeqCst), SFTP_MAX_CONCURRENT);
    }
}
