//! Go/no-go spike tests for the restic-format engine (M4a task 1).
//!
//! The small fixture is generated in-process. `scripts/m4-spike.sh` runs the
//! big 1 GB / 200 k-file fixture and the restic interop through these
//! environment variables:
//!
//! - `M4_SPIKE_SCRATCH`: base directory for repos, restores and the cache
//!   (default: the system temp dir).
//! - `M4_SPIKE_FIXTURE`: an existing source tree to back up instead of the
//!   small generated one.
//! - `M4_SPIKE_PASSWORD_FILE`: repo password, read from a file (default: a
//!   random password built at run time).
//! - `M4_SPIKE_KEEP_FS_REPO`: keep the `roundtrip_fs` repo at this path for
//!   `restic` to read.
//! - `M4_SPIKE_S3=http://127.0.0.1:9000`, `M4_SPIKE_S3_BUCKET`,
//!   `M4_SPIKE_S3_ROOT`, `M4_SPIKE_S3_CREDS_FILE` (two lines: access key id,
//!   secret): enables `roundtrip_s3`.
//! - `M4_SPIKE_RESTIC_REPO` + `M4_SPIKE_RESTIC_SOURCE`: a repo written by
//!   upstream `restic` from that source tree; enables `read_restic_repo`.
//! - `M4_SPIKE_SFTP=host:port`, `M4_SPIKE_SFTP_KEY` (private key file),
//!   `M4_SPIKE_SFTP_HOST_KEY` (file holding `<keytype> <base64>`): enables
//!   `roundtrip_sftp`, which re-runs itself in a child with the ssh
//!   environment from `ssh_env`.
//! - `M4_SPIKE_WEBDAV=http://host:port`, `M4_SPIKE_WEBDAV_PASS_FILE`:
//!   enables `roundtrip_webdav`.
//!
//! Since Task 2 the engine calls below are a thin test-local wrapper over
//! `rustic_core` and the crate's `operator`/`backend`; Task 3's
//! `RepoEngine` is the shipped API.

use std::{
    ffi::OsStr,
    fs::{self, File},
    io::{Read, Write},
    iter::{Once, once},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
};

use aio_ops_backup_engine::{
    DestinationConfig, backend, operator, restore::restore_streaming, ssh_cleanup, ssh_env,
};
use aio_ops_proto::secret::SecretString;
use rustic_core::{
    BackupOptions, BytesList, CheckOptions, ConfigOptions, Credentials, ErrorKind, FileType, Id,
    KeepOptions, KeyOptions, LocalDestination, LsOptions, NoProgressBars, OpenStatus, PathList,
    ReadBackend, ReadSource, ReadSourceEntry, Repository, RepositoryBackends, RepositoryOptions,
    RestoreOptions, RusticError, RusticResult, SnapshotOptions, WriteBackend, jiff,
    repofile::{KeyId, Metadata, Node, NodeType, SnapshotFile, SnapshotId},
};

type Repo = Repository<OpenStatus>;

/// The spike's engine calls, over one backend (test-only wrapper).
struct Engine {
    backends: RepositoryBackends,
    opts: RepositoryOptions,
}

impl Engine {
    fn new(dest: &DestinationConfig, cache_dir: PathBuf) -> RusticResult<Self> {
        let op = operator(dest, &cache_dir)
            .map_err(|e| RusticError::with_source(ErrorKind::Backend, "operator", e))?;
        let be =
            backend(op).map_err(|e| RusticError::with_source(ErrorKind::Backend, "backend", e))?;
        Ok(Self::from_backend(be, cache_dir))
    }

    fn from_backend(be: Arc<dyn WriteBackend>, cache_dir: PathBuf) -> Self {
        Self {
            backends: RepositoryBackends::new(be, None),
            opts: RepositoryOptions::default().cache_dir(cache_dir),
        }
    }

    fn repo(&self) -> RusticResult<Repository<()>> {
        Repository::new_with_progress(&self.opts, &self.backends, NoProgressBars)
    }

    fn init(&self, password: &str) -> RusticResult<Repo> {
        self.repo()?.init(
            &Credentials::password(password),
            &KeyOptions::default().hostname(Some("aio-ops".to_string())),
            &ConfigOptions::default(),
        )
    }

    fn open(&self, password: &str) -> RusticResult<Repo> {
        self.repo()?.open(&Credentials::password(password))
    }

    fn snapshot(tag: &str) -> RusticResult<SnapshotFile> {
        let mut o = SnapshotOptions::default().add_tags(tag)?;
        o.host = Some("aio-ops".to_string());
        o.to_snapshot()
    }

    fn backup_path(
        &self,
        repo: Repo,
        src: &Path,
        tag: &str,
        skip_if_unchanged: bool,
    ) -> RusticResult<SnapshotFile> {
        let paths = PathList::from_string(src.to_str().unwrap())?
            .sanitize()
            .map_err(|e| RusticError::with_source(ErrorKind::InvalidInput, "path", e))?;
        let mut opts = BackupOptions::default();
        opts.parent_opts.skip_if_unchanged = skip_if_unchanged;
        repo.to_indexed_ids()?
            .backup(&opts, &paths, Self::snapshot(tag)?)
    }

    fn backup_file(
        &self,
        repo: Repo,
        file: File,
        as_path: &Path,
        tag: &str,
    ) -> RusticResult<SnapshotFile> {
        let src = FileSource::new(file, as_path)?;
        repo.to_indexed_ids()?.archive(
            &BackupOptions::default(),
            &src,
            Self::snapshot(tag)?,
            &[as_path.to_path_buf()],
        )
    }

    fn is_saved(&self, snap: &SnapshotFile) -> bool {
        snap.id != SnapshotId::default()
    }

    fn snapshots(&self, repo: &Repo) -> RusticResult<Vec<SnapshotFile>> {
        repo.get_all_snapshots()
    }

    fn save_snapshots(&self, repo: &Repo, snaps: Vec<SnapshotFile>) -> RusticResult<()> {
        repo.save_snapshots(snaps)
    }

    fn delete_snapshots(&self, repo: &Repo, ids: &[SnapshotId]) -> RusticResult<()> {
        repo.delete_snapshots(ids)
    }

    fn forget(&self, repo: &Repo, keep: &KeepOptions, now: &jiff::Zoned) -> RusticResult<usize> {
        let ids: Vec<_> = keep
            .apply(repo.get_all_snapshots()?, now)?
            .into_iter()
            .filter(|s| !s.keep)
            .map(|s| s.snapshot.id)
            .collect();
        repo.delete_snapshots(&ids)?;
        Ok(ids.len())
    }

    fn check(&self, repo: &Repo) -> RusticResult<()> {
        repo.check(CheckOptions::default())?.is_ok()
    }

    fn current_key(&self, repo: &Repo) -> Option<KeyId> {
        *repo.key_id()
    }

    fn keys(&self, repo: &Repo) -> RusticResult<Vec<KeyId>> {
        Ok(repo.list::<KeyId>()?.collect())
    }

    fn add_key(&self, repo: &Repo, password: &str) -> RusticResult<KeyId> {
        repo.add_key(
            password,
            &KeyOptions::default().hostname(Some("aio-ops".to_string())),
        )
    }

    fn remove_key(&self, repo: &Repo, id: &KeyId) -> RusticResult<()> {
        repo.delete_key(id)
    }

    fn restore_streaming(
        &self,
        repo: Repo,
        snap: &SnapshotFile,
        dest: &Path,
        workers: usize,
    ) -> RusticResult<()> {
        restore_streaming(repo, snap, dest, workers)
            .map(|_| ())
            .map_err(|e| RusticError::with_source(ErrorKind::Backend, "restore", e))
    }

    /// rustic_core's own restore: only to prove it panics on backend
    /// errors (ruling R-RESTORE: the engine never calls it).
    fn restore_snapshot(&self, repo: Repo, snap: &SnapshotFile, dest: &Path) -> RusticResult<()> {
        let repo = repo.to_indexed()?;
        let node = repo.node_from_snapshot_and_path(snap, "")?;
        let ls = repo.ls(&node, &LsOptions::default())?;
        let dest = format!("{}/", dest.display());
        let dest = LocalDestination::new(&dest, true, !node.is_dir())?;
        let opts = RestoreOptions::default();
        let plan = repo.prepare_restore(&opts, ls.clone(), &dest, false)?;
        repo.restore(plan, &opts, ls, &dest)
    }
}

/// One already-open file backed up under a chosen snapshot path.
#[derive(Debug)]
struct FileSource {
    file: File,
    path: PathBuf,
    meta: Metadata,
}

impl FileSource {
    fn new(file: File, path: &Path) -> RusticResult<Self> {
        let m = file
            .metadata()
            .map_err(|e| RusticError::with_source(ErrorKind::InputOutput, "metadata", e))?;
        let meta = Metadata {
            mode: Some(0o600),
            mtime: m
                .modified()
                .ok()
                .and_then(|t| jiff::Timestamp::try_from(t).ok()),
            size: m.len(),
            ..Default::default()
        };
        Ok(Self {
            file,
            path: path.to_path_buf(),
            meta,
        })
    }
}

impl ReadSource for FileSource {
    type Open = File;
    type Iter = Once<RusticResult<ReadSourceEntry<File>>>;

    fn size(&self) -> RusticResult<Option<u64>> {
        Ok(Some(self.meta.size))
    }

    fn entries(&self) -> Self::Iter {
        let name = self.path.file_name().unwrap_or(OsStr::new("file"));
        once(
            self.file
                .try_clone()
                .map(|f| ReadSourceEntry {
                    path: self.path.clone(),
                    node: Node::new_node(name, NodeType::File, self.meta.clone()),
                    open: Some(f),
                })
                .map_err(|e| RusticError::with_source(ErrorKind::InputOutput, "dup", e)),
        )
    }
}

/// The path of `src` inside a restored snapshot root.
fn snapshot_rel_path(src: &Path) -> PathBuf {
    src.strip_prefix("/").unwrap_or(src).to_path_buf()
}

fn local(root: PathBuf) -> DestinationConfig {
    DestinationConfig::Local { path: root }
}

fn scratch() -> PathBuf {
    std::env::var_os("M4_SPIKE_SCRATCH").map_or_else(std::env::temp_dir, PathBuf::from)
}

fn tempdir() -> tempfile::TempDir {
    let base = scratch();
    fs::create_dir_all(&base).expect("scratch dir");
    tempfile::Builder::new()
        .prefix("aio-m4a-spike-")
        .tempdir_in(base)
        .expect("tempdir")
}

/// A random password built at run time, never a literal.
fn password() -> String {
    if let Some(p) = std::env::var_os("M4_SPIKE_PASSWORD_FILE") {
        return fs::read_to_string(p)
            .expect("password file")
            .trim_end()
            .to_string();
    }
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).unwrap();
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

/// Deterministic pseudo-random bytes (xorshift64*), so dedup cannot hide work.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        out.extend_from_slice(&x.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Small fixture: 3 levels of dirs, 240 files from 0 B to 300 KiB.
fn small_fixture(root: &Path) {
    for i in 0..240u64 {
        let dir = root.join(format!("d{}", i % 4)).join(format!("e{}", i % 7));
        fs::create_dir_all(&dir).unwrap();
        let len = ((i * 7919) % 300) as usize * 1024 + (i as usize % 13);
        fs::write(dir.join(format!("f{i}.bin")), noise(i + 1, len)).unwrap();
    }
    fs::create_dir_all(root.join("empty-dir")).unwrap();
}

fn source_tree(tmp: &Path) -> PathBuf {
    if let Some(p) = std::env::var_os("M4_SPIKE_FIXTURE") {
        return PathBuf::from(p);
    }
    let src = tmp.join("src");
    small_fixture(&src);
    src
}

/// Streams both trees and compares names, types and file bytes.
fn assert_same_tree(a: &Path, b: &Path) {
    let mut files = 0u64;
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let mut ea: Vec<_> = fs::read_dir(a.join(&rel))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        let mut eb: Vec<_> = fs::read_dir(b.join(&rel))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        ea.sort();
        eb.sort();
        assert_eq!(ea, eb, "entries differ in {}", rel.display());
        for name in ea {
            let r = rel.join(&name);
            let (pa, pb) = (a.join(&r), b.join(&r));
            let (ma, mb) = (
                fs::symlink_metadata(&pa).unwrap(),
                fs::symlink_metadata(&pb).unwrap(),
            );
            assert_eq!(
                ma.file_type(),
                mb.file_type(),
                "type differs: {}",
                r.display()
            );
            if ma.is_dir() {
                stack.push(r);
            } else {
                assert_eq!(ma.len(), mb.len(), "size differs: {}", r.display());
                assert_same_bytes(&pa, &pb);
                files += 1;
            }
        }
    }
    assert!(files > 0, "compared no files");
}

fn assert_same_bytes(a: &Path, b: &Path) {
    let (mut fa, mut fb) = (fs::File::open(a).unwrap(), fs::File::open(b).unwrap());
    let (mut ba, mut bb) = (vec![0u8; 1 << 16], vec![0u8; 1 << 16]);
    loop {
        let n = fa.read(&mut ba).unwrap();
        let mut got = 0;
        while got < n {
            let m = fb.read(&mut bb[got..n]).unwrap();
            assert!(m > 0, "{} is shorter", b.display());
            got += m;
        }
        assert_eq!(ba[..n], bb[..n], "bytes differ: {}", a.display());
        if n == 0 {
            return;
        }
    }
}

/// Peak RSS (VmHWM, kB) of this process since start or the last reset.
fn peak_rss_kb() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or(0)
}

/// Resets VmHWM so the next phase is measured on its own (Linux clear_refs 5).
fn reset_peak_rss() {
    let _ = fs::write("/proc/self/clear_refs", "5");
}

fn roundtrip(dest: &DestinationConfig, tmp: &Path) {
    roundtrip_with_cache(dest, tmp, &tmp.join("cache"));
}

fn roundtrip_with_cache(dest: &DestinationConfig, tmp: &Path, cache: &Path) {
    let src = source_tree(tmp);
    let pass = password();
    let engine = Engine::new(dest, cache.to_path_buf()).expect("backend");

    // M4_SPIKE_ONLY=backup|check|restore runs one worker operation per
    // process (the worker runs one per unit), for the G4 measurement.
    let only = std::env::var("M4_SPIKE_ONLY").unwrap_or_default();
    if only == "check" || only == "restore" {
        let repo = engine.open(&pass).expect("open");
        if only == "check" {
            engine.check(&repo).expect("check");
        } else {
            let snaps = engine.snapshots(&repo).expect("snapshots");
            let out = tmp.join("restore");
            engine
                .restore_streaming(repo, &snaps[0], &out, 4)
                .expect("restore");
            assert_same_tree(&src, &out.join(snapshot_rel_path(&src)));
        }
        eprintln!("phase {only}: peak RSS {} kB", peak_rss_kb());
        return;
    }
    reset_peak_rss();
    let repo = engine.init(&pass).expect("init");
    let snap = engine
        .backup_path(repo, &src, "plan:spike", false)
        .expect("backup");
    assert!(engine.is_saved(&snap), "first backup must save a snapshot");
    eprintln!("phase backup: peak RSS {} kB", peak_rss_kb());
    if only == "backup" {
        return;
    }
    reset_peak_rss();

    // A fresh open, as the worker would do on restore.
    let repo = engine.open(&pass).expect("open");
    let snaps = engine.snapshots(&repo).expect("snapshots");
    assert_eq!(snaps.len(), 1);
    engine.check(&repo).expect("check");
    eprintln!("phase open+check: peak RSS {} kB", peak_rss_kb());
    reset_peak_rss();
    let out = tmp.join("restore");
    if std::env::var("M4_SPIKE_RESTORE").as_deref() == Ok("rustic") {
        engine
            .restore_snapshot(repo, &snaps[0], &out)
            .expect("restore");
    } else {
        engine
            .restore_streaming(repo, &snaps[0], &out, 4)
            .expect("restore");
    }
    eprintln!("phase restore: peak RSS {} kB", peak_rss_kb());
    assert_same_tree(&src, &out.join(snapshot_rel_path(&src)));
}

#[test]
fn roundtrip_fs() {
    let tmp = tempdir();
    let repo_dir = std::env::var_os("M4_SPIKE_KEEP_FS_REPO")
        .map_or_else(|| tmp.path().join("repo"), PathBuf::from);
    roundtrip(&local(repo_dir), tmp.path());
}

#[test]
fn roundtrip_s3() {
    let Ok(endpoint) = std::env::var("M4_SPIKE_S3") else {
        eprintln!("roundtrip_s3: skipped (M4_SPIKE_S3 not set)");
        return;
    };
    let creds =
        fs::read_to_string(std::env::var("M4_SPIKE_S3_CREDS_FILE").expect("creds file")).unwrap();
    let mut lines = creds.lines();
    let s3 = DestinationConfig::S3 {
        endpoint: endpoint.parse().expect("endpoint URL"),
        bucket: std::env::var("M4_SPIKE_S3_BUCKET").expect("bucket"),
        region: "us-east-1".into(),
        prefix: std::env::var("M4_SPIKE_S3_ROOT").unwrap_or_else(|_| "spike".into()),
        access_key: SecretString::from(lines.next().expect("key id")),
        secret_key: SecretString::from(lines.next().expect("secret")),
    };
    let tmp = tempdir();
    roundtrip(&s3, tmp.path());
}

#[test]
fn roundtrip_sftp() {
    let Ok(target) = std::env::var("M4_SPIKE_SFTP") else {
        eprintln!("roundtrip_sftp: skipped (M4_SPIKE_SFTP not set)");
        return;
    };
    let Some(cache) = std::env::var_os("M4_SPIKE_SSH_CHILD") else {
        // SFTP needs PATH and XDG_STATE_HOME set when the process starts:
        // re-run this test in a child with them. The cache stays short (the
        // ssh control socket lives under it).
        let cache = tempfile::Builder::new().prefix("m4s-").tempdir().unwrap();
        let env = ssh_env(cache.path()).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "roundtrip_sftp",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .envs(env.vars)
            .env("M4_SPIKE_SSH_CHILD", cache.path())
            .status()
            .unwrap();
        assert!(status.success(), "roundtrip_sftp child failed");
        return;
    };
    let cache = PathBuf::from(cache);
    let (host, port) = target.rsplit_once(':').expect("host:port");
    let read = |var: &str| fs::read_to_string(std::env::var(var).expect(var)).unwrap();
    let sftp = DestinationConfig::Sftp {
        host: host.into(),
        port: port.parse().unwrap(),
        user: "spike".into(),
        root: format!("/upload/repo-{}", std::process::id()),
        private_key: SecretString::from(read("M4_SPIKE_SFTP_KEY")),
        host_key: read("M4_SPIKE_SFTP_HOST_KEY").trim().to_string(),
    };
    let tmp = tempdir();
    roundtrip_with_cache(&sftp, tmp.path(), &cache);
    ssh_cleanup(&cache).unwrap();
}

#[test]
fn roundtrip_webdav() {
    let Ok(endpoint) = std::env::var("M4_SPIKE_WEBDAV") else {
        eprintln!("roundtrip_webdav: skipped (M4_SPIKE_WEBDAV not set)");
        return;
    };
    let pass =
        fs::read_to_string(std::env::var("M4_SPIKE_WEBDAV_PASS_FILE").expect("pass file")).unwrap();
    let dav = DestinationConfig::WebDav {
        endpoint: endpoint.parse().expect("endpoint URL"),
        user: "spike".into(),
        password: SecretString::from(pass.trim_end()),
        root: format!("/repo-{}", std::process::id()),
    };
    let tmp = tempdir();
    roundtrip(&dav, tmp.path());
}

#[test]
fn unchanged_tree_not_saved() {
    let tmp = tempdir();
    let src = tmp.path().join("src");
    small_fixture(&src);
    let pass = password();
    let engine = Engine::new(&local(tmp.path().join("repo")), tmp.path().join("cache")).unwrap();
    let repo = engine.init(&pass).unwrap();

    let first = engine.backup_path(repo, &src, "plan:a", true).unwrap();
    assert!(engine.is_saved(&first));
    let repo = engine.open(&pass).unwrap();
    let second = engine.backup_path(repo, &src, "plan:a", true).unwrap();
    assert!(
        !engine.is_saved(&second),
        "unchanged tree must not be saved"
    );
    assert_eq!(second.tree, first.tree);
    assert_eq!(
        engine
            .snapshots(&engine.open(&pass).unwrap())
            .unwrap()
            .len(),
        1
    );

    // Negative control: a change is saved.
    fs::OpenOptions::new()
        .append(true)
        .open(src.join("d0/e0/f0.bin"))
        .unwrap()
        .write_all(b"x")
        .unwrap();
    let repo = engine.open(&pass).unwrap();
    let third = engine.backup_path(repo, &src, "plan:a", true).unwrap();
    assert!(engine.is_saved(&third));
    assert_ne!(third.tree, first.tree);
    assert_eq!(
        engine
            .snapshots(&engine.open(&pass).unwrap())
            .unwrap()
            .len(),
        2
    );
}

#[test]
fn forget_custom_policy() {
    let tmp = tempdir();
    let src = tmp.path().join("src");
    small_fixture(&src);
    let pass = password();
    let engine = Engine::new(&local(tmp.path().join("repo")), tmp.path().join("cache")).unwrap();
    let repo = engine.init(&pass).unwrap();
    let base = engine.backup_path(repo, &src, "plan:f", false).unwrap();

    // 91 daily snapshots at noon UTC from one fixed instant (the real-clock
    // `base` is removed), so the result never depends on when the test runs.
    // keep-within is measured from the newest snapshot, 2026-12-07 (a Monday).
    let day0: jiff::Zoned = "2026-12-07T12:00:00+00:00[UTC]".parse().unwrap();
    let synthetic: Vec<_> = (0..=90)
        .map(|d| {
            let mut s = base.clone();
            s.time = day0.saturating_sub(jiff::Span::new().days(d));
            s
        })
        .collect();
    let repo = engine.open(&pass).unwrap();
    engine.save_snapshots(&repo, synthetic).unwrap();
    engine.delete_snapshots(&repo, &[base.id]).unwrap();
    assert_eq!(engine.snapshots(&repo).unwrap().len(), 91);

    let keep = KeepOptions::default()
        .keep_last(2)
        .keep_daily(5)
        .keep_weekly(3)
        .keep_monthly(4)
        .keep_within(jiff::Span::new().days(9).hours(23));
    let removed = engine.forget(&repo, &keep, &day0).unwrap();
    let mut kept: Vec<String> = engine
        .snapshots(&repo)
        .unwrap()
        .iter()
        .map(|s| s.time.date().to_string())
        .collect();
    kept.sort();
    // within: Nov 28 .. Dec 7 (covers last 2, daily 5 and weekly 3:
    // Dec 7, Dec 6, Nov 29); monthly 4 adds Oct 31 and Sep 30.
    let mut expected: Vec<String> = ["2026-09-30", "2026-10-31"]
        .into_iter()
        .map(String::from)
        .chain((0..10).map(|d| {
            day0.saturating_sub(jiff::Span::new().days(d))
                .date()
                .to_string()
        }))
        .collect();
    expected.sort();
    assert_eq!(kept, expected);
    assert_eq!(removed, 91 - 12);
}

#[test]
fn key_add_then_remove_old() {
    let tmp = tempdir();
    let old = password();
    let new = format!("{}-rotated", password());
    let engine = Engine::new(&local(tmp.path().join("repo")), tmp.path().join("cache")).unwrap();
    let repo = engine.init(&old).unwrap();
    let old_id = engine.current_key(&repo).expect("key id");
    let new_id = engine.add_key(&repo, &new).unwrap();
    assert_ne!(old_id, new_id);
    assert!(
        engine.remove_key(&repo, &old_id).is_err(),
        "the key in use cannot be removed"
    );

    let repo = engine.open(&new).unwrap();
    assert_eq!(engine.current_key(&repo), Some(new_id));
    engine.remove_key(&repo, &old_id).unwrap();
    assert_eq!(engine.keys(&repo).unwrap(), vec![new_id]);
    assert!(
        engine.open(&old).is_err(),
        "the old password must stop working"
    );
}

#[test]
fn file_source_not_stdin() {
    let tmp = tempdir();
    let dump = tmp.path().join("spool.sql");
    let body: Vec<u8> = (0..20_000)
        .flat_map(|i| format!("INSERT INTO t VALUES ({i});\n").into_bytes())
        .collect();
    fs::write(&dump, &body).unwrap();
    let pass = password();
    let engine = Engine::new(&local(tmp.path().join("repo")), tmp.path().join("cache")).unwrap();
    let repo = engine.init(&pass).unwrap();

    // The worker hands over an open file, never stdin.
    let file = fs::File::open(&dump).unwrap();
    let snap = engine
        .backup_file(repo, file, Path::new("/db/app/app.sql"), "plan:db")
        .unwrap();
    assert!(engine.is_saved(&snap));
    assert_eq!(snap.paths.to_string(), "/db/app/app.sql");

    let repo = engine.open(&pass).unwrap();
    let out = tmp.path().join("restore");
    engine.restore_snapshot(repo, &snap, &out).unwrap();
    assert_same_bytes(&dump, &out.join("db/app/app.sql"));
}

#[test]
fn read_restic_repo() {
    let (Some(repo_dir), Some(src)) = (
        std::env::var_os("M4_SPIKE_RESTIC_REPO"),
        std::env::var_os("M4_SPIKE_RESTIC_SOURCE"),
    ) else {
        eprintln!("read_restic_repo: skipped (M4_SPIKE_RESTIC_REPO not set)");
        return;
    };
    let tmp = tempdir();
    let engine = Engine::new(&local(repo_dir.into()), tmp.path().join("cache")).unwrap();
    let repo = engine.open(&password()).expect("open restic repo");
    let snaps = engine.snapshots(&repo).unwrap();
    assert_eq!(snaps.len(), 1, "restic wrote one snapshot");
    engine.check(&repo).expect("check restic repo");
    let out = tmp.path().join("restore");
    engine.restore_streaming(repo, &snaps[0], &out, 4).unwrap();
    let src = PathBuf::from(src);
    // restic stores the path it was given (inside its container).
    let rel = snaps[0]
        .paths
        .iter()
        .next()
        .expect("one path")
        .trim_start_matches('/')
        .to_string();
    assert_same_tree(&src, &out.join(rel));
}

/// A backend that starts failing after a budget of operations, to check that
/// rustic_core returns an error instead of panicking (release is panic=abort).
struct Flaky {
    inner: Arc<dyn WriteBackend>,
    budget: Arc<AtomicI64>,
    reads: bool,
}

impl Flaky {
    fn tick(&self) -> RusticResult<()> {
        if self.budget.fetch_sub(1, Ordering::SeqCst) <= 0 {
            return Err(RusticError::new(
                ErrorKind::Backend,
                "injected backend failure",
            ));
        }
        Ok(())
    }
}

impl ReadBackend for Flaky {
    fn location(&self) -> String {
        self.inner.location()
    }
    fn list_with_size(&self, tpe: FileType) -> RusticResult<Vec<(Id, u32)>> {
        self.inner.list_with_size(tpe)
    }
    fn read_full(&self, tpe: FileType, id: &Id) -> RusticResult<bytes::Bytes> {
        self.inner.read_full(tpe, id)
    }
    fn read_partial(
        &self,
        tpe: FileType,
        id: &Id,
        cacheable: bool,
        offset: u32,
        length: u32,
    ) -> RusticResult<bytes::Bytes> {
        if self.reads {
            self.tick()?;
        }
        self.inner.read_partial(tpe, id, cacheable, offset, length)
    }
    fn warmup_path(&self, tpe: FileType, id: &Id) -> String {
        self.inner.warmup_path(tpe, id)
    }
}

impl WriteBackend for Flaky {
    fn create(&self) -> RusticResult<()> {
        self.inner.create()
    }
    fn write_bytes(
        &self,
        tpe: FileType,
        id: &Id,
        cacheable: bool,
        buf: BytesList,
    ) -> RusticResult<()> {
        if !self.reads {
            self.tick()?;
        }
        self.inner.write_bytes(tpe, id, cacheable, buf)
    }
    fn remove(&self, tpe: FileType, id: &Id, cacheable: bool) -> RusticResult<()> {
        if !self.reads {
            self.tick()?;
        }
        self.inner.remove(tpe, id, cacheable)
    }
}

static PANICS: AtomicUsize = AtomicUsize::new(0);

/// Counts panics on any thread (rustic_core's worker threads included).
/// The counter is process-wide, so tests that read it hold the returned
/// guard for their whole body; otherwise a panic another test provokes on
/// purpose (rustic's restore) would be counted against them.
fn count_panics() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let guard = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            PANICS.fetch_add(1, Ordering::SeqCst);
            prev(info);
        }));
    });
    guard
}

/// A repo with the small fixture and an engine whose backend fails after
/// `budget` counted operations (writes and removes, or pack reads).
fn flaky_setup(tmp: &Path, reads: bool) -> (Engine, Engine, Arc<AtomicI64>, String, PathBuf) {
    let src = tmp.join("src");
    small_fixture(&src);
    let pass = password();
    let dest = local(tmp.join("repo"));
    let good = Engine::new(&dest, tmp.join("cache")).unwrap();
    let budget = Arc::new(AtomicI64::new(i64::MAX));
    let flaky = Engine::from_backend(
        Arc::new(Flaky {
            inner: backend(operator(&dest, &tmp.join("cache-op")).unwrap()).unwrap(),
            budget: budget.clone(),
            reads,
        }),
        tmp.join("cache-flaky"),
    );
    (good, flaky, budget, pass, src)
}

#[test]
fn backend_failure_mid_backup_is_err() {
    let _serial = count_panics();
    let tmp = tempdir();
    let (good, flaky, budget, pass, src) = flaky_setup(tmp.path(), false);
    good.init(&pass).unwrap();
    let before = PANICS.load(Ordering::SeqCst);
    budget.store(3, Ordering::SeqCst);
    let res = flaky.backup_path(flaky.open(&pass).unwrap(), &src, "plan:x", false);
    assert!(res.is_err(), "backup must fail");
    assert_eq!(
        PANICS.load(Ordering::SeqCst),
        before,
        "no panic on the backup path"
    );
    // The repo stays usable: no snapshot was saved, and a later backup works.
    budget.store(i64::MAX, Ordering::SeqCst);
    let repo = good.open(&pass).unwrap();
    assert!(good.snapshots(&repo).unwrap().is_empty());
    assert!(good.is_saved(&good.backup_path(repo, &src, "plan:x", false).unwrap()));
}

#[test]
fn backend_failure_mid_forget_is_err() {
    let _serial = count_panics();
    let tmp = tempdir();
    let (good, flaky, budget, pass, src) = flaky_setup(tmp.path(), false);
    let base = good
        .backup_path(good.init(&pass).unwrap(), &src, "plan:x", false)
        .unwrap();
    let repo = good.open(&pass).unwrap();
    let extra: Vec<_> = (1..=6)
        .map(|d| {
            let mut s = base.clone();
            s.time = base.time.saturating_sub(jiff::Span::new().days(d));
            s
        })
        .collect();
    good.save_snapshots(&repo, extra).unwrap();
    let before = PANICS.load(Ordering::SeqCst);
    budget.store(2, Ordering::SeqCst);
    let repo = flaky.open(&pass).unwrap();
    let res = flaky.forget(&repo, &KeepOptions::default().keep_last(1), &base.time);
    eprintln!("forget with failing removes: {res:?}");
    assert!(res.is_err(), "forget must fail");
    assert_eq!(
        PANICS.load(Ordering::SeqCst),
        before,
        "no panic on the forget path"
    );
    let left = good.snapshots(&good.open(&pass).unwrap()).unwrap().len();
    eprintln!("snapshots left after the failed forget: {left} of 7");
    assert!((2..7).contains(&left), "partial forget leaves {left}");
}

#[test]
fn backend_failure_mid_restore() {
    let _serial = count_panics();
    let tmp = tempdir();
    let (good, flaky, budget, pass, src) = flaky_setup(tmp.path(), true);
    let snap = good
        .backup_path(good.init(&pass).unwrap(), &src, "plan:x", false)
        .unwrap();

    // Our streaming restore: an error, no panic.
    let before = PANICS.load(Ordering::SeqCst);
    let repo = flaky.open(&pass).unwrap();
    budget.store(20, Ordering::SeqCst);
    let res = flaky.restore_streaming(repo, &snap, &tmp.path().join("out1"), 4);
    assert!(res.is_err(), "streaming restore must fail");
    assert_eq!(
        PANICS.load(Ordering::SeqCst),
        before,
        "streaming restore must not panic"
    );

    // rustic_core's own restore: record what it does with failures at
    // several points (it unwraps in its reader threads,
    // rc/commands/restore.rs:657).
    let mut outcomes = Vec::new();
    for b in [0, 1] {
        budget.store(i64::MAX, Ordering::SeqCst);
        let repo = flaky.open(&pass).unwrap();
        budget.store(b, Ordering::SeqCst);
        let p0 = PANICS.load(Ordering::SeqCst);
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            flaky.restore_snapshot(repo, &snap, &tmp.path().join(format!("out-{b}")))
        }));
        let kind = match (&out, PANICS.load(Ordering::SeqCst) - p0) {
            (Err(_), _) | (_, 1..) => "panic",
            (Ok(Err(_)), 0) => "err",
            (Ok(Ok(())), 0) => "ok",
        };
        let after = budget.load(Ordering::SeqCst);
        let files = fs::read_dir(tmp.path().join(format!("out-{b}")))
            .map(|d| d.count())
            .unwrap_or(0);
        eprintln!("budget {b}: left {after}, top-level entries restored {files}, {out:?}");
        outcomes.push((b, kind));
    }
    eprintln!("rustic restore, read budget -> outcome: {outcomes:?}");
    assert!(
        outcomes.iter().any(|(_, k)| *k == "panic"),
        "expected rustic_core's restore to panic on a mid-restore read failure"
    );
}
