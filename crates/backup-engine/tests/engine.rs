//! `RepoEngine` behaviour against a local (fs) repository in a temp dir.
//!
//! `M4_TEST_SCRATCH` sets the base directory for repos, sources and
//! restores (default: the system temp dir). Every password is random and
//! built at run time.

use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime},
};

use aes256ctr_poly1305aes::{Aes256CtrPoly1305Aes, aead::Aead};
use aio_ops_backup_engine::{
    DestinationConfig, EngineError, KeepPolicy, Progress, RepoEngine, RepoHandle, RusticEngine,
    SnapshotInfo, SnapshotOutcome, SnapshotRequest, backend, operator,
};
use aio_ops_proto::secret::SecretString;
use rustic_core::{
    Credentials, NoProgressBars, OpenStatus, Repository, RepositoryBackends, RepositoryOptions,
    SnapshotOptions, jiff,
};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------- helpers

fn tempdir() -> tempfile::TempDir {
    let base = std::env::var_os("M4_TEST_SCRATCH").map_or_else(std::env::temp_dir, PathBuf::from);
    fs::create_dir_all(&base).unwrap();
    tempfile::Builder::new()
        .prefix("aio-m4a-engine-")
        .tempdir_in(base)
        .unwrap()
}

fn hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn password() -> SecretString {
    SecretString::from(hex(16))
}

/// Deterministic pseudo-random bytes (xorshift64*).
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed | 1;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        out.extend_from_slice(&x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
    }
    out.truncate(len);
    out
}

/// A small tree: nested dirs, an empty file, an executable, a relative
/// and an absolute symlink, an empty dir.
fn fixture(root: &Path) {
    for i in 0..24u64 {
        let dir = root.join(format!("d{}", i % 3)).join(format!("e{}", i % 2));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(format!("f{i}.bin")),
            noise(i + 1, (i as usize) * 997),
        )
        .unwrap();
    }
    fs::write(root.join("run.sh"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(root.join("run.sh"), fs::Permissions::from_mode(0o750)).unwrap();
    fs::write(root.join("app.log"), b"log line\n").unwrap();
    fs::create_dir_all(root.join("empty-dir")).unwrap();
    symlink("d0/e0/f0.bin", root.join("rel-link")).unwrap();
    symlink("/etc/hostname", root.join("abs-link")).unwrap();
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    fs::File::options()
        .write(true)
        .open(root.join("run.sh"))
        .unwrap()
        .set_modified(old)
        .unwrap();
}

struct Env {
    tmp: tempfile::TempDir,
    cfg: DestinationConfig,
    cache: PathBuf,
    src: PathBuf,
}

impl Env {
    fn new() -> Self {
        let tmp = tempdir();
        let src = tmp.path().join("src");
        fixture(&src);
        Self {
            cfg: DestinationConfig::Local {
                path: tmp.path().join("repo"),
            },
            cache: tmp.path().join("cache"),
            src,
            tmp,
        }
    }

    fn repo_dir(&self) -> PathBuf {
        self.tmp.path().join("repo")
    }

    async fn open(&self, pw: &SecretString) -> Result<RepoHandle, EngineError> {
        RusticEngine.open_or_init(&self.cfg, pw, &self.cache).await
    }

    fn req(&self, tags: &[&str]) -> SnapshotRequest {
        SnapshotRequest {
            sources: vec![self.src.clone()],
            excludes: Vec::new(),
            tags: tags.iter().map(ToString::to_string).collect(),
            host: "aio-ops".to_string(),
            parent_by_tags: tags.iter().map(ToString::to_string).collect(),
        }
    }

    /// The repository opened directly through rustic_core (test-side
    /// access for fake snapshot times and lock files).
    fn rustic(&self, pw: &SecretString) -> Repository<OpenStatus> {
        let be = backend(operator(&self.cfg, &self.cache).unwrap()).unwrap();
        Repository::new_with_progress(
            &RepositoryOptions::default(),
            &RepositoryBackends::new(be, None),
            NoProgressBars,
        )
        .unwrap()
        .open(&Credentials::password(pw.expose()))
        .unwrap()
    }

    fn lock_files(&self) -> Vec<PathBuf> {
        match fs::read_dir(self.repo_dir().join("locks")) {
            Ok(rd) => rd.map(|e| e.unwrap().path()).collect(),
            Err(_) => Vec::new(),
        }
    }
}

/// Progress that records reports and skipped entries, and cancels on
/// demand.
#[derive(Default)]
struct P {
    reports: AtomicU64,
    bytes: AtomicU64,
    cancel_now: bool,
    cancel_after_bytes: bool,
    skipped: Mutex<Vec<String>>,
}

impl Progress for P {
    fn report(&self, _files_done: u64, bytes_done: u64) {
        self.reports.fetch_add(1, Ordering::SeqCst);
        self.bytes.fetch_max(bytes_done, Ordering::SeqCst);
    }

    fn cancelled(&self) -> bool {
        self.cancel_now || (self.cancel_after_bytes && self.bytes.load(Ordering::SeqCst) > 0)
    }

    fn skipped(&self, path: &str, _reason: &str) {
        self.skipped.lock().unwrap().push(path.to_string());
    }
}

async fn saved(env: &Env, h: &RepoHandle, tags: &[&str]) -> SnapshotInfo {
    match RusticEngine
        .snapshot(h, &env.req(tags), &P::default())
        .await
        .unwrap()
    {
        SnapshotOutcome::Saved(info) => info,
        other @ SnapshotOutcome::Unchanged { .. } => panic!("expected Saved, got {other:?}"),
    }
}

/// Byte, mode and symlink comparison of two trees.
fn assert_same_tree(a: &Path, b: &Path) {
    let mut n = 0;
    for entry in walk(a) {
        let rel = entry.strip_prefix(a).unwrap();
        let other = b.join(rel);
        let ma = fs::symlink_metadata(&entry).unwrap();
        let mb = fs::symlink_metadata(&other).unwrap_or_else(|_| panic!("missing {rel:?}"));
        assert_eq!(ma.file_type(), mb.file_type(), "{rel:?}");
        if ma.file_type().is_symlink() {
            assert_eq!(
                fs::read_link(&entry).unwrap(),
                fs::read_link(&other).unwrap()
            );
        } else {
            assert_eq!(
                ma.permissions().mode() & 0o7777,
                mb.permissions().mode() & 0o7777,
                "{rel:?}"
            );
        }
        if ma.is_file() {
            assert_eq!(
                fs::read(&entry).unwrap(),
                fs::read(&other).unwrap(),
                "{rel:?}"
            );
            assert_eq!(ma.modified().unwrap(), mb.modified().unwrap(), "{rel:?}");
        }
        n += 1;
    }
    assert!(n > 20);
}

fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let ft = fs::symlink_metadata(&p).unwrap().file_type();
            if ft.is_dir() {
                stack.push(p.clone());
            }
            out.push(p);
        }
    }
    out
}

/// Saves snapshots with fake times through rustic_core (the engine only
/// snapshots "now").
fn fake_snapshots(repo: &Repository<OpenStatus>, days: u32, tags: &dyn Fn(u32) -> Vec<String>) {
    let day0: jiff::Zoned = "2026-12-07T12:00:00+00:00[UTC]".parse().unwrap();
    let snaps = (0..days)
        .map(|d| {
            let mut o = SnapshotOptions::default();
            o.host = Some("aio-ops".to_string());
            o.time = Some(day0.saturating_sub(jiff::Span::new().days(i64::from(d))));
            let mut s = o.to_snapshot().unwrap();
            for t in tags(d) {
                s.tags.add(t);
            }
            s
        })
        .collect();
    repo.save_snapshots(snaps).unwrap();
}

/// A restic-format lock (`locks/<sha256 of file>`): random 16-byte nonce,
/// AES-256-CTR + Poly1305-AES over the JSON, keyed by the master key.
/// `compressed` writes restic v2's `0x02 + zstd` plaintext.
fn write_restic_lock(env: &Env, pw: &SecretString, time: &str, compressed: bool) -> PathBuf {
    let key = off_runtime(|| env.rustic(pw).key());
    let mut k = key.encrypt.clone();
    k.extend_from_slice(&key.mac.k);
    k.extend_from_slice(&key.mac.r);
    let json = format!(
        r#"{{"time":"{time}","exclusive":false,"hostname":"other.example.com","username":"root","pid":4242,"uid":0,"gid":0}}"#
    );
    let plain = if compressed {
        let mut p = vec![2u8];
        p.extend(zstd::encode_all(json.as_bytes(), 3).unwrap());
        p
    } else {
        json.into_bytes()
    };
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).unwrap();
    let cipher = Aes256CtrPoly1305Aes::new(aes256ctr_poly1305aes::Key::from_slice(&k));
    let ct = cipher
        .encrypt(
            aes256ctr_poly1305aes::Nonce::from_slice(&nonce),
            plain.as_slice(),
        )
        .unwrap();
    let mut file = nonce.to_vec();
    file.extend(ct);
    let name: String = Sha256::digest(&file)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let dir = env.repo_dir().join("locks");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    fs::write(&path, file).unwrap();
    path
}

fn rfc3339_ago(secs: i64) -> String {
    jiff::Timestamp::now()
        .checked_sub(jiff::SignedDuration::from_secs(secs))
        .unwrap()
        .to_zoned(jiff::tz::TimeZone::fixed(jiff::tz::offset(5)))
        .strftime("%Y-%m-%dT%H:%M:%S%.9f%:z")
        .to_string()
}

/// Runs `f` on a plain thread: rustic_core's backend blocks on its own
/// runtime and must not run on a tokio worker.
fn off_runtime<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| s.spawn(f).join().unwrap())
}

// ------------------------------------------------------------------ tests

#[tokio::test]
async fn init_then_open_same_repo_id() {
    let env = Env::new();
    let pw = password();
    let h1 = env.open(&pw).await.unwrap();
    let id1 = RusticEngine.repo_id(&h1).await.unwrap();
    drop(h1);
    let h2 = env.open(&pw).await.unwrap();
    let id2 = RusticEngine.repo_id(&h2).await.unwrap();
    assert_eq!(id1, id2);
    assert_eq!(id1.len(), 64);
    assert!(env.repo_dir().join("config").is_file());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_then_restore_byte_identical() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let info = saved(&env, &h, &["plan:a"]).await;
    assert_eq!(info.restic_id.len(), 64);
    assert!(info.files >= 26, "{info:?}");
    assert!(info.bytes_total > 200_000, "{info:?}");
    assert!(info.bytes_new > 0);
    assert_eq!(info.tags, vec!["plan:a".to_string()]);

    let target = env.tmp.path().join("restore");
    let p = P::default();
    RusticEngine
        .restore(&h, &info.restic_id, &target, &p)
        .await
        .unwrap();
    // The snapshot path is the absolute source path below the target.
    let restored = target.join(env.src.strip_prefix("/").unwrap());
    assert_same_tree(&env.src, &restored);
    assert!(p.reports.load(Ordering::SeqCst) > 0);
    assert!(env.lock_files().is_empty());
}

#[tokio::test]
async fn restore_recreates_symlinks() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let info = saved(&env, &h, &["plan:a"]).await;
    let target = env.tmp.path().join("restore");
    RusticEngine
        .restore(&h, &info.restic_id, &target, &P::default())
        .await
        .unwrap();
    let r = target.join(env.src.strip_prefix("/").unwrap());
    let rel = fs::symlink_metadata(r.join("rel-link")).unwrap();
    assert!(rel.file_type().is_symlink());
    assert_eq!(
        fs::read_link(r.join("rel-link")).unwrap(),
        Path::new("d0/e0/f0.bin")
    );
    assert_eq!(
        fs::read_link(r.join("abs-link")).unwrap(),
        Path::new("/etc/hostname")
    );
}

/// The restore root itself is never followed when it is a symlink.
#[tokio::test]
async fn restore_refuses_a_symlink_as_the_target() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let info = saved(&env, &h, &["plan:a"]).await;
    let outside = env.tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let target = env.tmp.path().join("restore");
    symlink(&outside, &target).unwrap();
    let res = RusticEngine
        .restore(&h, &info.restic_id, &target, &P::default())
        .await;
    assert!(matches!(res, Err(EngineError::Io(_))), "{res:?}");
    assert_eq!(
        fs::read_dir(&outside).unwrap().count(),
        0,
        "restored through a symlinked target"
    );
}

#[tokio::test]
async fn restore_does_not_follow_preexisting_dir_symlink_in_target() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let info = saved(&env, &h, &["plan:a"]).await;

    // The target already holds `<src>/d0` as a symlink to a dir outside.
    let target = env.tmp.path().join("restore");
    let restored = target.join(env.src.strip_prefix("/").unwrap());
    fs::create_dir_all(&restored).unwrap();
    let outside = env.tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, restored.join("d0")).unwrap();

    let res = RusticEngine
        .restore(&h, &info.restic_id, &target, &P::default())
        .await;
    assert!(matches!(res, Err(EngineError::Io(_))), "{res:?}");
    assert_eq!(
        fs::read_dir(&outside).unwrap().count(),
        0,
        "wrote through a symlink"
    );
    assert!(
        fs::symlink_metadata(restored.join("d0"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[tokio::test]
async fn restore_does_not_follow_preexisting_file_symlink_in_target() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let info = saved(&env, &h, &["plan:a"]).await;

    // `<src>/run.sh` in the target is a symlink to a file outside.
    let target = env.tmp.path().join("restore");
    let restored = target.join(env.src.strip_prefix("/").unwrap());
    fs::create_dir_all(&restored).unwrap();
    let victim = env.tmp.path().join("victim");
    fs::write(&victim, b"keep me").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o640)).unwrap();
    symlink(&victim, restored.join("run.sh")).unwrap();

    RusticEngine
        .restore(&h, &info.restic_id, &target, &P::default())
        .await
        .unwrap();
    // The symlink is replaced by the restored file, never written through.
    assert_eq!(fs::read(&victim).unwrap(), b"keep me");
    assert_eq!(
        fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert!(
        fs::symlink_metadata(restored.join("run.sh"))
            .unwrap()
            .file_type()
            .is_file()
    );
    assert_eq!(
        fs::read(restored.join("run.sh")).unwrap(),
        fs::read(env.src.join("run.sh")).unwrap()
    );
}

/// A fifo already at a file's path is replaced, not opened (opening it for
/// writing would block forever).
#[tokio::test]
async fn restore_replaces_preexisting_fifo() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let info = saved(&env, &h, &["plan:a"]).await;
    let target = env.tmp.path().join("restore");
    let restored = target.join(env.src.strip_prefix("/").unwrap());
    fs::create_dir_all(&restored).unwrap();
    let st = std::process::Command::new("mkfifo")
        .arg(restored.join("run.sh"))
        .status()
        .unwrap();
    assert!(st.success());
    // Restore on another thread; a hang would block it, not the test.
    let (tx, rx) = std::sync::mpsc::channel();
    let (src, tgt) = (env.src.clone(), target.clone());
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _ = tx.send(rt.block_on(async {
            let h = RusticEngine
                .open_or_init(
                    &DestinationConfig::Local {
                        path: src.parent().unwrap().join("repo"),
                    },
                    &pw,
                    &src.parent().unwrap().join("cache2"),
                )
                .await?;
            RusticEngine
                .restore(&h, &info.restic_id, &tgt, &P::default())
                .await
        }));
    });
    drop(h);
    rx.recv_timeout(Duration::from_secs(120))
        .expect("restore hung on a fifo")
        .unwrap();
    assert!(
        fs::symlink_metadata(restored.join("run.sh"))
            .unwrap()
            .file_type()
            .is_file()
    );
    assert_eq!(
        fs::read(restored.join("run.sh")).unwrap(),
        fs::read(env.src.join("run.sh")).unwrap()
    );
}

/// A hard link already at a file's path is replaced; the other link keeps
/// its content and mode.
#[tokio::test]
async fn restore_does_not_write_through_preexisting_hard_link() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let info = saved(&env, &h, &["plan:a"]).await;
    let target = env.tmp.path().join("restore");
    let restored = target.join(env.src.strip_prefix("/").unwrap());
    fs::create_dir_all(&restored).unwrap();
    let other = env.tmp.path().join("other-link");
    fs::write(&other, b"keep me").unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o640)).unwrap();
    fs::hard_link(&other, restored.join("run.sh")).unwrap();
    RusticEngine
        .restore(&h, &info.restic_id, &target, &P::default())
        .await
        .unwrap();
    assert_eq!(fs::read(&other).unwrap(), b"keep me");
    assert_eq!(
        fs::metadata(&other).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(
        fs::read(restored.join("run.sh")).unwrap(),
        fs::read(env.src.join("run.sh")).unwrap()
    );
    // No temp files left behind.
    assert!(
        walk(&target)
            .iter()
            .all(|p| !p.to_string_lossy().contains(".aio-restore-"))
    );
}

#[tokio::test]
async fn restore_skips_and_reports_special_files() {
    let env = Env::new();
    let fifo = env.src.join("a-fifo");
    let st = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(st.success());
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let info = saved(&env, &h, &["plan:a"]).await;
    let target = env.tmp.path().join("restore");
    let p = P::default();
    RusticEngine
        .restore(&h, &info.restic_id, &target, &p)
        .await
        .unwrap();
    let r = target.join(env.src.strip_prefix("/").unwrap());
    assert!(fs::symlink_metadata(r.join("a-fifo")).is_err());
    let skipped = p.skipped.lock().unwrap().clone();
    assert_eq!(skipped.len(), 1, "{skipped:?}");
    assert!(skipped[0].ends_with("a-fifo"), "{skipped:?}");
    assert!(r.join("run.sh").is_file());
}

#[tokio::test]
async fn second_snapshot_of_unchanged_tree_is_unchanged() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let first = saved(&env, &h, &["plan:a"]).await;
    let second = RusticEngine
        .snapshot(&h, &env.req(&["plan:a"]), &P::default())
        .await
        .unwrap();
    assert_eq!(
        second,
        SnapshotOutcome::Unchanged {
            parent: first.restic_id.clone()
        }
    );
    // Another group's tags never serve as the parent.
    saved(&env, &h, &["plan:b"]).await;
    // A change is saved.
    fs::write(env.src.join("new.txt"), b"new").unwrap();
    let third = saved(&env, &h, &["plan:a"]).await;
    assert_ne!(third.restic_id, first.restic_id);
    let all = RusticEngine.snapshots(&h, Some("plan:a")).await.unwrap();
    assert_eq!(all.len(), 2);
    assert!(env.lock_files().is_empty());
}

/// An unreadable source entry is counted, and the snapshot is still saved.
#[tokio::test]
async fn unreadable_entry_sets_error_count() {
    if rustix::process::geteuid().is_root() {
        // root reads the file anyway.
        return;
    }
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let clean = saved(&env, &h, &["plan:a"]).await;
    assert_eq!(clean.error_count, 0);
    let locked = env.src.join("locked.bin");
    fs::write(&locked, b"secret-ish").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    // Another group, so there is no parent: the skipped file leaves the
    // tree equal to the first snapshot's.
    let info = saved(&env, &h, &["plan:b"]).await;
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(info.error_count >= 1, "{info:?}");
}

#[tokio::test]
async fn excludes_are_not_saved() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let mut req = env.req(&["plan:a"]);
    // A basename glob, a relative path and an absolute path.
    req.excludes = vec![
        "*.log".to_string(),
        "d1/e1".to_string(),
        env.src.join("d2").to_string_lossy().into_owned(),
    ];
    let SnapshotOutcome::Saved(info) = RusticEngine
        .snapshot(&h, &req, &P::default())
        .await
        .unwrap()
    else {
        panic!("expected Saved");
    };
    let target = env.tmp.path().join("restore");
    RusticEngine
        .restore(&h, &info.restic_id, &target, &P::default())
        .await
        .unwrap();
    let r = target.join(env.src.strip_prefix("/").unwrap());
    assert!(!r.join("app.log").exists());
    assert!(r.join("run.sh").is_file());
    assert!(!r.join("d1/e1").exists(), "relative path pattern ignored");
    assert!(r.join("d1/e0").is_dir());
    assert!(!r.join("d2").exists(), "absolute path pattern ignored");
    assert!(r.join("d0").is_dir());
}

#[tokio::test]
async fn forget_applies_keep_policy() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    off_runtime(|| fake_snapshots(&env.rustic(&pw), 10, &|_| vec!["plan:f".to_string()]));
    off_runtime(|| fake_snapshots(&env.rustic(&pw), 2, &|_| vec!["plan:other".to_string()]));
    let keep = KeepPolicy {
        last: 0,
        daily: 3,
        weekly: 0,
        monthly: 0,
        within_days: None,
    };
    let removed = RusticEngine.forget(&h, "plan:f", &keep).await.unwrap();
    assert_eq!(removed.len(), 7);
    let left = RusticEngine.snapshots(&h, Some("plan:f")).await.unwrap();
    assert_eq!(left.len(), 3);
    for r in &removed {
        assert!(left.iter().all(|s| &s.restic_id != r));
    }
    // Newest three days kept.
    let day0: jiff::Zoned = "2026-12-07T12:00:00+00:00[UTC]".parse().unwrap();
    let oldest_kept = left.iter().map(|s| s.time).min().unwrap();
    assert_eq!(oldest_kept, day0.timestamp().as_second() - 2 * 86_400);
    assert_eq!(
        RusticEngine
            .snapshots(&h, Some("plan:other"))
            .await
            .unwrap()
            .len(),
        2
    );
    assert!(env.lock_files().is_empty());
}

/// A backend failure while removing snapshots is an error, not a panic.
#[tokio::test]
async fn forget_backend_failure_is_err() {
    if rustix::process::geteuid().is_root() {
        return; // root ignores the directory mode
    }
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    off_runtime(|| fake_snapshots(&env.rustic(&pw), 5, &|_| vec!["plan:f".to_string()]));
    let snaps = env.repo_dir().join("snapshots");
    fs::set_permissions(&snaps, fs::Permissions::from_mode(0o500)).unwrap();
    let keep = KeepPolicy {
        last: 1,
        ..KeepPolicy::default()
    };
    let res = RusticEngine.forget(&h, "plan:f", &keep).await;
    fs::set_permissions(&snaps, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(res.is_err(), "{res:?}");
    assert!(env.lock_files().is_empty());
}

#[tokio::test]
async fn empty_keep_policy_forgets_nothing() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    off_runtime(|| fake_snapshots(&env.rustic(&pw), 4, &|_| vec!["plan:f".to_string()]));
    let keep = KeepPolicy {
        last: 0,
        daily: 0,
        weekly: 0,
        monthly: 0,
        within_days: None,
    };
    assert!(
        RusticEngine
            .forget(&h, "plan:f", &keep)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(RusticEngine.snapshots(&h, None).await.unwrap().len(), 4);
}

#[tokio::test]
async fn pinned_keep_forever_survives_forget() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    // Days 7 and 9 (the oldest) are pinned.
    off_runtime(|| {
        fake_snapshots(&env.rustic(&pw), 10, &|d| {
            let mut t = vec!["plan:f".to_string()];
            if d == 7 || d == 9 {
                t.push("keep:forever".to_string());
            }
            t
        })
    });
    let keep = KeepPolicy {
        last: 1,
        daily: 0,
        weekly: 0,
        monthly: 0,
        within_days: None,
    };
    let removed = RusticEngine.forget(&h, "plan:f", &keep).await.unwrap();
    assert_eq!(removed.len(), 7);
    let left = RusticEngine.snapshots(&h, Some("plan:f")).await.unwrap();
    assert_eq!(left.len(), 3);
    assert_eq!(
        left.iter()
            .filter(|s| s.tags.iter().any(|t| t == "keep:forever"))
            .count(),
        2
    );
}

#[tokio::test]
async fn key_add_then_remove_others_old_password_fails() {
    let env = Env::new();
    let old = password();
    let new = password();
    let h = env.open(&old).await.unwrap();
    let id = RusticEngine.repo_id(&h).await.unwrap();
    RusticEngine.key_add(&h, &new).await.unwrap();
    // Both work before the removal.
    drop(env.open(&old).await.unwrap());
    RusticEngine.key_remove_others(&h).await.unwrap();
    // The handle still works (it switched to the new key).
    saved(&env, &h, &["plan:a"]).await;
    drop(h);
    assert!(matches!(env.open(&old).await, Err(EngineError::Auth(_))));
    let h = env.open(&new).await.unwrap();
    assert_eq!(RusticEngine.repo_id(&h).await.unwrap(), id);
    assert_eq!(
        fs::read_dir(env.repo_dir().join("keys")).unwrap().count(),
        1
    );
}

fn key_files(env: &Env) -> std::collections::BTreeSet<PathBuf> {
    fs::read_dir(env.repo_dir().join("keys"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect()
}

/// If the key in use vanished (removed by someone else), nothing is
/// removed: the repo must never be left without a key.
#[tokio::test]
async fn key_remove_others_refuses_when_current_key_missing() {
    let env = Env::new();
    let (old, new) = (password(), password());
    let h = env.open(&old).await.unwrap();
    let before = key_files(&env);
    RusticEngine.key_add(&h, &new).await.unwrap();
    let after = key_files(&env);
    let new_key = after.difference(&before).next().unwrap().clone();
    fs::remove_file(&new_key).unwrap();
    let res = RusticEngine.key_remove_others(&h).await;
    assert!(matches!(res, Err(EngineError::Io(_))), "{res:?}");
    assert_eq!(key_files(&env), before);
    assert!(env.lock_files().is_empty());
}

/// Key changes take the exclusive lock: a live lock refuses them.
#[tokio::test]
async fn key_ops_refuse_while_locked() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let before = key_files(&env);
    let lock = write_restic_lock(&env, &pw, &rfc3339_ago(60), true);
    assert_eq!(
        RusticEngine.key_add(&h, &password()).await,
        Err(EngineError::Locked)
    );
    assert_eq!(
        RusticEngine.key_remove_others(&h).await,
        Err(EngineError::Locked)
    );
    assert_eq!(key_files(&env), before);
    assert!(lock.exists());
}

#[tokio::test]
async fn wrong_password_is_auth() {
    let env = Env::new();
    drop(env.open(&password()).await.unwrap());
    let res = env.open(&password()).await;
    assert!(matches!(res, Err(EngineError::Auth(_))), "{res:?}");
}

#[tokio::test]
async fn stale_lock_over_2h_removed() {
    let env = Env::new();
    let pw = password();
    drop(env.open(&pw).await.unwrap());
    let lock = write_restic_lock(&env, &pw, &rfc3339_ago(2 * 3600 + 120), false);
    let lock2 = write_restic_lock(&env, &pw, &rfc3339_ago(3 * 3600), true);
    let h = env.open(&pw).await.unwrap();
    assert!(!lock.exists() && !lock2.exists());
    saved(&env, &h, &["plan:a"]).await;
}

#[tokio::test]
async fn fresh_lock_is_locked() {
    let env = Env::new();
    let pw = password();
    drop(env.open(&pw).await.unwrap());
    // restic v2 writes compressed locks; 1 h 50 min old is still live.
    let lock = write_restic_lock(&env, &pw, &rfc3339_ago(110 * 60), true);
    assert_eq!(env.open(&pw).await.err(), Some(EngineError::Locked));
    assert!(lock.exists());
}

#[tokio::test]
async fn unreadable_lock_is_dated_by_mtime() {
    let env = Env::new();
    let pw = password();
    drop(env.open(&pw).await.unwrap());
    let dir = env.repo_dir().join("locks");
    fs::create_dir_all(&dir).unwrap();
    let lock = dir.join(hex(32));
    fs::write(&lock, noise(7, 100)).unwrap();
    assert_eq!(env.open(&pw).await.err(), Some(EngineError::Locked));
    fs::File::options()
        .write(true)
        .open(&lock)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(3 * 3600))
        .unwrap();
    drop(env.open(&pw).await.unwrap());
    assert!(!lock.exists());
}

#[tokio::test]
async fn cancel_stops_snapshot() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    // Cancels once the snapshot has reported progress: mid-flight.
    let p = P {
        cancel_after_bytes: true,
        ..P::default()
    };
    let res = RusticEngine.snapshot(&h, &env.req(&["plan:a"]), &p).await;
    assert_eq!(res, Err(EngineError::Cancelled));
    assert!(p.bytes.load(Ordering::SeqCst) > 0);
    assert!(RusticEngine.snapshots(&h, None).await.unwrap().is_empty());
    assert!(env.lock_files().is_empty());
}

#[tokio::test]
async fn cancel_before_start_saves_nothing() {
    let env = Env::new();
    let pw = password();
    let h = env.open(&pw).await.unwrap();
    let p = P {
        cancel_now: true,
        ..P::default()
    };
    let res = RusticEngine.snapshot(&h, &env.req(&["plan:a"]), &p).await;
    assert_eq!(res, Err(EngineError::Cancelled));
    assert!(RusticEngine.snapshots(&h, None).await.unwrap().is_empty());
}

// ------------------------------------------------------------ open only

/// `open_existing` (used by `aio-ops backup recover`) opens a repo that
/// exists and never creates one: a missing local repo is `NotFound` and
/// leaves no directory behind.
#[tokio::test(flavor = "multi_thread")]
async fn open_existing_never_initialises() {
    let tmp = tempdir();
    let cache = tmp.path().join("cache");
    let pw = password();
    let missing = tmp.path().join("no-repo");
    let cfg = DestinationConfig::Local {
        path: missing.clone(),
    };
    let err = RusticEngine
        .open_existing(&cfg, &pw, &cache)
        .await
        .unwrap_err();
    assert_eq!(err, EngineError::NotFound);
    assert!(!missing.exists(), "open_existing created the repo dir");

    // An empty dir is not a repo either, and stays empty.
    fs::create_dir(&missing).unwrap();
    let err = RusticEngine
        .open_existing(&cfg, &pw, &cache)
        .await
        .unwrap_err();
    assert_eq!(err, EngineError::NotFound);
    assert_eq!(fs::read_dir(&missing).unwrap().count(), 0);

    // A repo made by open_or_init opens.
    let path = tmp.path().join("repo");
    let cfg = DestinationConfig::Local { path };
    RusticEngine.open_or_init(&cfg, &pw, &cache).await.unwrap();
    let repo = RusticEngine.open_existing(&cfg, &pw, &cache).await.unwrap();
    assert!(
        RusticEngine
            .snapshots(&repo, None)
            .await
            .unwrap()
            .is_empty()
    );
}
