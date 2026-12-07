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

use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use aio_ops_backup_engine::spike::{self, Destination, Engine, S3Settings};
use rustic_core::{KeepOptions, jiff};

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

/// A password built at run time, never a literal.
fn password() -> String {
    if let Some(p) = std::env::var_os("M4_SPIKE_PASSWORD_FILE") {
        return fs::read_to_string(p)
            .expect("password file")
            .trim_end()
            .to_string();
    }
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{:x}{:x}",
        n,
        u128::from(std::process::id()) * 0x9e37_79b9_7f4a_7c15
    )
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

fn roundtrip(dest: &Destination, tmp: &Path) {
    let src = source_tree(tmp);
    let pass = password();
    let engine = Engine::new(dest, tmp.join("cache")).expect("backend");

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
            assert_same_tree(&src, &out.join(spike::snapshot_rel_path(&src)));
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
    assert_same_tree(&src, &out.join(spike::snapshot_rel_path(&src)));
}

#[test]
fn roundtrip_fs() {
    let tmp = tempdir();
    let repo_dir = std::env::var_os("M4_SPIKE_KEEP_FS_REPO")
        .map_or_else(|| tmp.path().join("repo"), PathBuf::from);
    roundtrip(&Destination::Fs { root: repo_dir }, tmp.path());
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
    let s3 = S3Settings {
        endpoint,
        bucket: std::env::var("M4_SPIKE_S3_BUCKET").expect("bucket"),
        region: "us-east-1".into(),
        root: std::env::var("M4_SPIKE_S3_ROOT").unwrap_or_else(|_| "/spike".into()),
        access_key_id: lines.next().expect("key id").into(),
        secret_access_key: lines.next().expect("secret").into(),
    };
    let tmp = tempdir();
    roundtrip(&Destination::S3(s3), tmp.path());
}

#[test]
fn unchanged_tree_not_saved() {
    let tmp = tempdir();
    let src = tmp.path().join("src");
    small_fixture(&src);
    let pass = password();
    let engine = Engine::new(
        &Destination::Fs {
            root: tmp.path().join("repo"),
        },
        tmp.path().join("cache"),
    )
    .unwrap();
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
    let engine = Engine::new(
        &Destination::Fs {
            root: tmp.path().join("repo"),
        },
        tmp.path().join("cache"),
    )
    .unwrap();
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
    let engine = Engine::new(
        &Destination::Fs {
            root: tmp.path().join("repo"),
        },
        tmp.path().join("cache"),
    )
    .unwrap();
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
    let engine = Engine::new(
        &Destination::Fs {
            root: tmp.path().join("repo"),
        },
        tmp.path().join("cache"),
    )
    .unwrap();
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
    let engine = Engine::new(
        &Destination::Fs {
            root: repo_dir.into(),
        },
        tmp.path().join("cache"),
    )
    .unwrap();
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
