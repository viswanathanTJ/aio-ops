//! Backend and destination-config tests (M4a task 2).
//!
//! Offline by default. The live SFTP and WebDAV round trips run only when
//! their environment is set (see `sftp_live_roundtrip` and
//! `webdav_live_roundtrip`).
//!
//! Some tests re-run this test binary as a child process, either with an
//! environment the parent cannot set on itself (`unsafe_code` is forbidden,
//! so no `set_var`) or under a file-size limit. Each child entry point returns
//! at once unless its `M4_TEST_CHILD_*` variable is set.

use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};

use aio_ops_backup_engine::{
    DestinationConfig, EngineError, backend, operator, ssh_cleanup, ssh_env,
};
use aio_ops_proto::secret::SecretString;
use rustic_core::{BytesList, FileType, Id, WriteBackend};

// ---------------------------------------------------------------- helpers

/// Random lowercase hex, built at run time (never a literal secret).
fn rand_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("getrandom");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// Random standard base64 of `bytes` random bytes.
fn rand_b64(bytes: usize) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("getrandom");
    let mut out = String::new();
    for c in buf.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A key-shaped fake (random body), assembled at run time.
fn fake_private_key() -> String {
    let kind = ["OPEN", "SSH"].concat();
    format!(
        "-----BEGIN {kind} PRIVATE KEY-----\n{}\n-----END {kind} PRIVATE KEY-----\n",
        rand_b64(96)
    )
}

/// A host public key line (type + random base64).
fn fake_host_key() -> String {
    format!("ssh-ed25519 {}", rand_b64(51))
}

/// Short temp dirs: the ssh control socket lives under the cache dir and
/// unix socket paths are capped near 108 bytes.
fn short_tempdir() -> tempfile::TempDir {
    let base = std::env::var_os("M4_TEST_SCRATCH").map_or_else(std::env::temp_dir, PathBuf::from);
    fs::create_dir_all(&base).unwrap();
    tempfile::Builder::new()
        .prefix("m4b-")
        .tempdir_in(base)
        .unwrap()
}

fn mode(p: &Path) -> u32 {
    fs::symlink_metadata(p).unwrap().permissions().mode() & 0o7777
}

fn id(seed: u8) -> Id {
    let hex: String = (0..32)
        .map(|i| format!("{:02x}", seed.wrapping_add(i)))
        .collect();
    hex.parse().unwrap()
}

fn pack_path(root: &Path, id: &Id) -> PathBuf {
    let hex = id.to_hex();
    root.join("data").join(&hex[0..2]).join(&hex[..])
}

/// Runs one test of this binary in a child process with extra environment.
fn run_child(test: &str, envs: &[(std::ffi::OsString, std::ffi::OsString)]) {
    let out = Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .envs(envs.iter().map(|(k, v)| (k, v)))
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    eprintln!("child {test}:\n{text}");
    assert!(out.status.success(), "child {test} failed");
    assert!(text.contains("1 passed"), "child {test} did not run");
}

fn env_pair(k: &str, v: impl Into<std::ffi::OsString>) -> (std::ffi::OsString, std::ffi::OsString) {
    (k.into(), v.into())
}

/// A one-thread HTTP stub that answers every request with `status` and an
/// S3-style XML error body, or never answers when `status` is 0.
fn http_stub(status: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            if status == 0 {
                held.push(conn);
                continue;
            }
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                match conn.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
            let body = "<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code>\
                        <Message>Access Denied</Message></Error>";
            let reason = if status == 401 {
                "Unauthorized"
            } else {
                "Forbidden"
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/xml\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(resp.as_bytes());
        }
    });
    port
}

fn s3_cfg(port: u16, access: &str, secret: &str) -> DestinationConfig {
    DestinationConfig::S3 {
        endpoint: format!("http://127.0.0.1:{port}").parse().unwrap(),
        region: "us-east-1".into(),
        bucket: "aio-m4a-test".into(),
        prefix: "repo".into(),
        access_key: SecretString::from(access),
        secret_key: SecretString::from(secret),
    }
}

// ---------------------------------------------------------------- memory

#[test]
fn memory_backend_write_read_list_delete() {
    let op = opendal::Operator::new(opendal::services::Memory::default()).unwrap();
    let be = backend(op).expect("backend");
    be.create().unwrap();

    let a = id(1);
    let body: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
    be.write_bytes(FileType::Pack, &a, false, BytesList::from(body.clone()))
        .unwrap();
    be.write_bytes(
        FileType::Config,
        &Id::default(),
        false,
        BytesList::from(b"cfg".to_vec()),
    )
    .unwrap();

    assert_eq!(
        be.list_with_size(FileType::Pack).unwrap(),
        vec![(a, 70_000)]
    );
    assert_eq!(be.list_with_size(FileType::Config).unwrap().len(), 1);
    assert_eq!(
        be.read_full(FileType::Pack, &a).unwrap().as_ref(),
        &body[..]
    );
    assert_eq!(
        be.read_partial(FileType::Pack, &a, false, 1000, 4096)
            .unwrap()
            .as_ref(),
        &body[1000..5096]
    );

    be.remove(FileType::Pack, &a, false).unwrap();
    assert!(be.list_with_size(FileType::Pack).unwrap().is_empty());
    let err = be.read_full(FileType::Pack, &a).unwrap_err();
    assert_eq!(EngineError::from_rustic(&err), EngineError::NotFound);
}

// ---------------------------------------------------------------- fs

#[test]
fn fs_backend_creates_0700_repo_dir() {
    let tmp = short_tempdir();
    let root = tmp.path().join("a").join("repo");
    let cfg = DestinationConfig::Local { path: root.clone() };
    let be = backend(operator(&cfg, &tmp.path().join("cache")).unwrap()).unwrap();
    assert_eq!(mode(&root), 0o700, "repo dir mode");
    be.create().unwrap();
    let a = id(7);
    be.write_bytes(FileType::Pack, &a, false, BytesList::from(b"x".to_vec()))
        .unwrap();
    assert!(pack_path(&root, &a).is_file());
}

/// R-FSATOMIC: nothing appears under the final name until close.
#[test]
fn fs_write_not_visible_until_complete() {
    let tmp = short_tempdir();
    let root = tmp.path().join("repo");
    let op = operator(
        &DestinationConfig::Local { path: root.clone() },
        &tmp.path().join("c"),
    )
    .unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let a = id(9);
    let rel = format!("data/{}/{}", &a.to_hex()[0..2], &*a.to_hex());
    rt.block_on(async {
        let mut w = op.writer(&rel).await.unwrap();
        w.write(vec![1u8; 200_000]).await.unwrap();
        assert!(
            !pack_path(&root, &a).exists(),
            "final name visible mid-write"
        );
        w.close().await.unwrap();
    });
    assert_eq!(fs::metadata(pack_path(&root, &a)).unwrap().len(), 200_000);

    // An aborted write never shows up either.
    let b = id(10);
    let rel = format!("data/{}/{}", &b.to_hex()[0..2], &*b.to_hex());
    rt.block_on(async {
        let mut w = op.writer(&rel).await.unwrap();
        w.write(vec![2u8; 100_000]).await.unwrap();
        w.abort().await.unwrap();
    });
    assert!(
        !pack_path(&root, &b).exists(),
        "aborted write left a final file"
    );
}

const BIG: usize = 4 << 20;

/// Child entry: writes a 4 MiB pack through the real backend under a file
/// size limit (set by the parent with `ulimit -f`).
#[test]
fn fs_write_child() {
    let Some(root) = std::env::var_os("M4_TEST_CHILD_FS") else {
        return;
    };
    let root = PathBuf::from(root);
    let cfg = DestinationConfig::Local { path: root.clone() };
    let be = backend(operator(&cfg, &root.with_extension("cache")).unwrap()).unwrap();
    let a = id(42);
    let res = be.write_bytes(FileType::Pack, &a, false, BytesList::from(vec![5u8; BIG]));
    // Reached only when SIGXFSZ is ignored: the write must fail cleanly.
    assert!(res.is_err(), "write past the size limit must fail");
    assert!(
        !pack_path(&root, &a).exists(),
        "failed write left a final file"
    );
}

fn partial_temp_bytes(root: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![root.join(".tmp")];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let m = e.metadata().unwrap();
            if m.is_dir() {
                stack.push(e.path());
            } else {
                total += m.len();
            }
        }
    }
    total
}

/// R-FSATOMIC: a write that fails, or a process killed, after part of the
/// data hit the disk leaves nothing under the final name.
#[test]
fn fs_failed_write_leaves_no_final_file() {
    let tmp = short_tempdir();
    let exe = std::env::current_exe().unwrap();
    for (case, trap) in [("killed", ""), ("error", "trap '' XFSZ; ")] {
        let root = tmp.path().join(case);
        // Prepare the repo layout first, without a limit.
        let be = backend(
            operator(
                &DestinationConfig::Local { path: root.clone() },
                &tmp.path().join("c"),
            )
            .unwrap(),
        )
        .unwrap();
        be.create().unwrap();
        let script = format!("{trap}ulimit -f 1024; exec \"$0\" \"$@\"");
        let status = Command::new("/bin/sh")
            .arg("-c")
            .arg(script)
            .arg(&exe)
            .args([
                "fs_write_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("M4_TEST_CHILD_FS", &root)
            .status()
            .unwrap();
        let a = id(42);
        assert!(!pack_path(&root, &a).exists(), "{case}: final name exists");
        assert!(
            be.list_with_size(FileType::Pack).unwrap().is_empty(),
            "{case}: pack listed"
        );
        match case {
            "killed" => {
                use std::os::unix::process::ExitStatusExt;
                assert_eq!(
                    status.signal(),
                    Some(25),
                    "child should die of SIGXFSZ: {status:?}"
                );
                let partial = partial_temp_bytes(&root);
                assert!(
                    partial > 0 && partial < BIG as u64,
                    "killed mid-write: temp holds {partial} bytes"
                );
            }
            _ => assert!(status.success(), "error child failed: {status:?}"),
        }
    }
}

// ---------------------------------------------------------------- sftp

fn sftp_cfg(host_key: &str, key: &str) -> DestinationConfig {
    DestinationConfig::Sftp {
        host: "sftp.example.com".into(),
        port: 2222,
        user: "backup".into(),
        root: "/upload/repo".into(),
        private_key: SecretString::from(key),
        host_key: host_key.into(),
    }
}

/// Without the ssh environment applied at exec time, SFTP refuses to build
/// (it would otherwise run the system ssh with the user's own config).
#[test]
fn sftp_operator_fails_closed_without_ssh_env() {
    if std::env::var_os("M4_TEST_CHILD_SSH").is_some() {
        return;
    }
    let tmp = short_tempdir();
    let err = operator(&sftp_cfg(&fake_host_key(), &fake_private_key()), tmp.path()).unwrap_err();
    assert!(
        matches!(&err, EngineError::Io(m) if m.contains("ssh environment")),
        "{err:?}"
    );
}

/// Child entry: builds the SFTP operator inside the ssh environment and
/// checks the files it wrote (no network: opendal connects lazily).
#[test]
fn sftp_ssh_dir_child() {
    let Some(cache) = std::env::var_os("M4_TEST_CHILD_SSH") else {
        return;
    };
    let cache = PathBuf::from(cache);
    // Two destinations for the same host:port with different host keys
    // (I1: pins must never be shared between them).
    let (key_a, key_b) = (fake_private_key(), fake_private_key());
    let (hk_a, hk_b) = (fake_host_key(), fake_host_key());
    let _a = operator(&sftp_cfg(&hk_a, &key_a), &cache).expect("sftp operator a");
    let _b = operator(&sftp_cfg(&hk_b, &key_b), &cache).expect("sftp operator b");

    let dir = PathBuf::from(std::env::var_os("XDG_STATE_HOME").unwrap());
    assert!(dir.starts_with(cache.join("ssh")));
    assert_eq!(mode(&cache.join("ssh")), 0o700);
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join("bin")), 0o700);

    let mut confs: Vec<String> = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("dest-") && n.ends_with(".conf"))
        .collect();
    confs.sort();
    assert_eq!(confs.len(), 2, "one config block per destination");
    let config = dir.join("config");
    for (conf, (key, hk)) in confs.iter().zip([(&key_a, &hk_a), (&key_b, &hk_b)]) {
        let n = conf.trim_start_matches("dest-").trim_end_matches(".conf");
        let alias = format!("aio-dest-{n}");
        let key_file = dir.join(format!("key-{n}"));
        assert_eq!(mode(&key_file), 0o600);
        assert_eq!(&fs::read_to_string(&key_file).unwrap(), key);
        let kh = dir.join(format!("dest-{n}.known_hosts"));
        assert_eq!(mode(&kh), 0o600);
        assert_eq!(mode(&dir.join(conf)), 0o600);
        // Only this destination's key, under its own alias.
        assert_eq!(fs::read_to_string(&kh).unwrap(), format!("{alias} {hk}\n"));

        // What ssh itself resolves for the alias (no network: -G).
        let out = Command::new("/usr/bin/ssh")
            .arg("-F")
            .arg(&config)
            .args(["-G", &alias])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "ssh -G: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let eff = String::from_utf8_lossy(&out.stdout).to_string();
        for want in [
            "hostname sftp.example.com".to_string(),
            "port 2222".to_string(),
            format!("hostkeyalias {alias}"),
            format!("userknownhostsfile {}", kh.display()),
            "globalknownhostsfile /dev/null".to_string(),
            "stricthostkeychecking true".to_string(),
            "batchmode yes".to_string(),
            "identitiesonly yes".to_string(),
            "forwardagent no".to_string(),
            "identityagent none".to_string(),
            "passwordauthentication no".to_string(),
        ] {
            assert!(
                eff.lines().any(|l| l == want),
                "{alias}: ssh -G lacks {want:?}"
            );
        }
    }
    // Any other name trusts no host key at all.
    let out = Command::new("/usr/bin/ssh")
        .arg("-F")
        .arg(&config)
        .args(["-G", "sftp.example.com"])
        .output()
        .unwrap();
    let eff = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        eff.lines().any(|l| l == "userknownhostsfile /dev/null"),
        "{eff}"
    );

    let text = fs::read_to_string(&config).unwrap();
    assert_eq!(mode(&config), 0o600);
    assert!(
        text.lines()
            .any(|l| l.trim() == format!("ControlPath \"{}/cm-%C\"", dir.display())),
        "{text}"
    );

    let shim = dir.join("bin").join("ssh");
    assert_eq!(mode(&shim), 0o700);
    assert_eq!(
        fs::read_to_string(&shim).unwrap(),
        format!(
            "#!/bin/sh\nexec /usr/bin/ssh -F '{}' \"$@\"\n",
            config.display()
        )
    );

    ssh_cleanup(&cache).unwrap();
    assert!(!dir.exists(), "cleanup removes the job dir");
}

#[test]
fn sftp_ssh_dir_written_0700_files_0600_strict_config_and_shim() {
    if std::env::var_os("M4_TEST_CHILD_SSH").is_some() {
        return;
    }
    let tmp = short_tempdir();
    let cache = tmp.path().to_path_buf();
    let ssh = cache.join("ssh");
    fs::create_dir_all(&ssh).unwrap();
    // Stale dirs from dead jobs: one whose lock is free, one with no lock
    // and an old mtime. A dir whose lock is held stays.
    let dead = ssh.join("deadjob");
    fs::create_dir_all(&dead).unwrap();
    fs::write(dead.join("lock"), b"").unwrap();
    fs::write(dead.join("key-0"), b"stale").unwrap();
    let old = ssh.join("oldjob");
    fs::create_dir_all(&old).unwrap();
    fs::File::open(&old)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(7200))
        .unwrap();
    let live = ssh.join("livejob");
    fs::create_dir_all(&live).unwrap();
    let held = fs::File::create(live.join("lock")).unwrap();
    held.lock().unwrap();

    let env = ssh_env(&cache).unwrap();
    let mut envs = env.vars.clone();
    envs.push(env_pair("M4_TEST_CHILD_SSH", &cache));
    run_child("sftp_ssh_dir_child", &envs);

    assert!(!dead.exists(), "stale dir with a free lock is swept");
    assert!(!old.exists(), "old lock-less dir is swept");
    assert!(live.exists(), "dir with a held lock is kept");
    drop(held);
}

/// Live SFTP: `M4_TEST_SFTP=host:port`, `M4_TEST_SFTP_USER`,
/// `M4_TEST_SFTP_KEY_FILE` (unencrypted private key) and
/// `M4_TEST_SFTP_HOST_KEY_FILE` (`<type> <base64>`, e.g. from ssh-keyscan).
#[test]
fn sftp_live_roundtrip() {
    if std::env::var_os("M4_TEST_CHILD_SSH").is_some() {
        return;
    }
    let Ok(target) = std::env::var("M4_TEST_SFTP") else {
        eprintln!("sftp_live_roundtrip: skipped (M4_TEST_SFTP not set)");
        return;
    };
    let _ = target;
    let tmp = short_tempdir();
    let env = ssh_env(tmp.path()).unwrap();
    let mut envs = env.vars.clone();
    envs.push(env_pair("M4_TEST_CHILD_SSH_LIVE", tmp.path()));
    run_child("sftp_live_child", &envs);
}

fn live_sftp_cfg(host_key: &str) -> DestinationConfig {
    let target = std::env::var("M4_TEST_SFTP").unwrap();
    let (host, port) = target.rsplit_once(':').expect("host:port");
    DestinationConfig::Sftp {
        host: host.into(),
        port: port.parse().unwrap(),
        user: std::env::var("M4_TEST_SFTP_USER").unwrap_or_else(|_| "backup".into()),
        root: format!("/upload/m4-{}", rand_hex(4)),
        private_key: SecretString::from(
            fs::read_to_string(std::env::var("M4_TEST_SFTP_KEY_FILE").unwrap()).unwrap(),
        ),
        host_key: host_key.into(),
    }
}

#[test]
fn sftp_live_child() {
    let Some(cache) = std::env::var_os("M4_TEST_CHILD_SSH_LIVE") else {
        return;
    };
    let cache = PathBuf::from(cache);
    let host_key = fs::read_to_string(std::env::var("M4_TEST_SFTP_HOST_KEY_FILE").unwrap())
        .unwrap()
        .trim()
        .to_string();

    // A valid but different host key must fail: proves our known_hosts and
    // strict checking are what ssh uses.
    let other = cache.join("other-host-key");
    let st = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&other)
        .status()
        .unwrap();
    assert!(st.success());
    let other_pub = fs::read_to_string(other.with_extension("pub")).unwrap();
    let wrong = backend(operator(&live_sftp_cfg(other_pub.trim()), &cache).unwrap()).unwrap();
    let err = wrong.list_with_size(FileType::Config).unwrap_err();
    let err = EngineError::from_rustic(&err);
    eprintln!("wrong host key: {err}");
    assert!(
        matches!(err, EngineError::Auth(_)),
        "wrong host key gave {err:?}"
    );

    // The right host key with a key the server does not know: Auth too.
    let mut bad_key = live_sftp_cfg(&host_key);
    if let DestinationConfig::Sftp { private_key, .. } = &mut bad_key {
        *private_key = SecretString::from(fs::read_to_string(&other).unwrap());
    }
    let err = backend(operator(&bad_key, &cache).unwrap())
        .unwrap()
        .list_with_size(FileType::Config)
        .unwrap_err();
    let err = EngineError::from_rustic(&err);
    eprintln!("unknown private key: {err}");
    assert!(
        matches!(err, EngineError::Auth(_)),
        "unknown key gave {err:?}"
    );

    roundtrip(&backend(operator(&live_sftp_cfg(&host_key), &cache).unwrap()).unwrap());

    // After a trusted destination was built, the wrong key is still not
    // trusted (pins are per destination, never a union).
    let again = backend(operator(&live_sftp_cfg(other_pub.trim()), &cache).unwrap())
        .unwrap()
        .list_with_size(FileType::Config)
        .unwrap_err();
    let again = EngineError::from_rustic(&again);
    assert!(
        matches!(&again, EngineError::Auth(m) if m.contains("HOST IDENTIFICATION")),
        "{again:?}"
    );
    ssh_cleanup(&cache).unwrap();
}

/// create, then 24 concurrent 300 KiB writes (more than sshd's default
/// MaxStartups of 10), list, partial read, remove.
fn roundtrip(be: &Arc<dyn WriteBackend>) {
    be.create().unwrap();
    let ids: Vec<Id> = (0..24u8).map(|i| id(i * 3)).collect();
    std::thread::scope(|s| {
        for (i, a) in ids.iter().enumerate() {
            let be = be.clone();
            s.spawn(move || {
                let body = vec![i as u8; 300 * 1024];
                be.write_bytes(FileType::Pack, a, false, BytesList::from(body))
                    .unwrap();
            });
        }
    });
    let mut listed = be.list_with_size(FileType::Pack).unwrap();
    listed.sort();
    let mut want: Vec<_> = ids.iter().map(|a| (*a, 300 * 1024)).collect();
    want.sort();
    assert_eq!(listed, want);
    let part = be
        .read_partial(FileType::Pack, &ids[5], false, 100, 50)
        .unwrap();
    assert_eq!(part.as_ref(), &[5u8; 50][..]);
    for a in &ids {
        be.remove(FileType::Pack, a, false).unwrap();
    }
    assert!(be.list_with_size(FileType::Pack).unwrap().is_empty());
}

// ---------------------------------------------------------------- webdav

/// Live WebDAV: `M4_TEST_WEBDAV=http://host:port`, `M4_TEST_WEBDAV_USER`,
/// `M4_TEST_WEBDAV_PASS_FILE`.
#[test]
fn webdav_live_roundtrip() {
    let Ok(endpoint) = std::env::var("M4_TEST_WEBDAV") else {
        eprintln!("webdav_live_roundtrip: skipped (M4_TEST_WEBDAV not set)");
        return;
    };
    let pass = fs::read_to_string(std::env::var("M4_TEST_WEBDAV_PASS_FILE").unwrap()).unwrap();
    let cfg = |password: &str| DestinationConfig::WebDav {
        endpoint: endpoint.parse().unwrap(),
        root: format!("/m4-{}", rand_hex(4)),
        user: std::env::var("M4_TEST_WEBDAV_USER").unwrap_or_else(|_| "backup".into()),
        password: SecretString::from(password),
    };
    let tmp = short_tempdir();
    let bad = rand_hex(12);
    let wrong = backend(operator(&cfg(&bad), tmp.path()).unwrap()).unwrap();
    let err = EngineError::from_rustic(&wrong.list_with_size(FileType::Config).unwrap_err());
    eprintln!("wrong password: {err}");
    assert!(
        matches!(&err, EngineError::Auth(m) if !m.contains(&bad)),
        "{err:?}"
    );

    roundtrip(&backend(operator(&cfg(pass.trim_end()), tmp.path()).unwrap()).unwrap());
}

// ---------------------------------------------------------------- auth + redaction

#[test]
fn s3_403_maps_to_auth() {
    let port = http_stub(403);
    let (access, secret) = (format!("AK{}", rand_hex(8)), rand_hex(20));
    let tmp = short_tempdir();
    let be = backend(operator(&s3_cfg(port, &access, &secret), tmp.path()).unwrap()).unwrap();
    let t0 = Instant::now();
    let err = be.list_with_size(FileType::Snapshot).unwrap_err();
    let err = EngineError::from_rustic(&err);
    eprintln!("{err}");
    let EngineError::Auth(msg) = &err else {
        panic!("expected Auth, got {err:?}");
    };
    assert!(
        !msg.contains(&access) && !msg.contains(&secret),
        "secret in {msg}"
    );
    assert!(!msg.contains('?'), "query string not stripped: {msg}");
    assert!(
        t0.elapsed() < Duration::from_secs(10),
        "403 must not be retried"
    );
    // The RusticError chain carries only the redacted message.
    let chain = rustic_chain(&be.list_with_size(FileType::Snapshot).unwrap_err());
    assert!(
        !chain.contains("list-type="),
        "raw URI in the error chain: {chain}"
    );
}

fn rustic_chain(err: &rustic_core::RusticError) -> String {
    let mut out = err.to_string();
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    while let Some(e) = cur {
        out.push_str(&format!(" | {e} | {e:?}"));
        cur = e.source();
    }
    out
}

#[test]
fn webdav_401_maps_to_auth() {
    let port = http_stub(401);
    let tmp = short_tempdir();
    let user = format!("u{}", rand_hex(3));
    let pass = rand_hex(10);
    let cfg = DestinationConfig::WebDav {
        endpoint: format!("http://127.0.0.1:{port}/dav").parse().unwrap(),
        root: "/repo".into(),
        user,
        password: SecretString::from(pass.as_str()),
    };
    let be = backend(operator(&cfg, tmp.path()).unwrap()).unwrap();
    let err = EngineError::from_rustic(&be.list_with_size(FileType::Config).unwrap_err());
    assert!(
        matches!(&err, EngineError::Auth(m) if !m.contains(&pass)),
        "{err:?}"
    );
}

#[test]
fn config_debug_redacts_secrets() {
    let (a, s, k, p) = (rand_hex(10), rand_hex(20), fake_private_key(), rand_hex(12));
    let cfgs = [
        s3_cfg(9, &a, &s),
        sftp_cfg(&fake_host_key(), &k),
        DestinationConfig::WebDav {
            endpoint: "https://dav.example.com/remote.php/dav".parse().unwrap(),
            root: "/r".into(),
            user: "u".into(),
            password: SecretString::from(p.as_str()),
        },
        DestinationConfig::Local {
            path: "/srv/backup".into(),
        },
    ];
    for cfg in &cfgs {
        let dbg = format!("{cfg:?} {cfg:#?}");
        for secret in [&a, &s, &p] {
            assert!(!dbg.contains(secret.as_str()), "secret in {dbg}");
        }
        assert!(!dbg.contains("PRIVATE KEY"), "key in {dbg}");
    }
}

#[test]
fn http_urls_with_credentials_or_query_are_rejected() {
    let tmp = short_tempdir();
    let (user, pw, sig) = (rand_hex(4), rand_hex(8), rand_hex(8));
    for url in [
        format!("https://{user}:{pw}@s3.example.com"),
        format!("https://s3.example.com/?X-Amz-Signature={sig}"),
    ] {
        let cfg = DestinationConfig::S3 {
            endpoint: url.parse().unwrap(),
            region: "auto".into(),
            bucket: "b".into(),
            prefix: String::new(),
            access_key: SecretString::from(rand_hex(4)),
            secret_key: SecretString::from(rand_hex(8)),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(&pw) && !dbg.contains(&sig), "{dbg}");
        let err = operator(&cfg, tmp.path()).unwrap_err();
        let EngineError::Io(msg) = &err else {
            panic!("{err:?}")
        };
        assert!(!msg.contains(&pw) && !msg.contains(&sig), "{msg}");
    }
}
