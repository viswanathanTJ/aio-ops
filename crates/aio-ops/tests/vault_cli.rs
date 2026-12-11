// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `aio-ops vault init|status|recover` from the command line. The refusal
//! tests always run unprivileged: as root they run the binary as `nobody`
//! through `setpriv`. The root paths (credential creation, rotation,
//! recovery with a real kit, a bad kit checksum) run in the systemd
//! container: `make m3-container-test` (`deploy/test/m3/run.sh`).

use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use assert_cmd::cargo::cargo_bin;

fn is_root() -> bool {
    std::fs::metadata("/proc/self").unwrap().uid() == 0
}

fn env(c: &mut Command, dir: &Path) {
    c.env("AIO_OPS_DATA_DIR", dir.join("data"))
        .env("AIO_OPS_PUBLIC_URL", "http://localhost:8484")
        .env("AIO_OPS_AGENT_SOCKET", dir.join("agent.sock"))
        .env("AIO_OPS_SERVER_USER", "aio-ops-e2e-nonexistent")
        .env_remove("SUDO_USER")
        .env_remove("RUST_LOG");
}

fn base(dir: &Path) -> Command {
    let mut c = Command::new(cargo_bin("aio-ops"));
    env(&mut c, dir);
    c
}

/// The binary run as an unprivileged user. As root that is `nobody` via
/// `setpriv`, on a world-readable copy of the binary (the build directory may
/// sit in a private home).
fn unprivileged(dir: &Path) -> Command {
    if !is_root() {
        return base(dir);
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let bin: PathBuf = dir.join("aio-ops");
    std::fs::copy(cargo_bin("aio-ops"), &bin).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut c = Command::new("setpriv");
    c.args(["--reuid=65534", "--regid=65534", "--clear-groups", "--"])
        .arg(&bin);
    env(&mut c, dir);
    c
}

fn feed(mut cmd: Command, args: &[&str], stdin: &[u8]) -> Output {
    let mut child = cmd
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The command may exit before reading: a broken pipe is fine.
    let _ = child.stdin.take().unwrap().write_all(stdin);
    child.wait_with_output().unwrap()
}

fn run(dir: &Path, args: &[&str]) -> Output {
    feed(base(dir), args, b"")
}

fn text(o: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn with_db<T>(dir: &Path, f: impl AsyncFnOnce(aio_ops_db::sqlx::SqlitePool) -> T) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            std::fs::create_dir_all(dir.join("data")).unwrap();
            let db = aio_ops_db::open(&dir.join("data").join("aio-ops.db"))
                .await
                .unwrap();
            f(db).await
        })
}

/// 32 bytes from the OS, as hex: run-time fixture material, never a literal.
fn random_hex() -> String {
    let mut b = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
        .unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn status_prints_state_on_fresh_db() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(dir.path(), &["vault", "status"]);
    let (so, se) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{so}{se}");
    assert!(so.contains("State: not_set_up"), "{so}");
    assert!(so.contains("Mode: auto"), "{so}");
    assert!(so.contains("Recovery kit: none"), "{so}");
    assert!(so.contains("Stub rows: 0"), "{so}");
}

#[test]
fn status_reports_keyring_state_kit_date_and_stub_rows() {
    let dir = tempfile::tempdir().unwrap();
    // The status reads the meta row only; its key material is never opened.
    let (mk, sk, verifier) = (random_hex(), random_hex(), random_hex());
    with_db(dir.path(), async |db| {
        let verifier: Vec<u8> = (0..verifier.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&verifier[i..i + 2], 16).unwrap())
            .collect();
        aio_ops_db::sqlx::query(
            "INSERT INTO vault_meta (id, state, mode, mk_id, sk_id, mk_verifier, created_at) \
             VALUES (1, 'needs_recovery_kit', 'auto', ?, ?, ?, 1800000000)",
        )
        .bind(&mk)
        .bind(&sk)
        .bind(verifier)
        .execute(&db)
        .await
        .unwrap();
        for (format, version) in [("stub/v1", 1), ("other/v1", 2)] {
            aio_ops_db::sqlx::query(
                "INSERT INTO sealed_secrets \
                 (owner_kind, owner_id, field, version, sealed, format, created_at, created_by) \
                 VALUES ('registry', 'r1', 'password', ?, x'00', ?, 1, 'system')",
            )
            .bind(version)
            .bind(format)
            .execute(&db)
            .await
            .unwrap();
        }
    });
    let out = run(dir.path(), &["vault", "status"]);
    let (so, se) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{so}{se}");
    assert!(so.contains("State: needs_recovery_kit"), "{so}");
    assert!(so.contains("Stub rows: 1"), "only stub/v1 rows count: {so}");

    with_db(dir.path(), async |db| {
        aio_ops_db::sqlx::query(
            "UPDATE vault_meta SET state = 'ready', recovery_kit_at = 1800000000",
        )
        .execute(&db)
        .await
        .unwrap();
    });
    let (so, _) = text(&run(dir.path(), &["vault", "status"]));
    assert!(so.contains("State: ready"), "{so}");
    assert!(so.contains("Recovery kit: 2027-01-15T08:00:00Z"), "{so}");
}

#[test]
fn init_refuses_non_root() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        &["vault", "init"][..],
        &["vault", "init", "--rotate-unlock"],
    ] {
        let out = feed(unprivileged(dir.path()), args, b"");
        let (so, se) = text(&out);
        assert_eq!(out.status.code(), Some(1), "{so}{se}");
        assert_eq!(se, "Run this with sudo.\n");
        assert!(so.is_empty(), "{so}");
    }
    assert!(!dir.path().join("data").exists(), "nothing was created");
}

#[test]
fn recover_refuses_non_root_without_reading_the_kit() {
    let dir = tempfile::tempdir().unwrap();
    // Kit-shaped text made at run time; the refusal comes before any read.
    let kit = random_hex()[..54].to_uppercase();
    let out = feed(
        unprivileged(dir.path()),
        &["vault", "recover"],
        kit.as_bytes(),
    );
    let (so, se) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{so}{se}");
    assert_eq!(se, "Run this with sudo.\n");
    assert!(so.is_empty(), "{so}");
    assert!(!dir.path().join("data").exists(), "nothing was created");
}

#[test]
fn vault_help_lists_the_three_commands_only() {
    let out = base(Path::new("/nonexistent"))
        .args(["vault", "--help"])
        .output()
        .unwrap();
    let (so, _) = text(&out);
    for cmd in ["init", "status", "recover"] {
        assert!(so.contains(&format!("  {cmd} ")), "{so}");
    }
    assert!(!so.contains("rotate-unlock-child"), "{so}");
}
