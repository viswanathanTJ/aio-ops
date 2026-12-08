// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `aio-ops vault init|status|recover` as a normal user. The root paths
//! (credential creation, rotation, recovery with a real kit, a bad kit
//! checksum) run in the systemd container: `make m3-container-test`
//! (`deploy/test/m3/run.sh`).

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use aio_ops_vault::crypto::Key32;
use aio_ops_vault::keyring;
use aio_ops_vault::kit::encode_kit;
use assert_cmd::cargo::cargo_bin;

fn base(dir: &Path) -> Command {
    let mut c = Command::new(cargo_bin("aio-ops"));
    c.env("AIO_OPS_DATA_DIR", dir.join("data"))
        .env("AIO_OPS_PUBLIC_URL", "http://localhost:8484")
        .env("AIO_OPS_AGENT_SOCKET", dir.join("agent.sock"))
        .env("AIO_OPS_SERVER_USER", "aio-ops-e2e-nonexistent")
        .env_remove("SUDO_USER")
        .env_remove("RUST_LOG");
    c
}

fn run(dir: &Path, args: &[&str], stdin: &[u8]) -> Output {
    let mut child = base(dir)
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

fn text(o: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn is_root() -> bool {
    nix::unistd::geteuid().is_root()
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

#[test]
fn status_prints_state_on_fresh_db() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(dir.path(), &["vault", "status"], b"");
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
    with_db(dir.path(), async |db| {
        let mut c = db.acquire().await.unwrap();
        let keys = keyring::init(&mut c, &Key32::random(), 1_800_000_000, "system")
            .await
            .unwrap();
        let out = keys.mk_id().to_owned();
        aio_ops_db::sqlx::query(
            "INSERT INTO sealed_secrets \
             (owner_kind, owner_id, field, version, sealed, format, created_at, created_by) \
             VALUES ('registry', 'r1', 'password', 1, x'00', 'stub/v1', 1, 'system')",
        )
        .execute(&mut *c)
        .await
        .unwrap();
        out
    });
    let out = run(dir.path(), &["vault", "status"], b"");
    let (so, se) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{so}{se}");
    assert!(so.contains("State: needs_recovery_kit"), "{so}");
    assert!(so.contains("Stub rows: 1"), "{so}");

    with_db(dir.path(), async |db| {
        let mut c = db.acquire().await.unwrap();
        // The status reads the database only: any unlock key opens nothing here.
        aio_ops_db::sqlx::query(
            "UPDATE vault_meta SET state = 'ready', recovery_kit_at = 1800000000",
        )
        .execute(&mut *c)
        .await
        .unwrap();
    });
    let (so, _) = text(&run(dir.path(), &["vault", "status"], b""));
    assert!(so.contains("State: ready"), "{so}");
    assert!(so.contains("Recovery kit: 2027-01-15T08:00:00Z"), "{so}");
}

#[test]
fn init_refuses_non_root() {
    if is_root() {
        eprintln!("skipping init_refuses_non_root: running as root");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for args in [
        &["vault", "init"][..],
        &["vault", "init", "--rotate-unlock"],
    ] {
        let out = run(dir.path(), args, b"");
        let (so, se) = text(&out);
        assert_eq!(out.status.code(), Some(1), "{so}{se}");
        assert_eq!(se, "Run this with sudo.\n");
        assert!(so.is_empty(), "{so}");
    }
    assert!(!dir.path().join("data").exists(), "nothing was created");
}

#[test]
fn recover_refuses_non_root_without_reading_the_kit() {
    if is_root() {
        eprintln!("skipping recover_refuses_non_root_without_reading_the_kit: running as root");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let kit = encode_kit(&Key32::random());
    let out = run(dir.path(), &["vault", "recover"], kit.as_bytes());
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
