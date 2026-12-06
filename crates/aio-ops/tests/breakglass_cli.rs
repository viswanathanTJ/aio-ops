//! The break-glass commands: `allowlist` and `user`. Run as a normal user, so
//! the privilege drop is a no-op; the root behaviour is checked in the
//! container (`deploy/test/agent-root.sh`).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use aio_ops_auth::enrol;
use assert_cmd::cargo::cargo_bin;
use regex::Regex;

const PORT_PLACEHOLDER: u16 = 8484;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn base(dir: &Path, port: u16) -> Command {
    let mut c = Command::new(cargo_bin("aio-ops"));
    c.env("AIO_OPS_DATA_DIR", dir.join("data"))
        .env("AIO_OPS_PUBLIC_URL", format!("http://localhost:{port}"))
        .env("AIO_OPS_AGENT_SOCKET", dir.join("agent.sock"))
        .env("AIO_OPS_SERVER_USER", "aio-ops-e2e-nonexistent")
        .env_remove("SUDO_USER")
        .env_remove("RUST_LOG");
    c
}

fn cli(dir: &Path, args: &[&str]) -> Output {
    base(dir, PORT_PLACEHOLDER).args(args).output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Opens the data dir's database directly, creating it first if needed.
fn with_db<T>(dir: &Path, f: impl AsyncFnOnce(aio_ops_db::sqlx::SqlitePool) -> T) -> T {
    rt().block_on(async {
        std::fs::create_dir_all(dir.join("data")).unwrap();
        let db = aio_ops_db::open(&dir.join("data").join("aio-ops.db"))
            .await
            .unwrap();
        f(db).await
    })
}

fn seed_owner(dir: &Path) {
    with_db(dir, async |db| {
        for sql in [
            "INSERT INTO users (id, username, display_name, role, created_at) \
             VALUES ('u1', 'owner', 'Owner', 'owner', 1800000000)",
            "INSERT INTO passkeys (id, user_id, credential_id, passkey, name, created_at) \
             VALUES ('p1', 'u1', x'01', '{}', 'k', 1)",
            "INSERT INTO recovery_codes (id, user_id, code_hash) VALUES ('r1', 'u1', x'02')",
            "INSERT INTO sessions (id, token_hash, user_id, created_at, last_seen_at, expires_at) \
             VALUES ('s1', x'03', 'u1', 1, 1, 4000000000)",
        ] {
            aio_ops_db::sqlx::query(sql).execute(&db).await.unwrap();
        }
    });
}

#[test]
fn allowlist_add_list_remove() {
    let dir = tempfile::tempdir().unwrap();
    let empty = cli(dir.path(), &["allowlist", "list"]);
    assert_eq!(empty.status.code(), Some(0), "{empty:?}");
    assert_eq!(
        stdout(&empty),
        "The allowlist is empty: every IP is allowed.\n"
    );

    let add = cli(
        dir.path(),
        &["allowlist", "add", "203.0.113.9/24", "--note", "  office  "],
    );
    assert_eq!(add.status.code(), Some(0), "{add:?}");
    assert_eq!(stdout(&add), "Added 203.0.113.0/24\n");
    assert!(add.stderr.is_empty(), "{add:?}");
    let add2 = cli(dir.path(), &["allowlist", "add", "198.51.100.4"]);
    assert_eq!(stdout(&add2), "Added 198.51.100.4/32\n");

    let dup = cli(dir.path(), &["allowlist", "add", "203.0.113.0/24"]);
    assert_eq!(dup.status.code(), Some(1), "{dup:?}");
    assert!(stderr(&dup).contains("already on the list"), "{dup:?}");

    let list = cli(dir.path(), &["allowlist", "list"]);
    let out = stdout(&list);
    let re = Regex::new(
        r"^203\.0\.113\.0/24\toffice\t\d{4}-\d\d-\d\dT[\d:]+Z\n198\.51\.100\.4/32\t\t\d{4}-\d\d-\d\dT[\d:]+Z\n$",
    )
    .unwrap();
    assert!(re.is_match(&out), "{out:?}");

    // Remove by range (any form that parses to it), then by id.
    let rm = cli(dir.path(), &["allowlist", "remove", "203.0.113.77/24"]);
    assert_eq!(rm.status.code(), Some(0), "{rm:?}");
    assert_eq!(stdout(&rm), "Removed 203.0.113.0/24\n");
    let id: String = with_db(dir.path(), async |db| {
        aio_ops_db::sqlx::query_scalar("SELECT id FROM allowlist")
            .fetch_one(&db)
            .await
            .unwrap()
    });
    let rm = cli(dir.path(), &["allowlist", "remove", &id]);
    assert_eq!(stdout(&rm), "Removed 198.51.100.4/32\n");
    let rm = cli(dir.path(), &["allowlist", "remove", "198.51.100.4"]);
    assert_eq!(rm.status.code(), Some(1), "{rm:?}");
    assert!(stderr(&rm).contains("No allowlist entry"), "{rm:?}");
}

#[test]
fn allowlist_add_rejects_garbage_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    let out = cli(dir.path(), &["allowlist", "add", "not-an-ip"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        stderr(&out)
            .contains("Enter an IP address or CIDR range, like 203.0.113.7 or 203.0.113.0/24."),
        "{out:?}"
    );
    let long = "x".repeat(201);
    let out = cli(
        dir.path(),
        &["allowlist", "add", "203.0.113.7", "--note", &long],
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(stderr(&out).contains("at most 200 characters"), "{out:?}");
    let list = cli(dir.path(), &["allowlist", "list"]);
    assert!(stdout(&list).contains("is empty"));
}

#[test]
fn allowlist_rows_audited_as_cli() {
    let dir = tempfile::tempdir().unwrap();
    let add = base(dir.path(), 8484)
        .env("SUDO_USER", "alice")
        .args(["allowlist", "add", "203.0.113.7", "--note", "n"])
        .output()
        .unwrap();
    assert_eq!(add.status.code(), Some(0), "{add:?}");
    let rm = base(dir.path(), 8484)
        .env("SUDO_USER", "alice")
        .args(["allowlist", "remove", "203.0.113.7"])
        .output()
        .unwrap();
    assert_eq!(rm.status.code(), Some(0), "{rm:?}");
    let rows: Vec<(String, String, Option<String>, String)> = with_db(dir.path(), async |db| {
        aio_ops_db::sqlx::query_as(
            "SELECT action, actor_kind, actor_id, summary FROM audit_log ORDER BY seq",
        )
        .fetch_all(&db)
        .await
        .unwrap()
    });
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].0, "allowlist.added");
    assert_eq!(rows[1].0, "allowlist.removed");
    for (_, kind, actor, summary) in &rows {
        assert_eq!(kind, "cli");
        assert_eq!(actor.as_deref(), Some("alice"));
        assert!(summary.contains("203.0.113.7/32"), "{summary}");
    }
}

fn http_get(port: u16, path: &str, xff: &str) -> Option<u16> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(300)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    write!(
        s,
        "GET {path} HTTP/1.0\r\nHost: localhost\r\nX-Forwarded-For: {xff}\r\n\r\n"
    )
    .ok()?;
    let mut text = String::new();
    s.read_to_string(&mut text).ok()?;
    text.split_whitespace().nth(1)?.parse().ok()
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn allowlist_add_while_server_running_takes_effect() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let child = base(dir.path(), port)
        .arg("server")
        .env("AIO_OPS_LISTEN", format!("127.0.0.1:{port}"))
        .env("AIO_OPS_TRUSTED_PROXIES", "127.0.0.1/32")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut server = Server(child);
    let deadline = Instant::now() + Duration::from_secs(20);
    while http_get(port, "/api/health", "198.51.100.9") != Some(200) {
        assert!(Instant::now() < deadline, "server did not become healthy");
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "server exited early"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    let run = |args: &[&str]| {
        let mut c = base(dir.path(), port);
        c.args(args).output().unwrap()
    };
    assert_eq!(
        run(&["allowlist", "add", "203.0.113.7"]).status.code(),
        Some(0)
    );
    assert_eq!(http_get(port, "/api/health", "198.51.100.9"), Some(403));
    assert_eq!(http_get(port, "/api/health", "203.0.113.7"), Some(200));
    assert_eq!(
        run(&["allowlist", "add", "198.51.100.9"]).status.code(),
        Some(0)
    );
    assert_eq!(http_get(port, "/api/health", "198.51.100.9"), Some(200));
}

#[test]
fn user_list_shows_owner() {
    let dir = tempfile::tempdir().unwrap();
    seed_owner(dir.path());
    let out = cli(dir.path(), &["user", "list"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = stdout(&out);
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap().split_whitespace().collect();
    assert_eq!(
        header,
        [
            "USERNAME", "ROLE", "PASSKEYS", "PASSWORD", "TOTP", "CREATED"
        ]
    );
    let row: Vec<&str> = lines.next().unwrap().split_whitespace().collect();
    assert_eq!(&row[..5], ["owner", "owner", "1", "no", "no"], "{text}");
    assert!(row[5].starts_with("2027-"), "{text}");
    assert!(lines.next().is_none());
}

#[test]
fn reset_passkeys_prints_link_and_revokes() {
    let dir = tempfile::tempdir().unwrap();
    seed_owner(dir.path());
    let out = base(dir.path(), 8484)
        .env("SUDO_USER", "alice")
        .args(["user", "reset-passkeys", "Owner"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let text = stdout(&out);
    let re = Regex::new(
        r"^Enrolment link \(valid 30 minutes, single use\): http://localhost:8484/enrol\?token=([A-Za-z0-9_-]{43})\n$",
    )
    .unwrap();
    let token = re.captures(&text).unwrap_or_else(|| panic!("{text:?}"))[1].to_owned();

    with_db(dir.path(), async |db| {
        let mut c = db.acquire().await.unwrap();
        let now = aio_ops_auth::token::now_unix(&aio_ops_core::SystemClock);
        let (_, user) = enrol::check(&mut c, &token, now).await.unwrap().unwrap();
        assert_eq!(user, "u1");
        let n = |sql: &'static str| aio_ops_db::sqlx::query_scalar::<_, i64>(sql);
        assert_eq!(
            n("SELECT COUNT(*) FROM passkeys")
                .fetch_one(&mut *c)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            n("SELECT COUNT(*) FROM recovery_codes")
                .fetch_one(&mut *c)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            n("SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL")
                .fetch_one(&mut *c)
                .await
                .unwrap(),
            0
        );
        let row: (String, String, Option<String>) = aio_ops_db::sqlx::query_as(
            "SELECT action, actor_kind, actor_id FROM audit_log ORDER BY seq DESC LIMIT 1",
        )
        .fetch_one(&mut *c)
        .await
        .unwrap();
        assert_eq!(
            row,
            (
                "user.passkeys_reset".into(),
                "cli".into(),
                Some("alice".into())
            )
        );
        let by: String = aio_ops_db::sqlx::query_scalar("SELECT created_by FROM enrolment_links")
            .fetch_one(&mut *c)
            .await
            .unwrap();
        assert_eq!(by, "alice");
    });
}

#[test]
fn reset_unknown_user_exit_1() {
    let dir = tempfile::tempdir().unwrap();
    let out = cli(dir.path(), &["user", "reset-passkeys", "nobody"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(stderr(&out), "No user named nobody.\n");
    assert!(out.stdout.is_empty());
}
