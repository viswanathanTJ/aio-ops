use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aio_ops_audit::{Audit, LocalKey};
use aio_ops_core::SystemClock;
use assert_cmd::cargo::cargo_bin;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn server_cmd(dir: &Path, port: u16) -> Command {
    let mut c = Command::new(cargo_bin("aio-ops"));
    c.arg("server")
        .env("AIO_OPS_DATA_DIR", dir.join("data"))
        .env("AIO_OPS_LISTEN", format!("127.0.0.1:{port}"))
        .env("AIO_OPS_PUBLIC_URL", format!("http://localhost:{port}"))
        .env("AIO_OPS_AGENT_SOCKET", dir.join("agent.sock"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn http_get(port: u16, path: &str) -> Option<(u16, String)> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(300)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    write!(s, "GET {path} HTTP/1.0\r\nHost: localhost\r\n\r\n").ok()?;
    let mut text = String::new();
    s.read_to_string(&mut text).ok()?;
    let status = text.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, text))
}

fn wait_for_health(child: &mut Child, port: u16) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("server exited early: {status}");
        }
        if matches!(http_get(port, "/api/health"), Some((200, _))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    panic!("server did not become healthy");
}

/// Collects the child's stdout on a thread so the pipe never fills.
fn drain_stdout(child: &mut Child) -> Arc<Mutex<String>> {
    let out = Arc::new(Mutex::new(String::new()));
    let mut pipe = child.stdout.take().unwrap();
    let sink = out.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = pipe.read(&mut buf) {
            if n == 0 {
                break;
            }
            sink.lock()
                .unwrap()
                .push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    });
    out
}

#[test]
fn server_cli_rejects_plain_http_public_url() {
    let dir = tempfile::tempdir().unwrap();
    let out = server_cmd(dir.path(), free_port())
        .env("AIO_OPS_PUBLIC_URL", "http://1.2.3.4:8484")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("AIO_OPS_PUBLIC_URL"));
}

#[test]
fn server_cli_starts_and_audits() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let mut child = server_cmd(dir.path(), port).spawn().unwrap();
    let stdout = drain_stdout(&mut child);
    wait_for_health(&mut child, port);

    let (status, page) = http_get(port, "/audit").unwrap();
    assert_eq!(status, 200);
    assert!(
        page.to_ascii_lowercase()
            .contains("content-security-policy")
    );
    let (status, _) = http_get(port, "/api/nope").unwrap();
    assert_eq!(status, 404);

    kill(Pid::from_raw(child.id() as i32), Signal::SIGTERM).unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
    // The drain thread ends when the child's stdout closes.
    std::thread::sleep(Duration::from_millis(200));
    let log = stdout.lock().unwrap().clone();
    assert!(
        log.contains("Setup link (valid 30 minutes): "),
        "no setup link in the log: {log}"
    );

    let data = dir.path().join("data");
    assert_eq!(
        std::fs::metadata(&data).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let report = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let db = aio_ops_db::open(&data.join("aio-ops.db")).await.unwrap();
            let key = LocalKey::load_or_create(&data.join("local.key")).unwrap();
            Audit::new(db, Arc::new(key), Arc::new(SystemClock))
                .verify()
                .await
                .unwrap()
        });
    assert_eq!(report.checked, 2);
    assert!(report.ok);
}

#[test]
fn local_key_bad_mode_refuses_start() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let key = data.join("local.key");
    std::fs::write(&key, [0u8; 32]).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = server_cmd(dir.path(), free_port()).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains(key.to_str().unwrap()), "{stderr}");
    assert!(stderr.contains("chmod 600"), "{stderr}");
}
