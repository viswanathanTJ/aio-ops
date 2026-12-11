//! The sandbox self-test (cargo feature `m4-sandbox-test`; never in a
//! release build). The container test (`deploy/test/m4/run.sh`) installs a
//! binary built with the feature, so every worker the agent starts reports
//! what it can see from inside its unit before it runs its job.
//!
//! It prints facts only, one stderr line each (the unit sends stderr to the
//! journal), all starting with [`MARKER`]:
//! - `status <Key> <value>` for the identity, capability and CPU lines of
//!   `/proc/self/status`;
//! - `procs - <pids>`: the `/proc` entries this process can see;
//! - one line per check in [`CHECKS_FILE`], when that file is visible (it
//!   lives in a source the test binds; real jobs have no such file).
//!
//! A check line is `<verb> <absolute path>`; the verbs are `read` (read the
//! file), `list` (list the dir), `exists`, `write` (create and remove a file
//! in the dir) and `connect` (connect to a Unix socket, send one frame and
//! report whether the peer answered or hung up). The result is `ok`,
//! `yes`/`no`, `eof`/`data`, or `err <errno>`. The test script judges them.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// Prefix of every self-test line (the release `strings` check looks for it).
pub const MARKER: &str = "M4_SANDBOX_SELF_TEST";
/// The check list, inside a source the container test binds.
pub const CHECKS_FILE: &str = "/srv/m4-probe/sandbox-checks.txt";
/// `/proc/self/status` keys reported.
const STATUS_KEYS: &[&str] = &[
    "Uid",
    "Gid",
    "Groups",
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
    "NoNewPrivs",
    "Seccomp",
    "Cpus_allowed_list",
];
const CONNECT_WAIT: Duration = Duration::from_secs(3);

fn errno(e: &io::Error) -> String {
    match e.raw_os_error() {
        Some(n) => format!("err {n}"),
        None => format!("err {:?}", e.kind()),
    }
}

fn result(r: io::Result<String>) -> String {
    r.unwrap_or_else(|e| errno(&e))
}

fn connect(path: &Path) -> io::Result<String> {
    let mut s = UnixStream::connect(path)?;
    s.set_read_timeout(Some(CONNECT_WAIT))?;
    // One length-prefixed frame, as both the agent and backup.sock expect.
    let body = br#"{"protocol":0,"version":"m4-sandbox-test"}"#;
    let len = u32::try_from(body.len()).unwrap_or(0).to_be_bytes();
    // A peer that drops us at once may already have closed the socket.
    if s.write_all(&len).and_then(|()| s.write_all(body)).is_err() {
        return Ok("eof".to_owned());
    }
    let mut buf = [0u8; 1];
    match s.read(&mut buf) {
        Ok(0) => Ok("eof".to_owned()),
        Ok(_) => Ok("data".to_owned()),
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => Ok("eof".to_owned()),
        Err(e) => Err(e),
    }
}

fn write_in(dir: &Path) -> io::Result<String> {
    let p = dir.join(format!(".m4-sandbox-test-{}", std::process::id()));
    fs::write(&p, b"m4")?;
    fs::remove_file(&p)?;
    Ok("ok".to_owned())
}

fn check(verb: &str, path: &Path) -> String {
    match verb {
        "read" => result(fs::read(path).map(|_| "ok".to_owned())),
        "list" => result(fs::read_dir(path).map(|_| "ok".to_owned())),
        "exists" => match fs::symlink_metadata(path) {
            Ok(_) => "yes".to_owned(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => "no".to_owned(),
            Err(e) => errno(&e),
        },
        "write" => result(write_in(path)),
        "connect" => result(connect(path)),
        _ => "unknown-verb".to_owned(),
    }
}

/// The report lines, without printing them.
#[must_use]
pub fn report() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some((k, v)) = line.split_once(':')
                && STATUS_KEYS.contains(&k)
            {
                out.push(format!(
                    "{MARKER} status {k} {}",
                    v.split_whitespace().collect::<Vec<_>>().join(",")
                ));
            }
        }
    }
    let mut pids: Vec<u32> = fs::read_dir("/proc")
        .map(|d| {
            d.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    pids.sort_unstable();
    let pids: Vec<String> = pids.iter().map(u32::to_string).collect();
    out.push(format!("{MARKER} procs - {}", pids.join(",")));
    match fs::read_to_string(CHECKS_FILE) {
        Ok(text) => {
            for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let Some((verb, path)) = line.split_once(' ') else {
                    continue;
                };
                let path = path.trim();
                out.push(format!(
                    "{MARKER} {verb} {path} {}",
                    check(verb, Path::new(path))
                ));
            }
        }
        Err(e) => out.push(format!("{MARKER} checks {CHECKS_FILE} {}", errno(&e))),
    }
    out.push(format!("{MARKER} end - -"));
    out
}

/// Prints [`report`] to stderr.
pub fn run() {
    let mut err = io::stderr().lock();
    for line in report() {
        let _ = writeln!(err, "{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_identity_and_ends() {
        let lines = report();
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with(&format!("{MARKER} status Uid ")))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with(&format!("{MARKER} status Cpus_allowed_list ")))
        );
        assert_eq!(
            lines.last().map(String::as_str),
            Some("M4_SANDBOX_SELF_TEST end - -")
        );
    }

    #[test]
    fn checks_judge_paths() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f");
        fs::write(&f, b"x").unwrap();
        assert_eq!(check("read", &f), "ok");
        assert_eq!(check("exists", &f), "yes");
        assert_eq!(check("exists", &dir.path().join("missing")), "no");
        assert_eq!(check("list", dir.path()), "ok");
        assert_eq!(check("write", dir.path()), "ok");
        assert_eq!(check("read", &dir.path().join("missing")), "err 2");
        assert_eq!(check("bogus", &f), "unknown-verb");
    }

    #[test]
    fn connect_tells_a_hang_up_from_an_answer() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("s");
        let l = std::os::unix::net::UnixListener::bind(&p).unwrap();
        let t = std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            drop(s);
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).unwrap();
            s.write_all(b"y").unwrap();
        });
        assert_eq!(check("connect", &p), "eof");
        assert_eq!(check("connect", &p), "data");
        t.join().unwrap();
        assert_eq!(check("connect", &dir.path().join("none")), "err 2");
    }
}
