//! `open_beneath` in a tempdir (no root needed).

use std::fs;
use std::io::Read;
use std::os::unix::fs::symlink;

use aio_ops_agent::rooted::{OpenOptions as RootedOpen, is_denied, open_beneath};
use aio_ops_proto::rooted::RootedPath;

fn rp(rel: &str) -> RootedPath {
    RootedPath {
        root_id: 0,
        rel: rel.into(),
    }
}

fn read_only() -> RootedOpen {
    RootedOpen::new().read(true)
}

#[test]
fn opens_nested_file() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("a")).unwrap();
    fs::write(t.path().join("a/b"), b"hello").unwrap();
    let mut f = open_beneath(t.path(), &rp("a/b"), &read_only()).unwrap();
    let mut s = String::new();
    f.read_to_string(&mut s).unwrap();
    assert_eq!(s, "hello");
}

#[test]
fn parent_component_is_refused_by_validate() {
    let t = tempfile::tempdir().unwrap();
    let e = open_beneath(t.path(), &rp("../x"), &read_only()).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn symlink_escaping_root_is_refused() {
    let t = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret"), b"x").unwrap();
    let root = t.path().join("root");
    fs::create_dir(&root).unwrap();
    symlink(outside.path(), root.join("esc")).unwrap();
    symlink(outside.path().join("secret"), root.join("esc-file")).unwrap();
    for rel in ["esc/secret", "esc-file"] {
        assert!(
            open_beneath(&root, &rp(rel), &read_only()).is_err(),
            "{rel}"
        );
    }
}

#[test]
fn symlink_inside_root_is_refused() {
    let t = tempfile::tempdir().unwrap();
    fs::create_dir(t.path().join("d")).unwrap();
    fs::write(t.path().join("d/real"), b"x").unwrap();
    symlink("d/real", t.path().join("link")).unwrap();
    symlink("d", t.path().join("dlink")).unwrap();
    for rel in ["link", "dlink/real"] {
        assert!(
            open_beneath(t.path(), &rp(rel), &read_only()).is_err(),
            "{rel}"
        );
    }
}

#[test]
fn deny_list_matches_component_wise() {
    let deny = ["/etc/aio-ops", "/home/*/.ssh"];
    assert!(is_denied("/etc/aio-ops".as_ref(), &deny));
    assert!(is_denied("/etc/aio-ops/config.toml".as_ref(), &deny));
    assert!(!is_denied("/etc/aio-ops-extra/x".as_ref(), &deny));
    assert!(is_denied("/home/alice/.ssh/id_ed25519".as_ref(), &deny));
    assert!(!is_denied("/home/alice/.sshx".as_ref(), &deny));
    assert!(!is_denied("/home/.ssh".as_ref(), &deny));
}
