// Scaffold-owned and frozen (contracts §c.3). Other lanes: do not edit.
//! Open a file beneath a configured root without following symlinks.
//!
//! The kernel does the confinement: `openat2` with
//! `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`. On `ENOSYS` (kernel before 5.6)
//! the fallback canonicalises root and target, requires a component-wise
//! prefix match and refuses a symlink on any component of `rel`. That check
//! and the open are separate steps, so the fallback can race a concurrent
//! rename; it exists for old kernels only.
//!
//! A read opens only a regular file, or a directory when the caller asks for
//! one: a FIFO, socket or device is refused. Every open is non-blocking, so a
//! FIFO cannot stall the agent before the type check runs.
//!
//! Each lane adds its own extra denies in its own module; [`ALWAYS_DENY`] is
//! shared.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use aio_ops_proto::rooted::RootedPath;
use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, OpenHow, ResolveFlag, fcntl, openat2};
use nix::sys::stat::Mode;

/// Paths no lane may open, wherever the roots point. `*` matches exactly one
/// path component.
pub const ALWAYS_DENY: &[&str] = &[
    "/etc/aio-ops",
    "/var/lib/aio-ops",
    "/root",
    "/home/*/.ssh",
    "/proc",
    "/sys",
    "/dev",
    "/run/aio-ops-env",
    "/var/log/journal",
];

/// How to open the file. Mirrors the parts of `std::fs::OpenOptions` a lane
/// needs; `std`'s cannot be read back to build `openat2` flags.
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenOptions {
    read: bool,
    write: bool,
    append: bool,
    truncate: bool,
    create: bool,
    create_new: bool,
    directory: bool,
}

impl OpenOptions {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    #[must_use]
    pub fn read(mut self, on: bool) -> Self {
        self.read = on;
        self
    }
    #[must_use]
    pub fn write(mut self, on: bool) -> Self {
        self.write = on;
        self
    }
    #[must_use]
    pub fn append(mut self, on: bool) -> Self {
        self.append = on;
        self
    }
    #[must_use]
    pub fn truncate(mut self, on: bool) -> Self {
        self.truncate = on;
        self
    }
    #[must_use]
    pub fn create(mut self, on: bool) -> Self {
        self.create = on;
        self
    }
    #[must_use]
    pub fn create_new(mut self, on: bool) -> Self {
        self.create_new = on;
        self
    }
    /// Open a directory instead of a regular file (`O_DIRECTORY`). Without
    /// it a directory is refused like any other non-regular file.
    #[must_use]
    pub fn directory(mut self, on: bool) -> Self {
        self.directory = on;
        self
    }

    /// Flags every open carries besides the access mode: no symlink leaf,
    /// close-on-exec, and non-blocking until [`checked`] has seen the type.
    fn base_flags(&self) -> OFlag {
        let mut f = OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK;
        if self.directory {
            f |= OFlag::O_DIRECTORY;
        }
        f
    }

    fn oflag(&self) -> OFlag {
        let mut f = self.base_flags();
        f |= match (self.read, self.write || self.append) {
            (_, false) => OFlag::O_RDONLY,
            (false, true) => OFlag::O_WRONLY,
            (true, true) => OFlag::O_RDWR,
        };
        if self.append {
            f |= OFlag::O_APPEND;
        }
        if self.truncate {
            f |= OFlag::O_TRUNC;
        }
        if self.create_new {
            f |= OFlag::O_CREAT | OFlag::O_EXCL;
        } else if self.create {
            f |= OFlag::O_CREAT;
        }
        f
    }

    fn std_options(&self) -> fs::OpenOptions {
        let mut o = fs::OpenOptions::new();
        o.read(self.read || !(self.write || self.append))
            .write(self.write)
            .append(self.append)
            .truncate(self.truncate)
            .create(self.create)
            .create_new(self.create_new)
            .mode(0o600)
            .custom_flags(self.base_flags().bits());
        o
    }
}

/// Whether `path` lies at or under any `deny` entry. Entries are absolute;
/// matching is per component, so `/etc/aio-ops` does not match
/// `/etc/aio-ops-extra`, and a `*` entry component matches any one name.
#[must_use]
pub fn is_denied(path: &Path, deny: &[&str]) -> bool {
    let comps: Vec<&std::ffi::OsStr> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n),
            _ => None,
        })
        .collect();
    if !path.is_absolute() {
        return false;
    }
    deny.iter().any(|d| {
        let pat: Vec<&str> = d.split('/').filter(|s| !s.is_empty()).collect();
        pat.len() <= comps.len()
            && pat
                .iter()
                .zip(&comps)
                .all(|(p, c)| *p == "*" || std::ffi::OsStr::new(p) == *c)
    })
}

/// Open `rel` beneath `root`, refusing symlinks, escapes and [`ALWAYS_DENY`].
///
/// # Errors
/// `InvalidInput` when `rel` fails [`RootedPath::validate`]; `PermissionDenied`
/// for a denied path; the OS error (`ELOOP`, `EXDEV`, `ENOENT`, ...) otherwise.
pub fn open_beneath(root: &Path, rel: &RootedPath, opts: &OpenOptions) -> io::Result<File> {
    open_beneath_with_deny(root, rel, opts, ALWAYS_DENY)
}

fn open_beneath_with_deny(
    root: &Path,
    rel: &RootedPath,
    opts: &OpenOptions,
    deny: &[&str],
) -> io::Result<File> {
    rel.validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let canon_root = fs::canonicalize(root)?;
    if is_denied(&root.join(&rel.rel), deny) || is_denied(&canon_root.join(&rel.rel), deny) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "path is on the always-deny list",
        ));
    }
    match open_openat2(&canon_root, &rel.rel, opts) {
        Err(e) if e.raw_os_error() == Some(Errno::ENOSYS as i32) => {
            open_fallback(&canon_root, &rel.rel, opts)
        }
        other => other,
    }
}

/// For a read, refuses anything but a regular file (or a directory, when
/// asked for); then clears the `O_NONBLOCK` the open used so the caller gets
/// ordinary I/O.
fn checked(file: File, opts: &OpenOptions) -> io::Result<File> {
    let reads = opts.read || !(opts.write || opts.append);
    let kind = file.metadata()?.file_type();
    let wanted = if opts.directory {
        kind.is_dir()
    } else {
        kind.is_file()
    };
    if (reads || opts.directory) && !wanted {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            if opts.directory {
                "not a directory"
            } else {
                "not a regular file"
            },
        ));
    }
    let flags = OFlag::from_bits_truncate(fcntl(&file, FcntlArg::F_GETFL)?);
    fcntl(&file, FcntlArg::F_SETFL(flags - OFlag::O_NONBLOCK))?;
    Ok(file)
}

fn open_openat2(root: &Path, rel: &str, opts: &OpenOptions) -> io::Result<File> {
    let dir = fs::OpenOptions::new()
        .read(true)
        .custom_flags((OFlag::O_DIRECTORY | OFlag::O_CLOEXEC).bits())
        .open(root)?;
    let flags = opts.oflag();
    // The kernel rejects a non-zero mode unless the open can create.
    let mode = if flags.contains(OFlag::O_CREAT) {
        Mode::from_bits_truncate(0o600)
    } else {
        Mode::empty()
    };
    let how = OpenHow::new()
        .flags(flags)
        .mode(mode)
        .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS);
    let fd = openat2(&dir, rel, how).map_err(io::Error::from)?;
    checked(File::from(fd), opts)
}

/// Pre-5.6 kernels: lstat each component, then check the canonical prefix.
fn open_fallback(root: &Path, rel: &str, opts: &OpenOptions) -> io::Result<File> {
    let mut cur = root.to_path_buf();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(n) => cur.push(n),
            Component::CurDir => continue,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unexpected path component",
                ));
            }
        }
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(io::Error::from_raw_os_error(Errno::ELOOP as i32));
            }
            Ok(_) => {}
            // Missing leaf: let a create-open below decide.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let target: PathBuf = match fs::canonicalize(&cur) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => match cur.parent() {
            Some(p) => fs::canonicalize(p)?.join(cur.file_name().unwrap_or_default()),
            None => return Err(e),
        },
        Err(e) => return Err(e),
    };
    if !target.starts_with(root) {
        return Err(io::Error::from_raw_os_error(Errno::EXDEV as i32));
    }
    checked(opts.std_options().open(&target)?, opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rp(rel: &str) -> RootedPath {
        RootedPath {
            root_id: 0,
            rel: rel.into(),
        }
    }

    fn ro() -> OpenOptions {
        OpenOptions::new().read(true)
    }

    #[test]
    fn always_deny_list_is_the_contract_list() {
        assert_eq!(ALWAYS_DENY.len(), 9);
        assert!(is_denied(
            "/home/bob/.ssh/authorized_keys".as_ref(),
            ALWAYS_DENY
        ));
        assert!(is_denied(
            "/var/log/journal/x/system.journal".as_ref(),
            ALWAYS_DENY
        ));
        assert!(!is_denied("/var/log/syslog".as_ref(), ALWAYS_DENY));
        assert!(!is_denied("relative/etc/aio-ops".as_ref(), ALWAYS_DENY));
    }

    #[test]
    fn deny_prefix_under_root_is_refused() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir_all(t.path().join("secret/inner")).unwrap();
        fs::write(t.path().join("secret/inner/f"), b"x").unwrap();
        fs::write(t.path().join("ok"), b"x").unwrap();
        let deny_dir = t.path().join("secret");
        let deny_s = deny_dir.to_str().unwrap();
        let deny = [deny_s];
        let e = open_beneath_with_deny(t.path(), &rp("secret/inner/f"), &ro(), &deny).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        let r = open_beneath_with_deny(t.path(), &rp("ok"), &ro(), &deny);
        assert!(r.is_ok(), "{r:?}");
    }

    #[test]
    fn fallback_opens_and_refuses_like_openat2() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        fs::create_dir(root.join("d")).unwrap();
        fs::write(root.join("d/f"), b"x").unwrap();
        std::os::unix::fs::symlink("d", root.join("dl")).unwrap();
        std::os::unix::fs::symlink("d/f", root.join("fl")).unwrap();
        assert!(open_fallback(&root, "d/f", &ro()).is_ok());
        assert!(open_fallback(&root, "./d/f", &ro()).is_ok());
        for rel in ["dl/f", "fl"] {
            let e = open_fallback(&root, rel, &ro()).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(Errno::ELOOP as i32), "{rel}");
        }
        assert!(open_fallback(&root, "missing", &ro()).is_err());
    }

    #[test]
    fn create_new_makes_the_file_once() {
        let t = tempfile::tempdir().unwrap();
        let o = OpenOptions::new().write(true).create_new(true);
        assert!(open_beneath(t.path(), &rp("n"), &o).is_ok());
        assert!(t.path().join("n").exists());
        let e = open_beneath(t.path(), &rp("n"), &o).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
    }

    /// Runs `f` on its own thread and fails the test, instead of hanging it,
    /// if it blocks.
    fn within_a_second<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(1))
            .expect("the open blocked")
    }

    /// A FIFO with no writer would block a plain read-open forever; both open
    /// paths refuse it at once, and a write-open does not block either.
    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let t = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(t.path()).unwrap();
        nix::unistd::mkfifo(&root.join("p"), Mode::from_bits_truncate(0o600)).unwrap();
        let r = root.clone();
        let e = within_a_second(move || open_beneath(&r, &rp("p"), &ro())).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        let r = root.clone();
        let e = within_a_second(move || open_fallback(&r, "p", &ro())).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        // With no reader the kernel itself refuses a non-blocking write-open
        // (ENXIO); either way nothing blocks and nothing opens.
        let w = OpenOptions::new().write(true);
        let r = root.clone();
        assert!(within_a_second(move || open_beneath(&r, &rp("p"), &w)).is_err());
        let r = root.clone();
        assert!(within_a_second(move || open_fallback(&r, "p", &w)).is_err());
    }

    /// A directory opens only when the caller asks for one, and asking for
    /// one refuses a regular file.
    #[test]
    fn a_directory_opens_only_when_asked_for() {
        let t = tempfile::tempdir().unwrap();
        fs::create_dir(t.path().join("d")).unwrap();
        fs::write(t.path().join("f"), b"x").unwrap();
        let e = open_beneath(t.path(), &rp("d"), &ro()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        let dir = ro().directory(true);
        assert!(
            open_beneath(t.path(), &rp("d"), &dir)
                .unwrap()
                .metadata()
                .unwrap()
                .is_dir()
        );
        assert!(open_beneath(t.path(), &rp("f"), &dir).is_err());
        let root = fs::canonicalize(t.path()).unwrap();
        assert!(
            open_fallback(&root, "d", &dir)
                .unwrap()
                .metadata()
                .unwrap()
                .is_dir()
        );
        assert!(open_fallback(&root, "d", &ro()).is_err());
    }

    /// A regular file opened for reading reads normally (no `O_NONBLOCK`
    /// left behind).
    #[test]
    fn a_regular_file_reads_normally() {
        use std::io::Read;
        let t = tempfile::tempdir().unwrap();
        fs::write(t.path().join("f"), b"hello").unwrap();
        let mut f = open_beneath(t.path(), &rp("f"), &ro()).unwrap();
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert_eq!(s, "hello");
        let fl = nix::fcntl::fcntl(&f, nix::fcntl::FcntlArg::F_GETFL).unwrap();
        assert!(!OFlag::from_bits_truncate(fl).contains(OFlag::O_NONBLOCK));
    }

    #[test]
    fn flags_map() {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .oflag();
        assert!(f.contains(OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_NOFOLLOW));
        assert!(ro().oflag().contains(OFlag::O_CLOEXEC));
    }
}
