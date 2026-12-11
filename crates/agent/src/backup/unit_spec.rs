// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The transient worker unit (spec M4 §6.1), built as plain data so it can
//! be checked without D-Bus. [`unit_spec`] is pure: every host fact it uses
//! (canonical source paths, repo dirs, the deny paths expanded at start time,
//! the CPU list, the binary path) is handed in.
//!
//! The nonce never enters a property: `StandardInputFileDescriptor` is a
//! placeholder ([`PropValue::StdinFd`]) that the D-Bus layer fills with the
//! read end of the nonce pipe.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use aio_ops_proto::backup::{WorkerKind, WorkerStart};

use super::dirs::SelfBind;

/// The worker's system user and group.
pub const WORKER_USER: &str = "aio-ops-backup";
/// The worker's writable cache (HOME, per-job ssh dirs).
pub const CACHE_DIR: &str = "/var/cache/aio-ops/backup";
/// The server's worker socket, the only socket bound in.
pub const SERVER_SOCKET: &str = "/run/aio-ops-server/backup.sock";
/// Where the worker sees the config of a `SelfData` source.
pub const CONFIG_TOML: &str = "/etc/aio-ops/config.toml";
/// Where the worker sees the local key (a copy the agent made in the sealed
/// job dir), bound only with `include_local_key`.
pub const LOCAL_KEY: &str = "/var/lib/aio-ops/local.key";
/// The server-made database copy inside `self-copy/<job>/`.
pub const SELF_COPY_DB: &str = "aio-ops.db";
/// Most CPUs a worker may use (ruling R-CPU).
pub const MAX_CPUS: usize = 4;

/// `CAP_DAC_READ_SEARCH` (capability 2) as a capability bit mask.
const CAP_DAC_READ_SEARCH: u64 = 1 << 2;
/// `MS_REC`: bind mounts are recursive, as with `BindPaths=` in a unit file.
const MS_REC: u64 = 0x4000;
const MIB: u64 = 1024 * 1024;
const USEC_PER_SEC: u64 = 1_000_000;
const BACKUP_RUNTIME_MAX_SECS: u64 = 6 * 3600;
const PROBE_RUNTIME_MAX_SECS: u64 = 10 * 60;

/// Top-level trees replaced by an empty read-only tmpfs.
const MASKED_TREES: &[&str] = &[
    "/etc", "/run", "/var", "/srv", "/opt", "/mnt", "/media", "/root",
];

/// Files and dirs re-exposed read-only under the masked `/etc` and `/run`;
/// a missing one is skipped. `/etc/ld.so.cache` is beyond spec §6.1: the
/// dynamic loader of `/usr/bin/ssh` (ruling R-SFTP) and of a dynamically
/// linked worker reads it.
const REEXPOSED: &[&str] = &[
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/localtime",
    "/etc/gai.conf",
    "/etc/ld.so.cache",
    "/run/systemd/resolve",
];

/// Made inaccessible in every worker: the TLS private-key dir inside the
/// re-exposed `/etc/ssl` (Debian and Ubuntu keep server keys there, and
/// `CAP_DAC_READ_SEARCH` would read them). Found by the container test.
const ALWAYS_MASKED: &[&str] = &["/etc/ssl/private"];

/// One `a(ssbt)` bind entry: source, destination, ignore a missing source,
/// mount flags.
pub type BindMount = (String, String, bool, u64);
/// One `a(sasb)` exec entry: path, argv, ignore failure.
pub type ExecCommand = (String, Vec<String>, bool);

/// A unit property value, one variant per D-Bus signature used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropValue {
    /// `s`
    Str(String),
    /// `b`
    Bool(bool),
    /// `t`
    U64(u64),
    /// `i`
    I32(i32),
    /// `as`
    Strs(Vec<String>),
    /// `ay`
    Bytes(Vec<u8>),
    /// `a(ss)`
    TmpFs(Vec<(String, String)>),
    /// `a(ssbt)`
    Binds(Vec<BindMount>),
    /// `a(sasb)`
    Exec(Vec<ExecCommand>),
    /// `(bas)`: allow-list flag and entries.
    List(bool, Vec<String>),
    /// `h`: the read end of the nonce pipe, supplied when the unit starts.
    StdinFd,
}

impl PropValue {
    /// The D-Bus signature of the value.
    #[must_use]
    pub fn signature(&self) -> &'static str {
        match self {
            Self::Str(_) => "s",
            Self::Bool(_) => "b",
            Self::U64(_) => "t",
            Self::I32(_) => "i",
            Self::Strs(_) => "as",
            Self::Bytes(_) => "ay",
            Self::TmpFs(_) => "a(ss)",
            Self::Binds(_) => "a(ssbt)",
            Self::Exec(_) => "a(sasb)",
            Self::List(..) => "(bas)",
            Self::StdinFd => "h",
        }
    }
}

/// A transient unit: its name and its properties in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitSpec {
    pub name: String,
    pub properties: Vec<(String, PropValue)>,
}

impl UnitSpec {
    /// The value of property `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&PropValue> {
        self.properties
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v)
    }
}

/// Host facts gathered just before the unit starts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolved {
    /// Canonical path of each `Source::Path`, in request order.
    pub sources: Vec<PathBuf>,
    /// Each local repo dir, created by the agent.
    pub repos: Vec<PathBuf>,
    /// Deny-listed paths as they exist now (`/home/*/.ssh` and the
    /// `/var/lib/docker` entries expanded); masked when under a source.
    pub deny_candidates: Vec<PathBuf>,
    /// CPUs the worker may use (at most [`MAX_CPUS`]).
    pub cpus: Vec<u32>,
    /// The read-only binds of a `SelfData` source, as checked by
    /// [`super::dirs::seal_self_copy`]: (host path, worker path).
    pub self_binds: Vec<SelfBind>,
}

/// `aio-ops-backup-<job_id lowercase>.service`.
#[must_use]
pub fn unit_name(job_id: &str) -> String {
    format!("aio-ops-backup-{}.service", job_id.to_ascii_lowercase())
}

fn s(v: &str) -> PropValue {
    PropValue::Str(v.to_owned())
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn bind(p: &Path, ignore_missing: bool) -> BindMount {
    let p = path_str(p);
    (p.clone(), p, ignore_missing, MS_REC)
}

/// Deny paths strictly beneath a bound source, sorted and deduplicated.
fn masks(resolved: &Resolved) -> Vec<PathBuf> {
    resolved
        .deny_candidates
        .iter()
        .filter(|c| {
            resolved
                .sources
                .iter()
                .any(|s| c.starts_with(s) && c.as_path() != s.as_path())
        })
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Whether a mask would cover one of the unit's own fixed binds (the
/// `SelfData` files, the cache, the server socket, the re-exposed files).
/// systemd cannot create a mount point inside an inaccessible path, so such
/// a request is refused up front.
#[must_use]
pub fn masks_cover_fixed_binds(resolved: &Resolved) -> bool {
    let mut fixed: Vec<PathBuf> = resolved.self_binds.iter().map(|b| b.1.clone()).collect();
    fixed.push(PathBuf::from(SERVER_SOCKET));
    fixed.push(PathBuf::from(CACHE_DIR));
    fixed.extend(REEXPOSED.iter().map(PathBuf::from));
    let masks = masks(resolved);
    fixed.iter().any(|f| masks.iter().any(|m| f.starts_with(m)))
}

/// `AllowedCPUs=` as a CPU bit mask, bit `n % 8` of byte `n / 8` for CPU `n`.
#[must_use]
pub fn cpu_mask(cpus: &[u32]) -> Vec<u8> {
    let Some(max) = cpus.iter().max() else {
        return Vec::new();
    };
    let mut mask = vec![0u8; usize::try_from(max / 8).unwrap_or(0) + 1];
    for c in cpus {
        let i = usize::try_from(c / 8).unwrap_or(0);
        mask[i] |= 1 << (c % 8);
    }
    mask
}

/// The first [`MAX_CPUS`] CPUs of a `Cpus_allowed_list` value (`0-3,8`).
/// Malformed input gives an empty list.
#[must_use]
pub fn parse_cpu_list(list: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in list.trim().split(',').filter(|p| !p.is_empty()) {
        let (lo, hi) = match part.split_once('-') {
            Some((a, b)) => (a.trim().parse::<u32>(), b.trim().parse::<u32>()),
            None => (part.trim().parse::<u32>(), part.trim().parse::<u32>()),
        };
        let (Ok(lo), Ok(hi)) = (lo, hi) else {
            return Vec::new();
        };
        for c in lo..=hi {
            if out.len() == MAX_CPUS {
                return out;
            }
            out.push(c);
        }
    }
    out
}

/// The unit for `start`: spec §6.1 for kind `Backup`; `Probe` gets no
/// capabilities and a 10 minute limit.
///
/// Beyond §6.1 (each noted where set): `Type=exec`, `RemainAfterExit=yes`
/// and `CollectMode=inactive` (systemd keeps the ended unit until the agent
/// has read its outcome), `StandardOutput`/`StandardError=journal` (with an
/// fd on stdin they would default to inheriting it), `InaccessiblePaths=`
/// for `/etc/ssl/private` and for deny-listed paths beneath a source,
/// `AllowedCPUs=` (ruling R-CPU) and
/// `/etc/ld.so.cache` among the re-exposed files.
pub(crate) fn unit_spec(start: &WorkerStart, resolved: &Resolved, exe: &Path) -> UnitSpec {
    let name = unit_name(&start.job_id);
    let (caps, runtime_secs) = match start.kind {
        WorkerKind::Backup => (CAP_DAC_READ_SEARCH, BACKUP_RUNTIME_MAX_SECS),
        WorkerKind::Probe => (0, PROBE_RUNTIME_MAX_SECS),
    };
    let exe_s = path_str(exe);

    let mut ro: Vec<BindMount> = REEXPOSED.iter().map(|p| bind(Path::new(p), true)).collect();
    ro.extend(resolved.sources.iter().map(|p| bind(p, false)));
    ro.extend(
        resolved
            .self_binds
            .iter()
            .map(|(src, dst)| (path_str(src), path_str(dst), false, MS_REC)),
    );

    let mut rw = vec![bind(Path::new(CACHE_DIR), false)];
    rw.extend(resolved.repos.iter().map(|p| bind(p, false)));
    rw.push(bind(Path::new(SERVER_SOCKET), false));

    let masks: Vec<String> = ALWAYS_MASKED
        .iter()
        .map(|m| format!("-{m}"))
        .chain(masks(resolved).iter().map(|m| format!("-{}", path_str(m))))
        .collect();

    let mut p: Vec<(&str, PropValue)> = vec![
        (
            "Description",
            s(&format!("AIO Ops backup worker {}", start.job_id)),
        ),
        // Beyond §6.1: a failed exec fails the start job, and the ended unit
        // stays loaded with its result until the agent releases it.
        ("Type", s("exec")),
        ("RemainAfterExit", PropValue::Bool(true)),
        ("CollectMode", s("inactive")),
        (
            "ExecStart",
            PropValue::Exec(vec![(
                exe_s.clone(),
                vec![exe_s, "backup-worker".to_owned()],
                false,
            )]),
        ),
        ("StandardInputFileDescriptor", PropValue::StdinFd),
        ("StandardOutput", s("journal")),
        ("StandardError", s("journal")),
        ("User", s(WORKER_USER)),
        ("Group", s(WORKER_USER)),
        ("AmbientCapabilities", PropValue::U64(caps)),
        ("CapabilityBoundingSet", PropValue::U64(caps)),
        ("ProtectSystem", s("strict")),
        ("ProtectHome", s("tmpfs")),
        ("PrivateTmp", PropValue::Bool(true)),
        ("ProtectProc", s("invisible")),
        ("ProcSubset", s("pid")),
        (
            "TemporaryFileSystem",
            PropValue::TmpFs(
                MASKED_TREES
                    .iter()
                    .map(|t| ((*t).to_owned(), "ro".to_owned()))
                    .collect(),
            ),
        ),
        ("BindReadOnlyPaths", PropValue::Binds(ro)),
        ("BindPaths", PropValue::Binds(rw)),
    ];
    p.push(("InaccessiblePaths", PropValue::Strs(masks)));
    for flag in [
        "NoNewPrivileges",
        "PrivateDevices",
        "PrivateIPC",
        "ProtectKernelTunables",
        "ProtectKernelModules",
        "ProtectKernelLogs",
        "ProtectControlGroups",
        "ProtectClock",
        "ProtectHostname",
    ] {
        p.push((flag, PropValue::Bool(true)));
    }
    p.extend([
        (
            "RestrictAddressFamilies",
            PropValue::List(
                true,
                vec!["AF_UNIX".into(), "AF_INET".into(), "AF_INET6".into()],
            ),
        ),
        // The namespace types still allowed: none (`RestrictNamespaces=yes`).
        ("RestrictNamespaces", PropValue::U64(0)),
        (
            "SystemCallFilter",
            PropValue::List(true, vec!["@system-service".into()]),
        ),
        ("LockPersonality", PropValue::Bool(true)),
        ("MemoryDenyWriteExecute", PropValue::Bool(true)),
        ("MemoryHigh", PropValue::U64(256 * MIB)),
        ("MemoryMax", PropValue::U64(384 * MIB)),
        ("CPUWeight", PropValue::U64(20)),
        ("IOWeight", PropValue::U64(20)),
        ("Nice", PropValue::I32(10)),
        ("TasksMax", PropValue::U64(64)),
        ("AllowedCPUs", PropValue::Bytes(cpu_mask(&resolved.cpus))),
        (
            "RuntimeMaxUSec",
            PropValue::U64(runtime_secs * USEC_PER_SEC),
        ),
        (
            "Environment",
            PropValue::Strs(vec!["LANG=C".into(), format!("HOME={CACHE_DIR}")]),
        ),
    ]);
    UnitSpec {
        name,
        properties: p.into_iter().map(|(n, v)| (n.to_owned(), v)).collect(),
    }
}

/// A stable text form of `spec`, one property per line and one array
/// element per indented line (the golden file format).
#[must_use]
pub fn render(spec: &UnitSpec) -> String {
    let mut out = format!("Name={}\n", spec.name);
    for (name, v) in &spec.properties {
        let sig = v.signature();
        let _ = match v {
            PropValue::Str(x) => writeln!(out, "{name} {sig} {x:?}"),
            PropValue::Bool(x) => writeln!(out, "{name} {sig} {x}"),
            PropValue::U64(x) => writeln!(out, "{name} {sig} {x}"),
            PropValue::I32(x) => writeln!(out, "{name} {sig} {x}"),
            PropValue::Bytes(x) => writeln!(out, "{name} {sig} {x:02x?}"),
            PropValue::List(allow, x) => writeln!(out, "{name} {sig} ({allow}, {x:?})"),
            PropValue::StdinFd => writeln!(out, "{name} {sig} <nonce pipe read end>"),
            PropValue::Strs(x) => lines(&mut out, name, sig, x),
            PropValue::TmpFs(x) => lines(&mut out, name, sig, x),
            PropValue::Binds(x) => lines(&mut out, name, sig, x),
            PropValue::Exec(x) => lines(&mut out, name, sig, x),
        };
    }
    out
}

fn lines<T: std::fmt::Debug>(
    out: &mut String,
    name: &str,
    sig: &str,
    items: &[T],
) -> std::fmt::Result {
    writeln!(out, "{name} {sig}")?;
    for i in items {
        writeln!(out, "  {i:?}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aio_ops_proto::backup::LocalRepo;
    use aio_ops_proto::backup::Source;
    use aio_ops_proto::rooted::RootedPath;
    use aio_ops_proto::secret::SecretBytes;
    use base64::Engine as _;

    const JOB: &str = "01JF3Q9V7K2M4N6P8R0S1T2W3X";
    const EXE: &str = "/usr/local/bin/aio-ops";

    /// A nonce built at run time (never a literal in the tree).
    fn nonce_bytes() -> Vec<u8> {
        (0u8..32)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect()
    }

    fn rp(root_id: u16, rel: &str) -> RootedPath {
        RootedPath {
            root_id,
            rel: rel.into(),
        }
    }

    fn fixture(kind: WorkerKind, include_local_key: bool) -> WorkerStart {
        WorkerStart {
            job_id: JOB.into(),
            kind,
            sources: vec![
                Source::Path(rp(0, "app")),
                Source::Path(rp(2, "alice")),
                Source::SelfData { job_id: JOB.into() },
            ],
            local_repos: vec![LocalRepo {
                root_id: 0,
                name: "main".into(),
            }],
            include_local_key,
            nonce: SecretBytes::from(nonce_bytes()),
        }
    }

    fn resolved() -> Resolved {
        Resolved {
            sources: vec!["/srv/app".into(), "/home/alice".into()],
            repos: vec!["/var/backups/aio-ops/main".into()],
            deny_candidates: [
                "/etc/aio-ops",
                "/var/lib/aio-ops",
                "/run",
                "/home/alice/.ssh",
                "/home/bob/.ssh",
                "/var/lib/docker/volumes/v/x",
            ]
            .iter()
            .map(PathBuf::from)
            .collect(),
            cpus: vec![0, 1, 2, 3],
            self_binds: Vec::new(),
        }
    }

    /// The binds `dirs::seal_self_copy` returns for the fixture's job.
    fn self_binds(key: bool) -> Vec<SelfBind> {
        let job = PathBuf::from(format!("/var/lib/aio-ops/self-copy/{JOB}"));
        let mut b = vec![
            (job.join(SELF_COPY_DB), job.join(SELF_COPY_DB)),
            (CONFIG_TOML.into(), CONFIG_TOML.into()),
        ];
        if key {
            b.push((job.join("local.key"), LOCAL_KEY.into()));
        }
        b
    }

    fn resolved_self(key: bool) -> Resolved {
        Resolved {
            self_binds: self_binds(key),
            ..resolved()
        }
    }

    fn spec(kind: WorkerKind, key: bool) -> UnitSpec {
        unit_spec(&fixture(kind, key), &resolved_self(key), Path::new(EXE))
    }

    fn dests(spec: &UnitSpec, prop: &str) -> Vec<String> {
        match spec.get(prop) {
            Some(PropValue::Binds(b)) => b.iter().map(|b| b.1.clone()).collect(),
            other => panic!("{prop}: {other:?}"),
        }
    }

    fn binds(spec: &UnitSpec, prop: &str) -> Vec<String> {
        match spec.get(prop) {
            Some(PropValue::Binds(b)) => b.iter().map(|b| b.0.clone()).collect(),
            other => panic!("{prop}: {other:?}"),
        }
    }

    #[test]
    fn backup_unit_properties_golden() {
        let got = render(&spec(WorkerKind::Backup, false));
        let want = include_str!("testdata/backup_unit.golden");
        assert_eq!(got, want, "golden mismatch; got:\n{got}");
    }

    #[test]
    fn probe_has_no_capabilities() {
        let p = spec(WorkerKind::Probe, false);
        assert_eq!(p.get("AmbientCapabilities"), Some(&PropValue::U64(0)));
        assert_eq!(p.get("CapabilityBoundingSet"), Some(&PropValue::U64(0)));
        assert_eq!(
            p.get("RuntimeMaxUSec"),
            Some(&PropValue::U64(600 * USEC_PER_SEC))
        );
        let b = spec(WorkerKind::Backup, false);
        assert_eq!(b.get("AmbientCapabilities"), Some(&PropValue::U64(4)));
        assert_eq!(b.get("CapabilityBoundingSet"), Some(&PropValue::U64(4)));
    }

    #[test]
    fn local_key_bound_only_when_requested() {
        let key = LOCAL_KEY.to_owned();
        assert!(!dests(&spec(WorkerKind::Backup, false), "BindReadOnlyPaths").contains(&key));
        // The worker sees the key at its usual path, but the host side is
        // the agent's copy in the sealed job dir, never the live key.
        let with_key = spec(WorkerKind::Backup, true);
        assert!(dests(&with_key, "BindReadOnlyPaths").contains(&key));
        let src = binds(&with_key, "BindReadOnlyPaths");
        assert!(!src.contains(&key));
        assert!(src.contains(&format!("/var/lib/aio-ops/self-copy/{JOB}/local.key")));
        // Without a SelfData source neither the config nor the key is bound.
        let mut start = fixture(WorkerKind::Backup, true);
        start.sources.retain(|s| matches!(s, Source::Path(_)));
        let u = unit_spec(&start, &resolved(), Path::new(EXE));
        let ro = binds(&u, "BindReadOnlyPaths");
        assert!(!ro.contains(&key));
        assert!(!ro.contains(&CONFIG_TOML.to_owned()));
        assert!(!ro.iter().any(|p| p.contains("self-copy")));
    }

    #[test]
    fn self_data_binds_the_copy_and_config_never_the_live_db() {
        let ro = binds(&spec(WorkerKind::Backup, false), "BindReadOnlyPaths");
        assert!(ro.contains(&format!("/var/lib/aio-ops/self-copy/{JOB}/aio-ops.db")));
        assert!(ro.contains(&CONFIG_TOML.to_owned()));
        assert!(!ro.iter().any(|p| p == "/var/lib/aio-ops/aio-ops.db"));
    }

    #[test]
    fn no_secret_in_properties() {
        let n = nonce_bytes();
        let hex: String = n.iter().map(|b| format!("{b:02x}")).collect();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&n);
        let b64url = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&n);
        for kind in [WorkerKind::Backup, WorkerKind::Probe] {
            for key in [false, true] {
                let u = spec(kind, key);
                let text = format!("{}\n{u:?}", render(&u));
                assert!(
                    !text.to_ascii_lowercase().contains(&hex),
                    "hex nonce in properties"
                );
                assert!(!text.contains(&b64), "base64 nonce in properties");
                assert!(!text.contains(&b64url), "base64url nonce in properties");
                assert!(
                    !text.as_bytes().windows(n.len()).any(|w| w == n.as_slice()),
                    "raw nonce in properties"
                );
                for (_, v) in &u.properties {
                    if let PropValue::Bytes(b) = v {
                        assert!(!b.windows(4).any(|w| n.windows(4).any(|x| x == w)));
                    }
                }
            }
        }
    }

    #[test]
    fn agent_socket_never_bound() {
        for kind in [WorkerKind::Backup, WorkerKind::Probe] {
            let text = render(&spec(kind, true));
            assert!(!text.contains("/run/aio-ops/"), "agent runtime dir in unit");
            assert!(!text.contains("agent.sock"));
        }
        let rw = binds(&spec(WorkerKind::Backup, false), "BindPaths");
        assert_eq!(rw, [CACHE_DIR, "/var/backups/aio-ops/main", SERVER_SOCKET]);
    }

    #[test]
    fn unit_name_from_job_id() {
        assert_eq!(
            unit_name(JOB),
            "aio-ops-backup-01jf3q9v7k2m4n6p8r0s1t2w3x.service"
        );
        assert_eq!(spec(WorkerKind::Probe, false).name, unit_name(JOB));
    }

    #[test]
    fn deny_paths_masked_only_beneath_a_source() {
        let u = spec(WorkerKind::Backup, false);
        assert_eq!(
            u.get("InaccessiblePaths"),
            Some(&PropValue::Strs(vec![
                "-/etc/ssl/private".into(),
                "-/home/alice/.ssh".into()
            ]))
        );
        // A source that holds several deny paths masks each of them.
        let mut r = resolved();
        r.sources = vec!["/var/lib".into()];
        let mut start = fixture(WorkerKind::Backup, false);
        start.sources.retain(|s| matches!(s, Source::Path(_)));
        let u = unit_spec(&start, &r, Path::new(EXE));
        assert_eq!(
            u.get("InaccessiblePaths"),
            Some(&PropValue::Strs(vec![
                "-/etc/ssl/private".into(),
                "-/var/lib/aio-ops".into(),
                "-/var/lib/docker/volumes/v/x".into(),
            ]))
        );
        // No deny path beneath any source: only the TLS private-key dir.
        r.sources = vec!["/srv/app".into()];
        let u = unit_spec(&start, &r, Path::new(EXE));
        assert_eq!(
            u.get("InaccessiblePaths"),
            Some(&PropValue::Strs(vec!["-/etc/ssl/private".into()]))
        );
    }

    #[test]
    fn masks_over_fixed_binds_are_detected() {
        let mut with_self = resolved_self(false);
        let mut paths_only = resolved();
        assert!(!masks_cover_fixed_binds(&with_self));
        // `/var` holds `/var/lib/aio-ops`, which holds the self copy.
        with_self.sources = vec!["/var".into()];
        paths_only.sources = vec!["/var".into()];
        assert!(masks_cover_fixed_binds(&with_self));
        assert!(!masks_cover_fixed_binds(&paths_only));
        // `/` holds `/run`, which holds the server socket.
        paths_only.sources = vec!["/".into()];
        assert!(masks_cover_fixed_binds(&paths_only));
    }

    #[test]
    fn allowed_cpus_mask_and_list() {
        assert_eq!(cpu_mask(&[0, 1, 2, 3]), [0x0f]);
        assert_eq!(cpu_mask(&[2, 3, 4, 5]), [0x3c]);
        assert_eq!(cpu_mask(&[7, 8]), [0x80, 0x01]);
        assert!(cpu_mask(&[]).is_empty());
        assert_eq!(parse_cpu_list("0-23\n"), [0, 1, 2, 3]);
        assert_eq!(parse_cpu_list("0-1"), [0, 1]);
        assert_eq!(parse_cpu_list("3,5-6,9"), [3, 5, 6, 9]);
        assert_eq!(parse_cpu_list("0"), [0]);
        assert!(parse_cpu_list("x").is_empty());
        assert!(parse_cpu_list("").is_empty());
        assert_eq!(
            spec(WorkerKind::Backup, false).get("AllowedCPUs"),
            Some(&PropValue::Bytes(vec![0x0f]))
        );
    }

    #[test]
    fn stdin_is_the_pipe_and_output_goes_to_the_journal() {
        let u = spec(WorkerKind::Backup, false);
        assert_eq!(
            u.get("StandardInputFileDescriptor"),
            Some(&PropValue::StdinFd)
        );
        assert_eq!(u.get("StandardOutput"), Some(&s("journal")));
        assert_eq!(u.get("StandardError"), Some(&s("journal")));
        assert_eq!(
            u.get("ExecStart"),
            Some(&PropValue::Exec(vec![(
                EXE.into(),
                vec![EXE.into(), "backup-worker".into()],
                false
            )]))
        );
        assert!(u.get("PrivateNetwork").is_none());
    }
}
