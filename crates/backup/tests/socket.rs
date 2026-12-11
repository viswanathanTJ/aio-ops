//! Worker protocol, nonce registry and `backup.sock` (Task 9). Every test
//! binds in a temp dir; the uid check is given the current uid (or another
//! one) through `ServeOptions`, so the tests run unprivileged.

use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aio_ops_backup::nonce::NonceRegistry;
use aio_ops_backup::socket::{self, ServeOptions, WorkerEvent, WorkerJobs};
use aio_ops_backup::worker_proto::{
    DestOutcome, DestinationWire, JobDestination, JobKind, JobSpec, KeepSpec, SavedInfo, ServerMsg,
    WorkerMsg, read_frame, write_frame,
};
use aio_ops_core::Clock;
use aio_ops_proto::secret::{SecretBytes, SecretString};
use time::OffsetDateTime;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

const WAIT: Duration = Duration::from_secs(5);

/// A clock that only moves when told to.
struct FakeClock(Mutex<OffsetDateTime>);

impl FakeClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
        )))
    }
    fn advance(&self, secs: i64) {
        *self.0.lock().unwrap() += time::Duration::seconds(secs);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).unwrap();
    b
}

/// Random hex text, so no secret-looking literal is committed.
fn rand_hex(n: usize) -> String {
    random::<32>()[..n]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn new_job_id() -> String {
    aio_ops_backup::ids::new_id()
}

fn my_uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

fn my_gid() -> u32 {
    nix::unistd::getgid().as_raw()
}

fn local_dest(id: &str) -> JobDestination {
    JobDestination {
        dest_id: id.into(),
        config: DestinationWire::Local {
            path: PathBuf::from("/var/backups/aio-ops/self"),
        },
    }
}

fn spec(job_id: &str) -> JobSpec {
    JobSpec {
        job_id: job_id.into(),
        kind: JobKind::Backup,
        password: SecretString::from(rand_hex(16)),
        destinations: vec![local_dest("D1"), local_dest("D2")],
        sources: vec![PathBuf::from("/srv/app")],
        excludes: vec!["*.tmp".into(), "cache/".into()],
        deny: vec!["/srv/app/secret".into(), "/home/*/.ssh".into()],
        tags: vec!["plan:P1".into(), format!("run:{job_id}")],
        keep: Some(KeepSpec {
            last: 0,
            daily: 7,
            weekly: 4,
            monthly: 6,
            within_days: None,
        }),
    }
}

struct Harness {
    _dir: tempfile::TempDir,
    path: PathBuf,
    clock: Arc<FakeClock>,
    registry: Arc<NonceRegistry>,
    jobs: Arc<WorkerJobs>,
}

async fn harness_with(opts: impl FnOnce(ServeOptions) -> ServeOptions) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("backup.sock");
    let clock = FakeClock::new();
    let registry = Arc::new(NonceRegistry::new(clock.clone()));
    let jobs = Arc::new(WorkerJobs::new());
    let listener = socket::bind(&path, my_gid()).unwrap();
    tokio::spawn(socket::serve(
        listener,
        registry.clone(),
        jobs.clone(),
        opts(ServeOptions::new(my_uid())),
    ));
    Harness {
        _dir: dir,
        path,
        clock,
        registry,
        jobs,
    }
}

async fn harness() -> Harness {
    harness_with(|o| o).await
}

async fn hello(path: &Path, nonce: &[u8]) -> UnixStream {
    let mut s = UnixStream::connect(path).await.unwrap();
    let msg = WorkerMsg::Hello {
        nonce: SecretBytes::from(nonce),
    };
    write_frame(&mut s, &msg).await.unwrap();
    s
}

async fn expect_job(s: &mut UnixStream) -> JobSpec {
    match tokio::time::timeout(WAIT, read_frame::<_, ServerMsg>(s))
        .await
        .expect("no frame in time")
        .expect("read failed")
    {
        Some(ServerMsg::Job(spec)) => spec,
        other => panic!("expected Job, got {other:?}"),
    }
}

/// The server closed the stream without sending a frame.
async fn expect_closed(s: &mut UnixStream) {
    let r = tokio::time::timeout(WAIT, read_frame::<_, ServerMsg>(s))
        .await
        .expect("stream not closed in time");
    assert!(matches!(r, Ok(None) | Err(_)), "expected close, got {r:?}");
}

async fn next_event(link: &mut socket::JobLink) -> Option<WorkerEvent> {
    tokio::time::timeout(WAIT, link.recv())
        .await
        .expect("no event in time")
}

#[tokio::test]
async fn nonce_single_use() {
    let reg = NonceRegistry::new(FakeClock::new());
    let (j, n) = (new_job_id(), random::<32>());
    reg.register(&j, n);
    assert_eq!(reg.take(&n).as_deref(), Some(j.as_str()));
    assert_eq!(reg.take(&n), None);

    // Over the socket: the replayed nonce gets no spec.
    let h = harness().await;
    let j = new_job_id();
    let n = random::<32>();
    let _link = h.jobs.offer(spec(&j)).unwrap();
    h.registry.register(&j, n);
    let mut first = hello(&h.path, &n).await;
    assert_eq!(expect_job(&mut first).await.job_id, j);
    let mut replay = hello(&h.path, &n).await;
    expect_closed(&mut replay).await;
}

#[tokio::test]
async fn nonce_expires_after_60s() {
    let clock = FakeClock::new();
    let reg = NonceRegistry::new(clock.clone());
    let (j1, n1) = (new_job_id(), random::<32>());
    reg.register(&j1, n1);
    clock.advance(59);
    assert_eq!(reg.take(&n1).as_deref(), Some(j1.as_str()));

    let (j2, n2) = (new_job_id(), random::<32>());
    reg.register(&j2, n2);
    clock.advance(60);
    assert_eq!(reg.take(&n2), None);

    // Over the socket: an expired nonce gets no spec.
    let h = harness().await;
    let (j, n) = (new_job_id(), random::<32>());
    let _link = h.jobs.offer(spec(&j)).unwrap();
    h.registry.register(&j, n);
    h.clock.advance(61);
    let mut s = hello(&h.path, &n).await;
    expect_closed(&mut s).await;
}

#[tokio::test]
async fn nonce_bound_to_job() {
    let reg = NonceRegistry::new(FakeClock::new());
    let (j1, n1, j2, n2) = (new_job_id(), random::<32>(), new_job_id(), random::<32>());
    reg.register(&j1, n1);
    reg.register(&j2, n2);
    assert_eq!(reg.take(&n2).as_deref(), Some(j2.as_str()));
    // A new nonce for a job replaces its old one.
    let n3 = random::<32>();
    reg.register(&j1, n3);
    assert_eq!(reg.take(&n1), None);
    assert_eq!(reg.take(&n3).as_deref(), Some(j1.as_str()));
    // Wrong lengths never match.
    reg.register(&j1, n1);
    assert_eq!(reg.take(&n1[..31]), None);
    assert_eq!(reg.take(&[n1.as_slice(), &[0]].concat()), None);

    // Over the socket: each nonce gets its own job's spec only.
    let h = harness().await;
    let (ja, na, jb, nb) = (new_job_id(), random::<32>(), new_job_id(), random::<32>());
    let _la = h.jobs.offer(spec(&ja)).unwrap();
    let _lb = h.jobs.offer(spec(&jb)).unwrap();
    h.registry.register(&ja, na);
    h.registry.register(&jb, nb);
    let mut sb = hello(&h.path, &nb).await;
    assert_eq!(expect_job(&mut sb).await.job_id, jb);
    let mut sa = hello(&h.path, &na).await;
    assert_eq!(expect_job(&mut sa).await.job_id, ja);

    // A valid nonce whose job has no offered spec gets nothing.
    let (jc, nc) = (new_job_id(), random::<32>());
    h.registry.register(&jc, nc);
    let mut sc = hello(&h.path, &nc).await;
    expect_closed(&mut sc).await;
}

#[tokio::test]
async fn wrong_uid_dropped_before_spec() {
    let h = harness_with(|o| ServeOptions {
        worker_uid: my_uid().wrapping_add(1),
        ..o
    })
    .await;
    let (j, n) = (new_job_id(), random::<32>());
    let _link = h.jobs.offer(spec(&j)).unwrap();
    h.registry.register(&j, n);
    let mut s = hello(&h.path, &n).await;
    expect_closed(&mut s).await;
    // The server read nothing: the nonce is still unused.
    assert_eq!(h.registry.take(&n).as_deref(), Some(j.as_str()));
}

#[tokio::test]
async fn garbage_frame_closes_only_that_stream() {
    let h = harness_with(|o| ServeOptions {
        hello_timeout: Duration::from_millis(300),
        ..o
    })
    .await;
    let (j, n) = (new_job_id(), random::<32>());
    let _link = h.jobs.offer(spec(&j)).unwrap();
    h.registry.register(&j, n);

    // An oversized length header.
    let mut big = UnixStream::connect(&h.path).await.unwrap();
    big.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
    // A body that is not JSON.
    let mut junk = UnixStream::connect(&h.path).await.unwrap();
    let body = b"not json at all";
    junk.write_all(&(body.len() as u32).to_be_bytes())
        .await
        .unwrap();
    junk.write_all(body).await.unwrap();
    // A valid frame that is not Hello.
    let mut early = UnixStream::connect(&h.path).await.unwrap();
    write_frame(&mut early, &WorkerMsg::Done).await.unwrap();
    // Nothing at all: closed after the Hello timeout.
    let mut silent = UnixStream::connect(&h.path).await.unwrap();

    expect_closed(&mut big).await;
    expect_closed(&mut junk).await;
    expect_closed(&mut early).await;
    expect_closed(&mut silent).await;

    // The server still serves a valid worker.
    let mut ok = hello(&h.path, &n).await;
    assert_eq!(expect_job(&mut ok).await.job_id, j);
}

#[tokio::test]
async fn frames_forwarded_and_cancel_sent() {
    let h = harness().await;
    let (j, n) = (new_job_id(), random::<32>());
    let mut link = h.jobs.offer(spec(&j)).unwrap();
    h.registry.register(&j, n);
    let mut s = hello(&h.path, &n).await;
    let got = expect_job(&mut s).await;
    assert_eq!(got.password.expose().len(), 32);
    assert_eq!(got.excludes, vec!["*.tmp".to_owned(), "cache/".to_owned()]);
    assert!(matches!(
        next_event(&mut link).await,
        Some(WorkerEvent::Connected)
    ));

    write_frame(
        &mut s,
        &WorkerMsg::Progress {
            dest_id: "D1".into(),
            files_done: 3,
            bytes_done: 4096,
        },
    )
    .await
    .unwrap();
    let saved = DestOutcome::Saved {
        restic_id: rand_hex(32),
        bytes_new: 10,
        bytes_total: 20,
        files: 3,
        error_count: 1,
        time: 1_800_000_000,
        forgotten: vec![rand_hex(32)],
    };
    write_frame(
        &mut s,
        &WorkerMsg::DestResult {
            dest_id: "D1".into(),
            outcome: saved.clone(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        next_event(&mut link).await,
        Some(WorkerEvent::Progress {
            dest_id: "D1".into(),
            files_done: 3,
            bytes_done: 4096
        })
    );
    assert_eq!(
        next_event(&mut link).await,
        Some(WorkerEvent::DestResult {
            dest_id: "D1".into(),
            outcome: saved
        })
    );

    link.cancel();
    match tokio::time::timeout(WAIT, read_frame::<_, ServerMsg>(&mut s))
        .await
        .unwrap()
        .unwrap()
    {
        Some(ServerMsg::Cancel) => {}
        other => panic!("expected Cancel, got {other:?}"),
    }

    write_frame(
        &mut s,
        &WorkerMsg::DestResult {
            dest_id: "D2".into(),
            outcome: DestOutcome::Failed {
                auth_expired: false,
                error: "cancelled".into(),
                saved: None,
            },
        },
    )
    .await
    .unwrap();
    write_frame(&mut s, &WorkerMsg::Done).await.unwrap();
    assert!(matches!(
        next_event(&mut link).await,
        Some(WorkerEvent::DestResult { .. })
    ));
    assert_eq!(next_event(&mut link).await, Some(WorkerEvent::Done));
    assert_eq!(next_event(&mut link).await, None);
    expect_closed(&mut s).await;
}

#[tokio::test]
async fn dropped_link_withdraws_the_offer() {
    let h = harness().await;
    let (j, n) = (new_job_id(), random::<32>());
    let link = h.jobs.offer(spec(&j)).unwrap();
    assert!(h.jobs.offer(spec(&j)).is_err(), "a job is offered once");
    drop(link);
    h.registry.register(&j, n);
    let mut s = hello(&h.path, &n).await;
    expect_closed(&mut s).await;
    // The id is free again.
    let _again = h.jobs.offer(spec(&j)).unwrap();
}

#[tokio::test]
async fn socket_mode_0660_and_atomic_rename() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("backup.sock");
    // A stale file at the final name is replaced by the rename.
    std::fs::write(&path, b"stale").unwrap();
    let listener = socket::bind(&path, my_gid()).unwrap();
    let meta = std::fs::symlink_metadata(&path).unwrap();
    assert!(std::os::unix::fs::FileTypeExt::is_socket(&meta.file_type()));
    assert_eq!(meta.permissions().mode() & 0o7777, 0o660);
    assert_eq!(meta.gid(), my_gid());
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, vec![std::ffi::OsString::from("backup.sock")]);
    // It accepts.
    let _c = UnixStream::connect(&path).await.unwrap();
    let _ = tokio::time::timeout(WAIT, listener.accept())
        .await
        .unwrap()
        .unwrap();

    // A failed chown leaves no temp file behind (root may chown to any gid).
    let member_of_0 = nix::unistd::getgroups()
        .unwrap()
        .iter()
        .any(|g| g.as_raw() == 0);
    if my_uid() != 0 && my_gid() != 0 && !member_of_0 {
        let p2 = dir.path().join("other.sock");
        assert!(socket::bind(&p2, 0).is_err());
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(
            names
                .iter()
                .all(|n| !n.as_bytes().windows(5).any(|w| w == b".tmp-")),
            "temp file left: {names:?}"
        );
        assert!(!p2.exists());
    }
}

#[test]
fn jobspec_debug_redacts() {
    let password = rand_hex(12);
    let (ak, sk, pk, dav, user_pw, sig) = (
        rand_hex(10),
        rand_hex(14),
        rand_hex(16),
        rand_hex(11),
        rand_hex(9),
        rand_hex(8),
    );
    let mut s = spec(&new_job_id());
    s.password = SecretString::from(password.as_str());
    s.destinations = vec![
        JobDestination {
            dest_id: "S3".into(),
            config: DestinationWire::S3 {
                endpoint: format!("https://u:{user_pw}@s3.example.com:9000/p?sig={sig}#f"),
                region: "us-east-1".into(),
                bucket: "b".into(),
                prefix: "aio".into(),
                access_key: SecretString::from(ak.as_str()),
                secret_key: SecretString::from(sk.as_str()),
            },
        },
        JobDestination {
            dest_id: "SF".into(),
            config: DestinationWire::Sftp {
                host: "sftp.example.com".into(),
                port: 22,
                user: "backup".into(),
                root: "/r".into(),
                private_key: SecretString::from(pk.as_str()),
                host_key: "ssh-ed25519 AAAA".into(),
            },
        },
        JobDestination {
            dest_id: "WD".into(),
            config: DestinationWire::WebDav {
                endpoint: "https://dav.example.com/r".into(),
                root: "/r".into(),
                user: "u".into(),
                password: SecretString::from(dav.as_str()),
            },
        },
    ];
    let secrets = [&password, &ak, &sk, &pk, &dav, &user_pw, &sig];
    let dbg = format!("{s:?}");
    let msg = format!("{:?}", ServerMsg::Job(s.clone()));
    for out in [&dbg, &msg] {
        for secret in secrets {
            assert!(!out.contains(secret.as_str()), "leak in {out}");
        }
    }
    assert!(dbg.contains("s3.example.com:9000"), "{dbg}");

    let nonce = random::<32>();
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let hello = format!(
        "{:?}",
        WorkerMsg::Hello {
            nonce: SecretBytes::from(nonce.as_slice())
        }
    );
    assert!(
        !hello.contains(&hex) && !hello.contains(&format!("{nonce:?}")),
        "{hello}"
    );
}

#[test]
fn jobspec_wire_roundtrip_and_strict() {
    let s = spec(&new_job_id());
    let json = serde_json::to_value(ServerMsg::Job(s.clone())).unwrap();
    assert_eq!(json["type"], "Job");
    let back: ServerMsg = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(back, ServerMsg::Job(s));
    let mut extra = json;
    extra["surprise"] = serde_json::json!(1);
    assert!(serde_json::from_value::<ServerMsg>(extra).is_err());
    let ok_hello = serde_json::to_value(WorkerMsg::Hello {
        nonce: SecretBytes::from(random::<32>().as_slice()),
    })
    .unwrap();
    assert!(serde_json::from_value::<WorkerMsg>(ok_hello.clone()).is_ok());
    let mut bad_hello = ok_hello;
    bad_hello["x"] = serde_json::json!(1);
    assert!(serde_json::from_value::<WorkerMsg>(bad_hello).is_err());
}

type Mutation = Box<dyn Fn(&mut JobSpec)>;

#[test]
fn jobspec_validate() {
    let ok = spec(&new_job_id());
    assert!(ok.validate().is_ok());
    let cases: Vec<(&str, Mutation)> = vec![
        ("bad job id", Box::new(|s| s.job_id = "J1".into())),
        (
            "negated exclude",
            Box::new(|s| s.excludes.push("!keep".into())),
        ),
        (
            "empty exclude",
            Box::new(|s| s.excludes.push(String::new())),
        ),
        ("NUL exclude", Box::new(|s| s.excludes.push("a\0b".into()))),
        ("relative deny", Box::new(|s| s.deny.push("srv".into()))),
        ("NUL deny", Box::new(|s| s.deny.push("/a\0".into()))),
        (
            "relative source",
            Box::new(|s| s.sources.push("srv".into())),
        ),
        (
            "non-UTF-8 source",
            Box::new(|s| {
                s.sources
                    .push(PathBuf::from(std::ffi::OsStr::from_bytes(b"/srv/\xff")));
            }),
        ),
        (
            "non-UTF-8 local path",
            Box::new(|s| {
                s.destinations[0].config = DestinationWire::Local {
                    path: PathBuf::from(std::ffi::OsStr::from_bytes(b"/b/\xfe")),
                };
            }),
        ),
        ("no destination", Box::new(|s| s.destinations.clear())),
        (
            "duplicate destination",
            Box::new(|s| s.destinations[1].dest_id = "D1".into()),
        ),
        ("backup without sources", Box::new(|s| s.sources.clear())),
        ("probe with sources", Box::new(|s| s.kind = JobKind::Probe)),
        (
            "empty password",
            Box::new(|s| s.password = SecretString::from("")),
        ),
        ("control char tag", Box::new(|s| s.tags.push("a\nb".into()))),
        (
            "endpoint with credentials",
            Box::new(|s| {
                s.destinations[0].config = DestinationWire::WebDav {
                    endpoint: format!("https://u:{}@dav.example.com", rand_hex(2)),
                    root: "/".into(),
                    user: "u".into(),
                    password: SecretString::from(rand_hex(4)),
                };
            }),
        ),
    ];
    for (name, mutate) in cases {
        let mut s = ok.clone();
        mutate(&mut s);
        assert!(s.validate().is_err(), "{name} accepted");
        // An invalid spec is never offered to a worker.
        assert!(WorkerJobs::new().offer(s).is_err(), "{name} offered");
    }
    let mut probe = ok.clone();
    probe.kind = JobKind::Probe;
    probe.sources.clear();
    probe.keep = None;
    assert!(probe.validate().is_ok());
}

#[test]
fn failed_outcome_carries_an_optional_saved_snapshot() {
    // Without `saved` (an older worker, or nothing was saved): None, and it
    // is not written back.
    let plain: DestOutcome =
        serde_json::from_str(r#"{"result":"failed","auth_expired":false,"error":"x"}"#).unwrap();
    assert_eq!(
        plain,
        DestOutcome::Failed {
            auth_expired: false,
            error: "x".into(),
            saved: None,
        }
    );
    assert!(!serde_json::to_string(&plain).unwrap().contains("saved"));
    let with = DestOutcome::Failed {
        auth_expired: false,
        error: "forget failed".into(),
        saved: Some(SavedInfo {
            restic_id: "ab".repeat(32),
            bytes_new: 1,
            bytes_total: 2,
            files: 3,
            error_count: 0,
            time: 1_800_000_000,
        }),
    };
    let back: DestOutcome = serde_json::from_str(&serde_json::to_string(&with).unwrap()).unwrap();
    assert_eq!(back, with);
    // Still strict.
    assert!(
        serde_json::from_str::<DestOutcome>(
            r#"{"result":"failed","auth_expired":false,"error":"x","extra":1}"#
        )
        .is_err()
    );
}
