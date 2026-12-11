//! `aio-ops backup ls|run|snapshots|recover` and the backup doctor checks,
//! on a temp data dir with a migrated database. Recover runs against a local
//! (fs) repository made with `RusticEngine` in the test. Every password and
//! kit is built at run time.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use aio_ops_backup::repo::{destinations, runs, snapshots};
use aio_ops_backup::{
    DestinationRow, Provider, RunFinish, RunState, SELF_PLAN_ID, SnapshotRow, ids,
};
use aio_ops_backup_engine::{
    DestinationConfig, Progress, RepoEngine, RusticEngine, SnapshotOutcome, SnapshotRequest,
};
use aio_ops_cli::backup::doctor as bdoctor;
use aio_ops_cli::backup::kit::{self, Kit, KitDestination, Location};
use aio_ops_cli::backup::recover::{self, Prompter, RecoverArgs, RecoverError};
use aio_ops_cli::backup::{cmd, doctor_checks};
use aio_ops_cli::db_cmd::{self, CliDb, Outcome};
use aio_ops_cli::doctor::{CheckResult, DoctorCtx};
use aio_ops_core::Config;
use aio_ops_proto::secret::SecretString;

// ---------------------------------------------------------------- helpers

async fn cli_db() -> (CliDb, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        data_dir: dir.path().join("data"),
        ..Config::default()
    };
    (db_cmd::open(config).await.unwrap(), dir)
}

fn done(o: Outcome) -> String {
    match o {
        Outcome::Done(t) => t,
        Outcome::Written => String::new(),
        Outcome::Usage(m) => panic!("usage: {m}"),
        Outcome::Failed(m) => panic!("failed: {m}"),
    }
}

fn dest(label: &str) -> DestinationRow {
    DestinationRow {
        id: ids::new_id(),
        provider: Provider::Local,
        label: label.to_owned(),
        account_hint: None,
        config: r#"{"root_id":0,"name":"aio-ops"}"#.to_owned(),
        secret_fields: "[]".to_owned(),
        is_default_local: false,
        auth_state: "ok".to_owned(),
        auth_error: None,
        created_by: "system".to_owned(),
        created_at: 1_000,
    }
}

fn snap(dest_id: &str, restic: char, time: i64) -> SnapshotRow {
    SnapshotRow {
        id: ids::new_id(),
        destination_id: dest_id.to_owned(),
        restic_id: restic.to_string().repeat(64),
        plan_id: Some(SELF_PLAN_ID.to_owned()),
        run_id: None,
        time,
        paths: "[]".to_owned(),
        tags: "[]".to_owned(),
        bytes_total: Some(2048),
        bytes_new: Some(1024),
        files: Some(3),
        error_count: 0,
        pinned: false,
        keep_until: None,
        forgotten_at: None,
    }
}

/// A random base64url repo password, built at run time.
fn random_password() -> String {
    format!("{}{}", ids::new_id(), ids::new_id()).to_lowercase()
}

/// Fails the test if any prompt is shown.
struct NoPrompt;
impl Prompter for NoPrompt {
    fn hidden(&mut self, prompt: &str) -> std::io::Result<SecretString> {
        panic!("unexpected hidden prompt: {prompt}")
    }
    fn line(&mut self, prompt: &str) -> std::io::Result<String> {
        panic!("unexpected prompt: {prompt}")
    }
}

struct Quiet;
impl Progress for Quiet {
    fn report(&self, _files: u64, _bytes: u64) {}
    fn cancelled(&self) -> bool {
        false
    }
}

fn find(root: &Path, name: &str) -> Option<PathBuf> {
    for e in fs::read_dir(root).ok()? {
        let p = e.ok()?.path();
        if p.file_name().is_some_and(|n| n == name) {
            return Some(p);
        }
        if p.is_dir()
            && let Some(f) = find(&p, name)
        {
            return Some(f);
        }
    }
    None
}

// -------------------------------------------------------------- commands

#[tokio::test]
async fn ls_json_lists_self_plan() {
    let (db, _dir) = cli_db().await;
    let text = done(cmd::ls(&db, true).await.unwrap());
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let plans = v.as_array().unwrap();
    let me = plans
        .iter()
        .find(|p| p["id"] == SELF_PLAN_ID)
        .expect("self plan listed");
    assert_eq!(me["name"], "aio-ops-self");
    assert_eq!(me["kind"], "self");
    assert_eq!(me["enabled"], true);
    assert!(me["last_run"].is_null());

    // The table form names it too.
    let table = done(cmd::ls(&db, false).await.unwrap());
    assert!(table.starts_with("NAME"), "{table}");
    assert!(table.contains("aio-ops-self"), "{table}");
}

#[tokio::test]
async fn run_inserts_queued_and_audits_in_one_tx() {
    let (db, _dir) = cli_db().await;
    let out = done(cmd::run_plan(&db, "aio-ops-self", None).await.unwrap());
    assert!(out.starts_with("Queued run "), "{out}");

    let mut c = db.pool.acquire().await.unwrap();
    let run = runs::last_for_plan(&mut c, SELF_PLAN_ID)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.state, RunState::Queued);
    assert_eq!(run.trigger.as_str(), "cli");
    assert_eq!(run.requested_by.as_deref(), Some(db.actor.as_str()));
    assert!(out.contains(&run.id), "{out}");

    let (kind, actor, target, summary): (String, Option<String>, Option<String>, String) =
        sqlx_row(&db, "backup.run_requested").await.unwrap();
    assert_eq!(kind, "cli");
    assert_eq!(actor.as_deref(), Some(db.actor.as_str()));
    assert_eq!(target.as_deref(), Some(SELF_PLAN_ID));
    let summary: serde_json::Value = serde_json::from_str(&summary).unwrap();
    assert_eq!(summary["run_id"], run.id.as_str());
    assert_eq!(summary["plan"], "aio-ops-self");

    // One transaction: when the audit write fails, no run is left behind.
    aio_ops_db::sqlx::query(
        "CREATE TRIGGER no_audit BEFORE INSERT ON audit_log \
         BEGIN SELECT RAISE(ABORT, 'audit refused'); END",
    )
    .execute(&mut *c)
    .await
    .unwrap();
    aio_ops_db::sqlx::query("DELETE FROM backup_run_destinations")
        .execute(&mut *c)
        .await
        .unwrap();
    aio_ops_db::sqlx::query("DELETE FROM backup_runs")
        .execute(&mut *c)
        .await
        .unwrap();
    drop(c);
    assert!(cmd::run_plan(&db, "aio-ops-self", None).await.is_err());
    let mut c = db.pool.acquire().await.unwrap();
    assert!(
        runs::last_for_plan(&mut c, SELF_PLAN_ID)
            .await
            .unwrap()
            .is_none(),
        "the run outlived its failed audit entry"
    );
}

async fn sqlx_row(
    db: &CliDb,
    action: &str,
) -> Option<(String, Option<String>, Option<String>, String)> {
    aio_ops_db::sqlx::query_as(
        "SELECT actor_kind, actor_id, target, summary FROM audit_log WHERE action = ? \
         ORDER BY seq DESC LIMIT 1",
    )
    .bind(action)
    .fetch_optional(&db.pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn run_unknown_plan_is_refused() {
    let (db, _dir) = cli_db().await;
    match cmd::run_plan(&db, "no-such-plan", None).await.unwrap() {
        Outcome::Failed(m) => assert!(m.contains("no-such-plan"), "{m}"),
        _ => panic!("unknown plan accepted"),
    }
}

/// `--wait` polls until the run is final: 0 for succeeded or skipped, 1
/// otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn run_wait_follows_the_run_to_its_end() {
    for (end, ok) in [(RunState::Succeeded, true), (RunState::Failed, false)] {
        let (db, _dir) = cli_db().await;
        let pool = db.pool.clone();
        let finisher = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(30)).await;
                let mut c = pool.acquire().await.unwrap();
                let Some(run) = runs::last_for_plan(&mut c, SELF_PLAN_ID).await.unwrap() else {
                    continue;
                };
                runs::finish(
                    &mut c,
                    &run.id,
                    &RunFinish {
                        state: end,
                        ended_at: 2_000,
                        bytes_new: None,
                        bytes_total: None,
                        files: None,
                        error: (!ok).then(|| "destination unreachable".to_owned()),
                        skip_reason: None,
                    },
                )
                .await
                .unwrap();
                return;
            }
        });
        let wait = cmd::Wait {
            every: Duration::from_millis(20),
            timeout: None,
            hint_after: Duration::from_secs(60),
        };
        let out = cmd::run_plan(&db, "aio-ops-self", Some(wait))
            .await
            .unwrap();
        finisher.await.unwrap();
        match (out, ok) {
            (Outcome::Done(t), true) => assert!(t.contains("succeeded"), "{t}"),
            (Outcome::Failed(t), false) => assert!(t.contains("failed"), "{t}"),
            _ => panic!("wrong outcome for {end:?}"),
        }
    }
}

/// `--wait --timeout` gives up (exit 1) and leaves the run queued.
#[tokio::test]
async fn run_wait_times_out_and_leaves_the_run() {
    let (db, _dir) = cli_db().await;
    let wait = cmd::Wait {
        every: Duration::from_millis(10),
        timeout: Some(Duration::from_millis(80)),
        hint_after: Duration::from_millis(20),
    };
    match cmd::run_plan(&db, "aio-ops-self", Some(wait))
        .await
        .unwrap()
    {
        Outcome::Failed(m) => assert!(m.contains("still queued"), "{m}"),
        _ => panic!("the wait did not time out"),
    }
    let mut c = db.pool.acquire().await.unwrap();
    let run = runs::last_for_plan(&mut c, SELF_PLAN_ID)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.state, RunState::Queued);
}

#[tokio::test]
async fn snapshots_reads_cache() {
    let (db, _dir) = cli_db().await;
    let (a, b) = (dest("local-default"), dest("offsite"));
    let mut c = db.pool.acquire().await.unwrap();
    destinations::insert(&mut c, &a).await.unwrap();
    destinations::insert(&mut c, &b).await.unwrap();
    let mut forgotten = snap(&b.id, 'c', 1_700_000_300);
    forgotten.forgotten_at = Some(1_700_000_400);
    snapshots::upsert_many(
        &mut c,
        &[
            snap(&a.id, 'a', 1_700_000_000),
            snap(&b.id, 'b', 1_700_000_100),
            forgotten,
        ],
    )
    .await
    .unwrap();
    drop(c);

    let all: serde_json::Value =
        serde_json::from_str(&done(cmd::snapshots(&db, None, None, true).await.unwrap())).unwrap();
    let all = all.as_array().unwrap();
    assert_eq!(all.len(), 2, "forgotten snapshots are not listed");
    assert_eq!(all[0]["restic_id"], "b".repeat(64), "newest first");
    assert_eq!(all[0]["destination"], "offsite");
    assert_eq!(all[0]["plan"], "aio-ops-self");

    let only: serde_json::Value = serde_json::from_str(&done(
        cmd::snapshots(&db, Some("aio-ops-self"), Some("local-default"), true)
            .await
            .unwrap(),
    ))
    .unwrap();
    assert_eq!(only.as_array().unwrap().len(), 1);
    assert_eq!(only[0]["restic_id"], "a".repeat(64));

    let table = done(cmd::snapshots(&db, None, None, false).await.unwrap());
    assert!(
        table.contains("bbbbbbbb") && table.contains("offsite"),
        "{table}"
    );

    match cmd::snapshots(&db, None, Some("nowhere"), false)
        .await
        .unwrap()
    {
        Outcome::Failed(m) => assert!(m.contains("nowhere"), "{m}"),
        _ => panic!("unknown destination accepted"),
    }
}

// ------------------------------------------------------------------- kit

fn local_kit(password: &str, repo: &Path) -> String {
    let k = Kit {
        instance: "ops.example.com".to_owned(),
        password: SecretString::from(password),
        destinations: vec![KitDestination {
            label: "local-default".to_owned(),
            location: Location::Local {
                path: repo.to_path_buf(),
            },
        }],
    };
    kit::render(&k).unwrap().to_string()
}

#[test]
fn kit_parse_rejects_unknown_version() {
    let pw = random_password();
    let text = local_kit(&pw, Path::new("/var/backups/aio-ops/aio-ops"));
    let k = kit::parse(&text).unwrap();
    assert_eq!(k.password.expose(), pw);

    let v2 = text.replace("aio-ops-backup-kit: 1", "aio-ops-backup-kit: 2");
    let err = kit::parse(&v2).unwrap_err().to_string();
    assert!(err.contains("version"), "{err}");

    // Errors name the line, never its content (it may be the password).
    let bad = text.replace("password: ", "pasword: ");
    let err = kit::parse(&bad).unwrap_err().to_string();
    assert!(err.contains("line"), "{err}");
    assert!(!err.contains(&pw), "the error echoes the password: {err}");
}

#[test]
fn kit_round_trips_every_provider() {
    let pw = random_password();
    let k = Kit {
        instance: "ops.example.com".to_owned(),
        password: SecretString::from(pw.as_str()),
        destinations: vec![
            KitDestination {
                label: "local|default %".to_owned(),
                location: Location::Local {
                    path: PathBuf::from("/var/backups/aio-ops/aio-ops"),
                },
            },
            KitDestination {
                label: "bucket".to_owned(),
                location: Location::S3 {
                    endpoint: "https://s3.example.com".to_owned(),
                    region: "eu-central-1".to_owned(),
                    bucket: "backups".to_owned(),
                    prefix: "vps/one".to_owned(),
                },
            },
            KitDestination {
                label: "box".to_owned(),
                location: Location::Sftp {
                    host: "sftp.example.com".to_owned(),
                    port: 2222,
                    user: "backup".to_owned(),
                    root: "/srv/repos/a&b".to_owned(),
                },
            },
            KitDestination {
                label: "dav".to_owned(),
                location: Location::WebDav {
                    endpoint: "https://dav.example.com/remote.php/dav".to_owned(),
                    root: "/backups".to_owned(),
                    user: "owner".to_owned(),
                },
            },
        ],
    };
    let text = kit::render(&k).unwrap();
    assert!(text.starts_with("aio-ops-backup-kit: 1\n"));
    // Prose lines starting with `#` are allowed anywhere.
    let with_prose = format!(
        "# AIO Ops backup recovery kit\n\n{}\n# keep it safe\n",
        text.as_str()
    );
    let back = kit::parse(&with_prose).unwrap();
    assert_eq!(back.instance, k.instance);
    assert_eq!(back.password.expose(), pw);
    assert_eq!(back.destinations, k.destinations);
}

#[test]
fn kit_render_refuses_what_parse_would_refuse() {
    let pw = random_password();
    let kit_with = |instance: &str, label: &str| Kit {
        instance: instance.to_owned(),
        password: SecretString::from(pw.as_str()),
        destinations: vec![KitDestination {
            label: label.to_owned(),
            location: Location::Local {
                path: PathBuf::from("/var/backups/aio-ops/aio-ops"),
            },
        }],
    };
    assert!(kit::render(&kit_with("ops.example.com", "local")).is_ok());
    // A newline in the instance would smuggle in another key line.
    let forged = format!("ops.example.com\ndestination: x|local|/{}", "tmp");
    let err = kit::render(&kit_with(&forged, "local"))
        .unwrap_err()
        .to_string();
    assert!(!err.contains(&pw), "{err}");
    assert!(kit::render(&kit_with("ops.example.com", "lo\u{7}cal")).is_err());
    assert!(kit::render(&kit_with("", "local")).is_err());
}

// --------------------------------------------------------------- recover

#[tokio::test(flavor = "multi_thread")]
async fn recover_restores_self_snapshot_without_server() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let pw = random_password();
    let cfg = DestinationConfig::Local { path: repo.clone() };
    let handle = RusticEngine
        .open_or_init(&cfg, &SecretString::from(pw.as_str()), &cache)
        .await
        .unwrap();

    // The self snapshot, then a newer one of another plan.
    let src = tmp.path().join("self-copy");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("aio-ops.db"), b"sqlite bytes").unwrap();
    fs::write(
        src.join("config.toml"),
        b"data_dir = \"/var/lib/aio-ops\"\n",
    )
    .unwrap();
    let self_tag = format!("plan:{SELF_PLAN_ID}");
    let req = |source: &Path, tag: &str| SnapshotRequest {
        sources: vec![source.to_path_buf()],
        excludes: vec![],
        tags: vec![tag.to_owned(), "aio-ops".to_owned()],
        host: "aio-ops".to_owned(),
        parent_by_tags: vec![tag.to_owned()],
    };
    let SnapshotOutcome::Saved(_) = RusticEngine
        .snapshot(&handle, &req(&src, &self_tag), &Quiet)
        .await
        .unwrap()
    else {
        panic!("not saved")
    };
    let other = tmp.path().join("other");
    fs::create_dir_all(&other).unwrap();
    fs::write(other.join("unrelated.txt"), b"x").unwrap();
    RusticEngine
        .snapshot(
            &handle,
            &req(&other, "plan:01J00000000000000000000000"),
            &Quiet,
        )
        .await
        .unwrap();
    drop(handle);

    let kit_path = tmp.path().join("kit.txt");
    fs::write(&kit_path, local_kit(&pw, &repo)).unwrap();
    let to = tmp.path().join("restored");
    let args = RecoverArgs {
        kit: kit_path,
        destination: None,
        snapshot: "latest".to_owned(),
        to: to.clone(),
    };
    let out = recover::recover(&args, &mut NoPrompt, &tmp.path().join("work"))
        .await
        .unwrap();

    let db = find(&to, "aio-ops.db").expect("aio-ops.db restored");
    assert_eq!(fs::read(&db).unwrap(), b"sqlite bytes");
    assert!(find(&to, "config.toml").is_some());
    assert!(
        find(&to, "unrelated.txt").is_none(),
        "restored the wrong plan"
    );
    assert!(out.contains(&db.display().to_string()), "{out}");
    assert!(
        out.contains("Vault secrets need the Vault recovery kit (`aio-ops vault recover`)."),
        "{out}"
    );
    assert!(out.contains("local.key"), "{out}");
    assert!(!out.contains(&pw), "the password is printed");
    assert_eq!(
        fs::metadata(&to).unwrap().permissions().mode() & 0o777,
        0o700
    );
}

#[tokio::test]
async fn recover_refuses_non_empty_target() {
    let tmp = tempfile::tempdir().unwrap();
    let pw = random_password();
    let kit_path = tmp.path().join("kit.txt");
    fs::write(&kit_path, local_kit(&pw, &tmp.path().join("repo"))).unwrap();
    let to = tmp.path().join("busy");
    fs::create_dir_all(&to).unwrap();
    fs::write(to.join("keep-me"), b"precious").unwrap();
    let args = RecoverArgs {
        kit: kit_path,
        destination: None,
        snapshot: "latest".to_owned(),
        to: to.clone(),
    };
    match recover::recover(&args, &mut NoPrompt, &tmp.path().join("work")).await {
        Err(RecoverError::Usage(m)) => assert!(m.contains("not empty"), "{m}"),
        other => panic!("non-empty target accepted: {:?}", other.map(|_| ())),
    }
    assert_eq!(fs::read(to.join("keep-me")).unwrap(), b"precious");
}

/// Root recover must never restore through a symlink or into a dir other
/// users can change.
#[tokio::test]
async fn recover_refuses_symlinked_or_shared_targets() {
    let tmp = tempfile::tempdir().unwrap();
    let pw = random_password();
    let kit_path = tmp.path().join("kit.txt");
    fs::write(&kit_path, local_kit(&pw, &tmp.path().join("repo"))).unwrap();
    let args = |to: PathBuf| RecoverArgs {
        kit: kit_path.clone(),
        destination: None,
        snapshot: "latest".to_owned(),
        to,
    };
    let work = tmp.path().join("work");

    // A symlink to an (empty) dir elsewhere.
    let outside = tmp.path().join("outside");
    mkdir(&outside, 0o755);
    let link = tmp.path().join("link");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    match recover::recover(&args(link), &mut NoPrompt, &work).await {
        Err(RecoverError::Usage(m)) => assert!(m.contains("symbolic link"), "{m}"),
        other => panic!("symlinked target accepted: {:?}", other.map(|_| ())),
    }
    assert_eq!(
        fs::metadata(&outside).unwrap().permissions().mode() & 0o7777,
        0o755
    );

    // A parent everyone can write to (no sticky bit).
    let shared = tmp.path().join("shared");
    mkdir(&shared, 0o777);
    match recover::recover(&args(shared.join("out")), &mut NoPrompt, &work).await {
        Err(RecoverError::Usage(m)) => assert!(m.contains("other users can write"), "{m}"),
        other => panic!("shared parent accepted: {:?}", other.map(|_| ())),
    }
    assert!(!shared.join("out").exists());
}

#[tokio::test]
async fn recover_needs_a_destination_choice_and_a_repo() {
    let tmp = tempfile::tempdir().unwrap();
    let pw = random_password();
    let k = Kit {
        instance: "ops.example.com".to_owned(),
        password: SecretString::from(pw.as_str()),
        destinations: vec![
            KitDestination {
                label: "one".to_owned(),
                location: Location::Local {
                    path: tmp.path().join("missing-repo"),
                },
            },
            KitDestination {
                label: "two".to_owned(),
                location: Location::Local {
                    path: tmp.path().join("other"),
                },
            },
        ],
    };
    let kit_path = tmp.path().join("kit.txt");
    fs::write(&kit_path, kit::render(&k).unwrap().as_bytes()).unwrap();
    let mut args = RecoverArgs {
        kit: kit_path,
        destination: None,
        snapshot: "latest".to_owned(),
        to: tmp.path().join("out"),
    };
    let work = tmp.path().join("work");
    match recover::recover(&args, &mut NoPrompt, &work).await {
        Err(RecoverError::Usage(m)) => assert!(m.contains("--destination"), "{m}"),
        other => panic!("ambiguous destination accepted: {:?}", other.map(|_| ())),
    }
    args.destination = Some("one".to_owned());
    match recover::recover(&args, &mut NoPrompt, &work).await {
        Err(RecoverError::Failed(m)) => assert!(m.contains("no backup repository"), "{m}"),
        other => panic!("missing repo accepted: {:?}", other.map(|_| ())),
    }
    assert!(
        !tmp.path().join("missing-repo").exists(),
        "a repo was created"
    );
}

#[test]
fn recover_re_execs_only_for_sftp() {
    assert!(recover::needs_ssh_env("sftp", false));
    assert!(!recover::needs_ssh_env("sftp", true));
    for p in ["local", "s3", "webdav"] {
        assert!(!recover::needs_ssh_env(p, false), "{p}");
    }
}

// ---------------------------------------------------------------- doctor

#[test]
fn doctor_checks_have_unique_backup_ids() {
    let checks = doctor_checks();
    let mut ids: Vec<_> = checks.iter().map(|c| c.id).collect();
    for want in [
        "backup.roots_exist",
        "backup.dirs_modes",
        "backup.worker_user",
        "backup.transient_units",
        "backup.free_space",
        "backup.data_dir",
        "backup.ssh_client",
    ] {
        assert!(ids.contains(&want), "{want} missing");
    }
    assert!(ids.iter().all(|id| id.starts_with("backup.")), "{ids:?}");
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), checks.len());
}

fn mkdir(p: &Path, mode: u32) {
    fs::create_dir_all(p).unwrap();
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn dirs_modes_warns_on_wrong_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let cache = tmp.path().join("cache");
    let local = tmp.path().join("backups");
    for d in ["spool", "restore", "self-copy"] {
        mkdir(&data.join(d), 0o711);
    }
    mkdir(&cache, 0o700);
    mkdir(&local, 0o711);
    let ctx = DoctorCtx {
        config: Config {
            data_dir: data.clone(),
            ..Config::default()
        },
        config_path: None,
    };
    let bases = bdoctor::DirBases {
        data_dir: ctx.config.data_dir.clone(),
        cache: cache.clone(),
        local_root: local.clone(),
        check_owner: false,
    };
    assert!(
        matches!(bdoctor::dirs_modes_at(&bases), CheckResult::Pass(_)),
        "{:?}",
        bdoctor::dirs_modes_at(&bases)
    );

    mkdir(&data.join("self-copy"), 0o755);
    match bdoctor::dirs_modes_at(&bases) {
        CheckResult::Warn(m) => assert!(m.contains("self-copy") && m.contains("0711"), "{m}"),
        other => panic!("wrong mode passed: {other:?}"),
    }

    fs::remove_dir(data.join("spool")).unwrap();
    match bdoctor::dirs_modes_at(&bases) {
        CheckResult::Fail(m) => assert!(m.contains("spool"), "{m}"),
        other => panic!("missing dir passed: {other:?}"),
    }
}

#[test]
fn data_dir_outside_the_default_disables_self_backups() {
    let ctx = |dir: &str| DoctorCtx {
        config: Config {
            data_dir: PathBuf::from(dir),
            ..Config::default()
        },
        config_path: None,
    };
    assert!(matches!(
        bdoctor::data_dir(&ctx("/var/lib/aio-ops")),
        CheckResult::Pass(_)
    ));
    match bdoctor::data_dir(&ctx("/srv/aio-ops")) {
        CheckResult::Fail(m) => {
            assert!(
                m.contains("disabled") && m.contains("/var/lib/aio-ops"),
                "{m}"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn free_space_and_worker_user_verdicts() {
    assert!(matches!(
        bdoctor::free_space_verdict(Path::new("/x"), 512 << 20),
        CheckResult::Warn(_)
    ));
    assert!(matches!(
        bdoctor::free_space_verdict(Path::new("/x"), 4 << 30),
        CheckResult::Pass(_)
    ));
    assert!(matches!(
        bdoctor::worker_user_verdict(None),
        CheckResult::Fail(_)
    ));
    assert!(matches!(
        bdoctor::worker_user_verdict(Some(Path::new("/bin/bash"))),
        CheckResult::Warn(_)
    ));
    for shell in ["/usr/sbin/nologin", "/sbin/nologin", "/bin/false"] {
        assert!(
            matches!(
                bdoctor::worker_user_verdict(Some(Path::new(shell))),
                CheckResult::Pass(_)
            ),
            "{shell}"
        );
    }
}

#[test]
fn roots_exist_warns_on_missing_roots() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = Config::default();
    config.agent.backup_roots = vec![tmp.path().to_path_buf(), tmp.path().join("gone")];
    config.agent.local_repo_roots = vec![tmp.path().to_path_buf()];
    let ctx = DoctorCtx {
        config,
        config_path: None,
    };
    match bdoctor::roots_exist(&ctx) {
        CheckResult::Warn(m) => assert!(m.contains("gone"), "{m}"),
        other => panic!("{other:?}"),
    }
}
