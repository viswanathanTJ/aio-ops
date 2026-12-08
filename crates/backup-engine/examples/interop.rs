//! Interop driver for `scripts/m4-interop.sh`: `RusticEngine` writes and
//! reads repositories that upstream restic checks.
//!
//!   interop write   <repo> <source-dir>
//!   interop restore <repo> <target-dir>
//!
//! `<repo>` is a directory, or `s3:http(s)://host[:port]/<bucket>[/<prefix>]`
//! (the restic spelling). Secrets come only from files named in the
//! environment, never from argv:
//!   AIO_INTEROP_PASSWORD_FILE   repository password (required)
//!   AIO_INTEROP_S3_CREDS_FILE   access key id, newline, secret key (S3 only)
//!   AIO_INTEROP_CACHE           scratch cache dir (default: a temp dir)

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use aio_ops_backup_engine::{
    DestinationConfig, Progress, RepoEngine, RusticEngine, SnapshotOutcome, SnapshotRequest,
};
use aio_ops_proto::secret::SecretString;
use url::Url;

struct Quiet;

impl Progress for Quiet {
    fn report(&self, _files_done: u64, _bytes_done: u64) {}
    fn cancelled(&self) -> bool {
        false
    }
    fn skipped(&self, path: &str, reason: &str) {
        eprintln!("interop: skipped {path}: {reason}");
    }
}

fn env_file(name: &str) -> Result<String, String> {
    let path = env::var_os(name).ok_or_else(|| format!("{name} is not set"))?;
    fs::read_to_string(&path).map_err(|e| format!("{name}: {e}"))
}

fn destination(repo: &str) -> Result<DestinationConfig, String> {
    let Some(spec) = repo.strip_prefix("s3:") else {
        return Ok(DestinationConfig::Local {
            path: PathBuf::from(repo),
        });
    };
    let url: Url = spec.parse().map_err(|e| format!("bad S3 URL: {e}"))?;
    let mut segments = url.path_segments().ok_or("S3 URL has no bucket")?;
    let bucket = segments
        .next()
        .filter(|b| !b.is_empty())
        .ok_or("S3 URL has no bucket")?
        .to_string();
    let prefix = segments.collect::<Vec<_>>().join("/");
    let mut endpoint = url.clone();
    endpoint.set_path("");
    let creds = env_file("AIO_INTEROP_S3_CREDS_FILE")?;
    let mut lines = creds.lines();
    let (Some(id), Some(secret)) = (lines.next(), lines.next()) else {
        return Err("AIO_INTEROP_S3_CREDS_FILE needs two lines".into());
    };
    Ok(DestinationConfig::S3 {
        endpoint,
        region: "us-east-1".into(),
        bucket,
        prefix,
        access_key: SecretString::from(id),
        secret_key: SecretString::from(secret),
    })
}

async fn run(args: &[String]) -> Result<(), String> {
    let [cmd, repo, dir] = args else {
        return Err("usage: interop <write|restore> <repo> <dir>".into());
    };
    let cfg = destination(repo)?;
    let password = SecretString::from(env_file("AIO_INTEROP_PASSWORD_FILE")?.trim());
    let (cache, _guard) = match env::var_os("AIO_INTEROP_CACHE") {
        Some(c) => (PathBuf::from(c), None),
        None => {
            let t = tempfile::tempdir().map_err(|e| e.to_string())?;
            (t.path().to_path_buf(), Some(t))
        }
    };
    let repo = RusticEngine
        .open_or_init(&cfg, &password, &cache)
        .await
        .map_err(|e| format!("open: {e}"))?;
    match cmd.as_str() {
        "write" => {
            let source = fs::canonicalize(dir).map_err(|e| format!("{dir}: {e}"))?;
            let req = SnapshotRequest {
                sources: vec![source],
                excludes: vec![],
                tags: vec!["interop".into()],
                host: "aio-ops".into(),
                parent_by_tags: vec![],
            };
            match RusticEngine
                .snapshot(&repo, &req, &Quiet)
                .await
                .map_err(|e| format!("snapshot: {e}"))?
            {
                SnapshotOutcome::Saved(s) => println!("saved {}", s.restic_id),
                SnapshotOutcome::Unchanged { parent } => println!("unchanged {parent}"),
            }
        }
        "restore" => {
            let snaps = RusticEngine
                .snapshots(&repo, None)
                .await
                .map_err(|e| format!("snapshots: {e}"))?;
            let last = snaps.last().ok_or("the repository has no snapshots")?;
            fs::create_dir_all(Path::new(dir)).map_err(|e| format!("{dir}: {e}"))?;
            RusticEngine
                .restore(&repo, &last.restic_id, Path::new(dir), &Quiet)
                .await
                .map_err(|e| format!("restore: {e}"))?;
            println!("restored {}", last.restic_id);
        }
        other => return Err(format!("unknown command {other}")),
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("interop: {e}");
            ExitCode::FAILURE
        }
    }
}
