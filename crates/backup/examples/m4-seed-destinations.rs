//! Test-only helper for the M4 sandbox container test
//! (`deploy/test/m4/run.sh`); never shipped. The container has no browser
//! session, so this adds the SFTP and WebDAV destinations through the same
//! service calls the destinations API makes (`destinations::check` then
//! `destinations::create`; the first create also adds `local-default` and
//! the instance repo key), then writes a recovery kit for the local repo.
//!
//! Run it as uid `aio-ops` while the server is stopped. Every value comes
//! from the environment; secret values are read from files the test made at
//! run time:
//!
//! ```text
//! M4_DATA_DIR      data dir (holds aio-ops.db and local.key)
//! M4_SFTP_HOST, M4_SFTP_PORT, M4_SFTP_USER, M4_SFTP_ROOT
//! M4_SFTP_KEY_FILE       private key file
//! M4_SFTP_HOST_KEY_FILE  the server's public key line
//! M4_DAV_ENDPOINT, M4_DAV_USER, M4_DAV_ROOT
//! M4_DAV_PASSWORD_FILE
//! M4_KIT_OUT       where to write the kit (mode 0600)
//! ```

use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use aio_ops_audit::LocalKey;
use aio_ops_backup::destinations::{
    self, DEFAULT_LOCAL_NAME, DestinationInput, SecretInput, repo_key_ref,
};
use aio_ops_proto::secret::SecretString;
use aio_ops_secrets::{LocalSealedStore, SecretStore};
use serde_json::json;

type Res<T> = Result<T, String>;

fn env(k: &str) -> Res<String> {
    std::env::var(k).map_err(|_| format!("{k} is not set"))
}

fn secret_file(k: &str) -> Res<SecretString> {
    let p = env(k)?;
    let s = std::fs::read_to_string(&p).map_err(|e| format!("read {p}: {e}"))?;
    Ok(SecretString::from(s.trim_end_matches('\n').to_owned()))
}

async fn seed() -> Res<()> {
    let data_dir = PathBuf::from(env("M4_DATA_DIR")?);
    let key =
        Arc::new(LocalKey::load_or_create(&data_dir.join("local.key")).map_err(|e| e.to_string())?);
    let pool = aio_ops_db::open(&data_dir.join("aio-ops.db"))
        .await
        .map_err(|e| e.to_string())?;
    let store = LocalSealedStore::new(key, pool.clone());

    let host_key =
        std::fs::read_to_string(env("M4_SFTP_HOST_KEY_FILE")?).map_err(|e| e.to_string())?;
    let sftp = DestinationInput {
        provider: "sftp".to_owned(),
        label: "sftp-test".to_owned(),
        config: json!({
            "host": env("M4_SFTP_HOST")?,
            "port": env("M4_SFTP_PORT")?.parse::<i64>().map_err(|e| e.to_string())?,
            "user": env("M4_SFTP_USER")?,
            "root": env("M4_SFTP_ROOT")?,
            "host_key": host_key.trim(),
        }),
        secrets: SecretInput {
            private_key: Some(secret_file("M4_SFTP_KEY_FILE")?),
            ..SecretInput::default()
        },
    };
    let dav = DestinationInput {
        provider: "webdav".to_owned(),
        label: "webdav-test".to_owned(),
        config: json!({
            "endpoint": env("M4_DAV_ENDPOINT")?,
            "user": env("M4_DAV_USER")?,
            "root": env("M4_DAV_ROOT")?,
        }),
        secrets: SecretInput {
            password: Some(secret_file("M4_DAV_PASSWORD_FILE")?),
            ..SecretInput::default()
        },
    };
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs(),
    )
    .map_err(|e| e.to_string())?;
    for input in [sftp, dav] {
        let checked = destinations::check(input, None)
            .await
            .map_err(|e| format!("check: {e:?}"))?;
        let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
        let created = destinations::create(&mut tx, &store, checked, "m4-test", now)
            .await
            .map_err(|e| format!("create: {e:?}"))?;
        tx.commit().await.map_err(|e| e.to_string())?;
        for w in created.inserted {
            println!("created {} {}", w.row.label, w.row.id);
        }
    }

    let password = store
        .get_system(&repo_key_ref())
        .await
        .map_err(|e| format!("repo key: {e:?}"))?;
    let password = String::from_utf8(password.expose().to_vec()).map_err(|e| e.to_string())?;
    let kit = format!(
        "# AIO Ops backup recovery kit (container test)\naio-ops-backup-kit: 1\ninstance: m4-test\npassword: {password}\ndestination: local-default|local|/var/backups/aio-ops/{DEFAULT_LOCAL_NAME}\n"
    );
    let out = env("M4_KIT_OUT")?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&out)
        .map_err(|e| format!("create {out}: {e}"))?;
    std::io::Write::write_all(&mut f, kit.as_bytes()).map_err(|e| e.to_string())?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match seed().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("m4-seed-destinations: {e}");
            ExitCode::from(2)
        }
    }
}
