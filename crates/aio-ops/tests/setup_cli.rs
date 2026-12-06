use std::process::{Command, Output};
use std::sync::Arc;

use aio_ops_audit::{Audit, LocalKey};
use aio_ops_auth::setup;
use aio_ops_core::SystemClock;
use assert_cmd::cargo::cargo_bin;
use regex::Regex;

fn setup_token(dir: &std::path::Path) -> Output {
    Command::new(cargo_bin("aio-ops"))
        .arg("setup-token")
        .env("AIO_OPS_DATA_DIR", dir.join("data"))
        .env("AIO_OPS_PUBLIC_URL", "http://localhost:8484")
        .env("AIO_OPS_AGENT_SOCKET", dir.join("agent.sock"))
        .env_remove("SUDO_USER")
        .env_remove("RUST_LOG")
        .output()
        .unwrap()
}

fn link_token(out: &Output) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let re = Regex::new(
        r"^Setup link \(valid 30 minutes\): http://localhost:\d+/setup\?token=([A-Za-z0-9_-]{43})$",
    )
    .unwrap();
    let caps = re
        .captures(stdout.trim_end_matches('\n'))
        .unwrap_or_else(|| panic!("unexpected stdout {stdout:?}"));
    caps[1].to_owned()
}

#[test]
fn setup_token_prints_link_then_refuses_after_complete() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");

    let first = setup_token(dir.path());
    assert_eq!(first.status.code(), Some(0), "{first:?}");
    assert!(first.stderr.is_empty(), "{first:?}");
    let t1 = link_token(&first);
    let second = setup_token(dir.path());
    assert_eq!(second.status.code(), Some(0), "{second:?}");
    let t2 = link_token(&second);
    assert_ne!(t1, t2);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let db = aio_ops_db::open(&data.join("aio-ops.db")).await.unwrap();
        let now = time_now();
        let mut c = db.acquire().await.unwrap();
        assert!(!setup::check_token(&mut c, &t1, now).await.unwrap());
        assert!(setup::check_token(&mut c, &t2, now).await.unwrap());
        drop(c);
        // Setup only completes with every step done; seed them directly.
        for sql in [
            "INSERT INTO users (id, username, display_name, role, created_at) \
             VALUES ('u1', 'owner', 'Owner', 'owner', 1)",
            "INSERT INTO passkeys (id, user_id, credential_id, passkey, name, created_at) \
             VALUES ('p1', 'u1', x'01', '{}', 'k', 1)",
            "UPDATE setup_state SET owner_user_id = 'u1', allowlist_decision = 'skipped', \
             recovery_generated_at = 1, recovery_ack_at = 1, kit_downloaded_at = 1",
        ] {
            aio_ops_db::sqlx::query(sql).execute(&db).await.unwrap();
        }
        assert!(setup::complete(&db, &t2, now).await.unwrap());

        let rows: Vec<(String, String, Option<String>)> = aio_ops_db::sqlx::query_as(
            "SELECT action, actor_kind, actor_id FROM audit_log ORDER BY seq",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(rows.len(), 2);
        for (action, kind, actor) in rows {
            assert_eq!(
                (action.as_str(), kind.as_str()),
                ("setup.token_issued", "cli")
            );
            assert!(actor.is_some_and(|a| !a.is_empty()));
        }
        let key = LocalKey::load_or_create(&data.join("local.key")).unwrap();
        let report = Audit::new(db, Arc::new(key), Arc::new(SystemClock))
            .verify()
            .await
            .unwrap();
        assert!(report.ok);
        assert_eq!(report.checked, 2);
    });

    let after = setup_token(dir.path());
    assert_eq!(after.status.code(), Some(1), "{after:?}");
    assert!(after.stdout.is_empty());
    assert_eq!(
        String::from_utf8_lossy(&after.stderr).trim(),
        "Setup is already complete."
    );
}

fn time_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .try_into()
        .unwrap()
}

#[test]
fn setup_token_help_says_it_replaces_the_old_link() {
    let out = Command::new(cargo_bin("aio-ops"))
        .args(["setup-token", "--help"])
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("replaces any earlier link"), "{help}");
}
