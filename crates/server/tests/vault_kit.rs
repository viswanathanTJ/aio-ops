// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `POST /api/vault/recovery-kit`: the first recovery kit download (spec §5.3),
//! required before the first secret.

mod common;
mod vault_support;

use aio_ops_auth::Role;
use aio_ops_db::sqlx;
use aio_ops_secrets::{SecretStore, VaultState};
use aio_ops_vault::crypto::Key32;
use aio_ops_vault::keyring;
use aio_ops_vault::kit::decode_kit;
use axum::http::{StatusCode, header};
use common::Reply;
use common::acct::{self, Env, Login, add, add_with_role, login, login_sudo};
use serde_json::{Value, json};
use tracing_subscriber::layer::SubscriberExt;
use vault_support::{LogCapture, VaultSetup, login_secrets, login_sudo_secrets, vault_env};

const KIT: &str = "/api/vault/recovery-kit";

/// `(action, actor_id, target, user_agent, summary, result)` of an audit row.
type AuditRow = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    String,
);
const STATUS: &str = "/api/vault/status";
const EXISTS_MSG: &str = "Making a new kit arrives with Vault settings.";

async fn kit(e: &Env, who: &Login) -> Reply {
    acct::post(&e.app, KIT, who, json!({})).await
}

/// Rows in the `recovery` keyring slot.
async fn recovery_rows(e: &Env) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM vault_keyring WHERE slot = 'recovery'")
        .fetch_one(&e.st.db)
        .await
        .unwrap()
}

/// `vault_meta`'s `(state, recovery_kit_at)`.
async fn meta(e: &Env) -> (String, Option<i64>) {
    sqlx::query_as("SELECT state, recovery_kit_at FROM vault_meta WHERE id = 1")
        .fetch_one(&e.st.db)
        .await
        .unwrap()
}

async fn kit_audits(e: &Env) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'vault.recovery_kit_generated'",
    )
    .fetch_one(&e.st.db)
    .await
    .unwrap()
}

/// The kit opens the recovery slot: recovering onto a new unlock key and
/// loading with that key gives back the same keys.
async fn assert_kit_recovers(e: &Env, kit_text: &str) {
    let rk = decode_kit(kit_text).expect("the kit decodes");
    let new_uk = Key32::random();
    let mut c = e.st.db.acquire().await.unwrap();
    let recovered = keyring::recover(&mut c, &rk, &new_uk, e.now(), "user:test")
        .await
        .expect("the kit opens the recovery slot");
    let loaded = keyring::load(&mut c, &new_uk)
        .await
        .expect("the new unlock key loads")
        .expect("a keyring");
    let live = e.st.vault.store.keys().unwrap();
    assert_eq!(recovered.mk_id(), live.mk_id());
    assert_eq!(loaded.sk_id(), live.sk_id());
    assert_eq!(loaded.verifier(), live.verifier());
}

#[tokio::test]
async fn kit_once_then_conflict() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let a = add(&e, "alice", true, false, false, false).await;
    let who = login_sudo_secrets(&e, &a).await;

    let (status, _, body) = kit(&e, &who).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = body["kit"].as_str().expect("the kit text");
    assert_eq!(text.len(), 54 + 13, "54 chars in hyphenated groups of 4");
    let created_at = body["created_at"].as_str().expect("created_at").to_owned();
    assert_eq!(e.st.vault.store.state(), VaultState::Unlocked);
    assert_eq!(recovery_rows(&e).await, 2);
    assert_eq!(meta(&e).await, ("ready".to_owned(), Some(e.now())));
    assert_eq!(kit_audits(&e).await, 1);

    let (status, _, st) = acct::get_as(&e.app, STATUS, &who).await;
    assert_eq!(status, StatusCode::OK, "{st}");
    assert_eq!(st["state"], "unlocked");
    assert_eq!(st["recovery_kit_at"], created_at);

    // A second download is refused and nothing changes.
    let (status, _, body) = kit(&e, &who).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "recovery_kit_exists");
    assert_eq!(body["message"], EXISTS_MSG);
    assert!(body.get("kit").is_none(), "{body}");
    assert_eq!(recovery_rows(&e).await, 2);
    assert_eq!(kit_audits(&e).await, 1);
}

#[tokio::test]
async fn kit_requires_owner_sudo_secrets() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let owner = add(&e, "alice", true, false, false, false).await;
    let op = add_with_role(&e, "olga", Role::Operator, true, false, false, false).await;
    let viewer = add_with_role(&e, "vic", Role::Viewer, true, false, false, false).await;

    let cases: [(&str, Login, StatusCode, &str); 8] = [
        (
            "operator with sudo + secrets",
            login_sudo_secrets(&e, &op).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        // T7: the role is checked before sudo, so a non-owner is never
        // asked for a pointless sudo step-up.
        (
            "operator, secrets only",
            login_secrets(&e, &op).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            "viewer with sudo + secrets",
            login_sudo_secrets(&e, &viewer).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        ),
        (
            "operator, no step-up",
            login(&e, &op).await,
            StatusCode::FORBIDDEN,
            "secrets_required",
        ),
        (
            "owner, no step-up",
            login(&e, &owner).await,
            StatusCode::FORBIDDEN,
            "secrets_required",
        ),
        (
            "owner, sudo only",
            login_sudo(&e, &owner).await,
            StatusCode::FORBIDDEN,
            "secrets_required",
        ),
        (
            "owner, secrets only",
            login_secrets(&e, &owner).await,
            StatusCode::FORBIDDEN,
            "sudo_required",
        ),
        (
            "nobody",
            Login {
                cookie: String::new(),
                csrf: String::new(),
                session_id: String::new(),
            },
            StatusCode::UNAUTHORIZED,
            "unauthorized",
        ),
    ];
    for (name, who, status, code) in cases {
        let (got, _, body) = kit(&e, &who).await;
        assert_eq!(
            (got, body["error"].as_str()),
            (status, Some(code)),
            "{name}: {body}"
        );
        assert!(body.get("kit").is_none(), "{name}: {body}");
        assert_eq!(recovery_rows(&e).await, 0, "{name}");
        assert_eq!(
            e.st.vault.store.state(),
            VaultState::NeedsRecoveryKit,
            "{name}"
        );
    }
    assert_eq!(kit_audits(&e).await, 0);

    // The vault must exist and be open.
    for setup in [VaultSetup::NotSetUp, VaultSetup::SealedNoKey] {
        let e = vault_env(setup).await;
        let owner = add(&e, "alice", true, false, false, false).await;
        let (status, _, body) = kit(&e, &login_sudo_secrets(&e, &owner).await).await;
        let want = if setup == VaultSetup::NotSetUp {
            (StatusCode::CONFLICT, "vault_not_set_up")
        } else {
            (StatusCode::LOCKED, "vault_sealed")
        };
        assert_eq!(
            (status, body["error"].as_str()),
            (want.0, Some(want.1)),
            "{setup:?}"
        );
    }
}

#[tokio::test]
async fn kit_decodes_and_recovers() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let a = add(&e, "alice", true, false, false, false).await;
    let (status, _, body) = kit(&e, &login_sudo_secrets(&e, &a).await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_kit_recovers(&e, body["kit"].as_str().unwrap()).await;
}

#[tokio::test]
async fn kit_never_in_audit_or_logs() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let a = add(&e, "alice", true, false, false, false).await;
    let who = login_sudo_secrets(&e, &a).await;

    let logs = LogCapture::default();
    let guard = tracing::subscriber::set_default(tracing_subscriber::registry().with(logs.clone()));
    tracing::info!("capture-control");
    let (status, _, body) = kit(&e, &who).await;
    // A second call logs its refusal path too.
    let _ = kit(&e, &who).await;
    drop(guard);
    assert_eq!(status, StatusCode::OK, "{body}");
    let log = logs.joined();
    assert!(log.contains("capture-control"), "the capture works: {log}");

    let text = body["kit"].as_str().unwrap().to_owned();
    let flat: String = text.chars().filter(|c| *c != '-').collect();
    let lower = flat.to_ascii_lowercase();
    for needle in [&text, &flat, &lower] {
        assert!(!log.contains(needle.as_str()), "the kit reached the log");
    }

    let rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT action, actor_id, target, user_agent, summary, result FROM audit_log",
    )
    .fetch_all(&e.st.db)
    .await
    .unwrap();
    assert!(!rows.is_empty());
    for row in &rows {
        let all = format!("{row:?}");
        for needle in [&text, &flat, &lower] {
            assert!(
                !all.contains(needle.as_str()),
                "the kit reached audit row {}",
                row.0
            );
        }
    }
    let summary: String = sqlx::query_scalar(
        "SELECT summary FROM audit_log WHERE action = 'vault.recovery_kit_generated'",
    )
    .fetch_one(&e.st.db)
    .await
    .unwrap();
    let summary: Value = serde_json::from_str(&summary).unwrap();
    assert_eq!(summary, json!({ "slots": ["recovery"] }));
    let (kind, actor): (String, Option<String>) = sqlx::query_as(
        "SELECT actor_kind, actor_id FROM audit_log WHERE action = 'vault.recovery_kit_generated'",
    )
    .fetch_one(&e.st.db)
    .await
    .unwrap();
    assert_eq!(
        (kind.as_str(), actor.as_deref()),
        ("user", Some(a.id.as_str()))
    );
}

#[tokio::test]
async fn kit_response_no_store() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let a = add(&e, "alice", true, false, false, false).await;
    let (status, headers, body) = kit(&e, &login_sudo_secrets(&e, &a).await).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        headers
            .get(header::CACHE_CONTROL)
            .map(|v| v.to_str().unwrap()),
        Some("no-store")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kit_concurrent_requests_one_wins() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let a = add(&e, "alice", true, false, false, false).await;
    let one = login_sudo_secrets(&e, &a).await;
    let two = login_sudo_secrets(&e, &a).await;

    let (r1, r2) = tokio::join!(kit(&e, &one), kit(&e, &two));
    let mut replies = [r1, r2];
    replies.sort_by_key(|r| r.0);
    let [(ok, _, won), (lost, _, refused)] = replies;
    assert_eq!(ok, StatusCode::OK, "{won}");
    assert_eq!(lost, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "recovery_kit_exists");
    assert!(refused.get("kit").is_none());
    assert_eq!(kit_audits(&e).await, 1);
    assert_eq!(recovery_rows(&e).await, 2);
    // The loser never overwrote the winner's slot.
    assert_kit_recovers(&e, won["kit"].as_str().unwrap()).await;
}

#[tokio::test]
async fn kit_audit_failure_leaves_state_needs_kit() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let a = add(&e, "alice", true, false, false, false).await;
    let who = login_sudo_secrets(&e, &a).await;

    common::block_audit(&e.st.db).await;
    let (status, headers, body) = kit(&e, &who).await;
    common::unblock_audit(&e.st.db).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(body.get("kit").is_none(), "{body}");
    assert!(headers.get(header::SET_COOKIE).is_none());
    assert_eq!(recovery_rows(&e).await, 0);
    assert_eq!(meta(&e).await, ("needs_recovery_kit".to_owned(), None));
    assert_eq!(e.st.vault.store.state(), VaultState::NeedsRecoveryKit);
    assert_eq!(kit_audits(&e).await, 0);

    // Nothing was spent: a retry works.
    let (status, _, body) = kit(&e, &who).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_kit_recovers(&e, body["kit"].as_str().unwrap()).await;
}

#[tokio::test]
async fn kit_owner_demoted_after_extractor_is_refused() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let a = add(&e, "alice", true, false, false, false).await;
    // A second owner, so demoting the first one is allowed.
    let _b = add(&e, "bob", true, false, false, false).await;
    let who = login_sudo_secrets(&e, &a).await;
    // The race: the extractor saw an owner; the role changes once the kit
    // transaction starts writing.
    sqlx::query(
        "CREATE TRIGGER demote BEFORE INSERT ON vault_keyring WHEN NEW.slot = 'recovery' \
         BEGIN UPDATE users SET role = 'operator' WHERE username = 'alice'; END",
    )
    .execute(&e.st.db)
    .await
    .unwrap();

    let (status, _, body) = kit(&e, &who).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "forbidden");
    assert!(body.get("kit").is_none(), "{body}");
    assert_eq!(recovery_rows(&e).await, 0);
    assert_eq!(meta(&e).await, ("needs_recovery_kit".to_owned(), None));
    assert_eq!(e.st.vault.store.state(), VaultState::NeedsRecoveryKit);
}
