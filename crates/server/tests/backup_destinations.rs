//! The backup destinations API (Task 11): roles, write-only secrets, the
//! first-destination transaction (repo key + `local-default`), endpoint
//! checks, the `/test` probe through the worker protocol, and redaction of
//! provider errors.
//!
//! Every secret-looking value is built at run time.

mod common;

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use aio_ops_backup::nonce::NonceRegistry;
use aio_ops_backup::socket;
use aio_ops_backup::worker_proto::{DestOutcome, DestinationWire};
use aio_ops_backup::{SELF_PLAN_ID, repo};
use aio_ops_db::sqlx;
use aio_ops_secrets::{OwnerKind, SystemSecretRef};
use aio_ops_server::openapi_json;
use aio_ops_test_support::fake_worker::FakeWorker;
use aio_ops_test_support::{FakeAgent, FakeAgentHandle};
use axum::http::{Method, StatusCode};
use common::acct::{self, Env, Login};
use serde_json::{Value, json};

const LIST: &str = "/api/backups/destinations";

struct T {
    e: Env,
    fake: FakeAgentHandle,
    sock: PathBuf,
    owner: Login,
    owner_plain: Login,
    operator: Login,
    viewer: Login,
}

async fn setup() -> T {
    let e = acct::env().await;
    let fake = FakeAgent::start(&e.st.config.agent_socket);
    let dir = e.st.config.data_dir.clone();
    let meta = std::fs::metadata(&dir).unwrap();
    let sock = dir.join("backup.sock");
    let listener = socket::bind(&sock, meta.gid()).unwrap();
    e.st.backup.serve_on(listener, meta.uid());
    let o = acct::add(&e, "owner", true, false, false, false).await;
    let owner = acct::login_sudo(&e, &o).await;
    let owner_plain = acct::login(&e, &o).await;
    let op = acct::add_with_role(
        &e,
        "operator",
        aio_ops_auth::Role::Operator,
        true,
        false,
        false,
        false,
    )
    .await;
    let operator = acct::login(&e, &op).await;
    let v = acct::add_with_role(
        &e,
        "viewer",
        aio_ops_auth::Role::Viewer,
        true,
        false,
        false,
        false,
    )
    .await;
    let viewer = acct::login(&e, &v).await;
    T {
        e,
        fake,
        sock,
        owner,
        owner_plain,
        operator,
        viewer,
    }
}

/// A random lower-case hex string of `n` bytes, prefixed with `tag`.
fn secret(tag: &str) -> String {
    let r = NonceRegistry::generate().unwrap();
    let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
    format!("{tag}{hex}")
}

fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// An `ssh-ed25519 <base64>` host key line with a random key.
fn host_key() -> String {
    let mut blob = Vec::new();
    blob.extend_from_slice(&11u32.to_be_bytes());
    blob.extend_from_slice(b"ssh-ed25519");
    blob.extend_from_slice(&32u32.to_be_bytes());
    blob.extend_from_slice(&*NonceRegistry::generate().unwrap());
    format!("ssh-ed25519 {}", b64(&blob))
}

fn s3_body(access: &str, secret_key: &str) -> Value {
    json!({
        "provider": "s3",
        "label": "Offsite S3",
        "config": {"endpoint": "https://s3.example.com", "region": "us-east-1",
                   "bucket": "aio-backups", "prefix": "vps1"},
        "secrets": {"access_key": access, "secret_key": secret_key},
    })
}

fn webdav_body(password: &str) -> Value {
    json!({
        "provider": "webdav",
        "label": "Nextcloud",
        "config": {"endpoint": "https://dav.example.com/remote.php/dav", "root": "backups",
                   "user": "ops"},
        "secrets": {"password": password},
    })
}

fn sftp_body(private_key: &str) -> Value {
    json!({
        "provider": "sftp",
        "label": "Storage box",
        "config": {"host": "203.0.113.10", "port": 23, "user": "u1", "root": "backups",
                   "host_key": host_key()},
        "secrets": {"private_key": private_key},
    })
}

async fn create(t: &T, body: Value) -> Value {
    let (s, _, v) = acct::post(&t.e.app, LIST, &t.owner, body).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v
}

async fn patch(t: &T, id: &str, body: Value) -> (StatusCode, Value) {
    let (s, _, v) = acct::call(
        &t.e.app,
        Method::PATCH,
        &format!("{LIST}/{id}"),
        &t.owner,
        Some(body),
    )
    .await;
    (s, v)
}

async fn count(t: &T, sql: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(&t.e.st.db)
        .await
        .unwrap()
}

async fn stored(t: &T, id: &str, field: &str) -> Option<Vec<u8>> {
    let r = SystemSecretRef {
        owner_kind: OwnerKind::BackupDestination,
        owner_id: id.into(),
        field: field.into(),
    };
    t.e.st
        .hub
        .secrets()
        .get_system(&r)
        .await
        .ok()
        .map(|v| v.expose().to_vec())
}

fn repo_key_ref() -> SystemSecretRef {
    SystemSecretRef {
        owner_kind: OwnerKind::BackupRepoKey,
        owner_id: "instance".into(),
        field: "password".into(),
    }
}

#[tokio::test]
async fn viewer_gets_403_operator_lists() {
    let t = setup().await;
    let (s, _, v) = acct::get_as(&t.e.app, LIST, &t.viewer).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"], "forbidden");
    create(&t, s3_body(&secret("AK"), &secret("SK"))).await;
    let (s, _, v) = acct::get_as(&t.e.app, LIST, &t.operator).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let list = v.as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["is_default_local"], true);
    assert_eq!(list[0]["label"], "local-default");
    assert_eq!(list[1]["provider"], "s3");
    assert_eq!(
        list[1]["secret_set"],
        json!({"access_key": true, "secret_key": true})
    );
}

#[tokio::test]
async fn create_needs_owner_sudo() {
    let t = setup().await;
    let body = s3_body(&secret("AK"), &secret("SK"));
    let (s, _, v) = acct::post(&t.e.app, LIST, &t.operator, body.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"], "forbidden");
    let (s, _, v) = acct::post(&t.e.app, LIST, &t.owner_plain, body.clone()).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"], "sudo_required");
    assert_eq!(
        count(&t, "SELECT COUNT(*) FROM backup_destinations").await,
        0
    );
    create(&t, body).await;
}

#[tokio::test]
async fn first_destination_creates_repo_key_and_local_default_in_one_tx() {
    let t = setup().await;
    common::block_audit(&t.e.st.db).await;
    let (s, _, v) = acct::post(
        &t.e.app,
        LIST,
        &t.owner,
        s3_body(&secret("AK"), &secret("SK")),
    )
    .await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{v}");
    assert_eq!(
        count(&t, "SELECT COUNT(*) FROM backup_destinations").await,
        0
    );
    assert_eq!(count(&t, "SELECT COUNT(*) FROM sealed_secrets").await, 0);
    assert_eq!(
        count(&t, "SELECT COUNT(*) FROM backup_plan_destinations").await,
        0
    );
    let secrets = t.e.st.hub.secrets();
    assert!(!secrets.has_system(&repo_key_ref()).await.unwrap());

    common::unblock_audit(&t.e.st.db).await;
    let v = create(&t, s3_body(&secret("AK"), &secret("SK"))).await;
    assert_eq!(v["provider"], "s3");
    assert!(secrets.has_system(&repo_key_ref()).await.unwrap());
    let key = secrets.get_system(&repo_key_ref()).await.unwrap();
    // 32 random bytes, base64url without padding.
    assert_eq!(key.expose().len(), 43);
    assert!(
        key.expose()
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'_')
    );
    let mut c = t.e.st.db.acquire().await.unwrap();
    let local = repo::destinations::default_local(&mut c)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(local.label, "local-default");
    assert_eq!(local.id.len(), 26);
    let cfg: Value = serde_json::from_str(&local.config).unwrap();
    assert_eq!(cfg, json!({"root_id": 0, "name": "aio-ops"}));
    drop(c);

    // A second destination makes no second key and no second default.
    create(&t, webdav_body(&secret("pw"))).await;
    assert_eq!(
        count(
            &t,
            "SELECT COUNT(*) FROM sealed_secrets WHERE owner_kind = 'backup_repo_key'"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &t,
            "SELECT COUNT(*) FROM backup_destinations WHERE is_default_local = 1"
        )
        .await,
        1
    );
    let after = secrets.get_system(&repo_key_ref()).await.unwrap();
    assert_eq!(after.expose(), key.expose());
}

#[tokio::test]
async fn local_request_at_the_default_spot_becomes_the_default() {
    let t = setup().await;
    let v = create(
        &t,
        json!({"provider": "local", "label": "On this server",
               "config": {"root_id": 0, "name": "aio-ops"}}),
    )
    .await;
    assert_eq!(v["is_default_local"], true);
    assert_eq!(v["label"], "On this server");
    assert_eq!(
        count(&t, "SELECT COUNT(*) FROM backup_destinations").await,
        1
    );
    // The same spot again is a conflict.
    let (s, _, v) = acct::post(
        &t.e.app,
        LIST,
        &t.owner,
        json!({"provider": "local", "label": "Again",
               "config": {"root_id": 0, "name": "aio-ops"}}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    // An unknown root is refused.
    let (s, _, v) = acct::post(
        &t.e.app,
        LIST,
        &t.owner,
        json!({"provider": "local", "label": "Elsewhere",
               "config": {"root_id": 7, "name": "other"}}),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert_eq!(v["error"], "validation");
}

#[tokio::test]
async fn audit_row_written_with_change() {
    let t = setup().await;
    let v = create(&t, s3_body(&secret("AK"), &secret("SK"))).await;
    let id = v["id"].as_str().unwrap().to_owned();
    let rows: Vec<(String, Option<String>, String)> = sqlx::query_as(
        "SELECT action, target, summary FROM audit_log \
         WHERE action LIKE 'backup.%' ORDER BY seq",
    )
    .fetch_all(&t.e.st.db)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|r| r.0 == "backup.destination_created"));
    let last: Value = serde_json::from_str(&rows[1].2).unwrap();
    assert_eq!(rows[1].1.as_deref(), Some(id.as_str()));
    assert_eq!(
        last,
        json!({"id": id, "provider": "s3", "secret_changed": true})
    );
    let first: Value = serde_json::from_str(&rows[0].2).unwrap();
    assert_eq!(first["provider"], "local");
    assert_eq!(first["secret_changed"], false);

    let mut body = s3_body("", "");
    body["label"] = json!("Renamed");
    let (s, v) = patch(&t, &id, body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = patch(&t, &id, s3_body("", &secret("SK"))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let ups: Vec<String> = sqlx::query_scalar(
        "SELECT summary FROM audit_log WHERE action = 'backup.destination_updated' ORDER BY seq",
    )
    .fetch_all(&t.e.st.db)
    .await
    .unwrap();
    let ups: Vec<Value> = ups
        .iter()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(ups.len(), 2);
    assert_eq!(ups[0]["secret_changed"], false);
    assert_eq!(ups[1]["secret_changed"], true);
}

#[tokio::test]
async fn destination_responses_never_echo_secrets() {
    let t = setup().await;
    let (ak, sk, pw, pk) = (
        secret("AK"),
        secret("SK"),
        secret("pw"),
        secret("PRIVATEKEY"),
    );
    let mut seen = Vec::new();
    let s3 = create(&t, s3_body(&ak, &sk)).await;
    seen.push(s3.to_string());
    let dav = create(&t, webdav_body(&pw)).await;
    seen.push(dav.to_string());
    let sftp = create(&t, sftp_body(&pk)).await;
    seen.push(sftp.to_string());
    assert!(
        sftp["config"]["host_key_fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("SHA256:")
    );
    assert_eq!(sftp["secret_set"], json!({"private_key": true}));
    let (s, v) = patch(&t, s3["id"].as_str().unwrap(), s3_body(&ak, &sk)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    seen.push(v.to_string());
    for who in [&t.owner, &t.operator] {
        let (s, _, v) = acct::get_as(&t.e.app, LIST, who).await;
        assert_eq!(s, StatusCode::OK);
        seen.push(v.to_string());
    }
    for body in &seen {
        for value in [&ak, &sk, &pw, &pk] {
            assert!(!body.contains(value.as_str()), "secret echoed in {body}");
        }
    }
}

#[tokio::test]
async fn patch_blank_secret_keeps_value() {
    let t = setup().await;
    let (ak, sk) = (secret("AK"), secret("SK"));
    let v = create(&t, s3_body(&ak, &sk)).await;
    let id = v["id"].as_str().unwrap().to_owned();
    // Blank access key, absent secret key: both kept.
    let mut body = s3_body("", "");
    body["secrets"] = json!({"access_key": ""});
    body["label"] = json!("Renamed");
    let (s, v) = patch(&t, &id, body).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["label"], "Renamed");
    assert_eq!(stored(&t, &id, "access_key").await.unwrap(), ak.as_bytes());
    assert_eq!(stored(&t, &id, "secret_key").await.unwrap(), sk.as_bytes());
    // A new value replaces only that field.
    let sk2 = secret("SK");
    let (s, v) = patch(&t, &id, s3_body("", &sk2)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(stored(&t, &id, "access_key").await.unwrap(), ak.as_bytes());
    assert_eq!(stored(&t, &id, "secret_key").await.unwrap(), sk2.as_bytes());
    // The provider cannot change.
    let (s, v) = patch(&t, &id, webdav_body(&secret("pw"))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    // Unknown destination.
    let (s, _) = patch(&t, "01J00000000000000000000000", s3_body("", "")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn delete_default_local_409_local_required() {
    let t = setup().await;
    let v = create(&t, s3_body(&secret("AK"), &secret("SK"))).await;
    let id = v["id"].as_str().unwrap().to_owned();
    let mut c = t.e.st.db.acquire().await.unwrap();
    let local = repo::destinations::default_local(&mut c)
        .await
        .unwrap()
        .unwrap();
    drop(c);
    let (s, _, v) = acct::delete(&t.e.app, &format!("{LIST}/{}", local.id), &t.owner).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"], "local_required");

    let (s, _, v) = acct::delete(&t.e.app, &format!("{LIST}/{id}"), &t.operator).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    let (s, _, v) = acct::delete(&t.e.app, &format!("{LIST}/{id}"), &t.owner).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    assert!(stored(&t, &id, "access_key").await.is_none());
    assert_eq!(
        count(
            &t,
            "SELECT COUNT(*) FROM audit_log WHERE action = 'backup.destination_deleted'"
        )
        .await,
        1
    );
    let (s, _, _) = acct::delete(&t.e.app, &format!("{LIST}/{id}"), &t.owner).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn metadata_endpoint_rejected() {
    let t = setup().await;
    let mut cases = Vec::new();
    let mut b = s3_body(&secret("AK"), &secret("SK"));
    b["config"]["endpoint"] = json!("http://169.254.169.254/");
    cases.push(b);
    let mut b = webdav_body(&secret("pw"));
    b["config"]["endpoint"] = json!("http://169.254.169.254/latest");
    cases.push(b);
    let mut b = s3_body(&secret("AK"), &secret("SK"));
    b["config"]["endpoint"] = json!("http://:9000");
    cases.push(b);
    let mut b = webdav_body("");
    b["secrets"] = json!({});
    cases.push(b);
    let mut b = sftp_body(&secret("PK"));
    b["config"]["host"] = json!("169.254.169.254");
    cases.push(b);
    let mut b = sftp_body(&secret("PK"));
    b["config"]["port"] = json!(0);
    cases.push(b);
    let mut b = sftp_body(&secret("PK"));
    b["config"]["port"] = json!(70000);
    cases.push(b);
    let mut b = sftp_body(&secret("PK"));
    b["config"]["host"] = json!("");
    cases.push(b);
    let mut b = sftp_body(&secret("PK"));
    b["config"]["host_key"] = json!("SHA256:abc");
    cases.push(b);
    // SFTP is key-only (ruling R-SFTP).
    let mut b = sftp_body(&secret("PK"));
    b["secrets"]["password"] = json!(secret("pw"));
    cases.push(b);
    for body in cases {
        let (s, _, v) = acct::post(&t.e.app, LIST, &t.owner, body.clone()).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{body} -> {v}");
        assert_eq!(v["error"], "validation", "{body}");
    }
    assert_eq!(
        count(&t, "SELECT COUNT(*) FROM backup_destinations").await,
        0
    );
}

#[tokio::test]
async fn provider_error_redacted() {
    let t = setup().await;
    let pw = secret("pw");
    let v = create(&t, webdav_body(&pw)).await;
    let id = v["id"].as_str().unwrap().to_owned();
    let userinfo = secret("ui");
    let sig = secret("sig");
    let error = format!(
        "PROPFIND https://k:{userinfo}@dav.example.com/x?X-Amz-Signature={sig} failed: 401; \
         server echoed {pw}"
    );
    let worker = tokio::spawn({
        let sock = t.sock.clone();
        async move {
            FakeWorker::for_socket(
                &sock,
                vec![DestOutcome::Failed {
                    auth_expired: true,
                    error,
                    saved: None,
                }],
            )
            .await
        }
    });
    let (s, _, v) = acct::post(
        &t.e.app,
        &format!("{LIST}/{id}/test"),
        &t.operator,
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let run = worker.await.unwrap().unwrap();
    assert_eq!(run.spec.destinations.len(), 1);
    assert_eq!(v["ok"], false);
    let msg = v["error"].as_str().unwrap();
    assert!(msg.contains("dav.example.com"), "{msg}");
    let (_, _, list) = acct::get_as(&t.e.app, LIST, &t.owner).await;
    let audit: Vec<String> = sqlx::query_scalar("SELECT summary FROM audit_log")
        .fetch_all(&t.e.st.db)
        .await
        .unwrap();
    for body in [v.to_string(), list.to_string(), audit.join("\n")] {
        for value in [&userinfo, &sig, &pw] {
            assert!(!body.contains(value.as_str()), "{value} survived in {body}");
        }
    }
    let row = list
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == id.as_str())
        .unwrap();
    assert_eq!(row["auth_state"], "expired");
}

#[tokio::test]
async fn test_probe_ok_on_unchanged() {
    let t = setup().await;
    let v = create(
        &t,
        json!({"provider": "local", "label": "Second disk",
               "config": {"root_id": 0, "name": "extra"}}),
    )
    .await;
    let id = v["id"].as_str().unwrap().to_owned();
    let worker = tokio::spawn({
        let sock = t.sock.clone();
        async move { FakeWorker::for_socket(&sock, vec![DestOutcome::Unchanged]).await }
    });
    let (s, _, v) = acct::post(
        &t.e.app,
        &format!("{LIST}/{id}/test"),
        &t.operator,
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"ok": true}));
    let run = worker.await.unwrap().unwrap();
    assert_eq!(run.spec.destinations[0].dest_id, id);
    assert_eq!(
        run.spec.destinations[0].config,
        DestinationWire::Local {
            path: PathBuf::from("/var/backups/aio-ops/extra"),
        }
    );
    assert!(run.spec.sources.is_empty());
    // A viewer may not test.
    let (s, _, _) = acct::post(&t.e.app, &format!("{LIST}/{id}/test"), &t.viewer, json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_busy_409_worker_busy() {
    let t = setup().await;
    let v = create(&t, s3_body(&secret("AK"), &secret("SK"))).await;
    let id = v["id"].as_str().unwrap();
    t.fake.scenario("backup", "busy").unwrap();
    let (s, _, v) = acct::post(
        &t.e.app,
        &format!("{LIST}/{id}/test"),
        &t.operator,
        json!({}),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["error"], "worker_busy");
    // No test ran, so nothing was audited as tested.
    assert_eq!(
        count(
            &t,
            "SELECT COUNT(*) FROM audit_log WHERE action = 'backup.destination_tested'"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn new_destination_added_to_self_plan() {
    let t = setup().await;
    let v = create(&t, s3_body(&secret("AK"), &secret("SK"))).await;
    let mut c = t.e.st.db.acquire().await.unwrap();
    let dests = repo::plans::destinations_of(&mut c, SELF_PLAN_ID)
        .await
        .unwrap();
    drop(c);
    assert_eq!(dests.len(), 2);
    assert!(dests[0].is_default_local);
    assert_eq!(dests[1].id, v["id"].as_str().unwrap());
    let v2 = create(&t, webdav_body(&secret("pw"))).await;
    let mut c = t.e.st.db.acquire().await.unwrap();
    let dests = repo::plans::destinations_of(&mut c, SELF_PLAN_ID)
        .await
        .unwrap();
    assert_eq!(dests.len(), 3);
    assert_eq!(dests[2].id, v2["id"].as_str().unwrap());
}

#[test]
fn openapi_lists_backup_paths() {
    let doc: Value = serde_json::from_str(&openapi_json()).unwrap();
    let paths = doc["paths"].as_object().unwrap();
    let ops = |p: &str| -> Vec<String> {
        paths
            .get(p)
            .unwrap_or_else(|| panic!("{p} missing"))
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect()
    };
    let mut list = ops("/api/backups/destinations");
    list.sort();
    assert_eq!(list, ["get", "post"]);
    let mut one = ops("/api/backups/destinations/{id}");
    one.sort();
    assert_eq!(one, ["delete", "patch"]);
    assert_eq!(ops("/api/backups/destinations/{id}/test"), ["post"]);
    // Every operation id is unique across the merged document (the web
    // client generator refuses duplicates).
    let mut ids = std::collections::BTreeSet::new();
    for (path, item) in paths {
        for (method, op) in item.as_object().unwrap() {
            if let Some(id) = op.get("operationId").and_then(Value::as_str) {
                assert!(ids.insert(id.to_owned()), "{method} {path}: duplicate {id}");
            }
        }
    }
    let schemas = doc["components"]["schemas"].as_object().unwrap();
    for name in [
        "BackupDestinationInput",
        "BackupDestinationSecrets",
        "BackupDestinationView",
        "BackupDestinationTest",
    ] {
        assert!(schemas.contains_key(name), "{name} missing");
    }
}

/// I1: a PATCH that changes where a destination points (S3 endpoint,
/// region or bucket; SFTP host, port, user or host key; WebDAV endpoint or
/// user) must carry every secret field again, or the stored credentials
/// would go to the new target. 422 names the missing fields and nothing
/// is stored; an unchanged target still keeps blank secrets.
#[tokio::test]
async fn patch_changing_the_target_needs_the_secrets_again() {
    let t = setup().await;
    type Change = fn(&mut Value);
    let cases: Vec<(Value, &[&str], Vec<Change>)> = vec![
        (
            s3_body(&secret("AK"), &secret("SK")),
            &["access_key", "secret_key"],
            vec![
                |b| b["config"]["endpoint"] = json!("https://s3.example.net"),
                |b| b["config"]["bucket"] = json!("other-bucket"),
                |b| b["config"]["region"] = json!("eu-west-1"),
            ],
        ),
        (
            webdav_body(&secret("pw")),
            &["password"],
            vec![
                |b| b["config"]["endpoint"] = json!("https://dav.example.net/dav"),
                |b| b["config"]["user"] = json!("someone"),
            ],
        ),
        (
            sftp_body(&secret("PRIVATEKEY")),
            &["private_key"],
            vec![
                |b| b["config"]["host"] = json!("203.0.113.11"),
                |b| b["config"]["port"] = json!(2222),
                |b| b["config"]["user"] = json!("u2"),
                |b| b["config"]["host_key"] = json!(host_key()),
            ],
        ),
    ];
    for (body, fields, changes) in cases {
        let v = create(&t, body.clone()).await;
        let id = v["id"].as_str().unwrap().to_owned();
        let mut blank = body.clone();
        for f in fields {
            blank["secrets"][*f] = json!("");
        }
        for change in changes {
            let mut before = Vec::new();
            for f in fields {
                before.push(stored(&t, &id, f).await.unwrap());
            }
            let mut b = blank.clone();
            change(&mut b);
            let (s, v) = patch(&t, &id, b.clone()).await;
            assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b}: {v}");
            let msg = v.to_string();
            for f in fields {
                assert!(msg.contains(f), "{f} not named in {msg}");
            }
            for (f, old) in fields.iter().zip(&before) {
                assert_eq!(&stored(&t, &id, f).await.unwrap(), old);
            }
            // With every secret given again it is accepted.
            let mut full = b.clone();
            for f in fields {
                full["secrets"][*f] = json!(secret("new"));
            }
            let (s, v) = patch(&t, &id, full).await;
            assert_eq!(s, StatusCode::OK, "{v}");
            // Back to the original target, again with the secrets.
            let mut back = body.clone();
            for f in fields {
                back["secrets"][*f] = json!(secret("new"));
            }
            let (s, v) = patch(&t, &id, back).await;
            assert_eq!(s, StatusCode::OK, "{v}");
        }
        // The target unchanged: blank secrets are kept.
        let mut b = blank.clone();
        b["label"] = json!("Renamed");
        let (s, v) = patch(&t, &id, b).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

/// M5: a whitespace-only secret counts as blank; M10: the SFTP user follows
/// the engine's rule (`[A-Za-z0-9._-]`).
#[tokio::test]
async fn blank_secrets_and_sftp_user_rules() {
    let t = setup().await;
    let (s, _, v) = acct::post(&t.e.app, LIST, &t.owner, webdav_body("   ")).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    assert!(v.to_string().contains("password"), "{v}");
    for user in ["a+b", "a%b", "a b", "-a", &"u".repeat(65)] {
        let mut b = sftp_body(&secret("PRIVATEKEY"));
        b["config"]["user"] = json!(user);
        let (s, _, v) = acct::post(&t.e.app, LIST, &t.owner, b).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{user}: {v}");
    }
    let mut b = sftp_body(&secret("PRIVATEKEY"));
    b["config"]["user"] = json!("u1.backup_x-y");
    create(&t, b).await;
}

/// C-b: deleting a non-default destination also removes its plan links
/// (`backup_plan_destinations` cascades, with foreign keys on).
#[tokio::test]
async fn delete_removes_the_plan_links() {
    let t = setup().await;
    let v = create(&t, s3_body(&secret("AK"), &secret("SK"))).await;
    let id = v["id"].as_str().unwrap().to_owned();
    let links = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM backup_plan_destinations WHERE destination_id = ?",
        )
        .bind(&id)
        .fetch_one(&t.e.st.db)
        .await
        .unwrap()
    };
    // A new destination joins the self plan.
    assert_eq!(links().await, 1);
    let (s, _, v) = acct::delete(&t.e.app, &format!("{LIST}/{id}"), &t.owner).await;
    assert_eq!(s, StatusCode::NO_CONTENT, "{v}");
    assert_eq!(links().await, 0);
}
