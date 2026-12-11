// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! `.env` import (spec §7.5, §13, §15): classification, prefix mapping,
//! the value-free preview, the one-transaction apply, the exposure guard,
//! the size limit, the preview's 10-minute life and the 90-day purge.
//! Every `.env` text here is built at run time.

mod common;
mod vault_support;

use aio_ops_auth::Role;
use aio_ops_db::sqlx;
use aio_ops_secrets::SecretStore;
use aio_ops_vault::import::{self, ImportSource};
use aio_ops_vault::model::{Exposure, KeyKind};
use axum::http::{Method, StatusCode};
use common::Reply;
use common::acct::{self, Acct, Env, Login, add, add_with_role};
use serde_json::{Value, json};
use vault_support::{
    VaultSetup, grant, hex, login_secrets, login_sudo_secrets, random_key, vault_env,
};

const PROJECT: &str = "/api/vault/projects/shop";
const PREVIEW: &str = "/api/vault/projects/shop/import/preview";
const APPLY: &str = "/api/vault/projects/shop/import/apply";

/// A secret-looking value, built at run time.
fn secret() -> String {
    format!("sk_{}", hex(&random_key()))
}

fn assert_ok(reply: &Reply, status: StatusCode) {
    assert_eq!(reply.0, status, "{}", reply.2);
}

fn assert_error(reply: &Reply, status: StatusCode, code: &str) {
    assert_eq!(reply.0, status, "{}", reply.2);
    assert_eq!(reply.2["error"], code, "{}", reply.2);
}

/// A ready Vault with project `shop` (`development`, `prod`, `pre`), the
/// owner and the owner's sudo + secrets session.
async fn shop_env() -> (Env, Acct, Login) {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let owner = add(&e, "alice", true, false, false, false).await;
    let who = login_sudo_secrets(&e, &owner).await;
    let r = acct::post(&e.app, "/api/vault/recovery-kit", &who, json!({})).await;
    assert_ok(&r, StatusCode::OK);
    let r = acct::post(
        &e.app,
        "/api/vault/projects",
        &who,
        json!({ "slug": "shop", "name": "Shop", "kind": "server_app" }),
    )
    .await;
    assert_ok(&r, StatusCode::CREATED);
    for env in ["prod", "pre"] {
        let r = acct::post(
            &e.app,
            &format!("{PROJECT}/environments"),
            &who,
            json!({ "slug": env }),
        )
        .await;
        assert_ok(&r, StatusCode::CREATED);
    }
    (e, owner, who)
}

async fn new_key(e: &Env, who: &Login, name: &str, kind: &str, exposure: &str) {
    let r = acct::post(
        &e.app,
        &format!("{PROJECT}/keys"),
        who,
        json!({ "name": name, "kind": kind, "exposure": exposure, "revealable": false }),
    )
    .await;
    assert_ok(&r, StatusCode::CREATED);
}

async fn put(e: &Env, who: &Login, key: &str, env: &str, value: &str) {
    let r = acct::call(
        &e.app,
        Method::PUT,
        &format!("{PROJECT}/keys/{key}/values/{env}"),
        who,
        Some(json!({ "value": value })),
    )
    .await;
    assert_ok(&r, StatusCode::OK);
}

async fn preview(e: &Env, who: &Login, text: &str, map: Value) -> Reply {
    acct::post(
        &e.app,
        PREVIEW,
        who,
        json!({ "text": text, "prefix_map": map, "source": "paste" }),
    )
    .await
}

async fn apply(e: &Env, who: &Login, id: &str) -> Reply {
    acct::post(&e.app, APPLY, who, json!({ "preview_id": id })).await
}

/// Previews `text` and returns the preview id (asserting 200).
async fn preview_id(e: &Env, who: &Login, text: &str, map: Value) -> String {
    let r = preview(e, who, text, map).await;
    assert_ok(&r, StatusCode::OK);
    r.2["preview_id"].as_str().unwrap().to_owned()
}

/// `(key, env, op, kind, exposure)` of each preview item.
fn items(r: &Reply) -> Vec<(String, Option<String>, String, String, String)> {
    r.2["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["key"].as_str().unwrap().to_owned(),
                i["env"].as_str().map(str::to_owned),
                i["op"].as_str().unwrap().to_owned(),
                i["kind"].as_str().unwrap().to_owned(),
                i["exposure"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn item(
    key: &str,
    env: Option<&str>,
    op: &str,
    kind: &str,
    exposure: &str,
) -> (String, Option<String>, String, String, String) {
    (
        key.to_owned(),
        env.map(str::to_owned),
        op.to_owned(),
        kind.to_owned(),
        exposure.to_owned(),
    )
}

async fn count(e: &Env, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&e.st.db).await.unwrap()
}

/// Assigns `key` to a new web target of `prod`.
async fn assign_web(e: &Env, key: &str) {
    let (project_id, env_id, key_id): (String, String, String) = sqlx::query_as(
        "SELECT p.id, x.id, k.id FROM vault_projects p \
         JOIN vault_environments x ON x.project_id = p.id AND x.slug = 'prod' \
         JOIN vault_keys k ON k.project_id = p.id AND k.name = ? AND k.deleted_at IS NULL",
    )
    .bind(key)
    .fetch_one(&e.st.db)
    .await
    .unwrap();
    let target = format!("t-{key}");
    sqlx::query(
        "INSERT INTO vault_targets (id, project_id, env_id, kind, name, delivery, created_at) \
         VALUES (?, ?, ?, 'web', 'site', '{}', 1)",
    )
    .bind(&target)
    .bind(&project_id)
    .bind(&env_id)
    .execute(&e.st.db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO vault_key_targets (key_id, target_id, delivery) VALUES (?, ?, 'env')")
        .bind(&key_id)
        .bind(&target)
        .execute(&e.st.db)
        .await
        .unwrap();
}

/// `(target, summary)` of every audit row with `action`, oldest first.
async fn audits(e: &Env, action: &str) -> Vec<(Option<String>, Value)> {
    let rows: Vec<(Option<String>, String)> =
        sqlx::query_as("SELECT target, summary FROM audit_log WHERE action = ? ORDER BY seq")
            .bind(action)
            .fetch_all(&e.st.db)
            .await
            .unwrap();
    rows.into_iter()
        .map(|(t, s)| (t, serde_json::from_str(&s).unwrap()))
        .collect()
}

/// Every audit row's summary, as one string.
async fn all_audit_text(e: &Env) -> String {
    let rows: Vec<String> = sqlx::query_scalar("SELECT summary FROM audit_log")
        .fetch_all(&e.st.db)
        .await
        .unwrap();
    rows.join("\n")
}

/// `(env slug or None, version, source)` of each value row of `key`.
async fn value_rows(e: &Env, key: &str) -> Vec<(Option<String>, i64, String)> {
    sqlx::query_as(
        "SELECT x.slug, v.version, v.source FROM vault_values v \
         JOIN vault_keys k ON k.id = v.key_id \
         LEFT JOIN vault_environments x ON x.id = v.env_id \
         WHERE k.name = ? AND k.deleted_at IS NULL ORDER BY x.slug, v.version",
    )
    .bind(key)
    .fetch_all(&e.st.db)
    .await
    .unwrap()
}

#[test]
fn classify_table() {
    let v = format!("v{}", 6 * 7);
    for (name, kind, exposure) in [
        ("DATABASE_URL", KeyKind::Secret, Exposure::ServerOnly),
        ("NEXT_PUBLIC_API_URL", KeyKind::Plain, Exposure::Public),
        ("LOG_LEVEL", KeyKind::Plain, Exposure::ServerOnly),
        ("PAYMENT_KEY", KeyKind::Secret, Exposure::ServerOnly),
        ("VITE_APP_NAME", KeyKind::Plain, Exposure::Public),
        ("EXPO_PUBLIC_HOST", KeyKind::Plain, Exposure::Public),
        ("SMTP_PASS", KeyKind::Secret, Exposure::ServerOnly),
    ] {
        assert_eq!(import::classify(name, &v), (kind, exposure), "{name}");
    }
    assert_eq!(ImportSource::Upload.as_str(), "upload");
}

#[tokio::test]
async fn prefix_map_creates_override() {
    let (e, _owner, who) = shop_env().await;
    let (pay, url) = (secret(), format!("https://ops.example.com/{}", 7));
    let text = format!("PRE_PAYMENT_KEY={pay}\nNEXT_PUBLIC_API_URL={url}\n");
    let r = preview(&e, &who, &text, json!({ "PRE_": "pre" })).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(
        items(&r),
        vec![
            item("PAYMENT_KEY", Some("pre"), "add", "secret", "server_only"),
            item("NEXT_PUBLIC_API_URL", None, "add", "plain", "public"),
        ]
    );
    assert_eq!(r.2["unknown_envs"], json!([]));
    let id = r.2["preview_id"].as_str().unwrap().to_owned();
    let r = apply(&e, &who, &id).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["added"], 2);
    assert_eq!(
        value_rows(&e, "PAYMENT_KEY").await,
        vec![(Some("pre".to_owned()), 1, "import".to_owned())],
        "an override in `pre` only, nothing shared"
    );
    assert_eq!(
        value_rows(&e, "NEXT_PUBLIC_API_URL").await,
        vec![(None, 1, "import".to_owned())]
    );
    let (kind, exposure): (String, String) = sqlx::query_as(
        "SELECT kind, exposure FROM vault_keys WHERE name = 'PAYMENT_KEY' AND deleted_at IS NULL",
    )
    .fetch_one(&e.st.db)
    .await
    .unwrap();
    assert_eq!(
        (kind.as_str(), exposure.as_str()),
        ("secret", "server_only")
    );

    // A prefix mapped onto a missing environment is listed; apply refuses
    // while an item lands there, and saves nothing.
    let text = format!("STG_PAYMENT_KEY={}\nLOG_LEVEL=debug\n", secret());
    let r = preview(&e, &who, &text, json!({ "STG_": "staging" })).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["unknown_envs"], json!(["staging"]));
    let before = count(&e, "SELECT COUNT(*) FROM vault_values").await;
    let r = apply(&e, &who, r.2["preview_id"].as_str().unwrap()).await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
    assert!(
        r.2["message"].as_str().unwrap().contains("staging"),
        "{}",
        r.2
    );
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_values").await, before);
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_imports").await, 1);
    // No item lands there: the unknown environment is only listed.
    let r = preview(&e, &who, "LOG_LEVEL=debug\n", json!({ "STG_": "staging" })).await;
    assert_eq!(r.2["unknown_envs"], json!(["staging"]));
    assert_ok(
        &apply(&e, &who, r.2["preview_id"].as_str().unwrap()).await,
        StatusCode::OK,
    );
}

#[tokio::test]
async fn import_preview_never_echoes_values() {
    let (e, _owner, who) = shop_env().await;
    let v: Vec<String> = (0..12).map(|_| secret()).collect();
    // A PEM-shaped value over four lines, built from pieces at run time.
    let pem_lines = [
        ["-----BEGIN ", "TEST", " BLOCK-----"].concat(),
        format!("k{}==", &v[9][3..30]),
        format!("LINEKEY={}", &v[9][30..]),
        ["-----END ", "TEST", " BLOCK-----"].concat(),
        // The unquoted PEM block's inner lines, and a NUL-carrying quote's.
        format!("m{}==", &v[9][5..32]),
        format!("RAWKEY={}", &v[9][32..]),
        format!("QKEY={}", v[11]),
    ];
    let text = [
        format!("PAYMENT_KEY={}", v[0]),
        format!("export API_TOKEN=\"{}\"", v[1]),
        format!("1BAD={}", v[2]),
        format!("DUP={}", v[4]),
        format!("DUP={}", v[5]),
        format!("NUL={}\0", v[6]),
        format!("PRE_PAYMENT_KEY='{}'", v[7]),
        format!("SITE_URL=https://ops.example.com/{}", v[8]),
        format!("CERT_PEM=\"{}", pem_lines[0]),
        pem_lines[1].clone(),
        pem_lines[2].clone(),
        format!("{}\"", pem_lines[3]),
        format!("RAW_PEM={}", pem_lines[0]),
        pem_lines[4].clone(),
        pem_lines[5].clone(),
        pem_lines[3].clone(),
        format!("NULQ=\"{}", v[10]),
        "x\0y".to_owned(),
        format!("{}\"", pem_lines[6]),
        format!("OPEN=\"{}", v[3]),
    ]
    .join("\r\n");
    let r = preview(&e, &who, &text, json!({ "PRE_": "pre" })).await;
    assert_ok(&r, StatusCode::OK);
    let body = r.2.to_string();
    for s in &v {
        assert!(!body.contains(s.as_str()), "a value in the preview: {body}");
        assert!(!body.contains(&s[3..20]), "part of a value in the preview");
    }
    for s in [
        "ops.example.com",
        "BEGIN",
        "LINEKEY",
        "RAWKEY",
        "QKEY",
        &pem_lines[1][..10],
        &pem_lines[4][..10],
    ] {
        assert!(!body.contains(s), "{s} in {body}");
    }
    assert_eq!(
        r.2["refused_lines"],
        json!([3, 6, 13, 14, 15, 16, 17, 18, 19, 20])
    );
    assert_eq!(r.2["duplicates"], json!(["DUP"]));
    let names: Vec<String> = items(&r).into_iter().map(|i| i.0).collect();
    assert_eq!(
        names,
        [
            "PAYMENT_KEY",
            "API_TOKEN",
            "DUP",
            "PAYMENT_KEY",
            "SITE_URL",
            "CERT_PEM"
        ]
    );
    // No line inside a value became a key.
    for n in &names {
        assert!(
            !v.iter()
                .chain(pem_lines.iter())
                .any(|s| s.contains(n.as_str())),
            "item `{n}` is part of a value"
        );
    }
    // Refusals don't echo either.
    for bad in [format!("\0{}", v[0]), format!("# {}\n", v[1])] {
        let r = preview(&e, &who, &bad, json!({})).await;
        assert_error(&r, StatusCode::UNPROCESSABLE_ENTITY, "not_dotenv");
        assert!(!r.2.to_string().contains(&v[0]) && !r.2.to_string().contains(&v[1]));
    }
    let r = preview(&e, &who, &text, json!({ "PRE_": "pre" })).await;
    let r = apply(&e, &who, r.2["preview_id"].as_str().unwrap()).await;
    assert_ok(&r, StatusCode::OK);
    let body = r.2.to_string();
    let audit = all_audit_text(&e).await;
    for s in &v {
        assert!(!body.contains(s.as_str()), "a value in the apply answer");
        assert!(!audit.contains(s.as_str()), "a value in the audit log");
    }
    // The original is kept sealed, and opens to the text.
    let (id, sealed): (String, Vec<u8>) = sqlx::query_as("SELECT id, original FROM vault_imports")
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    assert!(!sealed.windows(v[0].len()).any(|w| w == v[0].as_bytes()));
    let keys = e.st.vault.store.keys().unwrap();
    let opened = import::open_original(&keys.kek(), &id, &sealed).unwrap();
    assert_eq!(opened.as_slice(), text.as_bytes());
}

/// C39: `same` (keyed fingerprint) shows only where the actor could read
/// the stored value anyway: a plain key, or a revealable secret on a layer
/// they may reveal. A write-only secret's identical value reads `change`,
/// and the apply writes it again, so the counts, the audit row and the
/// version list agree with the preview.
#[tokio::test]
async fn same_detected_by_fingerprint() {
    let (e, _owner, who) = shop_env().await;
    new_key(&e, &who, "PAYMENT_KEY", "secret", "server_only").await;
    new_key(&e, &who, "SITE_URL", "plain", "server_only").await;
    revealable_key(&e, &who, "API_TOKEN").await;
    let (pay, site, api) = (secret(), secret(), secret());
    put(&e, &who, "PAYMENT_KEY", "shared", &pay).await;
    put(&e, &who, "SITE_URL", "prod", &site).await;
    put(&e, &who, "API_TOKEN", "shared", &api).await;
    let text = format!(
        "PAYMENT_KEY={pay}\nSITE_URL={}\nPROD_SITE_URL={site}\nPROD_PAYMENT_KEY={pay}\n\
         API_TOKEN={api}\n",
        secret()
    );
    let r = preview(&e, &who, &text, json!({ "PROD_": "prod" })).await;
    assert_ok(&r, StatusCode::OK);
    let ops: Vec<(String, Option<String>, String)> =
        items(&r).into_iter().map(|i| (i.0, i.1, i.2)).collect();
    let op = |k: &str, env: Option<&str>, op: &str| {
        (k.to_owned(), env.map(str::to_owned), op.to_owned())
    };
    assert_eq!(
        ops,
        vec![
            // Write-only: never `same`, even for the owner.
            op("PAYMENT_KEY", None, "change"),
            op("SITE_URL", None, "add"),
            op("SITE_URL", Some("prod"), "same"),
            op("PAYMENT_KEY", Some("prod"), "add"),
            // Revealable, and the owner may reveal it.
            op("API_TOKEN", None, "same"),
        ]
    );
    let r = apply(&e, &who, r.2["preview_id"].as_str().unwrap()).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(
        (
            r.2["added"].clone(),
            r.2["changed"].clone(),
            r.2["same"].clone()
        ),
        (json!(2), json!(1), json!(2))
    );
    // The identical write-only value is written again; a visible `same`
    // writes nothing.
    assert_eq!(
        value_rows(&e, "PAYMENT_KEY").await,
        vec![
            (None, 1, "ui".to_owned()),
            (None, 2, "import".to_owned()),
            (Some("prod".to_owned()), 1, "import".to_owned())
        ]
    );
    assert_eq!(
        value_rows(&e, "API_TOKEN").await,
        vec![(None, 1, "ui".to_owned())]
    );
    // A different value is a change.
    let r = preview(&e, &who, &format!("API_TOKEN={}", secret()), json!({})).await;
    assert_eq!(items(&r)[0].2, "change");

    // An Operator sees `same` for a revealable secret in an environment
    // they may write, `change` for a write-only one there.
    put(&e, &who, "PAYMENT_KEY", "development", &pay).await;
    put(&e, &who, "API_TOKEN", "development", &api).await;
    let op_acct = add_with_role(&e, "olga", Role::Operator, true, false, false, false).await;
    let olga = login_secrets(&e, &op_acct).await;
    let r = preview(
        &e,
        &olga,
        &format!("DEV_PAYMENT_KEY={pay}\nDEV_API_TOKEN={api}\n"),
        json!({ "DEV_": "development" }),
    )
    .await;
    assert_ok(&r, StatusCode::OK);
    let ops: Vec<String> = items(&r).into_iter().map(|i| i.2).collect();
    assert_eq!(ops, vec!["change".to_owned(), "same".to_owned()]);
}

async fn revealable_key(e: &Env, who: &Login, name: &str) {
    let r = acct::post(
        &e.app,
        &format!("{PROJECT}/keys"),
        who,
        json!({ "name": name, "kind": "secret", "exposure": "server_only", "revealable": true }),
    )
    .await;
    assert_ok(&r, StatusCode::CREATED);
}

/// C39: previews are limited to 10 a minute per user (429 with
/// Retry-After), and each one is audited `vault.import_previewed` with
/// counts only.
#[tokio::test]
async fn previews_are_rate_limited_and_audited() {
    let (e, _owner, who) = shop_env().await;
    new_key(&e, &who, "PAYMENT_KEY", "secret", "server_only").await;
    let value = secret();
    put(&e, &who, "PAYMENT_KEY", "shared", &value).await;
    let text = format!("PAYMENT_KEY={value}\nLOG_LEVEL=debug\nnot a line\n");
    for _ in 0..10 {
        let r = preview(&e, &who, &text, json!({})).await;
        assert_ok(&r, StatusCode::OK);
    }
    let r = preview(&e, &who, &text, json!({})).await;
    assert_error(&r, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(r.1.get("retry-after").is_some(), "{:?}", r.1);
    // Another user has their own budget.
    let other = add(&e, "bob", true, false, false, false).await;
    let bob = login_secrets(&e, &other).await;
    assert_ok(&preview(&e, &bob, &text, json!({})).await, StatusCode::OK);
    // A token comes back after 6 s.
    e.clock.advance(6);
    assert_ok(&preview(&e, &who, &text, json!({})).await, StatusCode::OK);

    let rows = audits(&e, "vault.import_previewed").await;
    assert_eq!(rows.len(), 12);
    let (target, summary) = &rows[0];
    assert_eq!(*target, None);
    assert_eq!(
        *summary,
        json!({
            "project": "shop",
            "source": "paste",
            "counts": { "add": 1, "change": 1, "same": 0 },
            "refused_lines": 1,
            "refused_keys": 0,
        })
    );
    assert!(!all_audit_text(&e).await.contains(&value));
}

/// C41: an import of many secrets rebuilds the redaction matcher once.
#[tokio::test]
async fn import_of_many_secrets_rebuilds_the_matcher_once() {
    let (e, _owner, who) = shop_env().await;
    let values: Vec<String> = (0..12).map(|_| secret()).collect();
    let text: String = values
        .iter()
        .enumerate()
        .map(|(i, v)| format!("BULK_{i}_TOKEN={v}\n"))
        .collect();
    let id = preview_id(&e, &who, &text, json!({})).await;
    let before = e.st.vault.store.feed_rebuilds();
    let r = apply(&e, &who, &id).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["added"], 12);
    // Masking itself is pinned by the vault crate's feed_many test.
    assert_eq!(e.st.vault.store.feed_rebuilds() - before, 1);
}

#[tokio::test]
async fn apply_is_one_transaction_one_audit() {
    let (e, _owner, who) = shop_env().await;
    new_key(&e, &who, "PAYMENT_KEY", "secret", "server_only").await;
    put(&e, &who, "PAYMENT_KEY", "shared", &secret()).await;
    let text = format!(
        "PAYMENT_KEY={}\nAPI_TOKEN={}\nLOG_LEVEL=debug\nPRE_LOG_LEVEL=trace\n",
        secret(),
        secret()
    );
    let map = json!({ "PRE_": "pre" });
    let keys_before = count(&e, "SELECT COUNT(*) FROM vault_keys").await;
    let values_before = count(&e, "SELECT COUNT(*) FROM vault_values").await;

    let id = preview_id(&e, &who, &text, map.clone()).await;
    common::block_audit(&e.st.db).await;
    assert_error(
        &apply(&e, &who, &id).await,
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
    );
    common::unblock_audit(&e.st.db).await;
    assert_eq!(
        count(&e, "SELECT COUNT(*) FROM vault_keys").await,
        keys_before
    );
    assert_eq!(
        count(&e, "SELECT COUNT(*) FROM vault_values").await,
        values_before
    );
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_imports").await, 0);
    assert!(audits(&e, "vault.imported").await.is_empty());
    // The failed apply used the preview up.
    assert_error(
        &apply(&e, &who, &id).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );

    let mut rx = e.st.vault.store.subscribe();
    let id = preview_id(&e, &who, &text, map).await;
    let r = apply(&e, &who, &id).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["changed"], 1);
    assert_eq!(r.2["added"], 3);
    let imported = audits(&e, "vault.imported").await;
    assert_eq!(imported.len(), 1, "one audit row for the whole import");
    let import_id: String = sqlx::query_scalar("SELECT id FROM vault_imports")
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    assert_eq!(imported[0].0.as_deref(), Some(import_id.as_str()));
    assert_eq!(
        imported[0].1,
        json!({
            "project": "shop",
            "source": "paste",
            "counts": { "add": 3, "change": 1, "same": 0 },
            "keys": ["API_TOKEN", "LOG_LEVEL", "PAYMENT_KEY"],
        })
    );
    assert!(
        audits(&e, "vault.value_set").await.len() == 1,
        "only the setup put"
    );
    assert!(
        audits(&e, "vault.key_created").await.len() == 1,
        "only the setup key"
    );
    assert_eq!(
        count(&e, "SELECT key_count FROM vault_imports").await,
        4,
        "add + change items"
    );
    assert_eq!(
        count(
            &e,
            "SELECT COUNT(*) FROM vault_values WHERE source = 'import'"
        )
        .await,
        4
    );
    // One change event per written layer.
    let mut got = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        got.push(ev);
    }
    assert_eq!(got.len(), 4, "{got:?}");
}

/// A key delivered to a web target, whose imported value the classifier
/// calls server-only, is refused at preview and at apply, saving nothing.
#[tokio::test]
async fn import_server_only_to_client_refused() {
    let (e, _owner, who) = shop_env().await;
    new_key(&e, &who, "PAYMENT_KEY", "secret", "public").await;
    let text = format!("PAYMENT_KEY={}\nLOG_LEVEL=info\n", secret());
    let id = preview_id(&e, &who, &text, json!({})).await;
    // Assign the key to a web target of `prod`.
    let (project_id, env_id, key_id): (String, String, String) = sqlx::query_as(
        "SELECT p.id, x.id, k.id FROM vault_projects p \
         JOIN vault_environments x ON x.project_id = p.id AND x.slug = 'prod' \
         JOIN vault_keys k ON k.project_id = p.id AND k.name = 'PAYMENT_KEY'",
    )
    .fetch_one(&e.st.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vault_targets (id, project_id, env_id, kind, name, delivery, created_at) \
         VALUES ('t1', ?, ?, 'web', 'site', '{}', 1)",
    )
    .bind(&project_id)
    .bind(&env_id)
    .execute(&e.st.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vault_key_targets (key_id, target_id, delivery) VALUES (?, 't1', 'env')",
    )
    .bind(&key_id)
    .execute(&e.st.db)
    .await
    .unwrap();
    let values_before = count(&e, "SELECT COUNT(*) FROM vault_values").await;
    let keys_before = count(&e, "SELECT COUNT(*) FROM vault_keys").await;
    let r = apply(&e, &who, &id).await;
    assert_error(
        &r,
        StatusCode::UNPROCESSABLE_ENTITY,
        "server_only_to_client",
    );
    assert!(r.2["message"].as_str().unwrap().contains("PAYMENT_KEY"));
    assert_eq!(
        count(&e, "SELECT COUNT(*) FROM vault_values").await,
        values_before
    );
    assert_eq!(
        count(&e, "SELECT COUNT(*) FROM vault_keys").await,
        keys_before
    );
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_imports").await, 0);
    assert!(audits(&e, "vault.imported").await.is_empty());
    // A fresh preview is refused at once.
    let r = preview(&e, &who, &text, json!({})).await;
    assert_error(
        &r,
        StatusCode::UNPROCESSABLE_ENTITY,
        "server_only_to_client",
    );
}

#[tokio::test]
async fn upload_over_256k_is_413() {
    let (e, _owner, who) = shop_env().await;
    let line = format!("PAYMENT_KEY={}\n", secret());
    let mut text = line.repeat(import::TEXT_MAX / line.len() + 1);
    assert!(text.len() > import::TEXT_MAX);
    let r = acct::post(
        &e.app,
        PREVIEW,
        &who,
        json!({ "text": text, "prefix_map": {}, "source": "upload" }),
    )
    .await;
    assert_error(&r, StatusCode::PAYLOAD_TOO_LARGE, "validation");
    // Exactly 256 KiB is accepted.
    text.truncate(import::TEXT_MAX);
    let r = acct::post(
        &e.app,
        PREVIEW,
        &who,
        json!({ "text": text, "prefix_map": {}, "source": "upload" }),
    )
    .await;
    assert_ok(&r, StatusCode::OK);
    // NUL-only and comment-only texts are not `.env` files.
    for bad in ["\0\0\0", "# only a comment\n\n", "not a dotenv file at all"] {
        assert_error(
            &preview(&e, &who, bad, json!({})).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "not_dotenv",
        );
    }
    // A bad source or prefix map is a validation error.
    let r = acct::post(
        &e.app,
        PREVIEW,
        &who,
        json!({ "text": "A=1", "prefix_map": {}, "source": "host" }),
    )
    .await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
    let r = preview(&e, &who, "A=1", json!({ "PRE_": "Not A Slug" })).await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
}

#[tokio::test]
async fn preview_expires_after_10_min() {
    let (e, owner, _who) = shop_env().await;
    let text = format!("PAYMENT_KEY={}\n", secret());
    let who = login_secrets(&e, &owner).await;
    let id = preview_id(&e, &who, &text, json!({})).await;
    e.clock.advance(600);
    // A fresh secrets window, so only the preview's age decides.
    grant(&e, &who, aio_ops_auth::sessions::StepUp::Secrets).await;
    let r = apply(&e, &who, &id).await;
    assert_error(&r, StatusCode::GONE, "expired");
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_values").await, 0);
    // Just inside the window it applies; the preview is then used up.
    let id = preview_id(&e, &who, &text, json!({})).await;
    e.clock.advance(299);
    assert_ok(&apply(&e, &who, &id).await, StatusCode::OK);
    assert_error(
        &apply(&e, &who, &id).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // A newer preview replaces the older one.
    let first = preview_id(&e, &who, &text, json!({})).await;
    let second = preview_id(&e, &who, &text, json!({})).await;
    assert_error(
        &apply(&e, &who, &first).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    assert_ok(&apply(&e, &who, &second).await, StatusCode::OK);
    // Another user cannot apply someone else's preview.
    let other = add(&e, "bob", true, false, false, false).await;
    let other = login_secrets(&e, &other).await;
    let id = preview_id(&e, &who, &text, json!({})).await;
    assert_error(
        &apply(&e, &other, &id).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
}

#[tokio::test]
async fn import_roles_and_stepup() {
    let (e, owner, owner_s) = shop_env().await;
    let text = format!("DEV_PAYMENT_KEY={}\n", secret());
    let map = json!({ "DEV_": "development" });
    // No secrets window: asked for one.
    let plain = acct::login(&e, &owner).await;
    assert_error(
        &preview(&e, &plain, &text, map.clone()).await,
        StatusCode::FORBIDDEN,
        "secrets_required",
    );
    assert_error(
        &apply(&e, &plain, "x").await,
        StatusCode::FORBIDDEN,
        "secrets_required",
    );
    // A Viewer never imports.
    let viewer = add_with_role(&e, "vera", Role::Viewer, true, false, false, false).await;
    let viewer = login_secrets(&e, &viewer).await;
    assert_error(
        &preview(&e, &viewer, &text, map.clone()).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    // An Operator imports into `operator_write_envs` (development) only,
    // and only for keys an owner created.
    new_key(&e, &owner_s, "PAYMENT_KEY", "secret", "server_only").await;
    new_key(&e, &owner_s, "LOG_LEVEL", "plain", "server_only").await;
    let op = add_with_role(&e, "olga", Role::Operator, true, false, false, false).await;
    let op = login_secrets(&e, &op).await;
    let id = preview_id(&e, &op, &text, map.clone()).await;
    assert_ok(&apply(&e, &op, &id).await, StatusCode::OK);
    for (t, m) in [
        (format!("PAYMENT_KEY={}", secret()), json!({})),
        (
            format!("PROD_PAYMENT_KEY={}", secret()),
            json!({ "PROD_": "prod" }),
        ),
    ] {
        let r = preview(&e, &op, &t, m).await;
        assert_error(&r, StatusCode::FORBIDDEN, "forbidden");
    }
    // The policy is read again in the apply's transaction: an environment
    // taken off `operator_write_envs` after the preview is refused.
    let id = preview_id(&e, &op, "DEV_LOG_LEVEL=debug\n", map.clone()).await;
    sqlx::query(
        "UPDATE vault_projects SET policy = '{\"operator_write_envs\":[],\"cli_prod_requires_sudo\":true}'",
    )
    .execute(&e.st.db)
    .await
    .unwrap();
    let before = count(&e, "SELECT COUNT(*) FROM vault_values").await;
    assert_error(
        &apply(&e, &op, &id).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_values").await, before);
    // The owner may write anywhere.
    let id = preview_id(
        &e,
        &owner_s,
        &format!("PAYMENT_KEY={}", secret()),
        json!({}),
    )
    .await;
    assert_ok(&apply(&e, &owner_s, &id).await, StatusCode::OK);
    // An apply under another project finds no preview.
    let id = preview_id(&e, &owner_s, "LOG_LEVEL=info\n", json!({})).await;
    let r = acct::post(
        &e.app,
        "/api/vault/projects/other/import/apply",
        &owner_s,
        json!({ "preview_id": id }),
    )
    .await;
    assert_error(&r, StatusCode::NOT_FOUND, "not_found");
}

/// C28: only an Owner creates keys through an import. An Operator's lines
/// for unknown keys are refused and listed; the rule is checked again in
/// the apply transaction.
#[tokio::test]
async fn operator_import_never_creates_keys() {
    let (e, _owner, owner_s) = shop_env().await;
    new_key(&e, &owner_s, "PAYMENT_KEY", "secret", "server_only").await;
    let op = add_with_role(&e, "olga", Role::Operator, true, false, false, false).await;
    let op = login_secrets(&e, &op).await;
    let map = json!({ "DEV_": "development" });
    let text = format!(
        "DEV_PAYMENT_KEY={}\nDEV_NEW_TOKEN={}\nDEV_LOG_LEVEL=debug\n",
        secret(),
        secret()
    );
    let r = preview(&e, &op, &text, map.clone()).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(
        items(&r),
        vec![item(
            "PAYMENT_KEY",
            Some("development"),
            "add",
            "secret",
            "server_only"
        )]
    );
    assert_eq!(r.2["refused_lines"], json!([2, 3]));
    assert_eq!(
        r.2["refused_keys"],
        json!([
            { "key": "NEW_TOKEN", "line": 2, "reason": "An owner must create this key first." },
            { "key": "LOG_LEVEL", "line": 3, "reason": "An owner must create this key first." },
        ])
    );
    let keys_before = count(&e, "SELECT COUNT(*) FROM vault_keys").await;
    let r = apply(&e, &op, r.2["preview_id"].as_str().unwrap()).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["added"], 1);
    assert_eq!(r.2["skipped_keys"], json!(["NEW_TOKEN", "LOG_LEVEL"]));
    assert_eq!(
        count(&e, "SELECT COUNT(*) FROM vault_keys").await,
        keys_before
    );
    // Only new keys: refused outright.
    let r = preview(&e, &op, &format!("DEV_OTHER={}\n", secret()), map.clone()).await;
    assert_error(&r, StatusCode::FORBIDDEN, "forbidden");
    // The key is deleted between preview and apply: the transaction sees it
    // is unknown and refuses, saving nothing.
    let id = preview_id(&e, &op, &format!("DEV_PAYMENT_KEY={}\n", secret()), map).await;
    let r = acct::delete(&e.app, &format!("{PROJECT}/keys/PAYMENT_KEY"), &owner_s).await;
    assert!(r.0.is_success(), "{}", r.2);
    let values_before = count(&e, "SELECT COUNT(*) FROM vault_values").await;
    assert_error(
        &apply(&e, &op, &id).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    assert_eq!(
        count(&e, "SELECT COUNT(*) FROM vault_values").await,
        values_before
    );
    assert_eq!(
        count(
            &e,
            "SELECT COUNT(*) FROM vault_keys WHERE deleted_at IS NULL"
        )
        .await,
        0
    );
}

/// T11(a): a key deleted between an Operator's preview and apply is not
/// dropped silently: the apply writes the rest and lists it in
/// `skipped_keys`.
#[tokio::test]
async fn apply_lists_keys_deleted_since_the_preview() {
    let (e, _owner, owner_s) = shop_env().await;
    new_key(&e, &owner_s, "PAYMENT_KEY", "secret", "server_only").await;
    new_key(&e, &owner_s, "API_TOKEN", "secret", "server_only").await;
    let op = add_with_role(&e, "olga", Role::Operator, true, false, false, false).await;
    let op = login_secrets(&e, &op).await;
    let text = format!("DEV_PAYMENT_KEY={}\nDEV_API_TOKEN={}\n", secret(), secret());
    let id = preview_id(&e, &op, &text, json!({ "DEV_": "development" })).await;
    let r = acct::delete(&e.app, &format!("{PROJECT}/keys/API_TOKEN"), &owner_s).await;
    assert!(r.0.is_success(), "{}", r.2);
    let r = apply(&e, &op, &id).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["added"], 1);
    assert_eq!(r.2["skipped_keys"], json!(["API_TOKEN"]));
    // Nothing skipped: an empty list.
    let id = preview_id(
        &e,
        &op,
        &format!("DEV_PAYMENT_KEY={}\n", secret()),
        json!({ "DEV_": "development" }),
    )
    .await;
    let r = apply(&e, &op, &id).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["skipped_keys"], json!([]));
}

/// C27: the fail-closed `server_only` default of an unknown plain name never
/// refuses; an existing key delivered to a web target keeps its exposure.
#[tokio::test]
async fn plain_default_never_trips_the_exposure_guard() {
    let (e, _owner, who) = shop_env().await;
    new_key(&e, &who, "LOG_LEVEL", "plain", "public").await;
    assign_web(&e, "LOG_LEVEL").await;
    let id = preview_id(&e, &who, "LOG_LEVEL=debug\n", json!({})).await;
    let r = apply(&e, &who, &id).await;
    assert_ok(&r, StatusCode::OK);
    let exposure: String = sqlx::query_scalar(
        "SELECT exposure FROM vault_keys WHERE name = 'LOG_LEVEL' AND deleted_at IS NULL",
    )
    .fetch_one(&e.st.db)
    .await
    .unwrap();
    assert_eq!(exposure, "public");
    // A value the redaction patterns know is still refused for it.
    let token = format!("ghp_{}", "A1b2C3d4E5".repeat(4));
    let r = preview(&e, &who, &format!("LOG_LEVEL={token}\n"), json!({})).await;
    assert_error(
        &r,
        StatusCode::UNPROCESSABLE_ENTITY,
        "server_only_to_client",
    );
    assert!(!r.2.to_string().contains(&token));
}

/// Sends a `multipart/form-data` preview with `file` (and `prefix_map`).
async fn upload(e: &Env, who: &Login, file: &[u8], map: Option<&str>) -> Reply {
    let boundary = format!("b{}", hex(&random_key()[..8]));
    let mut body = Vec::new();
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.env\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(file);
    body.extend_from_slice(b"\r\n");
    if let Some(m) = map {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"prefix_map\"\r\n\r\n{m}\r\n"
            )
            .as_bytes(),
        );
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    let req = common::request(
        Method::POST,
        PREVIEW,
        Some(&who.cookie),
        Some(&who.csrf),
        None,
    );
    let (mut parts, _) = req.into_parts();
    parts.headers.insert(
        axum::http::header::CONTENT_TYPE,
        format!("multipart/form-data; boundary={boundary}")
            .parse()
            .unwrap(),
    );
    common::send(
        &e.app,
        axum::http::Request::from_parts(parts, axum::body::Body::from(body)),
    )
    .await
}

/// C30: the raw file as a multipart `file` field.
#[tokio::test]
async fn multipart_upload_previews_and_applies() {
    let (e, _owner, who) = shop_env().await;
    let text = format!("PRE_PAYMENT_KEY={}\nLOG_LEVEL=info\n", secret());
    let r = upload(&e, &who, text.as_bytes(), Some(r#"{"PRE_":"pre"}"#)).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(
        items(&r),
        vec![
            item("PAYMENT_KEY", Some("pre"), "add", "secret", "server_only"),
            item("LOG_LEVEL", None, "add", "plain", "server_only"),
        ]
    );
    assert_ok(
        &apply(&e, &who, r.2["preview_id"].as_str().unwrap()).await,
        StatusCode::OK,
    );
    let source: String = sqlx::query_scalar("SELECT source FROM vault_imports")
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    assert_eq!(source, "upload");
    // Not UTF-8: 422.
    let mut bad = b"A=1\nB=".to_vec();
    bad.extend_from_slice(&[0xff, 0xfe, 0x80]);
    assert_error(
        &upload(&e, &who, &bad, None).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "not_dotenv",
    );
    // Over 256 KiB: 413; exactly 256 KiB previews.
    let line = format!("PAYMENT_KEY={}\n", secret());
    let mut big = line.repeat(import::TEXT_MAX / line.len() + 1).into_bytes();
    assert_error(
        &upload(&e, &who, &big, None).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "validation",
    );
    big.truncate(import::TEXT_MAX);
    assert_ok(&upload(&e, &who, &big, None).await, StatusCode::OK);
    // A bad prefix map field.
    assert_error(
        &upload(&e, &who, b"A=1\n", Some("not json")).await,
        StatusCode::BAD_REQUEST,
        "validation",
    );
}

#[tokio::test]
async fn purge_deletes_old_and_audits() {
    let (e, _owner, who) = shop_env().await;
    for _ in 0..2 {
        let id = preview_id(&e, &who, &format!("PAYMENT_KEY={}\n", secret()), json!({})).await;
        assert_ok(&apply(&e, &who, &id).await, StatusCode::OK);
    }
    let ids: Vec<(String, i64)> =
        sqlx::query_as("SELECT id, created_at FROM vault_imports ORDER BY id")
            .fetch_all(&e.st.db)
            .await
            .unwrap();
    // Make the first one older.
    sqlx::query("UPDATE vault_imports SET created_at = created_at - 100 WHERE id = ?")
        .bind(&ids[0].0)
        .execute(&e.st.db)
        .await
        .unwrap();
    let now = ids[1].1 + import::KEEP_DAYS * 86_400 - 50;
    // At exactly 90 days the row stays.
    let r = import::purge_expired(
        &e.st.db,
        &e.st.audit,
        ids[1].1 + import::KEEP_DAYS * 86_400 - 100,
    )
    .await
    .unwrap();
    assert_eq!(r.deleted, 0);
    let r = import::purge_expired(&e.st.db, &e.st.audit, now)
        .await
        .unwrap();
    assert_eq!((r.deleted, r.failed), (1, 0));
    let left: Vec<String> = sqlx::query_scalar("SELECT id FROM vault_imports")
        .fetch_all(&e.st.db)
        .await
        .unwrap();
    assert_eq!(left, [ids[1].0.clone()]);
    let purged = audits(&e, "vault.import_purged").await;
    assert_eq!(purged.len(), 1);
    assert_eq!(purged[0].0.as_deref(), Some(ids[0].0.as_str()));
    assert_eq!(
        purged[0].1,
        json!({ "project": "shop", "source": "paste", "key_count": 1 })
    );
    let (kind, actor): (String, Option<String>) = sqlx::query_as(
        "SELECT actor_kind, actor_id FROM audit_log WHERE action = 'vault.import_purged'",
    )
    .fetch_one(&e.st.db)
    .await
    .unwrap();
    assert_eq!((kind.as_str(), actor.as_deref()), ("system", Some("vault")));
    // A second run finds nothing more; the values themselves stay.
    assert_eq!(
        import::purge_expired(&e.st.db, &e.st.audit, now)
            .await
            .unwrap()
            .deleted,
        0
    );
    assert_eq!(value_rows(&e, "PAYMENT_KEY").await.len(), 2);
    // A failed audit keeps the row for the next run.
    common::block_audit(&e.st.db).await;
    let later = now + 1_000;
    let r = import::purge_expired(&e.st.db, &e.st.audit, later)
        .await
        .unwrap();
    assert_eq!((r.deleted, r.failed), (0, 1));
    common::unblock_audit(&e.st.db).await;
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_imports").await, 1);
    let r = import::purge_expired(&e.st.db, &e.st.audit, later)
        .await
        .unwrap();
    assert_eq!(r.deleted, 1);
}
