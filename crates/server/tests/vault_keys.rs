// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Vault keys (spec §7.2–§7.4, §13): kinds, exposure and the server-only
//! guard, the revealable flag and its step-ups, and the key list with its
//! per-layer state and plain values for Owners and Operators only.

mod common;
mod vault_support;

use std::sync::Arc;

use aio_ops_auth::Role;
use aio_ops_db::sqlx;
use aio_ops_hub::Hub;
use aio_ops_observe_api::Severity;
use aio_ops_secrets::LocalSealedStore;
use aio_ops_vault::aad;
use aio_ops_vault::crypto::{envelope_seal, fingerprint};
use aio_ops_vault::model;
use aio_ops_vault::repo::values::{self, NewValue};
use axum::http::{Method, StatusCode};
use common::Reply;
use common::acct::{self, Acct, Env, Login, add, add_with_role, login};
use serde_json::{Value, json};
use vault_support::{CaptureSink, VaultSetup, login_secrets, login_sudo_secrets, vault_env};

const KEYS: &str = "/api/vault/projects/shop/keys";

const NAME_RULE: &str = "Use letters, numbers and underscores, starting with a letter.";

fn key_uri(name: &str) -> String {
    format!("{KEYS}/{name}")
}

/// A ready Vault with project `shop` (environments `development` and
/// `prod`), its owner and the owner's sudo + secrets session.
async fn shop_env() -> (Env, Acct, Login) {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let owner = add(&e, "alice", true, false, false, false).await;
    let who = login_sudo_secrets(&e, &owner).await;
    let r = acct::post(&e.app, "/api/vault/recovery-kit", &who, json!({})).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.2);
    let r = acct::post(
        &e.app,
        "/api/vault/projects",
        &who,
        json!({ "slug": "shop", "name": "Shop", "kind": "server_app" }),
    )
    .await;
    assert_eq!(r.0, StatusCode::CREATED, "{}", r.2);
    let r = acct::post(
        &e.app,
        "/api/vault/projects/shop/environments",
        &who,
        json!({ "slug": "prod" }),
    )
    .await;
    assert_eq!(r.0, StatusCode::CREATED, "{}", r.2);
    (e, owner, who)
}

fn new_key(name: &str, kind: &str, exposure: &str) -> Value {
    json!({ "name": name, "kind": kind, "exposure": exposure, "revealable": false })
}

async fn create(e: &Env, who: &Login, body: Value) -> Reply {
    acct::post(&e.app, KEYS, who, body).await
}

async fn patch(e: &Env, who: &Login, name: &str, body: Value) -> Reply {
    acct::call(&e.app, Method::PATCH, &key_uri(name), who, Some(body)).await
}

async fn list(e: &Env, who: &Login, env: Option<&str>) -> Reply {
    let uri = env.map_or_else(|| KEYS.to_owned(), |x| format!("{KEYS}?env={x}"));
    acct::get_as(&e.app, &uri, who).await
}

fn assert_error(reply: &Reply, status: StatusCode, code: &str) {
    assert_eq!(reply.0, status, "{}", reply.2);
    assert_eq!(reply.2["error"], code, "{}", reply.2);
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

/// The live key row `(kind, exposure, revealable, note)`.
async fn key_row(e: &Env, name: &str) -> (String, String, bool, Option<String>) {
    sqlx::query_as(
        "SELECT kind, exposure, revealable, note FROM vault_keys \
         WHERE name = ? AND deleted_at IS NULL",
    )
    .bind(name)
    .fetch_one(&e.st.db)
    .await
    .unwrap()
}

async fn key_id(e: &Env, name: &str) -> String {
    sqlx::query_scalar("SELECT id FROM vault_keys WHERE name = ? AND deleted_at IS NULL")
        .bind(name)
        .fetch_one(&e.st.db)
        .await
        .unwrap()
}

async fn env_id(e: &Env, slug: &str) -> String {
    sqlx::query_scalar("SELECT id FROM vault_environments WHERE slug = ?")
        .bind(slug)
        .fetch_one(&e.st.db)
        .await
        .unwrap()
}

/// Appends version `version` of `name`'s layer (`None` = shared), sealed the
/// way the values API seals it; `text = None` writes a tombstone.
async fn put_value(e: &Env, name: &str, env: Option<&str>, version: u32, text: Option<&str>) {
    let keys = e.st.vault.store.keys().unwrap();
    let kid = key_id(e, name).await;
    let eid = match env {
        Some(slug) => Some(env_id(e, slug).await),
        None => None,
    };
    let id = model::new_id();
    let plain = text.unwrap_or("");
    let sealed = envelope_seal(
        &keys.kek(),
        &aad::dek(&id, keys.mk_id()).unwrap(),
        &aad::value(&kid, eid.as_deref(), version).unwrap(),
        plain.as_bytes(),
    );
    let mut tx = e.st.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    values::insert(
        &mut tx,
        &NewValue {
            id,
            key_id: kid.clone(),
            env_id: eid,
            version,
            ciphertext: sealed.ciphertext,
            wrapped_dek: sealed.wrapped_dek,
            mk_id: keys.mk_id().to_owned(),
            fp: fingerprint(&keys.fpk(), &kid, plain.as_bytes())
                .unwrap()
                .to_vec(),
            is_empty: plain.is_empty() && text.is_some(),
            is_placeholder: false,
            tombstone: text.is_none(),
            source: "ui".to_owned(),
            restored_from_version: None,
            created_at: e.now(),
            created_by: "user:nobody".to_owned(),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

/// A target of `kind` in `prod` and the assignment of `name` to it, written
/// directly (the targets API is M3b).
async fn assign(e: &Env, name: &str, kind: &str) {
    let tid = model::new_id();
    let pid: String = sqlx::query_scalar("SELECT id FROM vault_projects WHERE slug = 'shop'")
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO vault_targets (id, project_id, env_id, kind, name, delivery, created_at) \
         VALUES (?, ?, ?, ?, 'build', '{}', 0)",
    )
    .bind(&tid)
    .bind(&pid)
    .bind(env_id(e, "prod").await)
    .bind(kind)
    .execute(&e.st.db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO vault_key_targets (key_id, target_id, delivery) VALUES (?, ?, 'env')")
        .bind(key_id(e, name).await)
        .bind(&tid)
        .execute(&e.st.db)
        .await
        .unwrap();
}

/// The list entry for `name`.
fn entry<'a>(list: &'a Value, name: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|k| k["name"] == name)
        .unwrap_or_else(|| panic!("{name} missing from {list}"))
}

fn site_url() -> String {
    format!("https://ops.example.com/{}", 6 * 7)
}

#[tokio::test]
async fn create_key_validates_name_and_duplicate() {
    let (e, owner, sudo) = shop_env().await;
    // Creating a write-only key needs secrets, not sudo.
    let who = login_secrets(&e, &owner).await;

    let too_long = format!("K{}", "x".repeat(128));
    for bad in [
        "",
        "_KEY",
        "9KEY",
        "PAYMENT-KEY",
        "PAY KEY",
        "KEY\n",
        too_long.as_str(),
    ] {
        let r = create(&e, &who, new_key(bad, "secret", "server_only")).await;
        assert_error(&r, StatusCode::BAD_REQUEST, "validation");
        assert_eq!(r.2["message"], NAME_RULE, "{bad:?}");
    }

    let (status, _, body) = create(&e, &who, new_key("PAYMENT_KEY", "secret", "server_only")).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        body,
        json!({ "name": "PAYMENT_KEY", "kind": "secret", "exposure": "server_only",
                "revealable": false, "rotate_after_days": 365, "note": null,
                "layers": [], "value": null })
    );
    let rows = audits(&e, "vault.key_created").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].0.as_deref(),
        Some(key_id(&e, "PAYMENT_KEY").await.as_str())
    );
    assert_eq!(
        rows[0].1,
        json!({ "project": "shop", "key": "PAYMENT_KEY", "kind": "secret",
                "exposure": "server_only", "revealable": false })
    );

    // A duplicate is refused and nothing more is written.
    let dup = create(&e, &who, new_key("PAYMENT_KEY", "plain", "public")).await;
    assert_error(&dup, StatusCode::CONFLICT, "conflict");
    assert_eq!(dup.2["message"], "`PAYMENT_KEY` already exists in shop.");
    assert_eq!(audits(&e, "vault.key_created").await.len(), 1);

    // Rotation reminders: `null` turns them off, a number sets them, and a
    // number out of range is refused.
    let mut off = new_key("SITE_URL", "plain", "public");
    off["rotate_after_days"] = Value::Null;
    let (status, _, body) = create(&e, &who, off).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["rotate_after_days"], Value::Null);
    let mut bad_days = new_key("OTHER", "plain", "public");
    bad_days["rotate_after_days"] = json!(0);
    assert_error(
        &create(&e, &who, bad_days).await,
        StatusCode::BAD_REQUEST,
        "validation",
    );

    // Unknown fields and kinds are refused.
    let mut extra = new_key("OTHER", "plain", "public");
    extra["value"] = json!("x");
    assert_error(
        &create(&e, &who, extra).await,
        StatusCode::BAD_REQUEST,
        "validation",
    );
    assert_error(
        &create(&e, &who, new_key("OTHER", "unknown_kind", "public")).await,
        StatusCode::BAD_REQUEST,
        "validation",
    );

    // A deleted key's name is free again.
    let r = acct::delete(&e.app, &key_uri("PAYMENT_KEY"), &who).await;
    assert_eq!(r.0, StatusCode::NO_CONTENT, "{}", r.2);
    let rows = audits(&e, "vault.key_deleted").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].1,
        json!({ "project": "shop", "key": "PAYMENT_KEY" })
    );
    assert_error(
        &acct::delete(&e.app, &key_uri("PAYMENT_KEY"), &who).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    let (_, _, l) = list(&e, &sudo, None).await;
    assert_eq!(l.as_array().unwrap().len(), 1, "{l}");
    let again = create(&e, &who, new_key("PAYMENT_KEY", "secret", "public")).await;
    assert_eq!(again.0, StatusCode::CREATED, "{}", again.2);

    // An unknown project is 404.
    let r = acct::post(
        &e.app,
        "/api/vault/projects/blog/keys",
        &who,
        new_key("X", "plain", "public"),
    )
    .await;
    assert_error(&r, StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn revealable_on_needs_sudo_off_does_not() {
    let (e, owner, sudo) = shop_env().await;
    let secrets = login_secrets(&e, &owner).await;

    // Creating a revealable key is turning it on: sudo too.
    let mut rev = new_key("DB_PASSWORD", "secret", "server_only");
    rev["revealable"] = json!(true);
    assert_error(
        &create(&e, &secrets, rev.clone()).await,
        StatusCode::FORBIDDEN,
        "sudo_required",
    );
    assert_eq!(create(&e, &sudo, rev).await.0, StatusCode::CREATED);
    // Only a secret can be revealable.
    let mut plain_rev = new_key("SITE_URL", "plain", "public");
    plain_rev["revealable"] = json!(true);
    assert_error(
        &create(&e, &sudo, plain_rev).await,
        StatusCode::BAD_REQUEST,
        "validation",
    );

    assert_eq!(
        create(
            &e,
            &secrets,
            new_key("PAYMENT_KEY", "secret", "server_only")
        )
        .await
        .0,
        StatusCode::CREATED
    );
    // On: refused without sudo, nothing saved.
    let r = patch(&e, &secrets, "PAYMENT_KEY", json!({ "revealable": true })).await;
    assert_error(&r, StatusCode::FORBIDDEN, "sudo_required");
    assert!(!key_row(&e, "PAYMENT_KEY").await.2);
    assert!(audits(&e, "vault.key_updated").await.is_empty());
    // With sudo + secrets.
    let (status, _, body) = patch(&e, &sudo, "PAYMENT_KEY", json!({ "revealable": true })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revealable"], true);
    // Off again: secrets alone.
    let (status, _, body) =
        patch(&e, &secrets, "PAYMENT_KEY", json!({ "revealable": false })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revealable"], false);
    // Asking for what is already there needs nothing more and writes nothing.
    let (status, _, _) = patch(
        &e,
        &secrets,
        "DB_PASSWORD",
        json!({ "revealable": true, "kind": "secret" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rows = audits(&e, "vault.key_updated").await;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows[0].1,
        json!({ "project": "shop", "key": "PAYMENT_KEY", "changed": ["revealable"] })
    );

    // A kind change needs sudo too.
    let r = patch(&e, &secrets, "PAYMENT_KEY", json!({ "kind": "plain" })).await;
    assert_error(&r, StatusCode::FORBIDDEN, "sudo_required");
    assert_eq!(key_row(&e, "PAYMENT_KEY").await.0, "secret");
    let (status, _, body) = patch(&e, &sudo, "PAYMENT_KEY", json!({ "kind": "plain" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["kind"], "plain");
    // secret → plain clears `revealable` (only a secret can be revealable).
    let (status, _, body) = patch(&e, &sudo, "DB_PASSWORD", json!({ "kind": "plain" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["kind"].clone(), body["revealable"].clone()),
        (json!("plain"), json!(false))
    );
    let rows = audits(&e, "vault.key_updated").await;
    assert_eq!(
        rows.last().unwrap().1,
        json!({
            "project": "shop",
            "key": "DB_PASSWORD",
            "changed": ["kind", "revealable"],
            "kind": { "from": "secret", "to": "plain" },
        })
    );
    // And back: the direction is recorded either way.
    let (status, _, body) = patch(&e, &sudo, "DB_PASSWORD", json!({ "kind": "secret" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rows = audits(&e, "vault.key_updated").await;
    assert_eq!(
        rows.last().unwrap().1["kind"],
        json!({ "from": "plain", "to": "secret" })
    );
    // A change without a kind change carries no `kind` entry.
    assert!(rows[0].1.get("kind").is_none());
    // A plain key cannot be made revealable.
    let r = patch(&e, &sudo, "PAYMENT_KEY", json!({ "revealable": true })).await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
}

#[tokio::test]
async fn server_only_flip_with_client_assignment_refused_and_nothing_saved() {
    let (e, _owner, who) = shop_env().await;
    for name in ["API_URL", "MAPS_KEY"] {
        assert_eq!(
            create(&e, &who, new_key(name, "secret", "public")).await.0,
            StatusCode::CREATED
        );
    }
    assign(&e, "API_URL", "server_env").await;
    assign(&e, "MAPS_KEY", "android").await;

    let r = patch(
        &e,
        &who,
        "MAPS_KEY",
        json!({ "exposure": "server_only", "note": "Moved to the backend." }),
    )
    .await;
    assert_error(
        &r,
        StatusCode::UNPROCESSABLE_ENTITY,
        "server_only_to_client",
    );
    assert_eq!(
        r.2["message"],
        "`MAPS_KEY` is server-only. Anything in an app or web bundle can be read by anyone who has it."
    );
    assert_eq!(
        key_row(&e, "MAPS_KEY").await,
        ("secret".into(), "public".into(), false, None)
    );
    assert!(audits(&e, "vault.key_updated").await.is_empty());

    // A server target only: allowed.
    let (status, _, body) = patch(&e, &who, "API_URL", json!({ "exposure": "server_only" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["exposure"], "server_only");
    let rows = audits(&e, "vault.key_updated").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1["changed"], json!(["exposure"]));
}

#[tokio::test]
async fn viewer_list_has_no_values_even_plain() {
    let (e, _owner, who) = shop_env().await;
    assert_eq!(
        create(&e, &who, new_key("SITE_URL", "plain", "public"))
            .await
            .0,
        StatusCode::CREATED
    );
    put_value(&e, "SITE_URL", None, 1, Some(&site_url())).await;
    let viewer = add_with_role(&e, "vic", Role::Viewer, true, false, false, false).await;
    let vic = login(&e, &viewer).await;

    let (status, _, l) = list(&e, &vic, None).await;
    assert_eq!(status, StatusCode::OK, "{l}");
    let k = entry(&l, "SITE_URL");
    assert_eq!(k["value"], Value::Null);
    assert_eq!(k["layers"][0]["env"], Value::Null);
    assert_eq!(k["layers"][0]["version"], 1);
    assert!(!l.to_string().contains(&site_url()));
    let (_, _, l) = list(&e, &vic, Some("prod")).await;
    assert_eq!(entry(&l, "SITE_URL")["value"], Value::Null);
}

#[tokio::test]
async fn operator_list_shows_plain_value_only() {
    let (e, _owner, who) = shop_env().await;
    assert_eq!(
        create(&e, &who, new_key("SITE_URL", "plain", "public"))
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        create(&e, &who, new_key("PAYMENT_KEY", "secret", "server_only"))
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        create(&e, &who, new_key("FLAG", "plain", "public")).await.0,
        StatusCode::CREATED
    );
    let shared = site_url();
    let prod = format!("{shared}/prod");
    let secret = format!("sk-{}", model::new_id());
    put_value(&e, "SITE_URL", None, 1, Some(&shared)).await;
    put_value(&e, "SITE_URL", Some("prod"), 1, Some(&prod)).await;
    put_value(&e, "PAYMENT_KEY", None, 1, Some(&secret)).await;
    put_value(&e, "FLAG", None, 1, Some("on")).await;
    put_value(&e, "FLAG", Some("prod"), 1, None).await;

    let op = add_with_role(&e, "olga", Role::Operator, true, false, false, false).await;
    let olga = login(&e, &op).await;

    // No env: every live layer, the shared value.
    let (status, _, l) = list(&e, &olga, None).await;
    assert_eq!(status, StatusCode::OK, "{l}");
    let names: Vec<&str> = l
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["FLAG", "PAYMENT_KEY", "SITE_URL"]);
    let site = entry(&l, "SITE_URL");
    assert_eq!(site["value"], shared.as_str());
    let layers: Vec<&Value> = site["layers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| &x["env"])
        .collect();
    assert_eq!(layers, [&Value::Null, &json!("prod")]);
    let layer = &site["layers"][1];
    assert_eq!(layer["version"], 1);
    assert_eq!(layer["tombstone"], false);
    assert_eq!(layer["is_empty"], false);
    assert_eq!(layer["is_placeholder"], false);
    assert_eq!(layer["updated_by"], "user:nobody");
    assert!(
        layer["updated_at"].as_str().unwrap().contains('T'),
        "{layer}"
    );
    let pay = entry(&l, "PAYMENT_KEY");
    assert_eq!(pay["value"], Value::Null);
    assert_eq!(pay["layers"][0]["version"], 1);
    assert!(!l.to_string().contains(&secret));

    // `prod`: the override wins; a tombstone hides the shared value.
    let (_, _, l) = list(&e, &olga, Some("prod")).await;
    assert_eq!(entry(&l, "SITE_URL")["value"], prod.as_str());
    assert_eq!(entry(&l, "FLAG")["value"], Value::Null);
    assert_eq!(entry(&l, "FLAG")["layers"][1]["tombstone"], true);
    // `development`: no override, the shared value; only its layers.
    let (_, _, l) = list(&e, &olga, Some("development")).await;
    assert_eq!(entry(&l, "FLAG")["value"], "on");
    assert_eq!(entry(&l, "SITE_URL")["layers"].as_array().unwrap().len(), 1);
    assert!(!l.to_string().contains(&secret));

    // An empty filter is no filter.
    let (status, _, l) = list(&e, &olga, Some("")).await;
    assert_eq!(status, StatusCode::OK, "{l}");
    assert_eq!(entry(&l, "SITE_URL")["value"], shared.as_str());
    assert_eq!(entry(&l, "SITE_URL")["layers"].as_array().unwrap().len(), 2);

    // A write's answer carries no value, plain included.
    let owner_view = patch(&e, &who, "SITE_URL", json!({ "note": "Public site." })).await;
    assert_eq!(owner_view.0, StatusCode::OK, "{}", owner_view.2);
    assert_eq!(owner_view.2["value"], Value::Null);
    assert_eq!(owner_view.2["layers"].as_array().unwrap().len(), 2);

    // An unknown environment is 404.
    assert_error(
        &list(&e, &olga, Some("staging")).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
}

#[tokio::test]
async fn note_with_token_pattern_refused() {
    let (e, _owner, who) = shop_env().await;
    let token = format!("ghp_{}", "Zx9Yw8Vu7T".repeat(4));
    let mut k = new_key("GITHUB_TOKEN", "secret", "server_only");
    k["note"] = json!(format!("was {token}"));
    let r = create(&e, &who, k).await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
    assert!(!r.2.to_string().contains(&token), "{}", r.2);
    let mut long = new_key("GITHUB_TOKEN", "secret", "server_only");
    long["note"] = json!("n".repeat(201));
    assert_error(
        &create(&e, &who, long).await,
        StatusCode::BAD_REQUEST,
        "validation",
    );

    let mut ok = new_key("GITHUB_TOKEN", "secret", "server_only");
    ok["note"] = json!("Deploy token for CI.");
    let (status, _, body) = create(&e, &who, ok).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["note"], "Deploy token for CI.");

    let r = patch(
        &e,
        &who,
        "GITHUB_TOKEN",
        json!({ "note": format!("now {token}") }),
    )
    .await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
    assert!(!r.2.to_string().contains(&token), "{}", r.2);
    assert_eq!(
        key_row(&e, "GITHUB_TOKEN").await.3.as_deref(),
        Some("Deploy token for CI.")
    );
    // `null` clears the note; the audit names the field, never the text.
    let (status, _, body) = patch(&e, &who, "GITHUB_TOKEN", json!({ "note": null })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["note"], Value::Null);
    let rows = audits(&e, "vault.key_updated").await;
    assert_eq!(rows[0].1["changed"], json!(["note"]));
    let all: Vec<String> = sqlx::query_scalar("SELECT summary FROM audit_log")
        .fetch_all(&e.st.db)
        .await
        .unwrap();
    assert!(
        all.iter()
            .all(|s| !s.contains("Deploy token") && !s.contains(&token))
    );
}

#[tokio::test]
async fn operator_and_viewer_cannot_write_keys() {
    let (e, owner, who) = shop_env().await;
    assert_eq!(
        create(&e, &who, new_key("SITE_URL", "plain", "public"))
            .await
            .0,
        StatusCode::CREATED
    );
    let op = add_with_role(&e, "olga", Role::Operator, true, false, false, false).await;
    let viewer = add_with_role(&e, "vic", Role::Viewer, true, false, false, false).await;
    for w in [
        login_sudo_secrets(&e, &op).await,
        login_sudo_secrets(&e, &viewer).await,
    ] {
        assert_error(
            &create(&e, &w, new_key("OTHER", "plain", "public")).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        assert_error(
            &patch(&e, &w, "SITE_URL", json!({ "note": "x" })).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        assert_error(
            &acct::delete(&e.app, &key_uri("SITE_URL"), &w).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    // Without a secrets window even the owner is refused.
    let bare = login(&e, &owner).await;
    assert_error(
        &create(&e, &bare, new_key("OTHER", "plain", "public")).await,
        StatusCode::FORBIDDEN,
        "secrets_required",
    );
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vault_keys")
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn sealed_vault_lists_without_plain_values() {
    let (e, _owner, who) = shop_env().await;
    assert_eq!(
        create(&e, &who, new_key("SITE_URL", "plain", "public"))
            .await
            .0,
        StatusCode::CREATED
    );
    put_value(&e, "SITE_URL", None, 1, Some(&site_url())).await;
    // The keyring is still there; with no unlock key the Vault seals.
    e.st.vault.store.load_keyring(None).await.unwrap();
    assert!(e.st.vault.store.keys().is_err());
    let (status, _, l) = list(&e, &who, None).await;
    assert_eq!(status, StatusCode::OK, "{l}");
    let k = entry(&l, "SITE_URL");
    assert_eq!(k["value"], Value::Null);
    assert_eq!(k["layers"][0]["version"], 1);
    // Writes are refused while sealed.
    assert_error(
        &create(&e, &who, new_key("OTHER", "plain", "public")).await,
        StatusCode::LOCKED,
        "vault_sealed",
    );
}

#[tokio::test]
async fn removed_environment_layers_leave_the_list() {
    let (e, _owner, who) = shop_env().await;
    assert_eq!(
        create(&e, &who, new_key("SITE_URL", "plain", "public"))
            .await
            .0,
        StatusCode::CREATED
    );
    put_value(&e, "SITE_URL", None, 1, Some(&site_url())).await;
    put_value(&e, "SITE_URL", Some("prod"), 1, Some("x-prod-x")).await;
    put_value(&e, "SITE_URL", Some("prod"), 2, None).await;
    let r = acct::delete(&e.app, "/api/vault/projects/shop/environments/prod", &who).await;
    assert_eq!(r.0, StatusCode::NO_CONTENT, "{}", r.2);
    let (_, _, l) = list(&e, &who, None).await;
    let layers = entry(&l, "SITE_URL")["layers"].as_array().unwrap().clone();
    assert_eq!(layers.len(), 1, "{l}");
    assert_eq!(layers[0]["env"], Value::Null);
    assert_error(
        &list(&e, &who, Some("prod")).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
}

#[tokio::test]
async fn plain_value_that_does_not_open_fails_closed() {
    let (e, _owner, who) = shop_env().await;
    assert_eq!(
        create(&e, &who, new_key("SITE_URL", "plain", "public"))
            .await
            .0,
        StatusCode::CREATED
    );
    let url = site_url();
    put_value(&e, "SITE_URL", None, 1, Some(&url)).await;
    // Moved to another version by a bad write: the AAD no longer matches.
    sqlx::query("UPDATE vault_values SET version = 7")
        .execute(&e.st.db)
        .await
        .unwrap();
    assert_eq!(
        create(&e, &who, new_key("FLAG", "plain", "public")).await.0,
        StatusCode::CREATED
    );
    put_value(&e, "FLAG", None, 1, Some("on")).await;
    // The key that does not open lists as `null` with `value_error`; the
    // rest of the list still answers, with no plaintext anywhere.
    let (status, _, l) = list(&e, &who, None).await;
    assert_eq!(status, StatusCode::OK, "{l}");
    let site = entry(&l, "SITE_URL");
    assert_eq!(site["value"], Value::Null);
    assert_eq!(site["value_error"], true);
    assert_eq!(site["layers"][0]["version"], 7);
    let flag = entry(&l, "FLAG");
    assert_eq!(flag["value"], "on");
    assert!(flag.get("value_error").is_none(), "{flag}");
    assert!(!l.to_string().contains(&url), "{l}");
    let (status, _, l) = list(&e, &who, Some("prod")).await;
    assert_eq!(status, StatusCode::OK, "{l}");
    assert_eq!(entry(&l, "SITE_URL")["value_error"], true);
    assert!(!l.to_string().contains(&url), "{l}");
    // Its metadata can still be changed (a write decrypts nothing).
    let r = patch(&e, &who, "SITE_URL", json!({ "note": "Being fixed." })).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.2);
    // A Viewer's list decrypts nothing, so it still answers.
    let viewer = add_with_role(&e, "vic", Role::Viewer, true, false, false, false).await;
    let vic = login(&e, &viewer).await;
    let (status, _, l) = list(&e, &vic, None).await;
    assert_eq!(status, StatusCode::OK, "{l}");
    assert_eq!(entry(&l, "SITE_URL")["layers"][0]["version"], 7);
    assert!(entry(&l, "SITE_URL").get("value_error").is_none());
}

#[tokio::test]
async fn note_with_control_characters_refused() {
    let (e, _owner, who) = shop_env().await;
    let marker = format!("hidden-{}", model::new_id());
    for bad in [
        format!("line one\n{marker}"),
        format!("tab\t{marker}"),
        format!("bell\u{7}{marker}"),
        format!("{marker}\u{1b}[2J"),
        // T9: line and paragraph separators and bidi controls, mid-note
        // (trim would strip them at the ends).
        format!("a\u{2028}{marker}"),
        format!("a\u{2029}{marker}"),
        format!("a\u{202E}{marker}"),
        format!("a\u{2066}{marker}\u{2069}b"),
        format!("a\u{200F}{marker}"),
        format!("a\u{061C}{marker}"),
    ] {
        let mut k = new_key("PAYMENT_KEY", "secret", "server_only");
        k["note"] = json!(bad);
        let r = create(&e, &who, k).await;
        assert_error(&r, StatusCode::BAD_REQUEST, "validation");
        assert!(!r.2.to_string().contains(&marker), "{}", r.2);
    }
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vault_keys")
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    assert_eq!(n, 0);

    let mut ok = new_key("PAYMENT_KEY", "secret", "server_only");
    ok["note"] = json!("Card processor key.");
    assert_eq!(create(&e, &who, ok).await.0, StatusCode::CREATED);
    let r = patch(
        &e,
        &who,
        "PAYMENT_KEY",
        json!({ "note": format!("two\r\n{marker}") }),
    )
    .await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
    assert!(!r.2.to_string().contains(&marker), "{}", r.2);
    assert_eq!(
        key_row(&e, "PAYMENT_KEY").await.3.as_deref(),
        Some("Card processor key.")
    );
    assert!(audits(&e, "vault.key_updated").await.is_empty());
}

#[tokio::test]
async fn kind_flip_changes_who_sees_the_value_on_the_next_list() {
    let (e, _owner, who) = shop_env().await;
    assert_eq!(
        create(&e, &who, new_key("PAYMENT_KEY", "secret", "server_only"))
            .await
            .0,
        StatusCode::CREATED
    );
    assert_eq!(
        create(&e, &who, new_key("SITE_URL", "plain", "public"))
            .await
            .0,
        StatusCode::CREATED
    );
    let secret = format!("sk-{}", model::new_id());
    let url = site_url();
    put_value(&e, "PAYMENT_KEY", None, 1, Some(&secret)).await;
    put_value(&e, "SITE_URL", None, 1, Some(&url)).await;
    let op = add_with_role(&e, "olga", Role::Operator, true, false, false, false).await;
    let olga = login(&e, &op).await;
    let viewer = add_with_role(&e, "vic", Role::Viewer, true, false, false, false).await;
    let vic = login(&e, &viewer).await;

    // Before: the secret is hidden from everyone, the plain value shown to
    // Owner and Operator.
    for w in [&who, &olga] {
        let (_, _, l) = list(&e, w, None).await;
        assert_eq!(entry(&l, "PAYMENT_KEY")["value"], Value::Null);
        assert_eq!(entry(&l, "SITE_URL")["value"], url.as_str());
        assert!(!l.to_string().contains(&secret));
    }

    // secret → plain and plain → secret.
    let (status, _, body) = patch(&e, &who, "PAYMENT_KEY", json!({ "kind": "plain" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["value"], Value::Null);
    let (status, _, body) = patch(&e, &who, "SITE_URL", json!({ "kind": "secret" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // After: the former secret is shown to Owner and Operator, the former
    // plain value is hidden; a Viewer sees neither.
    for w in [&who, &olga] {
        let (status, _, l) = list(&e, w, None).await;
        assert_eq!(status, StatusCode::OK, "{l}");
        assert_eq!(entry(&l, "PAYMENT_KEY")["value"], secret.as_str());
        assert_eq!(entry(&l, "SITE_URL")["value"], Value::Null);
        assert!(!l.to_string().contains(&url), "{l}");
    }
    let (status, _, l) = list(&e, &vic, None).await;
    assert_eq!(status, StatusCode::OK, "{l}");
    assert_eq!(entry(&l, "PAYMENT_KEY")["value"], Value::Null);
    assert_eq!(entry(&l, "SITE_URL")["value"], Value::Null);
    assert!(!l.to_string().contains(&secret) && !l.to_string().contains(&url));
}

/// Swaps the state's hub for one whose events land in the returned sink, and
/// rebuilds the router over it.
fn capture_events(e: &mut Env) -> Arc<CaptureSink> {
    let sink = Arc::new(CaptureSink::default());
    let hub = Hub::new();
    hub.set_events(sink.clone()).unwrap();
    hub.set_secrets(e.st.vault.store.clone()).unwrap();
    hub.seal(Arc::new(LocalSealedStore::new(
        e.st.key.clone(),
        e.st.db.clone(),
    )));
    e.st.hub = hub;
    e.app = common::app(e.st.clone(), common::peer(acct::CLIENT));
    sink
}

/// The `secret.exposure_changed` events captured so far.
fn exposure_events(sink: &CaptureSink) -> Vec<vault_support::Emitted> {
    sink.events()
        .into_iter()
        .filter(|x| x.kind == "secret.exposure_changed")
        .collect()
}

#[tokio::test]
async fn secret_to_plain_warns_once_with_names_only() {
    let (mut e, owner, who) = shop_env().await;
    let sink = capture_events(&mut e);
    for (name, kind, exposure) in [
        ("PAYMENT_KEY", "secret", "server_only"),
        ("SITE_URL", "plain", "public"),
        ("DB_PASSWORD", "secret", "server_only"),
    ] {
        let r = create(&e, &who, new_key(name, kind, exposure)).await;
        assert_eq!(r.0, StatusCode::CREATED, "{}", r.2);
    }
    let secret = format!("sk-{}", model::new_id());
    put_value(&e, "PAYMENT_KEY", None, 1, Some(&secret)).await;
    let other = format!("pw-{}", model::new_id());
    put_value(&e, "DB_PASSWORD", None, 1, Some(&other)).await;

    // Refused PATCHes emit nothing: no sudo (403), a plain revealable (400).
    let secrets_only = login_secrets(&e, &owner).await;
    assert_error(
        &patch(&e, &secrets_only, "PAYMENT_KEY", json!({ "kind": "plain" })).await,
        StatusCode::FORBIDDEN,
        "sudo_required",
    );
    assert_error(
        &patch(
            &e,
            &who,
            "PAYMENT_KEY",
            json!({ "kind": "plain", "revealable": true }),
        )
        .await,
        StatusCode::BAD_REQUEST,
        "validation",
    );
    // plain → secret and a note-only change emit nothing either.
    let r = patch(&e, &who, "SITE_URL", json!({ "kind": "secret" })).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.2);
    let r = patch(&e, &who, "DB_PASSWORD", json!({ "note": "Primary DB." })).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.2);
    assert!(exposure_events(&sink).is_empty(), "{:?}", sink.events());

    // secret → plain: exactly one Warning event, names only.
    let r = patch(&e, &who, "PAYMENT_KEY", json!({ "kind": "plain" })).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.2);
    let got = exposure_events(&sink);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].subject, "shop");
    assert_eq!(got[0].severity, Severity::Warning);
    assert_eq!(
        got[0].data,
        json!({
            "project": "shop",
            "key": "PAYMENT_KEY",
            "from": "secret",
            "to": "plain",
            "by": "alice",
        })
    );
    let all = sink
        .events()
        .iter()
        .map(|x| x.data.to_string())
        .collect::<String>();
    assert!(!all.contains(&secret) && !all.contains(&other), "{all}");
    // The audit row is still written alongside.
    let updated = audits(&e, "vault.key_updated").await;
    assert_eq!(
        updated.last().unwrap().1["kind"],
        json!({ "from": "secret", "to": "plain" })
    );

    // Flipping it back is plain → secret: still just the one event.
    let r = patch(&e, &who, "PAYMENT_KEY", json!({ "kind": "secret" })).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.2);
    assert_eq!(exposure_events(&sink).len(), 1);
}
