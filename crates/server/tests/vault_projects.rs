// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Vault projects and environments (spec §7.1, §13): reads for every role,
//! writes for an owner with a secrets step-up (policy: and sudo), each write
//! and its audit row in one transaction.

mod common;
mod vault_support;

use aio_ops_auth::Role;
use aio_ops_db::sqlx;
use axum::http::{Method, StatusCode};
use common::Reply;
use common::acct::{self, Acct, Env, Login, add, add_with_role, login};
use serde_json::{Value, json};
use vault_support::{VaultSetup, login_secrets, login_sudo_secrets, vault_env};

const PROJECTS: &str = "/api/vault/projects";

fn project(slug: &str) -> String {
    format!("{PROJECTS}/{slug}")
}

fn envs(slug: &str) -> String {
    format!("{PROJECTS}/{slug}/environments")
}

fn shop() -> Value {
    json!({ "slug": "shop", "name": "Shop", "kind": "server_app" })
}

/// A ready (unlocked, kit downloaded) Vault, its owner and the owner's
/// sudo + secrets session.
async fn ready_env() -> (Env, Acct, Login) {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let owner = add(&e, "alice", true, false, false, false).await;
    let who = login_sudo_secrets(&e, &owner).await;
    let (status, _, body) = acct::post(&e.app, "/api/vault/recovery-kit", &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    (e, owner, who)
}

async fn create(e: &Env, who: &Login, body: Value) -> Reply {
    acct::post(&e.app, PROJECTS, who, body).await
}

async fn patch(e: &Env, who: &Login, slug: &str, body: Value) -> Reply {
    acct::call(&e.app, Method::PATCH, &project(slug), who, Some(body)).await
}

async fn add_env(e: &Env, who: &Login, p: &str, slug: &str) -> Reply {
    acct::post(&e.app, &envs(p), who, json!({ "slug": slug })).await
}

async fn remove_env(e: &Env, who: &Login, p: &str, slug: &str) -> Reply {
    acct::delete(&e.app, &format!("{}/{slug}", envs(p)), who).await
}

async fn count(e: &Env, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&e.st.db).await.unwrap()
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

fn assert_error(reply: &Reply, status: StatusCode, code: &str) {
    assert_eq!(reply.0, status, "{}", reply.2);
    assert_eq!(reply.2["error"], code, "{}", reply.2);
}

/// The id of `p`'s environment `slug`.
async fn env_id(e: &Env, p: &str, slug: &str) -> String {
    sqlx::query_scalar(
        "SELECT e.id FROM vault_environments e JOIN vault_projects p ON p.id = e.project_id \
         WHERE p.slug = ? AND e.slug = ?",
    )
    .bind(p)
    .bind(slug)
    .fetch_one(&e.st.db)
    .await
    .unwrap()
}

#[tokio::test]
async fn create_project_adds_development_and_audits() {
    let (e, owner, who) = ready_env().await;
    // A secrets window is enough; sudo is not needed outside the policy.
    let secrets_only = login_secrets(&e, &owner).await;

    let (status, _, body) = create(&e, &secrets_only, shop()).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["slug"], "shop");
    assert_eq!(body["name"], "Shop");
    assert_eq!(body["kind"], "server_app");
    assert_eq!(body["environments"], json!(["development"]));
    assert_eq!(body["key_count"], 0);
    assert_eq!(
        body["policy"],
        json!({ "operator_write_envs": ["development"], "cli_prod_requires_sudo": true })
    );

    let (status, _, list) = acct::get_as(&e.app, PROJECTS, &who).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(
        list,
        json!([{ "slug": "shop", "name": "Shop", "kind": "server_app",
                 "environments": ["development"], "key_count": 0 }])
    );
    let (status, _, detail) = acct::get_as(&e.app, &project("shop"), &who).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["policy"], body["policy"]);

    let rows = audits(&e, "vault.project_created").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1["project"], "shop");
    assert_eq!(rows[0].1["kind"], "server_app");

    // A duplicate slug is refused and nothing more is written.
    let dup = create(
        &e,
        &who,
        json!({ "slug": "shop", "name": "Other", "kind": "external" }),
    )
    .await;
    assert_error(&dup, StatusCode::CONFLICT, "conflict");
    assert_eq!(dup.2["message"], "`shop` already exists.");
    assert_eq!(audits(&e, "vault.project_created").await.len(), 1);
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_projects").await, 1);

    // An external project too; the list is ordered by slug.
    let (status, _, body) = create(
        &e,
        &who,
        json!({ "slug": "android-app", "name": "Android", "kind": "external" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (_, _, list) = acct::get_as(&e.app, PROJECTS, &who).await;
    let slugs: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["slug"].as_str().unwrap())
        .collect();
    assert_eq!(slugs, ["android-app", "shop"]);
}

#[tokio::test]
async fn bad_bodies_rejected() {
    let (e, _, who) = ready_env().await;
    for body in [
        json!({ "slug": "shop", "name": "Shop", "kind": "android" }),
        json!({ "slug": "shop", "name": "Shop", "kind": "server_app", "extra": 1 }),
        json!({ "slug": "shop", "name": "   ", "kind": "server_app" }),
        json!({ "slug": "shop", "name": "x".repeat(81), "kind": "server_app" }),
        json!({ "slug": "shop", "kind": "server_app" }),
    ] {
        let r = create(&e, &who, body.clone()).await;
        assert_error(&r, StatusCode::BAD_REQUEST, "validation");
    }
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_projects").await, 0);
    assert_eq!(
        create(&e, &who, shop()).await.0,
        StatusCode::CREATED,
        "the name is trimmed and stored"
    );
    let r = patch(&e, &who, "shop", json!({ "name": "Shop", "slug": "x" })).await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
    let r = acct::post(
        &e.app,
        &envs("shop"),
        &who,
        json!({ "slug": "pre", "x": 1 }),
    )
    .await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
}

#[tokio::test]
async fn operator_cannot_create_project() {
    let (e, owner_acct, owner) = ready_env().await;
    assert_eq!(create(&e, &owner, shop()).await.0, StatusCode::CREATED);
    let op = add_with_role(&e, "olga", Role::Operator, true, false, false, false).await;
    let viewer = add_with_role(&e, "vic", Role::Viewer, true, false, false, false).await;

    for who in [
        login_sudo_secrets(&e, &op).await,
        login_sudo_secrets(&e, &viewer).await,
    ] {
        let other = json!({ "slug": "blog", "name": "Blog", "kind": "external" });
        assert_error(
            &create(&e, &who, other).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        assert_error(
            &patch(&e, &who, "shop", json!({ "name": "Mine" })).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        assert_error(
            &acct::delete(&e.app, &project("shop"), &who).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        assert_error(
            &add_env(&e, &who, "shop", "pre").await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        assert_error(
            &remove_env(&e, &who, "shop", "development").await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        // Reads are open to every role.
        let (status, _, list) = acct::get_as(&e.app, PROJECTS, &who).await;
        assert_eq!(status, StatusCode::OK, "{list}");
        assert_eq!(list.as_array().unwrap().len(), 1);
        let (status, _, detail) = acct::get_as(&e.app, &project("shop"), &who).await;
        assert_eq!(status, StatusCode::OK, "{detail}");
        assert_eq!(detail["name"], "Shop");
    }
    // A viewer with no step-up reads too.
    let plain = login(&e, &viewer).await;
    assert_eq!(
        acct::get_as(&e.app, PROJECTS, &plain).await.0,
        StatusCode::OK
    );
    // Without a secrets window even the owner's write is refused.
    let no_stepup = login(&e, &owner_acct).await;
    assert_error(
        &create(
            &e,
            &no_stepup,
            json!({ "slug": "blog", "name": "Blog", "kind": "external" }),
        )
        .await,
        StatusCode::FORBIDDEN,
        "secrets_required",
    );
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_projects").await, 1);
    assert_eq!(audits(&e, "vault.project_updated").await.len(), 0);
}

#[tokio::test]
async fn policy_change_needs_sudo() {
    let (e, owner, sudo) = ready_env().await;
    assert_eq!(create(&e, &sudo, shop()).await.0, StatusCode::CREATED);
    assert_eq!(
        add_env(&e, &sudo, "shop", "pre").await.0,
        StatusCode::CREATED
    );
    let secrets_only = login_secrets(&e, &owner).await;
    let policy =
        json!({ "operator_write_envs": ["development", "pre"], "cli_prod_requires_sudo": true });

    // Secrets alone: a policy change is refused, nothing changes.
    let r = patch(
        &e,
        &secrets_only,
        "shop",
        json!({ "name": "Shop 2", "policy": policy }),
    )
    .await;
    assert_error(&r, StatusCode::FORBIDDEN, "sudo_required");
    let (_, _, detail) = acct::get_as(&e.app, &project("shop"), &sudo).await;
    assert_eq!(detail["name"], "Shop");
    assert_eq!(
        detail["policy"]["operator_write_envs"],
        json!(["development"])
    );

    // A name change needs no sudo and is `project_updated`.
    let (status, _, body) = patch(&e, &secrets_only, "shop", json!({ "name": "Shop 2" })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["name"], "Shop 2");
    let rows = audits(&e, "vault.project_updated").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, json!({ "project": "shop", "fields": ["name"] }));

    // An unknown environment in the policy is refused.
    let bad =
        json!({ "policy": { "operator_write_envs": ["prod"], "cli_prod_requires_sudo": true } });
    assert_error(
        &patch(&e, &sudo, "shop", bad).await,
        StatusCode::BAD_REQUEST,
        "validation",
    );

    // With sudo: `policy_changed`, field names only, never the values.
    let (status, _, body) = patch(&e, &sudo, "shop", json!({ "policy": policy })).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["policy"], policy);
    let rows = audits(&e, "vault.policy_changed").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].1,
        json!({ "project": "shop", "fields": ["operator_write_envs"] })
    );
    assert!(!rows[0].1.to_string().contains("\"pre\""), "{}", rows[0].1);

    // The same policy again changes nothing and writes no audit row.
    let (status, _, _) = patch(&e, &sudo, "shop", json!({ "policy": policy })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(audits(&e, "vault.policy_changed").await.len(), 1);
    assert_eq!(audits(&e, "vault.project_updated").await.len(), 1);
}

#[tokio::test]
async fn cannot_remove_development() {
    let (e, _, who) = ready_env().await;
    assert_eq!(create(&e, &who, shop()).await.0, StatusCode::CREATED);
    let r = remove_env(&e, &who, "shop", "development").await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
    assert_eq!(
        count(&e, "SELECT COUNT(*) FROM vault_environments").await,
        1
    );
    assert_eq!(audits(&e, "vault.environment_removed").await.len(), 0);

    // Another environment comes and goes, each audited.
    let (status, _, body) = add_env(&e, &who, "shop", "pre").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["environments"], json!(["development", "pre"]));
    let dup = add_env(&e, &who, "shop", "pre").await;
    assert_error(&dup, StatusCode::CONFLICT, "conflict");
    assert_eq!(dup.2["message"], "`pre` already exists.");
    assert_eq!(
        audits(&e, "vault.environment_added").await[0].1,
        json!({ "project": "shop", "env": "pre", "revived": false })
    );
    // An environment in the policy leaves it when removed, so adding it
    // again never restores an Operator's write access.
    let policy =
        json!({ "operator_write_envs": ["development", "pre"], "cli_prod_requires_sudo": true });
    assert_eq!(
        patch(&e, &who, "shop", json!({ "policy": policy })).await.0,
        StatusCode::OK
    );
    let (status, _, _) = remove_env(&e, &who, "shop", "pre").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, _, detail) = acct::get_as(&e.app, &project("shop"), &who).await;
    assert_eq!(detail["environments"], json!(["development"]));
    assert_eq!(
        detail["policy"]["operator_write_envs"],
        json!(["development"])
    );
    assert_eq!(
        audits(&e, "vault.environment_removed").await[0].1,
        json!({ "project": "shop", "env": "pre", "policy_pruned": true })
    );
    assert_error(
        &remove_env(&e, &who, "shop", "pre").await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // A removed environment is unknown to the policy too.
    let bad =
        json!({ "policy": { "operator_write_envs": ["pre"], "cli_prod_requires_sudo": true } });
    let r = patch(&e, &who, "shop", bad).await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
    assert_eq!(
        r.2["message"],
        "`pre` isn't an environment of this project."
    );
    // A bad slug in the policy is never echoed back.
    let bad = json!({ "policy": { "operator_write_envs": ["<b>X</b>"], "cli_prod_requires_sudo": true } });
    let r = patch(&e, &who, "shop", bad).await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
    assert!(!r.2["message"].as_str().unwrap().contains("<b>"), "{}", r.2);
}

#[tokio::test]
async fn bad_slug_rejected() {
    let (e, _, who) = ready_env().await;
    let long = "a".repeat(64);
    for slug in ["Shop", "-x", long.as_str(), "", "shop\n", "a_b"] {
        let r = create(
            &e,
            &who,
            json!({ "slug": slug, "name": "Shop", "kind": "external" }),
        )
        .await;
        assert_error(&r, StatusCode::BAD_REQUEST, "validation");
    }
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_projects").await, 0);
    let ok = "a".repeat(63);
    let (status, _, body) = create(
        &e,
        &who,
        json!({ "slug": ok, "name": "Long", "kind": "external" }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    assert_eq!(create(&e, &who, shop()).await.0, StatusCode::CREATED);
    // `shared` names the layer every environment shares (spec §7.1).
    for slug in ["Prod", "-x", long.as_str(), "shared"] {
        let r = add_env(&e, &who, "shop", slug).await;
        assert_error(&r, StatusCode::BAD_REQUEST, "validation");
    }
    assert_eq!(
        count(&e, "SELECT COUNT(*) FROM vault_environments").await,
        2
    );
    assert_eq!(audits(&e, "vault.environment_added").await.len(), 0);
}

#[tokio::test]
async fn writes_refused_before_kit() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let owner = add(&e, "alice", true, false, false, false).await;
    let who = login_sudo_secrets(&e, &owner).await;
    assert_error(
        &create(&e, &who, shop()).await,
        StatusCode::CONFLICT,
        "recovery_kit_required",
    );
    for r in [
        patch(&e, &who, "shop", json!({ "name": "x" })).await,
        acct::delete(&e.app, &project("shop"), &who).await,
        add_env(&e, &who, "shop", "pre").await,
        remove_env(&e, &who, "shop", "pre").await,
    ] {
        assert_error(&r, StatusCode::CONFLICT, "recovery_kit_required");
    }
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_projects").await, 0);
    let (status, _, list) = acct::get_as(&e.app, PROJECTS, &who).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list, json!([]));

    // Not set up: the extractor answers first.
    let e = vault_env(VaultSetup::NotSetUp).await;
    let owner = add(&e, "alice", true, false, false, false).await;
    let who = login_sudo_secrets(&e, &owner).await;
    assert_error(
        &create(&e, &who, shop()).await,
        StatusCode::CONFLICT,
        "vault_not_set_up",
    );
}

#[tokio::test]
async fn write_and_audit_atomic() {
    let (e, _, who) = ready_env().await;
    common::block_audit(&e.st.db).await;
    let (status, _, body) = create(&e, &who, shop()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_projects").await, 0);
    assert_eq!(
        count(&e, "SELECT COUNT(*) FROM vault_environments").await,
        0
    );
    common::unblock_audit(&e.st.db).await;

    assert_eq!(create(&e, &who, shop()).await.0, StatusCode::CREATED);
    common::block_audit(&e.st.db).await;
    assert_eq!(
        add_env(&e, &who, "shop", "pre").await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        acct::delete(&e.app, &project("shop"), &who).await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        count(&e, "SELECT COUNT(*) FROM vault_environments").await,
        1
    );
    assert_eq!(
        count(
            &e,
            "SELECT COUNT(*) FROM vault_projects WHERE archived_at IS NULL"
        )
        .await,
        1
    );
}

#[tokio::test]
async fn archived_project_hidden_and_slug_reserved() {
    let (e, _, who) = ready_env().await;
    assert_eq!(create(&e, &who, shop()).await.0, StatusCode::CREATED);
    let (status, _, _) = acct::delete(&e.app, &project("shop"), &who).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let rows = audits(&e, "vault.project_archived").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1, json!({ "project": "shop" }));

    let (_, _, list) = acct::get_as(&e.app, PROJECTS, &who).await;
    assert_eq!(list, json!([]));
    for r in [
        acct::get_as(&e.app, &project("shop"), &who).await,
        patch(&e, &who, "shop", json!({ "name": "x" })).await,
        acct::delete(&e.app, &project("shop"), &who).await,
        add_env(&e, &who, "shop", "pre").await,
        remove_env(&e, &who, "shop", "pre").await,
    ] {
        assert_error(&r, StatusCode::NOT_FOUND, "not_found");
    }
    // The archived slug stays reserved: its keys and history keep it.
    let r = create(&e, &who, shop()).await;
    assert_error(&r, StatusCode::CONFLICT, "conflict");
    assert_eq!(r.2["message"], "`shop` already exists.");
    assert_error(
        &acct::get_as(&e.app, &project("nope"), &who).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
}

/// Inserts a value row for `key` in `env` (`tombstone` or not).
async fn put_value(e: &Env, id: &str, key: &str, env: &str, version: i64, tombstone: bool) {
    sqlx::query(
        "INSERT INTO vault_values (id, key_id, env_id, version, ciphertext, wrapped_dek, mk_id, \
         fp, tombstone, source, created_at, created_by) \
         VALUES (?, ?, ?, ?, x'00', x'00', 'mk', x'00', ?, 'ui', 0, 'user:x')",
    )
    .bind(id)
    .bind(key)
    .bind(env)
    .bind(version)
    .bind(tombstone)
    .execute(&e.st.db)
    .await
    .unwrap();
}

async fn put_key(e: &Env, id: &str, project_id: &str, name: &str, deleted: bool) {
    sqlx::query(
        "INSERT INTO vault_keys (id, project_id, name, kind, exposure, created_at, created_by, \
         deleted_at) VALUES (?, ?, ?, 'secret', 'server_only', 0, 'user:x', ?)",
    )
    .bind(id)
    .bind(project_id)
    .bind(name)
    .bind(deleted.then_some(1_i64))
    .execute(&e.st.db)
    .await
    .unwrap();
}

/// Live keys whose current value in `env_id` is not a tombstone.
async fn live_current(e: &Env, env_id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM vault_values v JOIN vault_keys k ON k.id = v.key_id \
         WHERE v.env_id = ? AND k.deleted_at IS NULL AND v.tombstone = 0 \
         AND v.version = (SELECT MAX(w.version) FROM vault_values w \
                          WHERE w.key_id = v.key_id AND w.env_id = v.env_id)",
    )
    .bind(env_id)
    .fetch_one(&e.st.db)
    .await
    .unwrap()
}

/// Removal is soft and allowed once no live key has a current value there;
/// history stays, and adding the slug again revives the same row with
/// nothing current in it.
#[tokio::test]
async fn remove_environment_keeps_history_and_revives() {
    let (e, _, who) = ready_env().await;
    assert_eq!(create(&e, &who, shop()).await.0, StatusCode::CREATED);
    assert_eq!(
        add_env(&e, &who, "shop", "pre").await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        add_env(&e, &who, "shop", "prod").await.0,
        StatusCode::CREATED
    );
    let pid: String = sqlx::query_scalar("SELECT id FROM vault_projects WHERE slug = 'shop'")
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    let pre = env_id(&e, "shop", "pre").await;
    let prod = env_id(&e, "shop", "prod").await;

    // A live key with a current value in `pre` blocks the removal.
    put_key(&e, "k1", &pid, "PAYMENT_KEY", false).await;
    put_value(&e, "v1", "k1", &pre, 1, false).await;
    // A deleted key's value never blocks.
    put_key(&e, "k2", &pid, "OLD_KEY", true).await;
    put_value(&e, "v2", "k2", &pre, 1, false).await;
    let r = remove_env(&e, &who, "shop", "pre").await;
    assert_error(&r, StatusCode::CONFLICT, "conflict");
    assert_eq!(r.2["message"], "Remove its values first.");

    // Once the override is removed (a tombstone), the environment can go.
    put_value(&e, "v3", "k1", &pre, 2, true).await;
    let (status, _, body) = remove_env(&e, &who, "shop", "pre").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_values").await, 3);
    let removed_at: Option<i64> =
        sqlx::query_scalar("SELECT removed_at FROM vault_environments WHERE id = ?")
            .bind(&pre)
            .fetch_one(&e.st.db)
            .await
            .unwrap();
    assert_eq!(removed_at, Some(e.now()));
    let (_, _, detail) = acct::get_as(&e.app, &project("shop"), &who).await;
    assert_eq!(detail["environments"], json!(["development", "prod"]));
    let (_, _, list) = acct::get_as(&e.app, PROJECTS, &who).await;
    assert_eq!(list[0]["environments"], json!(["development", "prod"]));

    // Adding it again revives the same row, last in order, with nothing current.
    let (status, _, body) = add_env(&e, &who, "shop", "pre").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["environments"], json!(["development", "prod", "pre"]));
    assert_eq!(env_id(&e, "shop", "pre").await, pre);
    assert_eq!(
        count(&e, "SELECT COUNT(*) FROM vault_environments").await,
        3
    );
    assert_eq!(live_current(&e, &pre).await, 0);
    let added = audits(&e, "vault.environment_added").await;
    assert_eq!(
        added.last().unwrap().1,
        json!({ "project": "shop", "env": "pre", "revived": true })
    );

    // A target in `prod` blocks its removal.
    sqlx::query(
        "INSERT INTO vault_targets (id, project_id, env_id, kind, name, delivery, created_at) \
         VALUES ('t1', ?, ?, 'machine', 'laptop', '{}', 0)",
    )
    .bind(&pid)
    .bind(&prod)
    .execute(&e.st.db)
    .await
    .unwrap();
    let r = remove_env(&e, &who, "shop", "prod").await;
    assert_error(&r, StatusCode::CONFLICT, "conflict");
    assert_eq!(r.2["message"], "Remove its targets first.");
    assert_eq!(audits(&e, "vault.environment_removed").await.len(), 1);
}

/// The extractor saw an owner; the role changes once the transaction starts
/// writing. The in-transaction re-check refuses and nothing is kept.
#[tokio::test]
async fn demoted_mid_request_is_refused() {
    let (e, _, who) = ready_env().await;
    let _b = add(&e, "bob", true, false, false, false).await;
    assert_eq!(create(&e, &who, shop()).await.0, StatusCode::CREATED);
    async fn run(e: &Env, sql: &'static str) {
        sqlx::query(sql).execute(&e.st.db).await.unwrap();
    }
    const UNDO: &str = "UPDATE users SET role = 'owner' WHERE username = 'alice'";

    run(
        &e,
        "CREATE TRIGGER demote_p BEFORE INSERT ON vault_projects \
         BEGIN UPDATE users SET role = 'operator' WHERE username = 'alice'; END",
    )
    .await;
    let r = create(
        &e,
        &who,
        json!({ "slug": "blog", "name": "Blog", "kind": "external" }),
    )
    .await;
    assert_error(&r, StatusCode::FORBIDDEN, "forbidden");
    run(&e, "DROP TRIGGER demote_p").await;
    run(&e, UNDO).await;

    run(
        &e,
        "CREATE TRIGGER demote_e BEFORE INSERT ON vault_environments \
         BEGIN UPDATE users SET role = 'operator' WHERE username = 'alice'; END",
    )
    .await;
    let r = add_env(&e, &who, "shop", "pre").await;
    assert_error(&r, StatusCode::FORBIDDEN, "forbidden");
    run(&e, "DROP TRIGGER demote_e").await;
    run(&e, UNDO).await;

    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_projects").await, 1);
    assert_eq!(
        count(&e, "SELECT COUNT(*) FROM vault_environments").await,
        1
    );
    assert_eq!(audits(&e, "vault.project_created").await.len(), 1);
    assert_eq!(audits(&e, "vault.environment_added").await.len(), 0);
}

#[tokio::test]
async fn writes_need_secrets_window() {
    let (e, owner, who) = ready_env().await;
    assert_eq!(create(&e, &who, shop()).await.0, StatusCode::CREATED);
    assert_eq!(
        add_env(&e, &who, "shop", "pre").await.0,
        StatusCode::CREATED
    );
    let sudo_only = acct::login_sudo(&e, &owner).await;
    for r in [
        create(
            &e,
            &sudo_only,
            json!({ "slug": "blog", "name": "Blog", "kind": "external" }),
        )
        .await,
        patch(&e, &sudo_only, "shop", json!({ "name": "x" })).await,
        acct::delete(&e.app, &project("shop"), &sudo_only).await,
        add_env(&e, &sudo_only, "shop", "prod").await,
        remove_env(&e, &sudo_only, "shop", "pre").await,
    ] {
        assert_error(&r, StatusCode::FORBIDDEN, "secrets_required");
    }
    // The window lapses after 5 minutes.
    e.clock.advance(301);
    assert_error(
        &patch(&e, &who, "shop", json!({ "name": "x" })).await,
        StatusCode::FORBIDDEN,
        "secrets_required",
    );
    let (_, _, detail) = acct::get_as(&e.app, &project("shop"), &who).await;
    assert_eq!(detail["name"], "Shop");
    assert_eq!(detail["environments"], json!(["development", "pre"]));
}

#[tokio::test]
async fn sealed_vault_refuses_writes() {
    let e = vault_env(VaultSetup::SealedNoKey).await;
    let owner = add(&e, "alice", true, false, false, false).await;
    let who = login_sudo_secrets(&e, &owner).await;
    assert_error(
        &create(&e, &who, shop()).await,
        StatusCode::LOCKED,
        "vault_sealed",
    );
    assert_error(
        &remove_env(&e, &who, "shop", "pre").await,
        StatusCode::LOCKED,
        "vault_sealed",
    );
    assert_eq!(count(&e, "SELECT COUNT(*) FROM vault_projects").await, 0);
    assert_eq!(acct::get_as(&e.app, PROJECTS, &who).await.0, StatusCode::OK);
}

#[tokio::test]
async fn patch_and_remove_are_atomic() {
    let (e, _, who) = ready_env().await;
    assert_eq!(create(&e, &who, shop()).await.0, StatusCode::CREATED);
    assert_eq!(
        add_env(&e, &who, "shop", "pre").await.0,
        StatusCode::CREATED
    );
    let policy =
        json!({ "operator_write_envs": ["development", "pre"], "cli_prod_requires_sudo": true });
    assert_eq!(
        patch(&e, &who, "shop", json!({ "policy": policy })).await.0,
        StatusCode::OK
    );
    common::block_audit(&e.st.db).await;
    let r = patch(
        &e,
        &who,
        "shop",
        json!({ "name": "Shop 2", "policy": { "operator_write_envs": ["development"], "cli_prod_requires_sudo": false } }),
    )
    .await;
    assert_eq!(r.0, StatusCode::INTERNAL_SERVER_ERROR, "{}", r.2);
    assert_eq!(
        remove_env(&e, &who, "shop", "pre").await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    common::unblock_audit(&e.st.db).await;
    let (_, _, detail) = acct::get_as(&e.app, &project("shop"), &who).await;
    assert_eq!(detail["name"], "Shop");
    assert_eq!(detail["policy"], policy);
    assert_eq!(detail["environments"], json!(["development", "pre"]));
    assert_eq!(
        count(
            &e,
            "SELECT COUNT(*) FROM vault_environments WHERE removed_at IS NULL"
        )
        .await,
        2
    );
}
