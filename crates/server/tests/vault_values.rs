// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Vault values (spec §5.1, §7.1–§7.4, §13, §15): versioned set, override
//! tombstones, the version list, restore, and the audited reveal with its
//! rate limit. A value never appears in any answer but the reveal.

mod common;
mod vault_support;

use std::sync::Arc;

use aio_ops_auth::Role;
use aio_ops_db::sqlx;
use aio_ops_hub::Hub;
use aio_ops_observe_api::Severity;
use aio_ops_secrets::LocalSealedStore;
use axum::http::{Method, StatusCode, header};
use common::Reply;
use common::acct::{self, Acct, Env, Login, add, add_with_role};
use serde_json::{Value, json};
use vault_support::{
    CaptureSink, VaultSetup, hex, login_secrets, login_sudo_secrets, random_key, vault_env,
};

const PROJECT: &str = "/api/vault/projects/shop";
/// A write-only secret.
const PAY: &str = "PAYMENT_KEY";
/// A revealable secret.
const TOKEN: &str = "API_TOKEN";
/// A plain setting.
const SITE: &str = "SITE_URL";

/// A secret-looking value, built at run time.
fn secret() -> String {
    format!("sk_{}", hex(&random_key()))
}

fn value_uri(key: &str, env: &str) -> String {
    format!("{PROJECT}/keys/{key}/values/{env}")
}

/// A ready Vault with project `shop` (`development` and `prod`), keys
/// [`PAY`], [`TOKEN`] (revealable) and [`SITE`] (plain), the owner and the
/// owner's sudo + secrets session.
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
        &format!("{PROJECT}/environments"),
        &who,
        json!({ "slug": "prod" }),
    )
    .await;
    assert_eq!(r.0, StatusCode::CREATED, "{}", r.2);
    for (name, kind, revealable) in [
        (PAY, "secret", false),
        (TOKEN, "secret", true),
        (SITE, "plain", false),
    ] {
        let r = acct::post(
            &e.app,
            &format!("{PROJECT}/keys"),
            &who,
            json!({ "name": name, "kind": kind, "exposure": "server_only", "revealable": revealable }),
        )
        .await;
        assert_eq!(r.0, StatusCode::CREATED, "{}", r.2);
    }
    (e, owner, who)
}

async fn put(e: &Env, who: &Login, key: &str, env: &str, value: &str) -> Reply {
    acct::call(
        &e.app,
        Method::PUT,
        &value_uri(key, env),
        who,
        Some(json!({ "value": value })),
    )
    .await
}

async fn del(e: &Env, who: &Login, key: &str, env: &str) -> Reply {
    acct::delete(&e.app, &value_uri(key, env), who).await
}

async fn versions(e: &Env, who: &Login, key: &str, env: &str) -> Reply {
    acct::get_as(
        &e.app,
        &format!("{PROJECT}/keys/{key}/versions?env={env}"),
        who,
    )
    .await
}

async fn restore(e: &Env, who: &Login, key: &str, env: &str, n: u32) -> Reply {
    acct::post(
        &e.app,
        &format!("{PROJECT}/keys/{key}/versions/{n}/restore?env={env}"),
        who,
        json!({}),
    )
    .await
}

async fn reveal(e: &Env, who: &Login, key: &str, env: &str, version: Option<u32>) -> Reply {
    let v = version.map_or_else(String::new, |n| format!("&version={n}"));
    acct::post(
        &e.app,
        &format!("{PROJECT}/keys/{key}/reveal?env={env}{v}"),
        who,
        json!({}),
    )
    .await
}

fn assert_ok(reply: &Reply, status: StatusCode) {
    assert_eq!(reply.0, status, "{}", reply.2);
}

fn assert_error(reply: &Reply, status: StatusCode, code: &str) {
    assert_eq!(reply.0, status, "{}", reply.2);
    assert_eq!(reply.2["error"], code, "{}", reply.2);
}

/// `(target, summary, result)` of every audit row with `action`, oldest first.
async fn audits(e: &Env, action: &str) -> Vec<(Option<String>, Value, String)> {
    let rows: Vec<(Option<String>, String, String)> = sqlx::query_as(
        "SELECT target, summary, result FROM audit_log WHERE action = ? ORDER BY seq",
    )
    .bind(action)
    .fetch_all(&e.st.db)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(t, s, r)| (t, serde_json::from_str(&s).unwrap(), r))
        .collect()
}

async fn value_rows(e: &Env) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM vault_values")
        .fetch_one(&e.st.db)
        .await
        .unwrap()
}

/// `(id, ciphertext, wrapped_dek)` of `key`'s version `version` in `env`
/// (`None` = shared).
async fn row_of(e: &Env, key: &str, env: Option<&str>, version: u32) -> (String, Vec<u8>, Vec<u8>) {
    sqlx::query_as(
        "SELECT v.id, v.ciphertext, v.wrapped_dek FROM vault_values v \
         JOIN vault_keys k ON k.id = v.key_id \
         LEFT JOIN vault_environments x ON x.id = v.env_id \
         WHERE k.name = ? AND k.deleted_at IS NULL AND x.slug IS ? AND v.version = ?",
    )
    .bind(key)
    .bind(env)
    .bind(i64::from(version))
    .fetch_one(&e.st.db)
    .await
    .unwrap()
}

/// A user with `role` and a session with a secrets window (`secrets`) or none.
async fn member(e: &Env, name: &str, role: Role, secrets: bool) -> Login {
    let a = add_with_role(e, name, role, true, false, false, false).await;
    if secrets {
        login_secrets(e, &a).await
    } else {
        acct::login(e, &a).await
    }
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

#[tokio::test]
async fn role_stepup_matrix_values() {
    let (e, owner, owner_s) = shop_env().await;
    // History to restore: version 1 in each environment.
    for env in ["development", "prod"] {
        assert_ok(
            &put(&e, &owner_s, TOKEN, env, &secret()).await,
            StatusCode::OK,
        );
    }
    let owner_plain = acct::login(&e, &owner).await;
    let viewer = member(&e, "vera", Role::Viewer, false).await;
    let viewer_s = member(&e, "vic", Role::Viewer, true).await;
    let operator = member(&e, "otto", Role::Operator, false).await;
    let operator_s = member(&e, "olga", Role::Operator, true).await;

    // Without a secrets window, every write asks for one, whoever asks.
    for who in [&owner_plain, &viewer, &operator] {
        for env in ["development", "prod"] {
            let s = secret();
            assert_error(
                &put(&e, who, TOKEN, env, &s).await,
                StatusCode::FORBIDDEN,
                "secrets_required",
            );
            assert_error(
                &del(&e, who, TOKEN, env).await,
                StatusCode::FORBIDDEN,
                "secrets_required",
            );
            assert_error(
                &restore(&e, who, TOKEN, env, 1).await,
                StatusCode::FORBIDDEN,
                "secrets_required",
            );
        }
    }
    // Reveal of a revealable secret: a Viewer is refused outright; the rest
    // are asked for the step-up.
    for env in ["development", "prod"] {
        assert_error(
            &reveal(&e, &viewer, TOKEN, env, None).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        for who in [&owner_plain, &operator] {
            assert_error(
                &reveal(&e, who, TOKEN, env, None).await,
                StatusCode::FORBIDDEN,
                "secrets_required",
            );
        }
    }

    // With the step-up: a Viewer still never writes or reveals.
    for env in ["development", "prod", "shared"] {
        let s = secret();
        assert_error(
            &put(&e, &viewer_s, TOKEN, env, &s).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        assert_error(
            &del(&e, &viewer_s, TOKEN, env).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        assert_error(
            &restore(&e, &viewer_s, TOKEN, env, 1).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
        assert_error(
            &reveal(&e, &viewer_s, TOKEN, env, None).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    // An Operator writes and reveals only in `operator_write_envs`
    // (`development` by default).
    let r = put(&e, &operator_s, TOKEN, "prod", &secret()).await;
    assert_error(&r, StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(r.2["message"], "You can't change values in `prod`.");
    assert_error(
        &del(&e, &operator_s, TOKEN, "prod").await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    assert_error(
        &restore(&e, &operator_s, TOKEN, "prod", 1).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    let r = reveal(&e, &operator_s, TOKEN, "prod", None).await;
    assert_error(&r, StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(r.2["message"], "You can't reveal values in `prod`.");
    let s = secret();
    let r = put(&e, &operator_s, TOKEN, "development", &s).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["version"], 2);
    let r = reveal(&e, &operator_s, TOKEN, "development", None).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["value"], s.as_str());
    assert_ok(
        &restore(&e, &operator_s, TOKEN, "development", 1).await,
        StatusCode::OK,
    );
    assert_ok(
        &del(&e, &operator_s, TOKEN, "development").await,
        StatusCode::NO_CONTENT,
    );

    // The owner does all of it everywhere.
    for env in ["development", "prod", "shared"] {
        assert_ok(
            &put(&e, &owner_s, TOKEN, env, &secret()).await,
            StatusCode::OK,
        );
        assert_ok(
            &reveal(&e, &owner_s, TOKEN, env, None).await,
            StatusCode::OK,
        );
        assert_ok(&restore(&e, &owner_s, TOKEN, env, 1).await, StatusCode::OK);
        assert_ok(&del(&e, &owner_s, TOKEN, env).await, StatusCode::NO_CONTENT);
    }

    // A policy change stops the next write: without `development` in
    // `operator_write_envs`, the operator's session is refused there.
    let r = acct::call(
        &e.app,
        Method::PATCH,
        PROJECT,
        &owner_s,
        Some(json!({ "policy": { "operator_write_envs": [], "cli_prod_requires_sudo": true } })),
    )
    .await;
    assert_ok(&r, StatusCode::OK);
    assert_error(
        &put(&e, &operator_s, TOKEN, "development", &secret()).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
}

/// An Operator demoted to Viewer while their session lives (by SQL, as a
/// role change in another request would) is refused on the next write, and
/// no value row is added. The role is read again on every request (the
/// extractor) and once more inside the write's transaction (`fresh_role`);
/// a request cannot be paused between the two here, so the in-transaction
/// re-read on its own is covered by the `values` unit test
/// `fresh_role_sees_a_demotion_the_extractor_missed`.
#[tokio::test]
async fn demoted_operator_session_cannot_write() {
    let (e, _owner, _who) = shop_env().await;
    let op = member(&e, "olga", Role::Operator, true).await;
    assert_ok(
        &put(&e, &op, TOKEN, "development", &secret()).await,
        StatusCode::OK,
    );
    let rows = value_rows(&e).await;
    sqlx::query("UPDATE users SET role = 'viewer' WHERE username = 'olga'")
        .execute(&e.st.db)
        .await
        .unwrap();

    let r = put(&e, &op, TOKEN, "development", &secret()).await;
    assert_error(&r, StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(value_rows(&e).await, rows);
    assert_eq!(audits(&e, "vault.value_set").await.len(), 1);
    // The session itself is still valid: a read every role may make works.
    assert_ok(
        &versions(&e, &op, TOKEN, "development").await,
        StatusCode::OK,
    );
}

#[tokio::test]
async fn not_revealable_even_for_owner() {
    let (e, _owner, who) = shop_env().await;
    let s = secret();
    assert_ok(&put(&e, &who, PAY, "development", &s).await, StatusCode::OK);
    let r = reveal(&e, &who, PAY, "development", None).await;
    assert_error(&r, StatusCode::FORBIDDEN, "not_revealable");
    assert!(!r.2.to_string().contains(&s));
    let denied = audits(&e, "vault.reveal_denied").await;
    assert_eq!(denied.len(), 1, "{denied:?}");
    assert_eq!(denied[0].2, "denied");
    assert_eq!(
        denied[0].1,
        json!({ "project": "shop", "key": PAY, "env": "development", "version": 1 })
    );
    assert!(audits(&e, "vault.revealed").await.is_empty());
}

#[tokio::test]
async fn reveal_returns_value_audits_and_rate_limits() {
    let (mut e, _owner, who) = shop_env().await;
    let sink = capture_events(&mut e);
    let s = secret();
    assert_ok(&put(&e, &who, TOKEN, "prod", &s).await, StatusCode::OK);

    let r = reveal(&e, &who, TOKEN, "prod", None).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2, json!({ "value": s, "expires_in_s": 30 }));
    assert_eq!(r.1[header::CACHE_CONTROL], "no-store");
    // An explicit version works too.
    let r = reveal(&e, &who, TOKEN, "prod", Some(1)).await;
    assert_eq!(r.2["value"], s.as_str());

    let revealed = audits(&e, "vault.revealed").await;
    assert_eq!(revealed.len(), 2);
    assert_eq!(
        revealed[0].1,
        json!({ "project": "shop", "key": TOKEN, "env": "prod", "version": 1 })
    );
    assert_eq!(revealed[0].2, "ok");
    let all: Vec<String> = sqlx::query_scalar("SELECT summary FROM audit_log")
        .fetch_all(&e.st.db)
        .await
        .unwrap();
    assert!(
        all.iter().all(|x| !x.contains(&s)),
        "a value reached the audit log"
    );

    let events: Vec<_> = sink
        .events()
        .into_iter()
        .filter(|x| x.kind == "secret.revealed")
        .collect();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].subject, "shop");
    assert_eq!(events[0].severity, Severity::Info);
    assert!(!events[0].data.to_string().contains(&s));
    assert_eq!(events[0].data["key"], TOKEN);

    // The alert setting off: still audited, no event.
    sqlx::query("UPDATE settings SET value = 'false' WHERE key = 'vault.reveal_alert'")
        .execute(&e.st.db)
        .await
        .unwrap();
    assert_ok(&reveal(&e, &who, TOKEN, "prod", None).await, StatusCode::OK);
    assert_eq!(
        sink.events()
            .iter()
            .filter(|x| x.kind == "secret.revealed")
            .count(),
        2
    );
    assert_eq!(audits(&e, "vault.revealed").await.len(), 3);

    // 10 a minute per user: 3 used, 7 more pass, the 11th is refused.
    for _ in 0..7 {
        assert_ok(&reveal(&e, &who, TOKEN, "prod", None).await, StatusCode::OK);
    }
    let r = reveal(&e, &who, TOKEN, "prod", None).await;
    assert_error(&r, StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    assert!(r.1.contains_key(header::RETRY_AFTER));
    assert_eq!(audits(&e, "vault.revealed").await.len(), 10);
    // Another user has their own budget.
    let owner2 = add(&e, "bob", true, false, false, false).await;
    let who2 = login_secrets(&e, &owner2).await;
    assert_ok(
        &reveal(&e, &who2, TOKEN, "prod", None).await,
        StatusCode::OK,
    );
    // A minute later the first user's budget is back.
    e.clock.advance(60);
    assert_ok(&reveal(&e, &who, TOKEN, "prod", None).await, StatusCode::OK);

    // Not there: 404 (no version 9, no value in development).
    assert_error(
        &reveal(&e, &who, TOKEN, "prod", Some(9)).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    assert_error(
        &reveal(&e, &who, TOKEN, "development", None).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
}

#[tokio::test]
async fn restore_creates_new_version_history_unchanged() {
    let (e, _owner, who) = shop_env().await;
    let first = secret();
    let second = secret();
    assert_ok(&put(&e, &who, TOKEN, "prod", &first).await, StatusCode::OK);
    let r = put(&e, &who, TOKEN, "prod", &second).await;
    assert_eq!(r.2["version"], 2);
    let before = (
        row_of(&e, TOKEN, Some("prod"), 1).await,
        row_of(&e, TOKEN, Some("prod"), 2).await,
    );

    let r = restore(&e, &who, TOKEN, "prod", 1).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["version"], 3);

    // History is never rewritten.
    assert_eq!(row_of(&e, TOKEN, Some("prod"), 1).await, before.0);
    assert_eq!(row_of(&e, TOKEN, Some("prod"), 2).await, before.1);
    let r = versions(&e, &who, TOKEN, "prod").await;
    assert_ok(&r, StatusCode::OK);
    let list = r.2.as_array().unwrap();
    assert_eq!(
        list.iter()
            .map(|v| v["version"].clone())
            .collect::<Vec<_>>(),
        [json!(3), json!(2), json!(1)]
    );
    assert_eq!(list[0]["source"], "restore");
    assert_eq!(list[0]["restored_from_version"], 1);
    assert_eq!(list[0]["created_by"], "alice");
    assert_eq!(list[1]["source"], "ui");
    assert_eq!(list[1]["restored_from_version"], Value::Null);
    // Version 3 holds version 1's value under its own envelope.
    assert_eq!(
        reveal(&e, &who, TOKEN, "prod", None).await.2["value"],
        first.as_str()
    );
    assert_ne!(row_of(&e, TOKEN, Some("prod"), 3).await.1, before.0.1);

    let restored = audits(&e, "vault.value_restored").await;
    assert_eq!(
        restored[0].1,
        json!({ "project": "shop", "key": TOKEN, "env": "prod", "version": 3, "from_version": 1 })
    );

    // A tombstone version cannot be restored; a missing one is 404.
    assert_ok(&del(&e, &who, TOKEN, "prod").await, StatusCode::NO_CONTENT);
    assert_error(
        &restore(&e, &who, TOKEN, "prod", 4).await,
        StatusCode::BAD_REQUEST,
        "validation",
    );
    assert_error(
        &restore(&e, &who, TOKEN, "prod", 9).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // The shared layer has its own history.
    assert_error(
        &restore(&e, &who, TOKEN, "shared", 1).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
}

#[tokio::test]
async fn tombstone_hides_shared_for_env() {
    let (e, _owner, who) = shop_env().await;
    let url = "https://ops.example.com/shop";
    assert_ok(&put(&e, &who, SITE, "shared", url).await, StatusCode::OK);
    let site = |b: &Value| {
        b.as_array()
            .unwrap()
            .iter()
            .find(|k| k["name"] == SITE)
            .cloned()
            .unwrap()
    };
    let r = acct::get_as(&e.app, &format!("{PROJECT}/keys?env=prod"), &who).await;
    assert_eq!(site(&r.2)["value"], url);

    // No override yet in prod: the tombstone still hides the shared value.
    let r = del(&e, &who, SITE, "prod").await;
    assert_ok(&r, StatusCode::NO_CONTENT);
    let r = acct::get_as(&e.app, &format!("{PROJECT}/keys?env=prod"), &who).await;
    let k = site(&r.2);
    assert_eq!(k["value"], Value::Null, "{k}");
    let prod = k["layers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["env"] == "prod")
        .cloned()
        .unwrap();
    assert_eq!(prod["tombstone"], true);
    // Development still gets the shared value.
    let r = acct::get_as(&e.app, &format!("{PROJECT}/keys?env=development"), &who).await;
    assert_eq!(site(&r.2)["value"], url);
    // A second removal writes nothing.
    assert_ok(&del(&e, &who, SITE, "prod").await, StatusCode::NO_CONTENT);
    let v = versions(&e, &who, SITE, "prod").await;
    assert_eq!(v.2.as_array().unwrap().len(), 1);
    assert_eq!(v.2[0]["tombstone"], true);
    let removed = audits(&e, "vault.value_removed").await;
    assert_eq!(removed.len(), 1);
    assert_eq!(
        removed[0].1,
        json!({ "project": "shop", "key": SITE, "env": "prod", "version": 1 })
    );
    // A tombstone cannot be revealed.
    assert_error(
        &reveal(&e, &who, SITE, "prod", None).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // An unknown environment is 404.
    assert_error(
        &del(&e, &who, SITE, "staging").await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
}

#[tokio::test]
async fn placeholder_and_empty_flags_set() {
    let (e, _owner, who) = shop_env().await;
    let real = secret();
    for v in ["", "changeme", real.as_str()] {
        assert_ok(&put(&e, &who, PAY, "development", v).await, StatusCode::OK);
    }
    let r = versions(&e, &who, PAY, "development").await;
    let flags: Vec<(Value, Value, Value)> =
        r.2.as_array()
            .unwrap()
            .iter()
            .map(|v| {
                (
                    v["version"].clone(),
                    v["is_empty"].clone(),
                    v["is_placeholder"].clone(),
                )
            })
            .collect();
    assert_eq!(
        flags,
        [
            (json!(3), json!(false), json!(false)),
            (json!(2), json!(false), json!(true)),
            (json!(1), json!(true), json!(true)),
        ]
    );
}

#[tokio::test]
async fn moved_ciphertext_fails_closed() {
    let (e, _owner, who) = shop_env().await;
    let a = secret();
    let b = secret();
    assert_ok(
        &put(&e, &who, TOKEN, "development", &a).await,
        StatusCode::OK,
    );
    assert_ok(&put(&e, &who, TOKEN, "prod", &b).await, StatusCode::OK);
    let (_, ct, dek) = row_of(&e, TOKEN, Some("development"), 1).await;
    let (b_id, _, _) = row_of(&e, TOKEN, Some("prod"), 1).await;
    sqlx::query("UPDATE vault_values SET ciphertext = ?, wrapped_dek = ? WHERE id = ?")
        .bind(&ct)
        .bind(&dek)
        .bind(&b_id)
        .execute(&e.st.db)
        .await
        .unwrap();
    let r = reveal(&e, &who, TOKEN, "prod", None).await;
    assert_error(&r, StatusCode::INTERNAL_SERVER_ERROR, "internal");
    let body = r.2.to_string();
    assert!(!body.contains(&a) && !body.contains(&b), "{body}");
    assert!(audits(&e, "vault.revealed").await.is_empty());
    // A restore of the moved version fails closed too and writes nothing.
    let before = value_rows(&e).await;
    let r = restore(&e, &who, TOKEN, "prod", 1).await;
    assert_error(&r, StatusCode::INTERNAL_SERVER_ERROR, "internal");
    assert_eq!(value_rows(&e).await, before);
    // The untouched row still opens.
    let r = reveal(&e, &who, TOKEN, "development", None).await;
    assert_eq!(r.2["value"], a.as_str());
}

#[tokio::test]
async fn value_absent_from_list_and_versions_responses() {
    let (e, _owner, who) = shop_env().await;
    let s = secret();
    let r = put(&e, &who, TOKEN, "prod", &s).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(
        r.2,
        json!({ "version": 1, "message": format!("`{TOKEN}` saved.") })
    );
    let pay = secret();
    assert_ok(&put(&e, &who, PAY, "shared", &pay).await, StatusCode::OK);
    for uri in [
        format!("{PROJECT}/keys"),
        format!("{PROJECT}/keys?env=prod"),
        format!("{PROJECT}/keys/{TOKEN}/versions?env=prod"),
        format!("{PROJECT}/keys/{PAY}/versions?env=shared"),
    ] {
        let r = acct::get_as(&e.app, &uri, &who).await;
        assert_ok(&r, StatusCode::OK);
        let body = r.2.to_string();
        assert!(!body.contains(&s) && !body.contains(&pay), "{uri}: {body}");
    }
    // Every role reads the version list.
    let viewer = member(&e, "vera", Role::Viewer, false).await;
    let r = versions(&e, &viewer, TOKEN, "prod").await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2.as_array().unwrap().len(), 1);
    // Unknown environment, or none given.
    assert_error(
        &versions(&e, &who, TOKEN, "staging").await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    let r = acct::get_as(&e.app, &format!("{PROJECT}/keys/{TOKEN}/versions"), &who).await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
}

#[tokio::test]
async fn set_and_audit_atomic() {
    let (e, _owner, who) = shop_env().await;
    let before = value_rows(&e).await;
    common::block_audit(&e.st.db).await;
    let r = put(&e, &who, PAY, "prod", &secret()).await;
    assert_error(&r, StatusCode::INTERNAL_SERVER_ERROR, "internal");
    assert_eq!(
        value_rows(&e).await,
        before,
        "a value was saved without its audit row"
    );
    common::unblock_audit(&e.st.db).await;

    let r = put(&e, &who, PAY, "prod", &secret()).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["version"], 1);
    let set = audits(&e, "vault.value_set").await;
    assert_eq!(set.len(), 1);
    assert_eq!(
        set[0].1,
        json!({ "project": "shop", "key": PAY, "env": "prod", "version": 1 })
    );
    assert_eq!(
        audits(&e, "vault.value_set").await[0]
            .0
            .as_deref()
            .map(str::len),
        Some(26),
        "the target is the value row's ULID"
    );
    // Shared is spelt `shared` in the summary.
    assert_ok(
        &put(&e, &who, PAY, "shared", &secret()).await,
        StatusCode::OK,
    );
    assert_eq!(audits(&e, "vault.value_set").await[1].1["env"], "shared");
}

#[tokio::test]
async fn restore_revived_env_history() {
    let (e, _owner, who) = shop_env().await;
    let s = secret();
    assert_ok(&put(&e, &who, TOKEN, "prod", &s).await, StatusCode::OK);
    assert_ok(&del(&e, &who, TOKEN, "prod").await, StatusCode::NO_CONTENT);
    let r = acct::delete(&e.app, &format!("{PROJECT}/environments/prod"), &who).await;
    assert_ok(&r, StatusCode::NO_CONTENT);
    // A removed environment takes no writes.
    assert_error(
        &put(&e, &who, TOKEN, "prod", &secret()).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    assert_error(
        &restore(&e, &who, TOKEN, "prod", 1).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    // Revived: its history is back and version 1 can be restored (C21).
    let r = acct::post(
        &e.app,
        &format!("{PROJECT}/environments"),
        &who,
        json!({ "slug": "prod" }),
    )
    .await;
    assert_ok(&r, StatusCode::CREATED);
    let v = versions(&e, &who, TOKEN, "prod").await;
    assert_eq!(v.2.as_array().unwrap().len(), 2, "{}", v.2);
    let r = restore(&e, &who, TOKEN, "prod", 1).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["version"], 3);
    assert_eq!(
        reveal(&e, &who, TOKEN, "prod", None).await.2["value"],
        s.as_str()
    );
    assert_eq!(audits(&e, "vault.value_restored").await.len(), 1);
}

#[tokio::test]
async fn reveal_plain_needs_no_stepup() {
    let (e, owner, who) = shop_env().await;
    let url = "https://ops.example.com/plain";
    assert_ok(&put(&e, &who, SITE, "prod", url).await, StatusCode::OK);
    let owner_plain = acct::login(&e, &owner).await;
    let operator = member(&e, "otto", Role::Operator, false).await;
    let viewer = member(&e, "vera", Role::Viewer, true).await;
    for w in [&owner_plain, &operator] {
        let r = reveal(&e, w, SITE, "prod", None).await;
        assert_ok(&r, StatusCode::OK);
        assert_eq!(r.2["value"], url);
    }
    assert_error(
        &reveal(&e, &viewer, SITE, "prod", None).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    // A plain reveal is audited, but raises no secret alert.
    assert_eq!(audits(&e, "vault.revealed").await.len(), 2);
}

/// C40: a plain key reveals only its current version (an earlier one may
/// date from while it was a secret), and only an Owner restores one.
#[tokio::test]
async fn plain_key_history_is_owner_only() {
    let (e, _owner, who) = shop_env().await;
    let (v1, v2) = (secret(), secret());
    assert_ok(
        &put(&e, &who, SITE, "development", &v1).await,
        StatusCode::OK,
    );
    assert_ok(
        &put(&e, &who, SITE, "development", &v2).await,
        StatusCode::OK,
    );
    let operator = member(&e, "otto", Role::Operator, true).await;
    for w in [&who, &operator] {
        let r = reveal(&e, w, SITE, "development", Some(1)).await;
        assert_error(&r, StatusCode::BAD_REQUEST, "validation");
        assert!(!r.2.to_string().contains(&v1));
        // The current version, named or not, still reveals.
        for version in [Some(2), None] {
            let r = reveal(&e, w, SITE, "development", version).await;
            assert_ok(&r, StatusCode::OK);
            assert_eq!(r.2["value"], v2.as_str());
        }
    }
    // Restore: an Operator may write `development`, but not bring back a
    // plain key's history.
    assert_error(
        &restore(&e, &operator, SITE, "development", 1).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    let r = restore(&e, &who, SITE, "development", 1).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["version"], 3);
    // A revealable secret's history still reveals with the step-up.
    assert_ok(&put(&e, &who, TOKEN, "shared", &v1).await, StatusCode::OK);
    assert_ok(&put(&e, &who, TOKEN, "shared", &v2).await, StatusCode::OK);
    let r = reveal(&e, &who, TOKEN, "shared", Some(1)).await;
    assert_ok(&r, StatusCode::OK);
    assert_eq!(r.2["value"], v1.as_str());
}

#[tokio::test]
async fn operator_shared_layer_forbidden() {
    let (e, _owner, who) = shop_env().await;
    assert_ok(
        &put(&e, &who, TOKEN, "shared", &secret()).await,
        StatusCode::OK,
    );
    let op = member(&e, "olga", Role::Operator, true).await;
    let r = put(&e, &op, TOKEN, "shared", &secret()).await;
    assert_error(&r, StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(r.2["message"], "Only an owner can change shared values.");
    assert_error(
        &del(&e, &op, TOKEN, "shared").await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    assert_error(
        &restore(&e, &op, TOKEN, "shared", 1).await,
        StatusCode::FORBIDDEN,
        "forbidden",
    );
    let r = reveal(&e, &op, TOKEN, "shared", None).await;
    assert_error(&r, StatusCode::FORBIDDEN, "forbidden");
    assert_eq!(r.2["message"], "Only an owner can reveal shared values.");
    // Even with `development` writable, the shared value is not revealed
    // through it: `env` names the layer.
    assert_error(
        &reveal(&e, &op, TOKEN, "development", None).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
}

#[tokio::test]
async fn value_too_large_413() {
    let (e, _owner, who) = shop_env().await;
    // A plain key: a 64 KiB secret would go into the shared redaction
    // matcher of this test binary and slow every other test down.
    let big = "a".repeat(64 * 1024 + 1);
    let r = put(&e, &who, SITE, "prod", &big).await;
    assert_error(&r, StatusCode::PAYLOAD_TOO_LARGE, "validation");
    assert!(audits(&e, "vault.value_set").await.is_empty());
    let r = put(&e, &who, SITE, "prod", &"a".repeat(64 * 1024)).await;
    assert_ok(&r, StatusCode::OK);
    let r = put(&e, &who, PAY, "prod", &big).await;
    assert_error(&r, StatusCode::PAYLOAD_TOO_LARGE, "validation");
    // Unknown fields are refused.
    let r = acct::call(
        &e.app,
        Method::PUT,
        &value_uri(PAY, "prod"),
        &who,
        Some(json!({ "value": "x", "extra": 1 })),
    )
    .await;
    assert_error(&r, StatusCode::BAD_REQUEST, "validation");
}

#[tokio::test]
async fn value_changes_are_announced() {
    use aio_ops_secrets::{SecretStore, VaultEvent};
    let (e, _owner, who) = shop_env().await;
    let mut rx = e.st.vault.store.subscribe();
    let changed = |env: Option<&str>| VaultEvent::ValueChanged {
        project: "shop".to_owned(),
        key: TOKEN.to_owned(),
        env: env.map(str::to_owned),
    };
    assert_ok(
        &put(&e, &who, TOKEN, "prod", &secret()).await,
        StatusCode::OK,
    );
    assert_eq!(rx.try_recv().unwrap(), changed(Some("prod")));
    assert_ok(
        &put(&e, &who, TOKEN, "shared", &secret()).await,
        StatusCode::OK,
    );
    assert_eq!(rx.try_recv().unwrap(), changed(None));
    assert_ok(&restore(&e, &who, TOKEN, "prod", 1).await, StatusCode::OK);
    assert_eq!(rx.try_recv().unwrap(), changed(Some("prod")));
    assert_ok(&del(&e, &who, TOKEN, "prod").await, StatusCode::NO_CONTENT);
    assert_eq!(rx.try_recv().unwrap(), changed(Some("prod")));
    // A removal that writes nothing, a refused write and a reveal announce
    // nothing.
    assert_ok(&del(&e, &who, TOKEN, "prod").await, StatusCode::NO_CONTENT);
    let big = "a".repeat(64 * 1024 + 1);
    assert_error(
        &put(&e, &who, SITE, "prod", &big).await,
        StatusCode::PAYLOAD_TOO_LARGE,
        "validation",
    );
    assert_ok(
        &reveal(&e, &who, TOKEN, "shared", None).await,
        StatusCode::OK,
    );
    assert!(rx.try_recv().is_err());
}

#[tokio::test]
async fn reveal_secret_needs_a_live_secrets_window() {
    let (e, owner, who) = shop_env().await;
    assert_ok(
        &put(&e, &who, TOKEN, "prod", &secret()).await,
        StatusCode::OK,
    );
    let url = "https://ops.example.com/window";
    assert_ok(&put(&e, &who, SITE, "prod", url).await, StatusCode::OK);
    // Sudo alone is not the secrets step-up.
    let sudo_only = acct::login_sudo(&e, &owner).await;
    assert_error(
        &reveal(&e, &sudo_only, TOKEN, "prod", None).await,
        StatusCode::FORBIDDEN,
        "secrets_required",
    );
    assert_eq!(
        reveal(&e, &sudo_only, SITE, "prod", None).await.2["value"],
        url
    );
    // A lapsed window (5 minutes) is refused too; plain values still show.
    assert_ok(&reveal(&e, &who, TOKEN, "prod", None).await, StatusCode::OK);
    e.clock.advance(301);
    assert_error(
        &reveal(&e, &who, TOKEN, "prod", None).await,
        StatusCode::FORBIDDEN,
        "secrets_required",
    );
    assert_eq!(reveal(&e, &who, SITE, "prod", None).await.2["value"], url);
    assert_eq!(audits(&e, "vault.revealed").await.len(), 3);
}
