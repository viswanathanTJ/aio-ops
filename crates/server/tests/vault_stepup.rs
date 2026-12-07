// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The passkey secrets step-up (`/api/auth/secrets/start|finish`) and the real
//! `RequireSecrets` / `RequireSecretsIfVault` extractors. The `/t/*` test
//! routes exist only here; production mounts none.

mod common;
mod vault_support;

use std::sync::Arc;

use aio_ops_db::sqlx::{self, SqliteConnection};
use aio_ops_hub::Hub;
use aio_ops_secrets::{
    EnvTargetRef, EnvTargetState, LocalSealedStore, OwnerKind, RenderReceipt, SecretError,
    SecretStore, SecretValue, SystemSecretRef, VaultEvent, VaultState,
};
use aio_ops_server::extract::{RequireSecrets, RequireSecretsIfVault};
use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use common::acct::{self, Acct, CLIENT, Env, Login, add, assertion, login, login_sudo};
use common::{Reply, peer, probe_app};
use serde_json::{Value, json};
use vault_support::{VaultSetup, login_secrets, login_sudo_secrets, stepups, vault_env};

const START: &str = "/api/auth/secrets/start";
const FINISH: &str = "/api/auth/secrets/finish";
const T_SECRETS: &str = "/t/secrets";
const T_IF_VAULT: &str = "/t/secrets-if-vault";

async fn behind_secrets(_: RequireSecrets) -> &'static str {
    "ok"
}

async fn behind_secrets_if_vault(_: RequireSecretsIfVault) -> &'static str {
    "ok"
}

fn test_app(e: &Env) -> Router {
    probe_app(
        e.st.clone(),
        peer(CLIENT),
        Router::new()
            .route(T_SECRETS, post(behind_secrets))
            .route(T_IF_VAULT, post(behind_secrets_if_vault)),
    )
}

/// A passkey-only owner.
async fn passkey_owner(e: &Env, name: &str) -> Acct {
    add(e, name, false, false, true, false).await
}

/// Status and error code (`"ok"` for a 200) of `uri` for `who`.
async fn probe(app: &Router, uri: &str, who: Option<&Login>) -> (StatusCode, String) {
    let (status, _, body) = match who {
        Some(w) => acct::post(app, uri, w, json!({})).await,
        None => common::post_json(app, uri, None, None, &json!({})).await,
    };
    let code = if status == StatusCode::OK {
        "ok".to_owned()
    } else {
        body["error"].as_str().unwrap_or("<none>").to_owned()
    };
    (status, code)
}

fn set_cookie(h: &HeaderMap) -> Option<String> {
    h.get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned())
}

/// Starts a secrets step-up for `who` and answers it with `a`'s passkey.
async fn stepup(e: &Env, a: &mut Acct, who: &Login, with_sudo: bool) -> Reply {
    let (status, _, start) = acct::post(&e.app, START, who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let credential = assertion(e, a, &start["options"]);
    acct::post(
        &e.app,
        FINISH,
        who,
        json!({
            "challenge_id": start["challenge_id"],
            "credential": credential,
            "with_sudo": with_sudo,
        }),
    )
    .await
}

/// `(actor_id, result, summary)` of every `auth.secrets_stepup` row.
async fn stepup_rows(e: &Env) -> Vec<(Option<String>, String, Value)> {
    sqlx::query_as::<_, (Option<String>, String, String)>(
        "SELECT actor_id, result, summary FROM audit_log \
         WHERE action = 'auth.secrets_stepup' ORDER BY seq",
    )
    .fetch_all(&e.st.db)
    .await
    .unwrap()
    .into_iter()
    .map(|(a, r, s)| (a, r, serde_json::from_str(&s).unwrap()))
    .collect()
}

#[derive(Debug, Clone, Copy)]
enum Who {
    Nobody,
    Session,
    SudoOnly,
    SecretsOnly,
    Lapsed,
    Valid,
}

/// The extractor table, as the docs on `RequireSecrets` and
/// `RequireSecretsIfVault` state it.
#[tokio::test]
async fn stepup_matrix() {
    use StatusCode as S;
    const UNAUTH: (S, &str) = (S::UNAUTHORIZED, "unauthorized");
    const SUDO: (S, &str) = (S::FORBIDDEN, "sudo_required");
    const SECRETS: (S, &str) = (S::FORBIDDEN, "secrets_required");
    const NOT_SET_UP: (S, &str) = (S::CONFLICT, "vault_not_set_up");
    const OK: (S, &str) = (S::OK, "ok");
    // [RequireSecrets, RequireSecretsIfVault]
    type Pair = [(S, &'static str); 2];
    // (who, Vault not set up, Vault set up)
    let table: [(Who, Pair, Pair); 6] = [
        // not set up                   set up
        (Who::Nobody, [UNAUTH, UNAUTH], [UNAUTH, UNAUTH]),
        (Who::Session, [NOT_SET_UP, SUDO], [SECRETS, SUDO]),
        (Who::SudoOnly, [NOT_SET_UP, OK], [SECRETS, SECRETS]),
        (Who::SecretsOnly, [NOT_SET_UP, SUDO], [OK, SUDO]),
        (Who::Valid, [NOT_SET_UP, OK], [OK, OK]),
        // Last: it moves the clock 301 s (the secrets window is 300 s, sudo 600 s).
        (Who::Lapsed, [NOT_SET_UP, OK], [SECRETS, SECRETS]),
    ];
    for setup in [VaultSetup::NotSetUp, VaultSetup::NeedsRecoveryKit] {
        let e = vault_env(setup).await;
        let a = add(&e, "alice", true, true, false, false).await;
        let app = test_app(&e);
        for (who, not_set_up, set_up) in table {
            let login = match who {
                Who::Nobody => None,
                Who::Session => Some(login(&e, &a).await),
                Who::SudoOnly => Some(login_sudo(&e, &a).await),
                Who::SecretsOnly => Some(login_secrets(&e, &a).await),
                Who::Valid => Some(login_sudo_secrets(&e, &a).await),
                Who::Lapsed => {
                    let l = login_sudo_secrets(&e, &a).await;
                    e.clock.advance(301);
                    Some(l)
                }
            };
            let want = if setup == VaultSetup::NotSetUp {
                not_set_up
            } else {
                set_up
            };
            for (uri, (status, code)) in [T_SECRETS, T_IF_VAULT].into_iter().zip(want) {
                assert_eq!(
                    probe(&app, uri, login.as_ref()).await,
                    (status, code.to_owned()),
                    "{setup:?} {who:?} {uri}"
                );
            }
        }
    }
}

/// Moved from `require_secrets.rs`: no cookie is 401 for both extractors.
#[tokio::test]
async fn both_need_a_session() {
    let e = vault_env(VaultSetup::NotSetUp).await;
    let app = test_app(&e);
    for uri in [T_SECRETS, T_IF_VAULT] {
        let (status, _, body) = common::post_json(&app, uri, None, None, &json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(body["error"], "unauthorized", "{uri}");
    }
}

/// Moved from `require_secrets.rs`: before the Vault is set up,
/// `RequireSecretsIfVault` is exactly sudo.
#[tokio::test]
async fn require_secrets_if_vault_needs_sudo_while_the_vault_is_not_set_up() {
    let e = vault_env(VaultSetup::NotSetUp).await;
    let a = add(&e, "alice", true, true, false, false).await;
    let app = test_app(&e);
    let (status, _, body) = acct::post(&app, T_IF_VAULT, &login(&e, &a).await, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "sudo_required");
    let (status, ..) = acct::post(&app, T_IF_VAULT, &login_sudo(&e, &a).await, json!({})).await;
    assert_eq!(status, StatusCode::OK);
}

/// The stub store, reporting a Vault in `state` through the hub.
struct VaultIn {
    state: VaultState,
    inner: LocalSealedStore,
}

#[async_trait::async_trait]
impl SecretStore for VaultIn {
    fn state(&self) -> VaultState {
        self.state
    }
    fn system_available(&self) -> bool {
        self.inner.system_available()
    }
    async fn put_system(
        &self,
        db: &mut SqliteConnection,
        r: &SystemSecretRef,
        v: SecretValue,
        created_by: &str,
    ) -> Result<u32, SecretError> {
        self.inner.put_system(db, r, v, created_by).await
    }
    async fn get_system(&self, r: &SystemSecretRef) -> Result<SecretValue, SecretError> {
        self.inner.get_system(r).await
    }
    async fn delete_system(
        &self,
        db: &mut SqliteConnection,
        owner_kind: OwnerKind,
        owner_id: &str,
    ) -> Result<(), SecretError> {
        self.inner.delete_system(db, owner_kind, owner_id).await
    }
    async fn has_system(&self, r: &SystemSecretRef) -> Result<bool, SecretError> {
        self.inner.has_system(r).await
    }
    async fn render_env(&self, target: &EnvTargetRef) -> Result<RenderReceipt, SecretError> {
        self.inner.render_env(target).await
    }
    async fn mark_applied(
        &self,
        target: &EnvTargetRef,
        r#gen: u64,
        by: &str,
    ) -> Result<(), SecretError> {
        self.inner.mark_applied(target, r#gen, by).await
    }
    async fn env_state(&self, target: &EnvTargetRef) -> Result<EnvTargetState, SecretError> {
        self.inner.env_state(target).await
    }
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<VaultEvent> {
        self.inner.subscribe()
    }
}

/// The hub-swap harness from `require_secrets.rs`, turned around: the
/// extractors follow the Vault store's effective state (ruling C16), so a hub
/// whose secret store claims another state changes nothing.
#[tokio::test]
async fn extractors_follow_the_vault_store_not_the_hub() {
    for (setup, claimed) in [
        (VaultSetup::NotSetUp, VaultState::Unlocked),
        (VaultSetup::NotSetUp, VaultState::Sealed),
        (VaultSetup::NeedsRecoveryKit, VaultState::NotSetUp),
    ] {
        let mut e = vault_env(setup).await;
        let hub = Hub::new();
        let stub = || LocalSealedStore::new(e.st.key.clone(), e.st.db.clone());
        hub.set_secrets(Arc::new(VaultIn {
            state: claimed,
            inner: stub(),
        }))
        .unwrap();
        hub.seal(Arc::new(stub()));
        e.st.hub = hub;
        let a = add(&e, "alice", true, true, false, false).await;
        let app = test_app(&e);
        let sudo = login_sudo(&e, &a).await;
        let want = if setup == VaultSetup::NotSetUp {
            (StatusCode::OK, "ok".to_owned())
        } else {
            (StatusCode::FORBIDDEN, "secrets_required".to_owned())
        };
        assert_eq!(
            probe(&app, T_IF_VAULT, Some(&sudo)).await,
            want,
            "{claimed:?}"
        );
    }
}

#[tokio::test]
async fn password_only_user_gets_passkey_required() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let a = add(&e, "alice", true, true, false, false).await;
    let who = login(&e, &a).await;
    let (status, _, body) = acct::post(&e.app, START, &who, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        body,
        json!({
            "error": "passkey_required",
            "message": "Add a passkey in My account to work with secrets."
        })
    );
}

#[tokio::test]
async fn finish_secrets_only_keeps_the_session() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let mut a = passkey_owner(&e, "alice").await;
    let who = login(&e, &a).await;
    let (status, headers, body) = stepup(&e, &mut a, &who, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(set_cookie(&headers), None, "no rotation, no cookie");
    assert!(body["secrets_until"].is_string(), "{body}");
    assert_eq!(body["sudo_until"], Value::Null);
    assert_eq!(body["csrf_token"], Value::Null);
    let (sudo, secrets) = stepups(&e, &who.session_id).await;
    assert_eq!(sudo, None);
    assert_eq!(secrets, Some(e.now() + 300));
    let app = test_app(&e);
    assert_eq!(probe(&app, T_SECRETS, Some(&who)).await.0, StatusCode::OK);
}

#[tokio::test]
async fn finish_with_sudo_rotates_cookie_after_commit() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let mut a = passkey_owner(&e, "alice").await;
    let app = test_app(&e);

    let old = login(&e, &a).await;
    let (status, headers, body) = stepup(&e, &mut a, &old, true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cookie = set_cookie(&headers).expect("the rotated session's cookie");
    assert_ne!(cookie, old.cookie);
    assert!(body["sudo_until"].is_string(), "{body}");
    assert!(body["secrets_until"].is_string(), "{body}");
    let csrf = body["csrf_token"]
        .as_str()
        .expect("a new csrf token")
        .to_owned();
    assert_ne!(csrf, old.csrf);
    let new = Login {
        cookie,
        csrf,
        session_id: String::new(),
    };
    // The old cookie is dead; the new one carries sudo and secrets.
    assert_eq!(
        probe(&app, T_SECRETS, Some(&old)).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(probe(&app, T_SECRETS, Some(&new)).await.0, StatusCode::OK);
    assert_eq!(probe(&app, T_IF_VAULT, Some(&new)).await.0, StatusCode::OK);
    // The new CSRF token works on the real API.
    let (status, _, body) = acct::post(&e.app, START, &new, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // With the audit insert failing nothing commits: 500, no cookie, and the
    // session keeps its (empty) step-ups and stays alive.
    let who = login(&e, &a).await;
    let (status, _, start) = acct::post(&e.app, START, &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let credential = assertion(&e, &mut a, &start["options"]);
    common::block_audit(&e.st.db).await;
    let (status, headers, body) = acct::post(
        &e.app,
        FINISH,
        &who,
        json!({"challenge_id": start["challenge_id"], "credential": credential, "with_sudo": true}),
    )
    .await;
    common::unblock_audit(&e.st.db).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(set_cookie(&headers), None);
    assert_eq!(stepups(&e, &who.session_id).await, (None, None));
    assert_eq!(
        probe(&app, T_SECRETS, Some(&who)).await,
        (StatusCode::FORBIDDEN, "secrets_required".to_owned())
    );
}

#[tokio::test]
async fn finish_wrong_user_challenge_is_mismatch() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let alice = passkey_owner(&e, "alice").await;
    let mut bob = passkey_owner(&e, "bob").await;
    let alice_in = login(&e, &alice).await;
    let bob_in = login(&e, &bob).await;
    let (status, _, start) = acct::post(&e.app, START, &alice_in, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let credential = acct::assertion_for_foreign_challenge(&e, &mut bob, &start["options"]);
    let (status, headers, body) = acct::post(
        &e.app,
        FINISH,
        &bob_in,
        json!({"challenge_id": start["challenge_id"], "credential": credential, "with_sudo": false}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        body,
        json!({"error": "mismatch", "message": "That didn't match. Try again."})
    );
    assert_eq!(set_cookie(&headers), None);
    assert_eq!(stepups(&e, &bob_in.session_id).await, (None, None));
    assert_eq!(
        stepup_rows(&e).await,
        vec![(
            Some(bob.id.clone()),
            "denied".to_owned(),
            json!({"method": "passkey", "with_sudo": false})
        )]
    );
}

/// A full sudo confirmation (which rotates the session) grants sudo only.
#[tokio::test]
async fn sudo_alone_never_grants_secrets() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let mut a = passkey_owner(&e, "alice").await;
    let who = login(&e, &a).await;
    let (status, _, start) = acct::post(&e.app, "/api/auth/sudo/start", &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let credential = assertion(&e, &mut a, &start["options"]);
    let (status, headers, body) = acct::post(
        &e.app,
        "/api/auth/sudo/finish",
        &who,
        json!({"challenge_id": start["challenge_id"], "credential": credential}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let sudo = Login {
        cookie: set_cookie(&headers).unwrap(),
        csrf: body["csrf_token"].as_str().unwrap().to_owned(),
        session_id: String::new(),
    };
    let app = test_app(&e);
    for uri in [T_SECRETS, T_IF_VAULT] {
        assert_eq!(
            probe(&app, uri, Some(&sudo)).await,
            (StatusCode::FORBIDDEN, "secrets_required".to_owned()),
            "{uri}"
        );
    }
}

/// Sealed: 423 once the caller is past the session (and, for
/// `RequireSecretsIfVault`, sudo) checks.
async fn assert_sealed(setup: VaultSetup) {
    let e = vault_env(setup).await;
    let a = add(&e, "alice", true, true, false, false).await;
    let app = test_app(&e);
    let sealed = (StatusCode::LOCKED, "vault_sealed".to_owned());
    let full = login_sudo_secrets(&e, &a).await;
    assert_eq!(
        probe(&app, T_SECRETS, Some(&full)).await,
        sealed,
        "{setup:?}"
    );
    assert_eq!(
        probe(&app, T_IF_VAULT, Some(&full)).await,
        sealed,
        "{setup:?}"
    );
    let sudo = login_sudo(&e, &a).await;
    assert_eq!(
        probe(&app, T_IF_VAULT, Some(&sudo)).await,
        sealed,
        "{setup:?}"
    );
    let plain = login(&e, &a).await;
    assert_eq!(
        probe(&app, T_IF_VAULT, Some(&plain)).await,
        (StatusCode::FORBIDDEN, "sudo_required".to_owned()),
        "{setup:?}: sudo first"
    );
    assert_eq!(
        probe(&app, T_SECRETS, Some(&plain)).await,
        sealed,
        "{setup:?}"
    );
    assert_eq!(
        probe(&app, T_SECRETS, None).await.0,
        StatusCode::UNAUTHORIZED,
        "{setup:?}"
    );
}

#[tokio::test]
async fn sealed_vault_is_423() {
    assert_sealed(VaultSetup::SealedNoKey).await;
}

#[tokio::test]
async fn starting_vault_is_423() {
    assert_sealed(VaultSetup::SealedStarting).await;
}

#[tokio::test]
async fn stepup_audited_with_method_passkey() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let mut a = passkey_owner(&e, "alice").await;
    let who = login(&e, &a).await;
    let (status, _, body) = stepup(&e, &mut a, &who, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let who = login(&e, &a).await;
    let (status, _, body) = stepup(&e, &mut a, &who, true).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        stepup_rows(&e).await,
        vec![
            (
                Some(a.id.clone()),
                "ok".to_owned(),
                json!({"method": "passkey", "with_sudo": false})
            ),
            (
                Some(a.id.clone()),
                "ok".to_owned(),
                json!({"method": "passkey", "with_sudo": true})
            ),
        ]
    );
}

/// With passkey sign-in turned off, the combined step-up is refused like sudo
/// is (nothing granted, the challenge not used up); the secrets-only step-up
/// still works (R19: it is not sign-in).
#[tokio::test]
async fn with_sudo_refused_when_passkey_signin_off() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let mut a = passkey_owner(&e, "alice").await;
    e.set_methods(false, true).await;
    let who = login(&e, &a).await;
    let (status, _, start) = acct::post(&e.app, START, &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let credential = assertion(&e, &mut a, &start["options"]);
    let body =
        json!({"challenge_id": start["challenge_id"], "credential": credential, "with_sudo": true});
    let (status, headers, reply) = acct::post(&e.app, FINISH, &who, body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{reply}");
    assert_eq!(
        reply,
        json!({"error": "forbidden", "message": "Passkey sign-in is turned off."})
    );
    assert_eq!(set_cookie(&headers), None);
    assert_eq!(stepups(&e, &who.session_id).await, (None, None));
    assert!(stepup_rows(&e).await.is_empty());
    // The same challenge still answers a secrets-only step-up.
    let (status, _, reply) = acct::post(
        &e.app,
        FINISH,
        &who,
        json!({"challenge_id": start["challenge_id"], "credential": credential, "with_sudo": false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
}

#[tokio::test]
async fn secrets_only_ignores_passkey_signin_setting() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let mut a = passkey_owner(&e, "alice").await;
    e.set_methods(false, true).await;
    let who = login(&e, &a).await;
    let (status, _, body) = stepup(&e, &mut a, &who, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(stepups(&e, &who.session_id).await.1, Some(e.now() + 300));
}

#[tokio::test]
async fn finish_refuses_unknown_fields() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let mut a = passkey_owner(&e, "alice").await;
    let who = login(&e, &a).await;
    let (_, _, start) = acct::post(&e.app, START, &who, json!({})).await;
    let credential = assertion(&e, &mut a, &start["options"]);
    let (status, _, body) = acct::post(
        &e.app,
        FINISH,
        &who,
        json!({
            "challenge_id": start["challenge_id"],
            "credential": credential,
            "with_sudo": false,
            "sudo": true,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "validation");
}

/// Ten starts a minute per session; another session is not affected, and the
/// bucket refills with time.
#[tokio::test]
async fn stepup_start_rate_limited() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    let a = passkey_owner(&e, "alice").await;
    let who = login(&e, &a).await;
    for i in 1..=10 {
        let (status, _, body) = acct::post(&e.app, START, &who, json!({})).await;
        assert_eq!(status, StatusCode::OK, "start {i}: {body}");
    }
    let (status, headers, body) = acct::post(&e.app, START, &who, json!({})).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"], "rate_limited");
    let retry: u64 = headers
        .get(header::RETRY_AFTER)
        .expect("retry-after")
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry), "{retry}");
    // Same user, same address, another session: its own bucket.
    let other = login(&e, &a).await;
    let (status, _, body) = acct::post(&e.app, START, &other, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    e.clock.advance(retry.try_into().unwrap());
    let (status, _, body) = acct::post(&e.app, START, &who, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The step-up endpoints need a session.
#[tokio::test]
async fn stepup_needs_a_session() {
    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    for uri in [START, FINISH] {
        let (status, _, body) = common::post_json(&e.app, uri, None, None, &json!({})).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}: {body}");
    }
}

/// When the allowlist guards sensitive actions only, an unlisted address is
/// refused before the session is looked at, by the extractors and by the
/// step-up endpoints alike.
#[tokio::test]
async fn unlisted_address_is_ip_blocked_before_the_session() {
    use aio_ops_auth::allowlist::{add as allow, parse_entry};
    use aio_ops_auth::settings::{AllowlistScope, set_allowlist_scope};

    let e = vault_env(VaultSetup::NeedsRecoveryKit).await;
    {
        let mut c = e.st.db.acquire().await.unwrap();
        allow(
            &mut c,
            parse_entry("203.0.113.0/24").unwrap(),
            None,
            "cli",
            1,
        )
        .await
        .unwrap();
        set_allowlist_scope(&mut c, AllowlistScope::SensitiveOnly)
            .await
            .unwrap();
    }
    let blocked = peer("198.51.100.91");
    let probes = probe_app(
        e.st.clone(),
        blocked,
        Router::new()
            .route(T_SECRETS, post(behind_secrets))
            .route(T_IF_VAULT, post(behind_secrets_if_vault)),
    );
    let api = common::app(e.st.clone(), blocked);
    for (app, uri) in [
        (&probes, T_SECRETS),
        (&probes, T_IF_VAULT),
        (&api, START),
        (&api, FINISH),
    ] {
        let (status, _, body) = common::post_json(app, uri, None, None, &json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {body}");
        assert_eq!(body["error"], "ip_blocked", "{uri}");
    }
    // A listed address gets as far as the session check.
    let (status, ..) = common::post_json(&test_app(&e), T_SECRETS, None, None, &json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
