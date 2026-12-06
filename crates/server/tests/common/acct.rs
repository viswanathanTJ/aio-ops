//! Accounts with chosen credentials and signed-in sessions, for the
//! my-account and sudo tests.

use std::sync::Arc;

use aio_ops_auth::settings::{self, AuthMethods};
use aio_ops_auth::totp::{self, TotpSecret};
use aio_ops_auth::{Role, csrf, recovery, sessions, users};
use aio_ops_db::sqlx;
use aio_ops_server::AppState;
use axum::Router;
use axum::http::Method;
use serde_json::{Value, json};
use tempfile::TempDir;
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs_proto::{AllowCredentials, PublicKeyCredential, RequestChallengeResponse};

use super::{FakeClock, Reply, peer, request, send, state_with_clock};

pub const URL: &str = "https://ops.example.com";
pub const CLIENT: &str = "203.0.113.5";
pub const PASSWORD: &str = "correct horse battery staple";

pub struct Env {
    pub _dir: TempDir,
    pub st: AppState,
    pub app: Router,
    pub clock: Arc<FakeClock>,
}

pub async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::new();
    let st = state_with_clock(dir.path(), URL, clock.clone()).await;
    let app = super::app(st.clone(), peer(CLIENT));
    Env {
        _dir: dir,
        st,
        app,
        clock,
    }
}

impl Env {
    pub fn now(&self) -> i64 {
        self.st.clock.now().unix_timestamp()
    }

    pub async fn set_methods(&self, passkey: bool, password_totp: bool) {
        let mut c = self.st.db.acquire().await.unwrap();
        settings::set_auth_methods(
            &mut c,
            AuthMethods {
                passkey,
                password_totp,
            },
        )
        .await
        .unwrap();
    }

    pub async fn audit_actions(&self) -> Vec<String> {
        sqlx::query_scalar::<_, String>("SELECT action FROM audit_log ORDER BY seq")
            .fetch_all(&self.st.db)
            .await
            .unwrap()
    }
}

pub struct Acct {
    pub id: String,
    pub name: String,
    pub secret: Option<TotpSecret>,
    pub passkey: Option<SoftPasskey>,
    /// The passkey's credential id, as JSON.
    pub raw_id: Option<Value>,
    pub codes: Vec<String>,
}

/// An owner with exactly the credentials asked for.
pub async fn add(
    e: &Env,
    name: &str,
    password: bool,
    totp: bool,
    passkey: bool,
    codes: bool,
) -> Acct {
    add_with_role(e, name, Role::Owner, password, totp, passkey, codes).await
}

/// A user with the given role and exactly the credentials asked for.
pub async fn add_with_role(
    e: &Env,
    name: &str,
    role: Role,
    password: bool,
    totp: bool,
    passkey: bool,
    codes: bool,
) -> Acct {
    let now = e.now();
    let user = {
        let mut c = e.st.db.acquire().await.unwrap();
        users::create(&mut c, name, name, None, role, now)
            .await
            .unwrap()
    };
    let mut c = e.st.db.acquire().await.unwrap();
    if password {
        let phc = e.st.passwords.hash(PASSWORD).await.unwrap();
        users::set_password_hash(&mut c, &user.id, Some(&phc))
            .await
            .unwrap();
    }
    let secret = totp.then(TotpSecret::generate);
    if let Some(s) = &secret {
        users::set_totp(&mut c, &e.st.key, &user.id, s)
            .await
            .unwrap();
    }
    drop(c);
    let mut raw_id = None;
    let passkey = if passkey {
        let mut key = SoftPasskey::new(true);
        let (cid, ccr) =
            e.st.passkeys
                .start_registration(&e.st.db, &user, now)
                .await
                .unwrap();
        let cred = key
            .do_registration(e.st.config.public_url.clone(), ccr)
            .unwrap();
        e.st.passkeys
            .finish_registration(&e.st.db, &cid, &user.id, &cred, None, now)
            .await
            .unwrap();
        raw_id = Some(serde_json::to_value(&cred.raw_id).unwrap());
        Some(key)
    } else {
        None
    };
    let codes = if codes {
        let set = recovery::generate();
        recovery::replace(&e.st.db, &e.st.key, &user.id, &set, now)
            .await
            .unwrap();
        set
    } else {
        Vec::new()
    };
    Acct {
        id: user.id,
        name: name.to_owned(),
        secret,
        passkey,
        raw_id,
        codes,
    }
}

impl Acct {
    pub fn code(&self, e: &Env) -> String {
        totp::code_at(self.secret.as_ref().unwrap(), e.now())
    }

    /// A six-digit code that is not valid now or one step either side.
    pub fn wrong_code(&self, e: &Env) -> String {
        let s = self.secret.as_ref().unwrap();
        let valid: Vec<String> = [-30, 0, 30]
            .iter()
            .map(|d| totp::code_at(s, e.now() + d))
            .collect();
        ["000000", "000001"]
            .into_iter()
            .find(|c| !valid.iter().any(|v| v == c))
            .unwrap()
            .to_owned()
    }
}

/// A signed-in browser: cookie and CSRF token.
#[derive(Clone)]
pub struct Login {
    pub cookie: String,
    pub csrf: String,
    pub session_id: String,
}

/// Starts a session for `a` directly in the database.
pub async fn login(e: &Env, a: &Acct) -> Login {
    login_as(e, &a.id, "198.51.100.7", "test-agent").await
}

pub async fn login_as(e: &Env, user_id: &str, ip: &str, ua: &str) -> Login {
    let mut c = e.st.db.acquire().await.unwrap();
    let (token, s) = sessions::create(&mut c, user_id, Some(ip), Some(ua), e.now())
        .await
        .unwrap();
    Login {
        cookie: format!("aio_session={token}"),
        csrf: csrf::token(&e.st.key, &s.id),
        session_id: s.id,
    }
}

pub async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    who: &Login,
    body: Option<Value>,
) -> Reply {
    send(
        app,
        request(
            method,
            uri,
            Some(&who.cookie),
            Some(&who.csrf),
            body.as_ref(),
        ),
    )
    .await
}

pub async fn post(app: &Router, uri: &str, who: &Login, body: Value) -> Reply {
    call(app, Method::POST, uri, who, Some(body)).await
}

pub async fn get_as(app: &Router, uri: &str, who: &Login) -> Reply {
    call(app, Method::GET, uri, who, None).await
}

pub async fn delete(app: &Router, uri: &str, who: &Login) -> Reply {
    call(app, Method::DELETE, uri, who, None).await
}

/// Answers a passkey request (`options` from the API) with the account's key.
pub fn assertion(e: &Env, a: &mut Acct, options: &Value) -> Value {
    let rcr: RequestChallengeResponse = serde_json::from_value(options.clone()).unwrap();
    let cred: PublicKeyCredential = a
        .passkey
        .as_mut()
        .unwrap()
        .do_authentication(e.st.config.public_url.clone(), rcr)
        .unwrap();
    serde_json::to_value(&cred).unwrap()
}

/// Like [`assertion`] but for a challenge that was not issued for `a`: the
/// request is rewritten to name `a`'s credential, as a hostile client would.
pub fn assertion_for_foreign_challenge(e: &Env, a: &mut Acct, options: &Value) -> Value {
    let mut rcr: RequestChallengeResponse = serde_json::from_value(options.clone()).unwrap();
    rcr.public_key.allow_credentials = vec![AllowCredentials {
        type_: "public-key".to_owned(),
        id: serde_json::from_value(a.raw_id.clone().unwrap()).unwrap(),
        transports: None,
    }];
    let cred: PublicKeyCredential = a
        .passkey
        .as_mut()
        .unwrap()
        .do_authentication(e.st.config.public_url.clone(), rcr)
        .unwrap();
    serde_json::to_value(&cred).unwrap()
}

/// Registers a passkey through the my-account API with a fresh software key.
pub async fn add_passkey_via_api(e: &Env, who: &Login, name: &str) -> (SoftPasskey, Reply) {
    let (status, _, start) = post(&e.app, "/api/me/passkeys/start", who, json!({})).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{start}");
    let ccr = serde_json::from_value(start["options"].clone()).unwrap();
    let mut key = SoftPasskey::new(true);
    let cred = key
        .do_registration(e.st.config.public_url.clone(), ccr)
        .unwrap();
    let reply = post(
        &e.app,
        "/api/me/passkeys/finish",
        who,
        json!({"challenge_id": start["challenge_id"], "credential": cred, "name": name}),
    )
    .await;
    (key, reply)
}

/// Starts a session for `a` that already has a sudo window.
pub async fn login_sudo(e: &Env, a: &Acct) -> Login {
    let who = login(e, a).await;
    let mut c = e.st.db.acquire().await.unwrap();
    sessions::grant(&mut c, &who.session_id, sessions::StepUp::Sudo, e.now())
        .await
        .unwrap();
    who
}
