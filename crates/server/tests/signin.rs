//! Sign-in: passkey, password then authenticator code, recovery codes, lockout
//! and the method toggles.

mod common;

use std::sync::Arc;

use aio_ops_auth::settings::{self, AuthMethods};
use aio_ops_auth::totp::{self, TotpSecret};
use aio_ops_auth::{Role, lockout, recovery, users};
use aio_ops_db::sqlx;
use aio_ops_server::AppState;
use axum::Router;
use axum::http::{HeaderMap, StatusCode, header};
use common::{FakeClock, Reply, get, peer, post_json, request, send, state_with_clock};
use serde_json::{Value, json};
use tempfile::TempDir;
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs_proto::{AllowCredentials, PublicKeyCredential, RequestChallengeResponse};

const URL: &str = "https://ops.example.com";
const CLIENT: &str = "203.0.113.5";
const PASSWORD: &str = "correct horse battery staple";

struct Env {
    _dir: TempDir,
    st: AppState,
    app: Router,
    clock: Arc<FakeClock>,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let clock = FakeClock::new();
    let st = state_with_clock(dir.path(), URL, clock.clone()).await;
    let app = common::app(st.clone(), peer(CLIENT));
    Env {
        _dir: dir,
        st,
        app,
        clock,
    }
}

impl Env {
    fn now(&self) -> i64 {
        self.st.clock.now().unix_timestamp()
    }

    /// The same server as seen from another address.
    fn from(&self, ip: &str) -> Router {
        common::app(self.st.clone(), peer(ip))
    }
}

struct Acct {
    id: String,
    name: String,
    secret: Option<TotpSecret>,
    passkey: Option<(SoftPasskey, Value)>,
    codes: Vec<String>,
}

/// A user with exactly the credentials asked for.
async fn add(e: &Env, name: &str, password: bool, totp: bool, passkey: bool, codes: bool) -> Acct {
    let now = e.now();
    let user = {
        let mut c = e.st.db.acquire().await.unwrap();
        users::create(&mut c, name, name, None, Role::Owner, now)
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
        Some((key, serde_json::to_value(&cred.raw_id).unwrap()))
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
        codes,
    }
}

impl Acct {
    fn code(&self, e: &Env) -> String {
        totp::code_at(self.secret.as_ref().unwrap(), e.now())
    }

    /// A six-digit code that is not valid now or one step either side.
    fn wrong_code(&self, e: &Env) -> String {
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

async fn password(app: &Router, name: &str, pw: &str) -> Reply {
    post_json(
        app,
        "/api/auth/password",
        None,
        None,
        &json!({"username": name, "password": pw}),
    )
    .await
}

async fn ticket(e: &Env, a: &Acct) -> String {
    let (status, _, body) = password(&e.app, &a.name, PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["ticket"].as_str().unwrap().to_owned()
}

async fn totp_step(app: &Router, ticket: &str, code: &str) -> Reply {
    post_json(
        app,
        "/api/auth/totp",
        None,
        None,
        &json!({"ticket": ticket, "code": code}),
    )
    .await
}

async fn recovery_step(
    app: &Router,
    ticket: Option<&str>,
    name: Option<&str>,
    code: &str,
) -> Reply {
    post_json(
        app,
        "/api/auth/recovery",
        None,
        None,
        &json!({"ticket": ticket, "username": name, "code": code}),
    )
    .await
}

fn cookie_of(h: &HeaderMap) -> String {
    h.get(header::SET_COOKIE)
        .expect("a session cookie")
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn whoami(app: &Router, cookie: &str) -> Reply {
    send(
        app,
        request(
            axum::http::Method::GET,
            "/api/session",
            Some(cookie),
            None,
            None,
        ),
    )
    .await
}

/// Answers a passkey challenge the way a browser does for a discoverable
/// credential. SoftPasskey cannot discover, so the test names the credential
/// and attaches the user handle a resident key would return.
async fn passkey_assertion(e: &Env, a: &mut Acct, options: &Value) -> Value {
    let (key, raw_id) = a.passkey.as_mut().unwrap();
    let mut rcr: RequestChallengeResponse = serde_json::from_value(options.clone()).unwrap();
    rcr.public_key.allow_credentials = vec![AllowCredentials {
        type_: "public-key".to_owned(),
        id: serde_json::from_value(raw_id.clone()).unwrap(),
        transports: None,
    }];
    let mut cred: PublicKeyCredential = key
        .do_authentication(e.st.config.public_url.clone(), rcr)
        .unwrap();
    let handle = users::user_handle(&a.id).unwrap();
    cred.response.user_handle = Some(handle.as_bytes().to_vec());
    serde_json::to_value(&cred).unwrap()
}

async fn passkey_start(app: &Router) -> Reply {
    post_json(app, "/api/auth/passkey/start", None, None, &json!({})).await
}

async fn passkey_signin(e: &Env, a: &mut Acct) -> Reply {
    let (status, _, start) = passkey_start(&e.app).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let credential = passkey_assertion(e, a, &start["options"]).await;
    post_json(
        &e.app,
        "/api/auth/passkey/finish",
        None,
        None,
        &json!({"challenge_id": start["challenge_id"], "credential": credential}),
    )
    .await
}

async fn audit_rows(e: &Env) -> Vec<(String, String)> {
    sqlx::query_as::<_, (String, String)>("SELECT action, summary FROM audit_log ORDER BY seq")
        .fetch_all(&e.st.db)
        .await
        .unwrap()
}

async fn set_methods(e: &Env, passkey: bool, password_totp: bool) {
    let mut c = e.st.db.acquire().await.unwrap();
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

fn assert_locked(r: &Reply) {
    assert_eq!(r.0, StatusCode::TOO_MANY_REQUESTS, "{}", r.2);
    assert_eq!(r.2["error"], "locked");
    assert_eq!(
        r.2["message"],
        "Too many attempts. Try again in 15 minutes."
    );
    assert!(r.1.contains_key(header::RETRY_AFTER));
}

#[tokio::test]
async fn passkey_signin_sets_session() {
    let e = env().await;
    let mut a = add(&e, "alice", true, true, true, true).await;
    let (status, headers, body) = passkey_signin(&e, &mut a).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["user"]["username"], "alice");
    assert_eq!(body["recovery_codes_left"], 10);
    let (status, _, me) = whoami(&e.app, &cookie_of(&headers)).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(me["user"]["id"], a.id);
    assert!(
        audit_rows(&e)
            .await
            .iter()
            .any(|(action, s)| action == "auth.signin" && s.contains("passkey"))
    );
}

#[tokio::test]
async fn passkey_failure_is_401_and_audited() {
    let e = env().await;
    let mut a = add(&e, "alice", true, true, true, true).await;
    let (_, _, start) = passkey_start(&e.app).await;
    let credential = passkey_assertion(&e, &mut a, &start["options"]).await;
    let body = json!({"challenge_id": start["challenge_id"], "credential": credential});
    // The challenge is single use: the second try fails.
    let first = post_json(&e.app, "/api/auth/passkey/finish", None, None, &body).await;
    assert_eq!(first.0, StatusCode::OK);
    let (status, _, err) = post_json(&e.app, "/api/auth/passkey/finish", None, None, &body).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"], "unauthorized");
    assert!(
        audit_rows(&e)
            .await
            .iter()
            .any(|(action, _)| action == "auth.signin_failed")
    );
}

/// A passkey finish whose challenge id was never issued.
async fn bogus_finish(e: &Env, credential: &Value, n: u32) -> Reply {
    let body = json!({"challenge_id": format!("bogus-{n}"), "credential": credential});
    post_json(&e.app, "/api/auth/passkey/finish", None, None, &body).await
}

#[tokio::test]
async fn failed_signin_audit_is_throttled() {
    // Passkey failures never lock, so they are the flood path.
    let e = env().await;
    let mut a = add(&e, "alice", true, true, true, true).await;
    let (_, _, start) = passkey_start(&e.app).await;
    let credential = passkey_assertion(&e, &mut a, &start["options"]).await;
    let failed_rows = || async {
        audit_rows(&e)
            .await
            .iter()
            .filter(|(action, _)| action == "auth.signin_failed")
            .count()
    };
    for n in 0..15 {
        assert_eq!(
            bogus_finish(&e, &credential, n).await.0,
            StatusCode::UNAUTHORIZED,
            "attempt {n}"
        );
    }
    assert_eq!(failed_rows().await, 10);
    e.clock.advance(61);
    assert_eq!(
        bogus_finish(&e, &credential, 99).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(failed_rows().await, 11);
}

#[tokio::test]
async fn password_without_second_factor_rejected() {
    let e = env().await;
    add(&e, "alice", true, false, false, true).await;
    let (status, _, body) = password(&e.app, "alice", PASSWORD).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "forbidden");
    assert_eq!(
        body["message"],
        "This account has no second factor, so it can't sign in with a password."
    );
}

#[tokio::test]
async fn password_then_totp_signs_in() {
    let e = env().await;
    let a = add(&e, "alice", true, true, true, true).await;
    let (status, _, body) = password(&e.app, "Alice", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["methods"], json!(["totp", "passkey", "recovery"]));
    let (status, headers, signed) =
        totp_step(&e.app, body["ticket"].as_str().unwrap(), &a.code(&e)).await;
    assert_eq!(status, StatusCode::OK, "{signed}");
    assert_eq!(signed["user"]["id"], a.id);
    assert_eq!(whoami(&e.app, &cookie_of(&headers)).await.0, StatusCode::OK);
}

#[tokio::test]
async fn methods_list_only_what_the_user_has() {
    let e = env().await;
    add(&e, "bob", true, true, false, false).await;
    let (_, _, body) = password(&e.app, "bob", PASSWORD).await;
    assert_eq!(body["methods"], json!(["totp"]));
    add(&e, "carol", true, false, true, false).await;
    let (_, _, body) = password(&e.app, "carol", PASSWORD).await;
    assert_eq!(body["methods"], json!(["passkey"]));
}

#[tokio::test]
async fn bad_tickets_and_bodies_are_rejected() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let (status, _, body) = totp_step(&e.app, "not-a-ticket", &a.code(&e)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // M0d C2: a ticket that is gone has its own code.
    assert_eq!(body["error"], "ticket_expired");
    let (status, _, body) = post_json(&e.app, "/api/auth/password", None, None, &json!({})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "validation");
}

#[tokio::test]
async fn ticket_is_not_stored_plain() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let t = ticket(&e, &a).await;
    let rows: Vec<(String, Option<String>, String)> =
        sqlx::query_as("SELECT id, user_id, state FROM auth_challenges")
            .fetch_all(&e.st.db)
            .await
            .unwrap();
    assert_eq!(rows.len(), 1);
    for (id, _, state) in &rows {
        assert!(!id.contains(&t) && !state.contains(&t));
    }
    // A used ticket is gone.
    let (status, _, _) = totp_step(&e.app, &t, &a.code(&e)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = totp_step(&e.app, &t, &a.code(&e)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn totp_code_cannot_be_reused() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let code = a.code(&e);
    let t1 = ticket(&e, &a).await;
    assert_eq!(totp_step(&e.app, &t1, &code).await.0, StatusCode::OK);
    let t2 = ticket(&e, &a).await;
    let (status, headers, body) = totp_step(&e.app, &t2, &code).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(!headers.contains_key(header::SET_COOKIE));
}

#[tokio::test]
async fn wrong_password_unknown_user_and_passkey_only_identical() {
    let e = env().await;
    add(&e, "alice", true, true, false, false).await;
    add(&e, "pat", false, false, true, false).await;
    let wrong = password(&e.app, "alice", "not the password at all").await;
    let unknown = password(&e.app, "nobody", PASSWORD).await;
    let passkey_only = password(&e.app, "pat", PASSWORD).await;
    assert_eq!(wrong.0, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.2["error"], "unauthorized");
    for other in [&unknown, &passkey_only] {
        assert_eq!(wrong.0, other.0);
        assert_eq!(wrong.2, other.2);
        assert!(!other.1.contains_key(header::SET_COOKIE));
    }
}

#[tokio::test]
async fn lockout_after_five_failures() {
    let e = env().await;
    add(&e, "alice", true, true, false, false).await;
    for _ in 0..4 {
        let (status, _, _) = password(&e.app, "alice", "wrong password here").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let fifth = password(&e.app, "alice", "wrong password here").await;
    assert_locked(&fifth);
    assert_eq!(fifth.1[header::RETRY_AFTER], "900");
    assert_locked(&password(&e.app, "alice", PASSWORD).await);
    e.clock.advance(900);
    let (status, _, body) = password(&e.app, "alice", PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let locked = audit_rows(&e)
        .await
        .into_iter()
        .filter(|(a, _)| a == "auth.locked")
        .count();
    assert_eq!(locked, 1, "one audit row for the lock, not one per refusal");
}

#[tokio::test]
async fn totp_failures_count_toward_lockout() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let t = ticket(&e, &a).await;
    let wrong = a.wrong_code(&e);
    for _ in 0..4 {
        assert_eq!(
            totp_step(&e.app, &t, &wrong).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_locked(&totp_step(&e.app, &t, &wrong).await);
    assert_locked(&totp_step(&e.app, &t, &a.code(&e)).await);
    assert!(
        audit_rows(&e)
            .await
            .iter()
            .any(|(action, _)| action == "auth.locked")
    );
}

#[tokio::test]
async fn lockout_shared_across_username_variants() {
    let e = env().await;
    add(&e, "alice", true, true, false, false).await;
    let variants = ["alice", "ALICE", " Alice ", "aLiCe", "Alice"];
    for (i, v) in variants.iter().enumerate() {
        let app = e.from(&format!("198.51.100.{}", i + 1));
        let r = password(&app, v, "wrong password here").await;
        if i < 4 {
            assert_eq!(r.0, StatusCode::UNAUTHORIZED);
        } else {
            assert_locked(&r);
        }
    }
    let fresh = e.from("198.51.100.99");
    assert_locked(&password(&fresh, "alice", PASSWORD).await);
}

#[tokio::test]
async fn ip_lockout_spans_usernames() {
    let e = env().await;
    add(&e, "alice", true, true, false, false).await;
    for (i, name) in ["u1", "u2", "u3", "u4", "u5"].iter().enumerate() {
        let r = password(&e.app, name, "wrong password here").await;
        if i < 4 {
            assert_eq!(r.0, StatusCode::UNAUTHORIZED);
        } else {
            assert_locked(&r);
        }
    }
    assert_locked(&password(&e.app, "alice", PASSWORD).await);
    let (status, _, _) = password(&e.from("198.51.100.7"), "alice", PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn passkey_signin_works_while_username_locked() {
    let e = env().await;
    let mut a = add(&e, "alice", true, true, true, false).await;
    for _ in 0..5 {
        password(&e.app, "alice", "wrong password here").await;
    }
    assert_locked(&password(&e.app, "alice", PASSWORD).await);
    let (status, _, body) = passkey_signin(&e, &mut a).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn recovery_code_works_once() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, true).await;
    let t = ticket(&e, &a).await;
    let (status, headers, body) = recovery_step(&e.app, Some(&t), None, &a.codes[0]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["recovery_codes_left"], 9);
    assert_eq!(whoami(&e.app, &cookie_of(&headers)).await.0, StatusCode::OK);
    let audit = audit_rows(&e).await;
    let used = audit
        .iter()
        .find(|(a, _)| a == "auth.recovery_used")
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&used.1).unwrap(),
        json!({"left": 9})
    );
    let t2 = ticket(&e, &a).await;
    let (status, _, _) = recovery_step(&e.app, Some(&t2), None, &a.codes[0]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn recovery_without_ticket_by_username() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, true).await;
    let (status, headers, body) = recovery_step(&e.app, None, Some("ALICE"), &a.codes[3]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["recovery_codes_left"], 9);
    assert!(headers.contains_key(header::SET_COOKIE));
    // Unknown user, wrong code and no identity at all look the same.
    let wrong = recovery_step(&e.app, None, Some("alice"), "AAAAA-AAAAA").await;
    let unknown = recovery_step(&e.app, None, Some("nobody"), &a.codes[4]).await;
    let neither = recovery_step(&e.app, None, None, &a.codes[4]).await;
    assert_eq!(wrong.0, StatusCode::UNAUTHORIZED);
    for other in [&unknown, &neither] {
        assert_eq!((&wrong.0, &wrong.2), (&other.0, &other.2));
    }
}

#[tokio::test]
async fn recovery_locks_per_ip_only() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, true).await;
    for i in 0..5 {
        let r = recovery_step(&e.app, None, Some("alice"), "AAAAA-AAAAA").await;
        if i < 4 {
            assert_eq!(r.0, StatusCode::UNAUTHORIZED);
        } else {
            assert_locked(&r);
        }
    }
    assert_locked(&recovery_step(&e.app, None, Some("alice"), &a.codes[0]).await);
    let other = e.from("198.51.100.7");
    // Another address is unaffected, and so is the username's password path.
    assert_eq!(password(&other, "alice", PASSWORD).await.0, StatusCode::OK);
    let (status, _, _) = recovery_step(&other, None, Some("alice"), &a.codes[0]).await;
    assert_eq!(status, StatusCode::OK);
    let mut c = e.st.db.acquire().await.unwrap();
    lockout::check(
        &mut c,
        &lockout::password_keys("alice", "203.0.113.5".parse().unwrap())[..1],
        e.now(),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn signin_revokes_previous_session() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, true).await;
    let (_, h1, s1) = totp_step(&e.app, &ticket(&e, &a).await, &a.code(&e)).await;
    let first = cookie_of(&h1);
    e.clock.advance(30);
    let t = ticket(&e, &a).await;
    let (status, h2, s2) = send(
        &e.app,
        request(
            axum::http::Method::POST,
            "/api/auth/totp",
            Some(&first),
            Some(s1["csrf_token"].as_str().unwrap()),
            Some(&json!({"ticket": t, "code": a.code(&e)})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{s2}");
    let second = cookie_of(&h2);
    assert_ne!(first, second);
    assert_eq!(whoami(&e.app, &first).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(whoami(&e.app, &second).await.0, StatusCode::OK);
}

#[tokio::test]
async fn password_method_off_403() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, true).await;
    let t = ticket(&e, &a).await;
    set_methods(&e, true, false).await;
    let (status, _, body) = password(&e.app, "alice", PASSWORD).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["message"], "Password sign-in is turned off.");
    // A ticket issued before the switch is no good either.
    let (status, _, _) = totp_step(&e.app, &t, &a.code(&e)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn passkey_method_off_403_and_drops_method() {
    let e = env().await;
    let mut a = add(&e, "alice", true, true, true, true).await;
    let (_, _, start) = passkey_start(&e.app).await;
    let credential = passkey_assertion(&e, &mut a, &start["options"]).await;
    set_methods(&e, false, true).await;
    let (status, _, body) = passkey_start(&e.app).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "forbidden");
    assert_eq!(body["message"], "Passkey sign-in is turned off.");
    let (status, _, body) = post_json(
        &e.app,
        "/api/auth/passkey/finish",
        None,
        None,
        &json!({"challenge_id": start["challenge_id"], "credential": credential}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["message"], "Passkey sign-in is turned off.");
    let (_, _, step) = password(&e.app, "alice", PASSWORD).await;
    assert_eq!(step["methods"], json!(["totp", "recovery"]));
}

#[tokio::test]
async fn no_secrets_in_audit() {
    let e = env().await;
    let mut a = add(&e, "alice", true, true, true, true).await;
    let code = a.code(&e);
    let t = ticket(&e, &a).await;
    let (_, headers, _) = totp_step(&e.app, &t, &code).await;
    let session = cookie_of(&headers);
    let t2 = ticket(&e, &a).await;
    let rc = a.codes[0].clone();
    recovery_step(&e.app, Some(&t2), None, &rc).await;
    password(&e.app, "alice", "a wrong password to log").await;
    totp_step(&e.app, "bogus-ticket-value", "123456").await;
    let _ = passkey_signin(&e, &mut a).await;
    let dump = audit_rows(&e)
        .await
        .into_iter()
        .map(|(a, s)| format!("{a} {s}"))
        .collect::<Vec<_>>()
        .join("\n");
    let secrets = [
        PASSWORD,
        "a wrong password to log",
        &t,
        &t2,
        &code,
        &rc,
        &rc.replace('-', ""),
        session.split('=').nth(1).unwrap(),
    ];
    for s in secrets {
        assert!(!dump.contains(s), "audit leaks {s}: {dump}");
    }
}

#[cfg(not(feature = "e2e-test-hooks"))]
/// Shape of a passkey start answer with the values that legitimately differ removed.
fn shape(v: &Value) -> Value {
    fn walk(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                Value::Object(m.iter().map(|(k, v)| (k.clone(), walk(v))).collect())
            }
            Value::Array(a) => Value::Array(a.iter().map(walk).collect()),
            Value::String(_) => json!("<string>"),
            other => other.clone(),
        }
    }
    walk(v)
}

#[cfg(not(feature = "e2e-test-hooks"))]
#[tokio::test]
async fn passkey_start_ignores_username_in_production_builds() {
    let e = env().await;
    add(&e, "pat", true, false, true, false).await; // has a passkey
    add(&e, "pw", true, true, false, false).await; // password only
    let mut answers = Vec::new();
    for name in [Some("pat"), Some("pw"), Some("nobody"), None] {
        let body = name.map_or_else(|| json!({}), |n| json!({"username": n}));
        let (status, _, v) = post_json(&e.app, "/api/auth/passkey/start", None, None, &body).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["challenge_id", "options"]);
        assert_eq!(
            v["options"]["publicKey"]["allowCredentials"],
            json!([]),
            "{name:?}"
        );
        answers.push(shape(&v));
    }
    assert!(answers.windows(2).all(|w| w[0] == w[1]), "{answers:?}");
}

#[cfg(feature = "e2e-test-hooks")]
#[tokio::test]
async fn username_first_start_lists_credentials_under_hooks() {
    let e = env().await;
    let mut a = add(&e, "pat", true, false, true, false).await;
    let (_, _, v) = post_json(
        &e.app,
        "/api/auth/passkey/start",
        None,
        None,
        &json!({"username": "pat"}),
    )
    .await;
    assert_eq!(
        v["options"]["publicKey"]["allowCredentials"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let cred = a
        .passkey
        .as_mut()
        .unwrap()
        .0
        .do_authentication(
            e.st.config.public_url.clone(),
            serde_json::from_value(v["options"].clone()).unwrap(),
        )
        .unwrap();
    let (status, _, body) = post_json(
        &e.app,
        "/api/auth/passkey/finish",
        None,
        None,
        &json!({"challenge_id": v["challenge_id"], "credential": serde_json::to_value(&cred).unwrap()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn signin_routes_are_not_get() {
    let e = env().await;
    for p in ["passkey/start", "password", "totp", "recovery"] {
        let (status, _, _) = get(&e.app, &format!("/api/auth/{p}")).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{p}");
    }
}

#[tokio::test]
async fn previous_step_totp_accepted_then_replay_refused() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    // The code from the step just before this one: inside the allowed window.
    let previous = totp::code_at(a.secret.as_ref().unwrap(), e.now() - 30);
    let t1 = ticket(&e, &a).await;
    let (status, headers, body) = totp_step(&e.app, &t1, &previous).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(whoami(&e.app, &cookie_of(&headers)).await.0, StatusCode::OK);
    // The same code again, on a fresh ticket, is a replay.
    let t2 = ticket(&e, &a).await;
    let (status, headers, body) = totp_step(&e.app, &t2, &previous).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(!headers.contains_key(header::SET_COOKIE));
}

#[tokio::test]
async fn signed_in_session_gets_sudo_required_on_credential_route() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, false).await;
    let t = ticket(&e, &a).await;
    let (status, headers, body) = totp_step(&e.app, &t, &a.code(&e)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let cookie = cookie_of(&headers);
    let csrf = body["csrf_token"].as_str().unwrap();
    // Signing in does not open a sudo window: a credential change is refused
    // with `sudo_required`, not 401 (the session is fine) and not 200.
    for (uri, payload) in [
        ("/api/me/passkeys/start", json!({})),
        ("/api/me/totp/start", json!({})),
        ("/api/me/recovery-codes/regenerate", json!({})),
        (
            "/api/me/password",
            json!({"current_password": PASSWORD, "new_password": "another long passphrase"}),
        ),
    ] {
        let (status, _, body) = post_json(&e.app, uri, Some(&cookie), Some(csrf), &payload).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {body}");
        assert_eq!(body["error"], "sudo_required", "{uri}");
    }
}

#[tokio::test]
async fn recovery_ticket_db_error_is_500_not_401() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, true).await;
    let t = ticket(&e, &a).await;
    sqlx::query("DROP TABLE auth_challenges")
        .execute(&e.st.db)
        .await
        .unwrap();
    // The ticket cannot be looked up: that is a server fault, not a wrong code.
    let (status, headers, body) = recovery_step(&e.app, Some(&t), None, &a.codes[0]).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["error"], "internal");
    assert!(!headers.contains_key(header::SET_COOKIE));
    // The code was not spent.
    let mut c = e.st.db.acquire().await.unwrap();
    assert_eq!(recovery::remaining(&mut c, &a.id).await.unwrap(), 10);
}

#[tokio::test]
async fn recovery_audit_failure_keeps_the_code() {
    let e = env().await;
    let a = add(&e, "alice", true, true, false, true).await;
    common::block_audit(&e.st.db).await;
    let t = ticket(&e, &a).await;
    let (status, headers, body) = recovery_step(&e.app, Some(&t), None, &a.codes[0]).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(!headers.contains_key(header::SET_COOKIE));
    common::unblock_audit(&e.st.db).await;

    // Nothing committed: the ticket is still good and the same code signs in.
    let (status, headers, body) = recovery_step(&e.app, Some(&t), None, &a.codes[0]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["recovery_codes_left"], 9);
    assert_eq!(whoami(&e.app, &cookie_of(&headers)).await.0, StatusCode::OK);
}

#[tokio::test]
async fn recovery_signin_failing_after_the_spend_keeps_the_code_and_makes_no_session() {
    let e = env().await;
    let a = add(&e, "alice", false, false, true, true).await;
    // Only the sign-in row fails, so the code is spent and the session exists
    // when the failure hits: the whole transaction must still roll back.
    common::block_signin_audit(&e.st.db).await;
    let (status, ..) = recovery_step(&e.app, None, Some("alice"), &a.codes[0]).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    common::unblock_audit(&e.st.db).await;
    let live: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    assert_eq!(live, 0, "no session survives the rollback");

    let (status, _, body) = recovery_step(&e.app, None, Some("alice"), &a.codes[0]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["recovery_codes_left"], 9);
}

/// Which candidate a recovery attempt resolves to.
#[derive(Clone, Copy, Debug)]
enum Who {
    ByUsername,
    ByTicket,
    DisabledUser,
    UnknownUser,
}

#[tokio::test]
async fn wrong_recovery_code_is_counted_after_the_rollback() {
    for who in [
        Who::ByUsername,
        Who::ByTicket,
        Who::DisabledUser,
        Who::UnknownUser,
    ] {
        let e = env().await;
        let a = add(&e, "alice", true, true, false, true).await;
        if matches!(who, Who::DisabledUser) {
            let mut c = e.st.db.acquire().await.unwrap();
            let id = users::by_username(&mut c, "alice")
                .await
                .unwrap()
                .unwrap()
                .id;
            users::set_disabled(&mut c, &id, Some(e.now()))
                .await
                .unwrap();
        }
        let t = if matches!(who, Who::ByTicket) {
            Some(ticket(&e, &a).await)
        } else {
            None
        };
        let name = match who {
            Who::ByTicket => None,
            Who::UnknownUser => Some("nobody"),
            _ => Some("alice"),
        };
        for n in 1..lockout::MAX_FAILURES {
            let (status, ..) = recovery_step(&e.app, t.as_deref(), name, "AAAAA-AAAAA").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{who:?} failure {n}");
        }
        let fifth = recovery_step(&e.app, t.as_deref(), name, "AAAAA-AAAAA").await;
        assert_locked(&fifth);
        // Even a right code is refused while the address is locked.
        assert_locked(&recovery_step(&e.app, t.as_deref(), name, &a.codes[0]).await);
        let locked = audit_rows(&e)
            .await
            .into_iter()
            .filter(|(a, _)| a == "auth.locked")
            .count();
        assert_eq!(locked, 1, "{who:?}: one audit row for the lock");
    }
}
