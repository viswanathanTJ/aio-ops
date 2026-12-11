//! Passkey diagnostics (spec §11.4): rejections are logged by variant name
//! only, and re-auth options carry no transports filter.

use std::{
    fmt::Write as _,
    sync::{Arc, Mutex},
};

use aio_ops_auth::{
    AuthError, Role, User,
    passkeys::{PasskeyInfo, PasskeyService},
    users,
};
use aio_ops_db::{open, sqlx::SqlitePool};
use serde_json::Value;
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};
use url::Url;
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs_proto::AuthenticatorTransport;

const NOW: i64 = 1_800_000_000;

fn origin() -> Url {
    Url::parse("http://localhost:8484").unwrap()
}

async fn setup() -> (tempfile::TempDir, SqlitePool, PasskeyService, User) {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let u = users::create(&mut c, "owner", "Owner", None, Role::Owner, 1)
        .await
        .unwrap();
    drop(c);
    (dir, pool, PasskeyService::new(&origin()).unwrap(), u)
}

/// Registers `key` for `user`. With `transports`, the browser's response
/// claims them (they are outside the signed attestation, so it still verifies).
async fn register(
    svc: &PasskeyService,
    pool: &SqlitePool,
    user: &User,
    key: &mut SoftPasskey,
    transports: Option<Vec<AuthenticatorTransport>>,
) -> PasskeyInfo {
    let (cid, ccr) = svc.start_registration(pool, user, NOW).await.unwrap();
    let mut cred = key.do_registration(origin(), ccr).unwrap();
    cred.response.transports = transports;
    svc.finish_registration(pool, &cid, &user.id, &cred, None, NOW + 1)
        .await
        .unwrap()
}

/// A minimal subscriber that keeps each event as one line:
/// `target=<target>\t<field>=<value>\t...`. Tabs separate fields so a value
/// with spaces is read whole.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<String>>>);

impl Capture {
    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

struct Line(String);

impl Visit for Line {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let _ = write!(self.0, "\t{}={value:?}", field.name());
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        let _ = write!(self.0, "\t{}={value}", field.name());
    }
}

impl Subscriber for Capture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut line = Line(format!("target={}", event.metadata().target()));
        event.record(&mut line);
        self.0.lock().unwrap().push(line.0);
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// The whole value of `<name>=` in a captured line.
fn field<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split('\t')
        .find_map(|f| f.strip_prefix(name)?.strip_prefix('='))
}

#[tokio::test]
async fn finish_auth_logs_variant_without_material() {
    let capture = Capture::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let (_d, pool, svc, user) = setup().await;
    let mut key = SoftPasskey::new(true);
    register(&svc, &pool, &user, &mut key, None).await;
    let (cid, rcr) = svc
        .start_authentication(&pool, Some("owner"), NOW + 10)
        .await
        .unwrap();
    let mut cred = key.do_authentication(origin(), rcr).unwrap();
    let last = cred.response.signature.len() - 1;
    cred.response.signature[last] ^= 0x01;

    let res = svc
        .finish_authentication(&pool, &cid, &cred, NOW + 11)
        .await;
    assert!(matches!(res, Err(AuthError::Mismatch)));

    let json: Value = serde_json::to_value(&cred).unwrap();
    let cred_id = json["id"].as_str().unwrap();
    let raw_id = json["rawId"].as_str().unwrap();
    let client_data = json["response"]["clientDataJSON"].as_str().unwrap();
    assert!(!cred_id.is_empty() && !client_data.is_empty());

    let lines = capture.lines();
    let hits: Vec<&String> = lines
        .iter()
        .filter(|l| l.starts_with("target=aio_ops::webauthn\t"))
        .collect();
    assert_eq!(hits.len(), 1, "one webauthn warning, got {lines:?}");
    let line = hits[0];
    assert_eq!(field(line, "op"), Some("finish_authentication"), "{line}");
    let variant = field(line, "variant").expect("a variant field");
    assert!(
        !variant.is_empty() && variant.chars().all(|c| c.is_ascii_alphabetic()),
        "bare variant name, got {variant:?}"
    );
    assert!(line.contains("passkey check failed"), "{line}");
    // Only our own events are under test; webauthn-rs's debug output is not.
    for l in lines.iter().filter(|l| l.starts_with("target=aio_ops")) {
        for secret in [cred_id, raw_id, client_data] {
            assert!(!l.contains(secret), "log leaks material: {l}");
        }
    }
}

#[tokio::test]
async fn reauth_options_have_no_transports() {
    let (_d, pool, svc, user) = setup().await;
    let mut key = SoftPasskey::new(true);
    register(
        &svc,
        &pool,
        &user,
        &mut key,
        Some(vec![AuthenticatorTransport::Internal]),
    )
    .await;

    // Control: the stored credential really carries transports, and the
    // username-first sign-in (left as webauthn-rs builds it) lists them.
    let (_cid, signin) = svc
        .start_authentication(&pool, Some("owner"), NOW + 5)
        .await
        .unwrap();
    let signin = serde_json::to_string(&signin).unwrap();
    assert!(signin.contains("\"transports\""), "{signin}");

    let (cid, rcr) = svc.start_reauth(&pool, &user.id, NOW + 10).await.unwrap();
    assert_eq!(rcr.public_key.allow_credentials.len(), 1);
    let json = serde_json::to_string(&rcr).unwrap();
    assert!(!json.contains("\"transports\""), "{json}");

    // Stripping the hint does not break the ceremony.
    let cred = key.do_authentication(origin(), rcr).unwrap();
    svc.finish_reauth(&pool, &cid, &user.id, &cred, NOW + 11)
        .await
        .unwrap();
}

#[tokio::test]
async fn discoverable_signin_options_unchanged() {
    let (_d, pool, svc, user) = setup().await;
    register(
        &svc,
        &pool,
        &user,
        &mut SoftPasskey::new(true),
        Some(vec![AuthenticatorTransport::Internal]),
    )
    .await;
    let (_cid, rcr) = svc.start_authentication(&pool, None, NOW).await.unwrap();
    let json = serde_json::to_string(&rcr).unwrap();
    assert!(json.contains("\"allowCredentials\":[]"), "{json}");
    assert!(!json.contains("\"transports\""), "{json}");
    assert!(rcr.mediation.is_none());
}
