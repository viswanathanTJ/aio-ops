use aio_ops_auth::{
    AuthError, Role, User,
    challenges::{self, ChallengeKind},
    passkeys::{self, PasskeyService},
    users,
};
use aio_ops_db::{open, sqlx::SqlitePool};
use serde_json::Value;
use url::Url;
use webauthn_authenticator_rs::{WebauthnAuthenticator, softpasskey::SoftPasskey};
use webauthn_rs::prelude::{
    DiscoverableAuthentication, PublicKeyCredential, RegisterPublicKeyCredential, WebauthnBuilder,
};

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

async fn register(
    svc: &PasskeyService,
    pool: &SqlitePool,
    user: &User,
    key: &mut SoftPasskey,
    name: Option<&str>,
) -> passkeys::PasskeyInfo {
    let (cid, ccr) = svc.start_registration(pool, user, NOW).await.unwrap();
    let cred = key.do_registration(origin(), ccr).unwrap();
    svc.finish_registration(pool, &cid, &user.id, &cred, name, NOW + 1)
        .await
        .unwrap()
}

#[tokio::test]
async fn register_then_username_first_signin() {
    let (_d, pool, svc, user) = setup().await;
    let mut key = SoftPasskey::new(true);
    let info = register(&svc, &pool, &user, &mut key, Some("  Laptop  ")).await;
    assert_eq!(info.name, "Laptop");
    assert_eq!(info.last_used_at, None);

    let (cid, rcr) = svc
        .start_authentication(&pool, Some("Owner"), NOW + 10)
        .await
        .unwrap();
    assert_eq!(rcr.public_key.allow_credentials.len(), 1);
    let cred = key.do_authentication(origin(), rcr).unwrap();
    let (who, used) = svc
        .finish_authentication(&pool, &cid, &cred, NOW + 11)
        .await
        .unwrap();
    assert_eq!(who.id, user.id);
    assert_eq!(used.id, info.id);
    assert_eq!(used.last_used_at, Some(NOW + 11));
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(
        passkeys::list(&mut c, &user.id).await.unwrap()[0].last_used_at,
        Some(NOW + 11)
    );
}

#[tokio::test]
async fn default_name_and_cap() {
    let (_d, pool, svc, user) = setup().await;
    let a = register(&svc, &pool, &user, &mut SoftPasskey::new(true), None).await;
    assert_eq!(a.name, "Passkey");
    let long = "é".repeat(100);
    let b = register(&svc, &pool, &user, &mut SoftPasskey::new(true), Some(&long)).await;
    assert_eq!(b.name.chars().count(), 64);
}

#[tokio::test]
async fn registration_options_request_resident_key_and_uv() {
    let (_d, pool, svc, user) = setup().await;
    let (_cid, ccr) = svc.start_registration(&pool, &user, NOW).await.unwrap();
    let json: Value = serde_json::to_value(&ccr).unwrap();
    let sel = &json["publicKey"]["authenticatorSelection"];
    assert_eq!(sel["residentKey"], "preferred");
    assert_eq!(sel["userVerification"], "required");
    assert_eq!(sel["requireResidentKey"], false);
    assert_eq!(json["publicKey"]["rp"]["id"], "localhost");
    assert_eq!(json["publicKey"]["rp"]["name"], "AIO Ops");
}

#[tokio::test]
async fn second_registration_excludes_first() {
    let (_d, pool, svc, user) = setup().await;
    let (_c, first) = svc.start_registration(&pool, &user, NOW).await.unwrap();
    assert!(
        first
            .public_key
            .exclude_credentials
            .is_none_or(|v| v.is_empty())
    );
    register(&svc, &pool, &user, &mut SoftPasskey::new(true), None).await;
    let (_c, second) = svc.start_registration(&pool, &user, NOW).await.unwrap();
    assert_eq!(second.public_key.exclude_credentials.unwrap().len(), 1);
}

#[tokio::test]
async fn discoverable_start_has_no_allow_list_or_mediation() {
    let (_d, pool, svc, _u) = setup().await;
    let (cid, rcr) = svc.start_authentication(&pool, None, NOW).await.unwrap();
    assert!(rcr.public_key.allow_credentials.is_empty());
    assert!(rcr.mediation.is_none());
    let json: Value = serde_json::to_value(&rcr).unwrap();
    assert!(json.get("mediation").is_none());
    assert_eq!(json["publicKey"]["userVerification"], "required");
    let mut c = pool.acquire().await.unwrap();
    assert!(
        challenges::get(&mut c, &cid, ChallengeKind::PasskeyDiscover, NOW)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn unknown_username_gets_discoverable_challenge() {
    let (_d, pool, svc, _u) = setup().await;
    // A user without passkeys, an unknown name and an invalid name all look alike.
    for name in ["owner", "nobody", "!!"] {
        let (cid, rcr) = svc
            .start_authentication(&pool, Some(name), NOW)
            .await
            .unwrap();
        assert!(rcr.public_key.allow_credentials.is_empty(), "{name}");
        let mut c = pool.acquire().await.unwrap();
        assert!(
            challenges::get(&mut c, &cid, ChallengeKind::PasskeyDiscover, NOW)
                .await
                .unwrap()
                .is_some()
        );
    }
}

#[tokio::test]
async fn challenge_replay_rejected() {
    let (_d, pool, svc, user) = setup().await;
    let mut key = SoftPasskey::new(true);
    register(&svc, &pool, &user, &mut key, None).await;
    let (cid, rcr) = svc
        .start_authentication(&pool, Some("owner"), NOW)
        .await
        .unwrap();
    let cred = key.do_authentication(origin(), rcr).unwrap();
    svc.finish_authentication(&pool, &cid, &cred, NOW + 1)
        .await
        .unwrap();
    let again = svc.finish_authentication(&pool, &cid, &cred, NOW + 2).await;
    assert!(matches!(again, Err(AuthError::Mismatch)));
}

#[tokio::test]
async fn expired_or_wrong_kind_challenge_rejected() {
    let (_d, pool, svc, user) = setup().await;
    let mut key = SoftPasskey::new(true);
    register(&svc, &pool, &user, &mut key, None).await;
    let (cid, rcr) = svc
        .start_authentication(&pool, Some("owner"), NOW)
        .await
        .unwrap();
    let cred = key.do_authentication(origin(), rcr).unwrap();
    let late = svc
        .finish_authentication(&pool, &cid, &cred, NOW + 301)
        .await;
    assert!(matches!(late, Err(AuthError::Mismatch)));
}

#[tokio::test]
async fn reauth_rejects_other_users_key() {
    let (_d, pool, svc, user) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let other = users::create(&mut c, "second", "Second", None, Role::Operator, 1)
        .await
        .unwrap();
    drop(c);
    let mut mine = SoftPasskey::new(true);
    let mut theirs = SoftPasskey::new(true);
    register(&svc, &pool, &user, &mut mine, None).await;
    register(&svc, &pool, &other, &mut theirs, None).await;

    // The right key passes.
    let (cid, rcr) = svc.start_reauth(&pool, &user.id, NOW).await.unwrap();
    let cred = mine.do_authentication(origin(), rcr).unwrap();
    svc.finish_reauth(&pool, &cid, &user.id, &cred, NOW + 1)
        .await
        .unwrap();

    // The other user's key signs this very challenge, listed as if it were allowed,
    // and still fails: it is not one of this user's passkeys.
    let (cid, rcr) = svc.start_reauth(&pool, &user.id, NOW).await.unwrap();
    let (_other_cid, mut forged) = svc.start_reauth(&pool, &other.id, NOW).await.unwrap();
    forged.public_key.challenge = rcr.public_key.challenge.clone();
    let cred = theirs.do_authentication(origin(), forged).unwrap();
    let res = svc
        .finish_reauth(&pool, &cid, &user.id, &cred, NOW + 1)
        .await;
    assert!(matches!(res, Err(AuthError::Mismatch)));

    // A challenge started for one user cannot be finished as another.
    let (cid, rcr) = svc.start_reauth(&pool, &user.id, NOW).await.unwrap();
    let cred = mine.do_authentication(origin(), rcr).unwrap();
    let res = svc
        .finish_reauth(&pool, &cid, &other.id, &cred, NOW + 1)
        .await;
    assert!(matches!(res, Err(AuthError::Mismatch)));
}

#[tokio::test]
async fn reauth_without_passkeys_is_not_found() {
    let (_d, pool, svc, user) = setup().await;
    let res = svc.start_reauth(&pool, &user.id, NOW).await;
    assert!(matches!(res, Err(AuthError::NotFound)));
}

#[tokio::test]
async fn delete_and_count() {
    let (_d, pool, svc, user) = setup().await;
    let a = register(&svc, &pool, &user, &mut SoftPasskey::new(true), Some("A")).await;
    register(&svc, &pool, &user, &mut SoftPasskey::new(true), Some("B")).await;
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(passkeys::count(&mut c, &user.id).await.unwrap(), 2);

    let renamed = passkeys::rename(&mut c, &user.id, &a.id, " Phone ")
        .await
        .unwrap();
    assert_eq!(renamed.name, "Phone");
    assert!(matches!(
        passkeys::rename(&mut c, &user.id, &a.id, "  ").await,
        Err(AuthError::Validation(_))
    ));
    assert!(matches!(
        passkeys::rename(&mut c, "01ARZ3NDEKTSV4RRFFQ69G5FAV", &a.id, "x").await,
        Err(AuthError::NotFound)
    ));

    assert!(
        !passkeys::delete(&mut c, "01ARZ3NDEKTSV4RRFFQ69G5FAV", &a.id)
            .await
            .unwrap()
    );
    assert!(passkeys::delete(&mut c, &user.id, &a.id).await.unwrap());
    assert!(!passkeys::delete(&mut c, &user.id, &a.id).await.unwrap());
    assert_eq!(passkeys::count(&mut c, &user.id).await.unwrap(), 1);
    passkeys::delete_all_for_user(&mut c, &user.id)
        .await
        .unwrap();
    assert_eq!(passkeys::count(&mut c, &user.id).await.unwrap(), 0);
}

#[test]
fn browser_json_shapes_deserialize() {
    let reg = include_str!("fixtures/simplewebauthn-registration.json");
    let reg: RegisterPublicKeyCredential = serde_json::from_str(reg).unwrap();
    assert_eq!(reg.type_, "public-key");
    assert_eq!(reg.raw_id.len(), 32);
    assert_eq!(reg.response.transports.as_ref().unwrap().len(), 2);
    assert_eq!(reg.extensions.cred_props.unwrap().rk, Some(true));

    let auth = include_str!("fixtures/simplewebauthn-authentication.json");
    let auth: PublicKeyCredential = serde_json::from_str(auth).unwrap();
    assert_eq!(auth.get_user_unique_id().unwrap().len(), 16);
    assert_eq!(auth.get_credential_id().len(), 32);
}

#[test]
fn discoverable_state_serializes() {
    let wa = WebauthnBuilder::new("localhost", &origin())
        .unwrap()
        .build()
        .unwrap();
    let (_rcr, state) = wa.start_discoverable_authentication().unwrap();
    let v = serde_json::to_value(&state).unwrap();
    let back: DiscoverableAuthentication = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(serde_json::to_value(&back).unwrap(), v);
}

#[tokio::test]
async fn stored_discoverable_state_round_trips() {
    let (_d, pool, svc, _u) = setup().await;
    let (cid, _rcr) = svc.start_authentication(&pool, None, NOW).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let (_uid, state) = challenges::take(&mut c, &cid, ChallengeKind::PasskeyDiscover, NOW)
        .await
        .unwrap()
        .unwrap();
    let _: DiscoverableAuthentication = serde_json::from_value(state).unwrap();
}

#[tokio::test]
async fn rolled_back_registration_leaves_the_challenge_consumed() {
    let (_d, pool, svc, user) = setup().await;
    let (cid, ccr) = svc.start_registration(&pool, &user, NOW).await.unwrap();
    let cred = SoftPasskey::new(true)
        .do_registration(origin(), ccr)
        .unwrap();

    // The handler contract: verify (consuming the challenge) on the pool,
    // then store inside a transaction that fails and rolls back.
    let verified = svc
        .verify_registration(&pool, &cid, &user.id, &cred, NOW + 1)
        .await
        .unwrap();
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    svc.finish_registration_in(&mut tx, verified, &user.id, None, NOW + 1)
        .await
        .unwrap();
    tx.rollback().await.unwrap();

    let mut c = pool.acquire().await.unwrap();
    assert!(passkeys::list(&mut c, &user.id).await.unwrap().is_empty());
    drop(c);
    let replay = svc
        .verify_registration(&pool, &cid, &user.id, &cred, NOW + 2)
        .await;
    assert!(matches!(replay, Err(AuthError::Mismatch)));
}
