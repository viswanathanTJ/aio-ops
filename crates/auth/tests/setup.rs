use aio_ops_auth::setup::{self, AllowlistDecision, SETUP_TOKEN_TTL_S};
use aio_ops_auth::{AuthError, Role, allowlist, users};
use aio_ops_db::sqlx::SqliteConnection;
use aio_ops_db::{open, sqlx::SqlitePool};

const NOW: i64 = 1_800_000_000;

async fn db() -> (tempfile::TempDir, SqlitePool) {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    (dir, pool)
}

/// What a v0.0.2 wizard stored; nothing in the app writes the column now.
async fn seed_v002_decision(c: &mut SqliteConnection, decision: &str) {
    aio_ops_db::sqlx::query("UPDATE setup_state SET allowlist_decision = ? WHERE id = 1")
        .bind(decision)
        .execute(c)
        .await
        .unwrap();
}

/// Every step done, so `complete` can succeed.
async fn fulfil(pool: &SqlitePool) {
    let mut c = pool.acquire().await.unwrap();
    let owner = users::create(&mut c, "owner", "Owner", None, Role::Owner, NOW)
        .await
        .unwrap();
    setup::set_owner(&mut c, &owner.id).await.unwrap();
    setup::mark_recovery_generated(&mut c, NOW).await.unwrap();
    setup::ack_recovery(&mut c, NOW).await.unwrap();
    setup::mark_kit_downloaded(&mut c, NOW).await.unwrap();
    aio_ops_db::sqlx::query(
        "INSERT INTO passkeys (id, user_id, credential_id, passkey, name, created_at) \
         VALUES ('p1', ?, x'01', '{}', 'k', 1)",
    )
    .bind(&owner.id)
    .execute(&mut *c)
    .await
    .unwrap();
}

#[tokio::test]
async fn token_lives_exactly_its_ttl_and_a_new_one_retires_the_old() {
    let (_d, pool) = db().await;
    let old = setup::issue_token(&pool, NOW).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    assert!(setup::check_token(&mut c, &old, NOW).await.unwrap());
    assert!(
        setup::check_token(&mut c, &old, NOW + SETUP_TOKEN_TTL_S - 1)
            .await
            .unwrap()
    );
    assert!(
        !setup::check_token(&mut c, &old, NOW + SETUP_TOKEN_TTL_S)
            .await
            .unwrap()
    );
    drop(c);
    let new = setup::issue_token(&pool, NOW + 5).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    assert!(!setup::check_token(&mut c, &old, NOW + 5).await.unwrap());
    assert!(setup::check_token(&mut c, &new, NOW + 5).await.unwrap());
    assert!(!setup::check_token(&mut c, "", NOW + 5).await.unwrap());
}

#[tokio::test]
async fn complete_succeeds_once_and_closes_setup() {
    let (_d, pool) = db().await;
    let token = setup::issue_token(&pool, NOW).await.unwrap();
    assert!(!setup::complete(&pool, "not-a-token", NOW).await.unwrap());
    assert!(
        !setup::complete(&pool, &token, NOW + SETUP_TOKEN_TTL_S)
            .await
            .unwrap()
    );
    let mut c = pool.acquire().await.unwrap();
    assert!(!setup::is_complete(&mut c).await.unwrap());
    drop(c);
    fulfil(&pool).await;

    assert!(setup::complete(&pool, &token, NOW + 1).await.unwrap());
    assert!(!setup::complete(&pool, &token, NOW + 2).await.unwrap());
    let mut c = pool.acquire().await.unwrap();
    assert!(setup::is_complete(&mut c).await.unwrap());
    assert!(!setup::check_token(&mut c, &token, NOW + 2).await.unwrap());
    assert_eq!(
        setup::state(&mut c).await.unwrap().completed_at,
        Some(NOW + 1)
    );
    drop(c);
    assert!(matches!(
        setup::issue_token(&pool, NOW + 3).await,
        Err(AuthError::Conflict(_))
    ));
}

#[tokio::test]
async fn regenerating_clears_ack_and_kit_and_acks_have_prerequisites() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    let owner = users::create(&mut c, "owner", "Owner", None, Role::Owner, NOW)
        .await
        .unwrap();
    setup::set_owner(&mut c, &owner.id).await.unwrap();
    seed_v002_decision(&mut c, "ranges").await;

    assert!(!setup::ack_recovery(&mut c, NOW).await.unwrap());
    setup::mark_recovery_generated(&mut c, NOW).await.unwrap();
    assert!(!setup::mark_kit_downloaded(&mut c, NOW).await.unwrap());
    assert!(setup::ack_recovery(&mut c, NOW + 1).await.unwrap());
    assert!(setup::mark_kit_downloaded(&mut c, NOW + 2).await.unwrap());
    let s = setup::state(&mut c).await.unwrap();
    assert_eq!(s.owner_user_id.as_deref(), Some(owner.id.as_str()));
    assert_eq!(s.allowlist_decision, Some(AllowlistDecision::Ranges));
    assert_eq!(
        (
            s.recovery_generated_at,
            s.recovery_ack_at,
            s.kit_downloaded_at
        ),
        (Some(NOW), Some(NOW + 1), Some(NOW + 2))
    );

    setup::mark_recovery_generated(&mut c, NOW + 3)
        .await
        .unwrap();
    let s = setup::state(&mut c).await.unwrap();
    assert_eq!(
        (
            s.recovery_generated_at,
            s.recovery_ack_at,
            s.kit_downloaded_at
        ),
        (Some(NOW + 3), None, None)
    );
}

#[tokio::test]
async fn allowlist_storage_round_trip() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    let net = allowlist::parse_entry("203.0.113.9/24").unwrap();
    let e = allowlist::add(&mut c, net, Some("office"), "setup", NOW)
        .await
        .unwrap();
    assert_eq!(e.cidr, "203.0.113.0/24");
    assert!(matches!(
        allowlist::add(&mut c, net, None, "setup", NOW).await,
        Err(AuthError::Conflict(_))
    ));
    let other = allowlist::parse_entry("198.51.100.7").unwrap();
    allowlist::add(&mut c, other, None, "u1", NOW + 1)
        .await
        .unwrap();
    let list = allowlist::list(&mut c).await.unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0], e);

    assert_eq!(
        allowlist::remove_created_by(&mut c, "setup").await.unwrap(),
        1
    );
    assert!(!allowlist::remove(&mut c, &e.id).await.unwrap());
    assert!(allowlist::remove_cidr(&mut c, other).await.unwrap());
    assert!(!allowlist::remove_cidr(&mut c, other).await.unwrap());
    assert!(allowlist::list(&mut c).await.unwrap().is_empty());
}

#[tokio::test]
async fn complete_rechecks_every_step_at_commit() {
    let (_d, pool) = db().await;
    let token = setup::issue_token(&pool, NOW).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let owner = users::create(&mut c, "owner", "Owner", None, Role::Owner, NOW)
        .await
        .unwrap();
    setup::set_owner(&mut c, &owner.id).await.unwrap();
    setup::mark_recovery_generated(&mut c, NOW).await.unwrap();
    setup::ack_recovery(&mut c, NOW).await.unwrap();
    setup::mark_kit_downloaded(&mut c, NOW).await.unwrap();
    // No passkey yet: the caller's own check is not the only guard.
    assert!(!setup::complete(&pool, &token, NOW + 1).await.unwrap());

    aio_ops_db::sqlx::query(
        "INSERT INTO passkeys (id, user_id, credential_id, passkey, name, created_at) \
         VALUES ('p1', ?, x'01', '{}', 'k', 1)",
    )
    .bind(&owner.id)
    .execute(&mut *c)
    .await
    .unwrap();
    let st = setup::state(&mut c).await.unwrap();
    assert_eq!(setup::missing_step(&st, 1), None, "the check would pass");
    assert!(setup::can_finish(&mut c, &owner.id).await.unwrap());
    assert!(!setup::can_finish(&mut c, "someone-else").await.unwrap());

    // A concurrent regenerate clears ack and kit between check and commit.
    setup::mark_recovery_generated(&mut c, NOW + 2)
        .await
        .unwrap();
    assert!(!setup::complete(&pool, &token, NOW + 3).await.unwrap());
    assert!(!setup::is_complete(&mut c).await.unwrap());
    assert!(
        setup::check_token(&mut c, &token, NOW + 3).await.unwrap(),
        "token unspent"
    );

    setup::ack_recovery(&mut c, NOW + 4).await.unwrap();
    setup::mark_kit_downloaded(&mut c, NOW + 4).await.unwrap();
    assert!(setup::complete(&pool, &token, NOW + 5).await.unwrap());
}

#[tokio::test]
async fn missing_step_names_the_first_gap() {
    let mut st = aio_ops_auth::setup::SetupState {
        completed_at: None,
        owner_user_id: None,
        allowlist_decision: None,
        recovery_generated_at: None,
        recovery_ack_at: None,
        kit_downloaded_at: None,
    };
    assert_eq!(
        setup::missing_step(&st, 0),
        Some("Create the owner account first.")
    );
    st.owner_user_id = Some("u".into());
    assert_eq!(setup::missing_step(&st, 0), Some("Add a passkey first."));
    assert_eq!(
        setup::missing_step(&st, 1),
        Some("Save your recovery codes first.")
    );
    st.recovery_generated_at = Some(1);
    assert_eq!(
        setup::missing_step(&st, 1),
        Some("Save your recovery codes first.")
    );
    st.recovery_ack_at = Some(1);
    assert_eq!(
        setup::missing_step(&st, 1),
        Some("Download your recovery kit first.")
    );
    st.kit_downloaded_at = Some(1);
    assert_eq!(setup::missing_step(&st, 1), None, "no allowlist step");
    st.allowlist_decision = Some(AllowlistDecision::Skipped);
    assert_eq!(
        setup::missing_step(&st, 1),
        None,
        "a v0.0.2 decision changes nothing"
    );
}
