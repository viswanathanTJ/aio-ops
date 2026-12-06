use aio_ops_auth::{
    AuthError, Role,
    invites::{self, ClaimState, INVITE_TTL_S, InviteStatus, Lookup},
    token::hash_token,
    users,
};
use aio_ops_db::{
    open,
    sqlx::{self, SqlitePool},
};
use url::Url;

const NOW: i64 = 1_800_000_000;

async fn setup() -> (tempfile::TempDir, SqlitePool, String) {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    let mut c = pool.acquire().await.unwrap();
    let u = users::create(&mut c, "owner", "Owner", None, Role::Owner, 1)
        .await
        .unwrap();
    (dir, pool, u.id)
}

async fn make(pool: &SqlitePool, by: &str, role: Role) -> (String, invites::Invite) {
    let mut c = pool.acquire().await.unwrap();
    invites::create(&mut c, role, None, by, NOW).await.unwrap()
}

#[tokio::test]
async fn create_hashes_the_token_and_link_has_it() {
    let (_d, pool, by) = setup().await;
    let (token, inv) = make(&pool, &by, Role::Operator).await;
    assert_eq!(inv.expires_at, NOW + INVITE_TTL_S);
    assert_eq!(inv.role, Role::Operator);
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM invites WHERE id = ?")
        .bind(&inv.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, hash_token(&token).to_vec());
    let base = Url::parse("https://ops.example.com").unwrap();
    assert_eq!(
        invites::link(&base, &token).as_str(),
        format!("https://ops.example.com/invite?token={token}")
    );
}

#[tokio::test]
async fn owner_invite_rejected() {
    let (_d, pool, by) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let err = invites::create(&mut c, Role::Owner, None, &by, NOW)
        .await
        .unwrap_err();
    assert!(
        matches!(err, AuthError::Validation(m) if m == "Invites are for operators and viewers.")
    );
}

#[tokio::test]
async fn email_validation_cases() {
    assert_eq!(invites::validate_email("a@b").unwrap(), "a@b");
    assert_eq!(invites::validate_email(" a@b ").unwrap(), "a@b");
    let long = format!("{}@b", "a".repeat(253));
    assert_eq!(long.chars().count(), 255);
    for bad in ["a", "a@", "@b", "a@@b", "a b@c", long.as_str()] {
        let err = invites::validate_email(bad).unwrap_err();
        assert!(
            matches!(err, AuthError::Validation(m) if m == "Enter a valid email address or leave it empty."),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn create_stores_trimmed_email_and_rejects_bad_one() {
    let (_d, pool, by) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (_t, inv) = invites::create(&mut c, Role::Viewer, Some(" a@b "), &by, NOW)
        .await
        .unwrap();
    assert_eq!(inv.email.as_deref(), Some("a@b"));
    assert!(matches!(
        invites::create(&mut c, Role::Viewer, Some("nope"), &by, NOW).await,
        Err(AuthError::Validation(_))
    ));
}

#[tokio::test]
async fn lookup_states() {
    let (_d, pool, by) = setup().await;
    let (token, inv) = make(&pool, &by, Role::Viewer).await;
    let mut c = pool.acquire().await.unwrap();
    assert!(matches!(
        invites::lookup(&mut c, "nope", NOW).await.unwrap(),
        Lookup::Unknown
    ));
    assert!(matches!(
        invites::lookup(&mut c, &token, NOW + 1).await.unwrap(),
        Lookup::Live(i) if i.id == inv.id
    ));
    assert!(matches!(
        invites::lookup(&mut c, &token, inv.expires_at).await.unwrap(),
        Lookup::Expired(i) if i.id == inv.id
    ));
    assert_eq!(inv.status(NOW), InviteStatus::Pending);
    assert_eq!(inv.status(inv.expires_at), InviteStatus::Expired);
    invites::claim(&mut c, &inv.id, "newbie", "New", None, NOW)
        .await
        .unwrap();
    invites::complete(&mut c, &inv.id, NOW + 1).await.unwrap();
    assert!(matches!(
        invites::lookup(&mut c, &token, NOW + 2).await.unwrap(),
        Lookup::Unknown
    ));
}

#[tokio::test]
async fn claim_creates_disabled_user_with_invite_role() {
    let (_d, pool, by) = setup().await;
    let (token, inv) = make(&pool, &by, Role::Viewer).await;
    let mut c = pool.acquire().await.unwrap();
    let user = invites::claim(&mut c, &inv.id, " NewBie ", "New", Some("n@x"), NOW)
        .await
        .unwrap();
    assert_eq!(user.username, "newbie");
    assert_eq!(user.role, Role::Viewer);
    assert_eq!(user.email.as_deref(), Some("n@x"));
    assert_eq!(user.disabled_at, Some(NOW));
    assert!(invites::is_pending(&mut c, &user.id).await.unwrap());
    let Lookup::Live(i) = invites::lookup(&mut c, &token, NOW).await.unwrap() else {
        panic!("claimed invite is still live until completed");
    };
    assert_eq!(i.user_id.as_deref(), Some(user.id.as_str()));
    assert_eq!(i.status(NOW), InviteStatus::Claimed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_claims_one_wins() {
    let (_d, pool, by) = setup().await;
    let (_t, inv) = make(&pool, &by, Role::Operator).await;
    let before = {
        let mut c = pool.acquire().await.unwrap();
        users::list(&mut c).await.unwrap().len()
    };
    let mut tasks = Vec::new();
    for name in ["first", "second"] {
        let (pool, id) = (pool.clone(), inv.id.clone());
        tasks.push(tokio::spawn(async move {
            let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
            let r = invites::claim(&mut tx, &id, name, "N", None, NOW).await;
            if r.is_ok() {
                tx.commit().await.unwrap();
            }
            r
        }));
    }
    let (mut ok, mut conflict) = (0, 0);
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(AuthError::Conflict(m)) if m == "This invite is already being used." => {
                conflict += 1;
            }
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert_eq!((ok, conflict), (1, 1));
    let mut c = pool.acquire().await.unwrap();
    assert_eq!(users::list(&mut c).await.unwrap().len(), before + 1);
}

#[tokio::test]
async fn claim_duplicate_username_conflicts_and_leaves_invite_unclaimed() {
    let (_d, pool, by) = setup().await;
    let (_t, inv) = make(&pool, &by, Role::Viewer).await;
    let mut c = pool.acquire().await.unwrap();
    let err = invites::claim(&mut c, &inv.id, "Owner", "Dup", None, NOW)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Conflict(m) if m == "That username is taken."));
    let open = invites::list_open(&mut c).await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].user_id, None);
    invites::claim(&mut c, &inv.id, "fresh", "Fresh", None, NOW)
        .await
        .unwrap();
}

#[tokio::test]
async fn claim_after_expiry_conflicts() {
    let (_d, pool, by) = setup().await;
    let (_t, inv) = make(&pool, &by, Role::Viewer).await;
    let mut c = pool.acquire().await.unwrap();
    let err = invites::claim(&mut c, &inv.id, "late", "Late", None, inv.expires_at)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Conflict(_)));
    assert!(users::by_username(&mut c, "late").await.unwrap().is_none());
}

#[tokio::test]
async fn complete_enables_user_and_is_single_use() {
    let (_d, pool, by) = setup().await;
    let (_t, inv) = make(&pool, &by, Role::Operator).await;
    let mut c = pool.acquire().await.unwrap();
    let user = invites::claim(&mut c, &inv.id, "newbie", "New", None, NOW)
        .await
        .unwrap();
    let done = invites::complete(&mut c, &inv.id, NOW + 5).await.unwrap();
    assert_eq!(done.id, user.id);
    assert_eq!(done.disabled_at, None);
    assert!(!invites::is_pending(&mut c, &user.id).await.unwrap());
    assert!(invites::list_open(&mut c).await.unwrap().is_empty());
    let err = invites::complete(&mut c, &inv.id, NOW + 6)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Conflict(m) if m == "This invite can no longer be used."));
}

#[tokio::test]
async fn complete_after_expiry_conflicts() {
    let (_d, pool, by) = setup().await;
    let (_t, inv) = make(&pool, &by, Role::Operator).await;
    let mut c = pool.acquire().await.unwrap();
    let user = invites::claim(&mut c, &inv.id, "newbie", "New", None, NOW)
        .await
        .unwrap();
    let err = invites::complete(&mut c, &inv.id, inv.expires_at)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Conflict(_)));
    let still = users::by_id(&mut c, &user.id).await.unwrap().unwrap();
    assert!(still.disabled_at.is_some());
}

#[tokio::test]
async fn revoke_deletes_pending_user_but_not_accepted_user() {
    let (_d, pool, by) = setup().await;
    let (_t1, pending) = make(&pool, &by, Role::Viewer).await;
    let (_t2, accepted) = make(&pool, &by, Role::Viewer).await;
    let (_t3, unclaimed) = make(&pool, &by, Role::Viewer).await;
    let mut c = pool.acquire().await.unwrap();
    let p = invites::claim(&mut c, &pending.id, "pend", "P", None, NOW)
        .await
        .unwrap();
    let a = invites::claim(&mut c, &accepted.id, "acc", "A", None, NOW)
        .await
        .unwrap();
    invites::complete(&mut c, &accepted.id, NOW + 1)
        .await
        .unwrap();

    assert!(invites::revoke(&mut c, &pending.id).await.unwrap());
    assert!(users::by_id(&mut c, &p.id).await.unwrap().is_none());
    assert!(invites::revoke(&mut c, &accepted.id).await.unwrap());
    assert!(users::by_id(&mut c, &a.id).await.unwrap().is_some());
    assert!(invites::revoke(&mut c, &unclaimed.id).await.unwrap());
    assert!(!invites::revoke(&mut c, &unclaimed.id).await.unwrap());
    assert!(invites::list_open(&mut c).await.unwrap().is_empty());
}

#[tokio::test]
async fn claim_with_a_reserved_username_is_a_validation_error_and_leaves_the_invite_open() {
    let (_d, pool, by) = setup().await;
    let (_t, inv) = make(&pool, &by, Role::Viewer).await;
    let mut c = pool.acquire().await.unwrap();
    for name in ["system", "CLI", "anonymous"] {
        let err = invites::claim(&mut c, &inv.id, name, "X", None, NOW)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::Validation(_)), "{name}: {err:?}");
    }
    invites::claim(&mut c, &inv.id, "fine", "X", None, NOW)
        .await
        .expect("the invite is still unclaimed");
}

#[tokio::test]
async fn complete_on_an_unclaimed_invite_conflicts() {
    let (_d, pool, by) = setup().await;
    let (_t, inv) = make(&pool, &by, Role::Viewer).await;
    let mut c = pool.acquire().await.unwrap();
    let err = invites::complete(&mut c, &inv.id, NOW + 1)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Conflict(m) if m == "This invite can no longer be used."));
    assert_eq!(invites::list_open(&mut c).await.unwrap().len(), 1);
}

#[tokio::test]
async fn removing_a_pending_user_cascades_to_its_invite() {
    let (_d, pool, by) = setup().await;
    let (token, inv) = make(&pool, &by, Role::Viewer).await;
    let mut c = pool.acquire().await.unwrap();
    let user = invites::claim(&mut c, &inv.id, "pend", "P", None, NOW)
        .await
        .unwrap();
    users::delete(&mut c, &user.id).await.unwrap();
    assert!(invites::list_open(&mut c).await.unwrap().is_empty());
    assert!(matches!(
        invites::lookup(&mut c, &token, NOW).await.unwrap(),
        Lookup::Unknown
    ));
}

#[test]
fn link_keeps_a_public_url_sub_path() {
    for base in [
        "https://ops.example.com/panel",
        "https://ops.example.com/panel/",
    ] {
        let base = Url::parse(base).unwrap();
        assert_eq!(
            invites::link(&base, "t0k").as_str(),
            "https://ops.example.com/panel/invite?token=t0k"
        );
    }
    let base = Url::parse("https://ops.example.com/").unwrap();
    assert_eq!(
        invites::link(&base, "t0k").as_str(),
        "https://ops.example.com/invite?token=t0k"
    );
}

#[tokio::test]
async fn claim_state_follows_the_invite() {
    let (_d, pool, by) = setup().await;
    let (_, inv) = make(&pool, &by, Role::Operator).await;
    let mut c = pool.acquire().await.unwrap();
    let u = invites::claim(&mut c, &inv.id, "newbie", "Newbie", None, NOW + 1)
        .await
        .unwrap();
    let state = async |c: &mut sqlx::SqliteConnection, user: &str, now: i64| {
        invites::claim_state(c, &inv.id, user, now).await.unwrap()
    };
    assert_eq!(state(&mut c, &u.id, NOW + 2).await, ClaimState::Live);
    assert_eq!(state(&mut c, &by, NOW + 2).await, ClaimState::Gone);
    assert_eq!(
        state(&mut c, &u.id, inv.expires_at).await,
        ClaimState::Expired
    );
    invites::complete(&mut c, &inv.id, NOW + 3).await.unwrap();
    assert_eq!(state(&mut c, &u.id, NOW + 4).await, ClaimState::Gone);

    let (_, other) = make(&pool, &by, Role::Viewer).await;
    let v = invites::claim(&mut c, &other.id, "vera", "Vera", None, NOW + 1)
        .await
        .unwrap();
    assert!(invites::revoke(&mut c, &other.id).await.unwrap());
    assert_eq!(
        invites::claim_state(&mut c, &other.id, &v.id, NOW + 2)
            .await
            .unwrap(),
        ClaimState::Gone
    );
}

#[tokio::test]
async fn revoke_created_by_takes_only_that_creators_open_invites() {
    let (_d, pool, by) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let other = users::create(&mut c, "olga", "Olga", None, Role::Owner, 1)
        .await
        .unwrap();
    drop(c);
    let (_, unclaimed) = make(&pool, &by, Role::Operator).await;
    let (_, claimed) = make(&pool, &by, Role::Viewer).await;
    let (_, accepted) = make(&pool, &by, Role::Viewer).await;
    let (_, theirs) = make(&pool, &other.id, Role::Viewer).await;
    let mut c = pool.acquire().await.unwrap();
    let pending = invites::claim(&mut c, &claimed.id, "pat", "Pat", None, NOW + 1)
        .await
        .unwrap();
    let done = invites::claim(&mut c, &accepted.id, "ada", "Ada", None, NOW + 1)
        .await
        .unwrap();
    invites::complete(&mut c, &accepted.id, NOW + 2)
        .await
        .unwrap();

    let mut gone = invites::revoke_created_by(&mut c, &by).await.unwrap();
    gone.sort();
    let mut want = vec![unclaimed.id.clone(), claimed.id.clone()];
    want.sort();
    assert_eq!(gone, want);
    assert!(users::by_id(&mut c, &pending.id).await.unwrap().is_none());
    assert!(users::by_id(&mut c, &done.id).await.unwrap().is_some());
    let open: Vec<String> = invites::list_open(&mut c)
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(open, [theirs.id]);
    assert!(
        invites::revoke_created_by(&mut c, &by)
            .await
            .unwrap()
            .is_empty()
    );
}
