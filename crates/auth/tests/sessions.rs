use std::{net::IpAddr, sync::Arc};

use aio_ops_audit::LocalKey;
use aio_ops_auth::{
    AuthError, Role,
    challenges::{self, ChallengeKind},
    csrf, seal, second_factor,
    sessions::{self, ABSOLUTE_S, IDLE_S, StepUp},
    token::hash_token,
    totp::{self, TotpSecret},
    totp_enrol, users,
};
use aio_ops_db::{
    open,
    sqlx::{self, SqlitePool},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::json;

const NOW: i64 = 1_800_000_000;

async fn setup() -> (tempfile::TempDir, SqlitePool, LocalKey, String) {
    let dir = tempfile::tempdir().unwrap();
    let pool = open(&dir.path().join("x.db")).await.unwrap();
    let key = LocalKey::load_or_create(&dir.path().join("local.key")).unwrap();
    let mut c = pool.acquire().await.unwrap();
    let u = users::create(&mut c, "owner", "Owner", None, Role::Owner, 1)
        .await
        .unwrap();
    (dir, pool, key, u.id)
}

#[tokio::test]
async fn lookup_live_session() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (token, s) = sessions::create(&mut c, &uid, Some("192.0.2.1"), Some("ua"), NOW)
        .await
        .unwrap();
    assert_eq!(s.expires_at, NOW + ABSOLUTE_S);
    let got = sessions::lookup(&mut c, &token, NOW + 5, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.id, s.id);
    assert_eq!(got.user_id, uid);
    assert_eq!(got.ip.as_deref(), Some("192.0.2.1"));
    assert!(
        sessions::lookup(&mut c, "nope", NOW, true)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn user_agent_truncated_to_256_chars() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let long = "é".repeat(400);
    let (_t, s) = sessions::create(&mut c, &uid, None, Some(&long), NOW)
        .await
        .unwrap();
    assert_eq!(s.user_agent.unwrap().chars().count(), 256);
}

#[tokio::test]
async fn idle_timeout() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (token, _) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    assert!(
        sessions::lookup(&mut c, &token, NOW + IDLE_S - 1, true)
            .await
            .unwrap()
            .is_some()
    );
    // that lookup touched the session, so measure from a fresh one
    let (token, _) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    assert!(
        sessions::lookup(&mut c, &token, NOW + IDLE_S, true)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn absolute_limit_despite_activity() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (token, _) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    let mut t = NOW;
    while t + 40_000 < NOW + ABSOLUTE_S {
        t += 40_000;
        assert!(
            sessions::lookup(&mut c, &token, t, true)
                .await
                .unwrap()
                .is_some()
        );
    }
    assert!(
        sessions::lookup(&mut c, &token, NOW + ABSOLUTE_S - 1, true)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        sessions::lookup(&mut c, &token, NOW + ABSOLUTE_S, true)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn touch_throttled() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (token, _) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    let s = sessions::lookup(&mut c, &token, NOW + 30, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.last_seen_at, NOW);
    let s = sessions::lookup(&mut c, &token, NOW + 61, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.last_seen_at, NOW + 61);
    let stored = sessions::lookup(&mut c, &token, NOW + 62, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.last_seen_at, NOW + 61);
}

#[tokio::test]
async fn lookup_without_touch_leaves_last_seen() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (token, _) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    let s = sessions::lookup(&mut c, &token, NOW + 120, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.last_seen_at, NOW);
    let stored = sessions::lookup(&mut c, &token, NOW + 121, false)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.last_seen_at, NOW, "nothing was written");
    // Still bound by the idle limit, measured from the last real touch.
    assert!(
        sessions::lookup(&mut c, &token, NOW + IDLE_S, false)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn revoked_and_disabled_user_rejected() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (t1, s1) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    sessions::revoke(&mut c, &s1.id, NOW + 1).await.unwrap();
    assert!(
        sessions::lookup(&mut c, &t1, NOW + 2, true)
            .await
            .unwrap()
            .is_none()
    );

    let (t2, _) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    let (t3, _) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    sessions::revoke_all_for_user(&mut c, &uid, NOW + 1)
        .await
        .unwrap();
    assert!(
        sessions::lookup(&mut c, &t2, NOW + 2, true)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        sessions::lookup(&mut c, &t3, NOW + 2, true)
            .await
            .unwrap()
            .is_none()
    );

    let (t4, _) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET disabled_at = ? WHERE id = ?")
        .bind(NOW)
        .bind(&uid)
        .execute(&mut *c)
        .await
        .unwrap();
    assert!(
        sessions::lookup(&mut c, &t4, NOW + 2, true)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn rotate_kills_old_token_and_drops_step_up() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (old, s) = sessions::create(&mut c, &uid, Some("192.0.2.1"), None, NOW)
        .await
        .unwrap();
    sessions::grant(&mut c, &s.id, StepUp::Sudo, NOW)
        .await
        .unwrap();
    let (new, s2) = sessions::rotate(&mut c, &s.id, Some("198.51.100.7"), Some("new-ua"), NOW + 1)
        .await
        .unwrap();
    assert_ne!(s2.id, s.id);
    assert_ne!(new, old);
    assert_eq!(
        s2.ip.as_deref(),
        Some("198.51.100.7"),
        "the new session records the current network"
    );
    assert_eq!(s2.user_agent.as_deref(), Some("new-ua"));
    assert!(s2.sudo_until.is_none());
    assert!(
        sessions::lookup(&mut c, &old, NOW + 2, true)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        sessions::lookup(&mut c, &new, NOW + 2, true)
            .await
            .unwrap()
            .is_some()
    );
    let live = sessions::list_for_user(&mut c, &uid, NOW + 2)
        .await
        .unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].id, s2.id);
}

#[tokio::test]
async fn token_stored_hashed() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (token, _) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM sessions")
        .fetch_one(&mut *c)
        .await
        .unwrap();
    assert_eq!(stored, hash_token(&token).to_vec());
    assert_ne!(stored, token.as_bytes());
}

#[tokio::test]
async fn grant_sudo_has_until() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (token, s) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    assert!(!s.has(StepUp::Sudo, NOW));
    let until = sessions::grant(&mut c, &s.id, StepUp::Sudo, NOW)
        .await
        .unwrap();
    assert_eq!(until, NOW + 600);
    let s = sessions::lookup(&mut c, &token, NOW, true)
        .await
        .unwrap()
        .unwrap();
    assert!(s.has(StepUp::Sudo, NOW + 599));
    assert!(!s.has(StepUp::Sudo, NOW + 600));
    assert!(!s.has(StepUp::Secrets, NOW));
    assert_eq!(StepUp::Secrets.duration_s(), 300);
}

#[tokio::test]
async fn csrf_per_session() {
    let (_d, _pool, key, _uid) = setup().await;
    let a = csrf::token(&key, "sess-a");
    assert_eq!(a, csrf::token(&key, "sess-a"));
    assert_ne!(a, csrf::token(&key, "sess-b"));
    assert!(csrf::matches(&key, "sess-a", &a));
    assert!(!csrf::matches(&key, "sess-b", &a));
    assert!(!csrf::matches(&key, "sess-a", ""));
    assert!(!csrf::matches(&key, "sess-a", &a[..a.len() - 1]));
}

#[tokio::test]
async fn challenge_single_use_and_kind_checked() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let state = json!({"a": 1});
    let id = challenges::put(
        &mut c,
        ChallengeKind::PasskeyAuth,
        Some(&uid),
        &state,
        300,
        NOW,
    )
    .await
    .unwrap();
    assert!(
        challenges::take(&mut c, &id, ChallengeKind::PasskeyRegister, NOW)
            .await
            .unwrap()
            .is_none()
    );
    let got = challenges::get(&mut c, &id, ChallengeKind::PasskeyAuth, NOW)
        .await
        .unwrap();
    assert_eq!(got, Some((Some(uid.clone()), state.clone())));
    let got = challenges::take(&mut c, &id, ChallengeKind::PasskeyAuth, NOW)
        .await
        .unwrap();
    assert_eq!(got, Some((Some(uid.clone()), state.clone())));
    assert!(
        challenges::take(&mut c, &id, ChallengeKind::PasskeyAuth, NOW)
            .await
            .unwrap()
            .is_none()
    );

    // expiry, and sweeping of expired rows on the next put
    let id = challenges::put(
        &mut c,
        ChallengeKind::PasskeyDiscover,
        None,
        &state,
        300,
        NOW,
    )
    .await
    .unwrap();
    assert!(
        challenges::get(&mut c, &id, ChallengeKind::PasskeyDiscover, NOW + 300)
            .await
            .unwrap()
            .is_none()
    );
    challenges::put(
        &mut c,
        ChallengeKind::PasskeyDiscover,
        None,
        &state,
        300,
        NOW + 301,
    )
    .await
    .unwrap();
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM auth_challenges")
        .fetch_one(&mut *c)
        .await
        .unwrap();
    assert_eq!(n, 1);
    challenges::delete(&mut c, &id).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_take_one_wins() {
    let (_d, pool, _k, _uid) = setup().await;
    let id = {
        let mut c = pool.acquire().await.unwrap();
        challenges::put(
            &mut c,
            ChallengeKind::PasskeyAuth,
            None,
            &json!({}),
            300,
            NOW,
        )
        .await
        .unwrap()
    };
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let pool = pool.clone();
        let id = id.clone();
        tasks.push(tokio::spawn(async move {
            let mut c = pool.acquire().await.unwrap();
            challenges::take(&mut c, &id, ChallengeKind::PasskeyAuth, NOW)
                .await
                .unwrap()
                .is_some()
        }));
    }
    let mut wins = 0;
    for t in tasks {
        wins += usize::from(t.await.unwrap());
    }
    assert_eq!(wins, 1);
}

#[tokio::test]
async fn secret_challenge_row_id_is_hash() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let state = json!({"ok": true});
    let token = challenges::put_secret(
        &mut c,
        ChallengeKind::PasswordOk,
        Some(&uid),
        &state,
        300,
        NOW,
    )
    .await
    .unwrap();
    let ids: Vec<String> = sqlx::query_scalar("SELECT id FROM auth_challenges")
        .fetch_all(&mut *c)
        .await
        .unwrap();
    assert_eq!(ids.len(), 1);
    assert_ne!(ids[0], token);
    let hex: String = hash_token(&token)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(ids[0], hex);

    for _ in 0..2 {
        let got = challenges::get_secret(&mut c, &token, ChallengeKind::PasswordOk, NOW)
            .await
            .unwrap();
        assert_eq!(got, Some((Some(uid.clone()), state.clone())));
    }
    assert!(
        challenges::get_secret(&mut c, &token, ChallengeKind::TotpEnrol, NOW)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        challenges::take_secret(&mut c, &token, ChallengeKind::PasswordOk, NOW)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        challenges::take_secret(&mut c, &token, ChallengeKind::PasswordOk, NOW)
            .await
            .unwrap()
            .is_none()
    );
    // presenting the stored row id as a ticket does not work
    let token2 = challenges::put_secret(&mut c, ChallengeKind::PasswordOk, None, &state, 300, NOW)
        .await
        .unwrap();
    let id2: String = sqlx::query_scalar("SELECT id FROM auth_challenges")
        .fetch_one(&mut *c)
        .await
        .unwrap();
    assert!(
        challenges::get_secret(&mut c, &id2, ChallengeKind::PasswordOk, NOW)
            .await
            .unwrap()
            .is_none()
    );
    challenges::delete_secret(&mut c, &token2).await.unwrap();
    assert!(
        challenges::get_secret(&mut c, &token2, ChallengeKind::PasswordOk, NOW)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn pending_totp_seed_is_sealed() {
    let (_d, pool, key, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let pending = totp_enrol::start(&mut c, &key, &uid, NOW).await.unwrap();
    let state: String = sqlx::query_scalar("SELECT state FROM auth_challenges WHERE id = ?")
        .bind(&pending.id)
        .fetch_one(&mut *c)
        .await
        .unwrap();
    let raw = pending.secret.as_bytes();
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!state.contains(&pending.secret.base32()));
    assert!(!state.contains(&URL_SAFE_NO_PAD.encode(raw)));
    assert!(!state.contains(&hex));
    assert!(!state.as_bytes().windows(raw.len()).any(|w| w == raw));

    let v: serde_json::Value = serde_json::from_str(&state).unwrap();
    let blob = URL_SAFE_NO_PAD
        .decode(v["sealed"].as_str().unwrap())
        .unwrap();
    assert_eq!(blob.len(), 12 + raw.len() + 16);
    assert_eq!(
        seal::open(&key, uid.as_bytes(), &blob).unwrap().as_slice(),
        raw
    );
    assert!(seal::open(&key, b"another-user-id", &blob).is_err());
}

#[tokio::test]
async fn totp_enrol_confirm_then_code_not_reusable() {
    let (_d, pool, key, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let pending = totp_enrol::start(&mut c, &key, &uid, NOW).await.unwrap();
    let code = totp::code_at(&pending.secret, NOW);
    totp_enrol::confirm(&mut c, &key, &uid, &pending.id, &code, NOW)
        .await
        .unwrap();
    let user = users::by_id(&mut c, &uid).await.unwrap().unwrap();
    assert_eq!(user.totp_last_step, Some(NOW / 30));
    let stored = users::totp_secret(&mut c, &key, &uid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.as_bytes(), pending.secret.as_bytes());
    // the challenge is gone
    assert!(
        challenges::get(&mut c, &pending.id, ChallengeKind::TotpEnrol, NOW)
            .await
            .unwrap()
            .is_none()
    );
    drop(c);
    let ip: IpAddr = "192.0.2.7".parse().unwrap();
    let err = second_factor::verify_totp(&pool, &key, &uid, &code, ip, NOW)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Mismatch));
}

#[tokio::test]
async fn totp_enrol_wrong_code_allows_retry() {
    let (_d, pool, key, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let pending = totp_enrol::start(&mut c, &key, &uid, NOW).await.unwrap();
    let good = totp::code_at(&pending.secret, NOW);
    let other = totp::code_at(&TotpSecret::generate(), NOW);
    assert_ne!(good, other);
    let err = totp_enrol::confirm(&mut c, &key, &uid, &pending.id, &other, NOW)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::Mismatch));
    assert!(
        users::totp_secret(&mut c, &key, &uid)
            .await
            .unwrap()
            .is_none()
    );
    totp_enrol::confirm(&mut c, &key, &uid, &pending.id, &good, NOW + 1)
        .await
        .unwrap();
    assert!(
        users::totp_secret(&mut c, &key, &uid)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn totp_enrol_rejects_other_user_and_expiry() {
    let (_d, pool, key, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let other = users::create(&mut c, "other", "Other", None, Role::Viewer, 1)
        .await
        .unwrap();
    let pending = totp_enrol::start(&mut c, &key, &uid, NOW).await.unwrap();
    let code = totp::code_at(&pending.secret, NOW);
    let err = totp_enrol::confirm(&mut c, &key, &other.id, &pending.id, &code, NOW)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::NotFound));
    let err = totp_enrol::confirm(&mut c, &key, &uid, &pending.id, &code, NOW + 300)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::NotFound));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_totp_confirm_one_wins() {
    let (_d, pool, key, uid) = setup().await;
    let key = Arc::new(key);
    let pending = {
        let mut c = pool.acquire().await.unwrap();
        totp_enrol::start(&mut c, &key, &uid, NOW).await.unwrap()
    };
    let code = totp::code_at(&pending.secret, NOW);
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let (pool, key, uid, id, code) = (
            pool.clone(),
            Arc::clone(&key),
            uid.clone(),
            pending.id.clone(),
            code.clone(),
        );
        tasks.push(tokio::spawn(async move {
            let mut c = pool.acquire().await.unwrap();
            totp_enrol::confirm(&mut c, &key, &uid, &id, &code, NOW).await
        }));
    }
    let (mut ok, mut not_found) = (0, 0);
    for t in tasks {
        match t.await.unwrap() {
            Ok(()) => ok += 1,
            Err(AuthError::NotFound) => not_found += 1,
            Err(e) => panic!("unexpected {e:?}"),
        }
    }
    assert_eq!((ok, not_found), (1, 3));
}

#[tokio::test]
async fn rotate_revoked_or_missing_mints_nothing() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (_t, s) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    sessions::revoke(&mut c, &s.id, NOW + 1).await.unwrap();
    for id in [s.id.as_str(), "missing"] {
        let err = sessions::rotate(&mut c, id, None, None, NOW + 2)
            .await
            .unwrap_err();
        assert!(matches!(err, AuthError::NotFound));
    }
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&mut *c)
        .await
        .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn rotate_resets_expiry() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (_t, s) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    let (_t2, s2) = sessions::rotate(&mut c, &s.id, None, None, NOW + 1000)
        .await
        .unwrap();
    assert_eq!(s2.created_at, NOW + 1000);
    assert_eq!(s2.expires_at, NOW + 1000 + ABSOLUTE_S);
}

#[tokio::test]
async fn grant_secrets_sets_secrets_until() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (token, s) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    let until = sessions::grant(&mut c, &s.id, StepUp::Secrets, NOW)
        .await
        .unwrap();
    assert_eq!(until, NOW + 300);
    let s = sessions::lookup(&mut c, &token, NOW, true)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.secrets_until, Some(NOW + 300));
    assert!(s.sudo_until.is_none());
    assert!(s.has(StepUp::Secrets, NOW + 299));
    assert!(!s.has(StepUp::Secrets, NOW + 300));
    assert!(!s.has(StepUp::Sudo, NOW));
}

#[tokio::test]
async fn grant_revoked_or_missing_is_not_found() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let (_t, s) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    sessions::revoke(&mut c, &s.id, NOW + 1).await.unwrap();
    for level in [StepUp::Sudo, StepUp::Secrets] {
        for id in [s.id.as_str(), "missing"] {
            let err = sessions::grant(&mut c, id, level, NOW + 2)
                .await
                .unwrap_err();
            assert!(matches!(err, AuthError::NotFound));
        }
    }
}

#[tokio::test]
async fn list_for_user_excludes_dead_and_is_ordered() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let now = NOW + ABSOLUTE_S + 10;
    // expired by the absolute limit even though recently seen
    let (_t, old) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE id = ?")
        .bind(now - 5)
        .bind(&old.id)
        .execute(&mut *c)
        .await
        .unwrap();
    // idle
    let (_t, idle) = sessions::create(&mut c, &uid, None, None, now - IDLE_S - 100)
        .await
        .unwrap();
    // live, created at different times
    let (_t, a) = sessions::create(&mut c, &uid, None, None, now - 200)
        .await
        .unwrap();
    let (_t, b) = sessions::create(&mut c, &uid, None, None, now - 100)
        .await
        .unwrap();
    let (_t, rev) = sessions::create(&mut c, &uid, None, None, now - 50)
        .await
        .unwrap();
    sessions::revoke(&mut c, &rev.id, now).await.unwrap();
    let ids: Vec<String> = sessions::list_for_user(&mut c, &uid, now)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(ids, vec![b.id, a.id]);
    assert!(!ids.contains(&idle.id) && !ids.contains(&old.id));
}

#[tokio::test]
async fn take_at_last_live_second() {
    let (_d, pool, _k, _uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    for (at, live) in [(NOW + 299, true), (NOW + 300, false)] {
        let id = challenges::put(
            &mut c,
            ChallengeKind::PasskeyAuth,
            None,
            &json!({}),
            300,
            NOW,
        )
        .await
        .unwrap();
        let got = challenges::take(&mut c, &id, ChallengeKind::PasskeyAuth, at)
            .await
            .unwrap();
        assert_eq!(got.is_some(), live, "at {at}");
    }
}

#[tokio::test]
async fn take_and_take_secret_respect_expiry() {
    let (_d, pool, _k, _uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let id = challenges::put(
        &mut c,
        ChallengeKind::PasskeyAuth,
        None,
        &json!({}),
        300,
        NOW,
    )
    .await
    .unwrap();
    assert!(
        challenges::take(&mut c, &id, ChallengeKind::PasskeyAuth, NOW + 300)
            .await
            .unwrap()
            .is_none()
    );
    let token = challenges::put_secret(
        &mut c,
        ChallengeKind::PasswordOk,
        None,
        &json!({}),
        300,
        NOW,
    )
    .await
    .unwrap();
    assert!(
        challenges::take_secret(&mut c, &token, ChallengeKind::PasswordOk, NOW + 300)
            .await
            .unwrap()
            .is_none()
    );
    // the last live second still works
    let token = challenges::put_secret(
        &mut c,
        ChallengeKind::PasswordOk,
        None,
        &json!({}),
        300,
        NOW,
    )
    .await
    .unwrap();
    assert!(
        challenges::take_secret(&mut c, &token, ChallengeKind::PasswordOk, NOW + 299)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn foreign_confirm_leaves_enrolment_intact() {
    let (_d, pool, key, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let other = users::create(&mut c, "other", "Other", None, Role::Viewer, 1)
        .await
        .unwrap();
    let pending = totp_enrol::start(&mut c, &key, &uid, NOW).await.unwrap();
    let code = totp::code_at(&pending.secret, NOW);
    let err = totp_enrol::confirm(&mut c, &key, &other.id, &pending.id, &code, NOW)
        .await
        .unwrap_err();
    assert!(matches!(err, AuthError::NotFound));
    assert!(
        users::totp_secret(&mut c, &key, &other.id)
            .await
            .unwrap()
            .is_none()
    );
    totp_enrol::confirm(&mut c, &key, &uid, &pending.id, &code, NOW + 1)
        .await
        .unwrap();
    assert!(
        users::totp_secret(&mut c, &key, &uid)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn revoke_others_keeps_current() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    let other_user = users::create(&mut c, "other", "Other", None, Role::Viewer, 1)
        .await
        .unwrap();
    let (keep_token, keep) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    let (a_token, _) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    let (b_token, b) = sessions::create(&mut c, &uid, None, None, NOW)
        .await
        .unwrap();
    sessions::revoke(&mut c, &b.id, NOW).await.unwrap();
    let (stranger, _) = sessions::create(&mut c, &other_user.id, None, None, NOW)
        .await
        .unwrap();

    let n = sessions::revoke_others(&mut c, &uid, &keep.id, NOW + 1)
        .await
        .unwrap();

    assert_eq!(n, 1, "only the one live other session counts");
    assert!(
        sessions::lookup(&mut c, &keep_token, NOW + 2, true)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        sessions::lookup(&mut c, &a_token, NOW + 2, true)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        sessions::lookup(&mut c, &b_token, NOW + 2, true)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        sessions::lookup(&mut c, &stranger, NOW + 2, true)
            .await
            .unwrap()
            .is_some(),
        "another user's session is untouched"
    );
    assert_eq!(
        sessions::revoke_others(&mut c, &uid, &keep.id, NOW + 3)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn revoke_all_for_user_returns_the_count() {
    let (_d, pool, _k, uid) = setup().await;
    let mut c = pool.acquire().await.unwrap();
    for _ in 0..2 {
        sessions::create(&mut c, &uid, None, None, NOW)
            .await
            .unwrap();
    }
    assert_eq!(
        sessions::revoke_all_for_user(&mut c, &uid, NOW + 1)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        sessions::revoke_all_for_user(&mut c, &uid, NOW + 2)
            .await
            .unwrap(),
        0
    );
}
