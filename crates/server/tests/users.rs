//! The users and invites admin API.

mod common;

use aio_ops_auth::Role;
use aio_ops_auth::settings::AuthMethods;
use aio_ops_auth::user_admin::{self, LAST_OWNER, NOT_SELF, PENDING};
use aio_ops_auth::{invites, users};
use aio_ops_db::sqlx;
use axum::http::{HeaderMap, Method, StatusCode, header};
use common::acct::{
    Acct, Env, Login, add, add_with_role, call, delete, env, get_as, login, login_sudo,
    post as post_as,
};
use serde_json::{Value, json};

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

async fn patch(e: &Env, id: &str, who: &Login, body: Value) -> common::Reply {
    call(
        &e.app,
        Method::PATCH,
        &format!("/api/users/{id}"),
        who,
        Some(body),
    )
    .await
}

/// An owner with sudo plus an operator and a viewer.
async fn team(e: &Env) -> (Acct, Login, Acct, Acct) {
    let owner = add(e, "olga", false, false, false, false).await;
    let who = login_sudo(e, &owner).await;
    let op = add_with_role(e, "omar", Role::Operator, false, false, false, false).await;
    let viewer = add_with_role(e, "vera", Role::Viewer, false, false, false, false).await;
    (owner, who, op, viewer)
}

async fn audit_rows(e: &Env, action: &str) -> Vec<(Option<String>, String)> {
    sqlx::query_as::<_, (Option<String>, String)>(
        "SELECT target, summary FROM audit_log WHERE action = ? ORDER BY seq",
    )
    .bind(action)
    .fetch_all(&e.st.db)
    .await
    .unwrap()
}

async fn live_count(e: &Env, id: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = ? AND revoked_at IS NULL")
        .bind(id)
        .fetch_one(&e.st.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn operator_gets_forbidden_on_every_users_route() {
    let e = env().await;
    let op = add_with_role(&e, "omar", Role::Operator, false, false, false, false).await;
    let who = login_sudo(&e, &op).await;
    let routes = [
        (Method::GET, "/api/users", None),
        (
            Method::PATCH,
            "/api/users/x",
            Some(json!({"disabled": true})),
        ),
        (Method::DELETE, "/api/users/x", None),
        (Method::GET, "/api/users/x/sessions", None),
        (Method::DELETE, "/api/users/x/sessions", None),
        (
            Method::POST,
            "/api/invites",
            Some(json!({"role": "viewer"})),
        ),
        (Method::GET, "/api/invites", None),
        (Method::DELETE, "/api/invites/x", None),
    ];
    for (method, uri, body) in routes {
        let (status, _, b) = call(&e.app, method.clone(), uri, &who, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        assert_eq!(b["error"], "forbidden", "{method} {uri}");
    }
}

#[tokio::test]
async fn operator_without_sudo_gets_forbidden_not_sudo_required() {
    let e = env().await;
    let op = add_with_role(&e, "omar", Role::Operator, false, false, false, false).await;
    let who = login(&e, &op).await;
    let (status, _, b) = patch(&e, "x", &who, json!({"disabled": true})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(b["error"], "forbidden");
}

#[tokio::test]
async fn owner_without_sudo_gets_sudo_required() {
    let e = env().await;
    let owner = add(&e, "olga", false, false, false, false).await;
    let who = login(&e, &owner).await;
    let other = add_with_role(&e, "omar", Role::Operator, false, false, false, false).await;
    let (status, _, b) = patch(&e, &other.id, &who, json!({"disabled": true})).await;
    assert_eq!(
        (status, b["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("sudo_required"))
    );
    let (status, _, b) = delete(&e.app, &format!("/api/users/{}", other.id), &who).await;
    assert_eq!(
        (status, b["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("sudo_required"))
    );
    let (status, _, b) = post_as(&e.app, "/api/invites", &who, json!({"role": "viewer"})).await;
    assert_eq!(
        (status, b["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("sudo_required"))
    );
    let (status, _, _) = get_as(&e.app, "/api/users", &who).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn list_shows_status_and_you() {
    let e = env().await;
    let (owner, who, op, _) = team(&e).await;
    login(&e, &op).await;
    call(
        &e.app,
        Method::PATCH,
        &format!("/api/users/{}", op.id),
        &who,
        Some(json!({"disabled": true})),
    )
    .await;
    // A pending user: invite claimed but not finished.
    {
        let mut c = e.st.db.acquire().await.unwrap();
        let (_, inv) =
            aio_ops_auth::invites::create(&mut c, Role::Viewer, None, &owner.id, e.now())
                .await
                .unwrap();
        aio_ops_auth::invites::claim(&mut c, &inv.id, "newbie", "Newbie", None, e.now())
            .await
            .unwrap();
    }
    let (status, _, list) = get_as(&e.app, "/api/users", &who).await;
    assert_eq!(status, StatusCode::OK);
    let by = |n: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|u| u["username"] == n)
            .unwrap()
            .clone()
    };
    assert_eq!(by("olga")["you"], true);
    assert_eq!(by("olga")["status"], "active");
    assert_eq!(by("olga")["role"], "owner");
    assert_eq!(by("omar")["you"], false);
    assert_eq!(by("omar")["status"], "disabled");
    assert_eq!(by("vera")["status"], "active");
    assert_eq!(by("newbie")["status"], "pending");
    assert_eq!(list[0]["username"], "olga", "owners first");
}

#[tokio::test]
async fn sole_owner_self_demote_is_refused() {
    let e = env().await;
    let (owner, who, ..) = team(&e).await;
    let (status, _, b) = patch(&e, &owner.id, &who, json!({"role": "operator"})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(b["error"], "conflict");
    assert_eq!(b["message"], LAST_OWNER);
    assert!(audit_rows(&e, "user.role_changed").await.is_empty());
}

#[tokio::test]
async fn patch_with_nothing_to_change_is_400() {
    let e = env().await;
    let (owner, who, ..) = team(&e).await;
    let (status, _, b) = patch(&e, &owner.id, &who, json!({})).await;
    assert_eq!(
        (status, b["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("validation"))
    );
    let (status, _, _) = patch(&e, &owner.id, &who, json!({"role": "root"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn self_demote_rotates_session_without_sudo() {
    let e = env().await;
    let a = add(&e, "alice", false, false, false, false).await;
    let _b = add(&e, "bob", false, false, false, false).await;
    let old = login_sudo(&e, &a).await;
    let other = login(&e, &a).await;
    let (status, headers, b) = patch(&e, &a.id, &old, json!({"role": "operator"})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_eq!(b["role"], "operator");
    assert_eq!(b["you"], true);
    let fresh = Login {
        cookie: cookie_of(&headers),
        ..old.clone()
    };
    assert_ne!(fresh.cookie, old.cookie);
    let (status, _, _) = get_as(&e.app, "/api/session", &old).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "old cookie");
    let (status, _, _) = get_as(&e.app, "/api/session", &other).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "other session");
    let (status, _, s) = common::send(
        &e.app,
        common::request(Method::GET, "/api/session", Some(&fresh.cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(s["user"]["role"], "operator");
    assert_eq!(s["sudo_until"], Value::Null);
    let (status, _, _) = common::send(
        &e.app,
        common::request(Method::GET, "/api/users", Some(&fresh.cookie), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let rows = audit_rows(&e, "user.role_changed").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(&rows[0].1).unwrap(),
        json!({"from": "owner", "to": "operator"})
    );
}

#[tokio::test]
async fn disabled_user_is_signed_out_even_with_sudo() {
    let e = env().await;
    let (_, who, op, _) = team(&e).await;
    let op_who = login_sudo(&e, &op).await;
    let (status, _, _) = get_as(&e.app, "/api/me", &op_who).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, b) = patch(&e, &op.id, &who, json!({"disabled": true})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_eq!(b["status"], "disabled");
    let (status, _, _) = get_as(&e.app, "/api/me", &op_who).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(audit_rows(&e, "user.disabled").await.len(), 1);
    let (status, _, b) = patch(&e, &op.id, &who, json!({"disabled": false})).await;
    assert_eq!(
        (status, b["status"].as_str()),
        (StatusCode::OK, Some("active"))
    );
    assert_eq!(audit_rows(&e, "user.enabled").await.len(), 1);
    // No change, no audit row.
    patch(&e, &op.id, &who, json!({"disabled": false})).await;
    assert_eq!(audit_rows(&e, "user.enabled").await.len(), 1);
}

#[tokio::test]
async fn role_change_signs_the_target_out() {
    let e = env().await;
    let (_, who, op, _) = team(&e).await;
    let op_who = login(&e, &op).await;
    let (status, _, b) = patch(&e, &op.id, &who, json!({"role": "viewer"})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_eq!(b["role"], "viewer");
    let (status, _, _) = get_as(&e.app, "/api/me", &op_who).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // The caller keeps their own session.
    let (status, _, _) = get_as(&e.app, "/api/users", &who).await;
    assert_eq!(status, StatusCode::OK);
    let rows = audit_rows(&e, "user.role_changed").await;
    assert_eq!(rows[0].0.as_deref(), Some(op.id.as_str()));
}

#[tokio::test]
async fn cannot_disable_or_remove_self() {
    let e = env().await;
    let (owner, who, ..) = team(&e).await;
    let (status, _, b) = patch(&e, &owner.id, &who, json!({"disabled": true})).await;
    assert_eq!(
        (status, b["message"].as_str()),
        (StatusCode::CONFLICT, Some(NOT_SELF))
    );
    let (status, _, b) = delete(&e.app, &format!("/api/users/{}", owner.id), &who).await;
    assert_eq!(
        (status, b["message"].as_str()),
        (StatusCode::CONFLICT, Some(NOT_SELF))
    );
}

#[tokio::test]
async fn revoke_other_users_sessions() {
    let e = env().await;
    let (owner, who, op, _) = team(&e).await;
    let s1 = login(&e, &op).await;
    let s2 = login(&e, &op).await;
    let (status, _, list) = get_as(&e.app, &format!("/api/users/{}/sessions", op.id), &who).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .all(|s| s["current"] == false)
    );
    let (status, _, _) = delete(&e.app, &format!("/api/users/{}/sessions", op.id), &who).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    for s in [&s1, &s2] {
        let (status, _, _) = get_as(&e.app, "/api/me", s).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let rows = audit_rows(&e, "user.sessions_revoked").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        serde_json::from_str::<Value>(&rows[0].1).unwrap()["count"],
        2
    );
    let (status, _, _) = delete(&e.app, &format!("/api/users/{}/sessions", owner.id), &who).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(live_count(&e, &owner.id).await, 1);
    // Own sessions list marks the caller's session.
    let (_, _, mine) = get_as(&e.app, &format!("/api/users/{}/sessions", owner.id), &who).await;
    assert_eq!(mine[0]["current"], true);
}

#[tokio::test]
async fn remove_user_returns_404_after() {
    let e = env().await;
    let (_, who, op, _) = team(&e).await;
    let (status, _, _) = delete(&e.app, &format!("/api/users/{}", op.id), &who).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let rows = audit_rows(&e, "user.removed").await;
    assert_eq!(
        serde_json::from_str::<Value>(&rows[0].1).unwrap(),
        json!({"username": "omar"})
    );
    let (status, _, b) = get_as(&e.app, &format!("/api/users/{}/sessions", op.id), &who).await;
    assert_eq!(
        (status, b["message"].as_str()),
        (StatusCode::NOT_FOUND, Some("No such user."))
    );
    let (status, _, _) = delete(&e.app, &format!("/api/users/{}", op.id), &who).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn create_invite_returns_link_once() {
    let e = env().await;
    let (_, who, ..) = team(&e).await;
    let (status, _, b) = post_as(
        &e.app,
        "/api/invites",
        &who,
        json!({"role": "operator", "email": "new@example.com"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{b}");
    let link = b["link"].as_str().unwrap();
    assert!(
        link.starts_with("https://ops.example.com/invite?token="),
        "{link}"
    );
    let token = link.split_once("token=").unwrap().1;
    assert_eq!(b["role"], "operator");
    assert_eq!(b["email"], "new@example.com");
    let (_, _, list) = get_as(&e.app, "/api/invites", &who).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["status"], "pending");
    assert_eq!(list[0]["created_by"], "olga");
    assert_eq!(list[0]["claimed_by"], Value::Null);
    assert!(list[0].get("token").is_none() && list[0].get("link").is_none());
    assert!(!list.to_string().contains(token));
    let rows = audit_rows(&e, "invite.created").await;
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].1.contains(token) && !rows[0].1.contains("new@example.com"));
    assert_eq!(
        serde_json::from_str::<Value>(&rows[0].1).unwrap(),
        json!({"role": "operator", "has_email": true})
    );
}

#[tokio::test]
async fn owner_role_invite_is_400() {
    let e = env().await;
    let (_, who, ..) = team(&e).await;
    let (status, _, b) = post_as(&e.app, "/api/invites", &who, json!({"role": "owner"})).await;
    assert_eq!(
        (status, b["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("validation"))
    );
}

#[tokio::test]
async fn bad_email_is_400() {
    let e = env().await;
    let (_, who, ..) = team(&e).await;
    let (status, _, b) = post_as(
        &e.app,
        "/api/invites",
        &who,
        json!({"role": "viewer", "email": "nope"}),
    )
    .await;
    assert_eq!(
        (status, b["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("validation"))
    );
}

#[tokio::test]
async fn revoke_invite() {
    let e = env().await;
    let (_, who, ..) = team(&e).await;
    let (_, _, b) = post_as(&e.app, "/api/invites", &who, json!({"role": "viewer"})).await;
    let id = b["id"].as_str().unwrap();
    let (status, _, _) = delete(&e.app, &format!("/api/invites/{id}"), &who).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, _, list) = get_as(&e.app, "/api/invites", &who).await;
    assert!(list.as_array().unwrap().is_empty());
    assert_eq!(audit_rows(&e, "invite.revoked").await.len(), 1);
    let (status, _, b) = delete(&e.app, &format!("/api/invites/{id}"), &who).await;
    assert_eq!(
        (status, b["message"].as_str()),
        (StatusCode::NOT_FOUND, Some("No such invite."))
    );
}

#[tokio::test]
async fn allowlist_and_settings_still_need_owner_and_sudo() {
    let e = env().await;
    let owner = add(&e, "olga", false, false, false, false).await;
    let plain = login(&e, &owner).await;
    let op = add_with_role(&e, "omar", Role::Operator, false, false, false, false).await;
    let op_sudo = login_sudo(&e, &op).await;
    let sudo = login_sudo(&e, &owner).await;
    let add_body = json!({"cidr": "203.0.113.0/24"});
    let settings = json!({
        "methods": {"passkey": true, "password_totp": true},
        "allowlist_scope": "panel"
    });
    let cases = [
        (Method::POST, "/api/allowlist", Some(add_body.clone())),
        (Method::DELETE, "/api/allowlist/x", None),
        (Method::PUT, "/api/settings/auth", Some(settings.clone())),
    ];
    for (method, uri, body) in cases {
        let (status, _, b) = call(&e.app, method.clone(), uri, &op_sudo, body.clone()).await;
        assert_eq!(
            (status, b["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("forbidden")),
            "{uri}"
        );
        let (status, _, b) = call(&e.app, method.clone(), uri, &plain, body.clone()).await;
        assert_eq!(
            (status, b["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("sudo_required")),
            "{uri}"
        );
    }
    let (status, _, _) = post_as(&e.app, "/api/allowlist", &sudo, add_body).await;
    assert_eq!(status, StatusCode::CREATED);
}

/// A viewer invite made and claimed, never finished: a pending user.
async fn pending_user(e: &Env, owner: &Acct, name: &str) -> (String, String) {
    let mut c = e.st.db.acquire().await.unwrap();
    let (_token, invite) = invites::create(&mut c, Role::Viewer, None, &owner.id, e.now())
        .await
        .unwrap();
    let user = invites::claim(&mut c, &invite.id, name, "Newbie", None, e.now())
        .await
        .unwrap();
    (invite.id, user.id)
}

#[tokio::test]
async fn patch_unknown_user_is_404() {
    let e = env().await;
    let (_, who, ..) = team(&e).await;
    for body in [json!({"role": "viewer"}), json!({"disabled": true})] {
        let (status, _, b) = patch(&e, "no-such-user", &who, body).await;
        assert_eq!(
            (status, b["error"].as_str(), b["message"].as_str()),
            (
                StatusCode::NOT_FOUND,
                Some("not_found"),
                Some("No such user.")
            )
        );
    }
    assert!(audit_rows(&e, "user.role_changed").await.is_empty());
    assert!(audit_rows(&e, "user.disabled").await.is_empty());
}

#[tokio::test]
async fn patch_pending_user_is_409() {
    let e = env().await;
    let (owner, who, ..) = team(&e).await;
    let (_, pending) = pending_user(&e, &owner, "newbie").await;
    for body in [json!({"role": "operator"}), json!({"disabled": false})] {
        let (status, _, b) = patch(&e, &pending, &who, body.clone()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}: {b}");
        assert_eq!(b["error"], "conflict");
        assert_eq!(b["message"], PENDING);
    }
    // Nothing changed and nothing was audited.
    let mut c = e.st.db.acquire().await.unwrap();
    let u = users::by_id(&mut c, &pending).await.unwrap().unwrap();
    assert_eq!(u.role, Role::Viewer);
    assert!(u.disabled_at.is_some());
    assert!(audit_rows(&e, "user.role_changed").await.is_empty());
    assert!(audit_rows(&e, "user.enabled").await.is_empty());
}

#[tokio::test]
async fn revoking_a_claimed_but_unfinished_invite_removes_the_pending_user() {
    let e = env().await;
    let (owner, who, ..) = team(&e).await;
    let (invite_id, pending) = pending_user(&e, &owner, "newbie").await;
    let (_, _, list) = get_as(&e.app, "/api/invites", &who).await;
    assert_eq!(list[0]["status"], "claimed");
    assert_eq!(list[0]["claimed_by"], "newbie");
    assert_eq!(list[0]["created_by"], "olga");
    let (status, _, b) = delete(&e.app, &format!("/api/invites/{invite_id}"), &who).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{b}");
    let mut c = e.st.db.acquire().await.unwrap();
    assert!(users::by_id(&mut c, &pending).await.unwrap().is_none());
    drop(c);
    let (_, _, users_list) = get_as(&e.app, "/api/users", &who).await;
    assert!(
        users_list
            .as_array()
            .unwrap()
            .iter()
            .all(|u| u["username"] != "newbie")
    );
    let (_, _, list) = get_as(&e.app, "/api/invites", &who).await;
    assert!(list.as_array().unwrap().is_empty());
    assert_eq!(audit_rows(&e, "invite.revoked").await.len(), 1);
}

#[tokio::test]
async fn same_role_patch_writes_no_audit_row() {
    let e = env().await;
    let (_, who, op, _) = team(&e).await;
    let (status, _, b) = patch(&e, &op.id, &who, json!({"role": "operator"})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_eq!(b["role"], "operator");
    assert!(audit_rows(&e, "user.role_changed").await.is_empty());
    // A real change is audited, once.
    let (status, ..) = patch(&e, &op.id, &who, json!({"role": "viewer"})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(audit_rows(&e, "user.role_changed").await.len(), 1);
}

#[tokio::test]
async fn invite_list_names_come_from_one_lookup() {
    let e = env().await;
    let (owner, who, ..) = team(&e).await;
    for name in ["ann", "bea", "cy"] {
        pending_user(&e, &owner, name).await;
    }
    let (status, _, list) = get_as(&e.app, "/api/invites", &who).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let mut claimed: Vec<&str> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["claimed_by"].as_str().unwrap())
        .collect();
    claimed.sort_unstable();
    assert_eq!(claimed, ["ann", "bea", "cy"]);
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .all(|i| i["created_by"] == "olga")
    );
}

/// The extractor checks the role on its own connection. An owner demoted
/// while a change waits for the write lock must be refused inside it.
#[tokio::test]
async fn owner_demoted_while_waiting_for_the_write_lock_is_refused() {
    let e = env().await;
    let (_, who, op, _) = team(&e).await;
    let mut tx = e.st.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    users::set_role(&mut tx, &who_user(&e, &who).await, Role::Viewer)
        .await
        .unwrap();
    let racer = {
        let (app, who) = (e.app.clone(), who.clone());
        let id = op.id.clone();
        tokio::spawn(async move {
            call(
                &app,
                Method::PATCH,
                &format!("/api/users/{id}"),
                &who,
                Some(json!({"role": "viewer"})),
            )
            .await
        })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    tx.commit().await.unwrap();
    let (status, _, b) = racer.await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["error"], "forbidden");
    assert_eq!(b["message"], "Only an owner can do this.");
    let mut c = e.st.db.acquire().await.unwrap();
    let still = users::by_id(&mut c, &op.id).await.unwrap().unwrap();
    assert_eq!(still.role, Role::Operator);
    assert!(audit_rows(&e, "user.role_changed").await.is_empty());
}

async fn who_user(e: &Env, who: &Login) -> String {
    sqlx::query_scalar("SELECT user_id FROM sessions WHERE id = ?")
        .bind(&who.session_id)
        .fetch_one(&e.st.db)
        .await
        .unwrap()
}

/// A second owner with two open invites: one unclaimed, one claimed by a
/// pending user. Returns the owner, the invite ids and the pending user's id.
async fn owner_with_invites(e: &Env, name: &str) -> (Acct, Vec<String>, String) {
    let owner = add(e, name, false, false, false, false).await;
    let unclaimed = {
        let mut c = e.st.db.acquire().await.unwrap();
        invites::create(&mut c, Role::Operator, None, &owner.id, e.now())
            .await
            .unwrap()
            .1
            .id
    };
    let (claimed, pending) = pending_user(e, &owner, &format!("{name}-invitee")).await;
    let mut ids = vec![unclaimed, claimed];
    ids.sort();
    (owner, ids, pending)
}

/// The invites were revoked with their pending user, one audit row each.
async fn assert_invites_revoked(e: &Env, ids: &[String], pending: &str) {
    let mut c = e.st.db.acquire().await.unwrap();
    assert!(users::by_id(&mut c, pending).await.unwrap().is_none());
    let open: Vec<String> = invites::list_open(&mut c)
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert!(open.iter().all(|id| !ids.contains(id)), "{open:?}");
    drop(c);
    let mut rows = audit_rows(e, "invite.revoked").await;
    rows.sort();
    let want: Vec<(Option<String>, String)> = ids
        .iter()
        .map(|id| {
            (
                Some(id.clone()),
                r#"{"reason":"creator_removed"}"#.to_owned(),
            )
        })
        .collect();
    assert_eq!(rows, want);
}

#[tokio::test]
async fn demoting_an_owner_revokes_their_invites() {
    let e = env().await;
    let (_, who, ..) = team(&e).await;
    let (ola, ids, pending) = owner_with_invites(&e, "ola").await;
    let (status, _, b) = patch(&e, &ola.id, &who, json!({"role": "operator"})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_invites_revoked(&e, &ids, &pending).await;
}

#[tokio::test]
async fn demoting_yourself_revokes_your_invites() {
    let e = env().await;
    // olga stays an owner, so ola may step down.
    team(&e).await;
    let (ola, ids, pending) = owner_with_invites(&e, "ola").await;
    let me = login_sudo(&e, &ola).await;
    let (status, _, b) = patch(&e, &ola.id, &me, json!({"role": "viewer"})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_invites_revoked(&e, &ids, &pending).await;
}

#[tokio::test]
async fn disabling_an_owner_revokes_their_invites() {
    let e = env().await;
    let (_, who, ..) = team(&e).await;
    let (ola, ids, pending) = owner_with_invites(&e, "ola").await;
    let (status, _, b) = patch(&e, &ola.id, &who, json!({"disabled": true})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_invites_revoked(&e, &ids, &pending).await;
    // Disabling again changes nothing and writes nothing more.
    let (status, _, b) = patch(&e, &ola.id, &who, json!({"disabled": true})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    assert_eq!(audit_rows(&e, "invite.revoked").await.len(), 2);
}

#[tokio::test]
async fn removing_an_owner_revokes_their_invites() {
    let e = env().await;
    let (_, who, ..) = team(&e).await;
    let (ola, ids, pending) = owner_with_invites(&e, "ola").await;
    let (status, _, b) = delete(&e.app, &format!("/api/users/{}", ola.id), &who).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{b}");
    assert_invites_revoked(&e, &ids, &pending).await;
}

#[tokio::test]
async fn an_owner_kept_as_owner_keeps_their_invites() {
    let e = env().await;
    let (_, who, ..) = team(&e).await;
    let (ola, ids, _) = owner_with_invites(&e, "ola").await;
    let (status, _, b) = patch(&e, &ola.id, &who, json!({"role": "owner"})).await;
    assert_eq!(status, StatusCode::OK, "{b}");
    let mut c = e.st.db.acquire().await.unwrap();
    assert_eq!(invites::list_open(&mut c).await.unwrap().len(), ids.len());
    drop(c);
    assert!(audit_rows(&e, "invite.revoked").await.is_empty());
}

#[tokio::test]
async fn promoting_someone_who_cannot_sign_in_is_409() {
    let e = env().await;
    let (_, who, op, _) = team(&e).await;
    let (status, _, b) = patch(&e, &op.id, &who, json!({"role": "owner"})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["error"], "conflict");
    assert_eq!(
        b["message"],
        user_admin::no_sign_in(AuthMethods {
            passkey: true,
            password_totp: true,
        })
    );
    let mut c = e.st.db.acquire().await.unwrap();
    let u = users::by_id(&mut c, &op.id).await.unwrap().unwrap();
    assert_eq!(u.role, Role::Operator);
    drop(c);
    assert!(audit_rows(&e, "user.role_changed").await.is_empty());

    let able = add_with_role(&e, "pia", Role::Operator, true, true, false, false).await;
    let (status, _, b) = patch(&e, &able.id, &who, json!({"role": "owner"})).await;
    assert_eq!(
        (status, b["role"].as_str()),
        (StatusCode::OK, Some("owner")),
        "{b}"
    );
}
