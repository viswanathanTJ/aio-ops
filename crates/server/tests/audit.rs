//! The audit log API: list, verify and export.

mod common;

use aio_ops_audit::export::CSV_HEADER;
use aio_ops_audit::{ActorKind, AuditEntry, AuditResult};
use aio_ops_auth::Role;
use aio_ops_db::sqlx;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use common::acct::{
    Acct, Env, Login, PASSWORD, add, add_with_role, env, get_as, login, login_sudo,
};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn append(e: &Env, kind: ActorKind, actor: Option<&str>, action: &str) -> i64 {
    e.st.audit
        .append(AuditEntry {
            actor_kind: kind,
            actor_id: actor.map(Into::into),
            ip: None,
            user_agent: None,
            action: action.to_owned(),
            target: None,
            summary: json!({}),
            result: AuditResult::Ok,
        })
        .await
        .unwrap()
}

/// An owner, an operator and a viewer, each signed in; the owner has sudo.
async fn team(e: &Env) -> (Acct, Login, Acct, Login, Acct, Login) {
    let owner = add(e, "olga", false, false, false, false).await;
    let ow = login_sudo(e, &owner).await;
    let op = add_with_role(e, "omar", Role::Operator, false, false, false, false).await;
    let opl = login(e, &op).await;
    let viewer = add_with_role(e, "vera", Role::Viewer, false, false, false, false).await;
    let vl = login(e, &viewer).await;
    (owner, ow, op, opl, viewer, vl)
}

async fn list(e: &Env, who: &Login, query: &str) -> (StatusCode, Value) {
    let (s, _, b) = get_as(&e.app, &format!("/api/audit{query}"), who).await;
    (s, b)
}

fn seqs(b: &Value) -> Vec<i64> {
    b["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["seq"].as_i64().unwrap())
        .collect()
}

/// A raw (non-JSON-parsed) response.
async fn raw(e: &Env, uri: &str, who: &Login) -> (StatusCode, HeaderMap, String) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::COOKIE, &who.cookie)
        .header("x-csrf-token", &who.csrf)
        .body(Body::empty())
        .unwrap();
    let resp = e.app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (
        parts.status,
        parts.headers,
        String::from_utf8(bytes.to_vec()).unwrap(),
    )
}

#[tokio::test]
async fn viewer_and_operator_can_list_and_verify() {
    let e = env().await;
    let (_o, _ow, _op, opl, _v, vl) = team(&e).await;
    for who in [&opl, &vl] {
        let (s, _) = list(&e, who, "").await;
        assert_eq!(s, StatusCode::OK);
        let (s, _, b) = get_as(&e.app, "/api/audit/verify", who).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["ok"], true);
        assert_eq!(b["retention_days"], 365);
    }
}

#[tokio::test]
async fn anonymous_gets_401() {
    let e = env().await;
    for uri in [
        "/api/audit",
        "/api/audit/verify",
        "/api/audit/export?format=csv",
    ] {
        let (s, _, b) = common::get(&e.app, uri).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(b["error"], "unauthorized");
    }
}

#[tokio::test]
async fn list_carries_actor_and_target_names() {
    let e = env().await;
    let (_o, ow, op, _opl, _v, _vl) = team(&e).await;
    let (s, _, _) = common::acct::call(
        &e.app,
        Method::PATCH,
        &format!("/api/users/{}", op.id),
        &ow,
        Some(json!({"role": "viewer"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, b) = list(&e, &ow, "?action=user").await;
    assert_eq!(s, StatusCode::OK);
    let row = &b["entries"][0];
    assert_eq!(row["action"], "user.role_changed");
    assert_eq!(row["actor_name"], "olga");
    assert_eq!(row["target_name"], "omar");
    assert_eq!(row["actor_kind"], "user");
    assert_eq!(row["hash"].as_str().unwrap().len(), 64);
    assert_eq!(row["summary"]["to"], "viewer");
}

#[tokio::test]
async fn pagination_with_cursor() {
    let e = env().await;
    let (_o, _ow, _op, _opl, _v, vl) = team(&e).await;
    for _ in 0..7 {
        append(&e, ActorKind::System, None, "a.b").await;
    }
    let (s, b) = list(&e, &vl, "?limit=3").await;
    assert_eq!((s, seqs(&b)), (StatusCode::OK, vec![7, 6, 5]));
    assert_eq!(b["next_cursor"], 5);
    let (_, b) = list(&e, &vl, "?limit=3&cursor=5").await;
    assert_eq!(seqs(&b), [4, 3, 2]);
    assert_eq!(b["next_cursor"], 2);
    let (_, b) = list(&e, &vl, "?limit=3&cursor=2").await;
    assert_eq!(seqs(&b), [1]);
    assert!(b["next_cursor"].is_null());
    // An exactly full last page does not promise another one.
    let (_, b) = list(&e, &vl, "?limit=7").await;
    assert_eq!(seqs(&b).len(), 7);
    assert!(b["next_cursor"].is_null());
}

#[tokio::test]
async fn action_category_filter() {
    let e = env().await;
    let (_o, _ow, _op, _opl, _v, vl) = team(&e).await;
    for a in ["auth.signin", "user.removed", "other.x", "authx.y"] {
        append(&e, ActorKind::System, None, a).await;
    }
    let (s, b) = list(&e, &vl, "?action=auth,user").await;
    assert_eq!((s, seqs(&b)), (StatusCode::OK, vec![2, 1]));
    for bad in ["a%25", "Auth", "auth,", "a.b.c"] {
        let (s, b) = list(&e, &vl, &format!("?action={bad}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(b["error"], "validation");
    }
}

#[tokio::test]
async fn actor_filter_by_username_and_kind() {
    let e = env().await;
    let (owner, ow, _op, _opl, _v, _vl) = team(&e).await;
    append(&e, ActorKind::System, None, "a.b").await;
    append(&e, ActorKind::User, Some(&owner.id), "a.b").await;
    append(&e, ActorKind::Cli, None, "a.b").await;
    append(&e, ActorKind::Anonymous, None, "a.b").await;
    let (_, b) = list(&e, &ow, "?actor=system").await;
    assert_eq!(seqs(&b), [1]);
    let (_, b) = list(&e, &ow, "?actor=cli").await;
    assert_eq!(seqs(&b), [3]);
    let (_, b) = list(&e, &ow, "?actor=anonymous").await;
    assert_eq!(seqs(&b), [4]);
    let (_, b) = list(&e, &ow, "?actor=olga").await;
    assert_eq!(seqs(&b), [2]);
    let (_, b) = list(&e, &ow, "?actor=OLGA").await;
    assert_eq!(seqs(&b), [2]);
    let (s, b) = list(&e, &ow, "?actor=nobody").await;
    assert_eq!(s, StatusCode::OK);
    assert!(b["entries"].as_array().unwrap().is_empty());
    assert!(b["next_cursor"].is_null());
}

#[tokio::test]
async fn from_to_with_offset() {
    let e = env().await;
    let (_o, _ow, _op, _opl, _v, vl) = team(&e).await;
    // The fake clock starts at 2027-01-15T08:00:00Z.
    for _ in 0..3 {
        append(&e, ActorKind::System, None, "a.b").await;
        e.clock.advance(3600);
    }
    // [09:00Z, 10:00Z): from is inclusive, to is exclusive.
    let (s, b) = list(
        &e,
        &vl,
        "?from=2027-01-15T14:30:00%2B05:30&to=2027-01-15T15:30:00%2B05:30",
    )
    .await;
    assert_eq!((s, seqs(&b)), (StatusCode::OK, vec![2]));
    let (_, b) = list(&e, &vl, "?from=2027-01-15T09:00:00Z").await;
    assert_eq!(seqs(&b), [3, 2]);
    let (_, b) = list(&e, &vl, "?to=2027-01-15T09:00:00Z").await;
    assert_eq!(seqs(&b), [1]);
    for bad in ["yesterday", "2027-01-15", "2027-01-15T09:00:00"] {
        let (s, b) = list(&e, &vl, &format!("?from={bad}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(b["error"], "validation");
    }
}

#[tokio::test]
async fn limit_bounds() {
    let e = env().await;
    let (_o, _ow, _op, _opl, _v, vl) = team(&e).await;
    for bad in ["0", "201", "-1", "x"] {
        let (s, b) = list(&e, &vl, &format!("?limit={bad}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
        assert_eq!(b["error"], "validation");
    }
    for ok in ["1", "200"] {
        let (s, _) = list(&e, &vl, &format!("?limit={ok}")).await;
        assert_eq!(s, StatusCode::OK, "{ok}");
    }
}

#[tokio::test]
async fn export_needs_sudo_for_every_role() {
    let e = env().await;
    let (_o, ow, op, opl, _v, vl) = team(&e).await;
    let uri = "/api/audit/export?format=csv";
    for who in [&opl, &vl] {
        let (s, _, b) = get_as(&e.app, uri, who).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(b["error"], "sudo_required");
    }
    let sudo_op = login_sudo(&e, &op).await;
    let (s, _, _) = raw(&e, uri, &sudo_op).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = raw(&e, uri, &ow).await;
    assert_eq!(s, StatusCode::OK);
    // No rows were written for the refused requests.
    let n: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'audit.exported'")
            .fetch_one(&e.st.db)
            .await
            .unwrap();
    assert_eq!(n, 2);
}

#[tokio::test]
async fn export_csv_headers_and_body() {
    let e = env().await;
    let (_o, ow, _op, _opl, _v, _vl) = team(&e).await;
    append(&e, ActorKind::System, None, "a.b").await;
    let (s, h, body) = raw(&e, "/api/audit/export?format=csv", &ow).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "text/csv; charset=utf-8");
    let cd = h[header::CONTENT_DISPOSITION].to_str().unwrap();
    let re = |s: &str| {
        s.strip_prefix("attachment; filename=\"aio-ops-audit-")
            .and_then(|r| r.strip_suffix(".csv\""))
            .is_some_and(|ts| {
                ts.len() == 16
                    && ts.as_bytes()[8] == b'T'
                    && ts.ends_with('Z')
                    && ts[..8].bytes().all(|b| b.is_ascii_digit())
                    && ts[9..15].bytes().all(|b| b.is_ascii_digit())
            })
    };
    assert!(re(cd), "{cd}");
    assert!(cd.contains("20270115T080000Z"), "{cd}");
    assert!(body.starts_with(CSV_HEADER));
    let last = body.trim_end().lines().last().unwrap();
    assert!(last.contains(",audit.exported,"), "{last}");
}

#[tokio::test]
async fn export_json_is_verifiable_array() {
    let e = env().await;
    let (_o, ow, _op, _opl, _v, _vl) = team(&e).await;
    for _ in 0..3 {
        append(&e, ActorKind::System, None, "a.b").await;
    }
    let (s, h, body) = raw(&e, "/api/audit/export?format=json", &ow).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "application/json");
    let cd = h[header::CONTENT_DISPOSITION].to_str().unwrap();
    assert!(cd.ends_with(".json\""), "{cd}");
    let rows: Vec<Value> = serde_json::from_str(&body).unwrap();
    assert_eq!(rows.len(), 4);
    let mut prev = "0".repeat(64);
    for r in &rows {
        let hash = r["hash"].as_str().unwrap();
        assert_eq!(hash.len(), 64);
        assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(r["prev_hash"], prev.as_str());
        prev = hash.to_owned();
    }
    assert_eq!(rows[3]["action"], "audit.exported");
    assert_eq!(rows[3]["actor_kind"], "user");
    assert_eq!(rows[3]["summary"]["format"], "json");
}

#[tokio::test]
async fn export_honours_filters() {
    let e = env().await;
    let (_o, ow, _op, _opl, _v, _vl) = team(&e).await;
    for a in ["auth.signin", "user.removed", "auth", "authx.y"] {
        append(&e, ActorKind::System, None, a).await;
    }
    let (s, _, body) = raw(
        &e,
        "/api/audit/export?format=json&action=auth&cursor=3",
        &ow,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let rows: Vec<Value> = serde_json::from_str(&body).unwrap();
    let actions: Vec<&str> = rows.iter().map(|r| r["action"].as_str().unwrap()).collect();
    assert_eq!(actions, ["auth.signin", "auth"]);
    // The export is recorded, with the filters echoed and no cursor.
    let summary: String =
        sqlx::query_scalar("SELECT summary FROM audit_log WHERE action = 'audit.exported'")
            .fetch_one(&e.st.db)
            .await
            .unwrap();
    let summary: Value = serde_json::from_str(&summary).unwrap();
    assert_eq!(summary["format"], "json");
    assert_eq!(summary["filters"]["action"], "auth");
    assert!(summary["filters"]["actor"].is_null());
    assert!(summary["filters"].get("cursor").is_none());
}

#[tokio::test]
async fn export_rejects_bad_params_without_recording() {
    let e = env().await;
    let (_o, ow, _op, _opl, _v, _vl) = team(&e).await;
    for q in [
        "",
        "?format=xml",
        "?format=csv&action=A%25",
        "?format=csv&from=nope",
    ] {
        let (s, _, body) = raw(&e, &format!("/api/audit/export{q}"), &ow).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{q}");
        assert!(body.contains("validation"), "{q}");
    }
    assert!(
        !e.audit_actions()
            .await
            .contains(&"audit.exported".to_owned())
    );
}

#[tokio::test]
async fn export_for_unknown_actor_is_empty_but_recorded() {
    let e = env().await;
    let (_o, ow, _op, _opl, _v, _vl) = team(&e).await;
    append(&e, ActorKind::System, None, "a.b").await;
    let (s, _, body) = raw(&e, "/api/audit/export?format=json&actor=nobody", &ow).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(serde_json::from_str::<Vec<Value>>(&body).unwrap().len(), 0);
    let (_, _, body) = raw(&e, "/api/audit/export?format=csv&actor=nobody", &ow).await;
    assert_eq!(body, CSV_HEADER);
    assert!(
        e.audit_actions()
            .await
            .contains(&"audit.exported".to_owned())
    );
}

#[tokio::test]
async fn export_csv_neutralises_user_agent() {
    let e = env().await;
    let (_o, ow, _op, _opl, _v, _vl) = team(&e).await;
    let pat = add(&e, "pat", true, true, false, false).await;
    // A real sign-in whose User-Agent would be a spreadsheet formula.
    let (s, _, step) = common::post_json(
        &e.app,
        "/api/auth/password",
        None,
        None,
        &json!({"username": "pat", "password": PASSWORD}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{step}");
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/auth/totp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::USER_AGENT, "=HYPERLINK(\"http://x\")")
        .body(Body::from(
            json!({"ticket": step["ticket"], "code": pat.code(&e)}).to_string(),
        ))
        .unwrap();
    let (s, _, body) = common::send(&e.app, req).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (s, _, body) = raw(&e, "/api/audit/export?format=csv", &ow).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("\"'=HYPERLINK(\"\"http://x\"\")\""), "{body}");
    // The JSON export keeps the raw value.
    let (_, _, body) = raw(&e, "/api/audit/export?format=json", &ow).await;
    let rows: Vec<Value> = serde_json::from_str(&body).unwrap();
    assert!(
        rows.iter()
            .any(|r| r["user_agent"] == "=HYPERLINK(\"http://x\")")
    );
}

#[tokio::test]
async fn verify_reports_tamper() {
    let e = env().await;
    let (_o, _ow, _op, _opl, _v, vl) = team(&e).await;
    for _ in 0..3 {
        append(&e, ActorKind::System, None, "a.b").await;
    }
    let (_, _, b) = get_as(&e.app, "/api/audit/verify", &vl).await;
    assert_eq!(
        (b["ok"].clone(), b["checked"].clone()),
        (json!(true), json!(3))
    );
    assert!(b["first_bad_seq"].is_null());
    assert!(b["anchor_seq"].is_null());
    sqlx::query("DROP TRIGGER audit_no_update")
        .execute(&e.st.db)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET action = 'x.edited' WHERE seq = 2")
        .execute(&e.st.db)
        .await
        .unwrap();
    let (s, _, b) = get_as(&e.app, "/api/audit/verify", &vl).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["ok"], false);
    assert_eq!(b["first_bad_seq"], 2);
}

#[tokio::test]
async fn verify_reports_retention_and_anchor() {
    let e = env().await;
    let (owner, _ow, _op, _opl, _v, _vl) = team(&e).await;
    for _ in 0..4 {
        append(&e, ActorKind::System, None, "a.b").await;
        e.clock.advance(86_400);
    }
    let cutoff = e.st.clock.now() - time::Duration::days(2);
    e.st.audit.prune(cutoff).await.unwrap().unwrap();
    // The first session idled out while the clock ran.
    let ow = login(&e, &owner).await;
    let (s, _, b) = get_as(&e.app, "/api/audit/verify", &ow).await;
    assert_eq!((s, b["ok"].clone()), (StatusCode::OK, json!(true)), "{b}");
    assert_eq!(b["anchor_seq"], 3);
    assert_eq!(b["retention_days"], 365);
}

/// Prunes four daily rows down to the last two and signs the owner in again.
/// Returns the login and the anchor seq.
async fn pruned(e: &Env) -> (Login, i64) {
    let (owner, ..) = team(e).await;
    for _ in 0..4 {
        append(e, ActorKind::System, None, "a.b").await;
        e.clock.advance(86_400);
    }
    let cutoff = e.st.clock.now() - time::Duration::days(2);
    let report = e.st.audit.prune(cutoff).await.unwrap().unwrap();
    (login(e, &owner).await, report.anchor_seq)
}

async fn untrigger(e: &Env, drop_trigger: &'static str) {
    sqlx::query(drop_trigger).execute(&e.st.db).await.unwrap();
}

#[tokio::test]
async fn verify_after_prune_reports_a_tampered_row_past_the_anchor() {
    let e = env().await;
    let (ow, anchor) = pruned(&e).await;
    let (_, _, b) = get_as(&e.app, "/api/audit/verify", &ow).await;
    assert_eq!(
        (b["ok"].clone(), b["anchor_seq"].clone()),
        (json!(true), json!(anchor)),
        "{b}"
    );
    let bad = anchor + 1;
    untrigger(&e, "DROP TRIGGER audit_no_update").await;
    sqlx::query("UPDATE audit_log SET action = 'x.edited' WHERE seq = ?")
        .bind(bad)
        .execute(&e.st.db)
        .await
        .unwrap();
    let (s, _, b) = get_as(&e.app, "/api/audit/verify", &ow).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (
            b["ok"].clone(),
            b["first_bad_seq"].clone(),
            b["anchor_seq"].clone()
        ),
        (json!(false), json!(bad), json!(anchor)),
        "{b}"
    );
}

#[tokio::test]
async fn verify_after_prune_reports_a_deleted_anchor_row() {
    let e = env().await;
    let (ow, anchor) = pruned(&e).await;
    untrigger(&e, "DROP TRIGGER audit_no_delete").await;
    sqlx::query("DELETE FROM audit_log WHERE seq = ?")
        .bind(anchor)
        .execute(&e.st.db)
        .await
        .unwrap();
    let next: i64 = sqlx::query_scalar("SELECT MIN(seq) FROM audit_log")
        .fetch_one(&e.st.db)
        .await
        .unwrap();
    assert!(next > anchor);
    let (s, _, b) = get_as(&e.app, "/api/audit/verify", &ow).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (b["ok"].clone(), b["first_bad_seq"].clone()),
        (json!(false), json!(next)),
        "{b}"
    );
}
