//! The `events` table, the real `DbEventSink` (redaction, per-kind cap) and
//! `GET /api/events`.

mod common;
mod observe_common;

use aio_ops_auth::Role;
use aio_ops_observe_api::Severity;
use aio_ops_server::state_ext::observe::ticks;
use axum::http::StatusCode;
use common::acct;
use observe_common::env;
use serde_json::{Value, json};

async fn count(e: &observe_common::Env, kind: &str) -> i64 {
    aio_ops_db::sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM events WHERE kind = ?")
        .bind(kind)
        .fetch_one(&e.state.db)
        .await
        .unwrap()
}

async fn emit(e: &observe_common::Env, kind: &str, data: Value) {
    e.state
        .hub
        .events()
        .emit(kind, "agent", Severity::Warning, data)
        .await;
}

/// An acct env sharing nothing with the observe env: the API tests only need
/// the router, the sink and the DB, which `acct::env` provides.
async fn api_env() -> acct::Env {
    acct::env().await
}

async fn emit_acct(e: &acct::Env, kind: &str) {
    e.st.hub
        .events()
        .emit(kind, "agent", Severity::Info, json!({"n": 1}))
        .await;
}

#[tokio::test]
async fn install_sets_real_sink() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    emit(&e, "agent.down", json!({"status": "down"})).await;
    let rows = e.events_of("agent.down").await;
    assert_eq!(
        rows,
        [("agent.down".into(), "agent".into(), "warning".into())]
    );
}

#[tokio::test]
async fn sink_redacts_nested_strings() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    let secret = format!("pass{}={}", "word", "zq".repeat(6));
    e.state
        .hub
        .events()
        .emit(
            "agent.down",
            &format!("host {secret}"),
            Severity::Info,
            json!({"a": {"b": [secret.clone()]}, "n": 7}),
        )
        .await;
    let (subject, data): (String, String) =
        aio_ops_db::sqlx::query_as("SELECT subject, data FROM events")
            .fetch_one(&e.state.db)
            .await
            .unwrap();
    assert!(!subject.contains("zqzqzqzqzqzq"), "{subject}");
    assert!(!data.contains("zqzqzqzqzqzq"), "{data}");
    assert!(data.contains("\"n\":7"), "{data}");
}

#[tokio::test]
async fn sink_caps_rate_per_kind() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    for _ in 0..70 {
        emit(&e, "agent.down", json!({})).await;
    }
    assert_eq!(count(&e, "agent.down").await, 60);
    emit(&e, "metrics.series_limit", json!({})).await;
    assert_eq!(count(&e, "metrics.series_limit").await, 1, "other kind");

    e.clock.advance(60);
    emit(&e, "agent.down", json!({})).await;
    assert_eq!(count(&e, "agent.down").await, 61, "next minute stores");
}

#[tokio::test]
async fn sink_stores_unregistered_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    emit(&e, "zzz.unknown_kind", json!({})).await;
    emit(&e, "zzz.unknown_kind", json!({})).await;
    assert_eq!(count(&e, "zzz.unknown_kind").await, 2);
}

#[tokio::test]
async fn events_api_pages_by_cursor() {
    let e = api_env().await;
    let o = acct::add(&e, "owner1", true, false, false, false).await;
    let who = acct::login(&e, &o).await;
    for _ in 0..5 {
        emit_acct(&e, "agent.down").await;
    }
    emit_acct(&e, "metrics.series_limit").await;

    let (st, _, body) = acct::get_as(&e.app, "/api/events?limit=4", &who).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let ids: Vec<i64> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, [6, 5, 4, 3], "newest first");
    assert_eq!(body["items"][0]["kind"], "metrics.series_limit");
    assert_eq!(body["items"][0]["severity"], "info");
    assert_eq!(body["items"][0]["data"], json!({"n": 1}));
    assert_eq!(body["next_cursor"], 3);

    let (_, _, body) = acct::get_as(&e.app, "/api/events?limit=4&cursor=3", &who).await;
    let ids: Vec<i64> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids, [2, 1]);
    assert_eq!(body["next_cursor"], Value::Null);

    let (_, _, body) = acct::get_as(&e.app, "/api/events?kind=agent.down&limit=50", &who).await;
    assert_eq!(body["items"].as_array().unwrap().len(), 5);
}

#[tokio::test]
async fn events_api_rejects_bad_input() {
    let e = api_env().await;
    let o = acct::add(&e, "owner1", true, false, false, false).await;
    let who = acct::login(&e, &o).await;
    for uri in [
        "/api/events?kind=..x",
        "/api/events?kind=nodot",
        "/api/events?limit=0",
        "/api/events?limit=201",
        "/api/events?limit=abc",
    ] {
        let (st, _, body) = acct::get_as(&e.app, uri, &who).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(body["error"], "validation", "{uri}: {body}");
    }
}

#[tokio::test]
async fn events_api_requires_session() {
    let e = api_env().await;
    let (st, _, _) = common::get(&e.app, "/api/events").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn viewer_can_read_events() {
    let e = api_env().await;
    let v = acct::add_with_role(&e, "viewer1", Role::Viewer, true, false, false, false).await;
    let who = acct::login(&e, &v).await;
    emit_acct(&e, "agent.down").await;
    let (st, _, body) = acct::get_as(&e.app, "/api/events", &who).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn events_retention_deletes_older_than_30d() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    emit(&e, "agent.down", json!({})).await;
    e.clock.advance(29 * 86_400);
    emit(&e, "metrics.series_limit", json!({})).await;
    ticks::events_retention_tick(&e.state).await;
    assert_eq!(count(&e, "agent.down").await, 1, "29 d old stays");

    e.clock.advance(2 * 86_400);
    ticks::events_retention_tick(&e.state).await;
    assert_eq!(count(&e, "agent.down").await, 0, "31 d old goes");
    assert_eq!(count(&e, "metrics.series_limit").await, 1, "2 d old stays");
}

#[tokio::test]
async fn sink_redacts_object_keys() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    let secret = format!("pass{}={}", "word", "zq".repeat(6));
    let mut data = serde_json::Map::new();
    data.insert(secret.clone(), json!({ secret.clone(): 1 }));
    emit(&e, "agent.down", Value::Object(data)).await;
    let data: String = aio_ops_db::sqlx::query_scalar("SELECT data FROM events")
        .fetch_one(&e.state.db)
        .await
        .unwrap();
    assert!(!data.contains("zqzqzqzqzqzq"), "{data}");
}

#[tokio::test]
async fn sink_drops_malformed_kinds() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    for kind in ["..x", "nodot", "Agent.Down"] {
        emit(&e, kind, json!({})).await;
        emit(&e, kind, json!({})).await;
        assert_eq!(count(&e, kind).await, 0, "{kind}");
    }
    let total: i64 = aio_ops_db::sqlx::query_scalar("SELECT COUNT(*) FROM events")
        .fetch_one(&e.state.db)
        .await
        .unwrap();
    assert_eq!(total, 0);
}

#[tokio::test]
async fn events_api_data_is_always_an_object() {
    let e = api_env().await;
    let o = acct::add(&e, "owner1", true, false, false, false).await;
    let who = acct::login(&e, &o).await;
    for data in ["not json", "null", "[1,2]", "{\"ok\":true}"] {
        aio_ops_db::sqlx::query(
            "INSERT INTO events (ts, kind, subject, severity_hint, data) \
             VALUES (1, 'agent.down', 'agent', 'info', ?)",
        )
        .bind(data)
        .execute(&e.st.db)
        .await
        .unwrap();
    }
    let (st, _, body) = acct::get_as(&e.app, "/api/events", &who).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let datas: Vec<Value> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["data"].clone())
        .collect();
    assert_eq!(
        datas,
        [json!({"ok": true}), json!({}), json!({}), json!({})]
    );
}
