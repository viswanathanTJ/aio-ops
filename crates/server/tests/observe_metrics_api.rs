//! `GET /api/metrics/{summary,series,top,disks}` and
//! `GET`/`PUT /api/settings/metrics`.

mod common;
mod observe_common;

use aio_ops_auth::Role;
use aio_ops_metrics::chunk::Agg;
use aio_ops_metrics::collect::{Sample, UNIT_BPS, UNIT_BYTES, UNIT_LOAD, UNIT_PCT};
use aio_ops_metrics::retention::Retention;
use aio_ops_metrics::{Kind, SeriesKey};
use aio_ops_server::state_ext::observe::ticks;
use axum::http::{Method, StatusCode};
use common::acct::{self, Login};
use observe_common::{ApiEnv, api_env, api_env_without_metrics_db};
use serde_json::{Value, json};

const HOUR: i64 = 3600;

fn sample(key: &str, unit: &'static str, v: f32) -> Sample {
    Sample {
        key: SeriesKey::new(key.to_string()).unwrap(),
        kind: Kind::Gauge,
        unit,
        value: v,
    }
}

async fn owner(env: &ApiEnv) -> (acct::Acct, Login) {
    let o = acct::add(&env.e, "owner1", true, false, false, false).await;
    let who = acct::login(&env.e, &o).await;
    (o, who)
}

async fn get(env: &ApiEnv, who: &Login, uri: &str) -> (StatusCode, Value) {
    let (st, _, body) = acct::get_as(&env.e.app, uri, who).await;
    (st, body)
}

async fn put(env: &ApiEnv, who: &Login, body: Value) -> (StatusCode, Value) {
    let (st, _, body) = acct::call(
        &env.e.app,
        Method::PUT,
        "/api/settings/metrics",
        who,
        Some(body),
    )
    .await;
    (st, body)
}

/// Registers `key` and stores one 1m row per hour in `[from_h, to_h)`
/// (hour starts), each minute at `value(hour)`; then rolls each hour up.
async fn seed_hours(
    env: &ApiEnv,
    key: &str,
    unit: &str,
    hours: &[i64],
    value: impl Fn(i64) -> f32,
) {
    let store = env.e.st.observe.metrics.store().unwrap();
    let id = store
        .ensure_series(
            &SeriesKey::new(key.into()).unwrap(),
            Kind::Gauge,
            unit,
            env.e.now(),
        )
        .await
        .unwrap()
        .unwrap();
    for &h in hours {
        let v = value(h);
        let a = Agg {
            avg: v,
            min: v,
            max: v,
        };
        store.upsert_1m(&[(id, h, vec![a; 60])]).await.unwrap();
        store.rollup_hour(h).await.unwrap();
    }
}

fn hour_floor(t: i64) -> i64 {
    t.div_euclid(HOUR) * HOUR
}

#[tokio::test]
async fn summary_has_tiles_and_facts() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    let m = &env.e.st.observe.metrics;
    // Facts come from the real /proc; only their shape is checked.
    ticks::host_tick(&env.e.st).await;
    let now = env.e.now();
    m.record(
        now,
        vec![
            sample("host.cpu.total", UNIT_PCT, 12.5),
            sample("host.load.1", UNIT_LOAD, 0.5),
            sample("host.load.5", UNIT_LOAD, 0.25),
            sample("host.load.15", UNIT_LOAD, 0.125),
            sample("host.mem.used", UNIT_BYTES, 2_000_000.0),
            sample("host.mem.cache", UNIT_BYTES, 1_000_000.0),
            sample("host.mem.swap_used", UNIT_BYTES, 0.0),
            sample("host.net.eth0.rx_bps", UNIT_BPS, 1000.0),
            sample("host.net.eth0.tx_bps", UNIT_BPS, 500.0),
            sample("host.net.eth1.rx_bps", UNIT_BPS, 24.0),
        ],
    )
    .await;
    ticks::flush_tick(&env.e.st).await;
    // Two finished hours of eth0 rx this month at 1000 B/s.
    let h = hour_floor(now);
    seed_hours(
        &env,
        "host.net.eth0.rx_bps",
        UNIT_BPS,
        &[h - 2 * HOUR, h - HOUR],
        |_| 1000.0,
    )
    .await;

    let (st, b) = get(&env, &who, "/api/metrics/summary").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["sampled_at"], now);
    assert_eq!(b["cpu"]["total_pct"], 12.5);
    assert_eq!(b["cpu"]["load"], json!([0.5, 0.25, 0.125]));
    assert_eq!(b["mem"]["used"], 2_000_000);
    assert_eq!(b["mem"]["cache"], 1_000_000);
    assert_eq!(b["mem"]["swap_used"], 0);
    assert_eq!(b["net"]["rx_bps"], 1024.0, "eth0 + eth1");
    assert_eq!(b["net"]["tx_bps"], 500.0);
    assert_eq!(b["net"]["month_bytes"], 2.0 * 3600.0 * 1000.0);
    assert_eq!(b["guard_active"], false);
    let facts = &b["facts"];
    for k in ["uptime_s", "users", "reboot_required", "cpus", "mem_total"] {
        assert!(!facts[k].is_null(), "facts.{k}: {b}");
    }
    assert!(facts.get("updates_pending").is_some(), "{b}");
    assert_eq!(b["mem"]["total"], facts["mem_total"]);

    // 31 s later the 10 s samples are stale (3 intervals).
    env.e.clock.advance(31);
    let (_, b) = get(&env, &who, "/api/metrics/summary").await;
    assert_eq!(b["cpu"]["total_pct"], Value::Null, "{b}");
    assert_eq!(b["cpu"]["load"], json!([null, null, null]));
    assert_eq!(b["net"]["rx_bps"], Value::Null);
    assert_eq!(b["mem"]["used"], Value::Null);
}

#[tokio::test]
async fn summary_drops_samples_from_the_future() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    let m = &env.e.st.observe.metrics;
    let now = env.e.now();
    let interval = m.host_interval_s();
    // Taken before the clock stepped back: one interval ahead is still
    // fresh, anything further is not.
    m.record(
        now + interval,
        vec![sample("host.cpu.total", UNIT_PCT, 7.0)],
    )
    .await;
    m.record(
        now + interval + 1,
        vec![sample("host.load.1", UNIT_LOAD, 0.5)],
    )
    .await;
    let (st, b) = get(&env, &who, "/api/metrics/summary").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["cpu"]["total_pct"], 7.0, "{b}");
    assert_eq!(b["cpu"]["load"][0], Value::Null, "{b}");
    assert_eq!(b["sampled_at"], now + interval);
}

#[tokio::test]
async fn metrics_routes_are_503_when_metrics_db_did_not_open() {
    let env = api_env_without_metrics_db().await;
    let (_o, who) = owner(&env).await;
    assert!(env.e.st.observe.metrics.store().is_err(), "soft-failed");
    for uri in [
        "/api/metrics/summary",
        "/api/metrics/series?keys=host.cpu.total&range=1h",
        "/api/metrics/top?by=cpu",
        "/api/metrics/disks",
    ] {
        // Twice: every call answers the same quiet 503.
        for _ in 0..2 {
            let (st, b) = get(&env, &who, uri).await;
            assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {b}");
            assert_eq!(b["error"], "metrics_unavailable", "{uri}: {b}");
        }
    }
    // Settings do not need metrics.db.
    let (st, b) = get(&env, &who, "/api/settings/metrics").await;
    assert_eq!(st, StatusCode::OK, "{b}");
}

#[tokio::test]
async fn summary_disk_is_root_mount_with_forecast() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    ticks::disk_tick(&env.e.st).await;
    let h = hour_floor(env.e.now());
    // 24 finished hours growing 1 GB per hour.
    let hours: Vec<i64> = (1..=24).rev().map(|i| h - i * HOUR).collect();
    seed_hours(&env, "host.disk./.used", UNIT_BYTES, &hours, |t| {
        (34_000_000_000_i64 + (t - (h - 24 * HOUR)) / HOUR * 1_000_000_000) as f32
    })
    .await;

    let (st, b) = get(&env, &who, "/api/metrics/summary").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let d = &b["disk"];
    assert_eq!(d["mount"], "/", "{b}");
    assert_eq!(d["used"], 58_000_000_000_u64);
    assert_eq!(d["total"], 160_000_000_000_u64);
    assert!(
        (d["used_pct"].as_f64().unwrap() - 36.25).abs() < 0.01,
        "{d}"
    );
    let growth = d["growth_bytes_per_week"].as_f64().expect("growth");
    assert!((growth - 168e9).abs() < 1e9, "{growth}");
    let full_in = d["full_in_s"].as_i64().expect("full_in_s");
    // About (160 - 58) GB at 1 GB/h.
    assert!((full_in - 102 * HOUR).abs() < 2 * HOUR, "{full_in}");
}

#[tokio::test]
async fn summary_without_disk_usage_has_no_disk_tile() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    let (st, b) = get(&env, &who, "/api/metrics/summary").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["disk"], Value::Null);
    assert_eq!(b["cpu"]["total_pct"], Value::Null);
    assert_eq!(b["net"]["month_bytes"], 0.0);
}

async fn seed_cpu_now(env: &ApiEnv) {
    let m = &env.e.st.observe.metrics;
    m.record(env.e.now(), vec![sample("host.cpu.total", UNIT_PCT, 5.0)])
        .await;
    ticks::flush_tick(&env.e.st).await;
}

#[tokio::test]
async fn series_picks_resolution_by_range() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    seed_cpu_now(&env).await;
    for (range, res, step) in [
        ("1h", "raw", 10),
        ("24h", "1m", 120),
        ("7d", "1m", 840),
        ("30d", "1h", 3600),
    ] {
        let (st, b) = get(
            &env,
            &who,
            &format!("/api/metrics/series?keys=host.cpu.total&range={range}"),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{range}: {b}");
        assert_eq!(b["resolution"], res, "{range}");
        assert_eq!(b["step_s"], step, "{range}");
        assert_eq!(b["series"][0]["key"], "host.cpu.total");
        assert_eq!(b["series"][0]["unit"], UNIT_PCT);
    }
    // The newest raw point is the sample just recorded and flushed.
    let (_, b) = get(
        &env,
        &who,
        "/api/metrics/series?keys=host.cpu.total&range=1h",
    )
    .await;
    let pts = b["series"][0]["points"].as_array().unwrap();
    assert_eq!(pts.len(), 360);
    assert_eq!(pts[359], json!([env.e.now() as f64, 5.0, 5.0]));
    assert_eq!(pts[0][1], Value::Null);
}

#[tokio::test]
async fn series_falls_back_when_retention_is_shorter_than_range() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    seed_cpu_now(&env).await;
    env.e.st.observe.metrics.set_retention(Retention {
        m1_d: 3,
        ..Retention::default()
    });
    let (st, b) = get(
        &env,
        &who,
        "/api/metrics/series?keys=host.cpu.total&range=7d",
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["resolution"], "1h", "1m kept only 3 days");
    assert_eq!(b["step_s"], 3600);
}

#[tokio::test]
async fn series_caps_at_720_points() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    seed_cpu_now(&env).await;
    for range in ["1h", "24h", "7d", "30d"] {
        let (_, b) = get(
            &env,
            &who,
            &format!("/api/metrics/series?keys=host.cpu.total&range={range}"),
        )
        .await;
        let n = b["series"][0]["points"].as_array().unwrap().len();
        assert!(n <= 720, "{range}: {n}");
        assert!(n >= 360, "{range}: {n}");
    }
    // A coarser step is honoured; a finer one than native is ignored.
    let (_, b) = get(
        &env,
        &who,
        "/api/metrics/series?keys=host.cpu.total&range=24h&step=3600",
    )
    .await;
    assert_eq!(b["step_s"], 3600);
    assert_eq!(b["series"][0]["points"].as_array().unwrap().len(), 24);
    let (_, b) = get(
        &env,
        &who,
        "/api/metrics/series?keys=host.cpu.total&range=1h&step=1",
    )
    .await;
    assert_eq!(b["step_s"], 10);
}

#[tokio::test]
async fn series_rejects_17_keys() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    let keys: Vec<String> = (0..17).map(|i| format!("host.cpu.core.{i}")).collect();
    let sixteen = keys[..16].join(",");
    let (st, b) = get(
        &env,
        &who,
        &format!("/api/metrics/series?keys={sixteen}&range=1h"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    for uri in [
        format!("/api/metrics/series?keys={}&range=1h", keys.join(",")),
        "/api/metrics/series?keys=&range=1h".to_string(),
        "/api/metrics/series?keys=a,,b&range=1h".to_string(),
        "/api/metrics/series?keys=host.cpu.total&range=2h".to_string(),
        "/api/metrics/series?keys=host.cpu.total".to_string(),
        "/api/metrics/series?keys=host.cpu.total&range=1h&step=x".to_string(),
    ] {
        let (st, b) = get(&env, &who, &uri).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{uri}: {b}");
        assert_eq!(b["error"], "validation", "{uri}");
    }
}

#[tokio::test]
async fn series_prefix_expands() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    let now = env.e.now();
    env.e
        .st
        .observe
        .metrics
        .record(
            now,
            vec![
                sample("host.net.eth0.rx_bps", UNIT_BPS, 1.0),
                sample("host.net.eth0.tx_bps", UNIT_BPS, 2.0),
                sample("host.net.eth01.rx_bps", UNIT_BPS, 3.0),
                sample("host.cpu.total", UNIT_PCT, 4.0),
            ],
        )
        .await;
    ticks::flush_tick(&env.e.st).await;
    let keys_of = |b: &Value| -> Vec<String> {
        b["series"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["key"].as_str().unwrap().to_owned())
            .collect()
    };
    let (st, b) = get(
        &env,
        &who,
        "/api/metrics/series?keys=host.net.eth0.,host.cpu.total&range=1h",
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(
        keys_of(&b),
        [
            "host.net.eth0.rx_bps",
            "host.net.eth0.tx_bps",
            "host.cpu.total"
        ],
        "the trailing dot keeps eth01 out"
    );
    assert_eq!(b["series"][0]["unit"], UNIT_BPS);
    // Without the dot it is an exact key, which does not exist.
    let (st, b) = get(
        &env,
        &who,
        "/api/metrics/series?keys=host.net.eth0&range=1h",
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert!(keys_of(&b).is_empty());
    // A prefix that matches over 16 series is refused.
    let many: Vec<Sample> = (0..17)
        .map(|i| sample(&format!("host.cpu.core.{i}"), UNIT_PCT, 1.0))
        .collect();
    env.e.st.observe.metrics.record(now, many).await;
    ticks::flush_tick(&env.e.st).await;
    let (st, _) = get(
        &env,
        &who,
        "/api/metrics/series?keys=host.cpu.core.&range=1h",
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn top_is_empty_without_container_series() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    seed_cpu_now(&env).await;
    for by in ["cpu", "mem", "net"] {
        let (st, b) = get(&env, &who, &format!("/api/metrics/top?by={by}")).await;
        assert_eq!(st, StatusCode::OK, "{b}");
        assert_eq!(b, json!({"items": []}));
    }
    let (st, b) = get(&env, &who, "/api/metrics/top?by=disk").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(b["error"], "validation");
}

#[tokio::test]
async fn top_ranks_container_series() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    let now = env.e.now();
    env.e
        .st
        .observe
        .metrics
        .record(
            now,
            vec![
                sample("ctr.api.cpu_pct", UNIT_PCT, 10.0),
                sample("ctr.worker-queue.cpu_pct", UNIT_PCT, 40.0),
                sample("unit.postgres-16.cpu_pct", UNIT_PCT, 20.0),
                sample("ctr.api.rx_bps", UNIT_BPS, 100.0),
                sample("ctr.api.tx_bps", UNIT_BPS, 50.0),
            ],
        )
        .await;
    ticks::flush_tick(&env.e.st).await;
    let (st, b) = get(&env, &who, "/api/metrics/top?by=cpu").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let items = b["items"].as_array().unwrap();
    let got: Vec<(&str, &str, f64)> = items
        .iter()
        .map(|i| {
            (
                i["key"].as_str().unwrap(),
                i["label"].as_str().unwrap(),
                i["value"].as_f64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            ("ctr.worker-queue", "worker-queue", 40.0),
            ("unit.postgres-16", "postgres-16", 20.0),
            ("ctr.api", "api", 10.0)
        ]
    );
    assert_eq!(items[0]["unit"], UNIT_PCT);
    let trend = items[0]["trend"].as_array().unwrap();
    assert!(trend.len() <= 48 && !trend.is_empty(), "{}", trend.len());

    let (_, b) = get(&env, &who, "/api/metrics/top?by=net").await;
    assert_eq!(b["items"][0]["key"], "ctr.api");
    assert_eq!(b["items"][0]["value"], 150.0, "rx + tx");
    assert_eq!(b["items"][0]["unit"], UNIT_BPS);
}

#[tokio::test]
async fn disks_lists_last_disk_usage() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    let (st, b) = get(&env, &who, "/api/metrics/disks").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b, json!([]), "no DiskUsage yet");

    ticks::disk_tick(&env.e.st).await;
    let (st, b) = get(&env, &who, "/api/metrics/disks").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let d = b.as_array().unwrap();
    assert_eq!(d.len(), 2);
    assert_eq!(d[0]["mount"], "/");
    assert_eq!(d[0]["fs_type"], "ext4");
    assert_eq!(d[0]["used"], 58_000_000_000_u64);
    assert_eq!(d[0]["total"], 160_000_000_000_u64);
    assert!((d[0]["used_pct"].as_f64().unwrap() - 36.25).abs() < 0.01);
    assert!(
        (d[0]["inodes_pct"].as_f64().unwrap() - 10.0).abs() < 0.1,
        "{b}"
    );
    assert_eq!(d[0]["full_in_s"], Value::Null, "no history");
    assert_eq!(d[1]["mount"], "/mnt/data");
    assert_eq!(d[1]["fs_type"], "xfs");
}

#[tokio::test]
async fn settings_get_is_open_to_every_role() {
    let env = api_env().await;
    let v = acct::add_with_role(&env.e, "viewer1", Role::Viewer, true, false, false, false).await;
    let who = acct::login(&env.e, &v).await;
    let (st, b) = get(&env, &who, "/api/settings/metrics").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b, json!({"raw_h": 24, "m1_d": 7, "h1_d": 90}));
}

#[tokio::test]
async fn settings_put_requires_owner_sudo() {
    let env = api_env().await;
    let op = acct::add_with_role(&env.e, "op1", Role::Operator, true, false, false, false).await;
    let op_who = acct::login_sudo(&env.e, &op).await;
    let body = json!({"raw_h": 48, "m1_d": 7, "h1_d": 90});
    let (st, b) = put(&env, &op_who, body.clone()).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["error"], "forbidden");

    let (_o, who) = owner(&env).await;
    let (st, b) = put(&env, &who, body).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["error"], "sudo_required");
    assert_eq!(env.e.st.observe.metrics.retention(), Retention::default());
}

async fn setting_row(env: &ApiEnv) -> Option<String> {
    aio_ops_db::sqlx::query_scalar::<_, String>(
        "SELECT value FROM settings WHERE key = 'metrics.retention'",
    )
    .fetch_optional(&env.e.st.db)
    .await
    .unwrap()
}

async fn metrics_audits(env: &ApiEnv) -> Vec<Value> {
    aio_ops_db::sqlx::query_scalar::<_, String>(
        "SELECT summary FROM audit_log WHERE action = 'settings.metrics_updated' ORDER BY seq",
    )
    .fetch_all(&env.e.st.db)
    .await
    .unwrap()
    .into_iter()
    .map(|s| serde_json::from_str(&s).unwrap())
    .collect()
}

#[tokio::test]
async fn settings_put_writes_row_and_audit_in_one_tx() {
    let env = api_env().await;
    let o = acct::add(&env.e, "owner1", true, false, false, false).await;
    let who = acct::login_sudo(&env.e, &o).await;
    let (st, b) = put(&env, &who, json!({"raw_h": 48, "m1_d": 7, "h1_d": 90})).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b, json!({"raw_h": 48, "m1_d": 7, "h1_d": 90}));
    let row: Value = serde_json::from_str(&setting_row(&env).await.unwrap()).unwrap();
    assert_eq!(row, json!({"raw_h": 48, "m1_d": 7, "h1_d": 90}));
    assert_eq!(metrics_audits(&env).await, [json!({"changed": ["raw_h"]})]);
    assert_eq!(env.e.st.observe.metrics.retention().raw_h, 48);

    let (st, _) = put(&env, &who, json!({"raw_h": 12, "m1_d": 14, "h1_d": 365})).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        metrics_audits(&env).await[1],
        json!({"changed": ["raw_h", "m1_d", "h1_d"]})
    );

    // A failing audit insert takes the setting change with it.
    common::block_audit(&env.e.st.db).await;
    let (st, b) = put(&env, &who, json!({"raw_h": 6, "m1_d": 14, "h1_d": 365})).await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR, "{b}");
    let row: Value = serde_json::from_str(&setting_row(&env).await.unwrap()).unwrap();
    assert_eq!(row["raw_h"], 12);
    assert_eq!(env.e.st.observe.metrics.retention().raw_h, 12);
    let (_, b) = get(&env, &who, "/api/settings/metrics").await;
    assert_eq!(b["raw_h"], 12);
}

#[tokio::test]
async fn settings_put_rejects_out_of_range() {
    let env = api_env().await;
    let o = acct::add(&env.e, "owner1", true, false, false, false).await;
    let who = acct::login_sudo(&env.e, &o).await;
    for (body, field) in [
        (json!({"raw_h": 73, "m1_d": 7, "h1_d": 90}), "raw_h"),
        (json!({"raw_h": 0, "m1_d": 7, "h1_d": 90}), "raw_h"),
        (json!({"raw_h": 24, "m1_d": 31, "h1_d": 90}), "m1_d"),
        (json!({"raw_h": 24, "m1_d": 7, "h1_d": 6}), "h1_d"),
        (json!({"raw_h": 24, "m1_d": 7, "h1_d": 731}), "h1_d"),
    ] {
        let (st, b) = put(&env, &who, body.clone()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(b["error"], "validation");
        assert!(b["message"].as_str().unwrap().contains(field), "{b}");
    }
    for body in [
        json!({"raw_h": 24, "m1_d": 7}),
        json!({"raw_h": -1, "m1_d": 7, "h1_d": 90}),
        json!({"raw_h": 24, "m1_d": 7, "h1_d": 90, "extra": 1}),
    ] {
        let (st, b) = put(&env, &who, body.clone()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(b["error"], "validation");
    }
    assert_eq!(setting_row(&env).await, None);
    assert!(metrics_audits(&env).await.is_empty());
}

#[tokio::test]
async fn settings_put_noop_writes_no_audit() {
    let env = api_env().await;
    let o = acct::add(&env.e, "owner1", true, false, false, false).await;
    let who = acct::login_sudo(&env.e, &o).await;
    let (st, b) = put(&env, &who, json!({"raw_h": 24, "m1_d": 7, "h1_d": 90})).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b, json!({"raw_h": 24, "m1_d": 7, "h1_d": 90}));
    assert_eq!(setting_row(&env).await, None, "defaults unchanged: no row");
    assert!(metrics_audits(&env).await.is_empty());

    put(&env, &who, json!({"raw_h": 30, "m1_d": 7, "h1_d": 90})).await;
    put(&env, &who, json!({"raw_h": 30, "m1_d": 7, "h1_d": 90})).await;
    assert_eq!(metrics_audits(&env).await.len(), 1);
}

#[tokio::test]
async fn all_metrics_reads_need_session() {
    let env = api_env().await;
    for uri in [
        "/api/metrics/summary",
        "/api/metrics/series?keys=host.cpu.total&range=1h",
        "/api/metrics/top?by=cpu",
        "/api/metrics/disks",
        "/api/settings/metrics",
    ] {
        let (st, _, _) = common::get(&env.e.app, uri).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{uri}");
    }
    let (st, _, _) = common::send(
        &env.e.app,
        common::request(
            Method::PUT,
            "/api/settings/metrics",
            None,
            None,
            Some(&json!({"raw_h": 24, "m1_d": 7, "h1_d": 90})),
        ),
    )
    .await;
    assert!(
        st == StatusCode::UNAUTHORIZED || st == StatusCode::FORBIDDEN,
        "{st}"
    );
}

#[tokio::test]
async fn series_prefix_matching_nothing_is_empty() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    let (st, b) = get(&env, &who, "/api/metrics/series?keys=ctr.&range=1h").await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["series"], json!([]));
    assert_eq!(b["resolution"], "raw");
}

#[tokio::test]
async fn series_bounds_keys_before_reading() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    seed_cpu_now(&env).await;
    let seventeen = vec!["nope."; 17].join(",");
    // Would dedupe to one known series, but the part count is checked first.
    let seventeen_exact = vec!["host.cpu.total"; 17].join(",");
    let long = "a".repeat(16 * 257 + 1);
    for keys in [seventeen, seventeen_exact, long] {
        let (st, b) = get(
            &env,
            &who,
            &format!("/api/metrics/series?keys={keys}&range=1h"),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{b}");
        assert_eq!(b["error"], "validation");
        assert!(b["message"].as_str().unwrap().contains("keys"), "{b}");
    }
    // 16 identical parts are within the bound and resolve once.
    let sixteen = vec!["host.cpu.total"; 16].join(",");
    let (st, b) = get(
        &env,
        &who,
        &format!("/api/metrics/series?keys={sixteen}&range=1h"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["series"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn series_rejects_non_positive_step() {
    let env = api_env().await;
    let (_o, who) = owner(&env).await;
    for step in ["0", "-5"] {
        let (st, b) = get(
            &env,
            &who,
            &format!("/api/metrics/series?keys=host.cpu.total&range=1h&step={step}"),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{step}: {b}");
        assert_eq!(b["error"], "validation");
        assert!(b["message"].as_str().unwrap().contains("step"), "{b}");
    }
}
