//! The observe lane's server wiring: startup, the collector ticks, the
//! rollup catch-up and the `agent.down` / `self.resource_guard` events. Each
//! test drives one tick at a time on a `FakeClock`; `spawn_all` never runs.

mod common;
mod observe_common;

use aio_ops_metrics::retention::Retention;
use aio_ops_metrics::schedule::{GUARDED_INTERVAL_S, NORMAL_INTERVAL_S};
use aio_ops_metrics::{Kind, MAX_SERIES, SeriesKey, collect::Sample, query::Resolution};
use aio_ops_server::state_ext::observe::ticks;
use observe_common::{env, env_unstarted};

const MIB: u64 = 1024 * 1024;

async fn set_retention_setting(state: &aio_ops_server::AppState, value: &str) {
    aio_ops_db::sqlx::query("INSERT INTO settings (key, value) VALUES ('metrics.retention', ?)")
        .bind(value)
        .execute(&state.db)
        .await
        .unwrap();
}

#[tokio::test]
async fn startup_creates_metrics_db_and_loads_retention() {
    let dir = tempfile::tempdir().unwrap();
    let e = env_unstarted(dir.path()).await;
    let m = &e.state.observe.metrics;
    assert!(m.store().is_err(), "no store before startup");
    set_retention_setting(&e.state, r#"{"raw_h":12,"m1_d":3,"h1_d":30}"#).await;

    aio_ops_server::tasks::startup(&e.state).await.unwrap();

    assert!(dir.path().join("metrics.db").exists());
    assert!(m.store().is_ok());
    assert_eq!(
        m.retention(),
        Retention {
            raw_h: 12,
            m1_d: 3,
            h1_d: 30
        }
    );
}

#[tokio::test]
async fn startup_soft_fails_when_metrics_db_cannot_open() {
    let dir = tempfile::tempdir().unwrap();
    let e = env_unstarted(dir.path()).await;
    std::fs::create_dir(dir.path().join("metrics.db")).unwrap();

    aio_ops_server::tasks::startup(&e.state)
        .await
        .expect("the panel still boots");

    let m = &e.state.observe.metrics;
    assert!(m.store().is_err(), "left in the not-started state");
    // Ticks no-op instead of panicking.
    ticks::host_tick(&e.state).await;
    ticks::disk_tick(&e.state).await;
    ticks::flush_tick(&e.state).await;
    ticks::rollup_tick(&e.state).await;
    ticks::retention_tick(&e.state).await;
    assert_eq!(m.latest("host.mem.used_pct").await, None);
}

#[tokio::test]
async fn startup_retention_defaults_when_missing_and_clamps() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    assert_eq!(e.state.observe.metrics.retention(), Retention::default());

    let dir = tempfile::tempdir().unwrap();
    let e = env_unstarted(dir.path()).await;
    set_retention_setting(&e.state, "not json").await;
    aio_ops_server::tasks::startup(&e.state).await.unwrap();
    assert_eq!(e.state.observe.metrics.retention(), Retention::default());

    let dir = tempfile::tempdir().unwrap();
    let e = env_unstarted(dir.path()).await;
    set_retention_setting(&e.state, r#"{"raw_h":500,"m1_d":0,"h1_d":1}"#).await;
    aio_ops_server::tasks::startup(&e.state).await.unwrap();
    assert_eq!(
        e.state.observe.metrics.retention(),
        Retention {
            raw_h: 72,
            m1_d: 1,
            h1_d: 7
        }
    );
}

#[tokio::test]
async fn disk_tick_records_host_disk_series() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    let m = &e.state.observe.metrics;

    ticks::disk_tick(&e.state).await;

    let now = e.now();
    let (ts, pct) = m.latest("host.disk./.used_pct").await.expect("used_pct");
    assert_eq!(ts, now);
    assert!((pct - 36.25).abs() < 0.01, "{pct}");
    assert_eq!(
        m.latest("host.disk./.used").await,
        Some((now, 58_000_000_000_f32))
    );
    assert_eq!(
        m.latest("host.disk./.total").await,
        Some((now, 160_000_000_000_f32))
    );
    assert!(m.latest("host.disk./.inodes_pct").await.is_some());
    assert!(m.latest("host.disk./mnt/data.used_pct").await.is_some());
    let mounts: Vec<String> = m.disks().into_iter().map(|d| d.mount).collect();
    assert_eq!(mounts, ["/", "/mnt/data"]);
}

#[tokio::test]
async fn disk_tick_error_records_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    e.agent
        .as_ref()
        .unwrap()
        .scenario("observe", "error")
        .unwrap();

    ticks::disk_tick(&e.state).await;

    assert_eq!(
        e.state.observe.metrics.latest("host.disk./.used_pct").await,
        None
    );
    assert!(e.state.observe.metrics.disks().is_empty());
}

#[tokio::test]
async fn agent_down_raises_one_event_after_60s() {
    let dir = tempfile::tempdir().unwrap();
    let mut e = env(dir.path()).await;
    ticks::agent_watch_tick(&e.state).await;
    assert!(e.events_of("agent.down").await.is_empty(), "agent is up");

    e.stop_agent();
    for _ in 0..6 {
        e.clock.advance(10);
        ticks::agent_watch_tick(&e.state).await;
    }
    // Down first seen at +10; +60 is only 50 s later.
    assert!(e.events_of("agent.down").await.is_empty(), "not yet 60 s");
    e.clock.advance(10);
    ticks::agent_watch_tick(&e.state).await;
    let down = e.events_of("agent.down").await;
    assert_eq!(down.len(), 1, "{down:?}");
    assert_eq!(down[0].1, "agent");
    assert_eq!(down[0].2, "critical");

    for _ in 0..5 {
        e.clock.advance(10);
        ticks::agent_watch_tick(&e.state).await;
    }
    assert_eq!(
        e.events_of("agent.down").await.len(),
        1,
        "still one at +120"
    );

    // Back up for one check re-arms the watch.
    e.start_agent();
    e.clock.advance(10);
    ticks::agent_watch_tick(&e.state).await;
    e.stop_agent();
    for _ in 0..7 {
        e.clock.advance(10);
        ticks::agent_watch_tick(&e.state).await;
    }
    assert_eq!(e.events_of("agent.down").await.len(), 2, "re-armed");
}

#[tokio::test]
async fn guard_switches_interval_and_emits_once() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    let m = &e.state.observe.metrics;
    assert_eq!(m.host_interval_s(), NORMAL_INTERVAL_S);
    let t0 = e.now();
    let high = 200 * MIB;

    for dt in (0..=300).step_by(30) {
        m.observe_guard(&e.state, t0 + dt, high).await;
    }
    assert!(m.guard_active());
    assert_eq!(m.host_interval_s(), GUARDED_INTERVAL_S);
    let ev = e.events_of("self.resource_guard").await;
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0].2, "warning");

    for dt in (330..=1200).step_by(30) {
        m.observe_guard(&e.state, t0 + dt, high).await;
    }
    assert_eq!(e.events_of("self.resource_guard").await.len(), 1, "once");

    // Released after 30 min low, then a fresh activation emits again.
    let low = 50 * MIB;
    let t1 = t0 + 1230;
    for dt in (0..=1800).step_by(30) {
        m.observe_guard(&e.state, t1 + dt, low).await;
    }
    assert!(!m.guard_active());
    assert_eq!(m.host_interval_s(), NORMAL_INTERVAL_S);
    let t2 = t1 + 1830;
    for dt in (0..=300).step_by(30) {
        m.observe_guard(&e.state, t2 + dt, high).await;
    }
    assert_eq!(e.events_of("self.resource_guard").await.len(), 2);
}

#[tokio::test]
async fn host_tick_records_host_series_and_facts() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    let m = &e.state.observe.metrics;
    ticks::host_tick(&e.state).await;
    assert!(m.latest("host.mem.used_pct").await.is_some());
    assert!(m.latest("self.server_rss").await.is_some());
    assert!(m.facts().is_some_and(|f| f.cpus > 0));
}

#[tokio::test]
async fn guard_change_sets_the_collector_interval() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    let m = &e.state.observe.metrics;
    // `self.server_cpu_pct` is a rate: a gap over 3 intervals drops it. At
    // 10 s that is 30 s, so two host ticks 60 s apart give no sample.
    ticks::host_tick(&e.state).await;
    e.clock.advance(60);
    ticks::host_tick(&e.state).await;
    assert_eq!(m.latest("self.server_cpu_pct").await, None);

    let t0 = e.now();
    m.observe_guard(&e.state, t0, 200 * MIB).await;
    e.clock.advance(300);
    m.observe_guard(&e.state, e.now(), 200 * MIB).await;
    assert!(m.guard_active());

    // At 30 s the gap limit is 90 s, so the same 60 s gap now yields one.
    ticks::host_tick(&e.state).await;
    e.clock.advance(60);
    ticks::host_tick(&e.state).await;
    let (ts, _) = m
        .latest("self.server_cpu_pct")
        .await
        .expect("rate kept under the guarded interval");
    assert_eq!(ts, e.now());
}

#[tokio::test]
async fn series_limit_emits_one_event() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    let m = &e.state.observe.metrics;
    let now = e.now();
    let samples: Vec<Sample> = (0..=MAX_SERIES)
        .map(|i| sample(&format!("test.cap.{i:05}"), 1.0))
        .collect();
    m.record(now, samples).await;
    ticks::flush_tick(&e.state).await;
    let ev = e.events_of("metrics.series_limit").await;
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!((ev[0].1.as_str(), ev[0].2.as_str()), ("metrics", "warning"));

    // A rejected key is reported once per process.
    e.clock.advance(60);
    m.record(
        e.now(),
        vec![sample(&format!("test.cap.{MAX_SERIES:05}"), 2.0)],
    )
    .await;
    ticks::flush_tick(&e.state).await;
    assert_eq!(e.events_of("metrics.series_limit").await.len(), 1);
}

fn sample(key: &str, v: f32) -> Sample {
    Sample {
        key: SeriesKey::new(key.to_string()).unwrap(),
        kind: Kind::Gauge,
        unit: aio_ops_metrics::collect::UNIT_PCT,
        value: v,
    }
}

async fn hourly_avgs(e: &observe_common::Env, key: &str) -> Vec<(i64, f32)> {
    let store = e.state.observe.metrics.store().unwrap();
    let to = e.now();
    let out = store
        .series(
            &[SeriesKey::new(key.to_string()).unwrap()],
            to - 30 * 86_400,
            to,
        )
        .await
        .unwrap();
    let (_, res, points) = out.into_iter().next().expect("series");
    assert_eq!(res, Resolution::H1);
    points
        .into_iter()
        .filter_map(|p| p.avg.map(|a| (p.ts, a)))
        .collect()
}

#[tokio::test]
async fn rollup_catches_up_missed_hours() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    let m = &e.state.observe.metrics;
    // The FakeClock starts on an hour boundary.
    let h0 = e.now();
    assert_eq!(h0 % 3600, 0);

    let record_hours = |from: i64, to: i64| {
        let e = &e;
        async move {
            for h in from..to {
                e.clock.advance(h0 + h * 3600 + 30 - e.now());
                m.record(e.now(), vec![sample("test.rollup", h as f32)])
                    .await;
                ticks::flush_tick(&e.state).await;
            }
        }
    };

    record_hours(0, 3).await;
    // HH:05 ticks for hours 0 and 1 were missed; the first tick after
    // 03:05 rolls every hour up to the previous one.
    e.clock.advance(h0 + 3 * 3600 + 300 - e.now());
    ticks::rollup_tick(&e.state).await;
    assert_eq!(
        hourly_avgs(&e, "test.rollup").await,
        [(h0, 0.0), (h0 + 3600, 1.0), (h0 + 7200, 2.0)]
    );

    record_hours(3, 6).await;
    e.clock.advance(h0 + 6 * 3600 + 300 - e.now());
    ticks::rollup_tick(&e.state).await;
    let got = hourly_avgs(&e, "test.rollup").await;
    assert_eq!(got.len(), 6, "{got:?}");
    assert_eq!(got[5], (h0 + 5 * 3600, 5.0));
}

#[tokio::test]
async fn retention_tick_deletes_expired_raw_chunks() {
    let dir = tempfile::tempdir().unwrap();
    let e = env(dir.path()).await;
    let m = &e.state.observe.metrics;
    let t0 = e.now();
    m.record(t0, vec![sample("test.retention", 1.0)]).await;
    ticks::flush_tick(&e.state).await;
    let raw_avgs = || async {
        let out = m
            .store()
            .unwrap()
            .series(
                &[SeriesKey::new("test.retention".into()).unwrap()],
                t0 - 60,
                t0 + 3600,
            )
            .await
            .unwrap();
        let (_, res, points) = out.into_iter().next().expect("series");
        assert_eq!(res, Resolution::Raw);
        points.into_iter().filter(|p| p.avg.is_some()).count()
    };
    assert_eq!(raw_avgs().await, 1);

    // Default raw retention is 24 h.
    e.clock.advance(2 * 86_400);
    ticks::retention_tick(&e.state).await;
    assert_eq!(raw_avgs().await, 0);
}
