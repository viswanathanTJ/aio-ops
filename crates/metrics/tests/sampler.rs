use aio_ops_metrics::{
    Kind, MAX_SERIES, MetricsStore, SeriesKey,
    collect::{Sample, UNIT_LOAD},
    query::Point,
    sampler::Sampler,
    schedule::{GuardChange, ResourceGuard, next_flush, next_retention, next_rollup},
};
use sqlx::{ConnectOptions, sqlite::SqliteConnectOptions};

/// A chunk start (multiple of 600) 20 minutes into its hour.
const T: i64 = 1_700_000_400;
const MIB: u64 = 1024 * 1024;

fn key(s: &str) -> SeriesKey {
    SeriesKey::new(s.to_string()).unwrap()
}

fn sample(k: &str, value: f32) -> Sample {
    Sample {
        key: key(k),
        kind: Kind::Gauge,
        unit: UNIT_LOAD,
        value,
    }
}

async fn open() -> (tempfile::TempDir, std::path::PathBuf, MetricsStore) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metrics.db");
    let store = MetricsStore::open(&path).await.unwrap();
    (dir, path, store)
}

/// Raw points of `k` over the chunk starting at `T` (range under 6 h reads raw).
async fn raw(store: &MetricsStore, k: &str) -> Vec<Point> {
    let mut r = store.series(&[key(k)], T, T + 599).await.unwrap();
    r.pop().map(|(_, _, p)| p).unwrap_or_default()
}

/// 1m points of `k` over 8 h (reads the 1m resolution).
async fn minutes(store: &MetricsStore, k: &str) -> Vec<Point> {
    let mut r = store
        .series(&[key(k)], T - 1200, T - 1200 + 8 * 3600)
        .await
        .unwrap();
    r.pop().map(|(_, _, p)| p).unwrap_or_default()
}

fn present(points: &[Point]) -> Vec<(i64, f32)> {
    points
        .iter()
        .filter_map(|p| p.avg.map(|v| (p.ts, v)))
        .collect()
}

#[tokio::test]
async fn record_places_sample_in_slot() {
    let (_d, _p, store) = open().await;
    let mut s = Sampler::new(store.clone());
    s.record(T + 30, vec![sample("host.load.1", 5.0)]);
    s.flush(T + 60).await.unwrap();
    let pts = raw(&store, "host.load.1").await;
    assert_eq!(pts.len(), 60);
    assert_eq!(present(&pts), [(T + 30, 5.0)]);
}

#[tokio::test]
async fn flush_writes_raw_and_1m_in_one_tx() {
    let (_d, path, store) = open().await;
    let mut s = Sampler::new(store.clone());
    for i in 0..6 {
        s.record(T + i * 10, vec![sample("host.load.1", i as f32)]);
    }
    s.record(T + 60, vec![sample("host.load.1", 10.0)]);
    s.flush(T + 120).await.unwrap();
    drop(s);
    drop(store);

    // Reopening (a crash after the flush) finds both tables written.
    let store = MetricsStore::open(&path).await.unwrap();
    assert_eq!(
        raw(&store, "host.load.1")
            .await
            .iter()
            .flat_map(|p| p.avg)
            .count(),
        7
    );
    let m = present(&minutes(&store, "host.load.1").await);
    assert_eq!(m, [(T, 2.5), (T + 60, 10.0)]);
}

#[tokio::test]
async fn flush_reports_series_over_cap() {
    let (_d, _p, store) = open().await;
    for i in 0..MAX_SERIES {
        store
            .ensure_series(&key(&format!("s.{i}.v")), Kind::Gauge, "n", 1)
            .await
            .unwrap();
    }
    let mut s = Sampler::new(store.clone());
    s.record(T, vec![sample("s.5.v", 1.0), sample("s.new.v", 2.0)]);
    let r = s.flush(T + 60).await.unwrap();
    assert_eq!(r.series_rejected, ["s.new.v"]);
    assert_eq!(present(&raw(&store, "s.5.v").await), [(T, 1.0)]);
    assert!(raw(&store, "s.new.v").await.is_empty());

    // Reported once per process, not on every flush.
    s.record(T + 10, vec![sample("s.5.v", 1.5), sample("s.new.v", 2.0)]);
    let r = s.flush(T + 120).await.unwrap();
    assert!(r.series_rejected.is_empty());
    assert_eq!(present(&raw(&store, "s.5.v").await).len(), 2);
}

#[tokio::test]
async fn samples_at_30s_leave_nan_slots() {
    let (_d, _p, store) = open().await;
    let mut s = Sampler::new(store.clone());
    for i in 0..4 {
        s.record(T + i * 30, vec![sample("host.load.5", i as f32)]);
    }
    s.flush(T + 120).await.unwrap();
    let pts = raw(&store, "host.load.5").await;
    assert_eq!(
        present(&pts),
        [(T, 0.0), (T + 30, 1.0), (T + 60, 2.0), (T + 90, 3.0)]
    );
    assert!(pts[1].avg.is_none() && pts[2].avg.is_none());
}

#[tokio::test]
async fn latest_returns_newest_value() {
    let (_d, _p, store) = open().await;
    let mut s = Sampler::new(store);
    assert_eq!(s.latest("host.load.1"), None);
    s.record(T + 10, vec![sample("host.load.1", 1.0)]);
    s.record(T + 20, vec![sample("host.load.1", 2.0)]);
    s.record(T + 5, vec![sample("host.load.1", 9.0)]);
    assert_eq!(s.latest("host.load.1"), Some((T + 20, 2.0)));
}

#[tokio::test]
async fn restart_mid_chunk_keeps_earlier_slots() {
    let (_d, _p, store) = open().await;
    let mut a = Sampler::new(store.clone());
    a.record(T, vec![sample("host.load.1", 1.0)]);
    a.record(T + 70, vec![sample("host.load.1", 7.0)]);
    a.flush(T + 120).await.unwrap();

    let mut b = Sampler::new(store.clone());
    b.record(T + 10, vec![sample("host.load.1", 2.0)]);
    b.flush(T + 180).await.unwrap();
    assert_eq!(
        present(&raw(&store, "host.load.1").await),
        [(T, 1.0), (T + 10, 2.0), (T + 70, 7.0)]
    );
    let m = present(&minutes(&store, "host.load.1").await);
    assert_eq!(m, [(T, 2.0), (T + 60, 7.0)]);
}

#[tokio::test]
async fn rolled_over_chunk_keeps_stored_data() {
    let (_d, _p, store) = open().await;
    let mut s = Sampler::new(store.clone());
    s.record(T, vec![sample("host.load.1", 1.0)]);
    s.flush(T + 60).await.unwrap();
    // A later chunk drops the old one from memory; the stored data stays.
    s.record(T + 600, vec![sample("host.load.1", 2.0)]);
    s.flush(T + 660).await.unwrap();
    assert_eq!(present(&raw(&store, "host.load.1").await), [(T, 1.0)]);
}

#[test]
fn schedule_next_times() {
    const D: i64 = 1_699_920_000; // a UTC midnight
    for (now, want) in [
        (D, D + 60),
        (D + 59, D + 60),
        (D + 60, D + 120),
        (D + 86_399, D + 86_400),
    ] {
        assert_eq!(next_flush(now), want, "flush {now}");
    }
    for (now, want) in [
        (D, D + 300),
        (D + 299, D + 300),
        (D + 300, D + 3900),
        (D + 3599, D + 3900),
        (D + 3600, D + 3900),
        (D + 86_399, D + 86_400 + 300),
    ] {
        assert_eq!(next_rollup(now), want, "rollup {now}");
    }
    let r = 3 * 3600 + 1800;
    for (now, want) in [
        (D, D + r),
        (D + r - 1, D + r),
        (D + r, D + 86_400 + r),
        (D + 86_399, D + 86_400 + r),
        (D + 86_400, D + 86_400 + r),
    ] {
        assert_eq!(next_retention(now), want, "retention {now}");
    }
}

#[test]
fn guard_activates_after_5min_and_releases_after_30min() {
    let mut g = ResourceGuard::new();
    assert_eq!((g.interval_s(), g.active()), (10, false));
    assert_eq!(g.observe(0, 200 * MIB), GuardChange::None);
    assert_eq!(g.observe(299, 200 * MIB), GuardChange::None);
    assert_eq!(g.observe(300, 200 * MIB), GuardChange::Activated);
    assert_eq!((g.interval_s(), g.active()), (30, true));
    // Between the marks neither starts nor continues the release run.
    assert_eq!(g.observe(400, 50 * MIB), GuardChange::None);
    assert_eq!(g.observe(500, 120 * MIB), GuardChange::None);
    assert_eq!(g.observe(600, 50 * MIB), GuardChange::None);
    assert_eq!(g.observe(600 + 1799, 50 * MIB), GuardChange::None);
    assert!(g.active());
    assert_eq!(g.observe(600 + 1800, 50 * MIB), GuardChange::Released);
    assert_eq!((g.interval_s(), g.active()), (10, false));
}

#[test]
fn guard_short_spike_does_not_activate() {
    let mut g = ResourceGuard::new();
    assert_eq!(g.observe(0, 200 * MIB), GuardChange::None);
    assert_eq!(g.observe(200, 200 * MIB), GuardChange::None);
    assert_eq!(g.observe(210, 100 * MIB), GuardChange::None);
    // The run restarts: 200 s more above is still short of 300 s.
    assert_eq!(g.observe(220, 200 * MIB), GuardChange::None);
    assert_eq!(g.observe(420, 200 * MIB), GuardChange::None);
    assert!(!g.active());
    // Exactly 150 MiB is not above the mark.
    assert_eq!(g.observe(1000, 150 * MIB), GuardChange::None);
    assert_eq!(g.observe(1400, 150 * MIB), GuardChange::None);
    assert!(!g.active());
}

#[tokio::test]
async fn late_sample_after_flush_does_not_clobber_stored_rows() {
    let (_d, _p, store) = open().await;
    let mut s = Sampler::new(store.clone());
    s.record(T, vec![sample("host.load.1", 1.0)]);
    s.flush(T + 600).await.unwrap();
    // The chunk at T was flushed and dropped; a straggler for it is ignored.
    s.record(T + 599, vec![sample("host.load.1", 9.0)]);
    s.flush(T + 660).await.unwrap();
    assert_eq!(present(&raw(&store, "host.load.1").await), [(T, 1.0)]);
    assert_eq!(present(&minutes(&store, "host.load.1").await), [(T, 1.0)]);

    // Same for an hour that was dropped: T is 20 min into its hour, so the
    // hour ends at T + 2400.
    s.record(T + 3000, vec![sample("host.load.1", 5.0)]);
    s.flush(T + 3060).await.unwrap();
    s.record(T + 599, vec![sample("host.load.1", 9.0)]);
    s.flush(T + 3120).await.unwrap();
    assert_eq!(
        present(&minutes(&store, "host.load.1").await),
        [(T, 1.0), (T + 3000, 5.0)]
    );
}

#[tokio::test]
async fn corrupt_stored_blob_is_treated_as_empty() {
    let (_d, path, store) = open().await;
    let id = store
        .ensure_series(&key("host.load.1"), Kind::Gauge, UNIT_LOAD, T)
        .await
        .unwrap()
        .unwrap();
    let mut c = SqliteConnectOptions::new()
        .filename(&path)
        .connect()
        .await
        .unwrap();
    sqlx::query("INSERT INTO metric_raw (series_id, chunk_start, samples) VALUES (?, ?, x'0102')")
        .bind(id)
        .bind(T)
        .execute(&mut c)
        .await
        .unwrap();
    sqlx::query("INSERT INTO metric_1m (series_id, hour_start, samples) VALUES (?, ?, x'0102')")
        .bind(id)
        .bind(T - 1200)
        .execute(&mut c)
        .await
        .unwrap();
    // A fresh sampler (restart) seeds from the corrupt rows and still flushes.
    let mut s = Sampler::new(store.clone());
    s.record(T + 10, vec![sample("host.load.1", 3.0)]);
    s.flush(T + 60).await.unwrap();
    assert_eq!(present(&raw(&store, "host.load.1").await), [(T + 10, 3.0)]);
    assert_eq!(present(&minutes(&store, "host.load.1").await), [(T, 3.0)]);
}
