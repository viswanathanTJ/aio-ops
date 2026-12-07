use aio_ops_metrics::{
    Agg, Kind, MetricsStore, SeriesKey,
    chunk::{pack_aggs, pack_raw},
    query::{Point, Resolution, downsample, full_in, month_bytes, pick, pick_within},
    retention::Retention,
    rollup::{hour_from_minutes, minute_aggs},
};
use sqlx::{ConnectOptions, sqlite::SqliteConnectOptions};

const DAY: i64 = 86_400;
const T0: i64 = 1_700_000_000 - 1_700_000_000 % DAY; // a UTC day start

fn key(s: &str) -> SeriesKey {
    SeriesKey::new(s.to_string()).unwrap()
}

fn agg(v: f32) -> Agg {
    Agg {
        avg: v,
        min: v - 1.0,
        max: v + 1.0,
    }
}

async fn open() -> (tempfile::TempDir, std::path::PathBuf, MetricsStore) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metrics.db");
    let store = MetricsStore::open(&path).await.unwrap();
    (dir, path, store)
}

async fn count(path: &std::path::Path, table: &str) -> i64 {
    let sql = match table {
        "metric_raw" => "SELECT COUNT(*) FROM metric_raw",
        "metric_1m" => "SELECT COUNT(*) FROM metric_1m",
        "metric_1h" => "SELECT COUNT(*) FROM metric_1h",
        other => panic!("unknown table {other}"),
    };
    let mut c = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .connect()
        .await
        .unwrap();
    let (n,): (i64,) = sqlx::query_as(sql).fetch_one(&mut c).await.unwrap();
    n
}

fn p(ts: i64, avg: Option<f32>, max: Option<f32>) -> Point {
    Point { ts, avg, max }
}

#[test]
fn pick_resolution_boundaries() {
    assert_eq!(pick(6 * 3600), Resolution::Raw);
    assert_eq!(pick(6 * 3600 + 1), Resolution::M1);
    assert_eq!(pick(7 * DAY), Resolution::M1);
    assert_eq!(pick(7 * DAY + 1), Resolution::H1);
}

#[test]
fn downsample_keeps_max_band() {
    let pts: Vec<Point> = (0..1000)
        .map(|i| {
            let max = if i == 500 { 99.0 } else { 1.0 };
            p(i * 10, Some(1.0), Some(max))
        })
        .collect();
    let out = downsample(&pts, 100);
    assert!(out.len() <= 100);
    assert_eq!(
        out.iter().filter_map(|x| x.max).fold(f32::MIN, f32::max),
        99.0
    );
    assert_eq!(out[0].ts, 0);
    // Small inputs pass through unchanged.
    assert_eq!(downsample(&pts[..50], 100).len(), 50);
}

#[test]
fn downsample_all_nan_bucket_is_none() {
    let mut pts: Vec<Point> = (0..10).map(|i| p(i, Some(2.0), Some(3.0))).collect();
    for x in &mut pts[4..8] {
        x.avg = None;
        x.max = None;
    }
    let out = downsample(&pts, 2); // 2 buckets of 5
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].avg, Some(2.0));
    let out = downsample(&pts, 3); // buckets of 4: [0..4] [4..8] [8..10]
    assert_eq!(out.len(), 3);
    assert_eq!((out[1].avg, out[1].max), (None, None));
    assert_eq!(out[2].avg, Some(2.0));
}

#[test]
fn minute_and_hour_aggregation_ignore_nan() {
    let a = minute_aggs(&[1.0, f32::NAN, 3.0]);
    assert_eq!((a.avg, a.min, a.max), (2.0, 1.0, 3.0));
    let none = minute_aggs(&[f32::NAN, f32::NAN]);
    assert!(none.avg.is_nan() && none.min.is_nan() && none.max.is_nan());
    let h = hour_from_minutes(&[agg(2.0), Agg::MISSING, agg(4.0)]);
    assert_eq!((h.avg, h.min, h.max), (3.0, 1.0, 5.0));
    assert!(hour_from_minutes(&[Agg::MISSING]).avg.is_nan());
}

#[tokio::test]
async fn rollup_hour_is_idempotent() {
    let (_d, path, store) = open().await;
    let id = store
        .ensure_series(&key("host.load.l1"), Kind::Gauge, "load", T0)
        .await
        .unwrap()
        .unwrap();
    let mut mins = vec![agg(10.0); 60];
    mins[0] = Agg::MISSING;
    let h1 = T0 + 3600;
    let h2 = T0 + 2 * 3600;
    store.upsert_1m(&[(id, h1, mins.clone())]).await.unwrap();
    store
        .upsert_1m(&[(id, h2, vec![agg(20.0); 60])])
        .await
        .unwrap();
    store.rollup_hour(h1).await.unwrap();
    store.rollup_hour(h1).await.unwrap();
    store.rollup_hour(h2).await.unwrap();
    assert_eq!(count(&path, "metric_1h").await, 1); // one day row, two slots
    let from = T0;
    let to = T0 + 8 * DAY; // > 7 d -> 1h
    let out = store
        .series(&[key("host.load.l1")], from, to)
        .await
        .unwrap();
    let (row, res, pts) = &out[0];
    assert_eq!(row.id, id);
    assert_eq!(*res, Resolution::H1);
    let have: Vec<_> = pts.iter().filter(|x| x.avg.is_some()).collect();
    assert_eq!(have.len(), 2);
    assert_eq!(
        (have[0].ts, have[0].avg, have[0].max),
        (h1, Some(10.0), Some(11.0))
    );
    assert_eq!((have[1].ts, have[1].avg), (h2, Some(20.0)));
}

#[tokio::test]
async fn series_reads_raw_and_1m_ranges() {
    let (_d, _p, store) = open().await;
    let id = store
        .ensure_series(&key("host.mem.used_pct"), Kind::Gauge, "percent", T0)
        .await
        .unwrap()
        .unwrap();
    let mut raw = [f32::NAN; 60];
    raw[0] = 5.0;
    raw[1] = 6.0;
    store.upsert_raw(&[(id, T0 + 600, raw)]).await.unwrap();
    store
        .upsert_1m(&[(id, T0 + 3600, vec![agg(7.0); 60])])
        .await
        .unwrap();
    let out = store
        .series(
            &[key("host.mem.used_pct"), key("missing.x")],
            T0 + 600,
            T0 + 1200,
        )
        .await
        .unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].1, Resolution::Raw);
    let pts = &out[0].2;
    assert_eq!((pts[0].ts, pts[0].avg), (T0 + 600, Some(5.0)));
    assert_eq!((pts[1].ts, pts[1].avg), (T0 + 610, Some(6.0)));
    assert_eq!(pts[2].avg, None);
    let out = store
        .series(&[key("host.mem.used_pct")], T0 + 3600, T0 + 3600 + 7 * 3600)
        .await
        .unwrap();
    assert_eq!(out[0].1, Resolution::M1);
    assert_eq!(out[0].2[0].ts, T0 + 3600);
    assert_eq!(out[0].2[0].avg, Some(7.0));
    assert_eq!(out[0].2[0].max, Some(8.0));
}

#[test]
fn retention_validate_and_clamp() {
    let d = Retention::default();
    assert_eq!((d.raw_h, d.m1_d, d.h1_d), (24, 7, 90));
    assert!(d.validate().is_ok());
    for bad in [
        Retention { raw_h: 0, ..d },
        Retention { raw_h: 73, ..d },
        Retention { m1_d: 0, ..d },
        Retention { m1_d: 31, ..d },
        Retention { h1_d: 6, ..d },
        Retention { h1_d: 731, ..d },
    ] {
        assert!(bad.validate().is_err(), "{bad:?}");
    }
    let c = Retention {
        raw_h: 0,
        m1_d: 99,
        h1_d: 1,
    }
    .clamped();
    assert_eq!((c.raw_h, c.m1_d, c.h1_d), (1, 30, 7));
    assert_eq!(Retention { raw_h: 73, ..d }.clamped().raw_h, 72);
    assert_eq!(
        serde_json::to_string(&d).unwrap(),
        r#"{"raw_h":24,"m1_d":7,"h1_d":90}"#
    );
}

#[tokio::test]
async fn apply_retention_deletes_only_old_rows() {
    let (_d, path, store) = open().await;
    let id = store
        .ensure_series(&key("host.load.l1"), Kind::Gauge, "load", T0)
        .await
        .unwrap()
        .unwrap();
    let now = T0 + 200 * DAY;
    let r = Retention::default(); // 24 h / 7 d / 90 d
    let raw_old = now - 25 * 3600;
    let raw_new = now - 3600;
    let raw_old = raw_old - raw_old % 600;
    let raw_new = raw_new - raw_new % 600;
    store
        .upsert_raw(&[(id, raw_old, [1.0; 60]), (id, raw_new, [1.0; 60])])
        .await
        .unwrap();
    let m_old = now - 8 * DAY;
    let m_new = now - 6 * DAY;
    let m_old = m_old - m_old % 3600;
    let m_new = m_new - m_new % 3600;
    store
        .upsert_1m(&[
            (id, m_old, vec![agg(1.0); 60]),
            (id, m_new, vec![agg(1.0); 60]),
        ])
        .await
        .unwrap();
    // 1h rows: day 100 d ago (old) and day 10 d ago (new).
    let d_old = now - 100 * DAY;
    let d_new = now - 10 * DAY;
    store
        .upsert_1m(&[(id, d_old - d_old % DAY, vec![agg(1.0); 60])])
        .await
        .unwrap();
    store
        .upsert_1m(&[(id, d_new - d_new % DAY, vec![agg(1.0); 60])])
        .await
        .unwrap();
    store.rollup_hour(d_old - d_old % DAY).await.unwrap();
    store.rollup_hour(d_new - d_new % DAY).await.unwrap();
    assert_eq!(count(&path, "metric_1h").await, 2);
    let deleted = store.apply_retention(r, now).await.unwrap();
    // raw: 1, 1m: m_old + d_old + d_new (all older than 7 d), 1h: d_old.
    assert_eq!(count(&path, "metric_raw").await, 1);
    assert_eq!(count(&path, "metric_1m").await, 1);
    assert_eq!(count(&path, "metric_1h").await, 1);
    assert_eq!(deleted, 1 + 3 + 1);
    assert_eq!(store.apply_retention(r, now).await.unwrap(), 0);
}

#[test]
fn full_in_linear_growth() {
    // +1 GB/day, hourly for 48 h, 100 GB free at the last point.
    let gb = 1e9_f64;
    let now = T0 + 48 * 3600;
    let pts: Vec<(i64, f64)> = (0..=48)
        .map(|h| {
            let ts = T0 + h * 3600;
            (ts, 50.0 * gb + (h as f64) * gb / 24.0)
        })
        .collect();
    let total = pts.last().unwrap().1 + 100.0 * gb;
    let f = full_in(&pts, total, now).unwrap();
    let days = f.full_in_s.unwrap() as f64 / DAY as f64;
    assert!((days - 100.0).abs() < 1.0, "{days}");
    assert!((f.growth_bytes_per_week - 7.0 * gb).abs() < 0.01 * gb);
}

#[test]
fn full_in_none_when_shrinking_or_over_2y() {
    let now = T0 + 24 * 3600;
    let shrink: Vec<(i64, f64)> = (0..24).map(|h| (T0 + h * 3600, 100.0 - h as f64)).collect();
    let f = full_in(&shrink, 1000.0, now).unwrap();
    assert_eq!(f.full_in_s, None);
    assert!(f.growth_bytes_per_week < 0.0);
    // 1 byte/hour growth with ~1e12 left: far over 2 years.
    let slow: Vec<(i64, f64)> = (0..24).map(|h| (T0 + h * 3600, h as f64)).collect();
    assert_eq!(full_in(&slow, 1e12, now).unwrap().full_in_s, None);
}

#[test]
fn full_in_needs_12_points() {
    let pts: Vec<(i64, f64)> = (0..11).map(|h| (T0 + h * 3600, h as f64 * 1e6)).collect();
    assert!(full_in(&pts, 1e12, T0 + 40_000).is_none());
    let pts: Vec<(i64, f64)> = (0..12).map(|h| (T0 + h * 3600, h as f64 * 1e6)).collect();
    assert!(full_in(&pts, 1e12, T0 + 43_200).is_some());
}

#[test]
fn month_bytes_sums_rate_times_3600() {
    let v = [(0, 100.0_f32), (3600, 200.0), (7200, f32::NAN)];
    assert_eq!(month_bytes(&v), 300.0 * 3600.0);
    assert_eq!(month_bytes(&[]), 0.0);
}

#[test]
fn size_math_150_series_fits_50_mb() {
    // Spec 7/10: 24 h raw + 7 d 1m + 90 d 1h per series, packed chunk bytes.
    let raw_chunk = pack_raw(&[0.0; 60]).len();
    let m1_row = pack_aggs(&[Agg::MISSING; 60]).len();
    let h1_row = pack_aggs(&[Agg::MISSING; 24]).len();
    assert_eq!((raw_chunk, m1_row, h1_row), (240, 720, 288));
    let per_series = (24 * 3600 / 600 + 1) * raw_chunk // +1: partial chunk
        + (7 * 24 + 1) * m1_row
        + (90 + 1) * h1_row;
    let total = 150 * per_series;
    assert!(total <= 50_000_000, "{total} bytes");
}

#[tokio::test]
async fn rollup_hour_waits_for_a_concurrent_writer() {
    use sqlx::Connection;
    let (_d, path, store) = open().await;
    let id = store
        .ensure_series(&key("host.load.l1"), Kind::Gauge, "load", T0)
        .await
        .unwrap()
        .unwrap();
    let h = T0 + 3600;
    store
        .upsert_1m(&[(id, h, vec![agg(4.0); 60])])
        .await
        .unwrap();
    // A second connection holds the write lock (like the HH:00 flush).
    let mut other = SqliteConnectOptions::new()
        .filename(&path)
        .connect()
        .await
        .unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut other)
        .await
        .unwrap();
    sqlx::query("UPDATE metric_series SET last_seen_at = last_seen_at + 1")
        .execute(&mut other)
        .await
        .unwrap();
    let s2 = store.clone();
    let job = tokio::spawn(async move { s2.rollup_hour(h).await });
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(!job.is_finished(), "rollup must wait on the write lock");
    sqlx::query("COMMIT").execute(&mut other).await.unwrap();
    other.close().await.unwrap();
    job.await.unwrap().unwrap();
    let out = store
        .series(&[key("host.load.l1")], T0, T0 + 8 * DAY)
        .await
        .unwrap();
    assert!(out[0].2.iter().any(|p| p.avg == Some(4.0)));
}

#[tokio::test]
async fn series_at_reads_the_requested_resolution() {
    let (_d, _p, store) = open().await;
    let id = store
        .ensure_series(&key("host.mem.used_pct"), Kind::Gauge, "pct", T0)
        .await
        .unwrap()
        .unwrap();
    let mut raw = [f32::NAN; 60];
    raw[0] = 5.0;
    store.upsert_raw(&[(id, T0 + 600, raw)]).await.unwrap();
    store
        .upsert_1m(&[(id, T0 + 600 - 600, vec![agg(7.0); 60])])
        .await
        .unwrap();
    // A 10 minute window would pick raw; ask for 1m explicitly.
    let out = store
        .series_at(
            &[key("host.mem.used_pct")],
            Resolution::M1,
            T0 + 600,
            T0 + 1200,
        )
        .await
        .unwrap();
    assert_eq!(out[0].1, Resolution::M1);
    assert_eq!((out[0].2[0].ts, out[0].2[0].avg), (T0 + 600, Some(7.0)));
    assert_eq!(out[0].2.len(), 11, "60 s steps over [600, 1200]");
}

#[test]
fn pick_within_falls_back_when_retention_is_shorter() {
    let d = Retention::default();
    assert_eq!(pick_within(3600, d), Resolution::Raw);
    assert_eq!(
        pick_within(6 * 3600, Retention { raw_h: 6, ..d }),
        Resolution::Raw
    );
    assert_eq!(
        pick_within(6 * 3600, Retention { raw_h: 5, ..d }),
        Resolution::M1
    );
    assert_eq!(pick_within(7 * DAY, d), Resolution::M1);
    assert_eq!(
        pick_within(7 * DAY, Retention { m1_d: 6, ..d }),
        Resolution::H1
    );
    // Raw too short and 1m too short: falls through both.
    assert_eq!(
        pick_within(
            6 * 3600,
            Retention {
                raw_h: 1,
                m1_d: 1,
                ..d
            }
        ),
        Resolution::M1,
        "6 h fits in 1 day of 1m"
    );
    assert_eq!(pick_within(30 * DAY, d), Resolution::H1);
}
