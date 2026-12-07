use std::os::unix::fs::PermissionsExt;

use aio_ops_metrics::{Kind, MAX_SERIES, MetricsStore, SeriesKey};

fn key(s: &str) -> SeriesKey {
    SeriesKey::new(s.to_string()).unwrap()
}

#[tokio::test]
async fn open_migrates_and_is_0600() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metrics.db");
    let store = MetricsStore::open(&path).await.unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let id = store
        .ensure_series(&key("host.cpu.total.pct"), Kind::Gauge, "percent", 1000)
        .await
        .unwrap();
    assert!(id.is_some());
    // Reopening applies no migration twice.
    drop(store);
    let again = MetricsStore::open(&path).await.unwrap();
    let rows = again.series_by_prefix("host.", 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].kind, "gauge");
    assert_eq!(rows[0].unit, "percent");
}

#[tokio::test]
async fn series_cap_returns_none_at_2000() {
    let dir = tempfile::tempdir().unwrap();
    let store = MetricsStore::open(&dir.path().join("metrics.db"))
        .await
        .unwrap();
    for i in 0..MAX_SERIES {
        let id = store
            .ensure_series(&key(&format!("s.{i}.v")), Kind::Gauge, "n", 1)
            .await
            .unwrap();
        assert!(id.is_some());
    }
    let new = store
        .ensure_series(&key("s.new.v"), Kind::Gauge, "n", 2)
        .await
        .unwrap();
    assert_eq!(new, None);
    let existing = store
        .ensure_series(&key("s.5.v"), Kind::Gauge, "n", 3)
        .await
        .unwrap();
    assert!(existing.is_some());
    let row = &store.series_by_prefix("s.5.v", 5).await.unwrap()[0];
    assert_eq!(row.last_seen_at, 3);
}

#[tokio::test]
async fn upsert_raw_overwrites_same_chunk() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metrics.db");
    let store = MetricsStore::open(&path).await.unwrap();
    let id = store
        .ensure_series(&key("host.load.l1"), Kind::Gauge, "load", 1)
        .await
        .unwrap()
        .unwrap();
    store.upsert_raw(&[(id, 600, [1.0; 60])]).await.unwrap();
    store.upsert_raw(&[(id, 600, [2.0; 60])]).await.unwrap();
    let rows = raw_blobs(&path, id).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.len(), 240);
    assert_eq!(&rows[0].0[0..4], &2.0f32.to_le_bytes());
}

#[tokio::test]
async fn write_batch_writes_raw_and_1m() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metrics.db");
    let store = MetricsStore::open(&path).await.unwrap();
    let id = store
        .ensure_series(&key("host.load.l1"), Kind::Gauge, "load", 1)
        .await
        .unwrap()
        .unwrap();
    let a = aio_ops_metrics::Agg {
        avg: 1.0,
        min: 0.5,
        max: 2.0,
    };
    store
        .write_batch(&[(id, 0, [1.0; 60])], &[(id, 0, vec![a; 60])])
        .await
        .unwrap();
    assert_eq!(raw_blobs(&path, id).await.len(), 1);
}

async fn raw_blobs(path: &std::path::Path, id: i64) -> Vec<(Vec<u8>,)> {
    use sqlx::{ConnectOptions, sqlite::SqliteConnectOptions};
    let mut conn = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .connect()
        .await
        .unwrap();
    sqlx::query_as("SELECT samples FROM metric_raw WHERE series_id = ?")
        .bind(id)
        .fetch_all(&mut conn)
        .await
        .unwrap()
}
