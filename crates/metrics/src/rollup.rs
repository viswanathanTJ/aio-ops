//! Minute and hour rollups. NaN means "no data" and is ignored.

use crate::{
    chunk::{Agg, pack_aggs, unpack_aggs},
    store::{MetricsStore, StoreError},
};

pub const MINUTES_PER_HOUR: usize = 60;
pub const HOURS_PER_DAY: usize = 24;
const HOUR_S: i64 = 3600;
const DAY_S: i64 = 86_400;

/// Aggregates raw samples (one minute's worth) ignoring NaN. All NaN gives a
/// NaN aggregate.
pub fn minute_aggs(raw: &[f32]) -> Agg {
    fold(raw.iter().map(|&v| (v, v, v)))
}

/// Aggregates minute aggregates into one hour: mean of the averages, the
/// lowest min and the highest max.
pub fn hour_from_minutes(m: &[Agg]) -> Agg {
    fold(m.iter().map(|a| (a.avg, a.min, a.max)))
}

fn fold(it: impl Iterator<Item = (f32, f32, f32)>) -> Agg {
    let (mut sum, mut n) = (0.0f64, 0u32);
    let (mut min, mut max) = (f32::INFINITY, f32::NEG_INFINITY);
    for (avg, lo, hi) in it {
        if avg.is_nan() {
            continue;
        }
        sum += f64::from(avg);
        n += 1;
        if !lo.is_nan() {
            min = min.min(lo);
        }
        if !hi.is_nan() {
            max = max.max(hi);
        }
    }
    if n == 0 {
        return Agg::MISSING;
    }
    Agg {
        avg: (sum / f64::from(n)) as f32,
        min: if min.is_finite() { min } else { f32::NAN },
        max: if max.is_finite() { max } else { f32::NAN },
    }
}

impl MetricsStore {
    /// Rolls the `metric_1m` row of `hour_start` into its slot of `metric_1h`.
    /// Idempotent: the slot is overwritten, other slots are kept. A corrupt
    /// 1m row is skipped (that series gets no value for the hour); a corrupt
    /// 1h day row is replaced by an empty day plus this slot, so one bad blob
    /// never blocks the other series' rollup.
    pub async fn rollup_hour(&self, hour_start: i64) -> Result<(), StoreError> {
        let day_start = hour_start.div_euclid(DAY_S) * DAY_S;
        let slot = ((hour_start - day_start) / HOUR_S) as usize;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let rows: Vec<(i64, Vec<u8>)> =
            sqlx::query_as("SELECT series_id, samples FROM metric_1m WHERE hour_start = ?")
                .bind(hour_start)
                .fetch_all(&mut *tx)
                .await?;
        for (series_id, blob) in rows {
            let minutes = match unpack_aggs(&blob, MINUTES_PER_HOUR) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(series_id, hour_start, error = %e, "skipping corrupt 1m row in rollup");
                    continue;
                }
            };
            let hour = hour_from_minutes(&minutes);
            let existing: Option<(Vec<u8>,)> = sqlx::query_as(
                "SELECT samples FROM metric_1h WHERE series_id = ? AND day_start = ?",
            )
            .bind(series_id)
            .bind(day_start)
            .fetch_optional(&mut *tx)
            .await?;
            let mut day = match existing.map(|(b,)| unpack_aggs(&b, HOURS_PER_DAY)) {
                Some(Ok(day)) => day,
                Some(Err(e)) => {
                    tracing::warn!(series_id, day_start, error = %e, "replacing corrupt 1h row");
                    vec![Agg::MISSING; HOURS_PER_DAY]
                }
                None => vec![Agg::MISSING; HOURS_PER_DAY],
            };
            day[slot] = hour;
            sqlx::query(
                "INSERT INTO metric_1h (series_id, day_start, samples) VALUES (?, ?, ?) \
                 ON CONFLICT (series_id, day_start) DO UPDATE SET samples = excluded.samples",
            )
            .bind(series_id)
            .bind(day_start)
            .bind(pack_aggs(&day))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Kind, SeriesKey, collect::UNIT_LOAD};

    /// A UTC midnight; the rolled hour is 03:00 that day.
    const DAY: i64 = 1_699_920_000;
    const HOUR: i64 = DAY + 3 * HOUR_S;

    async fn open() -> (tempfile::TempDir, MetricsStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = MetricsStore::open(&dir.path().join("metrics.db"))
            .await
            .unwrap();
        (dir, store)
    }

    async fn series(store: &MetricsStore, key: &str) -> i64 {
        let key = SeriesKey::new(key.to_string()).unwrap();
        store
            .ensure_series(&key, Kind::Gauge, UNIT_LOAD, DAY)
            .await
            .unwrap()
            .unwrap()
    }

    fn flat(v: f32, n: usize) -> Vec<Agg> {
        vec![
            Agg {
                avg: v,
                min: v,
                max: v,
            };
            n
        ]
    }

    async fn insert(store: &MetricsStore, table: &str, id: i64, start: i64, blob: &[u8]) {
        let sql = match table {
            "metric_1m" => {
                "INSERT INTO metric_1m (series_id, hour_start, samples) VALUES (?, ?, ?)"
            }
            _ => "INSERT INTO metric_1h (series_id, day_start, samples) VALUES (?, ?, ?)",
        };
        sqlx::query(sql)
            .bind(id)
            .bind(start)
            .bind(blob)
            .execute(&store.pool)
            .await
            .unwrap();
    }

    async fn day_row(store: &MetricsStore, id: i64) -> Option<Vec<Agg>> {
        let row: Option<(Vec<u8>,)> =
            sqlx::query_as("SELECT samples FROM metric_1h WHERE series_id = ? AND day_start = ?")
                .bind(id)
                .bind(DAY)
                .fetch_optional(&store.pool)
                .await
                .unwrap();
        row.map(|(b,)| unpack_aggs(&b, HOURS_PER_DAY).unwrap())
    }

    #[tokio::test]
    async fn corrupt_1m_row_is_skipped_and_other_series_roll_up() {
        let (_d, store) = open().await;
        let bad = series(&store, "host.load.1").await;
        let good = series(&store, "host.load.5").await;
        insert(&store, "metric_1m", bad, HOUR, &[1, 2, 3]).await;
        store
            .upsert_1m(&[(good, HOUR, flat(2.0, MINUTES_PER_HOUR))])
            .await
            .unwrap();

        store.rollup_hour(HOUR).await.unwrap();

        assert!(
            day_row(&store, bad).await.is_none(),
            "corrupt series skipped"
        );
        let day = day_row(&store, good).await.expect("good series rolled up");
        assert_eq!(day[3].avg, 2.0);
    }

    #[tokio::test]
    async fn corrupt_1h_day_row_is_replaced() {
        let (_d, store) = open().await;
        let id = series(&store, "host.load.1").await;
        insert(&store, "metric_1h", id, DAY, &[9; 17]).await;
        store
            .upsert_1m(&[(id, HOUR, flat(4.0, MINUTES_PER_HOUR))])
            .await
            .unwrap();

        store.rollup_hour(HOUR).await.unwrap();

        let day = day_row(&store, id).await.expect("a well-formed day row");
        assert_eq!(day[3].avg, 4.0);
        let others = day.iter().enumerate().filter(|(i, _)| *i != 3);
        assert!(others.into_iter().all(|(_, a)| a.avg.is_nan()), "{day:?}");
    }
}
