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
    /// Idempotent: the slot is overwritten, other slots are kept.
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
            let hour = hour_from_minutes(&unpack_aggs(&blob, MINUTES_PER_HOUR)?);
            let existing: Option<(Vec<u8>,)> = sqlx::query_as(
                "SELECT samples FROM metric_1h WHERE series_id = ? AND day_start = ?",
            )
            .bind(series_id)
            .bind(day_start)
            .fetch_optional(&mut *tx)
            .await?;
            let mut day = match existing {
                Some((b,)) => unpack_aggs(&b, HOURS_PER_DAY)?,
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
