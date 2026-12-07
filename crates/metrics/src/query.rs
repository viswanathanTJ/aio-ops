//! Read path: resolution choice, series reads, downsampling and disk forecast.

use crate::{
    chunk::{RAW_SLOTS, RAW_STEP_S, chunk_start, unpack_aggs, unpack_raw},
    key::SeriesKey,
    retention::Retention,
    rollup::{HOURS_PER_DAY, MINUTES_PER_HOUR},
    store::{MetricsStore, SeriesRow, StoreError},
};

const HOUR_S: i64 = 3600;
const DAY_S: i64 = 86_400;
const TWO_YEARS_S: f64 = 63_072_000.0;
const MIN_FIT_POINTS: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    Raw,
    M1,
    H1,
}

impl Resolution {
    /// Seconds between points at this resolution.
    pub fn step_s(self) -> i64 {
        match self {
            Resolution::Raw => RAW_STEP_S,
            Resolution::M1 => 60,
            Resolution::H1 => HOUR_S,
        }
    }
}

/// Raw up to 6 h, 1m up to 7 d, 1h beyond.
pub fn pick(range_s: i64) -> Resolution {
    if range_s <= 6 * HOUR_S {
        Resolution::Raw
    } else if range_s <= 7 * DAY_S {
        Resolution::M1
    } else {
        Resolution::H1
    }
}

/// [`pick`], then coarser while the chosen resolution is not kept for the
/// whole range under `r` (raw for `raw_h` hours, 1m for `m1_d` days), so a
/// short retention gives a complete coarser chart instead of a partial one.
pub fn pick_within(range_s: i64, r: Retention) -> Resolution {
    let r = r.clamped();
    let mut res = pick(range_s);
    if res == Resolution::Raw && i64::from(r.raw_h) * HOUR_S < range_s {
        res = Resolution::M1;
    }
    if res == Resolution::M1 && i64::from(r.m1_d) * DAY_S < range_s {
        res = Resolution::H1;
    }
    res
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    pub ts: i64,
    pub avg: Option<f32>,
    pub max: Option<f32>,
}

fn some(v: f32) -> Option<f32> {
    (!v.is_nan()).then_some(v)
}

/// Reduces `points` to at most `max_points` buckets: mean of the averages and
/// max of the maxes (a bucket with no data is `None`). Callers pass 720.
pub fn downsample(points: &[Point], max_points: usize) -> Vec<Point> {
    let max_points = max_points.max(1);
    if points.len() <= max_points {
        return points.to_vec();
    }
    let size = points.len().div_ceil(max_points);
    points
        .chunks(size)
        .map(|b| {
            let avgs: Vec<f32> = b.iter().filter_map(|p| p.avg).collect();
            let avg = (!avgs.is_empty()).then(|| {
                (avgs.iter().map(|&v| f64::from(v)).sum::<f64>() / avgs.len() as f64) as f32
            });
            let max = b.iter().filter_map(|p| p.max).reduce(f32::max);
            Point {
                ts: b[0].ts,
                avg,
                max,
            }
        })
        .collect()
}

impl MetricsStore {
    /// Reads `keys` over `[from, to]` (unix seconds) at the resolution chosen
    /// by [`pick`]. Unknown keys are skipped; results follow request order.
    pub async fn series(
        &self,
        keys: &[SeriesKey],
        from: i64,
        to: i64,
    ) -> Result<Vec<(SeriesRow, Resolution, Vec<Point>)>, StoreError> {
        self.series_at(keys, pick(to - from), from, to).await
    }

    /// Like [`series`](Self::series) at a resolution chosen by the caller.
    pub async fn series_at(
        &self,
        keys: &[SeriesKey],
        res: Resolution,
        from: i64,
        to: i64,
    ) -> Result<Vec<(SeriesRow, Resolution, Vec<Point>)>, StoreError> {
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            let row: Option<SeriesRow> = sqlx::query_as(
                "SELECT id, key, kind, unit, last_seen_at FROM metric_series WHERE key = ?",
            )
            .bind(key.as_str())
            .fetch_optional(&self.pool)
            .await?;
            let Some(row) = row else { continue };
            let pts = self.read_points(row.id, res, from, to).await?;
            out.push((row, res, pts));
        }
        Ok(out)
    }

    async fn read_points(
        &self,
        id: i64,
        res: Resolution,
        from: i64,
        to: i64,
    ) -> Result<Vec<Point>, StoreError> {
        let (sql, first) = match res {
            Resolution::Raw => (
                "SELECT chunk_start, samples FROM metric_raw \
                 WHERE series_id = ? AND chunk_start BETWEEN ? AND ? ORDER BY chunk_start",
                chunk_start(from),
            ),
            Resolution::M1 => (
                "SELECT hour_start, samples FROM metric_1m \
                 WHERE series_id = ? AND hour_start BETWEEN ? AND ? ORDER BY hour_start",
                from.div_euclid(HOUR_S) * HOUR_S,
            ),
            Resolution::H1 => (
                "SELECT day_start, samples FROM metric_1h \
                 WHERE series_id = ? AND day_start BETWEEN ? AND ? ORDER BY day_start",
                from.div_euclid(DAY_S) * DAY_S,
            ),
        };
        let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(sql)
            .bind(id)
            .bind(first)
            .bind(to)
            .fetch_all(&self.pool)
            .await?;
        let mut pts = Vec::new();
        for (start, blob) in rows {
            match res {
                Resolution::Raw => {
                    let v = unpack_raw(&blob)?;
                    for (i, x) in v.iter().enumerate().take(RAW_SLOTS) {
                        let v = some(*x);
                        pts.push(Point {
                            ts: start + i as i64 * RAW_STEP_S,
                            avg: v,
                            max: v,
                        });
                    }
                }
                Resolution::M1 | Resolution::H1 => {
                    let (n, step) = if res == Resolution::M1 {
                        (MINUTES_PER_HOUR, 60)
                    } else {
                        (HOURS_PER_DAY, HOUR_S)
                    };
                    for (i, a) in unpack_aggs(&blob, n)?.iter().enumerate() {
                        pts.push(Point {
                            ts: start + i as i64 * step,
                            avg: some(a.avg),
                            max: some(a.max),
                        });
                    }
                }
            }
        }
        pts.retain(|p| p.ts >= from && p.ts <= to);
        Ok(pts)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FullIn {
    pub growth_bytes_per_week: f64,
    /// Seconds until the disk is full; `None` when usage is flat or shrinking
    /// or the answer is two years or more away.
    pub full_in_s: Option<i64>,
}

/// Least-squares fit over `(ts, used_bytes)` hourly points. Needs at least 12.
pub fn full_in(hourly_used: &[(i64, f64)], total: f64, now: i64) -> Option<FullIn> {
    let n = hourly_used.len();
    if n < MIN_FIT_POINTS {
        return None;
    }
    let nf = n as f64;
    let t0 = hourly_used[0].0;
    let mean_t = hourly_used
        .iter()
        .map(|&(t, _)| (t - t0) as f64)
        .sum::<f64>()
        / nf;
    let mean_u = hourly_used.iter().map(|&(_, u)| u).sum::<f64>() / nf;
    let (mut sxy, mut sxx) = (0.0, 0.0);
    for &(t, u) in hourly_used {
        let dt = (t - t0) as f64 - mean_t;
        sxy += dt * (u - mean_u);
        sxx += dt * dt;
    }
    if sxx <= 0.0 {
        return None;
    }
    let slope = sxy / sxx; // bytes per second
    let used_now = mean_u + slope * ((now - t0) as f64 - mean_t);
    let full_in_s = (slope > 0.0)
        .then(|| ((total - used_now) / slope).max(0.0))
        .filter(|s| *s < TWO_YEARS_S)
        .map(|s| s as i64);
    Some(FullIn {
        growth_bytes_per_week: slope * 7.0 * DAY_S as f64,
        full_in_s,
    })
}

/// Bytes moved in the window: the sum of hourly average rates times 3600.
/// Missing (NaN) hours are skipped.
pub fn month_bytes(hourly_rate_avg: &[(i64, f32)]) -> f64 {
    hourly_rate_avg
        .iter()
        .filter(|(_, v)| v.is_finite())
        .map(|&(_, v)| f64::from(v) * HOUR_S as f64)
        .sum()
}
