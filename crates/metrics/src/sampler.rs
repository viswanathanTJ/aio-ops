//! In-memory sampler: buffers samples in raw chunks and 1m accumulators and
//! writes them to `metrics.db` in one transaction per flush.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::{
    chunk::{Agg, RAW_SLOTS, RAW_STEP_S, chunk_start, unpack_aggs, unpack_raw},
    collect::Sample,
    key::Kind,
    rollup::MINUTES_PER_HOUR,
    store::{M1Row, MetricsStore, RawRow, StoreError},
};

const HOUR_S: i64 = 3600;
const MINUTE_S: i64 = 60;

/// What a flush could not store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlushReport {
    /// Keys seen for the first time that did not fit under the series cap.
    /// Each key is reported once per process; its samples are discarded.
    pub series_rejected: Vec<String>,
}

/// One minute of samples folded as they arrive.
#[derive(Debug, Clone, Copy)]
struct MinuteAcc {
    sum: f64,
    n: u32,
    min: f32,
    max: f32,
    /// The stored aggregate from before a restart, used while this process
    /// has no sample for the minute.
    stored: Option<Agg>,
}

impl MinuteAcc {
    const EMPTY: MinuteAcc = MinuteAcc {
        sum: 0.0,
        n: 0,
        min: f32::INFINITY,
        max: f32::NEG_INFINITY,
        stored: None,
    };

    fn add(&mut self, v: f32) {
        self.sum += f64::from(v);
        self.n += 1;
        self.min = self.min.min(v);
        self.max = self.max.max(v);
    }

    fn agg(&self) -> Agg {
        if self.n == 0 {
            return self.stored.unwrap_or(Agg::MISSING);
        }
        Agg {
            avg: (self.sum / f64::from(self.n)) as f32,
            min: self.min,
            max: self.max,
        }
    }
}

struct RawChunk {
    values: [f32; RAW_SLOTS],
    dirty: bool,
}

struct Hour {
    minutes: Vec<MinuteAcc>,
    dirty: bool,
}

struct Series {
    kind: Kind,
    unit: &'static str,
    /// Known after the first successful `ensure_series`.
    id: Option<i64>,
    raw: BTreeMap<i64, RawChunk>,
    hours: BTreeMap<i64, Hour>,
    latest: Option<(i64, f32)>,
}

pub struct Sampler {
    store: MetricsStore,
    series: HashMap<String, Series>,
    rejected: HashSet<String>,
    /// Chunks and hours before these starts were flushed and dropped. A late
    /// sample for them is ignored: recreating the chunk would be a fresh NaN
    /// buffer that the next flush writes over the stored row.
    flushed_chunk_before: i64,
    flushed_hour_before: i64,
}

impl Sampler {
    pub fn new(store: MetricsStore) -> Self {
        Self {
            store,
            series: HashMap::new(),
            rejected: HashSet::new(),
            flushed_chunk_before: i64::MIN,
            flushed_hour_before: i64::MIN,
        }
    }

    /// Records `samples` taken at `ts`. NaN values are ignored.
    pub fn record(&mut self, ts: i64, samples: Vec<Sample>) {
        let start = chunk_start(ts);
        let slot = (((ts - start) / RAW_STEP_S) as usize).min(RAW_SLOTS - 1);
        let hour = ts.div_euclid(HOUR_S) * HOUR_S;
        let minute = (((ts - hour) / MINUTE_S) as usize).min(MINUTES_PER_HOUR - 1);
        if start < self.flushed_chunk_before || hour < self.flushed_hour_before {
            return;
        }
        for s in samples {
            if s.value.is_nan() || self.rejected.contains(s.key.as_str()) {
                continue;
            }
            let series = self
                .series
                .entry(s.key.as_str().to_string())
                .or_insert_with(|| Series {
                    kind: s.kind,
                    unit: s.unit,
                    id: None,
                    raw: BTreeMap::new(),
                    hours: BTreeMap::new(),
                    latest: None,
                });
            let chunk = series.raw.entry(start).or_insert(RawChunk {
                values: [f32::NAN; RAW_SLOTS],
                dirty: false,
            });
            chunk.values[slot] = s.value;
            chunk.dirty = true;
            let h = series.hours.entry(hour).or_insert_with(|| Hour {
                minutes: vec![MinuteAcc::EMPTY; MINUTES_PER_HOUR],
                dirty: false,
            });
            h.minutes[minute].add(s.value);
            h.dirty = true;
            if series.latest.is_none_or(|(t, _)| ts >= t) {
                series.latest = Some((ts, s.value));
            }
        }
    }

    /// The newest recorded `(ts, value)` for `key`.
    pub fn latest(&self, key: &str) -> Option<(i64, f32)> {
        self.series.get(key)?.latest
    }

    /// Writes every dirty raw chunk and 1m hour row in one transaction, then
    /// drops chunks and hours older than the one `now` falls in. Series ids
    /// are cached, so `ensure_series` runs only for keys not yet registered.
    /// On error nothing is dropped and the next flush retries.
    pub async fn flush(&mut self, now: i64) -> Result<FlushReport, StoreError> {
        let mut report = FlushReport::default();
        let mut fresh: Vec<String> = self
            .series
            .iter()
            .filter(|(_, s)| s.id.is_none())
            .map(|(k, _)| k.clone())
            .collect();
        fresh.sort();
        for key in fresh {
            let (kind, unit) = {
                let s = &self.series[&key];
                (s.kind, s.unit)
            };
            let Ok(sk) = crate::key::SeriesKey::new(key.clone()) else {
                self.series.remove(&key);
                continue;
            };
            match self.store.ensure_series(&sk, kind, unit, now).await? {
                Some(id) => {
                    self.seed(&key, id).await?;
                    if let Some(s) = self.series.get_mut(&key) {
                        s.id = Some(id);
                    }
                }
                None => {
                    self.series.remove(&key);
                    if self.rejected.insert(key.clone()) {
                        report.series_rejected.push(key);
                    }
                }
            }
        }

        let mut raw: Vec<RawRow> = Vec::new();
        let mut m1: Vec<M1Row> = Vec::new();
        for s in self.series.values() {
            let Some(id) = s.id else { continue };
            for (start, c) in &s.raw {
                if c.dirty {
                    raw.push((id, *start, c.values));
                }
            }
            for (start, h) in &s.hours {
                if h.dirty {
                    m1.push((id, *start, h.minutes.iter().map(MinuteAcc::agg).collect()));
                }
            }
        }
        if !raw.is_empty() || !m1.is_empty() {
            self.store.write_batch(&raw, &m1).await?;
        }

        let (cur_chunk, cur_hour) = (chunk_start(now), now.div_euclid(HOUR_S) * HOUR_S);
        self.flushed_chunk_before = self.flushed_chunk_before.max(cur_chunk);
        self.flushed_hour_before = self.flushed_hour_before.max(cur_hour);
        for s in self.series.values_mut() {
            s.raw.retain(|start, _| *start >= cur_chunk);
            s.hours.retain(|start, _| *start >= cur_hour);
            for c in s.raw.values_mut() {
                c.dirty = false;
            }
            for h in s.hours.values_mut() {
                h.dirty = false;
            }
        }
        Ok(report)
    }

    /// Merges what a previous process already stored for the chunks and hours
    /// held in memory, so a restart mid-chunk does not blank earlier slots.
    async fn seed(&mut self, key: &str, id: i64) -> Result<(), StoreError> {
        let (chunks, hours): (Vec<i64>, Vec<i64>) = {
            let s = &self.series[key];
            (
                s.raw.keys().copied().collect(),
                s.hours.keys().copied().collect(),
            )
        };
        for start in chunks {
            let blob: Option<(Vec<u8>,)> = sqlx::query_as(
                "SELECT samples FROM metric_raw WHERE series_id = ? AND chunk_start = ?",
            )
            .bind(id)
            .bind(start)
            .fetch_optional(&self.store.pool)
            .await?;
            if let Some((b,)) = blob {
                let Ok(stored) = unpack_raw(&b) else {
                    tracing::warn!(
                        series_id = id,
                        chunk_start = start,
                        "ignoring corrupt raw chunk"
                    );
                    continue;
                };
                if let Some(c) = self.series.get_mut(key).and_then(|s| s.raw.get_mut(&start)) {
                    for (slot, v) in c.values.iter_mut().zip(stored) {
                        if slot.is_nan() {
                            *slot = v;
                        }
                    }
                }
            }
        }
        for start in hours {
            let blob: Option<(Vec<u8>,)> = sqlx::query_as(
                "SELECT samples FROM metric_1m WHERE series_id = ? AND hour_start = ?",
            )
            .bind(id)
            .bind(start)
            .fetch_optional(&self.store.pool)
            .await?;
            if let Some((b,)) = blob {
                let Ok(stored) = unpack_aggs(&b, MINUTES_PER_HOUR) else {
                    tracing::warn!(
                        series_id = id,
                        hour_start = start,
                        "ignoring corrupt 1m row"
                    );
                    continue;
                };
                if let Some(h) = self
                    .series
                    .get_mut(key)
                    .and_then(|s| s.hours.get_mut(&start))
                {
                    for (acc, a) in h.minutes.iter_mut().zip(stored) {
                        acc.stored = Some(a);
                    }
                }
            }
        }
        Ok(())
    }
}
