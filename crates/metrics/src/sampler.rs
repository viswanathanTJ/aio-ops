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
/// After a failed flush, buffered chunks and hours that start more than this
/// before the current one are dropped, so a store that keeps failing cannot
/// grow the buffers without bound.
const FAILED_FLUSH_KEEP_S: i64 = HOUR_S;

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
    /// A sample before the flushed cutoff was already logged (a backward
    /// clock step); later ones are ignored quietly.
    warned_late: bool,
}

impl Sampler {
    pub fn new(store: MetricsStore) -> Self {
        Self {
            store,
            series: HashMap::new(),
            rejected: HashSet::new(),
            flushed_chunk_before: i64::MIN,
            flushed_hour_before: i64::MIN,
            warned_late: false,
        }
    }

    /// Records `samples` taken at `ts`. NaN values are ignored.
    pub fn record(&mut self, ts: i64, samples: Vec<Sample>) {
        let start = chunk_start(ts);
        let slot = (((ts - start) / RAW_STEP_S) as usize).min(RAW_SLOTS - 1);
        let hour = ts.div_euclid(HOUR_S) * HOUR_S;
        let minute = (((ts - hour) / MINUTE_S) as usize).min(MINUTES_PER_HOUR - 1);
        if start < self.flushed_chunk_before || hour < self.flushed_hour_before {
            if !self.warned_late {
                self.warned_late = true;
                tracing::warn!(
                    ts,
                    flushed_chunk_before = self.flushed_chunk_before,
                    "sample before the flushed cutoff ignored (clock stepped back?); \
                     further ones are ignored quietly"
                );
            }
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
    /// On error the next flush retries; only data more than an hour older
    /// than the current chunk or hour is dropped, so the buffers stay bounded
    /// while the store keeps failing.
    pub async fn flush(&mut self, now: i64) -> Result<FlushReport, StoreError> {
        let (cur_chunk, cur_hour) = (chunk_start(now), now.div_euclid(HOUR_S) * HOUR_S);
        match self.write_dirty(now).await {
            Ok(report) => {
                self.prune(cur_chunk, cur_hour);
                for s in self.series.values_mut() {
                    for c in s.raw.values_mut() {
                        c.dirty = false;
                    }
                    for h in s.hours.values_mut() {
                        h.dirty = false;
                    }
                }
                Ok(report)
            }
            Err(e) => {
                let dropped = self.prune(
                    cur_chunk - FAILED_FLUSH_KEEP_S,
                    cur_hour - FAILED_FLUSH_KEEP_S,
                );
                if dropped > 0 {
                    tracing::warn!(
                        dropped,
                        error = %e,
                        "metrics flush failed; dropped buffered chunks and hours older than an hour"
                    );
                }
                Err(e)
            }
        }
    }

    /// Drops buffered chunks starting before `chunk_before` and hours before
    /// `hour_before`, and ignores later samples for them. Returns how many
    /// chunks and hours were dropped.
    fn prune(&mut self, chunk_before: i64, hour_before: i64) -> usize {
        self.flushed_chunk_before = self.flushed_chunk_before.max(chunk_before);
        self.flushed_hour_before = self.flushed_hour_before.max(hour_before);
        let mut dropped = 0;
        for s in self.series.values_mut() {
            let (raw, hours) = (s.raw.len(), s.hours.len());
            s.raw.retain(|start, _| *start >= chunk_before);
            s.hours.retain(|start, _| *start >= hour_before);
            dropped += raw - s.raw.len() + hours - s.hours.len();
        }
        dropped
    }

    /// Registers new series and writes every dirty chunk and hour.
    async fn write_dirty(&mut self, now: i64) -> Result<FlushReport, StoreError> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{collect::UNIT_LOAD, key::SeriesKey};

    /// A chunk start 20 minutes into its hour.
    const T: i64 = 1_700_000_400;

    fn sample(v: f32) -> Sample {
        Sample {
            key: SeriesKey::new("host.load.1".to_string()).unwrap(),
            kind: Kind::Gauge,
            unit: UNIT_LOAD,
            value: v,
        }
    }

    async fn open() -> (tempfile::TempDir, MetricsStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = MetricsStore::open(&dir.path().join("metrics.db"))
            .await
            .unwrap();
        (dir, store)
    }

    fn buffered(s: &Sampler) -> (Vec<i64>, Vec<i64>) {
        let series = &s.series["host.load.1"];
        (
            series.raw.keys().copied().collect(),
            series.hours.keys().copied().collect(),
        )
    }

    /// One sample per chunk for `n` chunks from `T`.
    fn record_chunks(s: &mut Sampler, n: i64) {
        for i in 0..n {
            s.record(T + i * 600, vec![sample(i as f32)]);
        }
    }

    #[tokio::test]
    async fn failed_flush_at_ensure_series_keeps_only_the_last_hour() {
        let (_d, store) = open().await;
        let mut s = Sampler::new(store.clone());
        // 4 h of chunks; the store is gone before the first flush.
        record_chunks(&mut s, 24);
        store.pool.close().await;
        let now = T + 23 * 600 + 30;
        assert!(s.flush(now).await.is_err());

        let (cur_chunk, cur_hour) = (chunk_start(now), now.div_euclid(HOUR_S) * HOUR_S);
        let (raw, hours) = buffered(&s);
        assert_eq!(raw.first(), Some(&(cur_chunk - 3600)));
        assert_eq!(raw.len(), 7, "the current chunk and the 6 before it");
        assert_eq!(hours, [cur_hour - 3600, cur_hour]);

        // Repeated failures do not grow the buffers past the bound.
        for i in 24..60 {
            s.record(T + i * 600, vec![sample(1.0)]);
            assert!(s.flush(T + i * 600 + 30).await.is_err());
            let (raw, hours) = buffered(&s);
            assert!(raw.len() <= 7 && hours.len() <= 2, "{raw:?} {hours:?}");
        }
        // A straggler for a dropped chunk is not buffered again.
        s.record(T, vec![sample(9.0)]);
        assert!(!buffered(&s).0.contains(&T));
    }

    #[tokio::test]
    async fn failed_flush_at_write_batch_keeps_only_the_last_hour() {
        let (_d, store) = open().await;
        let mut s = Sampler::new(store.clone());
        s.record(T, vec![sample(1.0)]);
        s.flush(T + 60).await.unwrap();
        assert!(s.series["host.load.1"].id.is_some(), "registered");

        record_chunks(&mut s, 24);
        store.pool.close().await;
        let now = T + 23 * 600 + 30;
        assert!(s.flush(now).await.is_err());
        let (raw, hours) = buffered(&s);
        assert_eq!(raw.len(), 7);
        assert_eq!(hours.len(), 2);
        // Kept data stays dirty for the retry.
        assert!(s.series["host.load.1"].raw.values().all(|c| c.dirty));
    }

    #[tokio::test]
    async fn sample_before_the_cutoff_is_ignored() {
        let (_d, store) = open().await;
        let mut s = Sampler::new(store);
        s.record(T, vec![sample(1.0)]);
        s.flush(T + 600).await.unwrap();
        // A backward clock step: both are before the flushed chunk.
        s.record(T + 10, vec![sample(2.0)]);
        s.record(T + 20, vec![sample(3.0)]);
        assert!(s.warned_late);
        assert!(buffered(&s).0.is_empty());
        assert_eq!(s.latest("host.load.1"), Some((T, 1.0)));
    }
}
