// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! `GET /api/metrics/{summary,series,top,disks}`: dashboard tiles, chart
//! series, top containers/units and the disk list. Any signed-in role.

use std::collections::{BTreeMap, HashMap, HashSet};

use aio_ops_metrics::collect::{UNIT_BPS, UNIT_BYTES, UNIT_PCT};
use aio_ops_metrics::proc::facts::HostFacts;
use aio_ops_metrics::query::{Point, Resolution, downsample, full_in, month_bytes, pick_within};
use aio_ops_metrics::{MAX_SERIES, MetricsStore, SeriesKey, SeriesRow};
use aio_ops_proto::observe::DiskMount;
use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::extract::AuthSession;
use crate::state_ext::observe::MetricsHandle;
use crate::state_ext::observe::ticks::now;
use crate::util::internal;
use crate::{ApiError, AppState, ErrorBody};

const HOUR_S: i64 = 3600;
const DAY_S: i64 = 86_400;
/// Most points per series in one `/series` answer.
pub const MAX_POINTS: usize = 720;
/// Most series one `/series` request may resolve to.
pub const MAX_SERIES_PER_REQUEST: usize = 16;
/// A latest value older than this many host intervals is not shown.
const FRESH_INTERVALS: i64 = 3;
/// Days of disk history behind the "full in" forecast.
const FORECAST_DAYS: i64 = 7;
/// Rows in a `/top` answer.
const TOP_ITEMS: usize = 10;
/// Points in a `/top` trend (24 h).
const TREND_POINTS: usize = 48;

// ---------------------------------------------------------------- summary

#[derive(Debug, Serialize, ToSchema)]
pub struct CpuTile {
    /// Busy percent of all cores; null when no fresh sample.
    pub total_pct: Option<f32>,
    /// Load averages over 1, 5 and 15 minutes.
    #[schema(value_type = Vec<Option<f32>>)]
    pub load: [Option<f32>; 3],
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MemTile {
    /// Bytes.
    pub used: Option<u64>,
    /// Bytes; 0 before the first host facts.
    pub total: u64,
    /// Bytes.
    pub cache: Option<u64>,
    /// Bytes.
    pub swap_used: Option<u64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct DiskTile {
    pub mount: String,
    /// Bytes.
    pub used: u64,
    /// Bytes.
    pub total: u64,
    pub used_pct: f32,
    /// From a fit over 7 days of hourly usage; null with under 12 hours.
    pub growth_bytes_per_week: Option<f64>,
    /// Seconds until full; null when flat, shrinking or 2 years or more away.
    pub full_in_s: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct NetTile {
    /// Bytes per second over every interface.
    pub rx_bps: Option<f32>,
    pub tx_bps: Option<f32>,
    /// Bytes in and out since the first of the month (UTC), from finished
    /// hours only: the current hour is not counted until it is rolled up.
    pub month_bytes: f64,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct HostFactsView {
    pub uptime_s: u64,
    /// Logged-in sessions.
    pub users: u32,
    /// Pending package updates; null when unknown.
    pub updates_pending: Option<u32>,
    pub reboot_required: bool,
    pub cpus: u32,
    /// Bytes.
    pub mem_total: u64,
}

impl From<HostFacts> for HostFactsView {
    fn from(f: HostFacts) -> Self {
        Self {
            uptime_s: f.uptime_s,
            users: f.users,
            updates_pending: f.updates_pending,
            reboot_required: f.reboot_required,
            cpus: f.cpus,
            mem_total: f.mem_total,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct MetricsSummary {
    /// Unix seconds of the newest fresh sample shown; the request time when
    /// none is fresh.
    pub sampled_at: i64,
    pub cpu: CpuTile,
    pub mem: MemTile,
    /// Mount `/`, else the largest mount; null before the first `DiskUsage`.
    pub disk: Option<DiskTile>,
    pub net: NetTile,
    pub facts: HostFactsView,
    /// The resource guard has slowed sampling to 30 s.
    pub guard_active: bool,
}

/// Fresh latest values: older than 3 host intervals means no value, and so
/// does a sample more than one interval in the future (taken before the
/// clock stepped back).
struct Fresh<'a> {
    m: &'a MetricsHandle,
    now: i64,
    max_age: i64,
    max_ahead: i64,
    newest: Option<i64>,
}

impl<'a> Fresh<'a> {
    fn new(m: &'a MetricsHandle, now: i64) -> Self {
        let interval = m.host_interval_s();
        Self {
            m,
            now,
            max_age: FRESH_INTERVALS * interval,
            max_ahead: interval,
            newest: None,
        }
    }

    async fn get(&mut self, key: &str) -> Option<f32> {
        let (ts, v) = self.m.latest(key).await?;
        if self.now - ts > self.max_age || ts - self.now > self.max_ahead {
            return None;
        }
        self.newest = Some(self.newest.map_or(ts, |n| n.max(ts)));
        Some(v)
    }

    /// The sum over `keys` of their fresh values; `None` when none is fresh.
    async fn sum(&mut self, keys: &[String]) -> Option<f32> {
        let mut total = None;
        for k in keys {
            if let Some(v) = self.get(k).await {
                total = Some(total.unwrap_or(0.0) + v);
            }
        }
        total
    }
}

fn bytes(v: Option<f32>) -> Option<u64> {
    v.map(|v| v.max(0.0) as u64)
}

fn store_err(e: impl std::fmt::Display) -> ApiError {
    internal(e, "cannot read metrics.db")
}

/// Registered keys under `prefix` (ending in `.`) whose field is `field`.
async fn keys_with_field(
    store: &MetricsStore,
    prefix: &str,
    field: &str,
) -> Result<Vec<String>, ApiError> {
    let rows = store
        .series_by_prefix(prefix, MAX_SERIES as usize)
        .await
        .map_err(store_err)?;
    let suffix = format!(".{field}");
    Ok(rows
        .into_iter()
        .map(|r| r.key)
        .filter(|k| k.ends_with(&suffix))
        .collect())
}

/// Mount `/`, else the mount with the most bytes.
fn tile_mount(disks: &[DiskMount]) -> Option<&DiskMount> {
    disks
        .iter()
        .find(|d| d.mount == "/")
        .or_else(|| disks.iter().max_by_key(|d| d.total_bytes))
}

fn pct(part: u64, whole: u64) -> f32 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 / whole as f64 * 100.0) as f32
    }
}

/// Hourly average used bytes of `mount` over 7 days: finished hours from
/// `metric_1h`, overridden by hours rebuilt from `metric_1m` (which also
/// holds the hour in progress), then fitted by [`full_in`].
async fn forecast(
    store: &MetricsStore,
    mount: &str,
    total: u64,
    now: i64,
) -> Result<Option<aio_ops_metrics::query::FullIn>, ApiError> {
    let Ok(key) = SeriesKey::new(format!("host.disk.{mount}.used")) else {
        return Ok(None);
    };
    let keys = [key];
    let from = now - FORECAST_DAYS * DAY_S;
    let mut hours: BTreeMap<i64, f64> = BTreeMap::new();
    for (_, _, pts) in store
        .series_at(&keys, Resolution::H1, from, now)
        .await
        .map_err(store_err)?
    {
        for p in pts {
            if let Some(a) = p.avg {
                hours.insert(p.ts, f64::from(a));
            }
        }
    }
    for (_, _, pts) in store
        .series_at(&keys, Resolution::M1, from, now)
        .await
        .map_err(store_err)?
    {
        let mut acc: BTreeMap<i64, (f64, u32)> = BTreeMap::new();
        for p in pts {
            if let Some(a) = p.avg {
                let e = acc.entry(p.ts.div_euclid(HOUR_S) * HOUR_S).or_default();
                e.0 += f64::from(a);
                e.1 += 1;
            }
        }
        for (h, (sum, n)) in acc {
            hours.insert(h, sum / f64::from(n));
        }
    }
    let pts: Vec<(i64, f64)> = hours.into_iter().collect();
    Ok(full_in(&pts, total as f64, now))
}

/// The first second of `now`'s UTC month.
fn month_start(now: i64) -> i64 {
    let Ok(t) = time::OffsetDateTime::from_unix_timestamp(now) else {
        return now;
    };
    let day = i64::from(t.day()) - 1;
    now.div_euclid(DAY_S) * DAY_S - day * DAY_S
}

/// Bytes moved since the first of the month over `keys` (rates in B/s),
/// from 1h rows.
async fn month_total(store: &MetricsStore, keys: &[String], now: i64) -> Result<f64, ApiError> {
    let keys: Vec<SeriesKey> = keys
        .iter()
        .filter_map(|k| SeriesKey::new(k.clone()).ok())
        .collect();
    let rows = store
        .series_at(&keys, Resolution::H1, month_start(now), now)
        .await
        .map_err(store_err)?;
    Ok(rows
        .iter()
        .map(|(_, _, pts)| {
            let hourly: Vec<(i64, f32)> = pts
                .iter()
                .filter_map(|p| p.avg.map(|a| (p.ts, a)))
                .collect();
            month_bytes(&hourly)
        })
        .sum())
}

/// The dashboard tiles. Values older than 3 sample intervals are null.
#[utoipa::path(
    get,
    path = "/api/metrics/summary",
    responses(
        (status = 200, description = "The tiles", body = MetricsSummary),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 503, description = "`metrics_unavailable`: metrics.db is not open", body = ErrorBody),
    )
)]
pub(crate) async fn summary(
    State(state): State<AppState>,
    _auth: AuthSession,
) -> Result<Json<MetricsSummary>, ApiError> {
    let m = &state.observe.metrics;
    let store = m.store()?;
    let now = now(&state);
    let mut f = Fresh::new(m, now);
    let cpu = CpuTile {
        total_pct: f.get("host.cpu.total").await,
        load: [
            f.get("host.load.1").await,
            f.get("host.load.5").await,
            f.get("host.load.15").await,
        ],
    };
    let facts = m.facts().unwrap_or_default();
    let mem = MemTile {
        used: bytes(f.get("host.mem.used").await),
        total: facts.mem_total,
        cache: bytes(f.get("host.mem.cache").await),
        swap_used: bytes(f.get("host.mem.swap_used").await),
    };
    let rx = keys_with_field(store, "host.net.", "rx_bps").await?;
    let tx = keys_with_field(store, "host.net.", "tx_bps").await?;
    let net = NetTile {
        rx_bps: f.sum(&rx).await,
        tx_bps: f.sum(&tx).await,
        month_bytes: month_total(store, &rx, now).await? + month_total(store, &tx, now).await?,
    };
    let disks = m.disks();
    let disk = match tile_mount(&disks) {
        None => None,
        Some(d) => {
            let fc = forecast(store, &d.mount, d.total_bytes, now).await?;
            Some(DiskTile {
                mount: d.mount.clone(),
                used: d.used_bytes,
                total: d.total_bytes,
                used_pct: pct(d.used_bytes, d.total_bytes),
                growth_bytes_per_week: fc.map(|f| f.growth_bytes_per_week),
                full_in_s: fc.and_then(|f| f.full_in_s),
            })
        }
    };
    Ok(Json(MetricsSummary {
        sampled_at: f.newest.unwrap_or(now),
        cpu,
        mem,
        disk,
        net,
        facts: facts.into(),
        guard_active: m.guard_active(),
    }))
}

// ---------------------------------------------------------------- series

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SeriesQuery {
    /// Comma-separated series keys; a key ending in `.` is a prefix. At most
    /// 16 entries, resolving to at most 16 series (possibly none).
    keys: String,
    /// `1h`, `24h`, `7d` or `30d`.
    range: String,
    /// Seconds between points, above 0; ignored when finer than the stored
    /// resolution.
    step: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub enum ResolutionName {
    #[serde(rename = "raw")]
    Raw,
    #[serde(rename = "1m")]
    M1,
    #[serde(rename = "1h")]
    H1,
}

impl From<Resolution> for ResolutionName {
    fn from(r: Resolution) -> Self {
        match r {
            Resolution::Raw => Self::Raw,
            Resolution::M1 => Self::M1,
            Resolution::H1 => Self::H1,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SeriesOut {
    pub key: String,
    /// `pct`, `load`, `bytes`, `bps` or `celsius`.
    pub unit: String,
    /// `[ts, avg, max]`, oldest first, on a fixed `step_s` grid; avg and
    /// max are null where there is no data.
    #[schema(value_type = Vec<Vec<Option<f64>>>)]
    pub points: Vec<[Option<f64>; 3]>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SeriesResponse {
    pub resolution: ResolutionName,
    /// Seconds between points.
    pub step_s: i64,
    /// Request order; unknown exact keys are left out.
    pub series: Vec<SeriesOut>,
}

fn query_err(_: QueryRejection) -> ApiError {
    ApiError::validation("A query parameter is not valid.")
}

fn range_s(range: &str) -> Option<i64> {
    match range {
        "1h" => Some(HOUR_S),
        "24h" => Some(DAY_S),
        "7d" => Some(7 * DAY_S),
        "30d" => Some(30 * DAY_S),
        _ => None,
    }
}

/// Longest `keys` value accepted: 16 keys of up to 256 bytes plus commas.
const MAX_KEYS_LEN: usize = MAX_SERIES_PER_REQUEST * 257;

/// Expands `keys` (exact keys and `.`-terminated prefixes) in order without
/// duplicates: at most 16 series, possibly none. The size of `keys` and the
/// number of parts are bounded before any read, and each distinct part is
/// looked up once.
async fn resolve_keys(store: &MetricsStore, keys: &str) -> Result<Vec<SeriesKey>, ApiError> {
    if keys.len() > MAX_KEYS_LEN {
        return Err(ApiError::validation("keys is too long."));
    }
    let parts: Vec<&str> = keys.split(',').collect();
    if parts.len() > MAX_SERIES_PER_REQUEST {
        return Err(ApiError::validation(
            "keys may list at most 16 keys or prefixes.",
        ));
    }
    let mut unique: Vec<SeriesKey> = Vec::with_capacity(parts.len());
    for part in parts {
        let key = SeriesKey::new(part.to_owned())
            .map_err(|_| ApiError::validation("keys holds an empty or invalid series key."))?;
        if !unique.contains(&key) {
            unique.push(key);
        }
    }
    let mut out: Vec<SeriesKey> = Vec::new();
    let mut seen = HashSet::new();
    for key in unique {
        let found: Vec<String> = if key.as_str().ends_with('.') {
            store
                .series_by_prefix(key.as_str(), MAX_SERIES_PER_REQUEST + 1)
                .await
                .map_err(store_err)?
                .into_iter()
                .map(|r| r.key)
                .collect()
        } else {
            vec![key.as_str().to_owned()]
        };
        for k in found {
            if seen.insert(k.clone()) {
                out.push(SeriesKey::new(k).map_err(store_err)?);
            }
            if out.len() > MAX_SERIES_PER_REQUEST {
                return Err(ApiError::validation(
                    "keys must resolve to at most 16 series.",
                ));
            }
        }
    }
    Ok(out)
}

/// The `slots` grid points ending at the last `step` boundary at or before
/// `to`: the half-open window `(to - slots*step, to]`.
fn grid(to: i64, step: i64, slots: usize) -> (i64, Vec<Point>) {
    let last = to.div_euclid(step) * step;
    let first = last - (slots as i64 - 1) * step;
    let pts = (0..slots as i64)
        .map(|i| Point {
            ts: first + i * step,
            avg: None,
            max: None,
        })
        .collect();
    (first, pts)
}

/// Places `pts` on the fixed grid (missing slots stay empty), then
/// downsamples to `max_points` so every series has the same timestamps.
fn on_grid(pts: &[Point], to: i64, step: i64, slots: usize, max_points: usize) -> Vec<Point> {
    let (first, mut g) = grid(to, step, slots);
    for p in pts {
        let i = (p.ts - first).div_euclid(step);
        if (0..slots as i64).contains(&i) && (p.ts - first) % step == 0 {
            g[i as usize] = *p;
        }
    }
    downsample(&g, max_points)
}

/// Buckets of `slots` native points so there are at most `max_points`.
fn bucket(slots: usize, max_points: usize) -> usize {
    slots.div_ceil(max_points.max(1))
}

/// Chart series over a fixed range, at most 720 points each.
#[utoipa::path(
    get,
    path = "/api/metrics/series",
    params(SeriesQuery),
    responses(
        (status = 200, description = "The series", body = SeriesResponse),
        (status = 400, description = "Bad keys, range or step", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 503, description = "`metrics_unavailable`: metrics.db is not open", body = ErrorBody),
    )
)]
pub(crate) async fn series(
    State(state): State<AppState>,
    _auth: AuthSession,
    query: Result<Query<SeriesQuery>, QueryRejection>,
) -> Result<Json<SeriesResponse>, ApiError> {
    let Query(q) = query.map_err(query_err)?;
    if q.step.is_some_and(|s| s <= 0) {
        return Err(ApiError::validation(
            "step must be a positive number of seconds.",
        ));
    }
    let range = range_s(&q.range)
        .ok_or_else(|| ApiError::validation("range must be 1h, 24h, 7d or 30d."))?;
    let m = &state.observe.metrics;
    let store = m.store()?;
    let keys = resolve_keys(store, &q.keys).await?;
    let res = pick_within(range, m.retention());
    let native = res.step_s();
    let slots = (range / native) as usize;
    let max_points = match q.step {
        Some(s) if s > native => MAX_POINTS.min((range / s).max(1) as usize),
        _ => MAX_POINTS,
    };
    let step_s = native * bucket(slots, max_points) as i64;
    let to = now(&state);
    let from = to.div_euclid(native) * native - (slots as i64 - 1) * native;
    let rows = store
        .series_at(&keys, res, from, to)
        .await
        .map_err(store_err)?;
    let series = rows
        .into_iter()
        .map(|(row, _, pts)| SeriesOut {
            key: row.key,
            unit: row.unit,
            points: on_grid(&pts, to, native, slots, max_points)
                .into_iter()
                .map(|p| {
                    [
                        Some(p.ts as f64),
                        p.avg.map(f64::from),
                        p.max.map(f64::from),
                    ]
                })
                .collect(),
        })
        .collect();
    Ok(Json(SeriesResponse {
        resolution: res.into(),
        step_s,
        series,
    }))
}

// ---------------------------------------------------------------- top

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TopQuery {
    /// `cpu`, `mem` or `net`.
    by: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TopItem {
    /// The entity, e.g. `ctr.api` or `unit.nginx`.
    pub key: String,
    /// The name without its prefix.
    pub label: String,
    pub value: f32,
    pub unit: String,
    /// The last 24 h, oldest first, at most 48 points.
    pub trend: Vec<Option<f32>>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TopResponse {
    /// Highest first, at most 10.
    pub items: Vec<TopItem>,
}

/// Container and unit series (spec §8.2) ranked by `by`: `cpu_pct`, `mem`,
/// or `rx_bps + tx_bps`.
#[utoipa::path(
    get,
    path = "/api/metrics/top",
    params(TopQuery),
    responses(
        (status = 200, description = "Top containers and units", body = TopResponse),
        (status = 400, description = "A bad `by`", body = ErrorBody),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 503, description = "`metrics_unavailable`: metrics.db is not open", body = ErrorBody),
    )
)]
pub(crate) async fn top(
    State(state): State<AppState>,
    _auth: AuthSession,
    query: Result<Query<TopQuery>, QueryRejection>,
) -> Result<Json<TopResponse>, ApiError> {
    let Query(q) = query.map_err(query_err)?;
    let (fields, unit): (&[&str], &str) = match q.by.as_str() {
        "cpu" => (&["cpu_pct"], UNIT_PCT),
        "mem" => (&["mem"], UNIT_BYTES),
        "net" => (&["rx_bps", "tx_bps"], UNIT_BPS),
        _ => return Err(ApiError::validation("by must be cpu, mem or net.")),
    };
    let m = &state.observe.metrics;
    let store = m.store()?;
    let now = now(&state);
    // entity -> its keys for the chosen fields.
    let mut entities: BTreeMap<String, Vec<SeriesRow>> = BTreeMap::new();
    for prefix in ["ctr.", "unit."] {
        for row in store
            .series_by_prefix(prefix, MAX_SERIES as usize)
            .await
            .map_err(store_err)?
        {
            let key = SeriesKey::new(row.key.clone()).map_err(store_err)?;
            let (entity, field) = key.split();
            if fields.contains(&field) && entity.len() > prefix.len() {
                entities.entry(entity.to_owned()).or_default().push(row);
            }
        }
    }
    let mut f = Fresh::new(m, now);
    let mut ranked: Vec<(String, f32, Vec<SeriesRow>)> = Vec::new();
    for (entity, rows) in entities {
        let keys: Vec<String> = rows.iter().map(|r| r.key.clone()).collect();
        if let Some(v) = f.sum(&keys).await {
            ranked.push((entity, v, rows));
        }
    }
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(TOP_ITEMS);
    let mut items = Vec::with_capacity(ranked.len());
    for (entity, value, rows) in ranked {
        let trend = trend(store, &rows, now).await?;
        let label = entity
            .split_once('.')
            .map_or(entity.as_str(), |(_, l)| l)
            .to_owned();
        items.push(TopItem {
            key: entity,
            label,
            value,
            unit: unit.to_owned(),
            trend,
        });
    }
    Ok(Json(TopResponse { items }))
}

/// The summed 24 h 1m averages of `rows`, downsampled to 48 points.
async fn trend(
    store: &MetricsStore,
    rows: &[SeriesRow],
    now: i64,
) -> Result<Vec<Option<f32>>, ApiError> {
    let keys: Vec<SeriesKey> = rows
        .iter()
        .filter_map(|r| SeriesKey::new(r.key.clone()).ok())
        .collect();
    let native = Resolution::M1.step_s();
    let slots = (DAY_S / native) as usize;
    let from = now.div_euclid(native) * native - (slots as i64 - 1) * native;
    let read = store
        .series_at(&keys, Resolution::M1, from, now)
        .await
        .map_err(store_err)?;
    let mut sum: HashMap<i64, f32> = HashMap::new();
    for (_, _, pts) in &read {
        for p in pts {
            if let Some(a) = p.avg {
                *sum.entry(p.ts).or_default() += a;
            }
        }
    }
    let summed: Vec<Point> = sum
        .into_iter()
        .map(|(ts, v)| Point {
            ts,
            avg: Some(v),
            max: Some(v),
        })
        .collect();
    Ok(on_grid(&summed, now, native, slots, TREND_POINTS)
        .into_iter()
        .map(|p| p.avg)
        .collect())
}

// ---------------------------------------------------------------- disks

#[derive(Debug, Serialize, ToSchema)]
pub struct DiskView {
    pub mount: String,
    pub fs_type: String,
    /// Bytes.
    pub used: u64,
    /// Bytes.
    pub total: u64,
    pub used_pct: f32,
    /// Null when the filesystem reports no inodes.
    pub inodes_pct: Option<f32>,
    /// Seconds until full; null when unknown, flat, shrinking or 2 years or
    /// more away.
    pub full_in_s: Option<i64>,
}

/// The mounts of the last `DiskUsage` answer with their forecast.
#[utoipa::path(
    get,
    path = "/api/metrics/disks",
    responses(
        (status = 200, description = "The mounts", body = Vec<DiskView>),
        (status = 401, description = "Not signed in", body = ErrorBody),
        (status = 503, description = "`metrics_unavailable`: metrics.db is not open", body = ErrorBody),
    )
)]
pub(crate) async fn disks(
    State(state): State<AppState>,
    _auth: AuthSession,
) -> Result<Json<Vec<DiskView>>, ApiError> {
    let m = &state.observe.metrics;
    let store = m.store()?;
    let now = now(&state);
    let mut out = Vec::new();
    for d in m.disks() {
        let fc = forecast(store, &d.mount, d.total_bytes, now).await?;
        out.push(DiskView {
            used_pct: pct(d.used_bytes, d.total_bytes),
            inodes_pct: (d.inodes_total > 0).then(|| pct(d.inodes_used, d.inodes_total)),
            full_in_s: fc.and_then(|f| f.full_in_s),
            used: d.used_bytes,
            total: d.total_bytes,
            fs_type: d.fs_type,
            mount: d.mount,
        });
    }
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount(path: &str, total: u64) -> DiskMount {
        DiskMount {
            mount: path.to_owned(),
            fs_type: "ext4".to_owned(),
            device: "8:1".to_owned(),
            total_bytes: total,
            used_bytes: 0,
            avail_bytes: total,
            inodes_total: 0,
            inodes_used: 0,
        }
    }

    #[test]
    fn tile_mount_prefers_root_then_largest() {
        let with_root = [mount("/data", 900), mount("/", 100)];
        assert_eq!(tile_mount(&with_root).unwrap().mount, "/");
        let no_root = [mount("/a", 100), mount("/b", 900), mount("/c", 50)];
        assert_eq!(tile_mount(&no_root).unwrap().mount, "/b");
        assert!(tile_mount(&[]).is_none());
    }

    #[test]
    fn month_start_is_the_first_utc_midnight() {
        // 2027-01-15T08:00:00Z
        assert_eq!(month_start(1_800_000_000), 1_798_761_600);
        assert_eq!(month_start(1_798_761_600), 1_798_761_600);
    }

    #[test]
    fn grid_is_half_open_and_fixed() {
        let (first, g) = grid(1_000_005, 10, 360);
        assert_eq!(g.len(), 360);
        assert_eq!(first, 1_000_000 - 3590);
        assert_eq!(g[359].ts, 1_000_000);
        assert_eq!(bucket(720, MAX_POINTS), 1);
        assert_eq!(bucket(1440, MAX_POINTS), 2);
        assert_eq!(bucket(10_080, MAX_POINTS), 14);
    }
}
