//! Metrics storage for AIO Ops: packed chunk codec, `metrics.db` store,
//! series keys. Pure crate: no network, no server types.

pub mod chunk;
pub mod collect;
pub mod key;
pub mod proc;
pub mod query;
pub mod retention;
pub mod rollup;
pub mod sampler;
pub mod schedule;
pub mod store;

pub use chunk::{Agg, ChunkError};
pub use key::{KeyError, Kind, SeriesKey};
pub use store::{MAX_SERIES, MetricsStore, SeriesRow, StoreError};
