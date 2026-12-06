//! Test-only clock and routes, compiled only with the `e2e-test-hooks` feature.
//! A binary built with it must never be deployed.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aio_ops_core::Clock;
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::{ApiError, AppState};

const OFFSET_FILE: &str = ".e2e-clock-offset";

/// The system clock plus a persisted offset in seconds, so browser tests can
/// jump forward and survive a server restart.
#[derive(Debug)]
pub struct OffsetClock {
    path: PathBuf,
    offset_s: Mutex<i64>,
}

impl OffsetClock {
    /// Reads `<data_dir>/.e2e-clock-offset` (a missing or unreadable file means 0).
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join(OFFSET_FILE);
        let offset_s = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        Self {
            path,
            offset_s: Mutex::new(offset_s),
        }
    }

    /// Moves the clock forward by `s` seconds and persists the new offset.
    pub fn advance(&self, s: i64) -> std::io::Result<()> {
        let mut offset = self.offset_s.lock().unwrap_or_else(|p| p.into_inner());
        let next = offset.saturating_add(s);
        std::fs::write(&self.path, next.to_string())?;
        *offset = next;
        Ok(())
    }
}

impl Clock for OffsetClock {
    fn now(&self) -> OffsetDateTime {
        let s = *self.offset_s.lock().unwrap_or_else(|p| p.into_inner());
        OffsetDateTime::now_utc() + Duration::seconds(s)
    }
}

#[derive(Serialize)]
struct NowBody {
    now: i64,
}

#[derive(Deserialize)]
struct AdvanceBody {
    advance_s: i64,
}

fn clock(state: &AppState) -> Result<&OffsetClock, ApiError> {
    state.test_clock.as_deref().ok_or_else(ApiError::not_found)
}

async fn now(State(state): State<AppState>) -> Result<Json<NowBody>, ApiError> {
    let c = clock(&state)?;
    Ok(Json(NowBody {
        now: c.now().unix_timestamp(),
    }))
}

async fn advance(
    State(state): State<AppState>,
    crate::extract::ApiJson(body): crate::extract::ApiJson<AdvanceBody>,
) -> Result<Json<NowBody>, ApiError> {
    let c = clock(&state)?;
    c.advance(body.advance_s).map_err(|e| {
        tracing::error!(error = %e, "cannot persist the test clock offset");
        ApiError::internal()
    })?;
    Ok(Json(NowBody {
        now: c.now().unix_timestamp(),
    }))
}

/// `GET`/`POST /__test/clock`. Not part of the OpenAPI document.
pub fn routes() -> Router<AppState> {
    Router::new().route("/__test/clock", get(now).post(advance))
}
