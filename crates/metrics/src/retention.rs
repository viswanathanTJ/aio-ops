//! Retention windows and the delete pass.

use serde::{Deserialize, Serialize};

use crate::{
    chunk::CHUNK_S,
    store::{MetricsStore, StoreError},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retention {
    /// Hours of 10 s raw samples (1-72).
    pub raw_h: u32,
    /// Days of 1 m aggregates (1-30).
    pub m1_d: u32,
    /// Days of 1 h aggregates (7-730).
    pub h1_d: u32,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            raw_h: 24,
            m1_d: 7,
            h1_d: 90,
        }
    }
}

impl Retention {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=72).contains(&self.raw_h) {
            return Err(format!("raw_h must be 1-72, got {}", self.raw_h));
        }
        if !(1..=30).contains(&self.m1_d) {
            return Err(format!("m1_d must be 1-30, got {}", self.m1_d));
        }
        if !(7..=730).contains(&self.h1_d) {
            return Err(format!("h1_d must be 7-730, got {}", self.h1_d));
        }
        Ok(())
    }

    pub fn clamped(self) -> Self {
        Self {
            raw_h: self.raw_h.clamp(1, 72),
            m1_d: self.m1_d.clamp(1, 30),
            h1_d: self.h1_d.clamp(7, 730),
        }
    }
}

impl MetricsStore {
    /// Deletes chunks that lie wholly before each window (after clamping `r`)
    /// and returns the number of rows removed.
    pub async fn apply_retention(&self, r: Retention, now: i64) -> Result<u64, StoreError> {
        let r = r.clamped();
        let raw_cut = now - i64::from(r.raw_h) * 3600;
        let m1_cut = now - i64::from(r.m1_d) * 86_400;
        let h1_cut = now - i64::from(r.h1_d) * 86_400;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let mut n = 0;
        n += sqlx::query("DELETE FROM metric_raw WHERE chunk_start + ? <= ?")
            .bind(CHUNK_S)
            .bind(raw_cut)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        n += sqlx::query("DELETE FROM metric_1m WHERE hour_start + 3600 <= ?")
            .bind(m1_cut)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        n += sqlx::query("DELETE FROM metric_1h WHERE day_start + 86400 <= ?")
            .bind(h1_cut)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok(n)
    }
}
