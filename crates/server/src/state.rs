use std::sync::Arc;

use aio_ops_audit::Audit;
use aio_ops_core::{Clock, Config};
use aio_ops_db::sqlx::SqlitePool;

use crate::AgentClient;

/// Everything a request handler needs, cheap to clone.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: SqlitePool,
    pub audit: Arc<Audit>,
    pub agent: Arc<AgentClient>,
    pub clock: Arc<dyn Clock>,
}
