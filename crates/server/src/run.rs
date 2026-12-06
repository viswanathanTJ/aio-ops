//! `aio-ops server`: first-start setup, the combined router and graceful shutdown.

use std::os::unix::fs::DirBuilderExt;
use std::sync::Arc;

use aio_ops_audit::{ActorKind, Audit, AuditEntry, AuditResult, LocalKey};
use aio_ops_core::{Config, SystemClock};
use aio_ops_web_embed::{inline_script_hashes, spa_router};
use anyhow::Context;
use axum::Router;

use crate::{AgentClient, AppState, VERSION, api_routes, security_headers};

/// The API plus the embedded SPA, with the security headers applied once over
/// both (HSTS when the public URL is https).
pub fn app_router(state: AppState) -> Router {
    let hsts = state.config.public_url.scheme() == "https";
    api_routes(state)
        .merge(spa_router())
        .layer(security_headers(&inline_script_hashes(), hsts))
}

fn create_data_dir(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = async {
            match term.as_mut() {
                Some(t) => { t.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => {}
    }
    tracing::info!("shutting down");
}

/// Run the web server until SIGTERM or ctrl-c.
pub async fn run(config: Config) -> anyhow::Result<()> {
    create_data_dir(&config.data_dir)
        .with_context(|| format!("cannot create data dir {}", config.data_dir.display()))?;
    let key_path = config.data_dir.join("local.key");
    let key = LocalKey::load_or_create(&key_path).map_err(|e| match e {
        aio_ops_audit::KeyError::Permissions { path, mode } => anyhow::anyhow!(
            "key file {} has mode {mode:o}; run `chmod 600 {}` and start again",
            path.display(),
            path.display()
        ),
        other => anyhow::Error::new(other),
    })?;
    let db_path = config.data_dir.join("aio-ops.db");
    let db = aio_ops_db::open(&db_path)
        .await
        .with_context(|| format!("cannot open database {}", db_path.display()))?;

    let clock = Arc::new(SystemClock);
    let audit = Arc::new(Audit::new(db.clone(), Arc::new(key), clock.clone()));
    audit
        .append(AuditEntry {
            actor_kind: ActorKind::System,
            actor_id: None,
            ip: None,
            user_agent: None,
            action: "system.started".to_owned(),
            target: None,
            summary: serde_json::json!({ "version": VERSION }),
            result: AuditResult::Ok,
        })
        .await
        .context("cannot write the startup audit entry")?;

    let listener = tokio::net::TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("cannot listen on {}", config.listen))?;
    let (listen, public_url) = (config.listen, config.public_url.clone());
    let state = AppState {
        agent: Arc::new(AgentClient::new(config.agent_socket.clone())),
        config: Arc::new(config),
        db,
        audit,
        clock,
    };
    tracing::info!("listening on {listen}, public URL {public_url}");
    axum::serve(listener, app_router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("server error")
}
