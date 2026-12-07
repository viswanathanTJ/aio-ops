//! `aio-ops server`: first-start setup, the combined router and graceful shutdown.

use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::sync::Arc;

use aio_ops_audit::{ActorKind, AuditEntry, AuditResult, LocalKey};
use aio_ops_auth::setup;
use aio_ops_auth::token::now_unix;
use aio_ops_core::{Clock, Config};
use aio_ops_web_embed::{inline_script_hashes, spa_router};
use anyhow::Context;
use axum::Router;

use crate::routes::with_layers;
use crate::{AppState, VERSION, api_routes};

/// The API plus the embedded SPA, with the security headers applied once over
/// both (HSTS when the public URL is https).
pub fn app_router(state: AppState) -> Router {
    let router = api_routes(state.clone()).merge(spa_router());
    with_layers(router, &state, &inline_script_hashes())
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

/// While setup is open, mints a fresh setup link and logs it (once per start).
async fn announce_setup(state: &AppState) -> anyhow::Result<()> {
    let mut c = state
        .db
        .acquire()
        .await
        .context("cannot read setup state")?;
    if setup::is_complete(&mut c).await? {
        return Ok(());
    }
    drop(c);
    let now = now_unix(&*state.clock);
    let token = setup::issue_token(&state.db, now)
        .await
        .context("cannot issue the setup link")?;
    let url = setup::link(&state.config.public_url, &token);
    state
        .audit
        .append(AuditEntry {
            actor_kind: ActorKind::System,
            actor_id: None,
            ip: None,
            user_agent: None,
            action: "setup.token_issued".to_owned(),
            target: None,
            summary: serde_json::json!({}),
            result: AuditResult::Ok,
        })
        .await
        .context("cannot write the setup audit entry")?;
    tracing::info!("Setup link (valid 30 minutes): {url}");
    Ok(())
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

    let key = Arc::new(key);
    #[cfg(feature = "e2e-test-hooks")]
    let (clock, test_clock) = {
        tracing::warn!("built with e2e-test-hooks: never deploy this binary");
        let c = Arc::new(crate::test_hooks::OffsetClock::load(&config.data_dir));
        (c.clone() as Arc<dyn Clock>, c)
    };
    #[cfg(not(feature = "e2e-test-hooks"))]
    let clock: Arc<dyn Clock> = Arc::new(aio_ops_core::SystemClock);
    let state = AppState::new(config, db, key, clock)?;
    #[cfg(feature = "e2e-test-hooks")]
    let state = state.with_test_clock(test_clock);
    let audit = state.audit.clone();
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

    announce_setup(&state).await?;
    crate::tasks::startup(&state)
        .await
        .context("a module's startup step failed")?;
    crate::tasks::spawn_all(&state);

    let listen = state.config.listen;
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("cannot listen on {listen}"))?;
    tracing::info!(
        "listening on {listen}, public URL {}",
        state.config.public_url
    );
    axum::serve(
        listener,
        app_router(state).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("server error")
}
