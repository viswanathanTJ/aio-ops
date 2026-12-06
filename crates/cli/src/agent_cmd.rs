//! `aio-ops agent` and the hidden `aio-ops agent-call`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aio_ops_agent::{AgentConfig, bind, client, serve};
use aio_ops_core::Config;
use aio_ops_proto::Op;
use nix::unistd::{Group, Uid, User};

fn load_config(path: Option<&Path>) -> Result<Config, ExitCode> {
    let env: Vec<(String, String)> = std::env::vars().collect();
    let path = aio_ops_core::config_path(path, Path::new(aio_ops_core::DEFAULT_CONFIG_PATH));
    Config::load(path.as_deref(), &env).map_err(|e| {
        eprintln!("{e}");
        ExitCode::from(2)
    })
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

/// Resolve the uid allowed to connect and the group that owns the socket.
fn resolve_identity(server_user: &str) -> (u32, Option<u32>) {
    let uid = match User::from_name(server_user) {
        Ok(Some(u)) => u.uid.as_raw(),
        _ => {
            let uid = Uid::current().as_raw();
            tracing::warn!(
                user = server_user,
                uid,
                "server user not found; allowing the current uid"
            );
            uid
        }
    };
    let gid = match Group::from_name(server_user) {
        Ok(Some(g)) => Some(g.gid.as_raw()),
        _ => None,
    };
    (uid, gid)
}

pub fn run_agent(config: Option<PathBuf>) -> ExitCode {
    let cfg = match load_config(config.as_deref()) {
        Ok(c) => c,
        Err(code) => return code,
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let (allowed_uid, socket_gid) = resolve_identity(&cfg.server_user);
    let agent_cfg = AgentConfig {
        socket: cfg.agent_socket,
        allowed_uid,
        socket_gid,
        agent: cfg.agent,
        allow_root_apps: cfg.allow_root_apps,
    };

    let result = runtime().and_then(|rt| {
        rt.block_on(async {
            let listener = bind(&agent_cfg)?;
            tracing::info!(socket = %agent_cfg.socket.display(), allowed_uid, "agent listening");
            serve(listener, agent_cfg, shutdown_signal()).await
        })
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agent: {e}");
            ExitCode::from(1)
        }
    }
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

fn parse_op(name: &str) -> Option<Op> {
    match name {
        "ping" => Some(Op::Ping),
        "version" => Some(Op::Version),
        "host-info" => Some(Op::HostInfo),
        _ => None,
    }
}

pub fn run_agent_call(op: &str, socket: Option<PathBuf>) -> ExitCode {
    let Some(op) = parse_op(op) else {
        eprintln!("unknown op {op:?}; expected ping, version or host-info");
        return ExitCode::from(2);
    };
    let socket = match socket {
        Some(s) => s,
        None => match load_config(None) {
            Ok(c) => c.agent_socket,
            Err(code) => return code,
        },
    };
    let result = runtime()
        .map_err(client::ClientError::Io)
        .and_then(|rt| rt.block_on(client::call(&socket, op)));
    match result {
        Ok(r) => {
            println!(
                "{}",
                serde_json::to_string(&r).expect("OpResult serializes")
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("agent-call: {e}");
            ExitCode::from(1)
        }
    }
}
