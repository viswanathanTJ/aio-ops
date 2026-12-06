//! `aio-ops server`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aio_ops_core::Config;

pub(crate) fn load_config(path: Option<&Path>) -> Result<Config, ExitCode> {
    let env: Vec<(String, String)> = std::env::vars().collect();
    let path = aio_ops_core::config_path(path, Path::new(aio_ops_core::DEFAULT_CONFIG_PATH));
    Config::load(path.as_deref(), &env).map_err(|e| {
        eprintln!("{e}");
        ExitCode::from(2)
    })
}

pub fn run_server(config: Option<PathBuf>) -> ExitCode {
    let cfg = match load_config(config.as_deref()) {
        Ok(c) => c,
        Err(code) => return code,
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|rt| rt.block_on(aio_ops_server::run(cfg)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("server: {e:#}");
            ExitCode::from(1)
        }
    }
}
