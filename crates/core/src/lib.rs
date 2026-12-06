//! Shared building blocks for AIO Ops: configuration, client IP resolution and clock.

pub mod client_ip;
pub mod clock;
pub mod config;

pub use client_ip::client_ip;
pub use clock::{Clock, SystemClock};
pub use config::{
    AgentConfig, Config, ConfigError, DEFAULT_CONFIG_PATH, VaultConfig, config_path,
    validate_public_url,
};
