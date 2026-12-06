//! Configuration: defaults, optional TOML file, then `AIO_OPS_*` environment overrides.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ipnet::IpNet;
use serde::Deserialize;
use url::{Host, Url};

const ENV_PREFIX: &str = "AIO_OPS_";

/// Runtime configuration for the AIO Ops server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub listen: SocketAddr,
    pub public_url: Url,
    pub data_dir: PathBuf,
    pub agent_socket: PathBuf,
    pub server_user: String,
    pub trusted_proxies: Vec<IpNet>,
    /// Whether the agent may deploy root process apps (M2). Also needs owner sudo.
    pub allow_root_apps: bool,
    /// The `[agent]` table: directory roots and protected containers.
    pub agent: AgentConfig,
    /// The `[vault]` table.
    pub vault: VaultConfig,
}

/// The `[agent]` table of `config.toml`: what root may read, import and back up.
/// Lists of paths are indexed by `root_id` on the agent wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentConfig {
    /// Roots for log file reads (M1).
    pub log_roots: Vec<PathBuf>,
    /// Roots an env file may be imported from (M3).
    pub env_import_roots: Vec<PathBuf>,
    /// Roots a backup source may live under (M4).
    pub backup_roots: Vec<PathBuf>,
    /// The only places a local backup destination may live (M4).
    pub local_repo_roots: Vec<PathBuf>,
    /// Containers the agent never execs into or restores into (M4).
    pub backup_protected_containers: Vec<String>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        let paths = |list: &[&str]| list.iter().map(PathBuf::from).collect();
        Self {
            log_roots: paths(&["/var/log"]),
            env_import_roots: paths(&["/opt", "/srv"]),
            backup_roots: paths(&[
                "/srv",
                "/opt",
                "/home",
                "/var/www",
                "/var/backups",
                "/etc/nginx",
                "/etc/letsencrypt",
                "/var/lib/docker/volumes",
            ]),
            local_repo_roots: paths(&["/var/backups/aio-ops"]),
            backup_protected_containers: Vec::new(),
        }
    }
}

/// The `[vault]` table of `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VaultConfig {
    /// File holding the 32-byte vault unlock key (M3a validates it).
    pub unlock_key_file: Option<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8484),
            public_url: Url::parse("http://localhost:8484").expect("valid default URL"),
            data_dir: PathBuf::from("/var/lib/aio-ops"),
            agent_socket: PathBuf::from("/run/aio-ops/agent.sock"),
            server_user: "aio-ops".to_owned(),
            trusted_proxies: Vec::new(),
            allow_root_apps: false,
            agent: AgentConfig::default(),
            vault: VaultConfig::default(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config file {}: {source}", path.display())]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid value for {key}: {message}")]
    Parse { key: String, message: String },
    #[error("invalid public_url (AIO_OPS_PUBLIC_URL): {0}")]
    PublicUrl(String),
}

/// File layout: same field names as [`Config`], all optional.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    listen: Option<SocketAddr>,
    public_url: Option<Url>,
    data_dir: Option<PathBuf>,
    agent_socket: Option<PathBuf>,
    server_user: Option<String>,
    trusted_proxies: Option<Vec<IpNet>>,
    allow_root_apps: Option<bool>,
    agent: Option<FileAgent>,
    vault: Option<FileVault>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAgent {
    log_roots: Option<Vec<PathBuf>>,
    env_import_roots: Option<Vec<PathBuf>>,
    backup_roots: Option<Vec<PathBuf>>,
    local_repo_roots: Option<Vec<PathBuf>>,
    backup_protected_containers: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileVault {
    unlock_key_file: Option<PathBuf>,
}

/// A comma-separated env value as a list: items trimmed, empty items dropped.
fn env_list(value: &str) -> impl Iterator<Item = &str> {
    value.split(',').map(str::trim).filter(|s| !s.is_empty())
}

fn parse_env<T>(key: &str, value: &str) -> Result<T, ConfigError>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    value
        .trim()
        .parse()
        .map_err(|e: T::Err| ConfigError::Parse {
            key: key.to_owned(),
            message: e.to_string(),
        })
}

/// The config file `install.sh` writes. Used when `--config` is not given.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/aio-ops/config.toml";

/// The config file to read: the explicit `--config` path, else `default` if it
/// exists, else none (built-in defaults). Without this, a bare `aio-ops setup-token`
/// on an installed server would ignore its `public_url` and print a localhost link.
pub fn config_path(explicit: Option<&Path>, default: &Path) -> Option<PathBuf> {
    match explicit {
        Some(p) => Some(p.to_owned()),
        None if default.is_file() => Some(default.to_owned()),
        None => None,
    }
}

impl Config {
    /// Load defaults, then the file at `path` (required to exist when given),
    /// then overrides from `env` (the full environment; non-`AIO_OPS_` keys are ignored).
    pub fn load(path: Option<&Path>, env: &[(String, String)]) -> Result<Config, ConfigError> {
        let mut cfg = Config::default();

        if let Some(path) = path {
            let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
                path: path.to_owned(),
                source,
            })?;
            let file: FileConfig = toml::from_str(&text).map_err(|e| ConfigError::Parse {
                key: format!("config file {}", path.display()),
                message: e.to_string(),
            })?;
            if let Some(v) = file.listen {
                cfg.listen = v;
            }
            if let Some(v) = file.public_url {
                cfg.public_url = v;
            }
            if let Some(v) = file.data_dir {
                cfg.data_dir = v;
            }
            if let Some(v) = file.agent_socket {
                cfg.agent_socket = v;
            }
            if let Some(v) = file.server_user {
                cfg.server_user = v;
            }
            if let Some(v) = file.trusted_proxies {
                cfg.trusted_proxies = v;
            }
            if let Some(v) = file.allow_root_apps {
                cfg.allow_root_apps = v;
            }
            if let Some(a) = file.agent {
                if let Some(v) = a.log_roots {
                    cfg.agent.log_roots = v;
                }
                if let Some(v) = a.env_import_roots {
                    cfg.agent.env_import_roots = v;
                }
                if let Some(v) = a.backup_roots {
                    cfg.agent.backup_roots = v;
                }
                if let Some(v) = a.local_repo_roots {
                    cfg.agent.local_repo_roots = v;
                }
                if let Some(v) = a.backup_protected_containers {
                    cfg.agent.backup_protected_containers = v;
                }
            }
            if let Some(v) = file.vault.and_then(|v| v.unlock_key_file) {
                cfg.vault.unlock_key_file = Some(v);
            }
        }

        for (key, value) in env {
            let Some(name) = key.strip_prefix(ENV_PREFIX) else {
                continue;
            };
            match name {
                "LISTEN" => cfg.listen = parse_env(key, value)?,
                "PUBLIC_URL" => cfg.public_url = parse_env(key, value)?,
                "DATA_DIR" => cfg.data_dir = PathBuf::from(value),
                "AGENT_SOCKET" => cfg.agent_socket = PathBuf::from(value),
                "SERVER_USER" => cfg.server_user = value.clone(),
                "TRUSTED_PROXIES" => {
                    cfg.trusted_proxies = value
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| parse_env(key, s))
                        .collect::<Result<_, _>>()?;
                }
                "ALLOW_ROOT_APPS" => cfg.allow_root_apps = parse_env(key, value)?,
                "AGENT_LOG_ROOTS" => {
                    cfg.agent.log_roots = env_list(value).map(PathBuf::from).collect()
                }
                "AGENT_ENV_IMPORT_ROOTS" => {
                    cfg.agent.env_import_roots = env_list(value).map(PathBuf::from).collect();
                }
                "AGENT_BACKUP_ROOTS" => {
                    cfg.agent.backup_roots = env_list(value).map(PathBuf::from).collect();
                }
                "AGENT_LOCAL_REPO_ROOTS" => {
                    cfg.agent.local_repo_roots = env_list(value).map(PathBuf::from).collect();
                }
                "AGENT_BACKUP_PROTECTED_CONTAINERS" => {
                    cfg.agent.backup_protected_containers =
                        env_list(value).map(str::to_owned).collect();
                }
                "VAULT_UNLOCK_KEY_FILE" => {
                    cfg.vault.unlock_key_file = Some(value.trim())
                        .filter(|v| !v.is_empty())
                        .map(PathBuf::from);
                }
                _ => {}
            }
        }

        validate_public_url(&cfg.public_url)?;
        Ok(cfg)
    }
}

/// The public URL must be `https://...` or plain `http` on `localhost`, and its
/// host must be a name: IP literals are rejected because a passkey's relying
/// party id has to be a domain.
pub fn validate_public_url(u: &Url) -> Result<(), ConfigError> {
    if matches!(u.host(), Some(Host::Ipv4(_) | Host::Ipv6(_))) {
        return Err(ConfigError::PublicUrl(format!(
            "{u} uses an IP address; use a host name (passkeys need a domain, localhost works for local use)"
        )));
    }
    match u.scheme() {
        "https" => Ok(()),
        "http" => match u.host() {
            Some(Host::Domain("localhost")) => Ok(()),
            _ => Err(ConfigError::PublicUrl(format!(
                "{u} must use https:// (plain http is only allowed for localhost)"
            ))),
        },
        other => Err(ConfigError::PublicUrl(format!(
            "{u} has unsupported scheme {other:?}; use https://"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_url_ok() {
        assert!(validate_public_url(&"https://ops.example.com".parse().unwrap()).is_ok());
    }
    #[test]
    fn localhost_http_ok() {
        assert!(validate_public_url(&"http://localhost:8484".parse().unwrap()).is_ok());
    }
    #[test]
    fn ip_literal_host_rejected() {
        for u in [
            "http://127.0.0.1:9",
            "http://[::1]:9",
            "https://203.0.113.7",
        ] {
            assert!(
                matches!(
                    validate_public_url(&u.parse().unwrap()),
                    Err(ConfigError::PublicUrl(_))
                ),
                "{u}"
            );
        }
    }
    #[test]
    fn plain_http_host_rejected() {
        for u in ["http://1.2.3.4:8484", "http://ops.example.com"] {
            assert!(
                matches!(
                    validate_public_url(&u.parse().unwrap()),
                    Err(ConfigError::PublicUrl(_))
                ),
                "{u}"
            );
        }
    }
    #[test]
    fn env_overrides_file_and_names_bad_key() {
        let err = Config::load(None, &[("AIO_OPS_LISTEN".into(), "nope".into())]).unwrap_err();
        assert!(err.to_string().contains("AIO_OPS_LISTEN"));
    }

    fn env(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect()
    }

    #[test]
    fn defaults_match_constraints() {
        let c = Config::load(None, &[]).unwrap();
        assert_eq!(c.listen, "127.0.0.1:8484".parse().unwrap());
        assert_eq!(c.public_url.as_str(), "http://localhost:8484/");
        assert_eq!(c.data_dir, PathBuf::from("/var/lib/aio-ops"));
        assert_eq!(c.agent_socket, PathBuf::from("/run/aio-ops/agent.sock"));
        assert_eq!(c.server_user, "aio-ops");
        assert!(c.trusted_proxies.is_empty());
    }

    #[test]
    fn config_path_prefers_explicit_then_existing_default() {
        let dir = std::env::temp_dir().join(format!("aio-ops-core-path-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let default = dir.join("config.toml");
        let explicit = dir.join("other.toml");
        let _ = std::fs::remove_file(&default);
        assert_eq!(config_path(None, &default), None);
        assert_eq!(
            config_path(Some(&explicit), &default),
            Some(explicit.clone())
        );
        std::fs::write(&default, "").unwrap();
        assert_eq!(config_path(None, &default), Some(default.clone()));
        assert_eq!(config_path(Some(&explicit), &default), Some(explicit));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_then_env_overrides() {
        let dir = std::env::temp_dir().join(format!("aio-ops-core-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.toml");
        std::fs::write(
            &p,
            "listen = \"0.0.0.0:9000\"\npublic_url = \"https://ops.example.com\"\nserver_user = \"filed\"\ntrusted_proxies = [\"10.0.0.0/8\"]\n",
        )
        .unwrap();
        let c = Config::load(
            Some(&p),
            &env(&[
                ("AIO_OPS_SERVER_USER", "envuser"),
                ("AIO_OPS_TRUSTED_PROXIES", "127.0.0.1/32, 192.168.0.0/16"),
                ("PATH", "/usr/bin"),
                ("AIO_OPS_UNKNOWN", "ignored"),
            ]),
        )
        .unwrap();
        assert_eq!(c.listen, "0.0.0.0:9000".parse().unwrap());
        assert_eq!(c.public_url.host_str(), Some("ops.example.com"));
        assert_eq!(c.server_user, "envuser");
        assert_eq!(c.trusted_proxies.len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_file_errors_when_path_given() {
        let err = Config::load(Some(Path::new("/nonexistent/aio-ops.toml")), &[]).unwrap_err();
        assert!(matches!(err, ConfigError::Read { .. }));
    }

    #[test]
    fn unknown_file_key_rejected() {
        let dir = std::env::temp_dir().join(format!("aio-ops-core-unk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.toml");
        std::fs::write(&p, "bogus = 1\n").unwrap();
        assert!(matches!(
            Config::load(Some(&p), &[]),
            Err(ConfigError::Parse { .. })
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bad_public_url_from_env_rejected() {
        let err =
            Config::load(None, &env(&[("AIO_OPS_PUBLIC_URL", "http://1.2.3.4:8484")])).unwrap_err();
        assert!(matches!(err, ConfigError::PublicUrl(_)));
    }

    #[test]
    fn bad_trusted_proxies_names_key() {
        let err =
            Config::load(None, &env(&[("AIO_OPS_TRUSTED_PROXIES", "10.0.0.0/8,zzz")])).unwrap_err();
        assert!(err.to_string().contains("AIO_OPS_TRUSTED_PROXIES"));
    }

    fn paths(list: &[&str]) -> Vec<PathBuf> {
        list.iter().map(PathBuf::from).collect()
    }

    fn write_tmp(tag: &str, text: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("aio-ops-core-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.toml");
        std::fs::write(&p, text).unwrap();
        (dir, p)
    }

    #[test]
    fn new_keys_default_to_the_contract_values() {
        let c = Config::load(None, &[]).unwrap();
        assert!(!c.allow_root_apps);
        assert_eq!(c.agent.log_roots, paths(&["/var/log"]));
        assert_eq!(c.agent.env_import_roots, paths(&["/opt", "/srv"]));
        assert_eq!(
            c.agent.backup_roots,
            paths(&[
                "/srv",
                "/opt",
                "/home",
                "/var/www",
                "/var/backups",
                "/etc/nginx",
                "/etc/letsencrypt",
                "/var/lib/docker/volumes",
            ])
        );
        assert_eq!(c.agent.local_repo_roots, paths(&["/var/backups/aio-ops"]));
        assert!(c.agent.backup_protected_containers.is_empty());
        assert_eq!(c.vault.unlock_key_file, None);
    }

    #[test]
    fn new_keys_parse_from_toml() {
        let (dir, p) = write_tmp(
            "newtoml",
            "allow_root_apps = true\n\
             [agent]\n\
             log_roots = [\"/srv/logs\"]\n\
             env_import_roots = [\"/srv/env\", \"/opt/env\"]\n\
             backup_roots = [\"/data\"]\n\
             local_repo_roots = [\"/mnt/backups\"]\n\
             backup_protected_containers = [\"db-backup\", \"keep\"]\n\
             [vault]\n\
             unlock_key_file = \"/etc/aio-ops/vault.key\"\n",
        );
        let c = Config::load(Some(&p), &[]).unwrap();
        assert!(c.allow_root_apps);
        assert_eq!(c.agent.log_roots, paths(&["/srv/logs"]));
        assert_eq!(c.agent.env_import_roots, paths(&["/srv/env", "/opt/env"]));
        assert_eq!(c.agent.backup_roots, paths(&["/data"]));
        assert_eq!(c.agent.local_repo_roots, paths(&["/mnt/backups"]));
        assert_eq!(c.agent.backup_protected_containers, ["db-backup", "keep"]);
        assert_eq!(
            c.vault.unlock_key_file,
            Some(PathBuf::from("/etc/aio-ops/vault.key"))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn partial_agent_table_keeps_the_other_defaults() {
        let (dir, p) = write_tmp("partial", "[agent]\nlog_roots = [\"/srv/logs\"]\n");
        let c = Config::load(Some(&p), &[]).unwrap();
        assert_eq!(c.agent.log_roots, paths(&["/srv/logs"]));
        assert_eq!(c.agent.env_import_roots, paths(&["/opt", "/srv"]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn new_keys_parse_from_env_and_override_the_file() {
        let (dir, p) = write_tmp("newenv", "[agent]\nlog_roots = [\"/from/file\"]\n");
        let c = Config::load(
            Some(&p),
            &env(&[
                ("AIO_OPS_ALLOW_ROOT_APPS", "true"),
                ("AIO_OPS_AGENT_LOG_ROOTS", "/a, /b ,/c"),
                ("AIO_OPS_AGENT_ENV_IMPORT_ROOTS", "/e1,/e2"),
                ("AIO_OPS_AGENT_BACKUP_ROOTS", "/x"),
                ("AIO_OPS_AGENT_LOCAL_REPO_ROOTS", "/r1,/r2"),
                ("AIO_OPS_AGENT_BACKUP_PROTECTED_CONTAINERS", "one, two"),
                ("AIO_OPS_VAULT_UNLOCK_KEY_FILE", "/etc/aio-ops/vault.key"),
            ]),
        )
        .unwrap();
        assert!(c.allow_root_apps);
        assert_eq!(c.agent.log_roots, paths(&["/a", "/b", "/c"]));
        assert_eq!(c.agent.env_import_roots, paths(&["/e1", "/e2"]));
        assert_eq!(c.agent.backup_roots, paths(&["/x"]));
        assert_eq!(c.agent.local_repo_roots, paths(&["/r1", "/r2"]));
        assert_eq!(c.agent.backup_protected_containers, ["one", "two"]);
        assert_eq!(
            c.vault.unlock_key_file,
            Some(PathBuf::from("/etc/aio-ops/vault.key"))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn empty_env_lists_clear_the_list_and_empty_key_file_clears_it() {
        let c = Config::load(
            None,
            &env(&[
                ("AIO_OPS_AGENT_LOG_ROOTS", ""),
                ("AIO_OPS_AGENT_BACKUP_PROTECTED_CONTAINERS", " , "),
                ("AIO_OPS_VAULT_UNLOCK_KEY_FILE", ""),
            ]),
        )
        .unwrap();
        assert!(c.agent.log_roots.is_empty());
        assert!(c.agent.backup_protected_containers.is_empty());
        assert_eq!(c.vault.unlock_key_file, None);
    }

    #[test]
    fn bad_allow_root_apps_names_key() {
        let err =
            Config::load(None, &env(&[("AIO_OPS_ALLOW_ROOT_APPS", "yes please")])).unwrap_err();
        assert!(err.to_string().contains("AIO_OPS_ALLOW_ROOT_APPS"));
    }

    #[test]
    fn retired_allow_root_process_apps_and_other_unknown_agent_keys_are_rejected() {
        for body in [
            "[agent]\nallow_root_process_apps = true\n",
            "[agent]\nbogus = 1\n",
            "[vault]\nbogus = 1\n",
            "[bogus]\nx = 1\n",
        ] {
            let (dir, p) = write_tmp("deny", body);
            assert!(
                matches!(Config::load(Some(&p), &[]), Err(ConfigError::Parse { .. })),
                "{body}"
            );
            std::fs::remove_dir_all(&dir).unwrap();
        }
    }

    const EXAMPLE: &str = include_str!("../../../deploy/config.example.toml");

    /// Strip the leading `# ` from commented `key = value` and `[table]` lines.
    fn uncomment(text: &str) -> String {
        text.lines()
            .map(|line| match line.strip_prefix("# ") {
                Some(rest) if rest.starts_with('[') || is_assignment(rest) => rest,
                _ => line,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn is_assignment(s: &str) -> bool {
        match s.split_once(" = ") {
            Some((key, _)) => {
                !key.is_empty() && key.chars().all(|c| c.is_ascii_lowercase() || c == '_')
            }
            None => false,
        }
    }

    #[test]
    fn example_names_every_contract_key() {
        for key in [
            "allow_root_apps",
            "[agent]",
            "log_roots",
            "env_import_roots",
            "backup_roots",
            "local_repo_roots",
            "backup_protected_containers",
            "[vault]",
            "unlock_key_file",
        ] {
            assert!(
                uncomment(EXAMPLE)
                    .lines()
                    .any(|l| l.starts_with(key) && (key.starts_with('[') || l.contains(" = "))),
                "config.example.toml lacks {key}"
            );
        }
    }

    #[test]
    fn example_parses_fully_uncommented_and_new_keys_equal_defaults() {
        let (dir, p) = write_tmp("example", &uncomment(EXAMPLE));
        let c = Config::load(Some(&p), &[]).unwrap();
        let d = Config::default();
        assert_eq!(c.allow_root_apps, d.allow_root_apps);
        assert_eq!(c.agent, d.agent);
        // `unlock_key_file` has no default value, so the example shows a sample path.
        assert_eq!(
            c.vault.unlock_key_file,
            Some(PathBuf::from("/etc/aio-ops/vault.key"))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn example_as_shipped_parses() {
        let (dir, p) = write_tmp("shipped", EXAMPLE);
        assert!(Config::load(Some(&p), &[]).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
