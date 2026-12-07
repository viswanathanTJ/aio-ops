// Scaffold-owned and frozen (contracts §c.3). Other lanes: do not edit.
//! Shared agent context handed to every operation.

use std::path::PathBuf;

/// Directory roots and switches from the agent's configuration. `root_id`
/// values on the wire index the matching list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRoots {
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
    /// Whether root process apps may be deployed (M2).
    pub allow_root_apps: bool,
}

fn paths(list: &[&str]) -> Vec<PathBuf> {
    list.iter().map(PathBuf::from).collect()
}

impl Default for AgentRoots {
    fn default() -> Self {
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
            allow_root_apps: false,
        }
    }
}

impl From<&aio_ops_core::AgentConfig> for AgentRoots {
    /// The roots from the `[agent]` table. `allow_root_apps` is a top-level key,
    /// so the caller sets it from `Config::allow_root_apps`.
    fn from(c: &aio_ops_core::AgentConfig) -> Self {
        Self {
            log_roots: c.log_roots.clone(),
            env_import_roots: c.env_import_roots.clone(),
            backup_roots: c.backup_roots.clone(),
            local_repo_roots: c.local_repo_roots.clone(),
            backup_protected_containers: c.backup_protected_containers.clone(),
            allow_root_apps: false,
        }
    }
}

/// Everything an operation may need besides its own arguments.
#[derive(Debug)]
pub struct AgentCtx {
    pub roots: AgentRoots,
    pub observe: crate::observe::State,
    pub deploy: crate::deploy::State,
    pub vault: crate::vault::State,
    pub backup: crate::backup::State,
}

impl AgentCtx {
    /// Build the context and each lane's state from the roots.
    #[must_use]
    pub fn new(roots: AgentRoots) -> Self {
        Self {
            observe: crate::observe::State::new(&roots),
            deploy: crate::deploy::State::new(&roots),
            vault: crate::vault::State::new(&roots),
            backup: crate::backup::State::new(&roots),
            roots,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_contracts() {
        let r = AgentRoots::default();
        assert_eq!(r.log_roots, paths(&["/var/log"]));
        assert_eq!(r.env_import_roots, paths(&["/opt", "/srv"]));
        assert_eq!(r.backup_roots.len(), 8);
        assert_eq!(r.backup_roots[0], PathBuf::from("/srv"));
        assert_eq!(r.backup_roots[7], PathBuf::from("/var/lib/docker/volumes"));
        assert_eq!(r.local_repo_roots, paths(&["/var/backups/aio-ops"]));
        assert!(r.backup_protected_containers.is_empty());
        assert!(!r.allow_root_apps);
    }

    #[test]
    fn config_defaults_and_agent_defaults_agree() {
        assert_eq!(
            AgentRoots::from(&aio_ops_core::AgentConfig::default()),
            AgentRoots::default()
        );
    }

    #[test]
    fn roots_follow_the_agent_table() {
        let cfg = aio_ops_core::AgentConfig {
            log_roots: vec![PathBuf::from("/srv/logs")],
            backup_protected_containers: vec!["keep".to_owned()],
            ..Default::default()
        };
        let r = AgentRoots::from(&cfg);
        assert_eq!(r.log_roots, vec![PathBuf::from("/srv/logs")]);
        assert_eq!(r.backup_protected_containers, ["keep"]);
        assert_eq!(r.env_import_roots, paths(&["/opt", "/srv"]));
    }
}
