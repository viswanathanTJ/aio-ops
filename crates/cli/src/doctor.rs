//! The doctor check registry: core checks plus each lane's.

use std::path::PathBuf;

use aio_ops_core::Config;

/// What a check may look at.
#[derive(Debug)]
pub struct DoctorCtx {
    pub config: Config,
    pub config_path: Option<PathBuf>,
}

/// The outcome of one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckResult {
    Pass(String),
    Warn(String),
    Fail(String),
}

/// One doctor check: a stable id and the function that runs it.
#[derive(Debug, Clone, Copy)]
pub struct Check {
    pub id: &'static str,
    pub run: fn(&DoctorCtx) -> CheckResult,
}

/// Checks of the core product. Empty: the scaffold adds no check.
#[must_use]
pub fn core_checks() -> Vec<Check> {
    Vec::new()
}

/// Core checks followed by M1, M2, M3 and M4's.
#[must_use]
pub fn all_checks() -> Vec<Check> {
    let mut all = core_checks();
    all.extend(crate::observe::doctor_checks());
    all.extend(crate::deploy::doctor_checks());
    all.extend(crate::vault::doctor_checks());
    all.extend(crate::backup::doctor_checks());
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_holds_every_core_check() {
        let all: Vec<_> = all_checks().iter().map(|c| c.id).collect();
        for core in core_checks() {
            assert!(all.contains(&core.id), "{} is registered", core.id);
        }
    }

    #[test]
    fn registry_collects_core_then_each_lane() {
        assert_eq!(
            all_checks().len(),
            core_checks().len()
                + crate::observe::doctor_checks().len()
                + crate::deploy::doctor_checks().len()
                + crate::vault::doctor_checks().len()
                + crate::backup::doctor_checks().len()
        );
    }

    #[test]
    fn check_ids_are_unique() {
        let all = all_checks();
        let mut ids: Vec<_> = all.iter().map(|c| c.id).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), all.len());
    }
}
