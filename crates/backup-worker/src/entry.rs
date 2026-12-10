//! Worker entry before any thread exists (ruling R-CPU (b), and R-SFTP's
//! process environment).
//!
//! The first entry always re-execs the current executable with the same
//! argv plus the hidden [`AFFINITY_SET_FLAG`]:
//! - when more than [`MAX_CPUS`] CPUs are allowed, the process is first
//!   pinned to the first 4 allowed ones, so every thread of the new image
//!   (rustic_core's included) inherits the mask;
//! - the exec carries `PATH` and `XDG_STATE_HOME` from the engine's
//!   `ssh_env`, which SFTP refuses to run without. The unit sets neither, so
//!   the re-exec runs even when the unit's `AllowedCPUs=` already bounds the
//!   CPUs (a deliberate widening of R-CPU (b), which re-execs only above 4).
//!
//! Stdin (the nonce pipe) is inherited unread. The flagged second entry
//! runs the job.

use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use nix::sched::{CpuSet, sched_getaffinity, sched_setaffinity};
use nix::unistd::Pid;
use tracing::warn;

/// Most CPUs a worker may run on.
pub const MAX_CPUS: usize = 4;

/// The hidden flag the re-exec adds, so it happens once.
pub const AFFINITY_SET_FLAG: &str = "--affinity-set";

/// What the entry does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryAction {
    /// Already re-executed: run the job.
    Run,
    /// Re-exec, after pinning to these CPUs when `Some`.
    ReExec { pin: Option<Vec<usize>> },
}

/// The pure decision: `allowed` is the sorted list of CPUs the process may
/// run on, `affinity_set` whether the hidden flag is present.
#[must_use]
pub fn decide(allowed: &[usize], affinity_set: bool) -> EntryAction {
    if affinity_set {
        return EntryAction::Run;
    }
    let pin = (allowed.len() > MAX_CPUS).then(|| allowed[..MAX_CPUS].to_vec());
    EntryAction::ReExec { pin }
}

fn allowed_cpus() -> nix::Result<Vec<usize>> {
    let set = sched_getaffinity(Pid::from_raw(0))?;
    Ok((0..CpuSet::count())
        .filter(|&c| set.is_set(c).unwrap_or(false))
        .collect())
}

/// Runs the entry step. Returns only when the job should run in this
/// process (`Ok`), or when the re-exec failed (`Err`, a fixed message; the
/// caller exits 2 rather than run unpinned). Must be called before any
/// other thread is started: affinity is per thread.
///
/// # Errors
/// When the affinity cannot be read or set, or `exec` fails.
pub fn entry(affinity_set: bool, cache_dir: &Path) -> Result<(), &'static str> {
    let allowed = allowed_cpus().map_err(|_| "cannot read the CPU affinity")?;
    let pin = match decide(&allowed, affinity_set) {
        EntryAction::Run => return Ok(()),
        EntryAction::ReExec { pin } => pin,
    };
    if let Some(cpus) = pin {
        let mut set = CpuSet::new();
        for c in cpus {
            set.set(c).map_err(|_| "cannot build the CPU set")?;
        }
        sched_setaffinity(Pid::from_raw(0), &set).map_err(|_| "cannot set the CPU affinity")?;
    }
    let exe = std::env::current_exe().map_err(|_| "cannot find the worker executable")?;
    let mut args: Vec<OsString> = std::env::args_os().collect();
    let arg0 = if args.is_empty() {
        exe.clone().into_os_string()
    } else {
        args.remove(0)
    };
    let mut cmd = Command::new(&exe);
    cmd.arg0(arg0).args(args).arg(AFFINITY_SET_FLAG);
    match aio_ops_backup_engine::ssh_env(cache_dir) {
        Ok(env) => {
            cmd.envs(env.vars);
        }
        // Local, S3 and WebDAV still work; SFTP refuses with its own error.
        Err(_) => warn!("backup worker: no ssh environment, SFTP destinations will fail"),
    }
    // `exec` returns only on failure; stdin, stdout and stderr are inherited.
    let _err = cmd.exec();
    Err("cannot re-exec the worker")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn more_than_four_cpus_pins_the_first_four_allowed() {
        let allowed = [1, 3, 4, 6, 7, 9];
        assert_eq!(
            decide(&allowed, false),
            EntryAction::ReExec {
                pin: Some(vec![1, 3, 4, 6])
            }
        );
    }

    #[test]
    fn four_or_fewer_cpus_re_exec_without_pinning() {
        for allowed in [&[0, 1, 2, 3][..], &[2][..], &[][..]] {
            assert_eq!(
                decide(allowed, false),
                EntryAction::ReExec { pin: None },
                "{allowed:?}"
            );
        }
    }

    #[test]
    fn already_set_runs_without_another_exec() {
        assert_eq!(decide(&[0, 1, 2, 3, 4, 5, 6, 7], true), EntryAction::Run);
        assert_eq!(decide(&[0], true), EntryAction::Run);
    }

    #[test]
    fn this_process_affinity_is_readable() {
        assert!(!allowed_cpus().unwrap().is_empty());
    }
}
