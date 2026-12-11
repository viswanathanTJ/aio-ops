//! Process hardening for anything that holds Vault keys in memory.

/// Marks the process non-dumpable (`prctl(PR_SET_DUMPABLE, 0)`): no core
/// dump and no `ptrace` attach by other processes of the same user, so the
/// unwrapped keys never land on disk through a crash.
///
/// # Errors
/// The OS error when the call is refused; the caller decides whether to go on.
pub fn disable_core_dumps() -> std::io::Result<()> {
    nix::sys::prctl::set_dumpable(false).map_err(std::io::Error::from)
}

#[cfg(test)]
mod tests {
    #[test]
    fn disable_core_dumps_turns_dumpable_off() {
        super::disable_core_dumps().unwrap();
        assert!(!nix::sys::prctl::get_dumpable().unwrap());
    }
}
