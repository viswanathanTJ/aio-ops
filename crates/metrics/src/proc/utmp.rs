//! `/run/utmp` login records.

use super::ProcRoot;

/// Size of one glibc `struct utmp` record on Linux.
const RECORD_BYTES: usize = 384;
/// `ut_type` of a logged-in user session.
const USER_PROCESS: i16 = 7;

/// Number of `USER_PROCESS` records.
pub fn count_users(root: &ProcRoot) -> u32 {
    std::fs::read(root.path("run/utmp"))
        .map(|b| count(&b))
        .unwrap_or(0)
}

pub fn count(bytes: &[u8]) -> u32 {
    bytes
        .as_chunks::<RECORD_BYTES>()
        .0
        .iter()
        .filter(|r| i16::from_le_bytes([r[0], r[1]]) == USER_PROCESS)
        .count() as u32
}
