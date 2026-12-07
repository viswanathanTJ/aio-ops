// Frozen: owned by the orchestrator (contracts §h). Lanes: do not edit.
//! Hook points in M0 code (contracts §d.6). M0 handlers call these, and these
//! call the lane-owned callbacks, so a lane never edits an M0 handler.

pub(crate) mod access;
pub(crate) mod observe;
#[cfg(test)]
mod signin_tests;

use std::net::IpAddr;

use axum::http::request::Parts;

use crate::extract::ReqMeta;
use crate::{ApiError, AppState};

/// A request the IP allowlist refused. Synchronous: the observe callback only
/// bumps an in-memory counter.
pub(crate) fn access_blocked(state: &AppState, ip: IpAddr) {
    #[cfg(test)]
    test_hook::record_blocked(ip);
    observe::on_access_blocked(state, ip);
}

/// The step-up network check. `RequireSudo`, `RequireSecrets` and
/// `RequireSecretsIfVault` call it first and return its error unchanged; it
/// asks the access lane's hook.
pub(crate) fn stepup_allowed(parts: &Parts) -> Result<(), ApiError> {
    #[cfg(test)]
    test_hook::record_stepup(parts.uri.path());
    access::stepup_allowed(parts)
}

/// A successful sign-in, after its transaction committed. The callback runs on
/// its own task, so it adds no latency to the sign-in answer.
pub(crate) fn signed_in(state: &AppState, user_id: &str, meta: &ReqMeta) {
    let state = state.clone();
    let user_id = user_id.to_owned();
    let ip = meta.ip;
    let user_agent = meta.user_agent.clone().unwrap_or_default();
    tokio::spawn(async move {
        observe::on_signin(&state, &user_id, ip, &user_agent).await;
        #[cfg(test)]
        test_hook::record_signin(&user_id);
    });
}

/// Counts [`access_blocked`] calls per address, [`stepup_allowed`] calls per
/// request path and completed [`signed_in`] callbacks per user, for in-crate
/// tests only.
#[cfg(test)]
pub(crate) mod test_hook {
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::{LazyLock, Mutex};

    static BLOCKED: LazyLock<Mutex<HashMap<IpAddr, usize>>> = LazyLock::new(Mutex::default);
    static STEPUP: LazyLock<Mutex<HashMap<String, usize>>> = LazyLock::new(Mutex::default);
    static SIGNIN: LazyLock<Mutex<HashMap<String, usize>>> = LazyLock::new(Mutex::default);

    pub(crate) fn record_blocked(ip: IpAddr) {
        *BLOCKED.lock().unwrap().entry(ip).or_default() += 1;
    }

    pub(crate) fn blocked_count(ip: IpAddr) -> usize {
        BLOCKED.lock().unwrap().get(&ip).copied().unwrap_or(0)
    }

    pub(crate) fn record_stepup(path: &str) {
        *STEPUP.lock().unwrap().entry(path.to_owned()).or_default() += 1;
    }

    pub(crate) fn stepup_count(path: &str) -> usize {
        STEPUP.lock().unwrap().get(path).copied().unwrap_or(0)
    }

    pub(crate) fn record_signin(user_id: &str) {
        *SIGNIN
            .lock()
            .unwrap()
            .entry(user_id.to_owned())
            .or_default() += 1;
    }

    pub(crate) fn signin_count(user_id: &str) -> usize {
        SIGNIN.lock().unwrap().get(user_id).copied().unwrap_or(0)
    }
}
