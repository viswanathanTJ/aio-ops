// Owned by M0d access (contracts §h). Other lanes: do not edit.
//! The access lane's step-up network hook (contracts §l A6).

use axum::http::request::Parts;

use crate::ApiError;

/// Whether the request's network may perform a step-up action. `RequireSudo`,
/// `RequireSecrets` and `RequireSecretsIfVault` call it **first**, before
/// any other check, and return its error unchanged. The scaffold allows
/// every request; M0d-3 reads the gate's `IpStanding` request extension here.
/// Lanes never check networks themselves.
pub(crate) fn stepup_allowed(parts: &Parts) -> Result<(), ApiError> {
    #[cfg(test)]
    test_hook::record(parts.uri.path());
    #[cfg(not(test))]
    let _ = parts;
    Ok(())
}

/// Counts [`stepup_allowed`] calls per request path, for in-crate tests only.
/// `extract::tests::stepup_extractors_call_the_access_hook_first` relies on
/// it: keep the `record` call at the top of `stepup_allowed` when the body
/// becomes real.
#[cfg(test)]
pub(crate) mod test_hook {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};

    static CALLS: LazyLock<Mutex<HashMap<String, usize>>> = LazyLock::new(Mutex::default);

    pub(crate) fn record(path: &str) {
        *CALLS.lock().unwrap().entry(path.to_owned()).or_default() += 1;
    }

    pub(crate) fn calls(path: &str) -> usize {
        CALLS.lock().unwrap().get(path).copied().unwrap_or(0)
    }
}
