// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! The observe lane's middleware exemptions (contracts §d.5). None yet.

use axum::extract::Request;

use super::RateClass;

pub(crate) fn allowlist_exempt(_: &Request) -> bool {
    false
}

pub(crate) fn csrf_exempt(_: &Request) -> bool {
    false
}

pub(crate) fn rate_class(_: &Request) -> Option<RateClass> {
    None
}
