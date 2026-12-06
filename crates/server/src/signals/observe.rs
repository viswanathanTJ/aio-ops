// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! Security signals from M0 code (contracts §d.6). Empty until M1e.

use std::net::IpAddr;

use crate::AppState;

/// Called on every allowlist refusal (feeds M1e's in-memory counter).
pub(crate) fn on_access_blocked(_state: &AppState, _ip: IpAddr) {}

/// Called after every successful sign-in (feeds M1e's `auth.new_device`).
pub(crate) async fn on_signin(_state: &AppState, _user_id: &str, _ip: IpAddr, _user_agent: &str) {}
