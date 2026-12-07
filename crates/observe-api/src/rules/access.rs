// Owned by M0d access (contracts §h). Other lanes: do not edit.

use super::BuiltinEventRule;
use crate::Severity;

pub const RULES: &[BuiltinEventRule] = &[BuiltinEventRule {
    builtin_key: "access_layer_disabled",
    name: "IP access layer turned off",
    event_kind: "access.layer_disabled",
    min_count: 1,
    window_s: 0,
    severity: Severity::Warning,
    digest_only: false,
}];
