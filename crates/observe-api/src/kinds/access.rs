// Owned by M0d access (contracts §h). Other lanes: do not edit.

use super::EventKindDef;
use crate::Severity;

pub const KINDS: &[EventKindDef] = &[
    EventKindDef {
        kind: "access.request_created",
        default_severity: Severity::Info,
        summary: "Network access requested",
    },
    EventKindDef {
        kind: "access.request_denied",
        default_severity: Severity::Warning,
        summary: "Network access request denied",
    },
    EventKindDef {
        kind: "access.layer_disabled",
        default_severity: Severity::Warning,
        summary: "IP access layer turned off",
    },
];
