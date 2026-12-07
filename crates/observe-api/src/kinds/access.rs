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

#[cfg(test)]
mod tests {
    use super::KINDS;
    use crate::Severity;
    use crate::kinds;

    /// The access lane's kinds (contracts §l A8) are registered.
    #[test]
    fn access_kinds_are_registered() {
        assert_eq!(
            KINDS
                .iter()
                .map(|k| (k.kind, k.default_severity))
                .collect::<Vec<_>>(),
            [
                ("access.request_created", Severity::Info),
                ("access.request_denied", Severity::Warning),
                ("access.layer_disabled", Severity::Warning),
            ]
        );
        for k in KINDS {
            assert!(k.kind.starts_with("access."), "{}", k.kind);
            assert!(kinds::is_registered(k.kind), "{}", k.kind);
        }
    }
}
