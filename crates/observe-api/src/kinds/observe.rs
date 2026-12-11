// Owned by M1 (observe) (contracts §h). Other lanes: do not edit.

use super::EventKindDef;
use crate::Severity;

pub const KINDS: &[EventKindDef] = &[
    EventKindDef {
        kind: "agent.down",
        default_severity: Severity::Critical,
        summary: "The agent stopped answering",
    },
    EventKindDef {
        kind: "self.resource_guard",
        default_severity: Severity::Warning,
        summary: "AIO Ops is using more memory than expected",
    },
    EventKindDef {
        kind: "metrics.series_limit",
        default_severity: Severity::Warning,
        summary: "Too many metric series; new series are not recorded",
    },
];

#[cfg(test)]
mod tests {
    use super::KINDS;
    use crate::Severity;
    use crate::kinds;

    #[test]
    fn observe_kinds_are_valid_and_registered() {
        kinds::validate(KINDS).expect("observe kinds are valid");
        assert_eq!(
            KINDS
                .iter()
                .map(|k| (k.kind, k.default_severity, k.summary))
                .collect::<Vec<_>>(),
            [
                (
                    "agent.down",
                    Severity::Critical,
                    "The agent stopped answering"
                ),
                (
                    "self.resource_guard",
                    Severity::Warning,
                    "AIO Ops is using more memory than expected"
                ),
                (
                    "metrics.series_limit",
                    Severity::Warning,
                    "Too many metric series; new series are not recorded"
                ),
            ]
        );
        for k in KINDS {
            assert!(kinds::is_registered(k.kind), "{}", k.kind);
        }
    }
}
