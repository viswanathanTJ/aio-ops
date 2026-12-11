// Owned by M1 (observe) (contracts §h). Other lanes: do not edit.

use super::BuiltinEventRule;
use crate::Severity;

pub const RULES: &[BuiltinEventRule] = &[
    BuiltinEventRule {
        builtin_key: "agent_down",
        name: "Agent down",
        event_kind: "agent.down",
        min_count: 1,
        window_s: 0,
        severity: Severity::Critical,
        digest_only: false,
    },
    BuiltinEventRule {
        builtin_key: "self_resource_guard",
        name: "Memory guard active",
        event_kind: "self.resource_guard",
        min_count: 1,
        window_s: 0,
        severity: Severity::Warning,
        digest_only: false,
    },
];

#[cfg(test)]
mod tests {
    use super::RULES;
    use crate::Severity;
    use crate::rules;

    #[test]
    fn observe_rules_are_valid() {
        rules::validate_rules(RULES).expect("observe rules are valid");
        assert_eq!(
            RULES
                .iter()
                .map(|r| (
                    r.builtin_key,
                    r.event_kind,
                    r.min_count,
                    r.window_s,
                    r.severity,
                    r.digest_only
                ))
                .collect::<Vec<_>>(),
            [
                ("agent_down", "agent.down", 1, 0, Severity::Critical, false),
                (
                    "self_resource_guard",
                    "self.resource_guard",
                    1,
                    0,
                    Severity::Warning,
                    false
                ),
            ]
        );
        for r in RULES {
            assert!(!r.name.is_empty(), "{} has a name", r.builtin_key);
        }
    }
}
