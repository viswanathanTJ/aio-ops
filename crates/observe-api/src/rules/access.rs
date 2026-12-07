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

#[cfg(test)]
mod tests {
    use super::RULES;
    use crate::Severity;
    use crate::rules;

    /// The access lane's one rule (contracts §l A8) is a built-in rule.
    #[test]
    fn access_layer_disabled_rule_is_registered() {
        assert_eq!(RULES.len(), 1);
        let rule = rules::all_event_rules()
            .find(|r| r.builtin_key == "access_layer_disabled")
            .expect("access_layer_disabled is a built-in rule");
        assert_eq!(rule.event_kind, "access.layer_disabled");
        assert_eq!(rule.severity, Severity::Warning);
        assert_eq!((rule.min_count, rule.window_s), (1, 0), "instant");
        assert!(!rule.digest_only);
    }
}
