//! Registry of built-in event rules, declared by the emitting lane and seeded
//! by M1e. Owned by M1 (observe) after the scaffold.

use crate::Severity;
use crate::kinds::{self, EventKindDef};

pub mod access;
pub mod backup;
pub mod deploy;
pub mod observe;
pub mod vault;

/// A built-in alert rule on an event kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltinEventRule {
    /// Unique, `^[a-z0-9_]+$`.
    pub builtin_key: &'static str,
    /// English display name (UI may translate by `builtin_key`).
    pub name: &'static str,
    /// Must be registered in `kinds::all()`.
    pub event_kind: &'static str,
    /// 1 = every occurrence.
    pub min_count: u32,
    /// 0 = instant.
    pub window_s: u32,
    pub severity: Severity,
    /// true = routed to the daily digest only.
    pub digest_only: bool,
}

const LANES: [&[BuiltinEventRule]; 5] = [
    observe::RULES,
    deploy::RULES,
    vault::RULES,
    backup::RULES,
    access::RULES,
];

pub fn all_event_rules() -> impl Iterator<Item = &'static BuiltinEventRule> {
    LANES.into_iter().flatten()
}

fn key_well_formed(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// Checks keys and event kinds against a supplied kinds slice; returns the first violation.
pub fn validate_rules_against(
    rules: &[BuiltinEventRule],
    registered: &[EventKindDef],
) -> Result<(), String> {
    for (i, rule) in rules.iter().enumerate() {
        if !key_well_formed(rule.builtin_key) {
            return Err(format!(
                "builtin_key {:?} does not match ^[a-z0-9_]+$",
                rule.builtin_key
            ));
        }
        if rules[..i].iter().any(|r| r.builtin_key == rule.builtin_key) {
            return Err(format!(
                "builtin_key {:?} is declared twice",
                rule.builtin_key
            ));
        }
        if !registered.iter().any(|k| k.kind == rule.event_kind) {
            return Err(format!(
                "rule {:?} uses unregistered event kind {:?}",
                rule.builtin_key, rule.event_kind
            ));
        }
    }
    Ok(())
}

/// Same check against the real registry (`kinds::all()`).
pub fn validate_rules(rules: &[BuiltinEventRule]) -> Result<(), String> {
    let registered: Vec<EventKindDef> = kinds::all().cloned().collect();
    validate_rules_against(rules, &registered)
}
