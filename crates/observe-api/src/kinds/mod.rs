//! Registry of event kinds. Lane files list their own kinds; this module
//! aggregates and validates them. Owned by M1 (observe) after the scaffold.

use crate::Severity;

pub mod access;
pub mod backup;
pub mod deploy;
pub mod observe;
pub mod vault;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventKindDef {
    pub kind: &'static str,
    pub default_severity: Severity,
    pub summary: &'static str,
}

const LANES: [&[EventKindDef]; 5] = [
    observe::KINDS,
    deploy::KINDS,
    vault::KINDS,
    backup::KINDS,
    access::KINDS,
];

/// All registered kinds.
pub fn all() -> impl Iterator<Item = &'static EventKindDef> {
    LANES.into_iter().flatten()
}

pub fn is_registered(kind: &str) -> bool {
    all().any(|k| k.kind == kind)
}

/// `^[a-z0-9_]+(\.[a-z0-9_]+)+$`: two or more dot-separated non-empty segments.
pub fn is_well_formed(kind: &str) -> bool {
    let mut segments = 0;
    for seg in kind.split('.') {
        if seg.is_empty()
            || !seg
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
        {
            return false;
        }
        segments += 1;
    }
    segments >= 2
}

/// Checks the pattern and uniqueness; returns the first violation.
pub fn validate(defs: &[EventKindDef]) -> Result<(), String> {
    for (i, def) in defs.iter().enumerate() {
        if !is_well_formed(def.kind) {
            return Err(format!(
                "event kind {:?} does not match the kind pattern",
                def.kind
            ));
        }
        if defs[..i].iter().any(|d| d.kind == def.kind) {
            return Err(format!("event kind {:?} is registered twice", def.kind));
        }
    }
    Ok(())
}
