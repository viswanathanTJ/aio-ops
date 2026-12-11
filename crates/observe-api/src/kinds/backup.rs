// Owned by M4 (backup) (contracts §h). Other lanes: do not edit.

use super::EventKindDef;
use crate::Severity;

pub const KINDS: &[EventKindDef] = &[
    EventKindDef {
        kind: "backup.failed",
        default_severity: Severity::Critical,
        summary: "Backup failed on every destination",
    },
    EventKindDef {
        kind: "backup.partial",
        default_severity: Severity::Warning,
        summary: "Backup finished on some destinations but not all",
    },
    EventKindDef {
        kind: "backup.destination_auth_expired",
        default_severity: Severity::Warning,
        summary: "A backup destination needs you to sign in again",
    },
    EventKindDef {
        kind: "backup.no_destination",
        default_severity: Severity::Warning,
        summary: "A backup plan has no destination, so nothing is backed up",
    },
];

#[cfg(test)]
mod tests {
    use super::KINDS;
    use crate::Severity;
    use crate::kinds;

    /// The backup lane's kinds (spec §16.1) are registered with their severities.
    #[test]
    fn backup_kinds_registered() {
        let want = [
            ("backup.failed", Severity::Critical),
            ("backup.partial", Severity::Warning),
            ("backup.destination_auth_expired", Severity::Warning),
            ("backup.no_destination", Severity::Warning),
        ];
        assert_eq!(KINDS.len(), want.len());
        for (kind, sev) in want {
            assert!(kinds::is_registered(kind), "{kind}");
            let def = KINDS.iter().find(|k| k.kind == kind).unwrap();
            assert_eq!(def.default_severity, sev);
        }
    }
}
