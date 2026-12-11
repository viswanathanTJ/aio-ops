// Owned by M3 (vault) (contracts §h). Other lanes: do not edit.

use super::EventKindDef;
use crate::Severity;

pub const KINDS: &[EventKindDef] = &[
    EventKindDef {
        kind: "vault.sealed",
        default_severity: Severity::Critical,
        summary: "The Vault is sealed",
    },
    EventKindDef {
        kind: "secret.revealed",
        default_severity: Severity::Info,
        summary: "A secret was revealed",
    },
    EventKindDef {
        kind: "secret.exposure_changed",
        default_severity: Severity::Warning,
        summary: "A secret was turned into a plain key",
    },
];

#[cfg(test)]
mod tests {
    use super::KINDS;
    use crate::Severity;
    use crate::kinds;

    /// The vault lane's kinds (spec §15) are valid and registered.
    #[test]
    fn vault_kinds_are_registered() {
        kinds::validate(KINDS).unwrap();
        assert_eq!(
            KINDS
                .iter()
                .map(|k| (k.kind, k.default_severity))
                .collect::<Vec<_>>(),
            [
                ("vault.sealed", Severity::Critical),
                ("secret.revealed", Severity::Info),
                ("secret.exposure_changed", Severity::Warning),
            ]
        );
        for k in KINDS {
            assert!(kinds::is_registered(k.kind), "{}", k.kind);
        }
    }
}
