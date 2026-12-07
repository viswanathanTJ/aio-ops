//! Exact-value redaction with an Aho-Corasick automaton.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{OnceLock, RwLock};

use aho_corasick::{AhoCorasick, MatchKind};
use zeroize::Zeroizing;

use crate::ERROR_MARKER;

/// Values shorter than this many bytes are ignored: they would redact far too
/// much ordinary text.
pub const MIN_VALUE_LEN: usize = 8;

/// Replacement text for a known value.
pub const KNOWN_MARKER: &str = "[redacted]";

#[derive(Default)]
struct State {
    sources: BTreeMap<&'static str, Vec<Zeroizing<String>>>,
    automaton: Option<AhoCorasick>,
    failed: bool,
}

impl State {
    /// Installs the result of an automaton build; an error fails closed until
    /// a later build succeeds.
    fn install(&mut self, built: Result<AhoCorasick, ()>) {
        match built {
            Ok(ac) => {
                self.automaton = Some(ac);
                self.failed = false;
            }
            Err(()) => {
                self.automaton = None;
                self.failed = true;
            }
        }
    }
}

/// The exact secret values to mask, grouped by source (for example the alert
/// channels or the Vault). Values are kept only as `Zeroizing<String>`; the
/// automaton built from them holds their bytes in its transition tables, which
/// are freed but not zeroized on rebuild.
#[derive(Default)]
pub struct KnownValues {
    state: RwLock<State>,
}

impl KnownValues {
    /// An empty set (the process-wide instance is [`KnownValues::global`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// The process-wide set.
    pub fn global() -> &'static KnownValues {
        static GLOBAL: OnceLock<KnownValues> = OnceLock::new();
        GLOBAL.get_or_init(KnownValues::new)
    }

    /// Replaces every value of `source` (other sources are untouched) and
    /// rebuilds the automaton. Values under 8 bytes are dropped. If the build
    /// fails, redaction fails closed until a later call succeeds.
    pub fn replace_source(&self, source: &'static str, values: Vec<Zeroizing<String>>) {
        let kept: Vec<Zeroizing<String>> = values
            .into_iter()
            .filter(|v| v.len() >= MIN_VALUE_LEN)
            .collect();
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        if kept.is_empty() {
            state.sources.remove(source);
        } else {
            state.sources.insert(source, kept);
        }
        let mut all: Vec<&str> = state
            .sources
            .values()
            .flatten()
            .map(|v| v.as_str())
            .collect();
        all.sort_unstable();
        all.dedup();
        if all.is_empty() {
            state.automaton = None;
            state.failed = false;
            return;
        }
        let built = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&all)
            .map_err(|_| ());
        state.install(built);
    }

    /// Replaces every known value in `s` with `[redacted]`. Returns
    /// `[redacted:error]` if the set is in an error state.
    pub fn redact_known<'a>(&self, s: &'a str) -> Cow<'a, str> {
        // The state is only ever replaced whole, so a poisoned lock is safe to
        // recover from (a panicking writer cannot leave a half-built automaton).
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        if state.failed {
            return Cow::Borrowed(ERROR_MARKER);
        }
        let Some(ac) = &state.automaton else {
            return Cow::Borrowed(s);
        };
        let mut out = String::new();
        let mut last = 0;
        for m in ac.find_iter(s) {
            out.push_str(&s[last..m.start()]);
            out.push_str(KNOWN_MARKER);
            last = m.end();
        }
        if last == 0 && out.is_empty() {
            return Cow::Borrowed(s);
        }
        out.push_str(&s[last..]);
        Cow::Owned(out)
    }
}

impl fmt::Debug for KnownValues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self
            .state
            .read()
            .map(|s| s.sources.values().map(Vec::len).sum::<usize>())
            .unwrap_or_else(|e| e.into_inner().sources.values().map(Vec::len).sum());
        f.debug_struct("KnownValues").field("values", &n).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn z(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_owned())
    }

    #[test]
    fn build_error_fails_closed_then_recovers() {
        let kv = KnownValues::new();
        kv.replace_source("s", vec![z("abcdefghij")]);
        kv.state.write().unwrap().install(Err(()));
        assert_eq!(kv.redact_known("abcdefghij"), ERROR_MARKER);
        assert_eq!(kv.redact_known("plain text"), ERROR_MARKER);
        kv.replace_source("s", vec![z("abcdefghij")]);
        assert_eq!(kv.redact_known("x abcdefghij"), "x [redacted]");
    }

    #[test]
    fn poisoned_lock_is_recovered_not_stuck() {
        let kv = std::sync::Arc::new(KnownValues::new());
        kv.replace_source("s", vec![z("abcdefghij")]);
        let k2 = kv.clone();
        let _ = std::thread::spawn(move || {
            let _guard = k2.state.write().unwrap();
            panic!("poison the lock");
        })
        .join();
        assert!(kv.state.is_poisoned());
        assert_eq!(kv.redact_known("x abcdefghij"), "x [redacted]");
        kv.replace_source("t", vec![z("klmnopqrst")]);
        assert_eq!(
            kv.redact_known("abcdefghij klmnopqrst"),
            "[redacted] [redacted]"
        );
    }
}
