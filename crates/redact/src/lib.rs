// Owned by M1 observe (contracts §h) after the scaffold. Other lanes: do not edit.
//! Secret redaction: pattern rules from M1 spec section 11.2 plus exact known
//! values. Both fail closed: on an internal error the text is replaced by
//! `[redacted:error]`, never passed through.

mod known;
mod patterns;

use std::borrow::Cow;
use std::sync::LazyLock;

pub use known::{KNOWN_MARKER, KnownValues, MIN_VALUE_LEN};
pub use zeroize::Zeroizing;

/// What every redaction entry point returns when it cannot do its job.
pub const ERROR_MARKER: &str = "[redacted:error]";

static RULES: LazyLock<Option<Vec<patterns::Rule>>> = LazyLock::new(patterns::compile);

/// Masks known secret formats (private keys, `Authorization` headers, bearer
/// tokens, URL userinfo, JWTs, AWS/GitHub/Slack/Stripe/Telegram tokens and
/// `password|passwd|secret|token|api_key = value` pairs) with
/// `[redacted:<kind>]`. Returns the input borrowed when nothing matched.
pub fn redact(s: &str) -> Cow<'_, str> {
    apply(RULES.as_deref(), s)
}

/// `rules` is `None` when the pattern set failed to compile: fail closed.
fn apply<'a>(rules: Option<&[patterns::Rule]>, s: &'a str) -> Cow<'a, str> {
    let Some(rules) = rules else {
        return Cow::Borrowed(ERROR_MARKER);
    };
    let mut cur = Cow::Borrowed(s);
    for rule in rules {
        let next = match rule.re.replace_all(&cur, rule.replacement) {
            Cow::Owned(n) => Some(n),
            Cow::Borrowed(_) => None,
        };
        if let Some(n) = next {
            cur = Cow::Owned(n);
        }
    }
    cur
}

/// Known values first (the global set), then the patterns.
pub fn redact_all(s: &str) -> String {
    let known = KnownValues::global().redact_known(s);
    if known == ERROR_MARKER {
        return ERROR_MARKER.to_owned();
    }
    redact(&known).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_rules_fail_closed() {
        assert_eq!(apply(None, "harmless"), ERROR_MARKER);
        assert!(matches!(apply(None, "x"), Cow::Borrowed(ERROR_MARKER)));
    }

    #[test]
    fn compiled_rules_are_present() {
        assert!(RULES.is_some());
    }
}
