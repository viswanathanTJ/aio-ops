//! The pattern list from M1 spec section 11.2. Each rule replaces its match
//! with `[redacted:<kind>]`. Rules run in order, most specific first.

use regex::Regex;

pub(crate) struct Rule {
    pub(crate) re: Regex,
    pub(crate) replacement: &'static str,
}

const SPECS: &[(&str, &str)] = &[
    // Private-key blocks. An unterminated block (a truncated log event)
    // redacts to the end of the text: failing closed beats leaking the body.
    (
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
        "[redacted:private-key]",
    ),
    // `Authorization: Bearer|Basic <credentials>`, including JSON-quoted forms.
    (
        r#"(?i)authorization["']?\s*[:=]\s*["']?(?:bearer|basic)\s+[^\s"',;]+"#,
        "[redacted:authorization]",
    ),
    // A bearer token outside a header.
    (
        r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}",
        "[redacted:bearer]",
    ),
    // `scheme://user:pass@host`: only the userinfo is replaced.
    (
        r"([A-Za-z][A-Za-z0-9+.-]*://)[^\s/:@]*:[^\s/@]+@",
        "${1}[redacted:url-userinfo]@",
    ),
    // JWT (the signature part may be empty for unsecured tokens).
    (
        r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*",
        "[redacted:jwt]",
    ),
    // AWS access key ids.
    (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "[redacted:aws-key]"),
    // GitHub tokens.
    (
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})",
        "[redacted:github-token]",
    ),
    // Slack tokens.
    (r"\bxox[abpr]-[A-Za-z0-9-]{10,}", "[redacted:slack-token]"),
    // Stripe live keys.
    (r"\b[sr]k_live_[A-Za-z0-9]{10,}", "[redacted:stripe-key]"),
    // Telegram bot tokens.
    (
        r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b",
        "[redacted:telegram-token]",
    ),
    // `(password|passwd|secret|token|api_key) = value`, case-insensitive; the
    // key is kept, quoted JSON values are taken whole.
    (
        r#"(?i)(password|passwd|secret|token|api_key)(["']?\s*[=:]\s*)(?:"[^"]*"|'[^']*'|\S+)"#,
        "${1}${2}[redacted:kv]",
    ),
];

/// Compiles every rule, or `None` if any fails (the caller then fails closed).
pub(crate) fn compile() -> Option<Vec<Rule>> {
    SPECS
        .iter()
        .map(|(pattern, replacement)| Regex::new(pattern).ok().map(|re| Rule { re, replacement }))
        .collect()
}
