//! Engine errors. Every message is redacted when the error is built: URL
//! query strings (request signatures) and userinfo are stripped, and known
//! secret-bearing XML elements of S3 error bodies are blanked.

use rustic_core::RusticError;

/// Longest message kept (bytes); the rest is cut.
const MAX_MSG: usize = 2048;

/// An engine failure. Messages are already redacted.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EngineError {
    /// The destination refused our credentials (HTTP 401/403, OAuth
    /// `invalid_grant`, ssh public-key or host-key rejection), or the repo
    /// password is wrong.
    #[error("authentication failed: {0}")]
    Auth(String),
    /// The repository is locked by another live process.
    #[error("repository is locked")]
    Locked,
    /// The file or repository does not exist.
    #[error("not found")]
    NotFound,
    /// Any other I/O, network, or configuration failure.
    #[error("{0}")]
    Io(String),
    /// The repository data is not valid restic format.
    #[error("repository format error: {0}")]
    Format(String),
    /// The operation was cancelled.
    #[error("cancelled")]
    Cancelled,
}

impl EngineError {
    /// An `Io` error with a redacted message.
    pub(crate) fn io(msg: impl AsRef<str>) -> Self {
        Self::Io(redact(msg.as_ref()))
    }

    /// Maps an opendal error by kind, HTTP status and message.
    #[must_use]
    pub fn from_opendal(err: &opendal::Error) -> Self {
        // The whole source chain: ssh's own stderr (host key or public key
        // rejection) sits a few levels down.
        let mut raw = err.to_string();
        let mut cur = std::error::Error::source(err);
        while let Some(e) = cur {
            let text = e.to_string();
            if !raw.contains(&text) {
                raw.push_str(": ");
                raw.push_str(&text);
            }
            cur = e.source();
        }
        let msg = redact(&raw);
        let auth_text = [
            "invalid_grant",
            "Permission denied (publickey",
            "Host key verification failed",
            "REMOTE HOST IDENTIFICATION HAS CHANGED",
            "No ED25519 host key is known",
            "No RSA host key is known",
            "No ECDSA host key is known",
        ];
        match err.kind() {
            opendal::ErrorKind::PermissionDenied => Self::Auth(msg),
            opendal::ErrorKind::NotFound => Self::NotFound,
            _ if has_auth_status(&raw) || auth_text.iter().any(|t| raw.contains(t)) => {
                Self::Auth(msg)
            }
            _ => Self::Io(msg),
        }
    }

    /// Maps a rustic_core error. A backend failure carries our own
    /// (redacted) `EngineError` as its source and is returned as is.
    #[must_use]
    pub fn from_rustic(err: &RusticError) -> Self {
        let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
        while let Some(e) = cur {
            if let Some(ours) = e.downcast_ref::<Self>() {
                return ours.clone();
            }
            if let Some(od) = e.downcast_ref::<opendal::Error>() {
                return Self::from_opendal(od);
            }
            cur = e.source();
        }
        if err.is_incorrect_password() {
            return Self::Auth("the repository password was rejected".into());
        }
        Self::io(err.to_string())
    }
}

impl From<opendal::Error> for EngineError {
    fn from(err: opendal::Error) -> Self {
        Self::from_opendal(&err)
    }
}

/// opendal puts the HTTP response head into the error context as
/// `response: Parts { status: 401, ... }`; S3 and WebDAV map only 403 to
/// `PermissionDenied`.
fn has_auth_status(raw: &str) -> bool {
    raw.contains("status: 401") || raw.contains("status: 403")
}

/// Strips URL userinfo and query strings, blanks secret-bearing S3 XML
/// elements, and caps the length.
#[must_use]
pub fn redact(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut pos = 0;
    while let Some(i) = msg[pos..].find("://").map(|i| pos + i) {
        // A URL runs from its scheme to whitespace or `" < >` and backtick:
        // `( ) , '` are legal unescaped in userinfo, path and query.
        let start = msg[pos..i]
            .char_indices()
            .rev()
            .take_while(|(_, c)| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            .last()
            .map_or(i, |(j, _)| pos + j);
        let end = msg[i + 3..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '<' | '>' | '`'))
            .map_or(msg.len(), |j| i + 3 + j);
        out.push_str(&redact_plain(&msg[pos..start]));
        if start == i {
            // No scheme: not a URL; keep "://" and go on.
            out.push_str("://");
            pos = i + 3;
            continue;
        }
        out.push_str(&redact_url(&msg[start..end]));
        pos = end;
    }
    out.push_str(&redact_plain(&msg[pos..]));
    let mut out = blank_xml(&out);
    if out.len() > MAX_MSG {
        let mut cut = MAX_MSG;
        while !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str(" [truncated]");
    }
    out
}

/// `scheme://[userinfo@]host/path?query#frag` without userinfo, query and
/// fragment. Serialized URLs percent-encode `/ ? # @` inside userinfo, so
/// the last `@` before the first `/ ? #` ends it.
fn redact_url(u: &str) -> String {
    let rest = u.find("://").map_or(0, |i| i + 3);
    let mut t = u.to_string();
    let auth_end = t[rest..]
        .find(['/', '?', '#'])
        .map_or(t.len(), |i| rest + i);
    if let Some(at) = t[rest..auth_end].rfind('@') {
        t.replace_range(rest..=rest + at, "");
    }
    if let Some(q) = t.find(['?', '#']) {
        t.truncate(q);
    }
    t
}

/// Outside URLs: drop a `?query` from any token.
fn redact_plain(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    let mut token = String::new();
    for c in msg.chars() {
        if c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ',' | '<' | '>' | '(' | ')' | '{' | '}' | '`'
            )
        {
            out.push_str(strip_query(&token));
            token.clear();
            out.push(c);
        } else {
            token.push(c);
        }
    }
    out.push_str(strip_query(&token));
    out
}

fn strip_query(t: &str) -> &str {
    t.find('?').map_or(t, |q| &t[..q])
}

fn blank_xml(s: &str) -> String {
    const TAGS: [&str; 7] = [
        "AWSAccessKeyId",
        "SignatureProvided",
        "StringToSign",
        "StringToSignBytes",
        "CanonicalRequest",
        "CanonicalRequestBytes",
        "HostId",
    ];
    let mut s = s.to_string();
    for tag in TAGS {
        let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
        let mut from = 0;
        while let Some(i) = s[from..].find(&open) {
            let start = from + i + open.len();
            let Some(j) = s[start..].find(&close) else {
                s.truncate(start);
                s.push_str("[redacted]");
                break;
            };
            s.replace_range(start..start + j, "[redacted]");
            from = start + "[redacted]".len() + close.len();
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Random hex built at run time (fixtures are never literal secrets).
    fn rnd() -> String {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).unwrap();
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn strips_query_and_userinfo() {
        let (u, p, sig, tok) = (rnd(), rnd(), rnd(), rnd());
        let m = redact(&format!(
            "uri: https://{u}:{p}@s3.example.com/b/k?X-Amz-Signature={sig}&x=1, \
             next http://dav.example.com/a?token={tok} end /p?q=1"
        ));
        assert_eq!(
            m,
            "uri: https://s3.example.com/b/k next http://dav.example.com/a end /p"
        );
    }

    /// I3: `( ) , '` are not escaped by `url`, so they must not end a URL.
    #[test]
    fn url_delimiter_bypass_table() {
        let (a, b, sig) = (rnd(), rnd(), rnd());
        let cases = [
            (
                format!("x https://{a}:ab({b}@s3.example.com/p y"),
                "x https://s3.example.com/p y",
            ),
            (
                format!("uri: https://h.example.com/p?a=1,sig={sig} end"),
                "uri: https://h.example.com/p end",
            ),
            (
                format!("(https://{a}:x'{b}@h.example.com/p?q=({sig}))"),
                "(https://h.example.com/p",
            ),
            (
                format!("{{ uri: http://h.example.com/a#{sig}, next }}"),
                "{ uri: http://h.example.com/a next }",
            ),
        ];
        for (input, want) in &cases {
            let got = redact(input);
            assert_eq!(&got, want, "input {input}");
            for secret in [&a, &b, &sig] {
                assert!(!got.contains(secret.as_str()), "{got}");
            }
        }
    }

    #[test]
    fn keeps_plain_text_and_at_signs_outside_urls() {
        assert_eq!(redact("ssh user@host failed"), "ssh user@host failed");
        assert_eq!(redact("x://h/p@q"), "x://h/p@q");
    }

    #[test]
    fn blanks_s3_secret_elements() {
        let (ak, sts) = (rnd(), rnd());
        let m = redact(&format!(
            "<Error><AWSAccessKeyId>{ak}</AWSAccessKeyId>\
             <StringToSign>{sts}</StringToSign><Code>SignatureDoesNotMatch</Code></Error>"
        ));
        assert!(!m.contains(&ak) && !m.contains(&sts), "{m}");
        assert!(m.contains("SignatureDoesNotMatch"));
    }

    #[test]
    fn caps_length() {
        let m = redact(&"é".repeat(5000));
        assert!(m.len() <= MAX_MSG + 20);
    }

    #[test]
    fn opendal_kinds_map() {
        let e = opendal::Error::new(opendal::ErrorKind::PermissionDenied, "denied");
        assert!(matches!(
            EngineError::from_opendal(&e),
            EngineError::Auth(_)
        ));
        let e = opendal::Error::new(opendal::ErrorKind::NotFound, "gone");
        assert_eq!(EngineError::from_opendal(&e), EngineError::NotFound);
        let e = opendal::Error::new(opendal::ErrorKind::Unexpected, "x")
            .with_context("response", "Parts { status: 401, version: HTTP/1.1 }");
        assert!(matches!(
            EngineError::from_opendal(&e),
            EngineError::Auth(_)
        ));
        let e = opendal::Error::new(
            opendal::ErrorKind::Unexpected,
            "{\"error\":\"invalid_grant\"}",
        );
        assert!(matches!(
            EngineError::from_opendal(&e),
            EngineError::Auth(_)
        ));
        let sig = rnd();
        let e = opendal::Error::new(opendal::ErrorKind::Unexpected, "reset")
            .with_context("uri", format!("https://h/x?sig={sig}"));
        let EngineError::Io(m) = EngineError::from_opendal(&e) else {
            panic!("expected Io");
        };
        assert!(m.contains("https://h/x") && !m.contains(&sig), "{m}");
    }
}
