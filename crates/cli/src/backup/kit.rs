// Owned by M4 backup (contracts §h). Other lanes: do not edit.
//! The backup recovery kit file (ruling R5): what `aio-ops backup recover`
//! reads and M4e's kit download writes. [`render`] and [`parse`] are the one
//! definition of the format.
//!
//! # Grammar (version 1)
//!
//! A UTF-8 text file of lines. Blank lines and lines whose first non-space
//! character is `#` are prose and ignored, wherever they are. Every other
//! line is `key: value` (one space after the colon is dropped; the value is
//! otherwise kept as written, without trailing whitespace):
//!
//! ```text
//! aio-ops-backup-kit: 1                       first key line, exactly once
//! instance: <name>                            exactly once
//! password: <base64url>                       exactly once, the repo password
//! destination: <label>|<provider>|<location>  once per destination, ≥ 1
//! ```
//!
//! - `<label>` is the destination's label with `%`, `|` and control
//!   characters percent-encoded (`%25`, `%7C`, …).
//! - `<provider>` is `local`, `s3`, `sftp` or `webdav`.
//! - `<location>` is the rest of the line, never encoded as a whole:
//!   - local: the repository's absolute path;
//!   - s3: `<endpoint>?bucket=<b>&region=<r>&prefix=<p>`;
//!   - sftp: `sftp://<user>@<host>:<port>?root=<dir>` (an IPv6 host in
//!     brackets);
//!   - webdav: `<endpoint>?root=<dir>&user=<user>`.
//!
//!   Query values are form-urlencoded. Endpoints carry no query of their
//!   own (the destination API refuses one), so the first `?` starts ours.
//!
//! No credential other than the repository password is ever in a kit.
//! Unknown keys, unknown query keys and repeated keys are errors. Errors name
//! a line number, never the line's content (it may be the password).

use std::fmt;
use std::path::PathBuf;

use aio_ops_proto::secret::SecretString;
use url::form_urlencoded;
use zeroize::Zeroizing;

/// The kit format version this build reads and writes.
pub const KIT_VERSION: u32 = 1;
const VERSION_KEY: &str = "aio-ops-backup-kit";
const DEFAULT_SFTP_PORT: u16 = 22;

/// A parsed kit. `Debug` never shows the password.
#[derive(Debug)]
pub struct Kit {
    pub instance: String,
    pub password: SecretString,
    pub destinations: Vec<KitDestination>,
}

/// One destination of the kit: where a repository lives, no credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KitDestination {
    pub label: String,
    pub location: Location,
}

/// Where a repository lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    Local {
        path: PathBuf,
    },
    S3 {
        endpoint: String,
        region: String,
        bucket: String,
        prefix: String,
    },
    Sftp {
        host: String,
        port: u16,
        user: String,
        root: String,
    },
    WebDav {
        endpoint: String,
        root: String,
        user: String,
    },
}

impl Location {
    /// The provider name as the kit writes it.
    #[must_use]
    pub fn provider(&self) -> &'static str {
        match self {
            Self::Local { .. } => "local",
            Self::S3 { .. } => "s3",
            Self::Sftp { .. } => "sftp",
            Self::WebDav { .. } => "webdav",
        }
    }
}

/// Why a kit could not be read. The message never holds kit content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KitError(String);

impl fmt::Display for KitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for KitError {}

fn at(line: usize, what: &str) -> KitError {
    KitError(format!("line {line}: {what}"))
}

// ------------------------------------------------------------------ write

/// The kit as text (`Zeroizing`: it holds the password). Refuses what
/// [`parse`] would refuse, so every rendered kit parses back.
///
/// # Errors
/// When the instance, the password, a label or a location field is not
/// representable (control characters, empty, a relative local path, an
/// endpoint with a query).
pub fn render(kit: &Kit) -> Result<Zeroizing<String>, KitError> {
    validate(kit)?;
    let out = render_text(kit);
    // The final word is `parse` itself: what it refuses, or reads back as a
    // different kit, is not written.
    let back =
        parse(&out).map_err(|_| KitError("cannot write the kit: it would not read back".into()))?;
    if back.instance != kit.instance
        || back.password.expose() != kit.password.expose()
        || back.destinations != kit.destinations
    {
        return Err(KitError(
            "cannot write the kit: it would read back differently".into(),
        ));
    }
    Ok(out)
}

fn render_text(kit: &Kit) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::new());
    out.push_str(&format!("{VERSION_KEY}: {KIT_VERSION}\n"));
    out.push_str(&format!("instance: {}\n", kit.instance));
    out.push_str("password: ");
    out.push_str(kit.password.expose());
    out.push('\n');
    for d in &kit.destinations {
        out.push_str(&format!(
            "destination: {}|{}|{}\n",
            encode_label(&d.label),
            d.location.provider(),
            render_location(&d.location)
        ));
    }
    out
}

fn plain(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

fn password_ok(p: &str) -> bool {
    !p.is_empty()
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
}

fn validate(kit: &Kit) -> Result<(), KitError> {
    let bad = |what: &str| Err(KitError(format!("cannot write the kit: {what}")));
    if kit.instance.trim().is_empty() || !plain(&kit.instance) {
        return bad("the instance name is empty or has control characters");
    }
    if !password_ok(kit.password.expose()) {
        return bad("the password is not base64url text");
    }
    if kit.destinations.is_empty() {
        return bad("there is no destination");
    }
    for (i, d) in kit.destinations.iter().enumerate() {
        let n = i + 1;
        if d.label.trim().is_empty() || d.label.trim() != d.label || !plain(&d.label) {
            return bad(&format!(
                "destination {n}: the label is empty, padded or has control characters"
            ));
        }
        let fields: Vec<&str> = match &d.location {
            Location::Local { path } => {
                let Some(p) = path.to_str().filter(|_| path.is_absolute()) else {
                    return bad(&format!(
                        "destination {n}: the local path is not absolute UTF-8"
                    ));
                };
                vec![p]
            }
            Location::S3 {
                endpoint,
                region,
                bucket,
                prefix,
            } => vec![endpoint, region, bucket, prefix],
            Location::Sftp {
                host, user, root, ..
            } => vec![host, user, root],
            Location::WebDav {
                endpoint,
                root,
                user,
            } => vec![endpoint, root, user],
        };
        if !fields.iter().all(|f| plain(f)) {
            return bad(&format!("destination {n}: a field has control characters"));
        }
        let endpoint_ok = match &d.location {
            Location::S3 { endpoint, .. } | Location::WebDav { endpoint, .. } => {
                (endpoint.starts_with("https://") || endpoint.starts_with("http://"))
                    && !endpoint.contains('?')
            }
            Location::Sftp { host, user, .. } => {
                !host.is_empty() && !user.is_empty() && !user.contains('@')
            }
            Location::Local { .. } => true,
        };
        if !endpoint_ok {
            return bad(&format!(
                "destination {n}: the endpoint or host is not valid"
            ));
        }
    }
    Ok(())
}

fn encode_label(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    for c in label.chars() {
        if c == '%' || c == '|' || c.is_control() {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn query(pairs: &[(&str, &str)]) -> String {
    let mut q = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        q.append_pair(k, v);
    }
    q.finish()
}

fn render_location(l: &Location) -> String {
    match l {
        Location::Local { path } => path.display().to_string(),
        Location::S3 {
            endpoint,
            region,
            bucket,
            prefix,
        } => format!(
            "{endpoint}?{}",
            query(&[("bucket", bucket), ("region", region), ("prefix", prefix)])
        ),
        Location::Sftp {
            host,
            port,
            user,
            root,
        } => {
            let host = if host.contains(':') {
                format!("[{host}]")
            } else {
                host.clone()
            };
            format!("sftp://{user}@{host}:{port}?{}", query(&[("root", root)]))
        }
        Location::WebDav {
            endpoint,
            root,
            user,
        } => format!("{endpoint}?{}", query(&[("root", root), ("user", user)])),
    }
}

// ------------------------------------------------------------------- read

/// Parses a kit.
///
/// # Errors
/// When the text is not a version-1 kit or a line is malformed; the
/// message names the line, never its content.
pub fn parse(text: &str) -> Result<Kit, KitError> {
    let mut version_seen = false;
    let mut instance: Option<String> = None;
    let mut password: Option<SecretString> = None;
    let mut destinations = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim_end();
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once(':') else {
            return Err(at(n, "expected `key: value`"));
        };
        let value = value.strip_prefix(' ').unwrap_or(value);
        if !version_seen {
            if key != VERSION_KEY {
                return Err(KitError(format!(
                    "not an AIO Ops backup kit (line {n} should be `{VERSION_KEY}: {KIT_VERSION}`)"
                )));
            }
            if value.trim() != KIT_VERSION.to_string() {
                return Err(at(
                    n,
                    &format!(
                        "unsupported kit version (this aio-ops reads version {KIT_VERSION}; \
                         use the aio-ops release that wrote the kit)"
                    ),
                ));
            }
            version_seen = true;
            continue;
        }
        match key {
            VERSION_KEY => return Err(at(n, "the kit version is repeated")),
            "instance" => {
                if instance.is_some() {
                    return Err(at(n, "`instance` is repeated"));
                }
                if value.is_empty() || value.chars().any(char::is_control) {
                    return Err(at(n, "the instance name is not valid"));
                }
                instance = Some(value.to_owned());
            }
            "password" => {
                if password.is_some() {
                    return Err(at(n, "`password` is repeated"));
                }
                if !password_ok(value) {
                    return Err(at(n, "the password is not base64url text"));
                }
                password = Some(SecretString::from(value));
            }
            "destination" => destinations.push(parse_destination(n, value)?),
            _ => return Err(at(n, "unknown key")),
        }
    }
    if !version_seen {
        return Err(KitError(format!(
            "not an AIO Ops backup kit (no `{VERSION_KEY}: {KIT_VERSION}` line)"
        )));
    }
    let instance = instance.ok_or_else(|| KitError("the kit has no `instance` line".into()))?;
    let password = password.ok_or_else(|| KitError("the kit has no `password` line".into()))?;
    if destinations.is_empty() {
        return Err(KitError("the kit lists no destination".into()));
    }
    Ok(Kit {
        instance,
        password,
        destinations,
    })
}

fn decode_label(n: usize, s: &str) -> Result<String, KitError> {
    let bad = || at(n, "the destination label is not validly encoded");
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3).ok_or_else(bad)?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| bad())?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let label = String::from_utf8(out).map_err(|_| bad())?;
    if !plain(&label) {
        return Err(at(n, "the destination label has control characters"));
    }
    if label.trim().is_empty() {
        return Err(at(n, "the destination label is empty"));
    }
    Ok(label)
}

/// The query pairs of `q`, each key at most once and only from `allowed`.
fn pairs(n: usize, q: &str, allowed: &[&str]) -> Result<Vec<(String, String)>, KitError> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (k, v) in form_urlencoded::parse(q.as_bytes()) {
        if !allowed.contains(&k.as_ref()) {
            return Err(at(n, "the destination location has an unknown field"));
        }
        if out.iter().any(|(seen, _)| *seen == k) {
            return Err(at(n, "the destination location repeats a field"));
        }
        if v.chars().any(char::is_control) {
            return Err(at(n, "the destination location has control characters"));
        }
        out.push((k.into_owned(), v.into_owned()));
    }
    Ok(out)
}

fn field(pairs: &[(String, String)], key: &str) -> Option<String> {
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
}

fn required(n: usize, pairs: &[(String, String)], key: &str) -> Result<String, KitError> {
    field(pairs, key)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| at(n, &format!("the destination location needs `{key}`")))
}

fn split_endpoint(n: usize, loc: &str) -> Result<(String, String), KitError> {
    let (endpoint, q) = loc.split_once('?').unwrap_or((loc, ""));
    if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
        return Err(at(n, "the destination endpoint must be an http(s) URL"));
    }
    Ok((endpoint.to_owned(), q.to_owned()))
}

fn parse_destination(n: usize, value: &str) -> Result<KitDestination, KitError> {
    let mut parts = value.splitn(3, '|');
    let (Some(label), Some(provider), Some(loc)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(at(
            n,
            "expected `destination: <label>|<provider>|<location>`",
        ));
    };
    let label = decode_label(n, label)?;
    if loc.is_empty() || loc.chars().any(char::is_control) {
        return Err(at(n, "the destination location is not valid"));
    }
    let location = match provider {
        "local" => {
            let path = PathBuf::from(loc);
            if !path.is_absolute() {
                return Err(at(n, "a local destination needs an absolute path"));
            }
            Location::Local { path }
        }
        "s3" => {
            let (endpoint, q) = split_endpoint(n, loc)?;
            let p = pairs(n, &q, &["bucket", "region", "prefix"])?;
            Location::S3 {
                endpoint,
                bucket: required(n, &p, "bucket")?,
                region: required(n, &p, "region")?,
                prefix: field(&p, "prefix").unwrap_or_default(),
            }
        }
        "sftp" => parse_sftp(n, loc)?,
        "webdav" => {
            let (endpoint, q) = split_endpoint(n, loc)?;
            let p = pairs(n, &q, &["root", "user"])?;
            Location::WebDav {
                endpoint,
                root: field(&p, "root").unwrap_or_default(),
                user: field(&p, "user").unwrap_or_default(),
            }
        }
        "gdrive" | "dropbox" | "onedrive" => {
            return Err(at(
                n,
                "this destination's provider is not supported by this aio-ops release",
            ));
        }
        _ => return Err(at(n, "unknown destination provider")),
    };
    Ok(KitDestination { label, location })
}

fn parse_sftp(n: usize, loc: &str) -> Result<Location, KitError> {
    let bad = || at(n, "expected `sftp://<user>@<host>:<port>?root=<dir>`");
    let rest = loc.strip_prefix("sftp://").ok_or_else(bad)?;
    let (authority, q) = rest.split_once('?').unwrap_or((rest, ""));
    let (user, hostport) = authority.rsplit_once('@').ok_or_else(bad)?;
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (host, after) = v6.split_once(']').ok_or_else(bad)?;
        match after {
            "" => (host, None),
            p => (host, Some(p.strip_prefix(':').ok_or_else(bad)?)),
        }
    } else {
        match hostport.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    let port = match port {
        Some(p) => p.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(bad)?,
        None => DEFAULT_SFTP_PORT,
    };
    if user.is_empty() || host.is_empty() {
        return Err(bad());
    }
    let p = pairs(n, q, &["root"])?;
    Ok(Location::Sftp {
        host: host.to_owned(),
        port,
        user: user.to_owned(),
        root: field(&p, "root").unwrap_or_default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sftp_ipv6_and_default_port() {
        let l = parse_sftp(1, "sftp://backup@[2001:db8::1]:2200?root=%2Fsrv").unwrap();
        assert_eq!(
            l,
            Location::Sftp {
                host: "2001:db8::1".into(),
                port: 2200,
                user: "backup".into(),
                root: "/srv".into()
            }
        );
        assert_eq!(
            render_location(&l),
            "sftp://backup@[2001:db8::1]:2200?root=%2Fsrv"
        );
        let l = parse_sftp(1, "sftp://backup@sftp.example.com").unwrap();
        assert!(matches!(l, Location::Sftp { port: 22, .. }));
        assert!(parse_sftp(1, "sftp://sftp.example.com:22").is_err());
        assert!(parse_sftp(1, "sftp://u@h:0").is_err());
    }

    #[test]
    fn missing_lines_and_bad_fields() {
        assert!(parse("").is_err());
        assert!(parse("instance: x\n").is_err());
        let head = "aio-ops-backup-kit: 1\ninstance: ops.example.com\n";
        assert!(parse(head).is_err(), "no password");
        let pw = format!("password: {}\n", "a".repeat(8));
        assert!(parse(&format!("{head}{pw}")).is_err(), "no destination");
        let s3 = "destination: b|s3|https://s3.example.com?bucket=x\n";
        assert!(parse(&format!("{head}{pw}{s3}")).is_err(), "no region");
        let s3 = "destination: b|s3|https://s3.example.com?bucket=x&region=r&secret=y\n";
        assert!(parse(&format!("{head}{pw}{s3}")).is_err(), "unknown field");
        let rel = "destination: l|local|relative/path\n";
        assert!(parse(&format!("{head}{pw}{rel}")).is_err());
        let bad_pw = format!("password: {}!\n", "a".repeat(8));
        let ok_dest = "destination: l|local|/var/backups/aio-ops/aio-ops\n";
        assert!(parse(&format!("{head}{bad_pw}{ok_dest}")).is_err());
        assert!(parse(&format!("{head}{pw}{ok_dest}")).is_ok());
    }

    fn kit_with(instance: &str, location: Location) -> Kit {
        Kit {
            instance: instance.into(),
            password: SecretString::from("a".repeat(16)),
            destinations: vec![KitDestination {
                label: "Offsite".into(),
                location,
            }],
        }
    }

    /// M14: what `parse` refuses, or reads back differently, `render`
    /// refuses: every rendered kit parses back to the same kit.
    #[test]
    fn render_refuses_what_parse_refuses() {
        let s3 = |bucket: &str, region: &str| Location::S3 {
            endpoint: "https://s3.example.com".into(),
            region: region.into(),
            bucket: bucket.into(),
            prefix: String::new(),
        };
        let sftp = |port: u16| Location::Sftp {
            host: "sftp.example.com".into(),
            port,
            user: "u1".into(),
            root: String::new(),
        };
        for (what, kit) in [
            (
                "empty bucket",
                kit_with("ops.example.com", s3("", "us-east-1")),
            ),
            ("empty region", kit_with("ops.example.com", s3("b", ""))),
            ("port 0", kit_with("ops.example.com", sftp(0))),
            (
                "padded instance",
                kit_with(" ops.example.com ", s3("b", "r")),
            ),
        ] {
            assert!(render(&kit).is_err(), "{what} rendered");
        }
        let ok = kit_with("ops.example.com", s3("b", "r"));
        let text = render(&ok).unwrap();
        let back = parse(&text).unwrap();
        assert_eq!(back.instance, ok.instance);
        assert_eq!(back.destinations, ok.destinations);
        assert!(render(&kit_with("ops.example.com", sftp(22))).is_ok());
    }
}
