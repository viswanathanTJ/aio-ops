//! Destination settings for one backup repository, and their validation.

use std::{fmt, path::PathBuf};

use aio_ops_proto::secret::SecretString;
use url::Url;

use crate::error::EngineError;

/// Where a repository lives. `Debug` never shows a secret: every secret is
/// an `aio_ops_proto::secret::SecretString` (redacted), and endpoints are
/// shown without userinfo or query.
#[derive(Clone, PartialEq, Eq)]
pub enum DestinationConfig {
    /// A local directory (created 0700 when missing).
    Local { path: PathBuf },
    /// An S3-compatible bucket; the repo lives under `prefix`.
    S3 {
        endpoint: Url,
        region: String,
        bucket: String,
        prefix: String,
        access_key: SecretString,
        secret_key: SecretString,
    },
    /// SFTP through the system `ssh` (ruling R-SFTP): key-file auth only,
    /// and the server is trusted only through `host_key`, the full host
    /// public key line `<keytype> <base64>` (as `ssh-keyscan` prints after
    /// the host name).
    Sftp {
        host: String,
        port: u16,
        user: String,
        root: String,
        private_key: SecretString,
        host_key: String,
    },
    /// WebDAV with HTTP Basic auth.
    WebDav {
        endpoint: Url,
        root: String,
        user: String,
        password: SecretString,
    },
}

impl fmt::Debug for DestinationConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local { path } => f.debug_struct("Local").field("path", path).finish(),
            Self::S3 {
                endpoint,
                region,
                bucket,
                prefix,
                access_key,
                secret_key,
            } => f
                .debug_struct("S3")
                .field("endpoint", &display_url(endpoint))
                .field("region", region)
                .field("bucket", bucket)
                .field("prefix", prefix)
                .field("access_key", access_key)
                .field("secret_key", secret_key)
                .finish(),
            Self::Sftp {
                host,
                port,
                user,
                root,
                private_key,
                host_key,
            } => f
                .debug_struct("Sftp")
                .field("host", host)
                .field("port", port)
                .field("user", user)
                .field("root", root)
                .field("private_key", private_key)
                .field("host_key", host_key)
                .finish(),
            Self::WebDav {
                endpoint,
                root,
                user,
                password,
            } => f
                .debug_struct("WebDav")
                .field("endpoint", &display_url(endpoint))
                .field("root", root)
                .field("user", user)
                .field("password", password)
                .finish(),
        }
    }
}

/// `scheme://host[:port]/path`: no userinfo, query or fragment (built from
/// the parsed URL, not by text redaction).
pub(crate) fn display_url(url: &Url) -> String {
    let mut u = url.clone();
    let _ = u.set_username("");
    let _ = u.set_password(None);
    u.set_query(None);
    u.set_fragment(None);
    u.to_string()
}

/// Host key algorithms ssh accepts in a known_hosts line.
const HOST_KEY_TYPES: [&str; 8] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-dss",
];

fn invalid(what: &str) -> EngineError {
    EngineError::Io(format!("invalid destination: {what}"))
}

/// An http(s) endpoint without userinfo, query or fragment (they would end
/// up in logs and error messages).
pub(crate) fn check_endpoint(url: &Url) -> Result<(), EngineError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(invalid("the endpoint must be an http or https URL"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("the endpoint must not contain credentials"));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid("the endpoint must not contain a query or fragment"));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(invalid("the endpoint has no host"));
    }
    Ok(())
}

/// Plain single-line text for paths, buckets and regions.
pub(crate) fn check_text(what: &str, s: &str) -> Result<(), EngineError> {
    if s.chars().any(char::is_control) {
        return Err(invalid(&format!("{what} contains control characters")));
    }
    Ok(())
}

/// A host name, IPv4 or IPv6 address (no brackets, wildcards or spaces).
pub(crate) fn check_host(host: &str) -> Result<(), EngineError> {
    let ok = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['-', '.'])
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'));
    if ok {
        Ok(())
    } else {
        Err(invalid(
            "the SFTP host must be a host name or an IP address",
        ))
    }
}

/// A POSIX-style login name.
pub(crate) fn check_user(user: &str) -> Result<(), EngineError> {
    let ok = !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if ok {
        Ok(())
    } else {
        Err(invalid("the SFTP user name has unsupported characters"))
    }
}

/// Parses `<keytype> <base64> [comment]` into `<keytype> <base64>`.
pub(crate) fn parse_host_key(line: &str) -> Result<String, EngineError> {
    let mut parts = line.split_whitespace();
    let (Some(kind), Some(b64)) = (parts.next(), parts.next()) else {
        return Err(invalid("the host key must be `<keytype> <base64>`"));
    };
    if line.contains(['\n', '\r']) {
        return Err(invalid("the host key must be one line"));
    }
    if !HOST_KEY_TYPES.contains(&kind) {
        return Err(invalid(
            "the host key must start with its key type (for example ssh-ed25519)",
        ));
    }
    let b64_ok = b64.len() >= 16
        && b64
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    if !b64_ok {
        return Err(invalid("the host key data is not base64"));
    }
    Ok(format!("{kind} {b64}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_key_parsing() {
        // Random base64-shaped data, built at run time.
        let mut raw = [0u8; 24];
        getrandom::fill(&mut raw).unwrap();
        let b64: String = raw
            .iter()
            .map(|b| {
                char::from(
                    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                        [usize::from(b % 64)],
                )
            })
            .collect();
        assert_eq!(
            parse_host_key(&format!("ssh-ed25519 {b64} comment")).unwrap(),
            format!("ssh-ed25519 {b64}")
        );
        assert!(parse_host_key(&format!("host.example.com ssh-ed25519 {b64}")).is_err());
        assert!(parse_host_key("SHA256:abcdefabcdefabcdefabcdef").is_err());
        assert!(parse_host_key("ssh-ed25519 not*base64*at*all*").is_err());
        assert!(parse_host_key(&format!("ssh-ed25519 {b64}\n@cert-authority * x")).is_err());
    }

    /// I3: Debug shows URLs structurally, whatever characters they hold.
    #[test]
    fn debug_url_is_structural() {
        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).unwrap();
        let (a, b): (String, String) = (
            raw[..4].iter().map(|x| format!("{x:02x}")).collect(),
            raw[4..].iter().map(|x| format!("{x:02x}")).collect(),
        );
        let url: Url = format!("https://u{a}:ab({b}@s3.example.com:9000/p?a=1,sig={a}#f{b}")
            .parse()
            .unwrap();
        assert_eq!(display_url(&url), "https://s3.example.com:9000/p");
        let cfg = DestinationConfig::WebDav {
            endpoint: url,
            root: "/r".into(),
            user: "u".into(),
            password: SecretString::from(b.as_str()),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(&a) && !dbg.contains(&b), "{dbg}");
    }

    #[test]
    fn host_and_user_checks() {
        assert!(check_host("sftp.example.com").is_ok());
        assert!(check_host("-oProxyCommand=x").is_err());
        assert!(check_host("a b").is_err());
        assert!(check_host("*.example.com").is_err());
        assert!(check_user("backup").is_ok());
        assert!(check_user("-l").is_err());
        assert!(check_user("a@b").is_err());
    }

    #[test]
    fn endpoint_checks() {
        assert!(check_endpoint(&"https://s3.example.com".parse().unwrap()).is_ok());
        let mut cred = [0u8; 4];
        getrandom::fill(&mut cred).unwrap();
        let (u, p) = (cred[0] | 0x40, cred[1] | 0x40);
        let url = format!("https://u{u}:p{p}@s3.example.com");
        assert!(check_endpoint(&url.parse().unwrap()).is_err());
        assert!(check_endpoint(&"https://s3.example.com/?a=1".parse().unwrap()).is_err());
        assert!(check_endpoint(&"ftp://s3.example.com".parse().unwrap()).is_err());
    }
}
