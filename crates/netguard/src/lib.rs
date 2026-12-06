// Owned by the orchestrator (contracts §h): frozen after the scaffold. Other lanes: do not edit.
//! SSRF address and URL policy.
//!
//! `check_url` looks at the scheme, userinfo and a literal-IP host only; it
//! never resolves DNS. Callers resolve the name themselves, then call
//! `check_resolved` for every resolved address and for every redirect hop
//! (`check_addr` is the same check without the panel match).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::RwLock;

use url::{Host, Url};

/// What a caller is allowed to reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// Probing the owner's own host and LAN: http or https, loopback and
    /// private addresses allowed, the panel's own `/api/*` refused.
    Monitor,
    /// Fetching third-party URLs: https only, loopback and private refused.
    Outbound,
    /// Owner-supplied endpoints (webhooks, backup targets): http or https,
    /// loopback and private allowed.
    Destination,
}

/// A refused target. `reason` is a short stable keyword.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    pub reason: &'static str,
}

impl fmt::Display for Blocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "blocked: {}", self.reason)
    }
}

impl std::error::Error for Blocked {}

fn blocked(reason: &'static str) -> Result<(), Blocked> {
    Err(Blocked { reason })
}

static PANEL_LISTEN: RwLock<Option<SocketAddr>> = RwLock::new(None);

/// Records the panel's own listen address; a later call replaces it.
pub fn set_panel_listen(a: SocketAddr) {
    *PANEL_LISTEN.write().unwrap_or_else(|e| e.into_inner()) = Some(a);
}

fn panel_listen() -> Option<SocketAddr> {
    *PANEL_LISTEN.read().unwrap_or_else(|e| e.into_inner())
}

/// Judges one resolved address. IPv4-mapped (`::ffff:a.b.c.d`), IPv4-compatible
/// and NAT64 (`64:ff9b::/96`) IPv6 forms are judged as the IPv4 address they
/// embed. Link-local, the cloud metadata addresses, unspecified, multicast and
/// broadcast are refused under every policy; loopback and private addresses
/// only under `Outbound`.
pub fn check_addr(a: IpAddr, p: Policy) -> Result<(), Blocked> {
    match normalise(a) {
        IpAddr::V4(v4) => check_v4(v4, p),
        IpAddr::V6(v6) => check_v6(v6, p),
    }
}

fn normalise(a: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = a else { return a };
    if let Some(v4) = v6.to_ipv4_mapped() {
        return IpAddr::V4(v4);
    }
    let s = v6.segments();
    let embeds_v4 = s[..6] == [0, 0, 0, 0, 0, 0] || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0];
    // `::` and `::1` are the unspecified and loopback addresses, not v4 forms.
    if embeds_v4 && !v6.is_unspecified() && !v6.is_loopback() {
        let o = v6.octets();
        return IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15]));
    }
    a
}

fn loopback_and_private(p: Policy, loopback: bool, private: bool) -> Result<(), Blocked> {
    if p == Policy::Outbound {
        if loopback {
            return blocked("loopback");
        }
        if private {
            return blocked("private");
        }
    }
    Ok(())
}

fn check_v4(a: Ipv4Addr, p: Policy) -> Result<(), Blocked> {
    let o = a.octets();
    if a == Ipv4Addr::new(169, 254, 169, 254) || a == Ipv4Addr::new(100, 100, 100, 200) {
        return blocked("metadata");
    }
    if o[0] == 0 {
        return blocked("unspecified");
    }
    if a == Ipv4Addr::BROADCAST {
        return blocked("broadcast");
    }
    if o[0] >= 224 && o[0] <= 239 {
        return blocked("multicast");
    }
    if o[0] == 169 && o[1] == 254 {
        return blocked("link-local");
    }
    if o[0] >= 240 {
        return blocked("reserved");
    }
    let private = o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1]));
    loopback_and_private(p, o[0] == 127, private)
}

fn check_v6(a: Ipv6Addr, p: Policy) -> Result<(), Blocked> {
    let s = a.segments();
    if a == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
        return blocked("metadata");
    }
    if a.is_unspecified() {
        return blocked("unspecified");
    }
    if s[0] & 0xff00 == 0xff00 {
        return blocked("multicast");
    }
    if s[0] & 0xffc0 == 0xfe80 {
        return blocked("link-local");
    }
    // Unique-local fc00::/7 and deprecated site-local fec0::/10.
    let private = s[0] & 0xfe00 == 0xfc00 || s[0] & 0xffc0 == 0xfec0;
    loopback_and_private(p, a.is_loopback(), private)
}

/// Judges a URL without DNS: scheme (`https` only under `Outbound`, otherwise
/// `http` or `https`), no userinfo, a literal-IP host through [`check_addr`],
/// the `localhost` names as loopback under `Outbound`, and, under `Monitor`,
/// `/api/*` on the address given to [`set_panel_listen`].
///
/// Panel matching uses the URL's host and port (the scheme's default port when
/// absent) against the stored address. A loopback listen address matches
/// loopback IPs and `localhost`; an unspecified one (`0.0.0.0`, `::`) matches
/// the same loopback hosts plus the exact IP, since matching every local
/// interface address would need interface enumeration or DNS.
pub fn check_url(u: &Url, p: Policy) -> Result<(), Blocked> {
    match u.scheme() {
        "https" => {}
        "http" if p != Policy::Outbound => {}
        _ => return blocked("scheme"),
    }
    if !u.username().is_empty() || u.password().is_some() {
        return blocked("userinfo");
    }
    let Some(host) = u.host() else {
        return blocked("host");
    };
    match &host {
        Host::Ipv4(a) => check_addr(IpAddr::V4(*a), p)?,
        Host::Ipv6(a) => check_addr(IpAddr::V6(*a), p)?,
        Host::Domain(d) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            if p == Policy::Outbound && (d == "localhost" || d.ends_with(".localhost")) {
                return blocked("loopback");
            }
        }
    }
    match u.port_or_known_default() {
        Some(port) => panel_check(None, &host, port, u.path(), p),
        None => Ok(()),
    }
}

/// Judges a resolved socket address plus the request path: [`check_addr`] on
/// the IP, then the same `/api/*` panel match as [`check_url`] (under
/// `Monitor`) applied to the resolved address. Use it for every resolved
/// address and every redirect hop, so a name that resolves to the panel, or a
/// redirect to its `/api`, is refused.
pub fn check_resolved(a: SocketAddr, path: &str, p: Policy) -> Result<(), Blocked> {
    check_addr(a.ip(), p)?;
    panel_check(Some(a.ip()), &Host::Domain(""), a.port(), path, p)
}

/// The shared panel match. `ip` (a resolved address) takes precedence over
/// `host` (a URL host).
fn panel_check(
    ip: Option<IpAddr>,
    host: &Host<&str>,
    port: u16,
    path: &str,
    p: Policy,
) -> Result<(), Blocked> {
    if p != Policy::Monitor || !is_api_path(path) {
        return Ok(());
    }
    let Some(listen) = panel_listen() else {
        return Ok(());
    };
    if port != listen.port() {
        return Ok(());
    }
    let hit = match ip {
        Some(ip) => ip_is_panel(normalise(ip), normalise(listen.ip())),
        None => host_is_panel(host, listen.ip()),
    };
    if hit { blocked("panel") } else { Ok(()) }
}

fn ip_is_panel(ip: IpAddr, listen: IpAddr) -> bool {
    ip == listen || (listen.is_unspecified() && ip.is_loopback())
}

fn is_api_path(path: &str) -> bool {
    let first = path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or_default();
    first.eq_ignore_ascii_case("api")
}

fn host_is_panel(host: &Host<&str>, listen: IpAddr) -> bool {
    let listen = normalise(listen);
    let host_ip = match host {
        Host::Ipv4(a) => Some(normalise(IpAddr::V4(*a))),
        Host::Ipv6(a) => Some(normalise(IpAddr::V6(*a))),
        Host::Domain(d) => {
            let d = d.trim_end_matches('.');
            if (d.eq_ignore_ascii_case("localhost")
                || d.to_ascii_lowercase().ends_with(".localhost"))
                && (listen.is_loopback() || listen.is_unspecified())
            {
                return true;
            }
            None
        }
    };
    host_ip.is_some_and(|ip| ip_is_panel(ip, listen))
}
