//! Client IP resolution behind trusted reverse proxies.

use std::net::IpAddr;

use ipnet::IpNet;

/// Resolve the real client address.
///
/// If `peer` is not in `trusted`, `X-Forwarded-For` is ignored. Otherwise the header is
/// walked from the right, skipping trusted hops, and the first untrusted entry is returned.
/// Any unparsable entry (or an all-trusted chain) yields `peer`.
pub fn client_ip(peer: IpAddr, xff: Option<&str>, trusted: &[IpNet]) -> IpAddr {
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|n| n.contains(ip));
    if !is_trusted(&peer) {
        return peer;
    }
    let Some(xff) = xff else {
        return peer;
    };
    let mut hops = Vec::new();
    for part in xff.split(',') {
        match part.trim().parse::<IpAddr>() {
            Ok(ip) => hops.push(ip),
            Err(_) => return peer,
        }
    }
    hops.into_iter()
        .rev()
        .find(|ip| !is_trusted(ip))
        .unwrap_or(peer)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_peer_ignores_xff() {
        let ip = client_ip(
            "203.0.113.9".parse().unwrap(),
            Some("1.1.1.1"),
            &["127.0.0.1/32".parse().unwrap()],
        );
        assert_eq!(ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn trusted_peer_uses_rightmost_untrusted_xff() {
        let t = [
            "127.0.0.1/32".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(),
        ];
        let ip = client_ip(
            "127.0.0.1".parse().unwrap(),
            Some("6.6.6.6, 198.51.100.4, 10.1.1.1"),
            &t,
        );
        assert_eq!(ip, "198.51.100.4".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn trusted_peer_garbage_xff_falls_back_to_peer() {
        let ip = client_ip(
            "127.0.0.1".parse().unwrap(),
            Some("not-an-ip"),
            &["127.0.0.1/32".parse().unwrap()],
        );
        assert_eq!(ip, "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn trusted_peer_without_xff_or_all_trusted_returns_peer() {
        let t = [
            "127.0.0.1/32".parse().unwrap(),
            "10.0.0.0/8".parse().unwrap(),
        ];
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(client_ip(peer, None, &t), peer);
        assert_eq!(client_ip(peer, Some("10.1.1.1, 10.2.2.2"), &t), peer);
    }
}
