//! Client IP resolution behind trusted reverse proxies.

use std::net::IpAddr;

use ipnet::IpNet;

/// Resolve the real client address.
///
/// If `peer` is not in `trusted`, `X-Forwarded-For` is ignored. Otherwise the header is
/// walked from the right, skipping trusted hops, and the first untrusted entry is returned.
/// Any unparsable entry (or an all-trusted chain) yields `peer`.
///
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`, as a dual-stack listener reports them) are
/// canonicalised to IPv4 for the peer and every header entry, so they compare equal to
/// IPv4 allowlist and proxy entries.
pub fn client_ip(peer: IpAddr, xff: Option<&str>, trusted: &[IpNet]) -> IpAddr {
    let peer = peer.to_canonical();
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
            Ok(ip) => hops.push(ip.to_canonical()),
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

    #[test]
    fn mapped_peer_is_canonicalised() {
        let ip = client_ip("::ffff:203.0.113.9".parse().unwrap(), None, &[]);
        assert_eq!(ip, "203.0.113.9".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn mapped_peer_matches_v4_trusted_proxy() {
        let t: [IpNet; 1] = ["127.0.0.1/32".parse().unwrap()];
        let ip = client_ip(
            "::ffff:127.0.0.1".parse().unwrap(),
            Some("198.51.100.4"),
            &t,
        );
        assert_eq!(ip, "198.51.100.4".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn mapped_xff_entries_are_canonicalised() {
        let t: [IpNet; 1] = ["10.0.0.0/8".parse().unwrap()];
        // The mapped hop is a trusted proxy and is skipped; the mapped client is returned as v4.
        let ip = client_ip(
            "10.0.0.1".parse().unwrap(),
            Some("::ffff:198.51.100.4, ::ffff:10.1.1.1"),
            &t,
        );
        assert_eq!(ip, "198.51.100.4".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn result_compares_against_v4_allowlist() {
        let allow: IpNet = "198.51.100.0/24".parse().unwrap();
        let ip = client_ip("::ffff:198.51.100.4".parse().unwrap(), None, &[]);
        assert!(allow.contains(&ip));
    }
}
