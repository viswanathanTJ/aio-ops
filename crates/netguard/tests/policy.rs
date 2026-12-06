//! Table tests for `aio_ops_netguard`. Addresses use documentation ranges
//! (203.0.113.0/24) where a public address is needed.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use aio_ops_netguard::{Policy, check_addr, check_resolved, check_url, set_panel_listen};
use url::Url;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

fn reason(r: Result<(), aio_ops_netguard::Blocked>) -> &'static str {
    r.unwrap_err().reason
}

const ALL: [Policy; 3] = [Policy::Monitor, Policy::Outbound, Policy::Destination];

#[test]
fn public_addresses_pass_every_policy() {
    for p in ALL {
        for a in [
            "203.0.113.7",
            "8.8.8.8",
            "2001:4860:4860::8888",
            "2606:4700::1111",
        ] {
            assert!(check_addr(ip(a), p).is_ok(), "{a} under {p:?}");
        }
    }
}

#[test]
fn always_refused_ranges() {
    let cases = [
        ("169.254.0.1", "link-local"),
        ("169.254.10.20", "link-local"),
        ("fe80::1", "link-local"),
        ("febf::1", "link-local"),
        ("0.0.0.0", "unspecified"),
        ("0.1.2.3", "unspecified"),
        ("::", "unspecified"),
        ("224.0.0.1", "multicast"),
        ("239.255.255.250", "multicast"),
        ("ff02::1", "multicast"),
        ("ff0e::1", "multicast"),
        ("255.255.255.255", "broadcast"),
        ("169.254.169.254", "metadata"),
        ("fd00:ec2::254", "metadata"),
        ("100.100.100.200", "metadata"),
    ];
    for p in ALL {
        for (a, why) in cases {
            assert_eq!(reason(check_addr(ip(a), p)), why, "{a} under {p:?}");
        }
    }
}

#[test]
fn loopback_per_policy() {
    for a in ["127.0.0.1", "127.9.9.9", "::1"] {
        assert!(check_addr(ip(a), Policy::Monitor).is_ok(), "{a}");
        assert!(check_addr(ip(a), Policy::Destination).is_ok(), "{a}");
        assert_eq!(
            reason(check_addr(ip(a), Policy::Outbound)),
            "loopback",
            "{a}"
        );
    }
}

#[test]
fn private_per_policy() {
    for a in [
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "100.64.0.1",
        "fc00::1",
        "fd12:3456::1",
    ] {
        assert!(check_addr(ip(a), Policy::Monitor).is_ok(), "{a}");
        assert!(check_addr(ip(a), Policy::Destination).is_ok(), "{a}");
        assert_eq!(
            reason(check_addr(ip(a), Policy::Outbound)),
            "private",
            "{a}"
        );
    }
}

#[test]
fn range_edges_are_public() {
    for a in [
        "172.15.255.255",
        "172.32.0.1",
        "11.0.0.1",
        "192.167.1.1",
        "100.63.255.255",
        "100.128.0.1",
    ] {
        for p in ALL {
            assert!(check_addr(ip(a), p).is_ok(), "{a} under {p:?}");
        }
    }
}

#[test]
fn v4_mapped_v6_is_judged_as_v4() {
    for p in ALL {
        assert_eq!(
            reason(check_addr(ip("::ffff:169.254.169.254"), p)),
            "metadata"
        );
        assert_eq!(
            reason(check_addr(ip("::ffff:169.254.1.1"), p)),
            "link-local"
        );
        assert_eq!(reason(check_addr(ip("::ffff:0.0.0.0"), p)), "unspecified");
        assert_eq!(reason(check_addr(ip("::ffff:224.0.0.1"), p)), "multicast");
        assert!(check_addr(ip("::ffff:203.0.113.7"), p).is_ok());
    }
    assert_eq!(
        reason(check_addr(ip("::ffff:127.0.0.1"), Policy::Outbound)),
        "loopback"
    );
    assert_eq!(
        reason(check_addr(ip("::ffff:10.0.0.1"), Policy::Outbound)),
        "private"
    );
    assert!(check_addr(ip("::ffff:127.0.0.1"), Policy::Monitor).is_ok());
    assert!(check_addr(ip("::ffff:10.0.0.1"), Policy::Destination).is_ok());
}

#[test]
fn nat64_embedded_v4_is_judged_as_v4() {
    assert_eq!(
        reason(check_addr(ip("64:ff9b::a9fe:a9fe"), Policy::Destination)),
        "metadata"
    );
    assert_eq!(
        reason(check_addr(ip("64:ff9b::7f00:1"), Policy::Outbound)),
        "loopback"
    );
    assert!(check_addr(ip("64:ff9b::cb00:7107"), Policy::Outbound).is_ok());
}

#[test]
fn url_scheme_per_policy() {
    assert!(check_url(&url("https://ops.example.com/x"), Policy::Outbound).is_ok());
    assert_eq!(
        reason(check_url(
            &url("http://ops.example.com/x"),
            Policy::Outbound
        )),
        "scheme"
    );
    assert!(check_url(&url("http://ops.example.com/x"), Policy::Monitor).is_ok());
    assert!(check_url(&url("http://ops.example.com/x"), Policy::Destination).is_ok());
    for p in ALL {
        for u in [
            "ftp://ops.example.com/x",
            "file:///etc/passwd",
            "gopher://ops.example.com/",
            "ws://ops.example.com/",
        ] {
            assert_eq!(reason(check_url(&url(u), p)), "scheme", "{u} under {p:?}");
        }
    }
}

#[test]
fn url_userinfo_is_refused() {
    for p in ALL {
        for u in [
            "https://user:pass@ops.example.com/",
            "https://user@ops.example.com/",
            "https://:pass@ops.example.com/",
        ] {
            assert_eq!(reason(check_url(&url(u), p)), "userinfo", "{u} under {p:?}");
        }
    }
}

#[test]
fn url_literal_ip_hosts_use_check_addr() {
    assert_eq!(
        reason(check_url(
            &url("https://169.254.169.254/latest/meta-data"),
            Policy::Destination
        )),
        "metadata"
    );
    assert_eq!(
        reason(check_url(&url("https://[fd00:ec2::254]/"), Policy::Monitor)),
        "metadata"
    );
    assert_eq!(
        reason(check_url(
            &url("https://[::ffff:169.254.169.254]/"),
            Policy::Monitor
        )),
        "metadata"
    );
    assert_eq!(
        reason(check_url(&url("https://127.0.0.1/"), Policy::Outbound)),
        "loopback"
    );
    assert_eq!(
        reason(check_url(&url("https://[::1]/"), Policy::Outbound)),
        "loopback"
    );
    assert_eq!(
        reason(check_url(&url("https://10.1.2.3/"), Policy::Outbound)),
        "private"
    );
    assert_eq!(
        reason(check_url(&url("https://0.0.0.0/"), Policy::Monitor)),
        "unspecified"
    );
    assert!(check_url(&url("http://127.0.0.1:9100/metrics"), Policy::Monitor).is_ok());
    assert!(check_url(&url("http://10.1.2.3:9100/metrics"), Policy::Destination).is_ok());
    assert!(check_url(&url("https://203.0.113.7/"), Policy::Outbound).is_ok());
}

#[test]
fn url_localhost_name_refused_under_outbound_only() {
    assert_eq!(
        reason(check_url(&url("https://localhost/"), Policy::Outbound)),
        "loopback"
    );
    assert_eq!(
        reason(check_url(&url("https://app.localhost/"), Policy::Outbound)),
        "loopback"
    );
    assert!(check_url(&url("http://localhost:9100/"), Policy::Monitor).is_ok());
}

#[test]
fn url_domain_names_are_not_resolved() {
    for p in ALL {
        assert!(check_url(&url("https://ops.example.com/x"), p).is_ok());
    }
}

// The panel address is process-wide, so every assertion on it lives in this
// one test (tests in a binary run on parallel threads) and uses port 18443,
// which no other test uses.
#[test]
fn panel_listen_address_refused_for_api_under_monitor() {
    set_panel_listen(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18443));
    let m = Policy::Monitor;
    for u in [
        "http://127.0.0.1:18443/api/status",
        "http://127.0.0.1:18443/api",
        "http://127.0.0.1:18443/API/status",
        "http://127.0.0.1:18443//api/status",
        "http://127.0.0.1:18443/a/../api/status",
        "http://localhost:18443/api/users",
        "http://[::ffff:127.0.0.1]:18443/api/users",
    ] {
        assert_eq!(reason(check_url(&url(u), m)), "panel", "{u}");
    }
    // Other paths, other ports and other policies are unaffected.
    assert!(check_url(&url("http://127.0.0.1:18443/metrics"), m).is_ok());
    assert!(check_url(&url("http://127.0.0.1:18443/apix"), m).is_ok());
    assert!(check_url(&url("http://127.0.0.1:18444/api/status"), m).is_ok());
    assert!(check_url(&url("http://10.0.0.5:18443/api/status"), m).is_ok());
    assert!(
        check_url(
            &url("http://127.0.0.1:18443/api/status"),
            Policy::Destination
        )
        .is_ok()
    );

    // A second call replaces the first.
    set_panel_listen(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        18443,
    ));
    assert!(check_url(&url("http://127.0.0.1:18443/api/status"), m).is_ok());
    assert_eq!(
        reason(check_url(&url("http://10.0.0.5:18443/api/status"), m)),
        "panel"
    );

    // An unspecified listen address matches loopback hosts and the exact IP only.
    set_panel_listen("0.0.0.0:18443".parse().unwrap());
    assert_eq!(
        reason(check_url(&url("http://127.0.0.1:18443/api/x"), m)),
        "panel"
    );
    assert_eq!(
        reason(check_url(&url("http://localhost:18443/api/x"), m)),
        "panel"
    );
    assert_eq!(
        reason(check_url(&url("http://[::1]:18443/api/x"), m)),
        "panel"
    );
    assert!(check_url(&url("http://10.0.0.5:18443/api/x"), m).is_ok());

    // Default ports are compared too.
    set_panel_listen("127.0.0.1:80".parse().unwrap());
    assert_eq!(
        reason(check_url(&url("http://127.0.0.1/api/x"), m)),
        "panel"
    );

    // check_resolved applies the same match to a resolved socket address.
    let sa = |s: &str| -> SocketAddr { s.parse().unwrap() };
    set_panel_listen(sa("127.0.0.1:18443"));
    assert_eq!(
        reason(check_resolved(sa("127.0.0.1:18443"), "/api/x", m)),
        "panel"
    );
    assert_eq!(
        reason(check_resolved(sa("[::ffff:127.0.0.1]:18443"), "/API/x", m)),
        "panel"
    );
    assert!(check_resolved(sa("127.0.0.1:18443"), "/metrics", m).is_ok());
    assert!(check_resolved(sa("127.0.0.1:18444"), "/api/x", m).is_ok());
    assert!(check_resolved(sa("127.0.0.2:18443"), "/api/x", m).is_ok());
    assert!(check_resolved(sa("127.0.0.1:18443"), "/api/x", Policy::Destination).is_ok());
    set_panel_listen(sa("0.0.0.0:18443"));
    assert_eq!(
        reason(check_resolved(sa("127.0.0.1:18443"), "/api/x", m)),
        "panel"
    );
    assert_eq!(
        reason(check_resolved(sa("[::1]:18443"), "/api/x", m)),
        "panel"
    );
    assert!(check_resolved(sa("10.0.0.5:18443"), "/api/x", m).is_ok());
    set_panel_listen(sa("10.0.0.5:18443"));
    assert_eq!(
        reason(check_resolved(sa("10.0.0.5:18443"), "//api", m)),
        "panel"
    );
}

#[test]
fn check_resolved_applies_check_addr_first() {
    let sa = |s: &str| -> SocketAddr { s.parse().unwrap() };
    for p in ALL {
        assert_eq!(
            reason(check_resolved(sa("169.254.169.254:80"), "/", p)),
            "metadata"
        );
        assert_eq!(
            reason(check_resolved(sa("100.100.100.200:80"), "/", p)),
            "metadata"
        );
        assert_eq!(
            reason(check_resolved(sa("[fd00:ec2::254]:80"), "/", p)),
            "metadata"
        );
        assert!(check_resolved(sa("203.0.113.7:443"), "/x", p).is_ok());
    }
    assert_eq!(
        reason(check_resolved(sa("127.0.0.1:9100"), "/", Policy::Outbound)),
        "loopback"
    );
    assert_eq!(
        reason(check_resolved(sa("10.0.0.1:9100"), "/", Policy::Outbound)),
        "private"
    );
    assert!(check_resolved(sa("10.0.0.1:9100"), "/", Policy::Monitor).is_ok());
}
