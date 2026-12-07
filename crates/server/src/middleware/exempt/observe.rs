// Owned by M1 observe (contracts §h). Other lanes: do not edit.
//! The observe lane's middleware exemptions (contracts §d.5). None yet.

use axum::extract::Request;

use super::RateClass;

pub(crate) fn allowlist_exempt(_: &Request) -> bool {
    false
}

pub(crate) fn csrf_exempt(_: &Request) -> bool {
    false
}

pub(crate) fn rate_class(_: &Request) -> Option<RateClass> {
    None
}

/// The scaffold's version adds nothing; the owning lane replaces this test
/// when it adds an exemption.
#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::extract::Request;
    use axum::http::Method;

    fn req(method: Method, uri: &str) -> Request {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    }

    #[test]
    fn adds_no_exemption_yet() {
        for uri in [
            "/api/users",
            "/api/env/x",
            "/hooks/x",
            "/.well-known/acme-challenge/x",
        ] {
            assert!(!super::allowlist_exempt(&req(Method::GET, uri)), "{uri}");
            assert!(!super::csrf_exempt(&req(Method::POST, uri)), "{uri}");
            assert_eq!(super::rate_class(&req(Method::POST, uri)), None, "{uri}");
        }
    }
}
