// Frozen: owned by the orchestrator (contracts §h). Lanes: do not edit.
//! Middleware exemptions as predicates (contracts §d.5). Each lane widens an
//! exemption only in its own file; this module fans the question out.

pub(crate) mod access;
pub(crate) mod backup;
pub(crate) mod core;
pub(crate) mod deploy;
pub(crate) mod observe;
pub(crate) mod vault;

use axum::extract::Request;

/// The rate-limit classes a lane can pick for a request.
pub(crate) type RateClass = super::LimitClass;

/// True when the IP allowlist must not apply to `req`.
pub(crate) fn allowlist_exempt(req: &Request) -> bool {
    core::allowlist_exempt(req)
        || access::allowlist_exempt(req)
        || observe::allowlist_exempt(req)
        || deploy::allowlist_exempt(req)
        || vault::allowlist_exempt(req)
        || backup::allowlist_exempt(req)
}

/// True when the CSRF check must not apply to `req`. Safe methods and
/// non-`/api/` paths are already skipped by the CSRF layer itself.
pub(crate) fn csrf_exempt(req: &Request) -> bool {
    core::csrf_exempt(req)
        || access::csrf_exempt(req)
        || observe::csrf_exempt(req)
        || deploy::csrf_exempt(req)
        || vault::csrf_exempt(req)
        || backup::csrf_exempt(req)
}

/// True when `req` must skip rate limiting entirely. Only core decides this:
/// static SPA assets (see `core::rate_exempt`).
pub(crate) fn rate_exempt(req: &Request) -> bool {
    core::rate_exempt(req)
}

/// A lane's rate-limit class for `req`; the first `Some` wins. `None` keeps
/// the existing classification.
pub(crate) fn rate_class(req: &Request) -> Option<RateClass> {
    core::rate_class(req)
        .or_else(|| access::rate_class(req))
        .or_else(|| observe::rate_class(req))
        .or_else(|| deploy::rate_class(req))
        .or_else(|| vault::rate_class(req))
        .or_else(|| backup::rate_class(req))
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Method;

    use super::*;

    fn req(method: Method, uri: &str) -> Request {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    }

    #[test]
    fn core_allowlist_exempts_exactly_hooks() {
        assert!(core::allowlist_exempt(&req(Method::POST, "/hooks/x")));
        // M2 adds the ACME challenge in its own file; core does not.
        assert!(!core::allowlist_exempt(&req(
            Method::GET,
            "/.well-known/acme-challenge/x"
        )));
        for uri in ["/", "/api/health", "/hooks", "/hook/x", "/api/hooks/x"] {
            assert!(!core::allowlist_exempt(&req(Method::GET, uri)), "{uri}");
        }
    }

    #[test]
    fn core_has_no_csrf_exemption_or_rate_class() {
        for uri in ["/api/users", "/api/env/x", "/hooks/x"] {
            assert!(!core::csrf_exempt(&req(Method::POST, uri)), "{uri}");
            assert_eq!(core::rate_class(&req(Method::POST, uri)), None, "{uri}");
        }
    }

    #[test]
    fn core_rate_exempts_only_static_asset_reads() {
        for uri in [
            "/_app/immutable/chunks/app.abc123.js",
            "/_app/immutable/assets/0.css",
            "/_app/version.json",
            "/favicon.svg",
        ] {
            assert!(rate_exempt(&req(Method::GET, uri)), "{uri}");
            assert!(rate_exempt(&req(Method::HEAD, uri)), "{uri}");
            assert!(!rate_exempt(&req(Method::POST, uri)), "{uri}");
        }
        for uri in [
            "/",
            "/api/session",
            "/api/auth/signin/start",
            "/_app/",
            "/_app/env.js",
            "/_app/immutable/../../api/session",
            "/favicon.svg.bak",
        ] {
            assert!(!rate_exempt(&req(Method::GET, uri)), "{uri}");
        }
    }

    /// A core exemption survives the fan-out whatever the lanes add.
    #[test]
    fn fan_out_keeps_the_core_exemption() {
        assert!(allowlist_exempt(&req(Method::POST, "/hooks/x")));
    }
}
