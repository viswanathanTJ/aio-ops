use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use axum::routing::Route;
use tower::{Layer, Service};

/// Content-Security-Policy with `script_hashes` (full source tokens such as
/// `'sha256-...'`) allowed for inline scripts.
pub fn csp(script_hashes: &[String]) -> String {
    let mut script = String::from("script-src 'self'");
    for h in script_hashes {
        script.push(' ');
        script.push_str(h);
    }
    format!(
        "default-src 'self'; {script}; style-src 'self'; img-src 'self' data:; \
         font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; \
         form-action 'self'; object-src 'none'"
    )
}

struct Headers(Vec<(HeaderName, HeaderValue)>);

async fn apply(State(h): State<Arc<Headers>>, req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    for (name, value) in &h.0 {
        res.headers_mut().insert(name.clone(), value.clone());
    }
    res
}

/// Layer that sets the security headers on every response. HSTS is only sent
/// when `hsts` is true (the public URL is https).
pub fn security_headers(
    script_hashes: &[String],
    hsts: bool,
) -> impl Layer<
    Route,
    Service: Service<Request, Response = Response, Error = Infallible, Future: Send>
                 + Clone
                 + Send
                 + Sync
                 + 'static,
> + Clone
+ Send
+ Sync
+ 'static {
    let mut list = vec![
        (
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_str(&csp(script_hashes)).expect("script hashes are header-safe"),
        ),
        (
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ),
        (
            header::REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        ),
        (
            HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        ),
    ];
    if hsts {
        list.push((
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        ));
    }
    from_fn_with_state(Arc::new(Headers(list)), apply)
}
