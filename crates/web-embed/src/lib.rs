//! The built web UI, embedded in the binary and served as a single-page app.

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use rust_embed::RustEmbed;
use sha2::{Digest, Sha256};

#[derive(RustEmbed)]
#[folder = "$AIO_OPS_UI_DIR"]
struct Ui;

const APP_PREFIX: &str = "_app/";
const IMMUTABLE_PREFIX: &str = "_app/immutable/";
const IMMUTABLE_CACHE: &str = "public, max-age=31536000, immutable";
const NO_CACHE: &str = "no-cache";

fn file_response(path: &str, cache: &'static str) -> Option<Response> {
    let file = Ui::get(path)?;
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let mut res = Response::new(Body::from(file.data.into_owned()));
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(mime.as_ref()).expect("mime types are header-safe"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    Some(res)
}

/// `_app` itself or anything under `_app/`.
fn is_app_path(rel: &str) -> bool {
    rel == "_app" || rel.starts_with(APP_PREFIX)
}

fn is_api_path(path: &str) -> bool {
    path == "/api" || path.starts_with("/api/")
}

/// The embedded `index.html` with `status`. The setup page answers 200 with a
/// valid token and the same shell with 404 otherwise, so a probe learns nothing.
pub fn index_response(status: StatusCode) -> Response {
    let mut res = file_response("index.html", NO_CACHE)
        .unwrap_or_else(|| StatusCode::NOT_FOUND.into_response());
    // Without the UI embedded there is no shell to carry a 200.
    if res.status() == StatusCode::OK {
        *res.status_mut() = status;
    }
    res
}

async fn serve(method: Method, uri: Uri) -> Response {
    let path = uri.path();
    if is_api_path(path) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if method != Method::GET && method != Method::HEAD {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, HeaderValue::from_static("GET, HEAD"))],
        )
            .into_response();
    }
    let rel = path.trim_start_matches('/');
    if !rel.is_empty() && rel != "index.html" {
        let cache = if rel.starts_with(IMMUTABLE_PREFIX) {
            IMMUTABLE_CACHE
        } else {
            NO_CACHE
        };
        if let Some(res) = file_response(rel, cache) {
            return res;
        }
        // A missing build asset must stay a 404: index.html under a .js URL
        // would hide the real error behind a wrong content type.
        if is_app_path(rel) {
            return StatusCode::NOT_FOUND.into_response();
        }
    }
    index_response(StatusCode::OK)
}

/// Serves the embedded UI: files by path, and `index.html` for any other
/// non-`/api` GET (client-side routes). Missing files under `/_app/` are 404. Paths under `/api` are never served
/// here.
pub fn spa_router() -> Router {
    Router::new().fallback(serve)
}

/// `'sha256-<base64>'` source tokens for every inline `<script>` in the
/// embedded `index.html`.
pub fn inline_script_hashes() -> Vec<String> {
    let Some(index) = Ui::get("index.html") else {
        return Vec::new();
    };
    inline_script_hashes_of(&String::from_utf8_lossy(&index.data))
}

/// Hashes of the inline scripts in `html`, over the exact text between
/// `<script>` and `</script>` (no trimming). Scripts with attributes
/// (`src`, `type`, ...) are skipped.
pub fn inline_script_hashes_of(html: &str) -> Vec<String> {
    const OPEN: &str = "<script>";
    const CLOSE: &str = "</script>";
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find(OPEN) {
        let body = &rest[start + OPEN.len()..];
        let Some(end) = body.find(CLOSE) else { break };
        let digest = Sha256::digest(&body.as_bytes()[..end]);
        out.push(format!(
            "'sha256-{}'",
            base64::engine::general_purpose::STANDARD.encode(digest)
        ));
        rest = &body[end + CLOSE.len()..];
    }
    out
}

/// Whether the stub page is embedded (the UI was not built).
pub fn is_stub() -> bool {
    Ui::get("index.html")
        .is_some_and(|f| String::from_utf8_lossy(&f.data).contains("(UI not built)"))
}

/// Paths of embedded files under `_app/immutable/` (for tests).
pub fn immutable_paths() -> Vec<String> {
    Ui::iter()
        .filter(|p| p.starts_with(IMMUTABLE_PREFIX))
        .map(|p| p.into_owned())
        .collect()
}
