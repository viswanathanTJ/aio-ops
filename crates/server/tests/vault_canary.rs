// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! AC 6.7-5: a Vault value never leaks. Twenty random canaries go through
//! every M3a write path (value `PUT` on the shared layer and an environment,
//! restore, `.env` import by paste and by multipart upload, `put_system` on
//! the stub before setup and on the Vault after it, refused writes and a
//! refused import line). Every read path then runs, and each canary is
//! searched for (raw, base64, hex, URL-encoded, SHA-256) in the database
//! files and everything else under `data_dir`, the captured tracing output
//! (event and span fields), every audit row, every emitted event and every
//! response body but a reveal's. A reveal carries only its own canary.

mod common;
mod vault_support;

use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

use aio_ops_auth::sessions::StepUp;
use aio_ops_auth::token::hash_token;
use aio_ops_db::sqlx;
use aio_ops_hub::Hub;
use aio_ops_secrets::{
    LocalSealedStore, OwnerKind, SecretStore, SecretValue, SystemSecretRef, VaultEvent, VaultState,
};
use aio_ops_server::{AppState, tasks};
use axum::http::{Method, StatusCode, header};
use common::Reply;
use common::acct::{self, Env, Login};
use serde_json::{Value, json};
use tokio::sync::broadcast::error::TryRecvError;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Subscriber};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use vault_support::{CaptureSink, env_of, grant, hex, random_key, state_with_key, write_key};

const PROJECT: &str = "/api/vault/projects/shop";
const CANARIES: usize = 20;
/// The reveal limit is 10 a minute per user; stay under it per batch.
const REVEALS_PER_MINUTE: usize = 8;
/// Import previews per user stay under the 10-a-minute limit (C39).
const PREVIEWS_PER_MINUTE: usize = 8;

// ---------------------------------------------------------------- capture

/// Every tracing event and span field, process-wide (this file is its own
/// test binary, so a global subscriber sees every thread and task).
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<String>>);

impl Logs {
    fn text(&self) -> String {
        self.0.lock().unwrap().clone()
    }
}

struct Fields<'a>(&'a mut String);

impl Visit for Fields<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push_str(&format!(" {}={value}", field.name()));
    }
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!(" {}={value:?}", field.name()));
    }
}

impl<S: Subscriber> Layer<S> for Logs {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut line = format!("\n{}", event.metadata().target());
        event.record(&mut Fields(&mut line));
        self.0.lock().unwrap().push_str(&line);
    }
    fn on_new_span(&self, attrs: &Attributes<'_>, _id: &Id, _ctx: Context<'_, S>) {
        let mut line = format!("\nspan {}", attrs.metadata().name());
        attrs.record(&mut Fields(&mut line));
        self.0.lock().unwrap().push_str(&line);
    }
    fn on_record(&self, _id: &Id, values: &Record<'_>, _ctx: Context<'_, S>) {
        let mut line = String::from("\nrecord");
        values.record(&mut Fields(&mut line));
        self.0.lock().unwrap().push_str(&line);
    }
}

fn logs() -> &'static Logs {
    static LOGS: OnceLock<Logs> = OnceLock::new();
    LOGS.get_or_init(|| {
        let l = Logs::default();
        tracing::subscriber::set_global_default(tracing_subscriber::registry().with(l.clone()))
            .expect("one global subscriber per test binary");
        l
    })
}

// ---------------------------------------------------------------- forms

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn base64(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(alphabet[((n >> (18 - 6 * i)) & 63) as usize]));
        }
        if pad {
            for _ in chunk.len()..3 {
                out.push('=');
            }
        }
    }
    out
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The part of the base64 of `bytes` that does not depend on where `bytes`
/// starts in a longer encoded stream (`k` bytes before it, `k` in 0..3) or
/// on what follows it: the characters whose 6 bits all fall inside `bytes`.
fn base64_cores(bytes: &[u8], alphabet: &[u8; 64]) -> Vec<Vec<u8>> {
    (0..3usize)
        .map(|k| {
            let mut prefixed = vec![0u8; k];
            prefixed.extend_from_slice(bytes);
            let enc = base64(&prefixed, alphabet, false).into_bytes();
            let first = (8 * k).div_ceil(6);
            let last = 8 * (k + bytes.len()) / 6;
            enc[first..last].to_vec()
        })
        .collect()
}

/// Every form a leak of `c` could take: `(form name, bytes)`.
fn forms(c: &str) -> Vec<(&'static str, Vec<u8>)> {
    let sha = hash_token(c);
    let mut v = vec![
        ("raw", c.as_bytes().to_vec()),
        ("base64", base64(c.as_bytes(), B64_STD, true).into_bytes()),
        (
            "base64-nopad",
            base64(c.as_bytes(), B64_STD, false).into_bytes(),
        ),
        (
            "base64url",
            base64(c.as_bytes(), B64_URL, true).into_bytes(),
        ),
        (
            "base64url-nopad",
            base64(c.as_bytes(), B64_URL, false).into_bytes(),
        ),
        ("hex", hex(c.as_bytes()).into_bytes()),
        ("HEX", hex(c.as_bytes()).to_uppercase().into_bytes()),
        ("url", url_encode(c).into_bytes()),
        ("url-lower", lower_percent(&url_encode(c)).into_bytes()),
        (
            "debug-bytes",
            c.bytes()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(", ")
                .into_bytes(),
        ),
        (
            "hex-spaced",
            c.bytes()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
                .into_bytes(),
        ),
        ("sha256-hex", hex(&sha).into_bytes()),
        ("SHA256-HEX", hex(&sha).to_uppercase().into_bytes()),
        ("sha256-raw", sha.to_vec()),
    ];
    for (name, alphabet) in [("base64-core", B64_STD), ("base64url-core", B64_URL)] {
        for core in base64_cores(c.as_bytes(), alphabet) {
            v.push((name, core));
        }
    }
    let mut seen = std::collections::HashSet::new();
    v.retain(|f| seen.insert(f.1.clone()));
    v
}

/// `%2B` → `%2b`: lowercase percent-encoding.
fn lower_percent(s: &str) -> String {
    let mut out = String::new();
    let mut left = 0;
    for ch in s.chars() {
        if ch == '%' {
            left = 2;
            out.push(ch);
        } else if left > 0 {
            left -= 1;
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    let Some((&first, rest)) = needle.split_first() else {
        return false;
    };
    hay.len() >= needle.len()
        && hay[..=hay.len() - needle.len()]
            .iter()
            .enumerate()
            .any(|(i, &b)| b == first && &hay[i + 1..i + needle.len()] == rest)
}

/// Every `(canary index, form)` of `canaries` found in `hay`.
fn hits(canaries: &[String], hay: &[u8]) -> Vec<(usize, &'static str)> {
    let mut out = Vec::new();
    for (i, c) in canaries.iter().enumerate() {
        for (name, f) in forms(c) {
            if contains(hay, &f) {
                out.push((i, name));
            }
        }
    }
    out
}

/// A 24-character canary built at run time. It always holds `+` and `/`, so
/// its URL-encoded and base64 forms differ from the raw one, and nothing a
/// `.env` line treats specially (`#`, quotes, spaces).
fn canary() -> String {
    const ALPHA: &[u8; 64] = B64_STD;
    let bytes = random_key();
    let mut c: Vec<u8> = bytes[..24]
        .iter()
        .map(|b| ALPHA[usize::from(b % 64)])
        .collect();
    c[7] = b'+';
    c[15] = b'/';
    String::from_utf8(c).unwrap()
}

#[test]
fn every_form_is_found() {
    let c = canary();
    let one = std::slice::from_ref(&c);
    for planted in [
        base64(c.as_bytes(), B64_STD, true),
        base64(c.as_bytes(), B64_URL, false),
        hex(c.as_bytes()),
        hex(c.as_bytes()).to_uppercase(),
        url_encode(&c),
        hex(&hash_token(&c)),
        hex(&hash_token(&c)).to_uppercase(),
    ] {
        let text = format!("x {planted} y");
        assert!(!hits(one, text.as_bytes()).is_empty(), "{planted} missed");
    }
    // Base64 of the canary at every alignment, inside a larger stream.
    for prefix in [&b""[..], b"x", b"xy"] {
        for alphabet in [B64_STD, B64_URL] {
            let mut bytes = b"head ".to_vec();
            bytes.extend_from_slice(prefix);
            bytes.extend_from_slice(c.as_bytes());
            bytes.extend_from_slice(b" tail");
            let text = format!("[{}]", base64(&bytes, alphabet, true));
            assert!(
                !hits(one, text.as_bytes()).is_empty(),
                "base64 with prefix {prefix:?} missed"
            );
        }
    }
    for planted in [
        format!("{:?}", c.as_bytes()),
        c.bytes()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" "),
        lower_percent(&url_encode(&c)),
    ] {
        let text = format!("x {planted} y");
        assert!(!hits(one, text.as_bytes()).is_empty(), "{planted} missed");
    }
    let mut raw_sha = b"x".to_vec();
    raw_sha.extend_from_slice(&hash_token(&c));
    assert!(!hits(one, &raw_sha).is_empty());
    assert!(hits(one, b"nothing here").is_empty());
    assert_eq!(
        base64(b"any carnal pleas", B64_STD, true),
        "YW55IGNhcm5hbCBwbGVhcw=="
    );
    assert_eq!(base64(b"\xfb\xff", B64_URL, false), "-_8");
    assert_eq!(base64(b"\xfb\xff", B64_STD, true), "+/8=");
    assert_eq!(url_encode("a+b/c"), "a%2Bb%2Fc");
}

// ---------------------------------------------------------------- driver

/// The test's running record: every reply, split by reveal or not.
struct Run {
    e: Env,
    owner: acct::Acct,
    who: Login,
    /// `(what, headers and body)` of every answer that is not a reveal.
    bodies: Vec<(String, Vec<u8>)>,
    /// `(canary index, headers and body)` of every successful reveal.
    reveals: Vec<(usize, Vec<u8>)>,
    reveals_this_minute: usize,
    previews_this_minute: usize,
    /// Requests since the clock last moved (the general limit allows a
    /// burst of 100 per address, refilled at 50 a second of clock time).
    requests: usize,
    vault_events: Vec<String>,
    events_rx: tokio::sync::broadcast::Receiver<VaultEvent>,
}

impl Run {
    /// Counts a request, moving the clock a second on every 40.
    fn pace(&mut self) {
        self.requests += 1;
        if self.requests == 40 {
            self.e.clock.advance(1);
            self.requests = 0;
        }
    }

    fn keep(&mut self, what: &str, raw: Vec<u8>) {
        self.bodies.push((what.to_owned(), raw));
        self.drain_events();
    }

    fn drain_events(&mut self) {
        loop {
            match self.events_rx.try_recv() {
                Ok(ev) => self.vault_events.push(format!("{ev:?}")),
                Err(TryRecvError::Lagged(_)) => self
                    .vault_events
                    .push("lagged: drain more often".to_owned()),
                Err(TryRecvError::Empty | TryRecvError::Closed) => break,
            }
        }
    }

    async fn call(&mut self, what: &str, method: Method, uri: &str, body: Option<Value>) -> Reply {
        self.pace();
        let req = common::request(
            method,
            uri,
            Some(&self.who.cookie),
            Some(&self.who.csrf),
            body.as_ref(),
        );
        let (r, raw) = send_raw(&self.e.app, req).await;
        self.keep(what, raw);
        r
    }

    async fn ok(&mut self, what: &str, method: Method, uri: &str, body: Option<Value>) -> Reply {
        let r = self.call(what, method, uri, body).await;
        assert!(r.0.is_success(), "{what}: {} {}", r.0, r.2);
        r
    }

    async fn get(&mut self, what: &str, uri: &str) -> Reply {
        self.ok(what, Method::GET, uri, None).await
    }

    /// Moves the clock a minute on once the reveal budget is spent, and
    /// renews the owner's step-ups the move would let lapse.
    async fn reveal_budget(&mut self) {
        if self.reveals_this_minute == REVEALS_PER_MINUTE {
            self.e.clock.advance(61);
            grant(&self.e, &self.who, StepUp::Sudo).await;
            grant(&self.e, &self.who, StepUp::Secrets).await;
            self.reveals_this_minute = 0;
        }
        self.reveals_this_minute += 1;
    }

    /// [`Self::reveal_budget`] for import previews.
    async fn preview_budget(&mut self) {
        if self.previews_this_minute == PREVIEWS_PER_MINUTE {
            self.e.clock.advance(61);
            grant(&self.e, &self.who, StepUp::Sudo).await;
            grant(&self.e, &self.who, StepUp::Secrets).await;
            self.previews_this_minute = 0;
        }
        self.previews_this_minute += 1;
    }

    async fn reveal(&mut self, i: usize, key: &str, env: &str, version: Option<u32>) {
        self.reveal_budget().await;
        let v = version.map_or_else(String::new, |n| format!("&version={n}"));
        let uri = format!("{PROJECT}/keys/{key}/reveal?env={env}{v}");
        self.pace();
        let req = common::request(
            Method::POST,
            &uri,
            Some(&self.who.cookie),
            Some(&self.who.csrf),
            Some(&json!({})),
        );
        let (r, raw) = send_raw(&self.e.app, req).await;
        assert_eq!(r.0, StatusCode::OK, "reveal {key} {env}: {}", r.2);
        assert_eq!(
            r.1.get(header::CACHE_CONTROL).map(|v| v.to_str().unwrap()),
            Some("no-store")
        );
        self.reveals.push((i, raw));
        self.drain_events();
    }

    async fn refused_reveal(&mut self, key: &str, env: &str) {
        self.reveal_budget().await;
        let uri = format!("{PROJECT}/keys/{key}/reveal?env={env}");
        let r = self
            .call("refused reveal", Method::POST, &uri, Some(json!({})))
            .await;
        assert_eq!(r.0, StatusCode::FORBIDDEN, "{}", r.2);
    }

    async fn new_key(&mut self, name: &str, revealable: bool) {
        let r = self
            .call(
                "new key",
                Method::POST,
                &format!("{PROJECT}/keys"),
                Some(json!({
                    "name": name, "kind": "secret", "exposure": "server_only",
                    "revealable": revealable,
                })),
            )
            .await;
        assert_eq!(r.0, StatusCode::CREATED, "{}", r.2);
    }

    async fn put(&mut self, key: &str, env: &str, value: &str) {
        let uri = format!("{PROJECT}/keys/{key}/values/{env}");
        self.ok("put", Method::PUT, &uri, Some(json!({ "value": value })))
            .await;
    }

    /// Previews `text` (pasted, or uploaded as a multipart file), checks every
    /// item is a secret being added and lines `refused` were refused, then
    /// applies it.
    async fn import(&mut self, text: &str, upload: bool, map: Value, refused: &[u32]) -> Reply {
        self.preview_budget().await;
        let r = if upload {
            self.pace();
            let req = upload_preview(&self.who, text.as_bytes(), &map.to_string());
            let (r, raw) = send_raw(&self.e.app, req).await;
            self.keep("upload preview", raw);
            r
        } else {
            self.call(
                "paste preview",
                Method::POST,
                &format!("{PROJECT}/import/preview"),
                Some(json!({ "text": text, "prefix_map": map, "source": "paste" })),
            )
            .await
        };
        assert_eq!(r.0, StatusCode::OK, "{}", r.2);
        for item in r.2["items"].as_array().unwrap() {
            assert_eq!(item["kind"], "secret", "{item}");
            assert_eq!(item["op"], "add", "{item}");
        }
        let got: Vec<u32> = r.2["refused_lines"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| u32::try_from(n.as_u64().unwrap()).unwrap())
            .collect();
        assert_eq!(got, refused, "{}", r.2);
        let id = r.2["preview_id"].as_str().unwrap().to_owned();
        self.call(
            "import apply",
            Method::POST,
            &format!("{PROJECT}/import/apply"),
            Some(json!({ "preview_id": id })),
        )
        .await
    }
}

/// Sends `req` and keeps the answer's headers and raw body next to the
/// parsed reply (a body that is not JSON parses to `null` but is still
/// searched).
async fn send_raw(
    app: &axum::Router,
    req: axum::http::Request<axum::body::Body>,
) -> (Reply, Vec<u8>) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let res = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = res.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    let mut raw = format!("{:?}\n", parts.headers).into_bytes();
    raw.extend_from_slice(&bytes);
    ((parts.status, parts.headers, json), raw)
}

/// A `multipart/form-data` preview with `file` and `prefix_map` (C30).
fn upload_preview(who: &Login, file: &[u8], map: &str) -> axum::http::Request<axum::body::Body> {
    let boundary = format!("b{}", hex(&random_key()[..8]));
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x.env\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(file);
    body.extend_from_slice(
        format!(
            "\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"prefix_map\"\r\n\r\n{map}\r\n--{boundary}--\r\n"
        )
        .as_bytes(),
    );
    let req = common::request(
        Method::POST,
        &format!("{PROJECT}/import/preview"),
        Some(&who.cookie),
        Some(&who.csrf),
        None,
    );
    let (mut parts, _) = req.into_parts();
    parts.headers.insert(
        header::CONTENT_TYPE,
        format!("multipart/form-data; boundary={boundary}")
            .parse()
            .unwrap(),
    );
    axum::http::Request::from_parts(parts, axum::body::Body::from(body))
}

fn sys_ref(id: &str) -> SystemSecretRef {
    SystemSecretRef {
        owner_kind: OwnerKind::AlertChannel,
        owner_id: id.to_owned(),
        field: "secret_json".to_owned(),
    }
}

async fn put_system(st: &AppState, r: &SystemSecretRef, value: &str) {
    let mut tx = st.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    st.vault
        .store
        .put_system(&mut tx, r, SecretValue::from_str(value), "test")
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// Every file under `dir`, recursively, with its bytes.
fn files_under(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            out.extend(files_under(&p));
        } else {
            out.push((p.display().to_string(), std::fs::read(&p).unwrap()));
        }
    }
    out
}

/// Fails with every place one of `canaries` was found in the files under
/// `dir` (`when` names the moment).
fn assert_no_canary_in_files(canaries: &[String], dir: &Path, when: &str) {
    let leaks: Vec<_> = files_under(dir)
        .iter()
        .flat_map(|(n, b)| hits(canaries, b).into_iter().map(move |h| (n.clone(), h)))
        .collect();
    assert!(leaks.is_empty(), "canaries in files {when}: {leaks:?}");
}

/// Fails with every place a canary was found in the files under `dir`, and
/// checks the walk really reads the live database (`marker` is plaintext
/// stored there).
fn assert_files_clean(canaries: &[String], dir: &Path, marker: &str) {
    let files = files_under(dir);
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    assert!(names.iter().any(|n| n.ends_with(".db")), "{names:?}");
    assert!(
        files.iter().any(|(_, b)| contains(b, marker.as_bytes())),
        "the walk never saw {marker}: {names:?}"
    );
    let leaks: Vec<_> = files
        .iter()
        .flat_map(|(n, b)| hits(canaries, b).into_iter().map(move |h| (n.clone(), h)))
        .collect();
    assert!(leaks.is_empty(), "canaries in files: {leaks:?}");
}

#[tokio::test]
async fn canary_never_leaks() {
    let logs = logs();
    let canaries: Vec<String> = (0..CANARIES).map(|_| canary()).collect();
    assert_eq!(
        canaries
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        CANARIES
    );

    // Positive control: a decoy in a log event and a span is found.
    let decoy = canary();
    tracing::info!(value = %decoy, "decoy event");
    let span = tracing::info_span!("decoy span", field = tracing::field::Empty);
    span.record("field", decoy.as_str());
    drop(span);
    let text = logs.text();
    assert!(text.contains(&format!("value={decoy}")), "{text}");
    assert!(text.contains(&format!("field={decoy}")), "{text}");

    // A key file outside data_dir, and a state not started yet: the Vault
    // is NotSetUp and system writes land in the stub.
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let keys = root.path().join("keys");
    std::fs::create_dir(&data).unwrap();
    std::fs::create_dir(&keys).unwrap();
    let key = write_key(&keys, "uk", &random_key(), 0o600);
    let (mut st, clock) = state_with_key(&data, Some(&key)).await;
    assert_eq!(st.vault.store.state(), VaultState::NotSetUp);

    // Events go to a capturing sink from the first write on.
    let sink = Arc::new(CaptureSink::default());
    let hub = Hub::new();
    hub.set_events(sink.clone()).unwrap();
    hub.set_secrets(st.vault.store.clone()).unwrap();
    hub.seal(Arc::new(LocalSealedStore::new(
        st.key.clone(),
        st.db.clone(),
    )));
    st.hub = hub;
    let events_rx = st.vault.store.subscribe();
    for (i, c) in canaries.iter().enumerate() {
        put_system(&st, &sys_ref(&format!("stub-{i}")), c).await;
    }
    assert_no_canary_in_files(&canaries, &data, "after the stub writes");
    // Startup creates the keyring and rewraps the stub rows.
    tasks::startup(&st).await.unwrap();
    assert_eq!(st.vault.store.state(), VaultState::NeedsRecoveryKit);
    for (i, c) in canaries.iter().enumerate() {
        put_system(&st, &sys_ref(&format!("vault-{i}")), c).await;
    }
    assert_no_canary_in_files(&canaries, &data, "after startup");

    let e = env_of(st.clone(), clock, root);
    let owner = acct::add(&e, "alice", false, false, true, false).await;
    let who = vault_support::login_sudo_secrets(&e, &owner).await;
    let mut run = Run {
        e,
        owner,
        who,
        bodies: Vec::new(),
        reveals: Vec::new(),
        reveals_this_minute: 0,
        previews_this_minute: 0,
        requests: 0,
        vault_events: Vec::new(),
        events_rx,
    };
    run.ok(
        "kit",
        Method::POST,
        "/api/vault/recovery-kit",
        Some(json!({})),
    )
    .await;
    run.ok(
        "project",
        Method::POST,
        "/api/vault/projects",
        Some(json!({ "slug": "shop", "name": "Shop", "kind": "server_app" })),
    )
    .await;
    run.ok(
        "env",
        Method::POST,
        &format!("{PROJECT}/environments"),
        Some(json!({ "slug": "prod" })),
    )
    .await;
    let plain = format!("https://ops.example.com/{}", hex(&random_key()[..4]));
    run.ok(
        "plain key",
        Method::POST,
        &format!("{PROJECT}/keys"),
        Some(json!({ "name": "SITE_URL", "kind": "plain", "exposure": "server_only", "revealable": false })),
    )
    .await;
    run.put("SITE_URL", "shared", &plain).await;
    let no_stepup = acct::login(&run.e, &run.owner).await;

    // Every write path, for every canary.
    for (i, c) in canaries.iter().enumerate() {
        let token = format!("C{i}_TOKEN");
        run.new_key(&token, true).await;
        // PUT, shared and an environment.
        run.put(&token, "shared", c).await;
        run.put(&token, "development", c).await;
        // Restore: version 1 again on top of a filler version 2.
        run.put(&token, "prod", c).await;
        run.put(
            &token,
            "prod",
            &format!("filler-{}", hex(&random_key()[..8])),
        )
        .await;
        run.ok(
            "restore",
            Method::POST,
            &format!("{PROJECT}/keys/{token}/versions/1/restore?env=prod"),
            Some(json!({})),
        )
        .await;
        // A value removed, then its key deleted (C22).
        let gone = format!("C{i}_GONE_TOKEN");
        run.new_key(&gone, false).await;
        run.put(&gone, "development", c).await;
        run.ok(
            "remove value",
            Method::DELETE,
            &format!("{PROJECT}/keys/{gone}/values/development"),
            None,
        )
        .await;
        run.ok(
            "delete key",
            Method::DELETE,
            &format!("{PROJECT}/keys/{gone}"),
            None,
        )
        .await;
        // Import, pasted: a shared and a prefixed line, plus two refused
        // lines that carry the canary (no `=`, an unterminated quote, last so
        // it refuses only its own line).
        let paste = format!(
            "C{i}_PASTE_TOKEN={c}\nPROD_C{i}_PASTE_TOKEN={c}\nC{i}_BROKEN {c}\nC{i}_OPEN_SECRET=\"{c}"
        );
        let r = run
            .import(&paste, false, json!({ "PROD_": "prod" }), &[3, 4])
            .await;
        assert_eq!(r.0, StatusCode::OK, "{}", r.2);
        // Import, uploaded as a multipart file.
        let file = format!("C{i}_UPLOAD_SECRET={c}\nPROD_C{i}_UPLOAD_SECRET={c}\n{c}\n");
        let r = run
            .import(&file, true, json!({ "PROD_": "prod" }), &[3])
            .await;
        assert_eq!(r.0, StatusCode::OK, "{}", r.2);
        // A refused import: its prefix names an environment the project
        // lacks, so apply saves nothing.
        let stg = format!("STG_C{i}_STAGED_TOKEN={c}\n");
        run.preview_budget().await;
        let r = run
            .call(
                "unknown env preview",
                Method::POST,
                &format!("{PROJECT}/import/preview"),
                Some(
                    json!({ "text": stg, "prefix_map": { "STG_": "staging" }, "source": "paste" }),
                ),
            )
            .await;
        assert_eq!(r.0, StatusCode::OK, "{}", r.2);
        let id = r.2["preview_id"].as_str().unwrap().to_owned();
        let r = run
            .call(
                "unknown env apply",
                Method::POST,
                &format!("{PROJECT}/import/apply"),
                Some(json!({ "preview_id": id })),
            )
            .await;
        assert!(r.0.is_client_error(), "{} {}", r.0, r.2);
        // Refused value writes carrying the canary.
        let r = run
            .call(
                "unknown env put",
                Method::PUT,
                &format!("{PROJECT}/keys/{token}/values/nope"),
                Some(json!({ "value": c })),
            )
            .await;
        assert_eq!(r.0, StatusCode::NOT_FOUND, "{}", r.2);
        let r = run
            .call(
                "unknown field put",
                Method::PUT,
                &format!("{PROJECT}/keys/{token}/values/shared"),
                Some(json!({ "value": c, "extra": c })),
            )
            .await;
        assert_eq!(r.0, StatusCode::BAD_REQUEST, "{}", r.2);
        run.pace();
        let req = common::request(
            Method::PUT,
            &format!("{PROJECT}/keys/{token}/values/shared"),
            Some(&no_stepup.cookie),
            Some(&no_stepup.csrf),
            Some(&json!({ "value": c })),
        );
        let (r, raw) = send_raw(&run.e.app, req).await;
        assert_eq!(r.0, StatusCode::FORBIDDEN, "{}", r.2);
        run.keep("no step-up put", raw);
        // Before the WAL can be checkpointed over: this canary's writes.
        assert_no_canary_in_files(std::slice::from_ref(c), &data, &format!("after canary {i}"));
    }

    // A real passkey secrets step-up, for its audit row.
    let (status, _, start) =
        acct::post(&run.e.app, "/api/auth/secrets/start", &no_stepup, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{start}");
    let credential = acct::assertion(&run.e, &mut run.owner, &start["options"]);
    let req = common::request(
        Method::POST,
        "/api/auth/secrets/finish",
        Some(&no_stepup.cookie),
        Some(&no_stepup.csrf),
        Some(&json!({
            "challenge_id": start["challenge_id"],
            "credential": credential,
            "with_sudo": false,
        })),
    );
    let (r, raw) = send_raw(&run.e.app, req).await;
    assert_eq!(r.0, StatusCode::OK, "{}", r.2);
    run.keep("secrets step-up", raw);

    // Every read path.
    run.get("status", "/api/vault/status").await;
    run.get("system", "/api/vault/system").await;
    run.get("projects", "/api/vault/projects").await;
    run.get("project", PROJECT).await;
    for q in ["", "?env=development", "?env=prod"] {
        let r = run.get("keys", &format!("{PROJECT}/keys{q}")).await;
        // The plain value is listed (a sanity check of what is read).
        if q.is_empty() {
            assert!(r.2.to_string().contains(&plain), "{}", r.2);
        }
    }
    for i in 0..CANARIES {
        for env in ["shared", "development", "prod"] {
            for key in [
                format!("C{i}_TOKEN"),
                format!("C{i}_PASTE_TOKEN"),
                format!("C{i}_UPLOAD_SECRET"),
            ] {
                let r = run
                    .get(
                        "versions",
                        &format!("{PROJECT}/keys/{key}/versions?env={env}"),
                    )
                    .await;
                // Every path stored its canary: the revealable key has a
                // version in each layer, the imported keys in shared and
                // prod.
                let stored = key == format!("C{i}_TOKEN") || env != "development";
                assert_eq!(
                    !r.2.as_array().unwrap().is_empty(),
                    stored,
                    "{key} {env}: {}",
                    r.2
                );
            }
        }
    }
    // Reveals: the revealable key, current and restored versions; two
    // refused reveals of write-only keys.
    for i in 0..CANARIES {
        let token = format!("C{i}_TOKEN");
        run.reveal(i, &token, "shared", None).await;
        run.reveal(i, &token, "prod", Some(3)).await;
    }
    run.refused_reveal("C0_PASTE_TOKEN", "shared").await;
    run.refused_reveal("C1_UPLOAD_SECRET", "prod").await;
    // The system values really were stored and rewrapped.
    for (i, c) in canaries.iter().enumerate() {
        for id in [format!("stub-{i}"), format!("vault-{i}")] {
            let v = run
                .e
                .st
                .hub
                .secrets()
                .get_system(&sys_ref(&id))
                .await
                .unwrap();
            assert_eq!(v.expose(), c.as_bytes(), "{id}");
        }
    }
    run.drain_events();

    // 5. Each reveal carries its own canary and no other.
    for (i, body) in &run.reveals {
        let found = hits(&canaries, body);
        assert!(
            found.contains(&(*i, "raw")),
            "reveal {i}: {}",
            String::from_utf8_lossy(body)
        );
        assert!(found.iter().all(|(j, _)| j == i), "reveal {i}: {found:?}");
    }

    // 4. Nowhere else.
    let leaks: Vec<_> = run
        .bodies
        .iter()
        .flat_map(|(what, b)| {
            hits(&canaries, b)
                .into_iter()
                .map(move |h| (what.clone(), h))
        })
        .collect();
    assert!(leaks.is_empty(), "canaries in responses: {leaks:?}");

    // The remaining audited project and key changes, after the canaries.
    run.ok(
        "key update",
        Method::PATCH,
        &format!("{PROJECT}/keys/C0_TOKEN"),
        Some(json!({ "rotate_after_days": 90 })),
    )
    .await;
    run.ok(
        "project update",
        Method::PATCH,
        PROJECT,
        Some(json!({ "name": "Shop front" })),
    )
    .await;
    run.ok(
        "policy change",
        Method::PATCH,
        PROJECT,
        Some(json!({ "policy": { "operator_write_envs": ["prod"], "cli_prod_requires_sudo": false } })),
    )
    .await;
    run.ok(
        "env add",
        Method::POST,
        &format!("{PROJECT}/environments"),
        Some(json!({ "slug": "tmp" })),
    )
    .await;
    run.ok(
        "env remove",
        Method::DELETE,
        &format!("{PROJECT}/environments/tmp"),
        None,
    )
    .await;
    let r = run
        .call(
            "env remove refused",
            Method::DELETE,
            &format!("{PROJECT}/environments/prod"),
            None,
        )
        .await;
    assert_eq!(r.0, StatusCode::CONFLICT, "{}", r.2);
    run.ok(
        "second project",
        Method::POST,
        "/api/vault/projects",
        Some(json!({ "slug": "blog", "name": "Blog", "kind": "server_app" })),
    )
    .await;
    run.ok("archive", Method::DELETE, "/api/vault/projects/blog", None)
        .await;
    let leaks: Vec<_> = run
        .bodies
        .iter()
        .flat_map(|(what, b)| {
            hits(&canaries, b)
                .into_iter()
                .map(move |h| (what.clone(), h))
        })
        .collect();
    assert!(leaks.is_empty(), "canaries in responses: {leaks:?}");

    // Files while the pool is open (WAL and SHM live), with the sealed
    // import originals still stored.
    assert_files_clean(&canaries, &data, "C0_PASTE_TOKEN");
    // The 90-day purge of those originals (server-initiated, audited).
    let purged = aio_ops_vault::import::purge_expired(
        &run.e.st.db,
        &run.e.st.audit,
        run.e.now() + (aio_ops_vault::import::KEEP_DAYS + 1) * 86_400,
    )
    .await
    .unwrap();
    assert!(purged.deleted > 0);

    let audit: Vec<(String, Option<String>, String, String)> =
        sqlx::query_as("SELECT action, target, summary, result FROM audit_log ORDER BY seq")
            .fetch_all(&run.e.st.db)
            .await
            .unwrap();
    let actions: std::collections::BTreeSet<&str> = audit.iter().map(|a| a.0.as_str()).collect();
    for want in [
        "vault.initialized",
        "vault.recovery_kit_generated",
        "vault.project_created",
        "vault.environment_added",
        "vault.key_created",
        "vault.key_deleted",
        "vault.value_set",
        "vault.value_removed",
        "vault.value_restored",
        "vault.imported",
        "vault.import_previewed",
        "vault.revealed",
        "vault.reveal_denied",
        "vault.legacy_migrated",
        "vault.key_updated",
        "vault.project_updated",
        "vault.policy_changed",
        "vault.environment_removed",
        "vault.project_archived",
        "vault.import_purged",
        "auth.secrets_stepup",
    ] {
        assert!(actions.contains(want), "no {want} audit row: {actions:?}");
    }
    let audit_text = format!("{audit:?}");
    assert!(
        hits(&canaries, audit_text.as_bytes()).is_empty(),
        "canaries in audit rows: {:?}",
        hits(&canaries, audit_text.as_bytes())
    );

    let events = sink.events();
    assert!(
        events.iter().any(|e| e.kind == "secret.revealed"),
        "{events:?}"
    );
    let event_text = format!("{events:?}\n{:?}", run.vault_events);
    assert!(
        run.vault_events.iter().any(|e| e.contains("ValueChanged")),
        "{:?}",
        run.vault_events
    );
    assert!(
        !run.vault_events.iter().any(|e| e.starts_with("lagged")),
        "events were dropped"
    );
    assert!(
        hits(&canaries, event_text.as_bytes()).is_empty(),
        "canaries in events: {:?}",
        hits(&canaries, event_text.as_bytes())
    );

    let log_text = logs.text();
    assert!(
        hits(&canaries, log_text.as_bytes()).is_empty(),
        "canaries in logs: {:?}",
        hits(&canaries, log_text.as_bytes())
    );

    // Files again after closing the pool (the WAL checkpointed into the
    // main file).
    run.e.st.db.close().await;
    assert_files_clean(&canaries, &data, "C0_PASTE_TOKEN");
}
