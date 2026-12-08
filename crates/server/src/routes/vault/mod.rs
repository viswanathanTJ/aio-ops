// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The vault lane's routes (contracts §d.1), merged before the `/api` fallback.

pub(crate) mod dto;
mod import;
mod keys;
mod kit;
mod openapi;
mod projects;
mod status;
mod stepup;
mod system;
mod values;

use aio_ops_secrets::VaultState;
use axum::Router;
use axum::routing::{delete, get, post};

use crate::{ApiError, AppState};

pub(crate) use dto::errors;
pub(crate) use openapi::VaultApi;

pub(crate) fn router() -> Router<AppState> {
    Router::new()
        .route("/api/vault/status", get(status::status))
        .route("/api/vault/system", get(system::list))
        .route("/api/auth/secrets/start", post(stepup::start))
        .route("/api/auth/secrets/finish", post(stepup::finish))
        .route("/api/vault/recovery-kit", post(kit::generate))
        .route(
            "/api/vault/projects",
            get(projects::list).post(projects::create),
        )
        .route(
            "/api/vault/projects/{p}",
            get(projects::get)
                .patch(projects::update)
                .delete(projects::archive),
        )
        .route(
            "/api/vault/projects/{p}/environments",
            post(projects::add_environment),
        )
        .route(
            "/api/vault/projects/{p}/environments/{e}",
            delete(projects::remove_environment),
        )
        .route(
            "/api/vault/projects/{p}/keys",
            get(keys::list).post(keys::create),
        )
        .route(
            "/api/vault/projects/{p}/keys/{k}",
            axum::routing::patch(keys::update).delete(keys::delete),
        )
        .route(
            "/api/vault/projects/{p}/keys/{k}/values/{env}",
            axum::routing::put(values::set).delete(values::remove),
        )
        .route(
            "/api/vault/projects/{p}/keys/{k}/versions",
            get(values::versions),
        )
        .route(
            "/api/vault/projects/{p}/keys/{k}/versions/{n}/restore",
            post(values::restore),
        )
        .route(
            "/api/vault/projects/{p}/keys/{k}/reveal",
            post(values::reveal),
        )
        .route(
            "/api/vault/projects/{p}/import/preview",
            post(import::preview),
        )
        .route("/api/vault/projects/{p}/import/apply", post(import::apply))
}

/// The gate every project value write (Tasks 8-11) passes after its
/// extractor: 409 `recovery_kit_required` until the first recovery kit is
/// downloaded, 409 `vault_not_set_up`, 423 `vault_sealed`.
///
/// # Errors
/// As above; 500 when the state cannot be read.
pub(crate) async fn require_ready(state: &AppState) -> Result<(), ApiError> {
    let s = state
        .vault
        .store
        .effective_state()
        .await
        .map_err(|e| crate::util::internal(e, "cannot read the vault state"))?;
    ready(s)
}

/// [`require_ready`] for a known state.
fn ready(s: VaultState) -> Result<(), ApiError> {
    match s {
        VaultState::Unlocked => Ok(()),
        VaultState::NeedsRecoveryKit => Err(errors::recovery_kit_required()),
        VaultState::NotSetUp => Err(errors::vault_not_set_up()),
        VaultState::Sealed => Err(errors::vault_sealed()),
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    use super::*;

    /// The status and code `ready` answers with, `None` when it passes.
    fn answer(s: VaultState) -> Option<(StatusCode, String)> {
        ready(s).err().map(|e| {
            let debug = format!("{e:?}");
            (e.into_response().status(), debug)
        })
    }

    #[test]
    fn ready_only_when_unlocked() {
        assert!(answer(VaultState::Unlocked).is_none());
        for (s, status, code) in [
            (
                VaultState::NeedsRecoveryKit,
                StatusCode::CONFLICT,
                "\"recovery_kit_required\"",
            ),
            (
                VaultState::NotSetUp,
                StatusCode::CONFLICT,
                "\"vault_not_set_up\"",
            ),
            (VaultState::Sealed, StatusCode::LOCKED, "\"vault_sealed\""),
        ] {
            let (got, debug) = answer(s).expect("refused");
            assert_eq!(got, status, "{s:?}");
            assert!(debug.contains(code), "{s:?}: {debug}");
        }
    }

    /// Plaintext-holding model types a response DTO must never name (C5:
    /// this grep replaces a per-module `clippy.toml` `disallowed-types`).
    const SECRET_TYPES: &[&str] = &[
        "SecretValue",
        "Key32",
        "Entry",
        "SecretBox",
        "SecretString",
        "SecretSlice",
        "Zeroizing",
    ];

    /// Field names that would carry a stored value.
    const VALUE_FIELDS: &[&str] = &["value", "values", "plaintext", "secret", "raw"];

    /// The deliberate exceptions, both plain `String`s (never a model type):
    /// - `RevealedValue.value` is the reveal answer, the single DTO that
    ///   carries a stored value (step-up gated, audited, `no-store`, wiped on
    ///   drop);
    /// - `VaultKeyView.value` is a `plain` key's value, which is a setting and
    ///   not a secret (spec §7.3): Owners and Operators see it in the key
    ///   list, never a Viewer and never for a secret (wiped on drop).
    const VALUE_ALLOWED: &[(&str, &str)] = &[("RevealedValue", "value"), ("VaultKeyView", "value")];

    /// `src` with `//` comments removed. A `//` inside a string literal (a
    /// URL in an attribute, say) is kept, so it never cuts a type short.
    fn strip_comments(src: &str) -> String {
        src.lines()
            .map(|l| {
                let (mut in_str, mut escaped) = (false, false);
                let b = l.as_bytes();
                for i in 0..b.len() {
                    match b[i] {
                        _ if escaped => escaped = false,
                        b'\\' if in_str => escaped = true,
                        b'"' => in_str = !in_str,
                        b'/' if !in_str && b.get(i + 1) == Some(&b'/') => return &l[..i],
                        _ => {}
                    }
                }
                l
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn idents(s: &str) -> Vec<&str> {
        s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|w| !w.is_empty())
            .collect()
    }

    /// The text from the `open` at byte `i` to its matching `close`.
    fn balanced(s: &str, i: usize, open: char, close: char) -> &str {
        let mut depth = 0usize;
        for (j, c) in s[i..].char_indices() {
            if c == open {
                depth += 1;
            } else if c == close {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return &s[i..=i + j];
                }
            }
        }
        &s[i..]
    }

    /// Every `(name, body)` of a type deriving `Serialize` in `src`, and every
    /// hand-written `impl … Serialize for …` line.
    fn serialize_types(src: &str) -> (Vec<(String, String)>, Vec<String>) {
        let s = strip_comments(src);
        let mut out = Vec::new();
        let mut at = 0;
        while let Some(off) = s[at..].find("#[derive(") {
            let start = at + off;
            let derive = balanced(&s, start + 1, '[', ']');
            at = start + 1 + derive.len();
            if !idents(derive).contains(&"Serialize") {
                continue;
            }
            // Skip the attributes between the derive and the item.
            let mut i = at;
            loop {
                let rest = &s[i..];
                let trimmed = rest.trim_start();
                i += rest.len() - trimmed.len();
                if trimmed.starts_with("#[") {
                    i += 1 + balanced(&s, i + 1, '[', ']').len();
                } else {
                    break;
                }
            }
            let head_end = s[i..].find(['{', '(', ';']).map_or(s.len(), |o| i + o);
            let head = idents(&s[i..head_end]);
            let Some(kw) = head.iter().position(|w| *w == "struct" || *w == "enum") else {
                continue;
            };
            let name = head.get(kw + 1).copied().unwrap_or_default().to_owned();
            let body = match s[head_end..].chars().next() {
                Some('{') => balanced(&s, head_end, '{', '}'),
                Some('(') => balanced(&s, head_end, '(', ')'),
                _ => "",
            };
            out.push((name, body.to_owned()));
        }
        let impls = s
            .lines()
            .filter(|l| {
                let w = idents(l);
                w.first() == Some(&"impl") && w.contains(&"Serialize") && w.contains(&"for")
            })
            .map(str::to_owned)
            .collect();
        (out, impls)
    }

    /// One module's violations (a serialised type naming a secret type, a
    /// value field outside the allowlist, a hand-written `Serialize` impl),
    /// and the allowlisted fields it has.
    fn violations(file: &str, src: &str) -> (Vec<String>, Vec<(String, String)>) {
        let (types, impls) = serialize_types(src);
        let mut bad: Vec<String> = impls
            .iter()
            .map(|l| format!("{file}: hand-written Serialize impl `{}`", l.trim()))
            .collect();
        // Anywhere in the file: a secret type renamed (`use … as …`) or
        // aliased (`type … = …`) would slip past the name check.
        let stripped = strip_comments(src);
        let words = idents(&stripped);
        for w in words.windows(3) {
            if SECRET_TYPES.contains(&w[0]) && w[1] == "as" {
                bad.push(format!("{file}: `{}` renamed to `{}`", w[0], w[2]));
            }
        }
        for line in stripped.lines() {
            let w = idents(line);
            if let Some(at) = w.iter().position(|x| *x == "type")
                && line.contains('=')
                && let Some(t) = w[at..].iter().find(|x| SECRET_TYPES.contains(x))
            {
                bad.push(format!("{file}: a type alias of `{t}`"));
            }
        }
        let mut allowed_seen = Vec::new();
        for (name, body) in &types {
            for w in idents(body) {
                if SECRET_TYPES.contains(&w) {
                    bad.push(format!("{file}: `{name}` names `{w}`"));
                }
            }
            // A field is `ident:` at the start of a line of the body.
            for line in body.lines() {
                let l = line.trim_start();
                // `#[serde(rename = "value")]` names the field on the wire.
                if let Some((_, rest)) = l.split_once("rename =")
                    && let Some(wire) = rest.split('"').nth(1)
                    && VALUE_FIELDS.contains(&wire)
                {
                    bad.push(format!("{file}: `{name}` renames a field to `{wire}`"));
                }
                // Any visibility: `pub`, `pub(crate)`, `pub(in …)`.
                let l = match l.strip_prefix("pub(") {
                    Some(rest) => rest.split_once(')').map_or(rest, |x| x.1).trim_start(),
                    None => l,
                };
                let l = l.strip_prefix("pub ").unwrap_or(l);
                let Some((field, _)) = l.split_once(':') else {
                    continue;
                };
                let field = field.trim();
                if !VALUE_FIELDS.contains(&field) {
                    continue;
                }
                if VALUE_ALLOWED.contains(&(name.as_str(), field)) {
                    allowed_seen.push((name.clone(), field.to_owned()));
                } else {
                    bad.push(format!("{file}: `{name}.{field}` would carry a value"));
                }
            }
        }
        (bad, allowed_seen)
    }

    /// Spec §5 / plan "Secret hygiene": route modules never serialise a
    /// plaintext model type, and only the two allowlisted DTOs carry a value.
    #[test]
    fn route_dtos_never_serialize_secret_types() {
        fn rust_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
            let mut out = Vec::new();
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    out.extend(rust_files(&p));
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
            out
        }
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/routes/vault");
        let mut files = rust_files(&dir);
        files.sort();
        assert!(files.len() >= 10, "route modules not found in {dir:?}");
        let mut bad = Vec::new();
        let mut allowed_seen = Vec::new();
        let mut serialised = 0;
        for f in &files {
            let src = std::fs::read_to_string(f).unwrap();
            let name = f.strip_prefix(&dir).unwrap().display().to_string();
            serialised += serialize_types(&src).0.len();
            let (b, a) = violations(&name, &src);
            bad.extend(b);
            allowed_seen.extend(a);
        }
        assert!(bad.is_empty(), "{bad:#?}");
        // Not vacuous: the scan sees the DTOs, and both exceptions still
        // exist (drop one from the list when its field goes away).
        assert!(serialised >= 15, "only {serialised} Serialize types found");
        for (t, f) in VALUE_ALLOWED {
            assert!(
                allowed_seen.contains(&((*t).to_owned(), (*f).to_owned())),
                "{t}.{f} not found"
            );
        }
    }

    #[test]
    fn dto_scan_flags_a_secret_type() {
        // Built from pieces, so this file's own scan never sees a type here.
        let derive = ["#[derive(Debug, ", "Serialize)]"].concat();
        let imp = ["im", "pl serde::Serialize for"].concat();
        let src = format!(
            "{derive}\n#[serde(rename_all = \"snake_case\")]\npub struct Leaky {{\n    pub v: Vec<aio_ops_secrets::SecretValue>,\n    pub value: String,\n}}\n\
             {derive}\npub struct Kit(pub Key32);\n\
             #[derive(Deserialize)]\npub struct In {{ pub value: SecretValue }}\n\
             {imp} Other {{}}\n"
        );
        let (bad, _) = violations("x.rs", &src);
        // A `//` inside a string does not hide the type that follows it.
        let url = format!(
            "{derive}\n#[schema(example = \"https://ops.example.com\")]\npub struct Url {{\n    pub value: String,\n}}\n"
        );
        assert_eq!(
            violations("u.rs", &url).0,
            ["u.rs: `Url.value` would carry a value"]
        );
        // A rename, an alias, a wire rename and a `pub(in …)` field.
        let alias = ["Key", "32 as Plain"].concat();
        let ty = ["ty", "pe Hidden = Secret", "Value;"].concat();
        let sneaky = format!(
            "use aio_ops_vault::crypto::{alias};\n{ty}\n{derive}\npub struct Wire {{\n    #[serde(rename = \"value\")]\n    pub text: String,\n    pub(in crate::routes) plaintext: String,\n}}\n"
        );
        assert_eq!(
            violations("s.rs", &sneaky).0,
            [
                "s.rs: `Key32` renamed to `Plain`",
                "s.rs: a type alias of `SecretValue`",
                "s.rs: `Wire` renames a field to `value`",
                "s.rs: `Wire.plaintext` would carry a value",
            ]
        );
        assert_eq!(
            bad,
            [
                "x.rs: hand-written Serialize impl `impl serde::Serialize for Other {}`",
                "x.rs: `Leaky` names `SecretValue`",
                "x.rs: `Leaky.value` would carry a value",
                "x.rs: `Kit` names `Key32`",
            ],
            "{bad:#?}"
        );
    }
}
