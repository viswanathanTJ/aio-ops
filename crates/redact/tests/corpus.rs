//! Corpus tests for `aio_ops_redact`. Every token below is an obviously fake
//! value; none is a real credential.

use aio_ops_redact::{KnownValues, redact, redact_all};
use proptest::prelude::*;
use zeroize::Zeroizing;

fn z(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.to_owned())
}

fn masked(input: &str, kind: &str, leaked: &str) {
    let out = redact(input);
    assert!(out.contains(&format!("[redacted:{kind}]")), "{kind}: {out}");
    assert!(!out.contains(leaked), "{kind} leaked {leaked}: {out}");
}

fn untouched(input: &str) {
    assert_eq!(redact(input), input);
    assert!(matches!(redact(input), std::borrow::Cow::Borrowed(_)));
}

#[test]
fn private_key_block() {
    let pem = "before\n-----BEGIN RSA PRIVATE KEY-----\nFAKEFAKEFAKE\nZmFrZWtleQ==\n-----END RSA PRIVATE KEY-----\nafter";
    masked(pem, "private-key", "FAKEFAKEFAKE");
    let out = redact(pem);
    assert!(out.starts_with("before\n") && out.ends_with("\nafter"));
    masked(
        "-----BEGIN PRIVATE KEY-----\nFAKEBODY\n-----END PRIVATE KEY-----",
        "private-key",
        "FAKEBODY",
    );
    masked(
        "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEBODY\n-----END OPENSSH PRIVATE KEY-----",
        "private-key",
        "FAKEBODY",
    );
}

#[test]
fn private_key_truncated_block_fails_closed() {
    masked(
        "-----BEGIN EC PRIVATE KEY-----\nFAKEBODYCUT",
        "private-key",
        "FAKEBODYCUT",
    );
}

#[test]
fn private_key_negative() {
    untouched("-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----");
    untouched("the words PRIVATE KEY alone are fine");
}

#[test]
fn authorization_header() {
    masked(
        "Authorization: Bearer fakebearertoken1234",
        "authorization",
        "fakebearertoken1234",
    );
    masked(
        "authorization: Basic ZmFrZTpmYWtl",
        "authorization",
        "ZmFrZTpmYWtl",
    );
    masked(
        "AUTHORIZATION=bearer fakebearertoken1234",
        "authorization",
        "fakebearertoken1234",
    );
    masked(
        r#"{"Authorization": "Bearer fakebearertoken1234"}"#,
        "authorization",
        "fakebearertoken1234",
    );
}

#[test]
fn authorization_negative() {
    untouched("Authorization: none");
    untouched("authorization failed for user");
}

#[test]
fn bearer_token_alone() {
    masked(
        "got Bearer fakebearer.token-1234 here",
        "bearer",
        "fakebearer",
    );
    untouched("the bearer of bad news");
    untouched("Bearer abc");
}

#[test]
fn url_userinfo() {
    let out = redact("connect postgres://admin:fakepass@db.example.com:5432/app now");
    assert!(
        !out.contains("fakepass") && !out.contains("admin:"),
        "{out}"
    );
    assert!(out.contains("postgres://[redacted:url-userinfo]@db.example.com:5432/app"));
    masked(
        "https://u:p%40ss@ops.example.com/x",
        "url-userinfo",
        "p%40ss",
    );
    masked(
        "redis://:fakepass@cache.example.com",
        "url-userinfo",
        "fakepass",
    );
}

#[test]
fn url_userinfo_negative() {
    untouched("https://ops.example.com:8443/path");
    untouched("mailto:someone@example.com");
    untouched("see https://ops.example.com/a@b");
}

#[test]
fn jwt() {
    // An unsigned, fake token ({"alg":"none"}.{"sub":"fake"}."fakesignature"),
    // joined at run time so secret scanners never see a whole token in source.
    let (header, payload, sig) = (
        "eyJhbGciOiJub25lIn0",
        "eyJzdWIiOiJmYWtlIn0",
        "ZmFrZXNpZ25hdHVyZQ",
    );
    let jwt = [header, payload, sig].join(".");
    masked(&format!("token seen {jwt} end"), "jwt", &jwt);
    masked(&format!("x {header}.{payload}. y"), "jwt", "eyJzdWIi");
    untouched("eyJ.not.ajwt");
    untouched("a.b.c");
}

#[test]
fn aws_keys() {
    masked(
        "key AKIAFAKEFAKEFAKE1234 id",
        "aws-key",
        "AKIAFAKEFAKEFAKE1234",
    );
    masked(
        "key ASIAFAKEFAKEFAKE1234",
        "aws-key",
        "ASIAFAKEFAKEFAKE1234",
    );
    untouched("AKIA is a prefix");
    untouched("AKIAshort");
}

#[test]
fn github_tokens() {
    for t in [
        "ghp_FAKEFAKEFAKEFAKEFAKE1234",
        "gho_FAKEFAKEFAKEFAKEFAKE1234",
        "ghu_FAKEFAKEFAKEFAKEFAKE1234",
        "ghs_FAKEFAKEFAKEFAKEFAKE1234",
        "ghr_FAKEFAKEFAKEFAKEFAKE1234",
        "github_pat_FAKEFAKEFAKEFAKE_FAKE1234",
    ] {
        masked(&format!("push with {t} ok"), "github-token", t);
    }
    untouched("ghp_short");
    untouched("ghx_FAKEFAKEFAKEFAKEFAKE1234");
}

#[test]
fn slack_tokens() {
    for t in [
        "xoxb-1111-2222-FAKEFAKE",
        "xoxa-1111-2222-FAKEFAKE",
        "xoxp-1111-2222-FAKEFAKE",
        "xoxr-1111-2222-FAKEFAKE",
    ] {
        masked(&format!("slack {t}"), "slack-token", t);
    }
    untouched("xoxz-1111-2222-FAKEFAKE");
    untouched("xoxb-1");
}

#[test]
fn stripe_keys() {
    masked("sk_live_FAKEFAKEFAKE1234", "stripe-key", "sk_live_FAKE");
    masked("rk_live_FAKEFAKEFAKE1234", "stripe-key", "rk_live_FAKE");
    untouched("sk_test_FAKEFAKEFAKE1234");
    untouched("sk_live_short");
}

#[test]
fn telegram_bot_tokens() {
    let t = "123456789:AAFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE1";
    masked(&format!("bot {t} up"), "telegram-token", t);
    untouched("12:34");
    untouched("2026-12-06T10:11:12 ok");
}

#[test]
fn key_value_forms() {
    for (input, leaked) in [
        ("password=hunter2fake", "hunter2fake"),
        ("PASSWORD: hunter2fake", "hunter2fake"),
        ("passwd = hunter2fake", "hunter2fake"),
        ("Secret=hunter2fake", "hunter2fake"),
        ("token=hunter2fake", "hunter2fake"),
        ("API_KEY=hunter2fake", "hunter2fake"),
        ("client_secret=hunter2fake", "hunter2fake"),
        (r#"{"password": "hunter2fake"}"#, "hunter2fake"),
        (r#"{"api_key":"hunter2fake"}"#, "hunter2fake"),
        ("token: 'hunter2fake'", "hunter2fake"),
    ] {
        masked(input, "kv", leaked);
    }
}

#[test]
fn key_value_keeps_key_and_rest() {
    let out = redact("user=bob password=hunter2fake host=ops.example.com");
    assert_eq!(out, "user=bob password=[redacted:kv] host=ops.example.com");
}

#[test]
fn key_value_negative() {
    untouched("password policy updated");
    untouched("tokens issued: 4");
    untouched("secretary=ann");
}

#[test]
fn redact_is_idempotent() {
    let input = "Authorization: Bearer fakebearertoken1234 password=hunter2fake postgres://a:b@h/x";
    let once = redact(input).into_owned();
    assert_eq!(redact(&once), once);
}

#[test]
fn clean_text_is_borrowed() {
    untouched("GET /healthz 200 3ms from 203.0.113.7");
}

#[test]
fn known_values_across_sources() {
    let kv = KnownValues::new();
    kv.replace_source("channel", vec![z("channel-secret-value")]);
    kv.replace_source("vault", vec![z("vault-secret-value")]);
    let out = kv.redact_known("a channel-secret-value b vault-secret-value c");
    assert_eq!(out, "a [redacted] b [redacted] c");
}

#[test]
fn replace_source_only_replaces_its_own_source() {
    let kv = KnownValues::new();
    kv.replace_source("channel", vec![z("channel-secret-value")]);
    kv.replace_source("vault", vec![z("vault-secret-value")]);
    kv.replace_source("vault", vec![z("vault-rotated-value")]);
    let out = kv.redact_known("channel-secret-value vault-secret-value vault-rotated-value");
    assert_eq!(out, "[redacted] vault-secret-value [redacted]");
    kv.replace_source("vault", vec![]);
    let out = kv.redact_known("channel-secret-value vault-rotated-value");
    assert_eq!(out, "[redacted] vault-rotated-value");
}

#[test]
fn short_values_are_ignored() {
    let kv = KnownValues::new();
    kv.replace_source("s", vec![z("1234567"), z("12345678")]);
    assert_eq!(kv.redact_known("1234567 12345678"), "1234567 [redacted]");
}

#[test]
fn no_values_is_borrowed_passthrough() {
    let kv = KnownValues::new();
    assert!(matches!(
        kv.redact_known("plain"),
        std::borrow::Cow::Borrowed("plain")
    ));
    kv.replace_source("s", vec![z("abcdefghij")]);
    assert!(matches!(
        kv.redact_known("plain"),
        std::borrow::Cow::Borrowed("plain")
    ));
}

#[test]
fn longest_match_wins() {
    let kv = KnownValues::new();
    kv.replace_source("s", vec![z("abcdefgh"), z("abcdefghijkl")]);
    assert_eq!(kv.redact_known("x abcdefghijkl y"), "x [redacted] y");
}

#[test]
fn global_is_shared_and_redact_all_combines() {
    // Unique value: other tests in this binary use their own instances.
    KnownValues::global().replace_source("corpus-test", vec![z("global-known-value-xyz")]);
    let out = redact_all("global-known-value-xyz password=hunter2fake");
    assert_eq!(out, "[redacted] password=[redacted:kv]");
    KnownValues::global().replace_source("corpus-test", vec![]);
}

#[test]
fn debug_never_prints_values() {
    let kv = KnownValues::new();
    kv.replace_source("s", vec![z("debug-secret-value")]);
    assert!(!format!("{kv:?}").contains("debug-secret-value"));
}

proptest! {
    #[test]
    fn output_never_contains_a_known_value(
        values in prop::collection::vec("[a-c0-9]{8,12}", 1..4),
        pieces in prop::collection::vec("[a-c0-9 ]{0,10}", 0..8),
    ) {
        // The replacement marker itself must not be mistaken for a leak.
        prop_assume!(values.iter().all(|v| !"[redacted]".contains(v.as_str())));
        let kv = KnownValues::new();
        kv.replace_source("p", values.iter().map(|v| z(v)).collect());
        let mut text = String::new();
        for (i, p) in pieces.iter().enumerate() {
            text.push_str(p);
            text.push_str(&values[i % values.len()]);
        }
        let out = kv.redact_known(&text);
        for v in &values {
            prop_assert!(!out.contains(v.as_str()), "leaked {v} in {out}");
        }
    }

    #[test]
    fn redact_never_panics(s in ".{0,200}") {
        let _ = redact(&s);
    }
}
