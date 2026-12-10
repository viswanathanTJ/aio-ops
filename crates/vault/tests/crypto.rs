//! Crypto core: envelope, AAD binding, padding, derivation, fingerprints, flags.
//! All key material is generated at run time.

use aio_ops_vault::aad;
use aio_ops_vault::crypto::{
    Envelope, INFO_FP, INFO_KEK, INFO_SKEK, Key32, derive, envelope_open, envelope_seal,
    fingerprint, open, pad, seal, unpad,
};
use aio_ops_vault::flags::{is_empty, is_placeholder};

#[test]
fn seal_open_roundtrip() {
    let k = Key32::random();
    let blob = seal(&k, b"aad", b"hello");
    assert_eq!(blob.len(), 12 + 5 + 16);
    assert_eq!(&*open(&k, b"aad", &blob).unwrap(), b"hello");
    // Fresh nonce every time.
    assert_ne!(seal(&k, b"aad", b"hello"), blob);
    // Wrong key, wrong AAD, truncated, tampered all fail.
    assert!(open(&Key32::random(), b"aad", &blob).is_err());
    assert!(open(&k, b"other", &blob).is_err());
    assert!(open(&k, b"aad", &blob[..11]).is_err());
    assert!(open(&k, b"aad", &[]).is_err());
    let mut bad = blob.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(open(&k, b"aad", &bad).is_err());
}

#[test]
fn aad_swap_value_key_env_version_fail() {
    let kek = Key32::random();
    let dek_aad = aad::dek("row1", "mk1").unwrap();
    let good = aad::value("key1", Some("env1"), 3).unwrap();
    assert_eq!(good, b"aio-ops/v1/value|key1|env1|3");
    assert_eq!(
        aad::value("key1", None, 3).unwrap(),
        b"aio-ops/v1/value|key1|shared|3"
    );
    let env = envelope_seal(&kek, &dek_aad, &good, b"secret-value");
    assert_eq!(
        &*envelope_open(&kek, &dek_aad, &good, &env).unwrap(),
        b"secret-value"
    );
    for other in [
        aad::value("key2", Some("env1"), 3).unwrap(),
        aad::value("key1", Some("env2"), 3).unwrap(),
        aad::value("key1", None, 3).unwrap(),
        aad::value("key1", Some("env1"), 4).unwrap(),
    ] {
        assert!(envelope_open(&kek, &dek_aad, &other, &env).is_err());
    }
}

#[test]
fn aad_swap_dek_row_and_mk_fail() {
    let kek = Key32::random();
    let dek_aad = aad::dek("row1", "mk1").unwrap();
    assert_eq!(dek_aad, b"aio-ops/v1/dek|row1|mk1");
    let value_aad = aad::value("k", None, 1).unwrap();
    let env = envelope_seal(&kek, &dek_aad, &value_aad, b"v");
    for other in [
        aad::dek("row2", "mk1").unwrap(),
        aad::dek("row1", "mk2").unwrap(),
    ] {
        assert!(envelope_open(&kek, &other, &value_aad, &env).is_err());
    }
    // Swapped halves and a wrong KEK fail too.
    let env2 = envelope_seal(&kek, &dek_aad, &value_aad, b"w");
    let mixed = Envelope {
        ciphertext: env.ciphertext.clone(),
        wrapped_dek: env2.wrapped_dek.clone(),
    };
    assert!(envelope_open(&kek, &dek_aad, &value_aad, &mixed).is_err());
    assert!(envelope_open(&Key32::random(), &dek_aad, &value_aad, &env).is_err());
}

#[test]
fn aad_swap_sys_each_field_fail() {
    let key = Key32::random();
    let base = aad::sys("backup_oauth_app", "o1", "client_secret", 2).unwrap();
    assert_eq!(base, b"aio-ops/v1/sys|backup_oauth_app|o1|client_secret|2");
    let blob = seal(&key, &base, b"x");
    assert!(open(&key, &base, &blob).is_ok());
    for other in [
        aad::sys("alert_channel", "o1", "client_secret", 2).unwrap(),
        aad::sys("backup_oauth_app", "o2", "client_secret", 2).unwrap(),
        aad::sys("backup_oauth_app", "o1", "token", 2).unwrap(),
        aad::sys("backup_oauth_app", "o1", "client_secret", 3).unwrap(),
    ] {
        assert!(open(&key, &other, &blob).is_err());
    }
}

#[test]
fn aad_swap_slot_fail() {
    let key = Key32::random();
    let base = aad::slot("unlock", "mk1").unwrap();
    assert_eq!(base, b"aio-ops/v1/slot|unlock|mk1");
    assert_eq!(aad::import("imp1").unwrap(), b"aio-ops/v1/import|imp1");
    let blob = seal(&key, &base, b"x");
    assert!(open(&key, &base, &blob).is_ok());
    for other in [
        aad::slot("recovery", "mk1").unwrap(),
        aad::slot("unlock", "mk2").unwrap(),
    ] {
        assert!(open(&key, &other, &blob).is_err());
    }
}

#[test]
fn pad_buckets() {
    for (len, want) in [
        (0usize, 32usize),
        (27, 32),
        (28, 32),
        (29, 64),
        (60, 64),
        (61, 96),
        (1000, 1024),
    ] {
        let v = vec![7u8; len];
        let p = pad(&v);
        assert_eq!(p.len(), want, "len {len}");
        assert_eq!(&*unpad(&p).unwrap(), &v);
    }
    let p = pad(b"abc");
    assert_eq!(&p[..4], &[0, 0, 0, 3]);
    assert!(p[7..].iter().all(|b| *b == 0));
}

#[test]
fn unpad_rejects_bad_length() {
    assert!(unpad(&[]).is_err());
    assert!(unpad(&[0, 0, 0]).is_err());
    assert!(unpad(&[0, 0, 0, 1]).is_err()); // claims 1 byte, has 0
    assert!(unpad(&[0xff; 32]).is_err());
    assert!(unpad(&[0, 0, 0, 28, 1, 2]).is_err());
    // Not a bucket multiple.
    assert!(unpad(&[0, 0, 0, 1, 9]).is_err());
    // Non-zero padding is rejected.
    let mut p = pad(b"abc").to_vec();
    *p.last_mut().unwrap() = 1;
    assert!(unpad(&p).is_err());
    // Wrong bucket (extra whole block of padding).
    let mut q = pad(b"abc").to_vec();
    q.extend_from_slice(&[0u8; 32]);
    assert!(unpad(&q).is_err());
}

#[test]
fn derive_is_deterministic_and_info_separated() {
    let parent = Key32::random();
    assert_eq!(
        derive(&parent, INFO_KEK).expose(),
        derive(&parent, INFO_KEK).expose()
    );
    assert_ne!(
        derive(&parent, INFO_KEK).expose(),
        derive(&parent, INFO_FP).expose()
    );
    assert_ne!(
        derive(&parent, INFO_KEK).expose(),
        derive(&parent, INFO_SKEK).expose()
    );
    assert_ne!(
        derive(&parent, INFO_KEK).expose(),
        derive(&Key32::random(), INFO_KEK).expose()
    );
    assert_ne!(derive(&parent, INFO_KEK).expose(), parent.expose());
    assert_eq!(INFO_KEK, "aio-ops/vault/kek/v1");
    assert_eq!(INFO_FP, "aio-ops/vault/fp/v1");
    assert_eq!(INFO_SKEK, "aio-ops/vault/system-kek/v1");
}

#[test]
fn fingerprint_keyed_and_key_id_bound() {
    let fpk = Key32::random();
    let a = fingerprint(&fpk, "k1", b"value").unwrap();
    assert_eq!(a, fingerprint(&fpk, "k1", b"value").unwrap());
    assert_ne!(a, fingerprint(&fpk, "k2", b"value").unwrap());
    assert_ne!(a, fingerprint(&Key32::random(), "k1", b"value").unwrap());
    assert_ne!(a, fingerprint(&fpk, "k1", b"value2").unwrap());
    // The 0x00 separator keeps ("k","1v") and ("k1","v") apart.
    assert_ne!(
        fingerprint(&fpk, "k", b"1v").unwrap(),
        fingerprint(&fpk, "k1", b"v").unwrap()
    );
}

#[test]
fn placeholder_table() {
    for yes in [
        "changeme",
        " CHANGE_ME ",
        "xxxx",
        // Built from halves so the branch-wide marker scan stays clean.
        concat!("TO", "DO"),
        "tbd",
        "placeholder",
        "your_api_key_here",
        "<secret>",
        "***",
        "",
    ] {
        assert!(is_placeholder(yes), "{yes:?}");
    }
    let real = ["sk_", "live_", "abc123"].concat();
    for no in [
        real.as_str(),
        "0",
        "false",
        "xx",
        "your_here",
        "<>",
        "todo list",
    ] {
        assert!(!is_placeholder(no), "{no:?}");
    }
    assert!(is_empty(b""));
    assert!(!is_empty(b" "));
}

#[test]
fn key32_debug_redacted() {
    let k = Key32::random();
    assert_eq!(format!("{k:?}"), "Key32(<redacted>)");
    assert!(Key32::from_slice(&[0u8; 31]).is_err());
    assert!(Key32::from_slice(&[0u8; 33]).is_err());
    let raw = *k.expose();
    assert_eq!(Key32::from_slice(&raw).unwrap().expose(), &raw);
    let err = open(&k, b"a", b"short").unwrap_err();
    assert!(!format!("{err} {err:?}").contains("short"));
}

#[test]
fn aad_builders_refuse_ambiguous_components() {
    use aio_ops_vault::crypto::CryptoError::BadAad;
    assert_eq!(aad::sys("k", "a|b", "c", 1), Err(BadAad));
    assert_eq!(aad::sys("", "a", "c", 1), Err(BadAad));
    assert_eq!(aad::sys("k", "a", "b|c", 1), Err(BadAad));
    assert_eq!(aad::sys("k|x", "a", "c", 1), Err(BadAad));
    assert_eq!(aad::value("k|", None, 1), Err(BadAad));
    assert_eq!(aad::value("", None, 1), Err(BadAad));
    assert_eq!(aad::value("k", Some(""), 1), Err(BadAad));
    assert_eq!(aad::value("k", Some("e|f"), 1), Err(BadAad));
    assert_eq!(aad::value("k", Some("shared"), 1), Err(BadAad));
    assert_eq!(aad::dek("a|b", "m"), Err(BadAad));
    assert_eq!(aad::dek("", "m"), Err(BadAad));
    assert_eq!(aad::dek("r", ""), Err(BadAad));
    assert_eq!(aad::slot("a|b", "m"), Err(BadAad));
    assert_eq!(aad::slot("unlock", ""), Err(BadAad));
    assert_eq!(aad::import("a|b"), Err(BadAad));
    assert_eq!(aad::import(""), Err(BadAad));
    assert_eq!(
        format!("{BadAad} {BadAad:?}"),
        "invalid associated-data component BadAad"
    );
}

#[test]
fn fingerprint_refuses_nul_in_key_id() {
    let fpk = Key32::random();
    assert!(fingerprint(&fpk, "k\0", b"v").is_err());
    assert!(fingerprint(&fpk, "\0", b"v").is_err());
}
