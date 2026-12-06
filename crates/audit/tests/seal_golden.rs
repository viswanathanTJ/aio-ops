//! A TOTP blob sealed by v0.0.1's `aio_ops_auth::seal::seal` must still open
//! through the generalised `open_with`. The constants were produced once at the
//! base commit and are never regenerated.

use std::os::unix::fs::PermissionsExt;

use aio_ops_audit::{LocalKey, open_with, seal_with};

/// Test-only local key (not a real key).
const KEY_HEX: &str = "a5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e";
/// The user id used as AAD.
const AAD: &[u8] = b"01HZZZZZZZZZZZZZZZZZZZZZZZ";
/// The sealed TOTP seed (the RFC 4226 / 6238 documentation example).
const PLAIN: &[u8] = b"JBSWY3DPEHPK3PXP";
/// `aio_ops_auth::seal::seal(key, AAD, PLAIN)` at v0.0.1.
const BLOB_HEX: &str =
    "9a734ff380f1a4f838c1aa5c29494224d6a8020cb664cc5ebf130847f905b31b624b76af00e81989911f5dc0";

fn key() -> (tempfile::TempDir, LocalKey) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("local.key");
    std::fs::write(&path, hex::decode(KEY_HEX).unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let key = LocalKey::load_or_create(&path).unwrap();
    (dir, key)
}

#[test]
fn v001_totp_blob_opens() {
    let (_d, key) = key();
    let blob = hex::decode(BLOB_HEX).unwrap();
    let plain = open_with(&key, "totp-seal/v1", AAD, &blob).unwrap();
    assert_eq!(&plain[..], PLAIN);
}

#[test]
fn label_and_aad_bind() {
    let (_d, key) = key();
    let blob = hex::decode(BLOB_HEX).unwrap();
    assert!(open_with(&key, "secret-store-stub/v1", AAD, &blob).is_err());
    assert!(open_with(&key, "totp-seal/v1", b"other-user", &blob).is_err());
    let mut tampered = blob.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(open_with(&key, "totp-seal/v1", AAD, &tampered).is_err());
    assert!(open_with(&key, "totp-seal/v1", AAD, &blob[..5]).is_err());

    let sealed = seal_with(&key, "secret-store-stub/v1", b"aad", b"value");
    assert_ne!(
        sealed,
        seal_with(&key, "secret-store-stub/v1", b"aad", b"value")
    );
    let opened = open_with(&key, "secret-store-stub/v1", b"aad", &sealed).unwrap();
    assert_eq!(&opened[..], b"value");
    assert!(open_with(&key, "totp-seal/v1", b"aad", &sealed).is_err());
}
