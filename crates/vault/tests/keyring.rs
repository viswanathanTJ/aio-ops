// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! Keyring slots, recovery kit codec and unlock key loading. Every key and kit is
//! generated at run time.

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use aio_ops_core::{Config, config::VaultConfig};
use aio_ops_db::sqlx::SqlitePool;
use aio_ops_vault::crypto::Key32;
use aio_ops_vault::keyring::{self, KeyringError, Slot};
use aio_ops_vault::kit::{KitError, decode_kit, encode_kit};
use aio_ops_vault::unlock::{UnlockKeyError, load_unlock_key};

async fn db() -> (tempfile::TempDir, SqlitePool) {
    let dir = tempfile::tempdir().unwrap();
    let pool = aio_ops_db::open(&dir.path().join("t.db")).await.unwrap();
    (dir, pool)
}

#[tokio::test]
async fn init_then_load_returns_same_keys() {
    let (_d, pool) = db().await;
    let uk = Key32::random();
    let mut c = pool.acquire().await.unwrap();
    assert!(keyring::load(&mut c, &uk).await.unwrap().is_none());
    let made = keyring::init(&mut c, &uk, 100, "system").await.unwrap();
    let loaded = keyring::load(&mut c, &uk).await.unwrap().unwrap();
    assert_eq!(made.verifier(), loaded.verifier());
    assert_eq!(made.mk_id(), loaded.mk_id());
    assert_eq!(made.sk_id(), loaded.sk_id());
    assert_eq!(made.skek().expose(), loaded.skek().expose());
    assert!(matches!(
        keyring::init(&mut c, &uk, 101, "system").await,
        Err(KeyringError::AlreadyInitialised)
    ));
}

/// Ruling C43: keyring rows without a meta row are damage; `init` refuses
/// rather than starting a second Vault over them.
#[tokio::test]
async fn init_refuses_leftover_keyring_rows() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    keyring::init(&mut c, &Key32::random(), 100, "system")
        .await
        .unwrap();
    aio_ops_db::sqlx::query("DELETE FROM vault_meta")
        .execute(&mut *c)
        .await
        .unwrap();
    assert!(matches!(
        keyring::init(&mut c, &Key32::random(), 101, "system").await,
        Err(KeyringError::Corrupt)
    ));
}

#[tokio::test]
async fn load_with_other_uk_is_wrong_unlock_key() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    keyring::init(&mut c, &Key32::random(), 100, "system")
        .await
        .unwrap();
    assert!(matches!(
        keyring::load(&mut c, &Key32::random()).await,
        Err(KeyringError::WrongUnlockKey)
    ));
}

#[tokio::test]
async fn recover_rewraps_under_new_uk() {
    let (_d, pool) = db().await;
    let (uk1, uk2, rk) = (Key32::random(), Key32::random(), Key32::random());
    let mut c = pool.acquire().await.unwrap();
    let keys = keyring::init(&mut c, &uk1, 100, "system").await.unwrap();
    keyring::add_recovery(&mut c, &keys, &rk, 110, "owner")
        .await
        .unwrap();
    assert!(matches!(
        keyring::recover(&mut c, &Key32::random(), &uk2, 120, "owner").await,
        Err(KeyringError::WrongRecoveryKey)
    ));
    let rec = keyring::recover(&mut c, &rk, &uk2, 120, "owner")
        .await
        .unwrap();
    assert_eq!(rec.verifier(), keys.verifier());
    let again = keyring::load(&mut c, &uk2).await.unwrap().unwrap();
    assert_eq!(again.verifier(), keys.verifier());
    assert!(matches!(
        keyring::load(&mut c, &uk1).await,
        Err(KeyringError::WrongUnlockKey)
    ));
}

#[tokio::test]
async fn rotate_unlock_rewraps_and_needs_the_current_key() {
    let (_d, pool) = db().await;
    let (uk1, uk2) = (Key32::random(), Key32::random());
    let mut c = pool.acquire().await.unwrap();
    assert!(
        keyring::rotate_unlock(&mut c, &uk1, &uk2, 90, "cli:root")
            .await
            .unwrap()
            .is_none(),
        "nothing to rotate without a vault"
    );
    let keys = keyring::init(&mut c, &uk1, 100, "system").await.unwrap();
    assert!(matches!(
        keyring::rotate_unlock(&mut c, &Key32::random(), &uk2, 110, "cli:root").await,
        Err(KeyringError::WrongUnlockKey)
    ));
    assert!(keyring::load(&mut c, &uk1).await.unwrap().is_some());
    let rotated = keyring::rotate_unlock(&mut c, &uk1, &uk2, 120, "cli:root")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rotated.verifier(), keys.verifier());
    let again = keyring::load(&mut c, &uk2).await.unwrap().unwrap();
    assert_eq!(again.skek().expose(), keys.skek().expose());
    assert!(matches!(
        keyring::load(&mut c, &uk1).await,
        Err(KeyringError::WrongUnlockKey)
    ));
}

#[tokio::test]
async fn recover_without_vault_is_not_set_up() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    assert!(matches!(
        keyring::recover(&mut c, &Key32::random(), &Key32::random(), 1, "x").await,
        Err(KeyringError::NotSetUp)
    ));
}

#[tokio::test]
async fn recover_without_recovery_slot_is_no_recovery_kit() {
    let (_d, pool) = db().await;
    let mut c = pool.acquire().await.unwrap();
    keyring::init(&mut c, &Key32::random(), 1, "x")
        .await
        .unwrap();
    assert!(matches!(
        keyring::recover(&mut c, &Key32::random(), &Key32::random(), 2, "x").await,
        Err(KeyringError::NoRecoveryKit)
    ));
}

#[tokio::test]
async fn half_a_recovery_slot_is_corrupt() {
    use aio_ops_vault::repo::keyring::{KeyKindTag, delete};
    let (_d, pool) = db().await;
    let (uk, rk) = (Key32::random(), Key32::random());
    let mut c = pool.acquire().await.unwrap();
    let keys = keyring::init(&mut c, &uk, 1, "x").await.unwrap();
    keyring::add_recovery(&mut c, &keys, &rk, 2, "x")
        .await
        .unwrap();
    delete(&mut c, Slot::Recovery, KeyKindTag::Sk)
        .await
        .unwrap();
    assert!(matches!(
        keyring::recover(&mut c, &rk, &Key32::random(), 3, "x").await,
        Err(KeyringError::Corrupt)
    ));
}

#[test]
fn kit_roundtrip_and_formatting() {
    let rk = Key32::random();
    let kit = encode_kit(&rk);
    let flat: String = kit.chars().filter(|c| *c != '-').collect();
    assert_eq!(flat.len(), 54);
    assert!(kit.split('-').all(|g| g.len() <= 4 && !g.is_empty()));
    assert_eq!(kit.split('-').count(), 14);
    assert_eq!(decode_kit(&kit).unwrap().expose(), rk.expose());
}

#[test]
fn kit_checksum_detects_typo() {
    let rk = Key32::random();
    let kit = encode_kit(&rk);
    let flat: Vec<char> = kit.chars().filter(|c| *c != '-').collect();
    let (mut total, mut caught) = (0u32, 0u32);
    // A 10-bit checksum can collide for a given substitution (about 1 in 1024), so
    // each one must be rejected or decode to a different key, and nearly all rejected.
    for pos in [0usize, 7, 25, 51, 52, 53] {
        for sub in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".chars() {
            if sub == flat[pos] {
                continue;
            }
            let mut v = flat.clone();
            v[pos] = sub;
            let typo: String = v.into_iter().collect();
            total += 1;
            match decode_kit(&typo) {
                Err(KitError::Checksum | KitError::Format) => caught += 1,
                Ok(k) => assert_ne!(k.expose(), rk.expose()),
            }
        }
    }
    assert!(caught * 100 > total * 95, "{caught}/{total}");
    assert_eq!(decode_kit("").unwrap_err(), KitError::Format);
    assert_eq!(
        decode_kit(&kit.replace('-', "")[1..]).unwrap_err(),
        KitError::Format
    );
    assert_eq!(
        decode_kit(&format!("{}!", *kit)).unwrap_err(),
        KitError::Format
    );
    // Non-ASCII input is refused as Format, even after 53 ASCII characters.
    let flat53: String = kit.replace('-', "").chars().take(53).collect();
    for tail in ["é", "\u{2019}"] {
        assert_eq!(
            decode_kit(&format!("{flat53}{tail}")).unwrap_err(),
            KitError::Format
        );
    }
    // Too long is refused as Format.
    assert_eq!(
        decode_kit(&format!("{}AAAA", *kit)).unwrap_err(),
        KitError::Format
    );
}

#[test]
fn kit_decode_ignores_case_spaces_hyphens() {
    let rk = Key32::random();
    let kit = encode_kit(&rk);
    let messy = kit.to_lowercase().replace('-', " ");
    assert_eq!(decode_kit(&messy).unwrap().expose(), rk.expose());
    let flat = format!(" {}\n", kit.replace('-', ""));
    assert_eq!(decode_kit(&flat).unwrap().expose(), rk.expose());
}

fn cfg(data_dir: &Path, key_file: Option<&Path>) -> Config {
    Config {
        data_dir: data_dir.to_owned(),
        vault: VaultConfig {
            unlock_key_file: key_file.map(Path::to_owned),
        },
        ..Config::default()
    }
}

fn write_key(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Neither the hex nor any 8-byte window of `key` (raw or lossy) appears in `shown`.
fn assert_no_key_bytes(shown: &str, key: &[u8; 32]) {
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!shown.contains(&hex));
    for w in key.windows(8) {
        let h: String = w.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!shown.to_lowercase().contains(&h));
        assert!(!shown.contains(String::from_utf8_lossy(w).as_ref()));
    }
}

#[test]
fn unlock_key_refusals() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let other = root.path().join("etc");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    let good = Key32::random();

    // Inside data_dir.
    let inside = data.join("uk");
    write_key(&inside, good.expose(), 0o600);
    assert!(matches!(
        load_unlock_key(&cfg(&data, Some(&inside)), None),
        Err(UnlockKeyError::InsideDataDir { .. })
    ));

    // A symlink outside data_dir that points into it.
    let link = other.join("link");
    symlink(&inside, &link).unwrap();
    assert!(matches!(
        load_unlock_key(&cfg(&data, Some(&link)), None),
        Err(UnlockKeyError::InsideDataDir { .. })
    ));

    // Group/other-accessible modes; the message never carries the key bytes.
    for mode in [0o644, 0o640, 0o604] {
        let loose = other.join("loose");
        write_key(&loose, good.expose(), mode);
        let err = load_unlock_key(&cfg(&data, Some(&loose)), None).unwrap_err();
        assert!(matches!(err, UnlockKeyError::TooOpen { .. }));
        assert_no_key_bytes(&format!("{err:?} {err}"), good.expose());
    }

    // Not a regular file.
    let err = load_unlock_key(&cfg(&data, Some(&other)), None).unwrap_err();
    assert!(matches!(err, UnlockKeyError::NotAFile { .. }));

    // Wrong sizes.
    for len in [0usize, 31, 33, 64] {
        let f = other.join("size");
        let bytes: Vec<u8> = good.expose().iter().copied().cycle().take(len).collect();
        write_key(&f, &bytes, 0o600);
        let err = load_unlock_key(&cfg(&data, Some(&f)), None).unwrap_err();
        assert!(matches!(err, UnlockKeyError::WrongSize { .. }), "{len}");
        assert_no_key_bytes(&format!("{err:?} {err}"), good.expose());
    }

    // Missing file is an I/O error, and messages never carry key bytes.
    let missing = other.join("missing");
    let err = load_unlock_key(&cfg(&data, Some(&missing)), None).unwrap_err();
    assert!(matches!(err, UnlockKeyError::Io { .. }));
    let f = other.join("ok");
    write_key(&f, good.expose(), 0o600);
    let shown = format!("{:?} {}", err, err);
    assert!(shown.contains("missing"));

    // The accepted case.
    let loaded = load_unlock_key(&cfg(&data, Some(&f)), None)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.expose(), good.expose());
}

#[test]
fn unlock_key_from_credentials_dir_wins() {
    let root = tempfile::tempdir().unwrap();
    let data = root.path().join("data");
    let creds = root.path().join("creds");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&creds).unwrap();
    let (from_creds, from_cfg) = (Key32::random(), Key32::random());
    write_key(&creds.join("aio-ops-vault"), from_creds.expose(), 0o600);
    let cfg_file = root.path().join("cfg.key");
    write_key(&cfg_file, from_cfg.expose(), 0o600);
    let c = cfg(&data, Some(&cfg_file));
    let got = load_unlock_key(&c, Some(&creds)).unwrap().unwrap();
    assert_eq!(got.expose(), from_creds.expose());

    // An empty credentials dir falls back to the config file.
    let empty = root.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let got = load_unlock_key(&c, Some(&empty)).unwrap().unwrap();
    assert_eq!(got.expose(), from_cfg.expose());

    // A wrong-size credential is refused, not skipped.
    write_key(&creds.join("aio-ops-vault"), &[1u8; 5], 0o600);
    assert!(matches!(
        load_unlock_key(&c, Some(&creds)),
        Err(UnlockKeyError::WrongSize { .. })
    ));
}

#[test]
fn no_key_configured_is_none() {
    let root = tempfile::tempdir().unwrap();
    let c = cfg(root.path(), None);
    assert!(load_unlock_key(&c, None).unwrap().is_none());
    assert!(load_unlock_key(&c, Some(root.path())).unwrap().is_none());
}
