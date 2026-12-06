//! One-time recovery codes: ten per set, shown as `XXXXX-XXXXX`, stored only as
//! `HMAC(local.key, "recovery/v1" ‖ user_id ‖ normalized_code)`.

use std::collections::BTreeSet;

use aio_ops_audit::LocalKey;
use aio_ops_db::sqlx::{self, SqliteConnection, SqlitePool};
use ulid::Ulid;

use crate::AuthError;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const CODE_LEN: usize = 10;
const SET_SIZE: usize = 10;

/// Ten distinct codes in the display form `XXXXX-XXXXX`.
///
/// # Panics
/// If the system cannot supply randomness.
#[must_use]
pub fn generate() -> Vec<String> {
    let mut codes = BTreeSet::new();
    let mut order = Vec::with_capacity(SET_SIZE);
    while order.len() < SET_SIZE {
        let mut bytes = [0u8; CODE_LEN];
        getrandom::fill(&mut bytes).expect("system randomness is available");
        // 32 symbols and a 5-bit mask: every symbol is equally likely.
        let raw: String = bytes
            .iter()
            .map(|b| char::from(ALPHABET[usize::from(b & 31)]))
            .collect();
        let code = format!("{}-{}", &raw[..5], &raw[5..]);
        if codes.insert(code.clone()) {
            order.push(code);
        }
    }
    order
}

/// Drops spaces and `-`, uppercases, and requires exactly ten characters of
/// `A–Z2–7`. `None` for anything else (including `0`, `1`, `8`, `9`).
#[must_use]
pub fn normalize(input: &str) -> Option<String> {
    let code: String = input
        .chars()
        .filter(|c| *c != ' ' && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (code.len() == CODE_LEN && code.bytes().all(|b| ALPHABET.contains(&b))).then_some(code)
}

fn hash(key: &LocalKey, user_id: &str, normalized: &str) -> [u8; 32] {
    key.hmac(&[b"recovery/v1", user_id.as_bytes(), normalized.as_bytes()])
}

/// Replaces the user's whole set with `codes`. Each code is normalised before
/// hashing, so the display form works at sign-in. Runs in one IMMEDIATE
/// transaction: the old set is gone exactly when the new one exists.
pub async fn replace(
    pool: &SqlitePool,
    key: &LocalKey,
    user_id: &str,
    codes: &[String],
    now: i64,
) -> Result<(), AuthError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    replace_in(&mut tx, key, user_id, codes, now).await?;
    tx.commit().await?;
    Ok(())
}

/// [`replace`] inside a transaction the caller owns, so the swap can commit
/// together with other writes.
pub async fn replace_in(
    db: &mut SqliteConnection,
    key: &LocalKey,
    user_id: &str,
    codes: &[String],
    _now: i64,
) -> Result<(), AuthError> {
    let hashes = codes
        .iter()
        .map(|c| {
            normalize(c)
                .map(|n| hash(key, user_id, &n))
                .ok_or_else(|| AuthError::Validation("not a recovery code".to_owned()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    sqlx::query!("DELETE FROM recovery_codes WHERE user_id = ?", user_id)
        .execute(&mut *db)
        .await?;
    for h in hashes {
        let id = Ulid::generate().to_string();
        let h = h.as_slice();
        sqlx::query!(
            "INSERT INTO recovery_codes (id, user_id, code_hash) VALUES (?, ?, ?)",
            id,
            user_id,
            h
        )
        .execute(&mut *db)
        .await?;
    }
    Ok(())
}

/// Spends the code. `true` only for the one caller whose conditional UPDATE
/// flipped `used_at`; an unknown, malformed or already used code is `false`.
pub async fn consume(
    db: &mut SqliteConnection,
    key: &LocalKey,
    user_id: &str,
    input: &str,
    now: i64,
) -> Result<bool, AuthError> {
    let Some(code) = normalize(input) else {
        return Ok(false);
    };
    let h = hash(key, user_id, &code);
    let h = h.as_slice();
    let updated = sqlx::query!(
        "UPDATE recovery_codes SET used_at = ? \
         WHERE user_id = ? AND code_hash = ? AND used_at IS NULL",
        now,
        user_id,
        h
    )
    .execute(db)
    .await?
    .rows_affected();
    Ok(updated == 1)
}

/// Unused codes left.
pub async fn remaining(db: &mut SqliteConnection, user_id: &str) -> Result<i64, AuthError> {
    Ok(sqlx::query_scalar!(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at IS NULL",
        user_id
    )
    .fetch_one(db)
    .await?)
}

pub async fn delete_all(db: &mut SqliteConnection, user_id: &str) -> Result<(), AuthError> {
    sqlx::query!("DELETE FROM recovery_codes WHERE user_id = ?", user_id)
        .execute(db)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_ten_unique_formatted() {
        let codes = generate();
        assert_eq!(codes.len(), 10);
        assert_eq!(codes.iter().collect::<BTreeSet<_>>().len(), 10);
        for c in &codes {
            assert_eq!(c.len(), 11);
            assert_eq!(c.as_bytes()[5], b'-');
            assert!(
                c.bytes()
                    .enumerate()
                    .all(|(i, b)| i == 5 || ALPHABET.contains(&b)),
                "{c}"
            );
        }
    }

    #[test]
    fn normalize_accepts_spacing_and_case() {
        assert_eq!(normalize("abcde-fg234").as_deref(), Some("ABCDEFG234"));
        assert_eq!(normalize(" ABCDE FG234 ").as_deref(), Some("ABCDEFG234"));
        assert_eq!(normalize("ABCDEFG234").as_deref(), Some("ABCDEFG234"));
        for bad in [
            "ABCDE-FG231",
            "ABCDE-FG230",
            "ABCDE-FG238",
            "ABCDE-FG23",
            "ABCDE-FG2345",
            "",
        ] {
            assert_eq!(normalize(bad), None, "{bad}");
        }
    }
}
