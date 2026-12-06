//! Argon2id password hashing.

use std::sync::Arc;

use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version, password_hash};
use tokio::{sync::Semaphore, task};

use crate::AuthError;

const MIN_LEN: usize = 12;
const MAX_LEN: usize = 256;

/// Argon2id with 64 MiB, 3 passes and one lane.
const M_COST_KIB: u32 = 65_536;
const T_COST: u32 = 3;
const P_COST: u32 = 1;

/// Hashes that burn the same time as a real one when no user matched. Made with
/// the parameters above; the password it encodes is not needed by anyone.
const DUMMY_PHC: &str = "$argon2id$v=19$m=65536,t=3,p=1$oG/+A0EoBki47TzPeWcZdw$NmrTbMawH+76PZHUEUdMaZNtb7ZHdwH0CA6wF/2EKDA";

/// Checks the length rules: 12 to 256 characters.
pub fn validate(pw: &str) -> Result<(), AuthError> {
    let chars = pw.chars().count();
    if chars < MIN_LEN {
        Err(AuthError::Validation(format!(
            "Use at least {MIN_LEN} characters."
        )))
    } else if chars > MAX_LEN {
        Err(AuthError::Validation(format!(
            "Use at most {MAX_LEN} characters."
        )))
    } else {
        Ok(())
    }
}

/// Password hashing and verification. Each call runs on a blocking thread and at
/// most two run at once, which bounds the 64 MiB each one allocates.
#[derive(Debug, Clone)]
pub struct Passwords {
    permits: Arc<Semaphore>,
}

impl Default for Passwords {
    fn default() -> Self {
        Self::new()
    }
}

fn argon2() -> Argon2<'static> {
    let params = Params::new(M_COST_KIB, T_COST, P_COST, None).expect("fixed Argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn crypto(e: password_hash::Error) -> AuthError {
    AuthError::Crypto(e.to_string())
}

impl Passwords {
    #[must_use]
    pub fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(2)),
        }
    }

    async fn run<T, F>(&self, f: F) -> Result<T, AuthError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|e| AuthError::Crypto(e.to_string()))?;
        task::spawn_blocking(f)
            .await
            .map_err(|e| AuthError::Crypto(format!("hashing task failed: {e}")))
    }

    /// The PHC string for `pw` under a fresh random salt.
    pub async fn hash(&self, pw: &str) -> Result<String, AuthError> {
        let pw = pw.to_owned();
        self.run(move || argon2().hash_password(pw.as_bytes()).map(|h| h.to_string()))
            .await?
            .map_err(crypto)
    }

    /// `true` when `pw` matches `phc`. A malformed `phc` is a `Crypto` error.
    pub async fn verify(&self, pw: &str, phc: &str) -> Result<bool, AuthError> {
        let (pw, phc) = (pw.to_owned(), phc.to_owned());
        let result = self
            .run(move || argon2().verify_password(pw.as_bytes(), phc.as_str()))
            .await?;
        match result {
            Ok(()) => Ok(true),
            Err(password_hash::Error::PasswordInvalid) => Ok(false),
            Err(e) => Err(crypto(e)),
        }
    }

    /// Spends the time of one verification, for sign-ins that matched no user.
    pub async fn dummy_verify(&self, pw: &str) {
        let _ = self.verify(pw, DUMMY_PHC).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dummy_phc_parses_and_costs_the_same() {
        // A parse error would make dummy_verify return at once and leak timing.
        let err = argon2()
            .verify_password(b"x", DUMMY_PHC)
            .expect_err("the dummy password is unknown");
        assert_eq!(err, password_hash::Error::PasswordInvalid);
    }
}
