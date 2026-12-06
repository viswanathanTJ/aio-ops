//! Argon2id password hashing.

use std::sync::Arc;

use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version, password_hash};
use tokio::{sync::Semaphore, task};
use zeroize::Zeroizing;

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

    pub(crate) async fn run<T, F>(&self, f: F) -> Result<T, AuthError>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        // The permit moves into the blocking closure: a dropped caller (client
        // hang-up) must not free it while the 64 MiB hash is still running.
        let permit = Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .map_err(|e| AuthError::Crypto(e.to_string()))?;
        task::spawn_blocking(move || {
            let _permit = permit;
            f()
        })
        .await
        .map_err(|e| AuthError::Crypto(format!("hashing task failed: {e}")))
    }

    /// The PHC string for `pw` under a fresh random salt.
    pub async fn hash(&self, pw: &str) -> Result<String, AuthError> {
        let pw = Zeroizing::new(pw.to_owned());
        self.run(move || argon2().hash_password(pw.as_bytes()).map(|h| h.to_string()))
            .await?
            .map_err(crypto)
    }

    /// `true` when `pw` matches `phc`. A malformed `phc` is a `Crypto` error.
    pub async fn verify(&self, pw: &str, phc: &str) -> Result<bool, AuthError> {
        let (pw, phc) = (Zeroizing::new(pw.to_owned()), phc.to_owned());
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

    #[tokio::test]
    async fn permit_is_held_until_the_blocking_work_ends_even_if_the_caller_is_dropped() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        let pw = Passwords::new();
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Arc::new(std::sync::Mutex::new(release_rx));

        // Six callers; each is dropped as soon as its work has started.
        for _ in 0..6 {
            let (pw, running, peak, rx) = (
                pw.clone(),
                running.clone(),
                peak.clone(),
                release_rx.clone(),
            );
            let fut = pw.run(move || {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                let _ = rx.lock().unwrap().recv();
                running.fetch_sub(1, Ordering::SeqCst);
            });
            let _ = tokio::time::timeout(Duration::from_millis(100), fut).await;
        }
        assert_eq!(pw.permits.available_permits(), 0, "both permits still held");
        assert_eq!(running.load(Ordering::SeqCst), 2);
        for _ in 0..6 {
            let _ = release_tx.send(());
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while pw.permits.available_permits() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("permits come back once the work ends");
        assert!(
            peak.load(Ordering::SeqCst) <= 2,
            "never more than two at once"
        );
    }

    #[tokio::test]
    async fn permit_held_until_hash_completes_after_cancel() {
        use std::time::Duration;

        let pw = Passwords::new();
        // Cancel the caller right after the blocking hash has started.
        let cancelled =
            tokio::time::timeout(Duration::from_millis(5), pw.hash("a long enough password")).await;
        assert!(cancelled.is_err(), "the hash outlives the 5 ms timeout");
        assert_eq!(
            pw.permits.available_permits(),
            1,
            "the cancelled hash still holds its permit"
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            while pw.permits.available_permits() < 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the permit returns when the blocking task ends");
    }

    #[test]
    fn dummy_phc_parses_and_costs_the_same() {
        // A parse error would make dummy_verify return at once and leak timing.
        let err = argon2()
            .verify_password(b"x", DUMMY_PHC)
            .expect_err("the dummy password is unknown");
        assert_eq!(err, password_hash::Error::PasswordInvalid);
    }
}
