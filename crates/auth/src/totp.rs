//! TOTP seeds and codes (RFC 6238, SHA-1, 6 digits, 30 s) and the enrolment QR.

use qrcodegen::{QrCode, QrCodeEcc};
use totp_rs::{Algorithm, Builder, Secret, Totp};
use zeroize::Zeroizing;

const SEED_LEN: usize = 20;

/// A TOTP seed. Zeroized on drop; `Debug` never prints it.
pub struct TotpSecret(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TotpSecret(<redacted>)")
    }
}

impl TotpSecret {
    /// A fresh 20-byte seed.
    ///
    /// # Panics
    /// If the system cannot supply randomness.
    #[must_use]
    pub fn generate() -> Self {
        let mut bytes = vec![0u8; SEED_LEN];
        getrandom::fill(&mut bytes).expect("system randomness is available");
        Self(Zeroizing::new(bytes))
    }

    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// RFC 4648 base32 without padding, as authenticator apps expect.
    #[must_use]
    pub fn base32(&self) -> String {
        Secret::from(self.0.to_vec()).to_base32()
    }

    /// The `otpauth://` URI an authenticator app imports. `username` is a folded
    /// username, so it needs no escaping.
    #[must_use]
    pub fn otpauth_uri(&self, username: &str) -> String {
        format!(
            "otpauth://totp/AIO%20Ops:{username}?secret={}&issuer=AIO%20Ops\
             &algorithm=SHA1&digits=6&period=30",
            self.base32()
        )
    }

    fn totp(&self) -> Option<Totp> {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(self.0.to_vec())
            .build()
            .ok()
    }
}

/// The step a code is valid in, if `code` is right for `now_unix` give or take
/// one step and that step is newer than `last_step`. Pure: the caller must
/// persist the step with `users::record_totp_step`, which is what makes a code
/// single-use.
#[must_use]
pub fn verify_code(
    secret: &TotpSecret,
    code: &str,
    now_unix: i64,
    last_step: Option<i64>,
) -> Option<i64> {
    let now = u64::try_from(now_unix).ok()?;
    let step = i64::try_from(secret.totp()?.check(code, now)?).ok()?;
    last_step.is_none_or(|last| step > last).then_some(step)
}

/// The code valid at `unix_secs`. Test and enrolment aid; never log its output.
///
/// # Panics
/// If the seed is shorter than 128 bits or `unix_secs` is negative.
#[must_use]
pub fn code_at(secret: &TotpSecret, unix_secs: i64) -> String {
    let totp = secret.totp().expect("a seed of at least 16 bytes");
    let at = u64::try_from(unix_secs).expect("a time after 1970");
    totp.generate(at).to_string()
}

/// `data` as a QR code (error correction Medium) in one `<svg>` made of a
/// background `<rect>` and a single `<path>`. It carries no `style` attribute,
/// script or external reference, so it passes the strict CSP.
///
/// # Panics
/// If `data` is too long for a QR code (over 2331 bytes); callers pass short URIs.
#[must_use]
pub fn qr_svg(data: &str) -> String {
    const BORDER: i32 = 4;
    let qr = QrCode::encode_text(data, QrCodeEcc::Medium).expect("data fits a QR code");
    let size = qr.size();
    let dim = size + 2 * BORDER;
    let mut path = String::new();
    for y in 0..size {
        for x in 0..size {
            if qr.get_module(x, y) {
                if !path.is_empty() {
                    path.push(' ');
                }
                path.push_str(&format!("M{},{}h1v1h-1z", x + BORDER, y + BORDER));
            }
        }
    }
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {dim} {dim}\" \
         shape-rendering=\"crispEdges\">\
         <rect width=\"100%\" height=\"100%\" fill=\"#ffffff\"/>\
         <path d=\"{path}\" fill=\"#000000\"/></svg>"
    )
}
