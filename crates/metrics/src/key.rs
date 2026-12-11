//! Series keys: `<entity>.<field>`, split at the last dot.

/// Maximum key length in bytes.
pub const MAX_KEY_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error("series key is empty")]
    Empty,
    #[error("series key is {0} bytes, over the {MAX_KEY_BYTES} byte limit")]
    TooLong(usize),
    #[error("series key contains a control character")]
    Control,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Gauge,
    Rate,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Gauge => "gauge",
            Kind::Rate => "rate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SeriesKey(String);

impl SeriesKey {
    pub fn new(s: String) -> Result<Self, KeyError> {
        if s.is_empty() {
            return Err(KeyError::Empty);
        }
        if s.len() > MAX_KEY_BYTES {
            return Err(KeyError::TooLong(s.len()));
        }
        if s.chars().any(char::is_control) {
            return Err(KeyError::Control);
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Splits into `(entity, field)` at the last dot. A key with no dot is all
    /// entity with an empty field.
    pub fn split(&self) -> (&str, &str) {
        self.0.rsplit_once('.').unwrap_or((self.0.as_str(), ""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn series_key_parse_handles_dotted_names() {
        let k = SeriesKey::new("host.net.eth0.100.rx_bps".into()).unwrap();
        assert_eq!(k.split(), ("host.net.eth0.100", "rx_bps"));
        let k = SeriesKey::new("host.disk./var/lib/x.used_pct".into()).unwrap();
        assert_eq!(k.split(), ("host.disk./var/lib/x", "used_pct"));
    }

    #[test]
    fn key_over_256_bytes_rejected() {
        assert!(SeriesKey::new("a".repeat(256)).is_ok());
        assert_eq!(SeriesKey::new("a".repeat(257)), Err(KeyError::TooLong(257)));
        assert_eq!(SeriesKey::new(String::new()), Err(KeyError::Empty));
        assert_eq!(SeriesKey::new("a\nb".into()), Err(KeyError::Control));
    }
}
