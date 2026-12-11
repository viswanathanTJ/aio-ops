//! ULID ids for backup rows.

/// A fresh ULID string.
pub fn new_id() -> String {
    ulid::Ulid::generate().to_string()
}
