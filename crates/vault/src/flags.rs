//! Value flags computed at write time, so listing and compare never decrypt.

/// True for an empty value.
#[must_use]
pub fn is_empty(v: &[u8]) -> bool {
    v.is_empty()
}

/// True when `v` looks like a placeholder rather than a real value (PRD 6.8 AC 2):
/// a case-insensitive match of the trimmed value against `changeme`, `change_me`,
/// `xxx+`, `todo`, `tbd`, `placeholder`, `your_*_here`, `<...>` or `***`; empty counts.
#[must_use]
pub fn is_placeholder(v: &str) -> bool {
    let t = v.trim().to_ascii_lowercase();
    if t.is_empty() {
        return true;
    }
    if matches!(
        t.as_str(),
        "changeme" | "change_me" | "todo" | "tbd" | "placeholder" | "***"
    ) {
        return true;
    }
    if t.len() >= 3 && t.bytes().all(|b| b == b'x') {
        return true;
    }
    if t.len() > "your__here".len() && t.starts_with("your_") && t.ends_with("_here") {
        return true;
    }
    t.len() > 2 && t.starts_with('<') && t.ends_with('>')
}
