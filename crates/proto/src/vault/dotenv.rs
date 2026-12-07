// Owned by M3 (contracts §h). Other lanes: do not edit.
//! The `.env` codec (spec §7.5): a pure parser and renderer shared by the
//! Vault import and the root agent, fuzzed (`fuzz/fuzz_targets/dotenv.rs`).
//!
//! Accepted lines: `KEY=VALUE`, `export KEY=VALUE`, single-quoted values
//! (literal), double-quoted values (escapes `\n`, `\r`, `\t`, `\"`, `\\`; any
//! other backslash stays as written), `#` comments, blank lines and CRLF line
//! ends. An unquoted value ends at ` #` (an inline comment) and is trimmed.
//!
//! A line holding a NUL, or one this codec cannot read, is refused by line
//! number only: a value is never repeated in an error, and [`Entry`]'s
//! `Debug` hides it. A key given twice keeps its last value and is named in
//! [`Parsed::duplicates`].

use std::collections::{HashMap, HashSet};
use std::fmt;

use zeroize::Zeroizing;

/// One `KEY=VALUE` line that parsed.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub value: Zeroizing<String>,
    /// 1-based line number in the input.
    pub line: u32,
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("key", &self.key)
            .field("value", &"<redacted>")
            .field("line", &self.line)
            .finish()
    }
}

/// What [`parse`] read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    /// One per key (the last one given), in the order of their lines.
    pub entries: Vec<Entry>,
    /// Lines refused (a NUL, or not a `KEY=VALUE` line), ascending.
    pub refused: Vec<u32>,
    /// Keys given more than once, each named once, in first-repeat order.
    pub duplicates: Vec<String>,
}

/// Parses `.env` text. Never panics, whatever the input.
#[must_use]
pub fn parse(input: &str) -> Parsed {
    let mut slots: Vec<Option<Entry>> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut repeated: HashSet<String> = HashSet::new();
    let mut out = Parsed::default();
    for (i, raw) in input.split('\n').enumerate() {
        let line = u32::try_from(i.saturating_add(1)).unwrap_or(u32::MAX);
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if raw.contains('\0') {
            out.refused.push(line);
            continue;
        }
        let text = raw.trim_start();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let Some((key, value)) = parse_line(text) else {
            out.refused.push(line);
            continue;
        };
        if let Some(old) = index.insert(key.to_owned(), slots.len()) {
            // Last wins: the earlier value is dropped (and wiped) here.
            slots[old] = None;
            if repeated.insert(key.to_owned()) {
                out.duplicates.push(key.to_owned());
            }
        }
        slots.push(Some(Entry {
            key: key.to_owned(),
            value,
            line,
        }));
    }
    out.entries = slots.into_iter().flatten().collect();
    out
}

/// `[A-Za-z_][A-Za-z0-9_]*`, ASCII only.
fn valid_key(k: &str) -> bool {
    let b = k.as_bytes();
    b.split_first().is_some_and(|(first, rest)| {
        (first.is_ascii_alphabetic() || *first == b'_')
            && rest.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
    })
}

/// One non-blank, non-comment line (leading whitespace gone): its key and
/// value, or `None` when it cannot be read.
fn parse_line(text: &str) -> Option<(&str, Zeroizing<String>)> {
    let rest = match text.strip_prefix("export") {
        Some(r) if r.starts_with([' ', '\t']) => r.trim_start(),
        _ => text,
    };
    let (key, raw) = rest.split_once('=')?;
    let key = key.trim_end();
    if !valid_key(key) {
        return None;
    }
    let value = parse_value(raw)?;
    Some((key, value))
}

/// What may follow a closing quote: whitespace, then nothing or a comment.
fn tail_ok(rest: &str) -> bool {
    let r = rest.trim();
    r.is_empty() || r.starts_with('#')
}

fn parse_value(raw: &str) -> Option<Zeroizing<String>> {
    let trimmed = raw.trim_start();
    if let Some(body) = trimmed.strip_prefix('"') {
        // Reserve up front so the buffer never reallocates (and never
        // leaves an unwiped copy behind).
        let mut out = Zeroizing::new(String::with_capacity(body.len()));
        let mut chars = body.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => return tail_ok(&body[i + 1..]).then_some(out),
                '\\' => match chars.next()?.1 {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                },
                c => out.push(c),
            }
        }
        // No closing quote.
        return None;
    }
    if let Some(body) = trimmed.strip_prefix('\'') {
        let end = body.find('\'')?;
        return tail_ok(&body[end + 1..]).then(|| Zeroizing::new(body[..end].to_owned()));
    }
    // Unquoted: an inline comment starts at a `#` after whitespace.
    let mut cut = raw.len();
    let mut prev_space = false;
    for (i, c) in raw.char_indices() {
        if c == '#' && prev_space {
            cut = i;
            break;
        }
        prev_space = c.is_whitespace();
    }
    Some(Zeroizing::new(raw[..cut].trim().to_owned()))
}

/// Renders `entries` as `.env` text: keys sorted, every value double-quoted
/// and escaped, one line each with a `\n` end. [`parse`] reads it back to the
/// same pairs.
#[must_use]
pub fn render(entries: &[(String, String)]) -> String {
    let mut sorted: Vec<&(String, String)> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::new();
    for (k, v) in sorted {
        out.push_str(k);
        out.push_str("=\"");
        for c in v.chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                c => out.push(c),
            }
        }
        out.push_str("\"\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `(key, value, line)` of every entry.
    fn triples(p: &Parsed) -> Vec<(String, String, u32)> {
        p.entries
            .iter()
            .map(|e| (e.key.clone(), String::clone(&e.value), e.line))
            .collect()
    }

    fn t(k: &str, v: &str, line: u32) -> (String, String, u32) {
        (k.to_owned(), v.to_owned(), line)
    }

    /// A value built at run time, never a committed secret-looking literal.
    fn val(tag: &str) -> String {
        format!("{tag}-{}", 6 * 7)
    }

    #[test]
    fn dotenv_basic_forms() {
        let a = val("a");
        let text = [
            "# a comment".to_owned(),
            String::new(),
            format!("PLAIN={a}"),
            format!("SPACED = {a}  "),
            format!("SINGLE='{a} \\n kept'"),
            format!("DOUBLE=\"{a}\\n\\\"q\\\"\\\\\\t\""),
            "EMPTY=".to_owned(),
            "QUOTED_EMPTY=\"\"".to_owned(),
            format!("INLINE={a} # trailing note"),
            format!("HASH_IN={a}#kept"),
            format!("AFTER_QUOTE=\"{a}\"   # note"),
            format!("UNKNOWN_ESC=\"{a}\\x\""),
            format!("  INDENTED={a}"),
            format!("_UNDER={a}"),
            format!("EQUALS={a}=b=c"),
        ]
        .join("\n");
        let p = parse(&text);
        assert!(p.refused.is_empty(), "{:?}", p.refused);
        assert!(p.duplicates.is_empty());
        assert_eq!(
            triples(&p),
            vec![
                t("PLAIN", &a, 3),
                t("SPACED", &a, 4),
                t("SINGLE", &format!("{a} \\n kept"), 5),
                t("DOUBLE", &format!("{a}\n\"q\"\\\t"), 6),
                t("EMPTY", "", 7),
                t("QUOTED_EMPTY", "", 8),
                t("INLINE", &a, 9),
                t("HASH_IN", &format!("{a}#kept"), 10),
                t("AFTER_QUOTE", &a, 11),
                t("UNKNOWN_ESC", &format!("{a}\\x"), 12),
                t("INDENTED", &a, 13),
                t("_UNDER", &a, 14),
                t("EQUALS", &format!("{a}=b=c"), 15),
            ]
        );
    }

    #[test]
    fn dotenv_refusals() {
        let a = val("a");
        let text = [
            format!("GOOD={a}"),          // 1
            format!("NUL={a}\0x"),        // 2
            format!("={a}"),              // 3
            format!("1KEY={a}"),          // 4
            format!("OPEN=\"{a}"),        // 5
            format!("OPEN1='{a}"),        // 6
            "NO_EQUALS".to_owned(),       // 7
            format!("BAD-KEY={a}"),       // 8
            format!("TAIL=\"{a}\" junk"), // 9
            "\0".to_owned(),              // 10
            format!("export ={a}"),       // 11
            format!("LAST={a}"),          // 12
        ]
        .join("\n");
        let p = parse(&text);
        assert_eq!(p.refused, vec![2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        assert_eq!(triples(&p), vec![t("GOOD", &a, 1), t("LAST", &a, 12)]);
        // Nothing in the parse result's Debug holds a value.
        let debug = format!("{p:?}");
        assert!(!debug.contains(&a), "{debug}");
        assert!(debug.contains("<redacted>"));
        // Only refused lines: nothing parsed.
        let p = parse("\0\0\n\0");
        assert!(p.entries.is_empty());
        assert_eq!(p.refused, vec![1, 2]);
    }

    #[test]
    fn dotenv_crlf_and_export() {
        let a = val("a");
        let text = format!(
            "export FIRST={a}\r\n\r\n# c\r\nexport  SECOND=\"{a}\"\r\nTHIRD='{a}'\r\nexport=1\r\nexported={a}"
        );
        let p = parse(&text);
        assert!(p.refused.is_empty(), "{:?}", p.refused);
        assert_eq!(
            triples(&p),
            vec![
                t("FIRST", &a, 1),
                t("SECOND", &a, 4),
                t("THIRD", &a, 5),
                t("export", "1", 6),
                t("exported", &a, 7),
            ]
        );
    }

    #[test]
    fn dotenv_duplicates_last_wins() {
        let (a, b, c) = (val("a"), val("b"), val("c"));
        let text = format!("K={a}\nOTHER={b}\nK={b}\nK={c}\nO2={a}\nOTHER={a}");
        let p = parse(&text);
        assert_eq!(p.duplicates, vec!["K".to_owned(), "OTHER".to_owned()]);
        assert_eq!(
            triples(&p),
            vec![t("K", &c, 4), t("O2", &a, 5), t("OTHER", &a, 6)]
        );
    }

    #[test]
    fn render_sorts_quotes_and_escapes() {
        let a = val("a");
        let out = render(&[
            ("ZED".to_owned(), format!("{a}\n\"x\"\\\r")),
            ("ALPHA".to_owned(), String::new()),
        ]);
        assert_eq!(out, format!("ALPHA=\"\"\nZED=\"{a}\\n\\\"x\\\"\\\\\\r\"\n"));
        let back = parse(&out);
        assert_eq!(
            triples(&back),
            vec![t("ALPHA", "", 1), t("ZED", &format!("{a}\n\"x\"\\\r"), 2)]
        );
    }
}
