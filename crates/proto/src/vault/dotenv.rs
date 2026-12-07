// Owned by M3 (contracts §h). Other lanes: do not edit.
//! The `.env` codec (spec §7.5): a pure parser and renderer shared by the
//! Vault import and the root agent, fuzzed (`fuzz/fuzz_targets/dotenv.rs`).
//!
//! Accepted lines: `KEY=VALUE`, `export KEY=VALUE`, single-quoted values
//! (literal), double-quoted values (escapes `\n`, `\r`, `\t`, `\"`, `\\`; any
//! other backslash stays as written), `#` comments, blank lines and CRLF line
//! ends. An unquoted value ends at ` #` (an inline comment) and is trimmed.
//! A quoted value may span lines (a PEM key): the lines inside it are part
//! of the value, never read as lines of their own.
//!
//! A line holding a NUL, or one this codec cannot read, is refused by line
//! number only (a quote that never closes refuses every line from its
//! opening line to the end): a value is never repeated in an error, and [`Entry`]'s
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
    let lines: Vec<&str> = input
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut slots: Vec<Option<Entry>> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut repeated: HashSet<String> = HashSet::new();
    let mut out = Parsed::default();
    let mut i = 0;
    while i < lines.len() {
        let raw = lines[i];
        let first = i;
        i += 1;
        if raw.contains('\0') {
            out.refused.push(line_no(first));
            continue;
        }
        let text = raw.trim_start();
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let (key, value) = match parse_line(input, text) {
            Line::Entry(key, value) => (key, value),
            Line::Bad => {
                out.refused.push(line_no(first));
                continue;
            }
            Line::Open(key, mut value, mut quote) => {
                // The quote spans lines: no line inside it is read on its
                // own (that would turn part of a value into a key).
                let mut closed = None;
                while i < lines.len() {
                    let seg = lines[i];
                    i += 1;
                    if seg.contains('\0') {
                        break;
                    }
                    quote.line_break(&mut value);
                    if let Some(end) = quote.scan(seg, &mut value) {
                        closed = Some(&seg[end..]);
                        break;
                    }
                }
                match closed {
                    Some(tail) if tail_ok(tail) => (key, value),
                    _ => {
                        out.refused.extend((first..i).map(line_no));
                        continue;
                    }
                }
            }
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
            line: line_no(first),
        }));
    }
    out.entries = slots.into_iter().flatten().collect();
    out
}

/// The 1-based line number of the line at `index`, saturated.
fn line_no(index: usize) -> u32 {
    u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX)
}

/// `[A-Za-z_][A-Za-z0-9_]*`, ASCII only.
fn valid_key(k: &str) -> bool {
    let b = k.as_bytes();
    b.split_first().is_some_and(|(first, rest)| {
        (first.is_ascii_alphabetic() || *first == b'_')
            && rest.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
    })
}

/// What one line holds.
enum Line<'a> {
    Entry(&'a str, Zeroizing<String>),
    /// A quoted value that does not close on its line.
    Open(&'a str, Zeroizing<String>, Quote),
    Bad,
}

/// One non-blank, non-comment line of `input` (leading whitespace gone).
fn parse_line<'a>(input: &str, text: &'a str) -> Line<'a> {
    let rest = match text.strip_prefix("export") {
        Some(r) if r.starts_with([' ', '\t']) => r.trim_start(),
        _ => text,
    };
    let Some((key, raw)) = rest.split_once('=') else {
        return Line::Bad;
    };
    let key = key.trim_end();
    if !valid_key(key) {
        return Line::Bad;
    }
    let trimmed = raw.trim_start();
    let quote = match trimmed.chars().next() {
        Some('"') => Some(Quote::double()),
        Some('\'') => Some(Quote::single()),
        _ => None,
    };
    let Some(mut quote) = quote else {
        return Line::Entry(key, unquoted(raw));
    };
    let body = &trimmed[1..];
    // Reserve the rest of the input up front: a value never outgrows it, so
    // the buffer never reallocates (and never leaves an unwiped copy).
    let rest_len = input.len().saturating_sub(offset(input, body));
    let mut value = Zeroizing::new(String::with_capacity(rest_len));
    match quote.scan(body, &mut value) {
        Some(end) if tail_ok(&body[end..]) => Line::Entry(key, value),
        Some(_) => Line::Bad,
        None => Line::Open(key, value, quote),
    }
}

/// Where `part` (a slice of `input`) starts in `input`.
fn offset(input: &str, part: &str) -> usize {
    (part.as_ptr() as usize).saturating_sub(input.as_ptr() as usize)
}

/// What may follow a closing quote: whitespace, then nothing or a comment.
fn tail_ok(rest: &str) -> bool {
    let r = rest.trim();
    r.is_empty() || r.starts_with('#')
}

/// An unquoted value: an inline comment starts at a `#` after whitespace;
/// the rest is trimmed.
fn unquoted(raw: &str) -> Zeroizing<String> {
    let mut cut = raw.len();
    let mut prev_space = false;
    for (i, c) in raw.char_indices() {
        if c == '#' && prev_space {
            cut = i;
            break;
        }
        prev_space = c.is_whitespace();
    }
    Zeroizing::new(raw[..cut].trim().to_owned())
}

/// A quoted value being read, possibly over several lines.
struct Quote {
    /// `"` (escapes apply) or `'` (literal).
    mark: char,
    /// A backslash was the last character read.
    escape: bool,
}

impl Quote {
    fn double() -> Self {
        Self {
            mark: '"',
            escape: false,
        }
    }

    fn single() -> Self {
        Self {
            mark: '\'',
            escape: false,
        }
    }

    /// Appends the value characters of `seg` to `out`; the byte index just
    /// past the closing quote when it closes in `seg`.
    fn scan(&mut self, seg: &str, out: &mut String) -> Option<usize> {
        for (i, c) in seg.char_indices() {
            if self.mark == '\'' {
                if c == '\'' {
                    return Some(i + 1);
                }
                out.push(c);
                continue;
            }
            if self.escape {
                self.escape = false;
                match c {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
                continue;
            }
            match c {
                '\\' => self.escape = true,
                '"' => return Some(i + 1),
                c => out.push(c),
            }
        }
        None
    }

    /// The line break between two lines of a quoted value.
    fn line_break(&mut self, out: &mut String) {
        if self.escape {
            // A backslash before the break stays as written.
            self.escape = false;
            out.push('\\');
        }
        out.push('\n');
    }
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
            "NO_EQUALS".to_owned(),       // 5
            format!("BAD-KEY={a}"),       // 6
            format!("TAIL=\"{a}\" junk"), // 7
            "\0".to_owned(),              // 8
            format!("export ={a}"),       // 9
            format!("LAST={a}"),          // 10
        ]
        .join("\n");
        let p = parse(&text);
        assert_eq!(p.refused, vec![2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(triples(&p), vec![t("GOOD", &a, 1), t("LAST", &a, 10)]);
        // Nothing in the parse result's Debug holds a value.
        let debug = format!("{p:?}");
        assert!(!debug.contains(&a), "{debug}");
        assert!(debug.contains("<redacted>"));
        // Only refused lines: nothing parsed.
        let p = parse("\0\0\n\0");
        assert!(p.entries.is_empty());
        assert_eq!(p.refused, vec![1, 2]);
    }

    /// An unterminated quote refuses every line from its opening line to
    /// the end: no line inside it is read as a `KEY=VALUE` of its own.
    #[test]
    fn dotenv_unterminated_quote_refuses_to_the_end() {
        let a = val("a");
        for q in ['"', '\''] {
            let text = format!("GOOD={a}\nOPEN={q}{a}\nINSIDE={a}\n\nX={a}");
            let p = parse(&text);
            assert_eq!(p.refused, vec![2, 3, 4, 5], "{q}");
            assert_eq!(triples(&p), vec![t("GOOD", &a, 1)], "{q}");
        }
        // A NUL inside an open quote refuses the block up to that line.
        let p = parse(&format!("OPEN=\"{a}\nNUL\0\nAFTER={a}"));
        assert_eq!(p.refused, vec![1, 2]);
        assert_eq!(triples(&p), vec![t("AFTER", &a, 3)]);
        // Junk after a quote closing on a later line refuses the block.
        let p = parse(&format!("OPEN=\"{a}\nmore\" junk\nAFTER={a}"));
        assert_eq!(p.refused, vec![1, 2]);
        assert_eq!(triples(&p), vec![t("AFTER", &a, 3)]);
    }

    /// A quoted value over several lines (a PEM key) is one value; its
    /// lines never become keys (`abcd==` must not read as key `abcd`).
    #[test]
    fn dotenv_multiline_quoted_value() {
        let head = ["-----BEGIN ", "TEST", " BLOCK-----"].concat();
        let tail = ["-----END ", "TEST", " BLOCK-----"].concat();
        let body = format!("{}==", val("abcd").replace('-', ""));
        let text = format!(
            "PEM=\"{head}\r\n{body}\r\nKEY_LIKE={body}\r\n{tail}\"\r\nSINGLE='x\n{body}'  # c\nNEXT=1\nESC=\"a\\\nb\""
        );
        let p = parse(&text);
        assert!(p.refused.is_empty(), "{:?}", p.refused);
        assert_eq!(
            triples(&p),
            vec![
                t(
                    "PEM",
                    &format!("{head}\n{body}\nKEY_LIKE={body}\n{tail}"),
                    1
                ),
                t("SINGLE", &format!("x\n{body}"), 5),
                t("NEXT", "1", 7),
                t("ESC", "a\\\nb", 8),
            ]
        );
        // It renders on one line and reads back the same.
        let pairs: Vec<(String, String)> = p
            .entries
            .iter()
            .map(|e| (e.key.clone(), String::clone(&e.value)))
            .collect();
        let back = parse(&render(&pairs));
        let got: Vec<(String, String)> = back
            .entries
            .iter()
            .map(|e| (e.key.clone(), String::clone(&e.value)))
            .collect();
        let mut want = pairs;
        want.sort();
        assert_eq!(got, want);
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
