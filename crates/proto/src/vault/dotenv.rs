// Owned by M3 (contracts §h). Other lanes: do not edit.
//! The `.env` codec (spec §7.5): a pure parser and renderer shared by the
//! Vault import and the root agent, fuzzed (`fuzz/fuzz_targets/dotenv.rs`).
//!
//! Accepted lines: `KEY=VALUE`, `export KEY=VALUE`, single-quoted values
//! (literal), double-quoted values (escapes `\n`, `\r`, `\t`, `\"`, `\\`; any
//! other backslash stays as written), `#` comments, blank lines and CRLF line
//! ends. An unquoted value ends at ` #` (an inline comment) and is trimmed.
//! A quoted value may span lines (a PEM key): the lines inside it are part
//! of the value, never read as lines of their own. An unquoted PEM block
//! (`-----BEGIN ` through `-----END `) is refused whole, and so is a value
//! that is only `=` padding, and so is a bare `KEY=` line right after a
//! refused line (the padded tail of a broken base64 value; elsewhere `KEY=`
//! is an empty value). A leading UTF-8 BOM is ignored, and a final line
//! break ends the last line (no empty line follows it).
//!
//! A line holding a NUL, or one this codec cannot read, is refused by line
//! number only (a quote that never closes refuses every line from its
//! opening line to the end; a NUL inside a quote refuses all its lines): a value is never repeated in an error, and [`Entry`]'s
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
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    // A final line break ends the last line; no empty line follows it.
    let body = input.strip_suffix('\n').unwrap_or(input);
    let lines: Vec<&str> = if input.is_empty() {
        Vec::new()
    } else {
        body.split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l))
            .collect()
    };
    let mut slots: Vec<Option<Entry>> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut repeated: HashSet<String> = HashSet::new();
    let mut out = Parsed::default();
    let mut i = 0;
    let mut after_refused = false;
    while i < lines.len() {
        let first = i;
        let (read, next) = read_entry(&lines, first);
        i = next;
        let read = read.filter(|r| {
            !(after_refused
                && r.as_ref()
                    .is_some_and(|(k, _)| base64_tail(lines[first], k)))
        });
        after_refused = read.is_none();
        let Some(read) = read else {
            out.refused.extend((first..next).map(line_no));
            continue;
        };
        let Some((key, value)) = read else {
            // A blank or comment line.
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
            line: line_no(first),
        }));
    }
    out.entries = slots.into_iter().flatten().collect();
    out
}

/// What [`read_entry`] read: `None` refuses the lines it consumed;
/// `Some(None)` is a blank or comment line.
type Read<'a> = Option<Option<(&'a str, Zeroizing<String>)>>;

/// Reads the entry starting at `lines[first]` and returns it with the index
/// of the line after it. A quoted value may span lines, and so may a PEM
/// block written without quotes (refused whole): no line inside a value is
/// ever read as a line of its own, which would turn part of a value into a
/// key. A NUL anywhere refuses everything the entry spans.
fn read_entry<'a>(lines: &[&'a str], first: usize) -> (Read<'a>, usize) {
    let raw = lines[first];
    let nul = raw.contains('\0');
    let text = raw.trim_start();
    if !nul && (text.is_empty() || text.starts_with('#')) {
        return (Some(None), first + 1);
    }
    let Some((key, raw_value)) = head(text) else {
        return (None, first + 1);
    };
    let trimmed = raw_value.trim_start();
    let mark = match trimmed.chars().next() {
        Some(c @ ('"' | '\'')) => c,
        _ => {
            if trimmed.starts_with(PEM_BEGIN) && !trimmed.contains(PEM_END) {
                // An unquoted PEM block: refuse it through its END line.
                let mut j = first + 1;
                while j < lines.len() {
                    j += 1;
                    if lines[j - 1].trim_start().starts_with(PEM_END) {
                        break;
                    }
                }
                return (None, j);
            }
            let value = unquoted(raw_value);
            // A lone `=` run is base64 padding from a broken multi-line value.
            if nul || (!value.is_empty() && value.chars().all(|c| c == '=')) {
                return (None, first + 1);
            }
            return (Some(Some((key, value))), first + 1);
        }
    };
    let body = &trimmed[1..];
    // Pass 1: where the quote closes and how long the value is, so the
    // buffer is allocated once at its exact size (never grown, never wiping
    // spare capacity).
    let mut len = 0usize;
    let mut q = Quote::new(mark);
    let mut last = first;
    let mut nul = nul;
    let mut end = q.scan(body, &mut len);
    while end.is_none() && last + 1 < lines.len() {
        last += 1;
        nul |= lines[last].contains('\0');
        q.line_break(&mut len);
        end = q.scan(lines[last], &mut len);
    }
    let next = last + 1;
    let Some(end) = end else {
        // Never closes: refuse to the end.
        return (None, next);
    };
    let tail = if last == first {
        &body[end..]
    } else {
        &lines[last][end..]
    };
    if nul || !tail_ok(tail) {
        return (None, next);
    }
    // Pass 2: the value itself.
    let mut value = Zeroizing::new(String::with_capacity(len));
    let mut q = Quote::new(mark);
    let _ = q.scan(body, &mut *value);
    for seg in &lines[first + 1..next] {
        q.line_break(&mut *value);
        let _ = q.scan(seg, &mut *value);
    }
    (Some(Some((key, value))), next)
}

/// An unquoted PEM block's first and last lines.
const PEM_BEGIN: &str = "-----BEGIN ";
const PEM_END: &str = "-----END ";

/// True when `line` is a bare `key=` (nothing else, not even spaces): right
/// after a refused line that is most likely the `=`-padded tail of a broken
/// base64 value, not a key with an empty value. Every key character is also
/// a base64url character, so any key counts (`_` included).
fn base64_tail(line: &str, key: &str) -> bool {
    line.strip_suffix('=') == Some(key)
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

/// The key and the raw value of `[export] KEY=VALUE` (leading whitespace
/// gone), or `None`.
fn head(text: &str) -> Option<(&str, &str)> {
    let rest = match text.strip_prefix("export") {
        Some(r) if r.starts_with([' ', '\t']) => r.trim_start(),
        _ => text,
    };
    let (key, raw) = rest.split_once('=')?;
    let key = key.trim_end();
    valid_key(key).then_some((key, raw))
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

/// Where a quoted value's characters go: counted (pass 1) or kept (pass 2).
trait Sink {
    fn put(&mut self, c: char);
}

impl Sink for usize {
    fn put(&mut self, c: char) {
        *self += c.len_utf8();
    }
}

impl Sink for String {
    fn put(&mut self, c: char) {
        self.push(c);
    }
}

/// A quoted value being read, possibly over several lines.
struct Quote {
    /// `"` (escapes apply) or `'` (literal).
    mark: char,
    /// A backslash was the last character read.
    escape: bool,
}

impl Quote {
    fn new(mark: char) -> Self {
        Self {
            mark,
            escape: false,
        }
    }

    /// Puts the value characters of `seg` into `out`; the byte index just
    /// past the closing quote when it closes in `seg`.
    fn scan(&mut self, seg: &str, out: &mut impl Sink) -> Option<usize> {
        for (i, c) in seg.char_indices() {
            if self.mark == '\'' {
                if c == '\'' {
                    return Some(i + 1);
                }
                out.put(c);
                continue;
            }
            if self.escape {
                self.escape = false;
                match c {
                    'n' => out.put('\n'),
                    'r' => out.put('\r'),
                    't' => out.put('\t'),
                    '"' => out.put('"'),
                    '\\' => out.put('\\'),
                    other => {
                        out.put('\\');
                        out.put(other);
                    }
                }
                continue;
            }
            match c {
                '\\' => self.escape = true,
                '"' => return Some(i + 1),
                c => out.put(c),
            }
        }
        None
    }

    /// The line break between two lines of a quoted value.
    fn line_break(&mut self, out: &mut impl Sink) {
        if self.escape {
            // A backslash before the break stays as written.
            self.escape = false;
            out.put('\\');
        }
        out.put('\n');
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
        // A NUL inside a quote refuses the whole quoted block, still read
        // to its closing quote (or the end) so no inner line becomes a key.
        let p = parse(&format!("OPEN=\"{a}\nNUL\0\nINSIDE={a}\"\nAFTER={a}"));
        assert_eq!(p.refused, vec![1, 2, 3]);
        assert_eq!(triples(&p), vec![t("AFTER", &a, 4)]);
        let p = parse(&format!("OPEN=\"{a}\nNUL\0\nINSIDE={a}"));
        assert_eq!(p.refused, vec![1, 2, 3]);
        assert!(p.entries.is_empty());
        // A NUL on the opening line too.
        let p = parse(&format!("OPEN=\"\0{a}\nINSIDE={a}\"\nAFTER={a}"));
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

    /// An unquoted PEM block is refused through its END line (or the end),
    /// and a value of only `=` padding is refused.
    #[test]
    fn dotenv_unquoted_pem_and_padding() {
        let a = val("a");
        let begin = ["-----BEGIN ", "TEST", " BLOCK-----"].concat();
        let end = ["-----END ", "TEST", " BLOCK-----"].concat();
        let text = format!("PEM={begin}\nabcd{a}\nk{a}==\n{end}\nAFTER={a}\nabcd==\nX====");
        let p = parse(&text);
        assert_eq!(p.refused, vec![1, 2, 3, 4, 6, 7]);
        assert_eq!(triples(&p), vec![t("AFTER", &a, 5)]);
        let p = parse(&format!("PEM={begin}\nINSIDE={a}"));
        assert_eq!(p.refused, vec![1, 2]);
        assert!(p.entries.is_empty());
        // Both markers on one line: only that line.
        let p = parse(&format!("PEM={begin} x {end}\nAFTER={a}"));
        assert_eq!(p.refused, Vec::<u32>::new());
        assert_eq!(p.entries.len(), 2);
    }

    /// A text ending in a line break has no line after it: a quote or PEM
    /// block left open on the last line refuses only real lines.
    #[test]
    fn dotenv_trailing_newline_is_no_line() {
        let a = val("a");
        let begin = ["-----BEGIN ", "TEST", " BLOCK-----"].concat();
        for end in ["\n", "\r\n"] {
            let p = parse(&format!("GOOD={a}{end}OPEN=\"{a}{end}"));
            assert_eq!(p.refused, vec![2], "{end:?}");
            assert_eq!(triples(&p), vec![t("GOOD", &a, 1)]);
            let p = parse(&format!("OPEN='{a}{end}INSIDE={a}{end}"));
            assert_eq!(p.refused, vec![1, 2], "{end:?}");
            let p = parse(&format!("OPEN=\"\0{a}{end}"));
            assert_eq!(p.refused, vec![1], "{end:?}");
            let p = parse(&format!("PEM={begin}{end}abcd{end}"));
            assert_eq!(p.refused, vec![1, 2], "{end:?}");
        }
        // A blank last line is a real line.
        let p = parse(&format!("OPEN=\"{a}\n\n"));
        assert_eq!(p.refused, vec![1, 2]);
        assert_eq!(parse("\n").refused, Vec::<u32>::new());
        assert_eq!(parse("").refused, Vec::<u32>::new());
    }

    /// A bare `word=` right after a refused line is most likely the padded
    /// tail of a broken base64 value: it is refused (through a run of such
    /// lines), never turned into a key. Elsewhere `KEY=` stays an empty value.
    #[test]
    fn dotenv_base64_tail_after_refused_line() {
        let a = val("a");
        let begin = ["-----BEGIN ", "TEST", " BLOCK-----"].concat();
        let end = ["-----END ", "TEST", " BLOCK-----"].concat();
        let p = parse(&format!("BAD-KEY={a}\nabcd=\nAb_9=\nNEXT=\nOK={a}"));
        assert_eq!(p.refused, vec![1, 2, 3, 4]);
        assert_eq!(triples(&p), vec![t("OK", &a, 5)]);
        // After a refused unquoted PEM block too.
        let p = parse(&format!("PEM={begin}\nabcd{a}\n{end}\nwxyz=\nAFTER={a}"));
        assert_eq!(p.refused, vec![1, 2, 3, 4]);
        assert_eq!(triples(&p), vec![t("AFTER", &a, 5)]);
        // Base64 body lines with no `=` are refused, then the tail.
        let p = parse(&format!("PEM=\"{a}\0\"\nQUJDRA\nwxyz=\nAFTER={a}"));
        assert_eq!(p.refused, vec![1, 2, 3]);
        assert_eq!(triples(&p), vec![t("AFTER", &a, 4)]);
        // Not bare (quoted, spaced, commented or a value): read as usual.
        let p = parse(&format!(
            "NO_EQUALS\nQ=\"\"\nNO_EQUALS\nS = \nNO_EQUALS\nC= # note\nNO_EQUALS\nV={a}"
        ));
        assert_eq!(p.refused, vec![1, 3, 5, 7]);
        assert_eq!(
            triples(&p),
            vec![t("Q", "", 2), t("S", "", 4), t("C", "", 6), t("V", &a, 8)]
        );
        // A blank or comment line in between ends the run.
        let p = parse("NO_EQUALS\n\nEMPTY=\nNO_EQUALS\n# c\nE2=");
        assert_eq!(p.refused, vec![1, 4]);
        assert_eq!(triples(&p), vec![t("EMPTY", "", 3), t("E2", "", 6)]);
    }

    #[test]
    fn dotenv_bom_is_ignored() {
        let a = val("a");
        let p = parse(&format!("{}FIRST={a}\nSECOND={a}", '\u{feff}'));
        assert!(p.refused.is_empty());
        assert_eq!(triples(&p), vec![t("FIRST", &a, 1), t("SECOND", &a, 2)]);
    }

    /// Values are allocated at their exact size: 256 KiB of `K<n>=""` lines
    /// hold O(input) capacity in total, not O(input²).
    #[test]
    fn dotenv_value_capacity_is_linear() {
        let mut text = String::new();
        let mut n = 0;
        while text.len() < 256 * 1024 {
            text.push_str(&format!("K{n}=\"\"\nV{n}=\"{n}\"\n"));
            n += 1;
        }
        let p = parse(&text);
        assert_eq!(p.entries.len(), 2 * n);
        let total: usize = p.entries.iter().map(|e| e.value.capacity()).sum();
        assert!(total <= text.len(), "{total} > {}", text.len());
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
