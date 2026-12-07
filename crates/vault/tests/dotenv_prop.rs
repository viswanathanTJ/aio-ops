// Owned by M3 vault (contracts §h). Other lanes: do not edit.
//! The `.env` codec's round trip (R2: the proptest lives here, as the proto
//! crate has no dev-dependencies): whatever pairs `render` writes, `parse`
//! reads back unchanged, with no refusal and no duplicate.

use std::collections::BTreeMap;

use aio_ops_proto::vault::dotenv::{parse, render};
use proptest::prelude::*;

fn key() -> impl Strategy<Value = String> {
    "[A-Za-z_][A-Za-z0-9_]{0,24}"
}

/// Any text without NUL (a NUL line is refused by design): quotes,
/// backslashes, `#`, `=`, CR, LF, tabs and non-ASCII included.
fn value() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just('"'),
            Just('\''),
            Just('\\'),
            Just('#'),
            Just('='),
            Just(' '),
            Just('\t'),
            Just('\r'),
            Just('\n'),
            Just('é'),
            any::<char>().prop_filter("no NUL", |c| *c != '\0'),
        ],
        0..40,
    )
    .prop_map(|cs| cs.into_iter().collect())
}

proptest! {
    #[test]
    fn parse_render_roundtrip(pairs in prop::collection::btree_map(key(), value(), 0..12)) {
        let pairs: Vec<(String, String)> = pairs.into_iter().collect();
        let text = render(&pairs);
        let back = parse(&text);
        prop_assert!(back.refused.is_empty(), "refused {:?}", back.refused);
        prop_assert!(back.duplicates.is_empty());
        let got: Vec<(String, String)> = back
            .entries
            .iter()
            .map(|e| (e.key.clone(), String::clone(&e.value)))
            .collect();
        prop_assert_eq!(got, pairs);
    }

    /// Whatever `parse` reads from arbitrary text renders and parses back
    /// to the same pairs (the fuzz target's property, in-tree).
    #[test]
    fn parse_of_anything_roundtrips(text in "(?s).{0,400}") {
        let first = parse(&text);
        let pairs: BTreeMap<String, String> = first
            .entries
            .iter()
            .map(|e| (e.key.clone(), String::clone(&e.value)))
            .collect();
        let pairs: Vec<(String, String)> = pairs.into_iter().collect();
        let back = parse(&render(&pairs));
        let got: Vec<(String, String)> = back
            .entries
            .iter()
            .map(|e| (e.key.clone(), String::clone(&e.value)))
            .collect();
        prop_assert_eq!(got, pairs);
    }
}
