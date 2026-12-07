// Owned by M3 (contracts §h). Other lanes: do not edit.
//! The `.env` codec on arbitrary UTF-8: `parse` never panics, and whatever
//! it reads renders and parses back to the same pairs.
#![no_main]

use std::collections::BTreeMap;

use aio_ops_proto::vault::dotenv::{parse, render};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let first = parse(text);
    let pairs: Vec<(String, String)> = first
        .entries
        .iter()
        .map(|e| (e.key.clone(), String::clone(&e.value)))
        .collect::<BTreeMap<_, _>>()
        .into_iter()
        .collect();
    assert_eq!(pairs.len(), first.entries.len(), "a key parsed twice");
    let back = parse(&render(&pairs));
    assert!(back.refused.is_empty(), "rendered text refused");
    assert!(back.duplicates.is_empty(), "rendered text has duplicates");
    let got: Vec<(String, String)> = back
        .entries
        .iter()
        .map(|e| (e.key.clone(), String::clone(&e.value)))
        .collect();
    assert_eq!(got, pairs);
});
