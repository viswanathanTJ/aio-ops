use aio_ops_audit::{
    StoredEntry,
    export::{CSV_HEADER, JsonArrayWriter, csv_cell, csv_row, json_row},
};
use serde_json::{Value, json};

fn stored(user_agent: Option<&str>) -> StoredEntry {
    StoredEntry {
        seq: 7,
        ts: "2026-12-06T10:00:00.000000Z".into(),
        actor_kind: "user".into(),
        actor_id: Some("u1".into()),
        ip: Some("203.0.113.7".into()),
        user_agent: user_agent.map(Into::into),
        action: "auth.signin".into(),
        target: None,
        summary: json!({"b": 1, "a": "x"}),
        result: "ok".into(),
        prev_hash: vec![0xab; 32],
        hash: vec![0x0f; 32],
    }
}

/// A minimal RFC 4180 splitter for one record.
fn split(record: &str) -> Vec<String> {
    let record = record.strip_suffix("\r\n").unwrap_or(record);
    let mut fields = vec![String::new()];
    let mut chars = record.chars().peekable();
    let mut quoted = false;
    while let Some(c) = chars.next() {
        match (c, quoted) {
            ('"', true) if chars.peek() == Some(&'"') => {
                chars.next();
                fields.last_mut().unwrap().push('"');
            }
            ('"', _) => quoted = !quoted,
            (',', false) => fields.push(String::new()),
            (c, _) => fields.last_mut().unwrap().push(c),
        }
    }
    fields
}

#[test]
fn csv_neutralises_formulas() {
    assert_eq!(csv_cell("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
    assert_eq!(csv_cell("+1"), "'+1");
    assert_eq!(csv_cell("-1"), "'-1");
    assert_eq!(csv_cell("@a"), "'@a");
    assert_eq!(csv_cell("\tx"), "\"'\tx\"");
    assert_eq!(csv_cell("plain"), "plain");
}

#[test]
fn csv_quotes_newlines_and_commas() {
    assert_eq!(csv_cell("a,b\nc"), "\"a,b\nc\"");
    let row = csv_row(&stored(Some("a,b\nc")));
    let fields = split(&row);
    assert_eq!(fields.len(), 12);
    assert_eq!(fields[5], "a,b\nc");
}

#[test]
fn csv_row_shape() {
    assert_eq!(CSV_HEADER.matches(',').count(), 11);
    assert!(CSV_HEADER.ends_with("\r\n"));
    let row = csv_row(&stored(None));
    assert!(row.starts_with("7,"));
    assert!(row.ends_with("\r\n"));
    assert!(row.contains(r#","{""a"":""x"",""b"":1}","#));
    let fields = split(&row);
    assert_eq!(fields[8], r#"{"a":"x","b":1}"#);
    assert_eq!(fields[10].len(), 64);
    assert_eq!(fields[11], "0f".repeat(32));
}

#[test]
fn json_row_keeps_raw_values() {
    let v = json_row(&stored(Some("=cmd")));
    assert_eq!(v["user_agent"], "=cmd");
    assert_eq!(v["summary"], json!({"a": "x", "b": 1}));
    assert_eq!(v["hash"], "0f".repeat(32));
    assert_eq!(v["prev_hash"], "ab".repeat(32));
    assert_eq!(v["target"], Value::Null);
    assert_eq!(v["seq"], 7);
}

#[test]
fn json_array_writer() {
    let mut w = JsonArrayWriter::default();
    assert_eq!(format!("{}{}", w.open(), w.close()), "[]\n");

    let mut w = JsonArrayWriter::default();
    let mut out = String::from(w.open());
    out.push_str(&w.row(&stored(None)));
    out.push_str(&w.row(&stored(Some("x"))));
    out.push_str(w.close());
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 2);
}
