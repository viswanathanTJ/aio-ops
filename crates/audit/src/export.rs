//! Row writers for audit export: CSV with formula neutralisation, and JSON.

use std::borrow::Cow;

use serde_json::{Value, json};

use crate::{canonical::canonical_json, chain::StoredEntry};

pub const CSV_HEADER: &str =
    "seq,ts,actor_kind,actor_id,ip,user_agent,action,target,summary,result,prev_hash,hash\r\n";

/// One CSV cell. A cell a spreadsheet would read as a formula (leading `=`,
/// `+`, `-`, `@`, tab or CR) gets a leading `'`; a cell with a comma, quote
/// or line break (or tab) is quoted with inner quotes doubled.
#[must_use]
pub fn csv_cell(s: &str) -> Cow<'_, str> {
    let formula = s.starts_with(['=', '+', '-', '@', '\t', '\r']);
    let quote = s.contains([',', '"', '\n', '\r', '\t']);
    if !formula && !quote {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 3);
    if quote {
        out.push('"');
    }
    if formula {
        out.push('\'');
    }
    out.push_str(&if quote {
        s.replace('"', "\"\"")
    } else {
        s.to_owned()
    });
    if quote {
        out.push('"');
    }
    Cow::Owned(out)
}

/// One CRLF-terminated CSV record.
#[must_use]
pub fn csv_row(e: &StoredEntry) -> String {
    let summary = canonical_json(&e.summary);
    let cells = [
        Cow::Owned(e.seq.to_string()),
        csv_cell(&e.ts),
        csv_cell(&e.actor_kind),
        csv_cell(e.actor_id.as_deref().unwrap_or_default()),
        csv_cell(e.ip.as_deref().unwrap_or_default()),
        csv_cell(e.user_agent.as_deref().unwrap_or_default()),
        csv_cell(&e.action),
        csv_cell(e.target.as_deref().unwrap_or_default()),
        Cow::Owned(csv_cell(&summary).into_owned()),
        csv_cell(&e.result),
        Cow::Owned(hex::encode(&e.prev_hash)),
        Cow::Owned(hex::encode(&e.hash)),
    ];
    let mut row = cells.join(",");
    row.push_str("\r\n");
    row
}

/// Every field of `e`, raw (not formula-neutralised), hashes as hex.
#[must_use]
pub fn json_row(e: &StoredEntry) -> Value {
    json!({
        "seq": e.seq,
        "ts": e.ts,
        "actor_kind": e.actor_kind,
        "actor_id": e.actor_id,
        "ip": e.ip,
        "user_agent": e.user_agent,
        "action": e.action,
        "target": e.target,
        "summary": e.summary,
        "result": e.result,
        "prev_hash": hex::encode(&e.prev_hash),
        "hash": hex::encode(&e.hash),
    })
}

/// Writes a JSON array one row at a time.
#[derive(Debug, Default)]
pub struct JsonArrayWriter {
    wrote_row: bool,
}

impl JsonArrayWriter {
    #[must_use]
    pub fn open(&mut self) -> &'static str {
        "["
    }

    pub fn row(&mut self, e: &StoredEntry) -> String {
        let sep = if self.wrote_row { "," } else { "" };
        self.wrote_row = true;
        format!("{sep}{}", json_row(e))
    }

    #[must_use]
    pub fn close(&mut self) -> &'static str {
        "]\n"
    }
}
