//! Canonical JSON: object keys sorted at every depth, no whitespace.

use serde_json::Value;

/// Serialises `v` with sorted object keys and no insignificant whitespace.
#[must_use]
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_value(v, &mut out);
    out
}

fn write_value(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(k.clone()).to_string());
                out.push(':');
                write_value(&map[k], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_sorts_nested_keys() {
        let v = json!({"b":1,"a":{"d":2,"c":[{"f":1,"e":2}]}});
        assert_eq!(
            canonical_json(&v),
            r#"{"a":{"c":[{"e":2,"f":1}],"d":2},"b":1}"#
        );
    }

    #[test]
    fn canonical_escapes_strings_and_keeps_null() {
        let v = json!({"k\"": "a\nb", "n": null});
        assert_eq!(canonical_json(&v), r#"{"k\"":"a\nb","n":null}"#);
    }
}
