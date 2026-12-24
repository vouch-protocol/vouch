//! The record a limit keeps in the caller's store, and the three answers of
//! a rule that keeps one: `read`, `swap` and `done`.
//!
//! A record that cannot be read is a refusal, never "nothing spent".
//!
//! # The loop a wrapper runs
//!
//! The wrapper sends the request. The core answers one of three ways:
//!
//! ```text
//! {"next": "done", "answer": A}
//! {"next": "read", "key": K, "ifFailed": A}
//! {"next": "swap", "key": K, "old": text | null, "new": text,
//!  "keepUntil": "...Z" | null, "ifSwapped": A, "ifFailed": A, "ifBusy": A}
//! A = {"allowed": bool, "reasons": [...], "numbers": {...} | null}
//! ```
//!
//! A rule may add members of its own to A, such as `pace`, `storedPace`,
//! `changed` and `candidates` in `pacing.pace.accept`. `allowed` is still set in one place,
//! [`answer`]: true only when there is no reason.
//!
//! - `done`: give back `answer`. The store is not asked.
//! - `read`: read K. Send the same request again with `"stored": {K: text}`,
//!   or `{K: null}` when nothing is stored. If the store cannot say, give
//!   back `ifFailed`.
//! - `swap`: write `new` under K only if the stored text is still `old`, to be
//!   kept until `keepUntil` (null: for good). True: give back `ifSwapped`.
//!   An error: give back `ifFailed`. False: someone else wrote first, so read
//!   K again and send the request again with what is there now. After 20
//!   swaps that said false, give back `ifBusy`.
//!
//! The wrapper holds no reason text of its own. Each answer is finished by
//! the core, so the wrapper cannot turn a failure into a yes. Send the same
//! `now` in every round of one request.
//!
//! # The record
//!
//! JSON with the names sorted, no spaces and ASCII only, as Python's
//! `json.dumps(record, sort_keys=True, separators=(",", ":"))` writes it. It
//! holds `format` (1), `key`, and `n`, a number that goes up by one with every
//! change, so an old text never comes back. Any text not written exactly that
//! way is `limit_record_unreadable`.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};

/// The store could not say.
pub(crate) const UNAVAILABLE: &str = "limit_store_unavailable";
/// Others kept changing the record.
pub(crate) const BUSY: &str = "limit_store_busy";
/// The stored record is not one Vouch Protocol wrote.
pub(crate) const UNREADABLE: &str = "limit_record_unreadable";
/// The record would be larger (1 MiB) or nest deeper than a record may, so
/// nothing was written.
pub(crate) const FULL: &str = "limit_record_full";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[UNREADABLE, FULL, BUSY, UNAVAILABLE];

/// The format every record has today.
const FORMAT: u64 = 1;
/// The largest record, in bytes (1 MiB).
pub(crate) const MAX_RECORD_BYTES: usize = 1024 * 1024;
/// How deep a record may nest. A budget's record nests four levels.
const MAX_DEPTH: usize = 16;
/// The highest `n` a record may hold, so the next one still fits in 63 bits.
const MAX_COUNT: u64 = (i64::MAX as u64) - 1;

/// The key of one limit: `vouch-limit:<kind>:` and the SHA-256, in hex, of the
/// JCS form of what names it. Every language makes it this way, so they find
/// each other's records, and the store shows no names.
pub(crate) fn key(kind: &str, named: &Value) -> String {
    let digest = Sha256::digest(crate::jcs::canonicalize(named));
    let mut out = format!("vouch-limit:{kind}:");
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// What the host said is stored under a key.
pub(crate) enum Stored<'a> {
    /// The request has no `stored`: the store has not been read yet.
    NotRead,
    /// Nothing is stored under the key.
    Nothing,
    /// The text stored under the key.
    Text(&'a str),
    /// The store gave something other than text.
    NotText,
}

/// What the request's `stored` member says about `key`.
///
/// `stored` must be an object with one member, `key`. Anything else is an
/// error, which a wrapper reads as a refusal.
pub(crate) fn stored<'a>(request: &'a Value, key: &str) -> Result<Stored<'a>> {
    let Some(stored) = request.get("stored") else {
        return Ok(Stored::NotRead);
    };
    let held = stored
        .as_object()
        .filter(|members| members.len() == 1)
        .and_then(|members| members.get(key))
        .ok_or_else(|| {
            CoreError::Json(
                "\"stored\" must be an object holding only the key that was asked for".into(),
            )
        })?;
    Ok(match held {
        Value::Null => Stored::Nothing,
        Value::String(text) => Stored::Text(text),
        _ => Stored::NotText,
    })
}

/// A record as it was read: its members, and its number `n`.
pub(crate) struct Record {
    pub(crate) fields: Map<String, Value>,
    pub(crate) n: u64,
}

/// Read the text of a record for `key`. None when it is not a record written
/// for that key in exactly the one form a record has.
pub(crate) fn read(text: &str, key: &str) -> Option<Record> {
    if text.len() > MAX_RECORD_BYTES || crate::nesting::text_too_deep(text.as_bytes(), MAX_DEPTH) {
        return None;
    }
    let value = crate::authority_state::parse_json_no_duplicates(text).ok()?;
    let Value::Object(fields) = value else {
        return None;
    };
    if fields.get("format").and_then(Value::as_u64) != Some(FORMAT)
        || fields.get("key").and_then(Value::as_str) != Some(key)
    {
        return None;
    }
    let n = fields.get("n").and_then(Value::as_u64)?;
    if n > MAX_COUNT || py_dumps(&Value::Object(fields.clone())) != text {
        return None;
    }
    Some(Record { fields, n })
}

/// The text of a record: `fields`, and `format`, `key` and `n`. None when it
/// would be larger or deeper than a record may be, so every record written
/// can be read again.
pub(crate) fn write(key: &str, n: u64, mut fields: Map<String, Value>) -> Option<String> {
    if n > MAX_COUNT + 1 {
        return None;
    }
    fields.insert("format".into(), json!(FORMAT));
    fields.insert("key".into(), json!(key));
    fields.insert("n".into(), json!(n));
    let text = py_dumps(&Value::Object(fields));
    let fits = text.len() <= MAX_RECORD_BYTES
        && !crate::nesting::text_too_deep(text.as_bytes(), MAX_DEPTH);
    fits.then_some(text)
}

/// True when `fields` would fit in a record under `key` for any `n` a
/// record may hold: within the size and the depth a record may have.
pub(crate) fn fits(key: &str, fields: Map<String, Value>) -> bool {
    write(key, MAX_COUNT + 1, fields).is_some()
}

/// The text Python's `json.dumps(value, sort_keys=True, separators=(",",
/// ":"))` writes: names sorted, no spaces, every character past `~` and every
/// control character escaped as `\uXXXX` in lower case hex.
pub(crate) fn py_dumps(value: &Value) -> String {
    py_dumps_with(value, ",", ":")
}

/// The same with other separators: `json.dumps(value, sort_keys=True)` uses
/// `", "` and `": "`. The caller checks how deep the value nests.
pub(crate) fn py_dumps_with(value: &Value, item_sep: &str, key_sep: &str) -> String {
    let mut out = String::new();
    write_value(value, &mut out, (item_sep, key_sep));
    out
}

fn write_value(value: &Value, out: &mut String, seps: (&str, &str)) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else {
                let f = n.as_f64().unwrap_or(f64::NAN);
                if f.is_nan() {
                    out.push_str("NaN");
                } else if f.is_infinite() {
                    out.push_str(if f > 0.0 { "Infinity" } else { "-Infinity" });
                } else {
                    out.push_str(&crate::grant_chain::py_repr_float(f));
                }
            }
        }
        Value::String(s) => write_text(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(seps.0);
                }
                write_value(item, out, seps);
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut names: Vec<&String> = members.keys().collect();
            // Python sorts by code point, which is the byte order of UTF-8.
            names.sort();
            out.push('{');
            for (i, name) in names.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(seps.0);
                }
                write_text(name, out);
                out.push_str(seps.1);
                write_value(&members[name], out, seps);
            }
            out.push('}');
        }
    }
}

fn write_text(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

/// A finished answer. It allows only when there is no reason, so `allowed`
/// is set in this one place.
pub(crate) fn answer(reasons: &[&str], numbers: Option<Value>) -> Value {
    json!({
        "allowed": reasons.is_empty(),
        "reasons": reasons,
        "numbers": numbers.unwrap_or(Value::Null),
    })
}

/// `done`: the answer, with nothing to read or write.
pub(crate) fn done(answer: Value) -> Value {
    json!({"next": "done", "answer": answer})
}

/// `read`: read `key` and ask again. `if_failed` when the store cannot say.
pub(crate) fn ask_read(key: &str, if_failed: Value) -> Value {
    json!({"next": "read", "key": key, "ifFailed": if_failed})
}

/// What `swap` asks the store to do, with the three finished answers.
pub(crate) struct Swap {
    pub(crate) key: String,
    pub(crate) old: Option<String>,
    pub(crate) new: String,
    pub(crate) keep_until: Option<String>,
    pub(crate) if_swapped: Value,
    pub(crate) if_failed: Value,
    pub(crate) if_busy: Value,
}

/// `swap`: write the new text if the old one is still there.
pub(crate) fn ask_swap(swap: Swap) -> Value {
    json!({
        "next": "swap",
        "key": swap.key,
        "old": swap.old,
        "new": swap.new,
        "keepUntil": swap.keep_until,
        "ifSwapped": swap.if_swapped,
        "ifFailed": swap.if_failed,
        "ifBusy": swap.if_busy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_is_read_only_in_its_one_form() {
        let mut fields = Map::new();
        fields.insert("day".into(), json!("40.50"));
        let text = write("k", 3, fields).unwrap();
        assert_eq!(text, r#"{"day":"40.50","format":1,"key":"k","n":3}"#);
        let record = read(&text, "k").unwrap();
        assert_eq!(record.n, 3);
        assert_eq!(record.fields["day"], json!("40.50"));
        for bad in [
            r#"{"day":"40.50", "format":1,"key":"k","n":3}"#,
            r#"{"format":1,"day":"40.50","key":"k","n":3}"#,
            r#"{"day":"40.50","format":1,"key":"k","n":3,"n":3}"#,
            r#"{"day":"40.50","format":2,"key":"k","n":3}"#,
            r#"{"day":"40.50","format":1,"key":"other","n":3}"#,
            r#"{"day":"40.50","format":1,"key":"k","n":-3}"#,
            r#"{"day":"40.50","format":1,"key":"k","n":3.0}"#,
            r#"{"day":"40.50","format":1,"key":"k","n":true}"#,
            r#"{"day":"40.50","format":1.0,"key":"k","n":3}"#,
            r#"{"day":"40.50","format":1,"key":"k"}"#,
            r#"{"day":"40.50","format":1,"key":"k","n":9223372036854775807}"#,
            r#"[1]"#,
            "",
            "null",
            "not json",
        ] {
            assert!(read(bad, "k").is_none(), "{bad}");
        }
    }

    #[test]
    fn text_is_escaped_as_python_escapes_it() {
        let value =
            json!({"b": "caf\u{e9} \u{1f600}\n\"\\\u{7f}\u{1}", "a": [1, -2, 1.5, null, true]});
        assert_eq!(
            py_dumps(&value),
            r#"{"a":[1,-2,1.5,null,true],"b":"caf\u00e9 \ud83d\ude00\n\"\\\u007f\u0001"}"#
        );
        // Raw text past ASCII is not the one form.
        let raw = "{\"day\":\"\u{e9}\",\"format\":1,\"key\":\"k\",\"n\":1}";
        assert!(read(raw, "k").is_none());
        let escaped = "{\"day\":\"\\u00e9\",\"format\":1,\"key\":\"k\",\"n\":1}";
        assert!(read(escaped, "k").is_some());
        let upper = "{\"day\":\"\\u00E9\",\"format\":1,\"key\":\"k\",\"n\":1}";
        assert!(read(upper, "k").is_none());
    }

    #[test]
    fn a_large_or_deep_record_is_refused() {
        let mut fields = Map::new();
        fields.insert("x".into(), json!("a".repeat(MAX_RECORD_BYTES)));
        assert!(write("k", 1, fields).is_none());
        let deep = format!(
            "{{\"format\":1,\"key\":\"k\",\"n\":1,\"x\":{}1{}}}",
            "[".repeat(40),
            "]".repeat(40)
        );
        assert!(read(&deep, "k").is_none());
    }

    #[test]
    fn stored_holds_only_the_key_asked_for() {
        assert!(matches!(stored(&json!({}), "k").unwrap(), Stored::NotRead));
        assert!(matches!(
            stored(&json!({"stored": {"k": null}}), "k").unwrap(),
            Stored::Nothing
        ));
        assert!(matches!(
            stored(&json!({"stored": {"k": "t"}}), "k").unwrap(),
            Stored::Text("t")
        ));
        assert!(matches!(
            stored(&json!({"stored": {"k": 5}}), "k").unwrap(),
            Stored::NotText
        ));
        for bad in [
            json!({"stored": {"j": null}}),
            json!({"stored": {"k": null, "j": null}}),
            json!({"stored": null}),
            json!({"stored": "t"}),
            json!({"stored": {}}),
        ] {
            assert!(stored(&bad, "k").is_err(), "{bad}");
        }
    }

    #[test]
    fn the_key_names_no_one() {
        let k = key("budget", &json!({"agent": "did:key:z6Mk"}));
        assert!(k.starts_with("vouch-limit:budget:"));
        assert_eq!(k.len(), "vouch-limit:budget:".len() + 64);
        assert!(!k.contains("did"));
    }

    #[test]
    fn only_an_answer_with_no_reason_allows() {
        assert_eq!(answer(&[], None)["allowed"], json!(true));
        assert_eq!(answer(&["over_daily"], None)["allowed"], json!(false));
    }
}
