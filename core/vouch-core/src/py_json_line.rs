//! The exact text Python's `json.dumps` writes for a value, so a file, an
//! audit trail or a request is the same in every language. One writer for
//! the whole core.
//!
//! [`dumps`] keeps Python's defaults: `", "` between items and `": "` after a
//! name, names in the order they were given, and every character outside
//! plain ASCII written as `\uXXXX` (lowercase hex, a surrogate pair past
//! U+FFFF). [`dumps_with`] takes the other options a caller of `json.dumps`
//! may give (`ensure_ascii`, `sort_keys`, the compact separators) and an
//! optional depth limit.
//!
//! A whole number is written as it is. A float is written as Python's `repr`
//! writes it: `1.0`, `1e-07`, `1e+16`, `-0.0`. The walk keeps its own stack,
//! so a deeply nested value needs no call stack.
//!
//! `identity_file.rs` has a writer of its own, because its values may hold
//! text that is not valid Unicode, which a `serde_json` value cannot hold.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{Number, Value};

use crate::grant_chain::py_repr_float;

/// How `json.dumps` is called.
#[derive(Clone, Copy)]
pub(crate) struct Style {
    /// `ensure_ascii`: every character outside printable ASCII as `\uXXXX`.
    pub ascii: bool,
    /// `sort_keys`.
    pub sort: bool,
    /// `separators=(",", ":")`, else Python's `", "` and `": "`.
    pub compact: bool,
}

/// Python's defaults: `json.dumps(value)`. The accountability trail writes
/// its lines with these.
#[allow(dead_code)]
pub(crate) const PYTHON_DEFAULT: Style = Style {
    ascii: true,
    sort: false,
    compact: false,
};

/// The value nests deeper than the caller allows.
#[derive(Debug)]
pub(crate) struct TooDeep;

/// The text `json.dumps(value)` gives in Python, with its default options.
#[allow(dead_code)]
pub(crate) fn dumps(value: &Value) -> String {
    match dumps_with(value, PYTHON_DEFAULT, None) {
        Ok(text) => text,
        Err(TooDeep) => unreachable!("no depth limit was given"),
    }
}

/// `json.dumps(value)` in `style`. With `max_depth`, a value with a part
/// more than that many levels down is not written: the top value is at
/// level 0, what it holds at level 1.
pub(crate) fn dumps_with(
    value: &Value,
    style: Style,
    max_depth: Option<usize>,
) -> core::result::Result<String, TooDeep> {
    enum Frame<'a> {
        Array(core::slice::Iter<'a, Value>, bool),
        Object(alloc::vec::IntoIter<(&'a String, &'a Value)>, bool),
    }
    let (comma, colon) = match style.compact {
        true => (",", ":"),
        false => (", ", ": "),
    };
    let mut out = String::new();
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut next: Option<&Value> = Some(value);
    loop {
        if let Some(v) = next.take() {
            if max_depth.is_some_and(|most| stack.len() > most) {
                return Err(TooDeep);
            }
            match v {
                Value::Null => out.push_str("null"),
                Value::Bool(true) => out.push_str("true"),
                Value::Bool(false) => out.push_str("false"),
                Value::Number(n) => out.push_str(&number(n)),
                Value::String(s) => quote(s, style.ascii, &mut out),
                Value::Array(items) => {
                    out.push('[');
                    stack.push(Frame::Array(items.iter(), true));
                }
                Value::Object(map) => {
                    let mut members: Vec<(&String, &Value)> = map.iter().collect();
                    if style.sort {
                        members.sort_by(|a, b| a.0.cmp(b.0));
                    }
                    out.push('{');
                    stack.push(Frame::Object(members.into_iter(), true));
                }
            }
        }
        let Some(frame) = stack.last_mut() else {
            return Ok(out);
        };
        match frame {
            Frame::Array(items, first) => match items.next() {
                Some(item) => {
                    if !*first {
                        out.push_str(comma);
                    }
                    *first = false;
                    next = Some(item);
                }
                None => {
                    out.push(']');
                    stack.pop();
                }
            },
            Frame::Object(members, first) => match members.next() {
                Some((name, item)) => {
                    if !*first {
                        out.push_str(comma);
                    }
                    *first = false;
                    quote(name, style.ascii, &mut out);
                    out.push_str(colon);
                    next = Some(item);
                }
                None => {
                    out.push('}');
                    stack.pop();
                }
            },
        }
    }
}

/// A number as Python writes it: a whole number exactly, a float as `repr`.
fn number(n: &Number) -> String {
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    py_repr_float(n.as_f64().unwrap_or(f64::NAN))
}

/// A JSON string as Python's `json.dumps` writes it: in double quotes, the
/// quote and backslash escaped, five control characters by their short
/// names, the other control characters as `\uXXXX`. With `ascii`, every
/// character outside space to tilde is written as `\uXXXX` too.
pub(crate) fn quote(text: &str, ascii: bool, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || ascii && !(' '..='~').contains(&c) => {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units).iter() {
                    out.push_str("\\u");
                    for shift in [12, 8, 4, 0] {
                        out.push(char::from(HEX[usize::from((*u >> shift) & 0xf)]));
                    }
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn spacing_and_order_are_pythons() {
        let v = json!({"b": [1, 2, {}], "a": {"x": null, "y": true}, "c": []});
        assert_eq!(
            dumps(&v),
            r#"{"b": [1, 2, {}], "a": {"x": null, "y": true}, "c": []}"#
        );
        assert_eq!(dumps(&json!({})), "{}");
        assert_eq!(dumps(&json!([])), "[]");
        assert_eq!(dumps(&json!([[], [{}]])), "[[], [{}]]");
    }

    #[test]
    fn text_is_plain_ascii() {
        let v = json!("a\"b\\c\n\r\t\u{8}\u{c}\u{1}\u{1f}\u{7f} é€😀\u{2028}/");
        assert_eq!(
            dumps(&v),
            r#""a\"b\\c\n\r\t\b\f\u0001\u001f\u007f \u00e9\u20ac\ud83d\ude00\u2028/""#
        );
        assert_eq!(dumps(&json!({"é": 1})), r#"{"\u00e9": 1}"#);
    }

    #[test]
    fn numbers_are_written_as_python_writes_them() {
        let cases: &[(Value, &str)] = &[
            (json!(0), "0"),
            (json!(-1), "-1"),
            (json!(u64::MAX), "18446744073709551615"),
            (json!(i64::MIN), "-9223372036854775808"),
            (json!(1.0), "1.0"),
            (json!(-0.0), "-0.0"),
            (json!(0.1), "0.1"),
            (json!(1e-7), "1e-07"),
            (json!(0.0001), "0.0001"),
            (json!(1e16), "1e+16"),
            (json!(1e15), "1000000000000000.0"),
            (json!(1.5e300), "1.5e+300"),
            (json!(5e-324), "5e-324"),
            (json!(123456789.125), "123456789.125"),
        ];
        for (v, want) in cases {
            assert_eq!(dumps(v), *want, "{v:?}");
        }
    }

    #[test]
    fn deep_values_need_no_call_stack() {
        let mut v = json!(1);
        for _ in 0..100_000 {
            v = Value::Array(vec![v]);
        }
        assert_eq!(dumps(&v).len(), 200_001);
        assert!(dumps_with(&v, PYTHON_DEFAULT, Some(512)).is_err());
        // Taken apart without serde_json's recursive drop.
        while let Value::Array(mut items) = v {
            v = items.pop().unwrap_or(Value::Null);
        }
    }

    #[test]
    fn the_other_options_are_pythons() {
        let value = json!({"b": [1, 2.5, null, true], "a": "\u{e9}\n\u{1f600}\u{1}\u{7f}"});
        let sorted = Style {
            ascii: false,
            sort: true,
            compact: true,
        };
        assert_eq!(
            dumps_with(&value, sorted, None).unwrap(),
            "{\"a\":\"\u{e9}\\n\u{1f600}\\u0001\u{7f}\",\"b\":[1,2.5,null,true]}"
        );
    }

    #[test]
    fn it_stops_at_the_depth_it_is_given() {
        let deep = json!([[[1]]]);
        assert!(dumps_with(&deep, PYTHON_DEFAULT, Some(3)).is_ok());
        assert!(dumps_with(&deep, PYTHON_DEFAULT, Some(2)).is_err());
        assert!(dumps_with(&json!([[[]]]), PYTHON_DEFAULT, Some(2)).is_ok());
        assert!(dumps_with(&json!("flat"), PYTHON_DEFAULT, Some(0)).is_ok());
        assert!(dumps_with(&json!({"a": {"b": 1}}), PYTHON_DEFAULT, Some(1)).is_err());
    }
}
