//! The exact line Python's `json.dumps` writes for a value, so an audit
//! trail is the same file in every language.
//!
//! Python's defaults are kept: `", "` between items and `": "` after a name,
//! names in the order they were given, and every character outside plain
//! ASCII written as `\uXXXX` (lowercase hex, a surrogate pair past U+FFFF).
//! A whole number is written as it is. A float is written as Python's `repr`
//! writes it: `1.0`, `1e-07`, `1e+16`, `-0.0`.

use serde_json::{Number, Value};

use crate::grant_chain::py_repr_float;

/// The text `json.dumps(value)` gives in Python, with its default options.
///
/// The walk keeps its own stack, so a deeply nested value needs no call
/// stack.
pub(crate) fn dumps(value: &Value) -> String {
    enum Frame<'a> {
        Array(core::slice::Iter<'a, Value>, bool),
        Object(serde_json::map::Iter<'a>, bool),
    }
    let mut out = String::new();
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut next: Option<&Value> = Some(value);
    loop {
        if let Some(v) = next.take() {
            match v {
                Value::Null => out.push_str("null"),
                Value::Bool(true) => out.push_str("true"),
                Value::Bool(false) => out.push_str("false"),
                Value::Number(n) => out.push_str(&number(n)),
                Value::String(s) => string(s, &mut out),
                Value::Array(items) => {
                    out.push('[');
                    stack.push(Frame::Array(items.iter(), true));
                }
                Value::Object(map) => {
                    out.push('{');
                    stack.push(Frame::Object(map.iter(), true));
                }
            }
        }
        let Some(frame) = stack.last_mut() else {
            return out;
        };
        match frame {
            Frame::Array(items, first) => match items.next() {
                Some(item) => {
                    if !*first {
                        out.push_str(", ");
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
                        out.push_str(", ");
                    }
                    *first = false;
                    string(name, &mut out);
                    out.push_str(": ");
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

/// A string as Python's `json.dumps` writes it with `ensure_ascii` on: in
/// double quotes, the quote and backslash escaped, five control characters
/// by their short names, and everything else outside space to tilde as
/// `\uXXXX`.
fn string(s: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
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
                for u in c.encode_utf16(&mut units).iter() {
                    out.push_str("\\u");
                    for shift in [12, 8, 4, 0] {
                        out.push(char::from(HEX[usize::from((*u >> shift) & 0xf)]));
                    }
                }
            }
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
        // Taken apart without serde_json's recursive drop.
        while let Value::Array(mut items) = v {
            v = items.pop().unwrap_or(Value::Null);
        }
    }
}
