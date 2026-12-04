//! JSON Canonicalization Scheme (JCS) per RFC 8785.
//!
//! Byte-exact port of the TypeScript SDK `canonicalize()`
//! (packages/sdk-ts/src/jcs.ts) and `vouch/jcs.py`. Rules:
//!   - object members are sorted by UTF-16 code-unit order (matching ECMAScript
//!     Array.prototype.sort, which the reference SDK uses; for BMP code points
//!     this equals the code-point order RFC 8785 3.2 requires),
//!   - strings are escaped per JSON.stringify,
//!   - numbers use ECMAScript ToString, and -0 normalizes to 0.
//!
//! Cross-implementation interop is REQUIRED: this MUST produce byte-identical
//! output to the TypeScript and Python implementations for the same input.

#[allow(unused_imports)]
use crate::prelude::*;

use core::cmp::Ordering;
use serde_json::Value;

/// Canonicalize a JSON value to its RFC 8785 UTF-8 byte sequence (for hashing
/// and signing).
pub fn canonicalize(value: &Value) -> Vec<u8> {
    canonicalize_to_string(value).into_bytes()
}

/// Canonicalize to a string (useful for debugging and vector comparison).
pub fn canonicalize_to_string(value: &Value) -> String {
    let mut out = String::new();
    serialize(value, &mut out);
    out
}

/// Writes `value` in canonical form. It walks the value with its own stack
/// instead of recursing, so the call stack it needs does not grow with how
/// deeply the value nests (on a microcontroller that matters).
fn serialize(value: &Value, out: &mut String) {
    enum Frame<'a> {
        Array(core::slice::Iter<'a, Value>, bool),
        Object(&'a serde_json::Map<String, Value>, Vec<&'a String>, usize),
    }
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut next: Option<&Value> = Some(value);
    loop {
        if let Some(v) = next.take() {
            match v {
                Value::Null => out.push_str("null"),
                Value::Bool(true) => out.push_str("true"),
                Value::Bool(false) => out.push_str("false"),
                Value::Number(n) => out.push_str(&format_number(n)),
                Value::String(s) => escape_string(s, out),
                Value::Array(items) => {
                    out.push('[');
                    stack.push(Frame::Array(items.iter(), true));
                }
                Value::Object(map) => {
                    let mut keys: Vec<&String> = map.keys().collect();
                    keys.sort_by(|a, b| utf16_cmp(a, b));
                    out.push('{');
                    stack.push(Frame::Object(map, keys, 0));
                }
            }
        }
        let Some(top) = stack.last_mut() else {
            break;
        };
        match top {
            Frame::Array(items, first) => match items.next() {
                Some(item) => {
                    if !*first {
                        out.push(',');
                    }
                    *first = false;
                    next = Some(item);
                }
                None => {
                    out.push(']');
                    stack.pop();
                }
            },
            Frame::Object(map, keys, i) => {
                if *i < keys.len() {
                    if *i > 0 {
                        out.push(',');
                    }
                    let k = keys[*i];
                    escape_string(k, out);
                    out.push(':');
                    next = Some(&map[k]);
                    *i += 1;
                } else {
                    out.push('}');
                    stack.pop();
                }
            }
        }
    }
}

/// Compare two strings by their UTF-16 code-unit sequence (ECMAScript string
/// ordering, used by the reference SDK's `Object.keys(obj).sort()`).
fn utf16_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// JSON string escaping matching ECMAScript JSON.stringify. serde_json escapes
/// identically for the relevant cases (quote, backslash, control chars as
/// \b \t \n \f \r or \u00xx; non-ASCII emitted raw as UTF-8), so it is reused
/// as a single source of truth.
fn escape_string(s: &str, out: &mut String) {
    let encoded = serde_json::to_string(s).expect("a string is always serializable");
    out.push_str(&encoded);
}

/// Number formatting per RFC 8785 3.2.2.5 (ECMAScript ToString), matching
/// jcs.ts `formatNumber`.
fn format_number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    let f = n.as_f64().expect("a serde_json number is i64, u64, or f64");
    if f == 0.0 {
        // Normalizes both 0.0 and -0.0 to "0" (RFC 8785).
        return "0".to_string();
    }
    // ECMAScript Number.prototype.toString via ryu-js. This matches JavaScript
    // exactly, including the exponential thresholds and format ("1e+21",
    // "1e-7"), so the canonical form is byte-identical to the TypeScript SDK and
    // to a conformant Python implementation for any finite number.
    let mut buf = ryu_js::Buffer::new();
    buf.format(f).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The walk keeps its own stack: a value nested 10,000 deep canonicalizes
    /// on a 64 KiB thread stack, the same bytes as a plain string build.
    #[test]
    fn deep_nesting_needs_no_deep_call_stack() {
        let depth = 10_000;
        let out = std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || {
                let mut v = json!(1);
                for _ in 0..depth {
                    let mut m = serde_json::Map::new();
                    m.insert("a".into(), v);
                    v = Value::Object(m);
                }
                let text = canonicalize_to_string(&v);
                // Dropping the value recurses (serde_json), so it is left.
                core::mem::forget(v);
                text
            })
            .unwrap()
            .join()
            .unwrap();
        let want = format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
        assert_eq!(out, want);
    }
    use serde_json::json;

    #[test]
    fn empty_containers() {
        assert_eq!(canonicalize_to_string(&json!({})), "{}");
        assert_eq!(canonicalize_to_string(&json!([])), "[]");
    }

    #[test]
    fn sorts_object_keys() {
        assert_eq!(
            canonicalize_to_string(&json!({"b": 1, "a": 2, "c": 3})),
            "{\"a\":2,\"b\":1,\"c\":3}"
        );
    }

    #[test]
    fn array_preserves_order() {
        assert_eq!(canonicalize_to_string(&json!([3, 1, 2])), "[3,1,2]");
    }

    #[test]
    fn negative_zero_normalized() {
        assert_eq!(canonicalize_to_string(&json!({"n": -0})), "{\"n\":0}");
    }
}
