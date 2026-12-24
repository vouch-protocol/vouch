//! The exact text Python's `json.dumps` writes for a value, so a file or a
//! request is the same in every language.
//!
//! `identity_file.rs` has a writer of its own, because its values may hold
//! text that is not valid Unicode, which a `serde_json` value cannot hold.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::Value;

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

/// The value nests deeper than the caller allows.
pub(crate) struct TooDeep;

/// `json.dumps(value)` in `style`. A value with a part more than
/// `max_depth` levels down is not written.
pub(crate) fn dumps(
    value: &Value,
    style: Style,
    max_depth: usize,
) -> core::result::Result<String, TooDeep> {
    let mut out = String::new();
    write(value, style, (0, max_depth), &mut out)?;
    Ok(out)
}

fn write(
    value: &Value,
    style: Style,
    (depth, max_depth): (usize, usize),
    out: &mut String,
) -> core::result::Result<(), TooDeep> {
    if depth > max_depth {
        return Err(TooDeep);
    }
    let below = (depth + 1, max_depth);
    let (comma, colon) = match style.compact {
        true => (",", ":"),
        false => (", ", ": "),
    };
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(yes) => out.push_str(if *yes { "true" } else { "false" }),
        Value::Number(n) => match n.as_f64() {
            Some(f) if n.is_f64() => out.push_str(&py_repr_float(f)),
            _ => out.push_str(&n.to_string()),
        },
        Value::String(text) => quote(text, style.ascii, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(comma);
                }
                write(item, style, below, out)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut names: Vec<&String> = members.keys().collect();
            if style.sort {
                names.sort();
            }
            out.push('{');
            for (i, name) in names.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(comma);
                }
                quote(name, style.ascii, out);
                out.push_str(colon);
                write(&members[name], style, below, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// A JSON string as Python's `json.dumps` writes it. With `ascii`, every
/// character outside printable ASCII is written as `\uXXXX`.
pub(crate) fn quote(text: &str, ascii: bool, out: &mut String) {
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
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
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

    const PLAIN: Style = Style {
        ascii: true,
        sort: false,
        compact: false,
    };

    #[test]
    fn it_writes_what_python_writes() {
        let value = json!({"b": [1, 2.5, null, true], "a": "\u{e9}\n\u{1f600}\u{1}"});
        assert_eq!(
            dumps(&value, PLAIN, 8).ok().unwrap(),
            r#"{"b": [1, 2.5, null, true], "a": "\u00e9\n\ud83d\ude00\u0001"}"#
        );
        let sorted = Style {
            ascii: false,
            sort: true,
            compact: true,
        };
        assert_eq!(
            dumps(&value, sorted, 8).ok().unwrap(),
            "{\"a\":\"\u{e9}\\n\u{1f600}\\u0001\",\"b\":[1,2.5,null,true]}"
        );
        assert_eq!(dumps(&json!(1e16), PLAIN, 0).ok().unwrap(), "1e+16");
    }

    #[test]
    fn it_stops_at_the_depth_it_is_given() {
        let deep = json!([[[1]]]);
        assert!(dumps(&deep, PLAIN, 3).is_ok());
        assert!(dumps(&deep, PLAIN, 2).is_err());
        assert!(dumps(&json!([[[]]]), PLAIN, 2).is_ok());
        assert!(dumps(&json!("flat"), PLAIN, 0).is_ok());
    }
}
