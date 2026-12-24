//! The flight recorder's plain line. It has no signature and no chain.
//!
//! One line is one event, written the way the reference writes it with
//! Python's `json.dumps`: `", "` between members, `": "` after a name, every
//! character outside plain ASCII as `\uXXXX`, and numbers as Python writes
//! them (`1e-07`, `1.0`). So a recorder in any language writes the same file.
//!
//! When the log must prove something, use the audit trail instead: its lines
//! are chained, and a signed head shows when one was cut away.

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::rule_request::object;

/// The kinds of event a recorder writes.
pub const EVENTS: [&str; 5] = [
    "ALLOWED",
    "BLOCKED",
    "ERROR",
    "SESSION_START",
    "SESSION_END",
];

/// The deepest a line may nest, the same limit the reference keeps for the
/// records it reads.
const MAX_LINE_NESTING: usize = 128;

fn refuse<T>(message: impl Into<String>) -> Result<T> {
    Err(CoreError::Json(message.into()))
}

/// One event, as the caller gives it.
#[derive(Debug, Clone, Default)]
pub struct Event {
    /// A protocol time. The line shows it in UTC, as Python's
    /// `datetime.isoformat()` and a `Z`.
    pub timestamp: String,
    /// One of [`EVENTS`].
    pub event: String,
    pub did: Option<String>,
    pub tool: Option<String>,
    pub args: Option<Map<String, Value>>,
    pub reason: Option<String>,
    pub metadata: Option<Map<String, Value>>,
}

/// The line for one event, with no newline.
pub fn line(event: &Event) -> Result<String> {
    if !EVENTS.contains(&event.event.as_str()) {
        return refuse(format!("event must be one of: {}", EVENTS.join(", ")));
    }
    let mut entry = Map::new();
    entry.insert("timestamp".into(), json!(iso_timestamp(&event.timestamp)?));
    entry.insert("event".into(), json!(event.event));
    let texts = [("did", &event.did), ("tool", &event.tool)];
    for (name, value) in texts {
        if let Some(v) = value {
            entry.insert(name.into(), json!(v));
        }
    }
    if let Some(args) = &event.args {
        entry.insert("args".into(), Value::Object(args.clone()));
    }
    if let Some(reason) = &event.reason {
        entry.insert("reason".into(), json!(reason));
    }
    if let Some(metadata) = &event.metadata {
        entry.insert("metadata".into(), Value::Object(metadata.clone()));
    }
    let entry = Value::Object(entry);
    if crate::attenuation::json_nesting_exceeds(&entry, MAX_LINE_NESTING) {
        return refuse(format!(
            "a recorder line nests at most {MAX_LINE_NESTING} levels"
        ));
    }
    let mut out = String::new();
    py_dumps(&entry, &mut out);
    Ok(out)
}

/// A protocol time as Python's `datetime.isoformat()` writes it in UTC, and a
/// `Z`: whole seconds, then `.ffffff` only when the microseconds are not 0.
/// Digits past the microsecond are dropped, as a Python `datetime` drops them.
fn iso_timestamp(value: &str) -> Result<String> {
    let ns = crate::time::parse_protocol_time_ns(value)
        .map_err(|_| CoreError::Json("timestamp must be a protocol time".into()))?;
    let seconds = ns.div_euclid(1_000_000_000);
    let micros = ns.rem_euclid(1_000_000_000) / 1_000;
    // The time grammar keeps every instant inside years 1 to 9999.
    let whole = crate::time::epoch_seconds_to_iso(seconds as i64);
    let base = whole.trim_end_matches('Z');
    Ok(if micros == 0 {
        format!("{base}Z")
    } else {
        format!("{base}.{micros:06}Z")
    })
}

/// `recorderLine`: `{"timestamp", "event", "did"?, "tool"?, "args"?,
/// "reason"?, "metadata"?}` to `{"line"}`, with no newline. A member that is
/// null is left out of the line, as the reference leaves it out.
pub(crate) fn recorder_line_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let request = object(
        request,
        &[
            "fn",
            "timestamp",
            "event",
            "did",
            "tool",
            "args",
            "reason",
            "metadata",
        ],
    )?;
    let given = |name: &str| request.get(name).filter(|v| !v.is_null());
    let text = |name: &str| -> Result<Option<String>> {
        match given(name) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => refuse(format!("{name} must be text")),
        }
    };
    let members = |name: &str| -> Result<Option<Map<String, Value>>> {
        match given(name) {
            None => Ok(None),
            Some(Value::Object(o)) => Ok(Some(o.clone())),
            Some(_) => refuse(format!("{name} must be a JSON object")),
        }
    };
    let event = Event {
        timestamp: text("timestamp")?
            .ok_or_else(|| CoreError::Json("timestamp is required".into()))?,
        event: text("event")?.ok_or_else(|| CoreError::Json("event is required".into()))?,
        did: text("did")?,
        tool: text("tool")?,
        args: members("args")?,
        reason: text("reason")?,
        metadata: members("metadata")?,
    };
    Ok(json!({ "line": line(&event)? }))
}

/// A value as Python's `json.dumps` writes it with its defaults.
fn py_dumps(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => match (n.as_i64(), n.as_u64(), n.as_f64()) {
            (Some(i), _, _) => out.push_str(&i.to_string()),
            (None, Some(u), _) => out.push_str(&u.to_string()),
            (None, None, Some(f)) => out.push_str(&crate::grant_chain::py_repr_float(f)),
            (None, None, None) => out.push_str("null"),
        },
        Value::String(s) => py_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                py_dumps(item, out);
            }
            out.push(']');
        }
        Value::Object(members) => {
            out.push('{');
            for (i, (name, item)) in members.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                py_string(name, out);
                out.push_str(": ");
                py_dumps(item, out);
            }
            out.push('}');
        }
    }
}

/// A string as Python's `json.dumps` writes it with `ensure_ascii`: the short
/// escapes for quote, backslash and five control characters, and `\uXXXX`
/// (lower case, a surrogate pair above U+FFFF) for every other character
/// outside space to tilde.
fn py_string(s: &str, out: &mut String) {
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
