//! Reads the members of a rule request.
//!
//! A request holds only names the rule knows. A name it does not know is
//! refused, so a mistyped option never goes unseen.

use crate::prelude::*;

use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};

/// The answer of a rule that this build of the library does not have yet. It
/// is always an error, so a caller refuses.
#[allow(dead_code)]
pub(crate) fn not_built<T>(name: &str) -> Result<T> {
    Err(CoreError::Json(format!(
        "\"{name}\" is not in this build of the library"
    )))
}

/// The request as an object that holds only the `allowed` members.
pub(crate) fn object<'a>(request: &'a Value, allowed: &[&str]) -> Result<&'a Map<String, Value>> {
    let members = request
        .as_object()
        .ok_or_else(|| CoreError::Json("the request must be an object".into()))?;
    if members.keys().any(|name| !allowed.contains(&name.as_str())) {
        return Err(CoreError::Json(format!(
            "the request holds a member this rule does not know. It takes: {}",
            allowed.join(", ")
        )));
    }
    Ok(members)
}

/// The name of the rule a request asks for (its "fn" member).
pub(crate) fn rule_name(request: &Value) -> Result<&str> {
    request
        .get("fn")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("\"fn\" must be a string".into()))
}

/// The refusal for a rule name that does not exist. `known` lists the ones
/// that do.
pub(crate) fn unknown_rule<T>(known: &[&str]) -> Result<T> {
    Err(CoreError::Json(format!(
        "\"fn\" must be one of: {}",
        known.join(", ")
    )))
}

/// A rule that answers one JSON request.
pub(crate) type Rule = fn(&Value) -> Result<Value>;

/// The rule a table gives for the request's `fn`. A name not in the table is
/// refused with the names that are, so the table is the one list of them.
pub(crate) fn rule_from(table: &[(&str, Rule)], request: &Value) -> Result<Rule> {
    let name = rule_name(request)?;
    match table.iter().find(|(known, _)| *known == name) {
        Some((_, rule)) => Ok(*rule),
        None => unknown_rule(&table.iter().map(|(known, _)| *known).collect::<Vec<_>>()),
    }
}

/// Run a rule on a request text that may hold a secret, such as a seed or a
/// sealed amount. The text, and every string and number of the parsed
/// request, are wiped once the rule has run. The text is read strictly, by
/// [`read_json_text`]: a name twice in one object is refused.
pub(crate) fn with_secrets(request: String, rule: fn(&Value) -> Result<Value>) -> Result<Value> {
    let request = Zeroizing::new(request);
    let mut value = read_json_text(&request)?;
    let out = rule(&value);
    wipe_numbers(&mut value);
    crate::jcs::wipe_strings(&mut value);
    out
}

/// Write 0 over every number of a parsed request before it is dropped. A
/// number holds no memory of its own, so writing over it in place is enough.
fn wipe_numbers(value: &mut Value) {
    let mut pending = alloc::vec![value];
    while let Some(v) = pending.pop() {
        match v {
            Value::Number(_) => {
                *v = Value::from(0u8);
                // Keep the write: the value is dropped right after.
                core::hint::black_box(&*v);
            }
            Value::Array(items) => pending.extend(items.iter_mut()),
            Value::Object(map) => pending.extend(map.values_mut()),
            _ => {}
        }
    }
}

/// The deepest JSON the strict reader ([`strict_json`]) takes back, the
/// value itself being level 1. A record nested deeper is never signed and
/// never checked.
pub(crate) const MAX_NESTING: usize = 127;

/// Reads JSON text strictly, the way Python reads it. A name given twice, a
/// whole number outside 64 bits, NaN and Infinity are refused.
///
/// Python reads the number `-0` as the whole number 0, while the parser here
/// would read it as the float -0.0. The two print apart, so a `-0` written
/// with no fraction and no exponent is read as `0`.
pub(crate) fn read_json_text(text: &str) -> Result<Value> {
    let bytes = text.as_bytes();
    let mut fixed: Option<Zeroizing<Vec<u8>>> = None;
    let (mut in_string, mut escaped) = (false, false);
    for (at, &byte) in bytes.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        // A minus that starts a number follows no digit, point or exponent
        // mark: in 1e-0 the minus belongs to the exponent.
        let starts_number = at == 0 || !matches!(bytes[at - 1], b'0'..=b'9' | b'.' | b'e' | b'E');
        if byte == b'"' {
            in_string = true;
        } else if byte == b'-'
            && starts_number
            && bytes.get(at + 1) == Some(&b'0')
            && !matches!(bytes.get(at + 2), Some(b'.' | b'e' | b'E' | b'0'..=b'9'))
        {
            // A space is allowed before any value, so the length stays.
            fixed.get_or_insert_with(|| Zeroizing::new(bytes.to_vec()))[at] = b' ';
        }
    }
    match fixed {
        Some(fixed) => {
            let fixed = core::str::from_utf8(&fixed)
                .map_err(|_| CoreError::Json("the request is not UTF-8 text".into()))?;
            strict_json(fixed)
        }
        None => strict_json(text),
    }
}

/// JSON text read strictly ([`crate::authority_state::parse_json_no_duplicates`]).
/// An error never repeats what the text holds: a name given twice and a
/// whole number past 64 bits are named by their kind only, because either
/// may be part of a secret, and any other message is cut by
/// [`short_error`].
pub(crate) fn strict_json(text: &str) -> Result<Value> {
    crate::authority_state::parse_json_no_duplicates(text).map_err(|e| refused(strict_error(&e)))
}

/// The message of a strict read error, with nothing of the text in it.
fn strict_error(error: &CoreError) -> String {
    let message = match error {
        CoreError::Json(text) => text.as_str(),
        _ => return short_error(error),
    };
    // serde_json ends a message with the place: " at line L column C".
    let place = message
        .rfind(" at line ")
        .map_or("", |at| &message[at..])
        .trim_end();
    if message.starts_with("duplicate key ") {
        format!("a name is given twice{place}")
    } else if message.starts_with("the whole number ") {
        "a whole number in the text is outside the 64-bit range, so it has no exact JSON \
         reading"
            .to_string()
    } else {
        short_error(error)
    }
}

/// A plain refusal of a request: an error, which a caller reads as no.
pub(crate) fn refused(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

/// [`refused`], as the result of a rule.
pub(crate) fn refuse<T>(text: impl Into<String>) -> Result<T> {
    Err(refused(text))
}

/// A member that must be text.
pub(crate) fn text_member<'a>(request: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    request
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| refused(format!("{name} must be text")))
}

/// A member that may be left out or null, and is otherwise text.
pub(crate) fn optional_text<'a>(
    request: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a str>> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => refuse(format!("{name} must be text or null")),
    }
}

/// A credential id: the one given, else a fresh `urn:uuid:` id. Empty text
/// counts as not given, as in the reference.
pub(crate) fn id_or_new(given: Option<&str>) -> Result<String> {
    match given.filter(|id| !id.is_empty()) {
        Some(id) => Ok(id.to_string()),
        None => crate::issuance::new_credential_id(),
    }
}

/// The `credentialId` member of a builder, read with [`id_or_new`]: left out,
/// null or empty makes a fresh one, and anything but text is an error.
pub(crate) fn credential_id(request: &Map<String, Value>) -> Result<String> {
    match present(request, "credentialId") {
        None => id_or_new(None),
        Some(Value::String(id)) => id_or_new(Some(id)),
        Some(_) => refuse("credentialId must be text"),
    }
}

/// Text that must be a protocol time, as exact nanoseconds. `name` says
/// which member it is, for the message.
pub(crate) fn protocol_time_ns(text: &str, name: &str) -> Result<i128> {
    crate::time::parse_protocol_time_ns(text)
        .map_err(|_| refused(format!("{name} must be a protocol time")))
}

/// A member that must be a protocol time: its text and its exact
/// nanoseconds.
pub(crate) fn protocol_time<'a>(
    request: &'a Map<String, Value>,
    name: &str,
) -> Result<(&'a str, i128)> {
    let text = text_member(request, name)?;
    Ok((text, protocol_time_ns(text, name)?))
}

/// A member that must be there and not null.
pub(crate) fn required<'a>(request: &'a Map<String, Value>, name: &str) -> Result<&'a Value> {
    request
        .get(name)
        .filter(|v| !v.is_null())
        .ok_or_else(|| refused(format!("{name} is required")))
}

/// A member that may be left out; null counts as left out.
pub(crate) fn present<'a>(request: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    request.get(name).filter(|v| !v.is_null())
}

/// The object at `names` inside `value`; None when there is none.
pub(crate) fn obj<'a>(value: &'a Value, names: &[&str]) -> Option<&'a Map<String, Value>> {
    let mut at = value;
    for name in names {
        at = at.get(name)?;
    }
    at.as_object()
}

/// A member of an object that may not be there.
pub(crate) fn get<'a>(map: Option<&'a Map<String, Value>>, name: &str) -> Option<&'a Value> {
    map.and_then(|m| m.get(name))
}

/// True when the record's `type` is `name`, or a list that holds it.
pub(crate) fn has_type(credential: &Value, name: &str) -> bool {
    match credential.get("type") {
        Some(Value::String(t)) => t == name,
        Some(Value::Array(types)) => types.iter().any(|t| t.as_str() == Some(name)),
        _ => false,
    }
}

/// True when the value nests deeper than a record may.
pub(crate) fn too_deep(value: &Value) -> bool {
    crate::attenuation::json_nesting_exceeds(value, MAX_NESTING)
}

/// The longest error message [`short_error`] gives, in characters.
const MAX_ERROR: usize = 300;

/// An error's message with any quoted text in it cut to 40 characters, and
/// the whole cut at [`MAX_ERROR`] characters, so a long name from outside is
/// never echoed whole.
pub(crate) fn short_error(error: &CoreError) -> String {
    let message = match error {
        CoreError::Json(text) => text.clone(),
        other => other.to_string(),
    };
    let mut out = String::new();
    for (i, part) in message.split('"').enumerate() {
        if i > 0 {
            out.push('"');
        }
        if i % 2 == 1 && part.chars().count() > 40 {
            out.extend(part.chars().take(40));
            out.push_str("...");
        } else {
            out.push_str(part);
        }
    }
    if let Some((end, _)) = out.char_indices().nth(MAX_ERROR) {
        out.truncate(end);
        out.push_str("...");
    }
    out
}

/// A signed record given as JSON text, read strictly. Absent or null is
/// None. Any other value, or text that does not read, is an error.
pub(crate) fn record_text(request: &Map<String, Value>, name: &str) -> Result<Option<Value>> {
    match present(request, name) {
        None => Ok(None),
        Some(Value::String(text)) => read_json_text(text)
            .map(Some)
            .map_err(|_| refused(format!("{name} is not JSON text that can be read strictly"))),
        Some(_) => Err(refused(format!(
            "{name} must be the record's JSON text, so no number changes on the way"
        ))),
    }
}

/// [`record_text`] for a record that must be given.
pub(crate) fn required_record(request: &Map<String, Value>, name: &str) -> Result<Value> {
    record_text(request, name)?.ok_or_else(|| refused(format!("{name} is required")))
}

/// A list of signed records, each given as JSON text and read strictly.
/// Absent or null is an empty list. A text that cannot be read is an `Err`
/// in its place, for a rule that answers such a record with a reason.
pub(crate) fn record_text_list(
    request: &Map<String, Value>,
    name: &str,
) -> Result<Vec<Result<Value>>> {
    let not_texts = || {
        refused(format!(
            "{name} must be a list of JSON texts, one per record"
        ))
    };
    match present(request, name) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| match item {
                Value::String(text) => Ok(read_json_text(text).map_err(|_| {
                    refused(format!(
                        "an item of {name} is not JSON text that can be read strictly"
                    ))
                })),
                _ => Err(not_texts()),
            })
            .collect(),
        Some(_) => Err(not_texts()),
    }
}

/// [`record_text_list`] where a text that cannot be read is an error.
pub(crate) fn record_texts(request: &Map<String, Value>, name: &str) -> Result<Vec<Value>> {
    record_text_list(request, name)?.into_iter().collect()
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn every_number_of_a_request_is_written_over() {
        let mut v = serde_json::json!({
            "magnitude": 123456, "n": -7, "f": 2.5, "list": [1, {"deep": 9}], "s": "x"
        });
        wipe_numbers(&mut v);
        assert_eq!(
            v,
            serde_json::json!({"magnitude": 0, "n": 0, "f": 0, "list": [0, {"deep": 0}], "s": "x"})
        );
    }

    /// `levels` objects, one inside the other.
    fn nested(levels: usize) -> String {
        format!("{}1{}", "{\"x\":".repeat(levels), "}".repeat(levels))
    }

    #[test]
    fn the_depth_limit_is_the_strict_readers() {
        let deepest = strict_json(&nested(MAX_NESTING)).unwrap();
        assert!(!too_deep(&deepest));
        assert!(strict_json(&nested(MAX_NESTING + 1)).is_err());
    }

    /// A private claim or a secret may hold the name or the number, so an
    /// error never repeats them. It says where, when it can.
    #[test]
    fn a_strict_read_error_repeats_nothing_of_the_text() {
        let twice = r#"{"claim": {"my secret plan": 1, "my secret plan": 2}}"#;
        let error = read_json_text(twice).unwrap_err().to_string();
        assert!(!error.contains("secret"), "{error}");
        assert!(error.contains("given twice at line 1 column"), "{error}");
        let wide = r#"{"claim": {"secretAmount": 100000000000000000001}}"#;
        let error = read_json_text(wide).unwrap_err().to_string();
        assert!(!error.contains("100000000000000000001"), "{error}");
        assert!(error.contains("64-bit range"), "{error}");
        let error = with_secrets(twice.to_string(), |_| Ok(Value::Null))
            .unwrap_err()
            .to_string();
        assert!(!error.contains("secret"), "{error}");
    }
}
