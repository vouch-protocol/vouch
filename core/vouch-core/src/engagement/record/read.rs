//! Reading helpers for the grant record: record text (3.9), objects and
//! their members, and the plain value kinds of 3.3.16 (text, ID strings,
//! tokens, integers, digests). Every refusal carries an absolute JSON
//! Pointer: a request pointer from a builder, a grant pointer from the
//! validator.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{Map, Value};

use super::codes;
use crate::engagement::names::{codes as vcodes, Refusal};
use crate::engagement::time::TimeError;

/// A result whose error is a refusal with an absolute path.
pub(super) type R<T> = Result<T, Refusal>;

/// The deepest nesting a record, request or grant may have, in every build:
/// the core's no_std limit. A grant itself nests about ten levels.
pub(super) const MAX_NESTING: usize = crate::nesting::NO_STD_MAX_NESTING;

/// Refuse a value that nests past [`MAX_NESTING`] (`too_deep`), with a walk
/// that does not recurse.
pub(super) fn depth(value: &Value) -> R<()> {
    if crate::attenuation::json_nesting_exceeds(value, MAX_NESTING) {
        return Err(refuse(codes::TOO_DEEP, "", crate::nesting::TOO_DEEP));
    }
    Ok(())
}

/// The largest integer every JSON reader holds exactly: 2^53 - 1.
pub(super) const MAX_SAFE: i64 = (1 << 53) - 1;

/// A refusal at an absolute `path`.
pub(super) fn refuse(code: &'static str, path: &str, detail: impl Into<String>) -> Refusal {
    Refusal::new(code, detail).at(path)
}

/// A time refusal, carried unchanged.
pub(super) fn from_time(e: TimeError) -> Refusal {
    Refusal {
        code: e.code,
        path: e.path,
        detail: e.detail,
    }
}

/// Join a pointer and one member name (RFC 6901 escaping).
pub(super) fn join(base: &str, member: &str) -> String {
    crate::engagement::time::join(base, member)
}

/// Join a pointer and a list index.
pub(super) fn at(base: &str, index: usize) -> String {
    format!("{base}/{index}")
}

/// A byte order mark, U+FEFF (round 11 F11-9).
pub(super) const BYTE_ORDER_MARK: char = '\u{feff}';

/// A UTF-8 byte order mark (`EF BB BF`) read as windows-1252 or Latin-1:
/// a file saved as UTF-8 and read in the wrong encoding starts with these
/// three characters (round 12 F12-14).
const MISREAD_BYTE_ORDER_MARK: &str = "\u{ef}\u{bb}\u{bf}";

/// Read record or request text (3.9): at most 1 MiB, JSON, no member named
/// twice in one object, no whole-number literal outside 64 bits, nesting
/// within the core's limits, and an object at the top.
///
/// Round 11 F11-9: the text may begin with one U+FEFF (a byte order mark),
/// which is skipped before parsing (RFC 8259 section 8.1). So a file saved
/// by an editor that adds one reads the same in every language. A second
/// one, or one anywhere else between tokens, is `json_invalid`.
///
/// Round 12 F12-6: the size limit counts the text after that one mark, so a
/// host that strips the mark and one that keeps it get the same answer.
///
/// Round 13 F13-3: the limit belongs to each record. A record given as text
/// is measured here, as its UTF-8 bytes after one leading mark, as written
/// (indentation counts); a record given as a value is measured as its JCS
/// form ([`super::record_value_size`]).
pub(super) fn record_text(text: &str) -> R<Value> {
    let text = text.strip_prefix(BYTE_ORDER_MARK).unwrap_or(text);
    if text.len() > super::MAX_RECORD_BYTES {
        return Err(refuse(
            codes::TOO_LARGE,
            "",
            format!(
                "the text is {} bytes, not counting one leading byte order mark; a grant, \
                 request or record text is at most {} bytes (1 MiB), counted as written, \
                 indentation included: store grants without indentation, as the core writes \
                 them, or pass the record as a value",
                text.len(),
                super::MAX_RECORD_BYTES
            ),
        ));
    }
    if text.starts_with(BYTE_ORDER_MARK) {
        return Err(refuse(
            codes::JSON_INVALID,
            "",
            "the text starts with two byte order marks (U+FEFF); a text may start with one, \
             which is skipped, so remove the other",
        ));
    }
    if text.starts_with(MISREAD_BYTE_ORDER_MARK) {
        return Err(refuse(
            codes::JSON_INVALID,
            "",
            "the text starts with U+00EF U+00BB U+00BF, a UTF-8 byte order mark read in another \
             encoding: this file was read in the wrong encoding; read it as UTF-8",
        ));
    }
    // A grant nests about ten levels; past the core's no_std limit the text
    // is refused in every build, before the parser recurses into it.
    if crate::nesting::text_too_deep(text.as_bytes(), MAX_NESTING) {
        return Err(refuse(codes::TOO_DEEP, "", crate::nesting::TOO_DEEP));
    }
    let value = crate::authority_state::parse_json_no_duplicates(text).map_err(|e| {
        let message = match &e {
            crate::error::CoreError::Json(m) => m.clone(),
            other => other.to_string(),
        };
        if message.starts_with("duplicate key") {
            refuse(
                codes::DUPLICATE_MEMBER,
                "",
                format!("{message}: a member is named twice in one object"),
            )
        } else if message.starts_with("the whole number") {
            refuse(vcodes::WRONG_TYPE, "", message)
        } else if message.contains(crate::nesting::TOO_DEEP)
            || message.contains("recursion limit exceeded")
        {
            refuse(codes::TOO_DEEP, "", crate::nesting::TOO_DEEP)
        } else {
            refuse(
                codes::JSON_INVALID,
                "",
                format!(
                    "the text is not JSON ({message}); convert YAML or XML to JSON first, as the \
                     docs show"
                ),
            )
        }
    })?;
    if !value.is_object() {
        return Err(refuse(
            codes::NOT_AN_OBJECT,
            "",
            "a grant, request or record is a JSON object at its top level",
        ));
    }
    Ok(value)
}

/// The JSON type of a value, for details.
pub(super) fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "a list",
        Value::Object(_) => "an object",
    }
}

/// The value as an object, else `wrong_type`.
pub(super) fn object<'a>(value: &'a Value, path: &str, what: &str) -> R<&'a Map<String, Value>> {
    value.as_object().ok_or_else(|| {
        refuse(
            vcodes::WRONG_TYPE,
            path,
            format!("{what} is an object, not {}", type_name(value)),
        )
    })
}

/// The value as a list, else `wrong_type`.
pub(super) fn list<'a>(value: &'a Value, path: &str, what: &str) -> R<&'a Vec<Value>> {
    value.as_array().ok_or_else(|| {
        refuse(
            vcodes::WRONG_TYPE,
            path,
            format!("{what} is a list, not {}", type_name(value)),
        )
    })
}

/// The value as a string, else `wrong_type`.
pub(super) fn string<'a>(value: &'a Value, path: &str, what: &str) -> R<&'a str> {
    value.as_str().ok_or_else(|| {
        refuse(
            vcodes::WRONG_TYPE,
            path,
            format!("{what} is a string, not {}", type_name(value)),
        )
    })
}

/// Refuse the byte-smallest member of `obj` that `allowed` does not name
/// (`unknown_member`), so the answer does not depend on member order.
pub(super) fn first_unknown(obj: &Map<String, Value>, allowed: &[&str], path: &str) -> R<()> {
    if let Some(k) = obj
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()))
        .min_by(|a, b| a.as_bytes().cmp(b.as_bytes()))
    {
        let shown: String = k.chars().take(64).collect();
        return Err(refuse(
            vcodes::UNKNOWN_MEMBER,
            &join(path, k),
            format!(
                "{shown:?} is not a member here; an unknown member could be a rule a newer \
                 version added, so it is refused"
            ),
        ));
    }
    Ok(())
}

/// The bidirectional controls 3.3.16 refuses in text (round 7 W13).
const BIDI_CONTROLS: [char; 12] = [
    '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

/// True for a character that prints as nothing: Unicode's
/// Default_Ignorable_Code_Point, in the core's recorded Unicode version
/// (15.1.0), from the generated table in `record/ignorable.rs` (round 13
/// F13-6). It holds the seven characters of round 12 F12-8 (U+00AD, U+180E,
/// U+200B, U+200C, U+200D, U+2060 and U+FEFF), the Hangul fillers, the
/// variation selectors and the tag characters, among others.
pub(crate) fn is_default_ignorable(c: char) -> bool {
    let c = c as u32;
    super::ignorable::RANGES
        .binary_search_by(|(lo, hi)| {
            if *hi < c {
                core::cmp::Ordering::Less
            } else if *lo > c {
                core::cmp::Ordering::Greater
            } else {
                core::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// True for a character a text may not start or end with: white space (the
/// Unicode White_Space property) or a character that prints as nothing
/// ([`is_default_ignorable`]).
fn blank_at_end(c: char) -> bool {
    c.is_whitespace() || is_default_ignorable(c)
}

/// True when `text` follows 3.3.16's text rule (round 7 W13): 1 to 512
/// Unicode scalar values, no control character (general category Cc), no
/// bidirectional control, and no white space (the Unicode White_Space
/// property) at either end. Text is kept as written and never normalized.
///
/// Round 12 F12-8, widened by round 13 F13-6: nor may it start or end with a
/// character that prints as nothing ([`is_default_ignorable`]), so
/// `"\u{200B}PO 4500012345"` and `"\u{3164}"` are refused rather than shown
/// as `"PO 4500012345"` and an empty field. These checks use one fixed range
/// list, recorded with its source in `versions.json`.
pub(crate) fn is_text(text: &str) -> bool {
    let n = text.chars().count();
    (1..=512).contains(&n)
        && !text
            .chars()
            .any(|c| c.is_control() || BIDI_CONTROLS.contains(&c))
        && !text.starts_with(blank_at_end)
        && !text.ends_with(blank_at_end)
}

/// The detail for a text [`is_text`] refuses. When the text starts or ends
/// with a character that prints as nothing, the detail names it (round 13
/// F13-6), and says so when it is an emoji variation selector or a tag
/// character, which a flag or an emoji can leave at the end.
fn text_detail(text: &str, what: &str) -> String {
    const RULE: &str = "text: 1 to 512 characters, with no control or bidirectional control \
                        character, and no white space or character that prints as nothing at \
                        either end";
    let first = text.chars().next();
    let last = text.chars().next_back();
    let ignorable = match (first, last) {
        (Some(c), _) if is_default_ignorable(c) => Some(("starts", c)),
        (_, Some(c)) if is_default_ignorable(c) => Some(("ends", c)),
        _ => None,
    };
    match ignorable {
        Some((side, c)) => {
            let code = c as u32;
            let kind = match code {
                0xFE00..=0xFE0F | 0xE0100..=0xE01EF => {
                    " (a variation selector, such as an emoji's)"
                }
                0xE0000..=0xE007F => " (a tag character, such as a flag's)",
                _ => "",
            };
            format!(
                "{what} {side} with U+{code:04X}{kind}, a character that prints as nothing; \
                 remove it. {what} is {RULE}"
            )
        }
        None => format!("{what} is {RULE}"),
    }
}

/// Read text (3.3.16): a string (`wrong_type`) that [`is_text`] accepts
/// (`text_invalid`).
pub(super) fn text(value: &Value, path: &str, what: &str) -> R<String> {
    let s = string(value, path, what)?;
    if !is_text(s) {
        return Err(refuse(codes::TEXT_INVALID, path, text_detail(s, what)));
    }
    Ok(s.to_string())
}

/// True for an ID string (3.3.16): 1 to 128 characters from ASCII letters,
/// digits, `.`, `_`, `:`, `/` and `-`.
pub(crate) fn is_id_string(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_:/".contains(&b))
}

/// Read an ID string (`wrong_type`, `id_invalid`).
pub(super) fn id_string(value: &Value, path: &str, what: &str) -> R<String> {
    let s = string(value, path, what)?;
    if !is_id_string(s) {
        return Err(refuse(
            codes::ID_INVALID,
            path,
            format!(
                "{what} is an ID: 1 to 128 characters from ASCII letters, digits, '.', '_', ':', \
                 '/' and '-'"
            ),
        ));
    }
    Ok(s.to_string())
}

/// True for a token (3.3.16): `[a-z0-9][a-z0-9_.-]{0,63}`.
pub(crate) fn is_token(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_.-".contains(c))
}

/// Read a token (`wrong_type`, `token_invalid`).
pub(super) fn token(value: &Value, path: &str, what: &str) -> R<String> {
    let s = string(value, path, what)?;
    if !is_token(s) {
        let shown: String = s.chars().take(64).collect();
        return Err(refuse(
            codes::TOKEN_INVALID,
            path,
            format!(
                "{shown:?} is not a token: a lower-case letter or digit, then up to 63 lower-case \
                 letters, digits, '_', '.' or '-'"
            ),
        ));
    }
    Ok(s.to_string())
}

/// Read an integer in `low..=high` (3.3.16): only an integer literal counts
/// (a fraction, an exponent and `-0` are `wrong_type`). Out of range gives
/// `out_of_range`.
pub(super) fn int(
    value: &Value,
    low: i64,
    high: i64,
    path: &str,
    out_of_range: &'static str,
) -> R<i64> {
    crate::engagement::time::read_int(value, low, high, path, out_of_range).map_err(from_time)
}

/// True for a digest (3.3.16): `"u"` and 46 base64url characters that decode
/// to `0x12 0x20` and 32 bytes and encode back to the same text.
pub(crate) fn is_digest(s: &str) -> bool {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let Some(rest) = s.strip_prefix('u') else {
        return false;
    };
    if rest.len() != 46 {
        return false;
    }
    match URL_SAFE_NO_PAD.decode(rest) {
        Ok(bytes) => {
            bytes.len() == 34
                && bytes[0] == 0x12
                && bytes[1] == 0x20
                && URL_SAFE_NO_PAD.encode(&bytes) == rest
        }
        Err(_) => false,
    }
}

/// Read a digest (`wrong_type`, `digest_invalid`).
pub(super) fn digest(value: &Value, path: &str, what: &str) -> R<String> {
    let s = string(value, path, what)?;
    if !is_digest(s) {
        return Err(refuse(
            codes::DIGEST_INVALID,
            path,
            format!(
                "{what} is a digest: \"u\" and the base64url form of 0x12 0x20 and a SHA-256 hash, \
                 46 characters"
            ),
        ));
    }
    Ok(s.to_string())
}

/// The pointer of the first place where `input` differs from `canonical`,
/// members in byte order and list entries by index, or None when the two
/// are the same JSON. The walk follows `canonical`, so it is as deep as the
/// canonical form, never deeper.
pub(super) fn first_difference(canonical: &Value, input: &Value, path: &str) -> Option<String> {
    match (canonical, input) {
        (Value::Object(a), Value::Object(b)) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort_by(|x, y| x.as_bytes().cmp(y.as_bytes()));
            keys.dedup();
            for k in keys {
                match (a.get(k), b.get(k)) {
                    (Some(x), Some(y)) => {
                        if let Some(p) = first_difference(x, y, &join(path, k)) {
                            return Some(p);
                        }
                    }
                    _ => return Some(join(path, k)),
                }
            }
            None
        }
        (Value::Array(a), Value::Array(b)) => {
            for i in 0..a.len().max(b.len()) {
                match (a.get(i), b.get(i)) {
                    (Some(x), Some(y)) => {
                        if let Some(p) = first_difference(x, y, &at(path, i)) {
                            return Some(p);
                        }
                    }
                    _ => return Some(at(path, i)),
                }
            }
            None
        }
        (Value::Object(_), _) | (Value::Array(_), _) => Some(path.to_string()),
        _ => (canonical != input).then(|| path.to_string()),
    }
}

/// `not_canonical` at the first difference between the canonical form and
/// the input, if any.
pub(super) fn require_canonical(canonical: &Value, input: &Value, path: &str, what: &str) -> R<()> {
    match first_difference(canonical, input, path) {
        None => Ok(()),
        Some(p) => Err(refuse(
            vcodes::NOT_CANONICAL,
            &p,
            format!("{what} is not in its canonical form; a builder writes it differently"),
        )),
    }
}
