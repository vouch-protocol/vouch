//! Small readers and writers the media, transport and tool rules share.
//!
//! Each rule reads its request with these, so one kind of bad member gets
//! one refusal, in every rule and every language.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};

/// The most rounds one media check that asks the host for answers
/// (`c2paStep`) may take. Each round asks for something new, so a real
/// check needs six at most.
pub(crate) const MAX_HOST_ROUNDS: usize = 64;

/// Bytes as lower-case hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

/// The SHA-256 of `data`, as lower-case hex.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// Whether `text` is a SHA-256 as the reference writes it: exactly 64
/// lower-case hex letters. One spelling only, so two hashes of the same
/// bytes always compare equal.
pub(crate) fn is_sha256(text: &str) -> bool {
    text.len() == 64 && is_lower_hex(text)
}

/// Whether `text` is whole bytes written as lower-case hex, the one way
/// the reference writes bytes as hex.
pub(crate) fn is_lower_hex(text: &str) -> bool {
    text.len().is_multiple_of(2)
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `c` is white space as Python's `str.isspace` reads it: Rust's
/// white space, and the four separators U+001C to U+001F.
pub(crate) fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Whether `text` is a DID as the reference reads one: `did:`, a method of
/// lower-case letters and digits, `:`, and at least one more character,
/// with no white space anywhere. So `did:KEY:...` is not a second way to
/// write a did:key.
pub(crate) fn is_did(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("did:") else {
        return false;
    };
    let Some((method, id)) = rest.split_once(':') else {
        return false;
    };
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && !id.is_empty()
        && !text.chars().any(py_isspace)
}

/// Python's `str()` of a JSON value: text as it is, anything else as `repr`
/// (a missing value is `None`).
pub(crate) fn py_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        other => crate::grant_chain::py_repr(other),
    }
}

/// The white space Python's `int()` and `float()` cut from both ends of a
/// text. It is `str.isspace` without the four separators U+001C to U+001F:
/// Python keeps those, so `int("5\x1c")` is an error. That set is exactly
/// Rust's white space.
fn py_number_space(c: char) -> bool {
    c.is_whitespace()
}

/// Python's `int()` of a JSON value: a boolean is 0 or 1, a float is cut
/// toward zero, and text holds ASCII digits with single underscores between.
pub(crate) fn py_int(value: &Value) -> Result<i128> {
    let bad = || crate::rule_request::refused("not a whole number");
    match value {
        Value::Bool(b) => Ok(i128::from(*b)),
        Value::Number(n) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from))
            // `as` stops at the ends of i128, which no count here reaches.
            .or_else(|| n.as_f64().map(|f| f as i128))
            .ok_or_else(bad),
        Value::String(text) => {
            let text = text.trim_matches(py_number_space);
            let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
            let well_formed = digits.len() <= 4300
                && digits
                    .split('_')
                    .all(|run| !run.is_empty() && run.bytes().all(|b| b.is_ascii_digit()));
            if !well_formed {
                return Err(bad());
            }
            let size = digits
                .bytes()
                .filter(u8::is_ascii_digit)
                .fold(0i128, |n, d| {
                    n.saturating_mul(10).saturating_add(i128::from(d - b'0'))
                });
            Ok(if text.starts_with('-') { -size } else { size })
        }
        _ => Err(bad()),
    }
}

/// A whole number as a signed record holds it: 64 bits, signed or not.
pub(crate) fn whole_number(number: i128) -> Result<Value> {
    i64::try_from(number)
        .map(Value::from)
        .or_else(|_| u64::try_from(number).map(Value::from))
        .map_err(|_| crate::rule_request::refused("a whole number is outside the 64-bit range"))
}

/// Python's `float()` of a JSON value: a number, a boolean, or text that
/// spells one (an underscore only between two digits). `inf` and `nan` read
/// as they do in Python; a caller that needs a finite number checks.
pub(crate) fn py_float(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        Value::String(text) => {
            let text = text.trim_matches(py_number_space);
            let bytes = text.as_bytes();
            let digit = |at: usize| bytes.get(at).is_some_and(u8::is_ascii_digit);
            let placed = bytes
                .iter()
                .enumerate()
                .all(|(at, byte)| *byte != b'_' || (at > 0 && digit(at - 1) && digit(at + 1)));
            placed.then(|| text.replace('_', "").parse().ok())?
        }
        _ => None,
    }
}

/// A member that must be text.
pub(crate) fn text_member<'a>(obj: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    obj.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| not_a_string(name))
}

/// The refusal for a member that must be text and is not, or is missing.
/// Every rule uses these words.
pub(crate) fn not_a_string(name: &str) -> CoreError {
    CoreError::Json(format!("\"{name}\" must be a string"))
}

/// A member that may be text, null or left out.
pub(crate) fn optional_text<'a>(
    obj: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a str>> {
    match obj.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(CoreError::Json(format!(
            "\"{name}\" must be a string or null"
        ))),
    }
}

/// A member that holds bytes in standard base64. The copy is wiped when
/// dropped.
pub(crate) fn bytes_member(obj: &Map<String, Value>, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    STANDARD
        .decode(text_member(obj, name)?)
        .map(Zeroizing::new)
        .map_err(|_| CoreError::Json(format!("\"{name}\" must be standard base64")))
}

/// A member that holds a 32-byte Ed25519 seed in standard base64. Every
/// rule refuses a bad seed with the same words. The copy is wiped when
/// dropped.
pub(crate) fn seed_member(obj: &Map<String, Value>, name: &str) -> Result<Zeroizing<[u8; 32]>> {
    let refusal = || {
        CoreError::Json(format!(
            "\"{name}\" must be a 32-byte Ed25519 seed in standard base64"
        ))
    };
    let text = obj.get(name).and_then(Value::as_str).ok_or_else(refusal)?;
    let decoded = Zeroizing::new(STANDARD.decode(text).map_err(|_| refusal())?);
    let mut seed = Zeroizing::new([0u8; 32]);
    if decoded.len() != seed.len() {
        return Err(refusal());
    }
    seed.copy_from_slice(&decoded);
    Ok(seed)
}

/// A strict Ed25519 public key in any form a caller writes one: a did:key,
/// a Multikey (`z6Mk...`), or a JWK as an object or its JSON text. None for
/// anything else, a weak key included. Every rule that takes a public key
/// reads it with this, so a key that works in one rule works in all.
pub(crate) fn public_key(given: &Value) -> Option<[u8; 32]> {
    crate::nesting::deep_guard!(None; given);
    let raw = match given {
        Value::String(s) if s.starts_with("did:key:") => {
            let value = s["did:key:".len()..].split('#').next().unwrap_or("");
            let decoded = crate::multikey::decode(value).ok()?;
            (decoded.algorithm == "Ed25519").then_some(decoded.raw_key)?
        }
        other => match crate::decision::key_entry_from_json(other) {
            crate::decision::KeyEntry::Ed25519(raw) => raw,
            _ => return None,
        },
    };
    if crate::proof_json::ed25519_public_key_problem(&raw).is_some() {
        return None;
    }
    raw.try_into().ok()
}

/// The member `name`: a public key in any form [`public_key`] reads. A
/// member that is missing or null is refused. A key that cannot be used is
/// `None`, and each rule answers that in its own way.
pub(crate) fn public_key_member(obj: &Map<String, Value>, name: &str) -> Result<Option<[u8; 32]>> {
    match obj.get(name) {
        None | Some(Value::Null) => Err(CoreError::Json(format!(
            "\"{name}\" must be given: a did:key, a Multikey or a JWK"
        ))),
        Some(given) => Ok(public_key(given)),
    }
}

/// A protocol time written to the second (`YYYY-MM-DDTHH:MM:SSZ`), the
/// fraction dropped, as the reference writes a time it signs.
pub(crate) fn to_second(time: &str) -> Result<String> {
    crate::issuance::format_protocol_time(crate::time::parse_protocol_time_ns(time)?)
}

fn base64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Python's `binascii.a2b_base64`. Without `strict` it skips letters outside
/// the alphabet and stops at the first full padding; with it (the
/// `validate=True` of `base64.b64decode`) both are refused.
pub(crate) fn a2b_base64(data: &[u8], strict: bool) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(data.len() / 4 * 3 + 3));
    if strict && data.first() == Some(&b'=') {
        return None;
    }
    let mut quad = 0u8;
    let mut left = 0u8;
    let mut pads = 0u8;
    let mut padding = false;
    for (i, &c) in data.iter().enumerate() {
        if c == b'=' {
            padding = true;
            if strict && quad == 0 {
                return None;
            }
            if quad >= 2 {
                pads += 1;
                if quad + pads >= 4 {
                    if strict && i + 1 < data.len() {
                        return None;
                    }
                    return Some(out);
                }
            }
            continue;
        }
        let Some(v) = base64_value(c) else {
            if strict {
                return None;
            }
            continue;
        };
        if strict && padding {
            return None;
        }
        pads = 0;
        match quad {
            0 => {
                quad = 1;
                left = v;
            }
            1 => {
                quad = 2;
                out.push((left << 2) | (v >> 4));
                left = v & 0x0f;
            }
            2 => {
                quad = 3;
                out.push((left << 4) | (v >> 2));
                left = v & 0x03;
            }
            _ => {
                quad = 0;
                out.push((left << 6) | v);
                left = 0;
            }
        }
    }
    (quad == 0).then_some(out)
}

/// Python's `base64.b64decode(text, validate=strict)`. Every rule that
/// reads base64 the way the reference does uses this one reader.
///: `None` where Python
/// raises.
pub(crate) fn py_b64decode(text: &str, strict: bool) -> Option<Zeroizing<Vec<u8>>> {
    if !text.is_ascii() {
        return None;
    }
    a2b_base64(text.as_bytes(), strict)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_did_is_read_as_the_reference_reads_it() {
        for good in [
            "did:key:z6Mk",
            "did:web:example.com",
            "did:x1:a",
            "did:web:a:b",
        ] {
            assert!(is_did(good), "{good}");
        }
        for bad in [
            "did:KEY:z6Mk",
            "did:Web:example.com",
            "did:x",
            "did:x:",
            "did::a",
            "did:web:a b",
            "did:web:example.com\n",
            "did:web:a\u{1c}",
            "did:web:a\u{a0}",
            "DID:key:z",
            "",
        ] {
            assert!(!is_did(bad), "{bad:?}");
        }
    }

    /// What Python (3.12 and 3.13 checked) gives for `int(c + "5" + c)` and
    /// `float(c + "5" + c)`, for every `c` that `str.isspace` calls white
    /// space: the four separators U+001C to U+001F are errors, the rest
    /// read as 5.
    #[test]
    fn numbers_cut_the_white_space_python_cuts() {
        let read = [
            0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003,
            0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f,
            0x3000,
        ];
        for code in read {
            let c = char::from_u32(code).unwrap();
            for text in [format!("{c}5"), format!("5{c}"), format!("{c}5{c}")] {
                assert_eq!(py_int(&json!(text)).unwrap(), 5, "{text:?}");
                assert_eq!(py_float(&json!(text)), Some(5.0), "{text:?}");
            }
        }
        for code in 0x1c..=0x1f {
            let c = char::from_u32(code).unwrap();
            assert!(py_isspace(c));
            for text in [format!("{c}5"), format!("5{c}"), format!("{c}5{c}")] {
                assert!(py_int(&json!(text)).is_err(), "{text:?}");
                assert_eq!(py_float(&json!(text)), None, "{text:?}");
            }
        }
        // Inside, white space is never read.
        assert!(py_int(&json!("5 5")).is_err());
        assert!(py_int(&json!("- 5")).is_err());
    }

    #[test]
    fn a_sha256_has_one_spelling() {
        let good = "a".repeat(64);
        assert!(is_sha256(&good));
        assert!(!is_sha256(&"A".repeat(64)));
        assert!(!is_sha256(&"a".repeat(63)));
        assert!(!is_sha256(&"a".repeat(65)));
        assert!(!is_sha256(&"g".repeat(64)));
        assert!(!is_sha256(&format!("{}\u{e9}", "a".repeat(62))));
    }

    #[test]
    fn every_bad_seed_gets_the_same_refusal() {
        let words = "\"seedB64\" must be a 32-byte Ed25519 seed in standard base64";
        for seed in [
            json!(STANDARD.encode([1u8; 31])),
            json!("not base64!"),
            json!(7),
            json!(null),
        ] {
            let obj = json!({"seedB64": seed});
            let error = seed_member(obj.as_object().unwrap(), "seedB64").unwrap_err();
            assert_eq!(error.to_string(), format!("json error: {words}"));
        }
        let obj = json!({"seedB64": STANDARD.encode([1u8; 32])});
        assert_eq!(
            *seed_member(obj.as_object().unwrap(), "seedB64").unwrap(),
            [1u8; 32]
        );
    }

    #[test]
    fn base64_reads_as_python_reads() {
        assert_eq!(py_b64decode("QR==", true).unwrap().as_slice(), b"A");
        for bad in [
            "QQ==QQ==", "=QQ==", "QQ=", "QUJD=", "QQ===", "Q===", "QUI=x", "QQ",
        ] {
            assert!(py_b64decode(bad, true).is_none(), "{bad}");
        }
        assert_eq!(py_b64decode("QQ==QUJD", false).unwrap().as_slice(), b"A");
        assert_eq!(py_b64decode("Q!Q==", false).unwrap().as_slice(), b"A");
        assert!(py_b64decode("QUI=", false).is_some());
        assert!(py_b64decode("QUI", false).is_none());
    }

    #[test]
    fn python_base64_rules() {
        assert_eq!(py_b64decode("AAAA", true).unwrap().to_vec(), vec![0, 0, 0]);
        assert_eq!(py_b64decode("AB==", true).unwrap().to_vec(), vec![0]);
        assert!(py_b64decode("", true).unwrap().is_empty());
        for bad in [
            "A===", "=AAA", "AA=A", "AAAA====", "AA==AA==", "AA", "AAAAA", "AA=",
        ] {
            assert!(py_b64decode(bad, true).is_none(), "{bad}");
        }
    }
}
