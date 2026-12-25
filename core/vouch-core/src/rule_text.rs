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
/// check needs six at most. It is the guard's limit too.
pub const MAX_HOST_ROUNDS: usize = 64;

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
    text.len() == 64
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

/// A member that must be text.
pub(crate) fn text_member<'a>(obj: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    obj.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json(format!("\"{name}\" must be a string")))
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

/// A protocol time written to the second (`YYYY-MM-DDTHH:MM:SSZ`), the
/// fraction dropped, as the reference writes a time it signs.
pub(crate) fn to_second(time: &str) -> Result<String> {
    crate::issuance::format_protocol_time(crate::time::parse_protocol_time_ns(time)?)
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
}
