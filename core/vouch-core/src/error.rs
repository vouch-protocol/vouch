//! Error type for the Vouch core.

#[allow(unused_imports)]
use crate::prelude::*;

use core::fmt;

/// Errors returned by the protocol core. Kept small and stable so the WASM and
/// UniFFI/C-FFI wrappers can surface them uniformly across languages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// A key had the wrong length for its algorithm.
    InvalidKeyLength { expected: usize, got: usize },
    /// A multikey string was malformed (bad prefix, bad base58, too short).
    InvalidMultikey(String),
    /// The multicodec prefix did not match a supported algorithm.
    UnknownMulticodec(String),
    /// A DID string was malformed or used an unsupported method.
    InvalidDid(String),
    /// A signature length was wrong.
    InvalidSignatureLength { expected: usize, got: usize },
    /// A cryptographic operation failed (keygen RNG, parse, etc.).
    Crypto(String),
    /// JSON was malformed or had an unexpected shape.
    Json(String),
    /// A FROST threshold-signing operation failed (bad share, wrong
    /// participant count, mismatched commitments).
    Threshold(String),
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CoreError::InvalidKeyLength { expected, got } => {
                write!(
                    f,
                    "invalid key length: expected {expected} bytes, got {got}"
                )
            }
            CoreError::InvalidMultikey(m) => write!(f, "invalid multikey: {m}"),
            CoreError::UnknownMulticodec(m) => write!(f, "unknown multicodec prefix: {m}"),
            CoreError::InvalidDid(m) => write!(f, "invalid did: {m}"),
            CoreError::InvalidSignatureLength { expected, got } => {
                write!(
                    f,
                    "invalid signature length: expected {expected} bytes, got {got}"
                )
            }
            CoreError::Crypto(m) => write!(f, "crypto error: {m}"),
            CoreError::Json(m) => write!(f, "json error: {m}"),
            CoreError::Threshold(m) => write!(f, "threshold signing error: {m}"),
        }
    }
}

impl core::error::Error for CoreError {}

/// Convenience alias for results in the core.
pub type Result<T> = core::result::Result<T, CoreError>;

/// The kinds the core names in front of a message (see [`CoreError`]) that
/// read as noise in front of a refusal meant for a person. A key or signature
/// length keeps its kind: "expected 32 bytes, got 31" says nothing alone.
const KINDS: [&str; 6] = [
    "json error: ",
    "invalid did: ",
    "crypto error: ",
    "invalid multikey: ",
    "unknown multicodec prefix: ",
    "threshold signing error: ",
];

/// A refusal's text as every SDK shows it: the words, without the kind the
/// core names in front of them ("json error: ", "crypto error: " and the
/// others in [`KINDS`]). Text that could not be read as JSON says so, as
/// "json: ...". Every binding (the C ABI, Python and WebAssembly) passes its
/// errors through this, and every SDK shows the text it gets unchanged, so a
/// refusal reads the same in every language.
pub fn plain_words(text: String) -> String {
    let read = text.strip_prefix("json: ");
    let mut rest = read.unwrap_or(&text);
    let mut named = false;
    let mut json = false;
    // One error wrapped in another names a kind twice, or two kinds.
    while let Some(kind) = KINDS.iter().find(|k| rest.starts_with(**k)) {
        json |= *kind == KINDS[0];
        named = true;
        rest = &rest[kind.len()..];
    }
    if !named {
        return text;
    }
    // A name given twice is refused in the same words in every language, even
    // though the JSON reader is what finds it.
    let unreadable = json && ends_at_a_position(rest) && !rest.starts_with("duplicate key");
    if !rest.starts_with("json: ") && (read.is_some() || unreadable) {
        format!("json: {rest}")
    } else {
        rest.to_string()
    }
}

/// Whether the text ends as the JSON reader's own errors do: "at line 1 column 7".
fn ends_at_a_position(text: &str) -> bool {
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    text.rsplit_once(" at line ")
        .and_then(|(_, at)| at.split_once(" column "))
        .is_some_and(|(line, column)| digits(line) && digits(column))
}

#[cfg(test)]
mod plain_words_tests {
    use super::plain_words;

    #[test]
    fn a_refusal_is_its_words_and_a_reading_failure_says_json() {
        for (text, words) in [
            (
                "json error: * means nothing special",
                "* means nothing special",
            ),
            (
                "json error: expected value at line 1 column 1",
                "json: expected value at line 1 column 1",
            ),
            (
                "json: json error: expected value at line 1 column 1",
                "json: expected value at line 1 column 1",
            ),
            (
                "json: expected value at line 1 column 1",
                "json: expected value at line 1 column 1",
            ),
            (
                "json error: json: nested too deeply",
                "json: nested too deeply",
            ),
            (
                "json error: json error: * means nothing special",
                "* means nothing special",
            ),
            (
                "json error: duplicate key \"a\" at line 1 column 10",
                "duplicate key \"a\" at line 1 column 10",
            ),
            ("crypto error: bad key", "bad key"),
            (
                "invalid did: json error: delegation_cycle",
                "delegation_cycle",
            ),
            ("invalid multikey: too short", "too short"),
            ("unknown multicodec prefix: 0x99", "0x99"),
            ("threshold signing error: bad share", "bad share"),
            (
                "crypto error: Ed25519 public key is a small-order point",
                "Ed25519 public key is a small-order point",
            ),
            (
                "crypto error: bad key at line 1 column 2",
                "bad key at line 1 column 2",
            ),
            (
                "invalid key length: expected 32 bytes, got 31",
                "invalid key length: expected 32 bytes, got 31",
            ),
            (
                "invalid signature length: expected 64 bytes, got 1",
                "invalid signature length: expected 64 bytes, got 1",
            ),
            ("a refusal: crypto error: x", "a refusal: crypto error: x"),
        ] {
            assert_eq!(plain_words(text.to_string()), words, "{text}");
        }
    }
}
