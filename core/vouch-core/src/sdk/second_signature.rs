//! What a check asks of a record's second signature, and the log line that
//! says what to do about a record refused for it.

use serde_json::{json, Value};

use crate::error::Result;
use crate::record_proof::{
    note_mldsa_key_missing, note_post_quantum_required, signer_of, MLDSA_KEY_MISSING,
    POST_QUANTUM_REQUIRED,
};

/// How the ML-DSA signature of a record is checked. A record carries two
/// signatures, Ed25519 and ML-DSA, and both must be good, so a check needs the
/// signer's ML-DSA key: [`SecondSignature::with_key`]. A record made with an older version
/// has one signature: [`SecondSignature::ed25519_alone`] reads it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecondSignature<'a> {
    /// The signer's ML-DSA key as a "u" Multikey, pinned or read from its DID
    /// document.
    pub mldsa_public_key: Option<&'a str>,
    /// `Some(false)` checks the Ed25519 signature alone. `None` and
    /// `Some(true)` ask for both.
    pub require_post_quantum: Option<bool>,
}

impl<'a> SecondSignature<'a> {
    /// Both signatures, the second under `mldsa_public_key`.
    pub fn with_key(mldsa_public_key: &'a str) -> Self {
        SecondSignature {
            mldsa_public_key: Some(mldsa_public_key),
            require_post_quantum: None,
        }
    }

    /// The Ed25519 signature alone, for a record made with an older version.
    pub fn ed25519_alone() -> Self {
        SecondSignature {
            mldsa_public_key: None,
            require_post_quantum: Some(false),
        }
    }

    /// This as the members a rule reads.
    pub(super) fn put_in(&self, request: &mut Value) {
        request["mldsaPublicKey"] = json!(self.mldsa_public_key);
        request["requirePostQuantum"] = json!(self.require_post_quantum);
    }
}

/// How a caller reads a record with one signature, as the log tells it.
const ED25519_ALONE: &str = "SecondSignature::ed25519_alone()";
/// The same, for a check that takes JSON members.
const NOT_REQUIRED: &str = "\"requirePostQuantum\": false";

/// Say in the log what to do about a record that was refused for its second
/// signature. `reasons` is why it was refused, or None when it holds.
pub(super) fn note(record: &Value, reasons: Option<&str>) {
    if let Some(line) = reasons.and_then(|why| line(record, why, ED25519_ALONE)) {
        eprintln!("{line}");
    }
}

/// [`note`] for a check whose refusal does not say why. `asked` is its
/// `requirePostQuantum`: with false nothing is refused for a second signature.
pub(super) fn note_checked(record: &Value, ok: bool, key_given: bool, asked: Option<bool>) {
    if ok || asked == Some(false) {
        return;
    }
    let why = match record.get("proof") {
        Some(Value::Object(_)) => POST_QUANTUM_REQUIRED,
        Some(Value::Array(_)) if !key_given => MLDSA_KEY_MISSING,
        _ => return,
    };
    if let Some(line) = line(record, why, NOT_REQUIRED) {
        eprintln!("{line}");
    }
}

/// `answer`, after the log says what the check of `params` left open. Each of
/// `records` is the member that holds a record and the one that holds its
/// signer's ML-DSA key.
pub(super) fn noted(
    params: &Value,
    answer: Result<Value>,
    records: &[(&str, &str)],
) -> Result<Value> {
    let Ok(got) = &answer else {
        return answer;
    };
    let ok = ["ok", "valid", "allowed"].iter().any(|m| got[m] == true);
    for (name, key) in records {
        let record = match &params[name] {
            Value::String(text) => crate::authority_state::parse_json_no_duplicates(text).ok(),
            object @ Value::Object(_) => Some(object.clone()),
            _ => None,
        };
        if let Some(record) = record {
            let asked = params["requirePostQuantum"].as_bool();
            note_checked(&record, ok, !params[key].is_null(), asked);
        }
    }
    answer
}

/// [`note`] for a record that is no credential and names its signer itself.
/// `why` is the reason its check gave.
pub(super) fn note_signed_by(did: &str, why: &str) {
    if let Some(line) = line_for(did, why, NOT_REQUIRED) {
        eprintln!("{line}");
    }
}

fn line(record: &Value, why: &str, option: &str) -> Option<String> {
    line_for(
        signer_of(record).unwrap_or("an unnamed signer"),
        why,
        option,
    )
}

fn line_for(shown: &str, why: &str, option: &str) -> Option<String> {
    if why.contains(MLDSA_KEY_MISSING) {
        Some(note_mldsa_key_missing(shown))
    } else if why.contains(POST_QUANTUM_REQUIRED) {
        Some(note_post_quantum_required(shown, option))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_says_what_to_do() {
        let record = json!({"issuer": "did:web:once.example", "proof": {"type": "x"}});
        assert_eq!(
            line(&record, "reputation_mldsa_key_missing", ED25519_ALONE).as_deref(),
            Some(
                "Vouch Protocol: a record from did:web:once.example has two signatures, and no \
                 ML-DSA key was given for that DID, so the record is refused. Give its ML-DSA \
                 key to check both signatures: the signer prints it with vouch whoami --mldsa-key"
            )
        );
        assert_eq!(
            line(&record, "post_quantum_required", ED25519_ALONE).as_deref(),
            Some(
                "Vouch Protocol: a record from did:web:once.example has one signature and needs \
                 two, so the record is refused. Records made with an older version have one. To read them, \
                 use: SecondSignature::ed25519_alone()"
            )
        );
        assert_eq!(line(&record, "proof_invalid", ED25519_ALONE), None);
    }
}
