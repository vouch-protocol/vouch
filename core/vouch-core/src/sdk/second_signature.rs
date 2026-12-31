//! What a check asks of a record's second signature, and the log line that
//! says when only one was checked.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};

use serde_json::{json, Value};

use crate::error::Result;
use crate::record_proof::{note_mldsa_key_missing, note_one_signature};

/// How the ML-DSA signature of a record is checked. A record can carry two
/// signatures, Ed25519 and ML-DSA.
///
/// The default knows the signer's Ed25519 key alone: a record with one
/// signature is checked with that, and one with two is refused, since nothing
/// can check the second. With the signer's ML-DSA key both must be good.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecondSignature<'a> {
    /// The signer's ML-DSA key as a "u" Multikey, pinned or read from its DID
    /// document.
    pub mldsa_public_key: Option<&'a str>,
    /// `Some(true)` refuses a record with one signature. `Some(false)` checks
    /// the Ed25519 signature alone. `None` goes by the key.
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

    /// This as the members a rule reads.
    pub(super) fn put_in(&self, request: &mut Value) {
        request["mldsaPublicKey"] = json!(self.mldsa_public_key);
        request["requirePostQuantum"] = json!(self.require_post_quantum);
    }
}

/// How many signers the one-signature line is remembered for.
const MAX_NOTED: usize = 1000;

static NOTED: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

/// Say what the check of `record` left open: that only one signature was
/// checked, once for each signer, or that it was refused for want of an
/// ML-DSA key. Nothing when the caller asked for the Ed25519 signature alone.
/// `reasons` is why the record was refused, or None when it holds.
pub(super) fn note(record: &Value, require_post_quantum: Option<bool>, reasons: Option<&str>) {
    if let Some(line) = line(record, require_post_quantum, reasons) {
        eprintln!("{line}");
    }
}

/// [`note`] for a record whose refusal does not say why: one with two
/// signatures and no ML-DSA key is always refused for that.
pub(super) fn note_checked(record: &Value, ok: bool, key_given: bool, asked: Option<bool>) {
    let two = record.get("proof").is_some_and(Value::is_array);
    match ok {
        true => note(record, asked, None),
        false if two && !key_given => {
            note(record, asked, Some(crate::record_proof::MLDSA_KEY_MISSING))
        }
        false => {}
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

fn line(
    record: &Value,
    require_post_quantum: Option<bool>,
    reasons: Option<&str>,
) -> Option<String> {
    let signer = signer_of(record);
    let shown = signer.unwrap_or("an unnamed signer");
    match (require_post_quantum, reasons) {
        (Some(false), _) => None,
        (_, Some(why)) => why
            .contains(crate::record_proof::MLDSA_KEY_MISSING)
            .then(|| note_mldsa_key_missing(shown)),
        (None, None) if record.get("proof").is_some_and(Value::is_object) => {
            first_time(signer?).then(|| note_one_signature(shown))
        }
        _ => None,
    }
}

/// The DID a record names as its signer. The records name it in different
/// members.
fn signer_of(record: &Value) -> Option<&str> {
    [
        "issuer",
        "governor",
        "signedBy",
        "exportedBy",
        "publisher",
        "createdBy",
    ]
    .iter()
    .find_map(|name| {
        let value = record.get(name)?;
        value.as_str().or_else(|| value.get("id")?.as_str())
    })
    .filter(|did| !did.is_empty())
}

fn first_time(did: &str) -> bool {
    let mut noted = NOTED.lock().unwrap_or_else(PoisonError::into_inner);
    if noted.iter().any(|known| known == did) {
        return false;
    }
    if noted.len() == MAX_NOTED {
        noted.pop_front();
    }
    noted.push_back(did.to_owned());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signer_is_noted_once_and_a_refusal_each_time() {
        let record = |did: &str| json!({"issuer": did, "proof": {"type": "x"}});
        let one = record("did:web:once.example");
        assert_eq!(
            line(&one, None, None).as_deref(),
            Some(
                "Vouch Protocol: only the Ed25519 signature of a record from \
                 did:web:once.example was checked. Give the ML-DSA key of that DID to check \
                 both signatures."
            )
        );
        assert_eq!(line(&one, None, None), None);
        let refused = Some("reputation_mldsa_key_missing");
        for _ in 0..2 {
            assert_eq!(
                line(&one, None, refused).as_deref(),
                Some(
                    "Vouch Protocol: a record from did:web:once.example has two signatures, and \
                     no ML-DSA key was given for that DID, so the record is refused. Give its \
                     ML-DSA key to check both signatures."
                )
            );
        }
        // An opt-out says nothing, and so does a check of both.
        let other = record("did:web:quiet.example");
        assert_eq!(line(&other, Some(false), None), None);
        assert_eq!(line(&other, Some(false), refused), None);
        assert_eq!(line(&other, Some(true), None), None);
        assert_eq!(line(&other, None, Some("proof_invalid")), None);
        // The oldest goes when the memory is full.
        for n in 0..MAX_NOTED {
            assert!(first_time(&format!("did:web:n{n}.example")));
        }
        assert!(first_time("did:web:once.example"));
        assert!(NOTED.lock().unwrap().len() <= MAX_NOTED);
    }
}
