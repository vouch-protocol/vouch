//! Whether a signed record is its party's: the one check behind every record
//! that carries two proofs, Ed25519 and ML-DSA.
//!
//! The party is the DID the record names as its signer. Each proof must name
//! a key of that DID and verify under the key the caller knows for it. The
//! ML-DSA key is pinned by the caller or read from the party's DID document:
//! a key that only the record names is no key. A record with the Ed25519
//! proof alone holds unless the caller asks for both, or gives the party's
//! ML-DSA key ([`ProofRule`]). A record with both proofs is refused when there
//! is no ML-DSA key to check the second.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::Value;

use crate::error::{CoreError, Result};

/// What a check asks of a record's ML-DSA proof. A JSON request says it with
/// `requirePostQuantum`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SecondProof {
    /// Absent or null, the default. With the signer's ML-DSA key, both proofs
    /// must be good. With no key, a record with the Ed25519 proof alone is
    /// checked with that, and one with both proofs is refused.
    #[default]
    ByKey,
    /// `true`: both proofs, always.
    Required,
    /// `false`: the Ed25519 proof alone. A second proof is not looked at.
    Skipped,
    /// `"whenPresent"`: the ML-DSA key was found, not given (in a saved
    /// identity or a DID document). It checks a second proof that is there,
    /// and none is asked for. With both proofs and no key, as
    /// [`SecondProof::ByKey`].
    WhenPresent,
}

impl SecondProof {
    /// `requirePostQuantum` as a request holds it.
    pub fn from_json(value: Option<&Value>) -> Result<Self> {
        crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); value);
        match value {
            None | Some(Value::Null) => Ok(SecondProof::ByKey),
            Some(Value::Bool(true)) => Ok(SecondProof::Required),
            Some(Value::Bool(false)) => Ok(SecondProof::Skipped),
            Some(Value::String(word)) if word == "whenPresent" => Ok(SecondProof::WhenPresent),
            Some(_) => Err(CoreError::Json(
                "requirePostQuantum must be true, false, null or \"whenPresent\"".into(),
            )),
        }
    }

    /// This, as a request holds it.
    pub fn to_json(self) -> Value {
        match self {
            SecondProof::ByKey => Value::Null,
            SecondProof::Required => Value::Bool(true),
            SecondProof::Skipped => Value::Bool(false),
            SecondProof::WhenPresent => Value::String("whenPresent".into()),
        }
    }

    /// This, with the signer's raw ML-DSA key.
    pub fn with_key(self, mldsa_public: Option<&[u8]>) -> ProofRule<'_> {
        ProofRule {
            second: self,
            mldsa_public,
        }
    }
}

/// How a signed record's ML-DSA proof is checked. The default is the check
/// for a caller that knows the Ed25519 key alone.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProofRule<'a> {
    pub second: SecondProof,
    /// The signer's ML-DSA public key (raw), when the caller knows it.
    pub mldsa_public: Option<&'a [u8]>,
}

impl<'a> ProofRule<'a> {
    /// Both proofs, the second under `mldsa_public`.
    pub fn both(mldsa_public: &'a [u8]) -> Self {
        SecondProof::Required.with_key(Some(mldsa_public))
    }

    /// Whether a record with the Ed25519 proof alone is refused.
    pub(crate) fn needs_both(&self) -> bool {
        match self.second {
            SecondProof::Required => true,
            SecondProof::ByKey => self.mldsa_public.is_some(),
            SecondProof::Skipped | SecondProof::WhenPresent => false,
        }
    }
}

/// What a program says when a record was taken on one signature. Every
/// language uses the same words.
pub fn note_one_signature(did: &str) -> String {
    format!(
        "Vouch Protocol: only the Ed25519 signature of a record from {} was checked. Give the \
         ML-DSA key of that DID to check both signatures.",
        shown(did)
    )
}

/// What a program says of a record refused with [`MLDSA_KEY_MISSING`].
pub fn note_mldsa_key_missing(did: &str) -> String {
    format!(
        "Vouch Protocol: a record from {} has two signatures, and no ML-DSA key was given for \
         that DID, so the record is refused. Give its ML-DSA key to check both signatures.",
        shown(did)
    )
}

/// `did` for one line of a log: a name out of a record can hold anything.
fn shown(did: &str) -> String {
    did.chars()
        .take(256)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// True unless `did` is a did:key whose own key is not `key`. A did:key holds
/// its one key, so no other key signs for it.
pub(crate) fn did_key_allows(did: &str, key: &[u8]) -> bool {
    if !did.starts_with("did:key:") {
        return true;
    }
    crate::authority_state::did_key_ed25519(did)
        .filter(|raw| crate::keys::strict_verifying_key(raw).is_ok())
        .is_some_and(|raw| raw.as_slice() == key)
}

/// Why a record is not one its party signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProofProblem {
    /// There is no proof, or no key that can check one.
    Missing,
    /// The proof, or the list of proofs, is not of a form that is taken.
    Malformed,
    /// A proof does not name a key of the party.
    NotByParty,
    /// A proof does not verify, or another key than the party's made it.
    Invalid,
    /// The Ed25519 key or signature is one the strict rules refuse.
    WeakKey,
    /// The record carries the Ed25519 proof alone, and both are asked for.
    PostQuantumRequired,
    /// The record carries both proofs, and the party's ML-DSA key is not
    /// known, so nothing can check the second.
    MldsaKeyMissing,
}

/// The reason word for [`ProofProblem::PostQuantumRequired`], the one the
/// chain of trust uses.
pub const POST_QUANTUM_REQUIRED: &str = "post_quantum_required";
/// The reason word for [`ProofProblem::MldsaKeyMissing`].
pub const MLDSA_KEY_MISSING: &str = "mldsa_key_missing";

impl ProofProblem {
    /// The word the host languages get.
    pub(crate) fn word(self) -> &'static str {
        match self {
            ProofProblem::Missing => "proof_missing",
            ProofProblem::Malformed => "proof_malformed",
            ProofProblem::NotByParty => "proof_not_by_party",
            ProofProblem::Invalid => "proof_invalid",
            ProofProblem::WeakKey => "weak_key",
            ProofProblem::PostQuantumRequired => POST_QUANTUM_REQUIRED,
            ProofProblem::MldsaKeyMissing => MLDSA_KEY_MISSING,
        }
    }
}

/// The proofs of a record: the one, or each of a set. None when there is
/// none.
pub(crate) fn proofs(record: &Value) -> Option<&[Value]> {
    match record.get("proof") {
        Some(one @ Value::Object(_)) => Some(core::slice::from_ref(one)),
        Some(Value::Array(set)) if !set.is_empty() => Some(set),
        _ => None,
    }
}

/// True when every proof of `record` names a key of `party`
/// (`assertionMethod`), and `key` is the key a did:key party holds.
pub(crate) fn names_party(record: &Value, party: &str, key: &[u8]) -> bool {
    proofs(record).is_some_and(|proofs| {
        proofs
            .iter()
            .all(|p| crate::credentials::proof_bound_to_issuer(p, party))
    }) && did_key_allows(party, key)
}

/// [`names_party`] for the records whose lone Ed25519 proof may state any
/// `proofPurpose`: budgets, reputation records and provenance statements.
/// Each proof of a pair is made for `assertionMethod`.
pub(crate) fn method_names_party(record: &Value, party: &str, key: &[u8]) -> bool {
    match record.get("proof") {
        Some(Value::Object(proof)) => {
            crate::verification_method::proof_method_names(proof, party)
                && did_key_allows(party, key)
        }
        _ => names_party(record, party, key),
    }
}

/// Whether the proofs of `record` hold under `key` and `rule`, whoever they
/// name: one Ed25519 proof when `rule` does not need both, or the Ed25519
/// proof and the ML-DSA proof, both made with the party's keys. The two proofs
/// are over the same content.
pub(crate) fn signature_problem(
    record: &Value,
    party: &str,
    key: &[u8; 32],
    rule: ProofRule<'_>,
) -> Option<ProofProblem> {
    let answer = match record.get("proof") {
        Some(Value::Object(_)) => {
            if rule.needs_both() {
                return Some(ProofProblem::PostQuantumRequired);
            }
            crate::proof_json::verify_eddsa(record, key)
        }
        Some(Value::Array(set)) if !set.is_empty() => {
            // Exactly the pair: one Ed25519 proof and one ML-DSA proof.
            let Some(members) = crate::hybrid::set_members(set) else {
                return Some(ProofProblem::Malformed);
            };
            if members.mldsa.is_none() {
                return Some(ProofProblem::PostQuantumRequired);
            }
            if members.slhdsa128.is_some() {
                return Some(ProofProblem::Malformed);
            }
            if !set
                .iter()
                .all(|p| crate::credentials::proof_bound_to_issuer(p, party))
            {
                return Some(ProofProblem::NotByParty);
            }
            match (rule.second, rule.mldsa_public) {
                (SecondProof::Skipped, _) => {
                    let mut first = record.clone();
                    first["proof"] = members.eddsa.clone();
                    crate::proof_json::verify_eddsa(&first, key)
                }
                (_, None) => return Some(ProofProblem::MldsaKeyMissing),
                (_, Some(mldsa)) => crate::hybrid::verify_dual_signed_by(record, party, key, mldsa),
            }
        }
        _ => return Some(ProofProblem::Missing),
    };
    match answer {
        Ok(true) => None,
        Ok(false) => Some(ProofProblem::Invalid),
        Err(CoreError::Crypto(_)) => Some(ProofProblem::WeakKey),
        Err(_) => Some(ProofProblem::Malformed),
    }
}

/// Why `record` is not one that `party` signed, or None when it is: the one
/// check behind every signed record of the accountability rules. Each proof
/// names a key of `party` for `assertionMethod`, a did:key party signs with
/// its own key, and [`signature_problem`] finds nothing. No key checks
/// nothing.
pub(crate) fn record_problem(
    record: &Value,
    party: Option<&str>,
    key: Option<&[u8; 32]>,
    rule: ProofRule<'_>,
) -> Option<ProofProblem> {
    crate::nesting::deep_guard!(Some(ProofProblem::Malformed); record);
    let (Some(key), Some(proofs)) = (key, proofs(record)) else {
        return Some(ProofProblem::Missing);
    };
    let Some(party) = party.filter(|party| {
        proofs
            .iter()
            .all(|p| crate::credentials::proof_bound_to_issuer(p, party))
    }) else {
        return Some(ProofProblem::NotByParty);
    };
    if !did_key_allows(party, key) {
        return Some(ProofProblem::Invalid);
    }
    signature_problem(record, party, key, rule)
}

/// The Ed25519 key of a key as a caller pins it, and the ML-DSA key beside
/// it: a key alone, or `{"ed25519": key, "mldsa": "u" Multikey}` as a
/// policy's `trust.keys` has it (an object or its JSON text). None when the
/// ML-DSA key is not one.
pub(crate) fn pin_keys(given: &Value) -> Option<(Value, Option<Vec<u8>>)> {
    let is_pin = |v: &Value| v.get("ed25519").is_some() || v.get("mldsa").is_some();
    let parsed = match given {
        Value::String(text) if text.starts_with('{') => {
            crate::authority_state::parse_json_no_duplicates(text)
                .ok()
                .filter(is_pin)
        }
        _ => None,
    };
    let given = parsed.as_ref().unwrap_or(given);
    let Some(pin) = given.as_object().filter(|_| is_pin(given)) else {
        return Some((given.clone(), None));
    };
    if pin.keys().any(|name| name != "ed25519" && name != "mldsa") {
        return None;
    }
    let mldsa = match pin.get("mldsa") {
        None | Some(Value::Null) => None,
        Some(key) => Some(crate::decision::mldsa_key_from_json(key)?),
    };
    Some((pin.get("ed25519").cloned().unwrap_or(Value::Null), mldsa))
}
