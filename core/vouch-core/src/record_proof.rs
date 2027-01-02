//! Whether a signed record is its party's: the one check behind every record
//! that carries two proofs, Ed25519 and ML-DSA.
//!
//! The party is the DID the record names as its signer. Each proof must name
//! a key of that DID and verify under the key the caller knows for it. The
//! ML-DSA key is pinned by the caller or read from the party's DID document:
//! a key that only the record names is no key. Both proofs are asked for,
//! unless the caller asks for the Ed25519 one alone ([`SecondProof`]).

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::Value;

use crate::error::{CoreError, Result};

/// What a check asks of a record's ML-DSA proof. A JSON request says it with
/// `requirePostQuantum`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SecondProof {
    /// `true`, and what holds when nothing is said: both proofs.
    #[default]
    Required,
    /// `false`: the Ed25519 proof alone is enough, as in a record made with an
    /// older version. An ML-DSA proof that is there must still hold when the
    /// signer's ML-DSA key is known.
    Skipped,
}

impl SecondProof {
    /// `requirePostQuantum` as a request holds it.
    pub fn from_json(value: Option<&Value>) -> Result<Self> {
        crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); value);
        match value {
            None | Some(Value::Null) | Some(Value::Bool(true)) => Ok(SecondProof::Required),
            Some(Value::Bool(false)) => Ok(SecondProof::Skipped),
            Some(_) => Err(CoreError::Json(
                "requirePostQuantum must be true, false or null".into(),
            )),
        }
    }

    /// This, as a request holds it.
    pub fn to_json(self) -> Value {
        Value::Bool(self == SecondProof::Required)
    }

    /// This, with the signer's raw ML-DSA key.
    pub fn with_key(self, mldsa_public: Option<&[u8]>) -> ProofRule<'_> {
        ProofRule {
            second: self,
            mldsa_public,
        }
    }
}

/// How a signed record's ML-DSA proof is checked. The default asks for it
/// and has no key, so every record is refused, and the reason says what to do.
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

    /// The rule for a record that was just signed: the proofs it was given.
    pub(crate) fn as_signed(mldsa_public: Option<&'a [u8]>) -> Self {
        match mldsa_public {
            Some(key) => Self::both(key),
            None => SecondProof::Skipped.with_key(None),
        }
    }

    /// Whether a record with the Ed25519 proof alone is refused.
    pub(crate) fn needs_both(&self) -> bool {
        self.second == SecondProof::Required
    }
}

/// What a program says of a record refused with [`POST_QUANTUM_REQUIRED`].
/// `option` is how to read it on its Ed25519 signature alone, as the caller
/// writes it. Every language uses the same words.
pub fn note_post_quantum_required(did: &str, option: &str) -> String {
    format!(
        "Vouch Protocol: a record from {} has one signature and needs two, so the record is \
         refused. Records made with an older version have one. To read them, use: {option}",
        shown(did)
    )
}

/// What a program says of a record refused with [`MLDSA_KEY_MISSING`].
pub fn note_mldsa_key_missing(did: &str) -> String {
    format!(
        "Vouch Protocol: a record from {} has two signatures, and no ML-DSA key was given for \
         that DID, so the record is refused. Give its ML-DSA key to check both signatures: the \
         signer prints it with vouch whoami --mldsa-key",
        shown(did)
    )
}

/// The member of an answer that names the signers whose record was checked on
/// its Ed25519 signature alone. It is there only when the answer is a yes and
/// the request said `"requirePostQuantum": false`.
pub const ONE_SIGNATURE: &str = "oneSignature";

/// The checks of signed records, and the members of each request that hold
/// one.
const CHECKED_RECORDS: &[(&str, &[&str])] = &[
    ("trailRead", &["signedHead"]),
    ("verifyExport", &["document"]),
    ("verifyOversight", &["document"]),
    ("verifyTreeHead", &["treeHead"]),
    ("checkInclusion", &["treeHead"]),
    ("checkConsistency", &["oldHead", "newHead"]),
    ("verifyCommitment", &["commitment"]),
    ("verifyAttestation", &["attestation", "commitment"]),
    ("verifyIntent", &["credential"]),
    (
        "checkExecution",
        &[
            "executeCredential",
            "intentCredential",
            "escrowReceipt",
            "logReceipt",
        ],
    ),
    ("verifyCapability", &["chain"]),
    ("budget.mandate", &["credential"]),
    ("budget.spend", &["credential"]),
    ("budget.check", &["credential"]),
    ("budget.record", &["credential"]),
    ("governor.verifyRecord", &["record"]),
    ("reputation.verify", &["record"]),
    ("provenanceVerify", &["credential"]),
    ("attributionVerify", &["manifest"]),
    ("attributionBlame", &["manifest"]),
    ("toolCheck", &["tool"]),
    ("integrationVerify", &["response"]),
    ("verify", &["credential"]),
];

/// `answer` to `request`, with [`ONE_SIGNATURE`] when it applies.
pub(crate) fn say_one_signature(request: &Value, mut answer: Value) -> Value {
    if request.get("requirePostQuantum") != Some(&Value::Bool(false)) {
        return answer;
    }
    let name = request.get("fn").and_then(Value::as_str);
    let Some((_, members)) = CHECKED_RECORDS.iter().find(|(rule, _)| Some(*rule) == name) else {
        return answer;
    };
    // A limit's answer is inside the step it is the end of.
    let said = match answer.get("next") {
        Some(next) if next == "done" => &mut answer["answer"],
        Some(_) => return answer,
        None => &mut answer,
    };
    if !["ok", "valid", "allowed"]
        .iter()
        .any(|m| said.get(m) == Some(&Value::Bool(true)))
    {
        return answer;
    }
    let mut signers: Vec<Value> = Vec::new();
    for member in *members {
        let given = match request.get(*member) {
            Some(Value::Array(records)) => records.as_slice(),
            Some(record) => core::slice::from_ref(record),
            None => continue,
        };
        for record in given {
            for signer in signers_of_given(record).into_iter().map(Value::String) {
                if !signers.contains(&signer) {
                    signers.push(signer);
                }
            }
        }
    }
    if !signers.is_empty() {
        said[ONE_SIGNATURE] = Value::Array(signers);
    }
    answer
}

/// The signers of a record as a request holds it: an object, or its text. A
/// log receipt is signed by its tree head's signer, and each AI attestation in
/// an attribution manifest by the session it names.
fn signers_of_given(given: &Value) -> Vec<String> {
    let parsed;
    let record = match given {
        Value::String(text) => {
            let Ok(read) = crate::jcs::parse_deep(text) else {
                return Vec::new();
            };
            parsed = read;
            &parsed
        }
        object => object,
    };
    let record = match record.get("treeHead") {
        Some(head) if record.get("proof").is_none() => head,
        _ => record,
    };
    if record.get("proof").is_none_or(Value::is_null) {
        return Vec::new();
    }
    let attested = record.get("aiAttestations").and_then(Value::as_array);
    let sessions = attested
        .into_iter()
        .flatten()
        .filter_map(|a| a.get("session")?.as_str());
    signer_of(record)
        .into_iter()
        .chain(sessions)
        .map(str::to_string)
        .collect()
}

/// The DID a record names as its signer. The records name it in different
/// members.
pub(crate) fn signer_of(record: &Value) -> Option<&str> {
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

/// `did` for one line of a log: a name out of a record can hold anything.
pub(crate) fn shown(did: &str) -> String {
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
    /// The reason a check gives for this: what the second proof lacks, or the
    /// check's own `general` reason.
    pub(crate) fn reason(self, general: &'static str) -> &'static str {
        match self {
            ProofProblem::PostQuantumRequired | ProofProblem::MldsaKeyMissing => self.word(),
            _ => general,
        }
    }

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

/// What a check that answers in words says of `what` (such as "the answer"),
/// signed by `signer` (such as "the vitals service").
pub(crate) fn problem_words(problem: ProofProblem, what: &str, signer: &str) -> String {
    match problem {
        ProofProblem::PostQuantumRequired => format!(
            "{POST_QUANTUM_REQUIRED}: {what} has one signature and needs two. Sign it with both \
             keys, or check one signature with requirePostQuantum false"
        ),
        ProofProblem::MldsaKeyMissing => format!(
            "{MLDSA_KEY_MISSING}: {what} has two signatures, and the ML-DSA key of {signer} was \
             not given. Give that key, or check one signature with requirePostQuantum false"
        ),
        ProofProblem::NotByParty => format!("{what}'s proof names another key"),
        ProofProblem::Missing => format!("{what} has no proof"),
        _ => format!("{what}'s proof does not verify"),
    }
}

/// The proofs of a record: the one, or each of a set. None when there is
/// none.
pub(crate) fn proofs(record: &Value) -> Option<&[Value]> {
    Some(proofs_in(record.get("proof")?)).filter(|set| !set.is_empty())
}

/// The proofs of a `proof` member: the one, or each of a set.
pub(crate) fn proofs_in(proof: &Value) -> &[Value] {
    match proof {
        one @ Value::Object(_) => core::slice::from_ref(one),
        Value::Array(set) => set,
        _ => &[],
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
                return Some(match rule.needs_both() {
                    true => ProofProblem::PostQuantumRequired,
                    false => ProofProblem::Malformed,
                });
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
                // Opted out, yet the party's ML-DSA key is known: the ML-DSA
                // proof that is there must hold under it, as with both asked for.
                (SecondProof::Skipped, Some(mldsa)) => {
                    crate::hybrid::verify_dual_signed_by(record, party, key, mldsa)
                }
                (SecondProof::Skipped, None) => {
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

#[cfg(test)]
mod opt_out_tests {
    use super::*;
    use crate::keys::Ed25519KeyPair;
    use crate::pq::{MlDsaKeyPair, MlDsaLevel};
    use serde_json::json;

    /// With one signature enough (`requirePostQuantum` false) and the party's
    /// ML-DSA key known, an ML-DSA proof that is there still has to hold: a
    /// broken one, or one by another key, refuses the record. With no ML-DSA
    /// key known, the Ed25519 proof is what is checked.
    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn an_ml_dsa_proof_that_is_there_must_hold_under_a_known_key() {
        let seed = [9u8; 32];
        let ed = Ed25519KeyPair::from_seed(&seed);
        let party = ed.did_key();
        let method = format!("{party}#{}", &party["did:key:".len()..]);
        let (mine, other) = (
            MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap(),
            MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap(),
        );
        let body = json!({"@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"], "issuer": party, "credentialSubject": {"n": 1}});
        let at = "2026-12-01T09:00:00Z";
        let signed = crate::hybrid::sign_record(&body, &seed, &method, Some(&mine), at).unwrap();
        let by_other = crate::hybrid::sign_record(&body, &seed, &method, Some(&other), at).unwrap();
        let mut swapped = signed.clone();
        swapped["proof"][1] = by_other["proof"][1].clone();
        let mut broken = signed.clone();
        broken["proof"][1]["proofValue"] = json!("zAAAA");
        let key = mine.public_key();
        let pk = ed.public_key();
        let check = |doc: &Value, mldsa: Option<&[u8]>| {
            signature_problem(doc, &party, &pk, SecondProof::Skipped.with_key(mldsa))
        };
        assert_eq!(check(&signed, Some(&key)), None);
        assert_eq!(check(&signed, None), None);
        for bad in [&swapped, &broken] {
            assert!(check(bad, Some(&key)).is_some(), "{bad}");
            // Both asked for refuses it too.
            assert!(signature_problem(bad, &party, &pk, ProofRule::both(&key)).is_some());
        }
    }
}
