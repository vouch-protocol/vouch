//! What every signed record of the accountability rules shares: who signs it,
//! how a key is given, and how a signed record is handed back.
//!
//! A signer is `{"did", "verificationMethod", "created", "seed",
//! "mldsaSecretKey", "mldsaPublicKey", "postQuantum"}`:
//!
//! - `verificationMethod` must name a key of `did`. Left out, it is the name
//!   the DID's Ed25519 key goes by: `<did>#key-1`, or for a did:key the key
//!   itself.
//! - `created` is a protocol time. Some rules take their own time when it is
//!   left out; the rule says so.
//! - `seed` is the 32-byte Ed25519 seed in standard base64. For a did:key it
//!   must be the key the DID holds. With no seed the record comes back
//!   unsigned, for the host to sign, and `signed` is false.
//! - `mldsaSecretKey` and `mldsaPublicKey` (standard base64) are the ML-DSA
//!   key pair. A signed record carries two proofs, one made with each key, so
//!   a `seed` with no key pair is refused. With `postQuantum` false the record
//!   carries the Ed25519 proof alone.
//!
//! A check takes the signer's Ed25519 key, and its ML-DSA key
//! (`mldsaPublicKey`, a "u" Multikey) when the caller pins it or reads it from
//! the signer's DID document. A key that only the record names is no key.
//! Both proofs are asked for, unless `requirePostQuantum` is false
//! ([`crate::record_proof::SecondProof`]). [`record_problem`] is the one check.
//!
//! A signed record is checked again before it is handed back, and comes back
//! as `{"document": text, "signed"}`. The text is the record's JSON, so no
//! number changes on the way.
//!
//! A key is Multikey text, a JWK (object or text), or the 32 raw bytes in
//! standard base64. A key that is given but cannot be used, whatever its JSON
//! form, checks nothing: no signature verifies under it, and the check says
//! no. A key a check needs and that is left out is an error.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::error::Result;
use crate::pq::MlDsaKeyPair;
pub(crate) use crate::record_proof::{
    did_key_allows, method_names_party, names_party, pin_keys, proofs, record_problem,
    signature_problem, ProofProblem, ProofRule, SecondProof, MLDSA_KEY_MISSING,
    POST_QUANTUM_REQUIRED,
};
use crate::rule_request::{object, present, refused};

/// An Ed25519 public key under the strict rules, from any of the forms the
/// module text names. None when it is not such a key.
pub fn public_key(given: &Value) -> Option<[u8; 32]> {
    crate::nesting::deep_guard!(None; given);
    let raw = match given {
        Value::String(text) if text.len() == 44 && text.ends_with('=') => {
            STANDARD.decode(text).ok()?
        }
        other => match crate::decision::key_entry_from_json(other) {
            crate::decision::KeyEntry::Ed25519(raw) => raw,
            _ => return None,
        },
    };
    crate::keys::strict_verifying_key(&raw).ok()?;
    raw.try_into().ok()
}

/// A key from a request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key {
    Usable([u8; 32]),
    /// Given, but not a key the strict rules take. Nothing verifies under it.
    Unusable,
}

impl Key {
    /// Any value. One that is not a key the strict rules take is
    /// [`Key::Unusable`]: nothing verifies under it.
    pub(crate) fn read(value: &Value) -> Key {
        public_key(value).map_or(Key::Unusable, Key::Usable)
    }

    /// The raw bytes, when the key can be used.
    pub(crate) fn raw(&self) -> Option<&[u8; 32]> {
        match self {
            Key::Usable(raw) => Some(raw),
            Key::Unusable => None,
        }
    }
}

/// A key member that may be left out (absent or null is None).
pub(crate) fn key_member(request: &Map<String, Value>, name: &str) -> Result<Option<Key>> {
    Ok(present(request, name).map(Key::read))
}

/// A key member a check needs. It is never skipped.
pub(crate) fn required_key(request: &Map<String, Value>, name: &str) -> Result<Key> {
    key_member(request, name)?.ok_or_else(|| {
        refused(format!(
            "{name} is required: a check is never made without its key"
        ))
    })
}

/// The keys a checking request gives for one signer: the Ed25519 key, the
/// ML-DSA key beside it, and what is asked of the second proof.
pub(crate) struct SignerKeys {
    pub(crate) ed25519: Option<[u8; 32]>,
    pub(crate) mldsa: Option<Vec<u8>>,
    pub(crate) second: SecondProof,
}

impl SignerKeys {
    /// The members `key` (an Ed25519 key a check needs), `mldsa` (an ML-DSA
    /// Multikey, or left out) and `requirePostQuantum`.
    pub(crate) fn required(
        request: &Map<String, Value>,
        key: &str,
        mldsa: &str,
    ) -> Result<SignerKeys> {
        Ok(SignerKeys {
            ed25519: required_raw_key(request, key)?,
            mldsa: crate::hybrid::mldsa_public_member(request.get(mldsa), mldsa)?,
            second: SecondProof::from_json(request.get("requirePostQuantum"))?,
        })
    }

    /// [`SignerKeys::required`] for a signer that may be left out. An ML-DSA
    /// key with no Ed25519 key beside it is an error: it would check nothing.
    pub(crate) fn optional(
        request: &Map<String, Value>,
        key: &str,
        mldsa: &str,
    ) -> Result<Option<SignerKeys>> {
        if present(request, key).is_some() {
            return SignerKeys::required(request, key, mldsa).map(Some);
        }
        if present(request, mldsa).is_some() {
            return Err(refused(format!("{mldsa} needs {key} beside it")));
        }
        Ok(None)
    }

    /// Why `record` is not signed by `party` with these keys.
    pub(crate) fn problem(&self, record: &Value, party: Option<&str>) -> Option<ProofProblem> {
        record_problem(record, party, self.ed25519.as_ref(), self.rule())
    }

    /// The raw Ed25519 key, or no bytes for one that cannot be used, for a
    /// check that takes a slice: nothing verifies under an empty key.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.ed25519.as_ref().map_or(&[], |raw| raw.as_slice())
    }

    /// The post-quantum side of the check.
    pub(crate) fn rule(&self) -> ProofRule<'_> {
        self.second.with_key(self.mldsa.as_deref())
    }
}

/// Whether `created` must be given.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Created {
    Required,
    /// Left out, the rule uses its own time.
    Optional,
}

/// Who signs a record.
pub(crate) struct Signer {
    pub(crate) did: String,
    pub(crate) verification_method: String,
    pub(crate) created: Option<String>,
    pub(crate) seed: Option<Zeroizing<Vec<u8>>>,
    /// The ML-DSA key pair of the second proof. None signs with the Ed25519
    /// key alone.
    pub(crate) mldsa: Option<MlDsaKeyPair>,
}

fn signer_text(signer: &Map<String, Value>, name: &str) -> Result<String> {
    match signer.get(name) {
        Some(Value::String(text)) => Ok(text.clone()),
        _ => Err(refused(format!("signer.{name} must be text"))),
    }
}

/// The `signer` member of a request, checked by [`Signer::new`].
pub(crate) fn signer_member(request: &Map<String, Value>, created: Created) -> Result<Signer> {
    let given = present(request, "signer").ok_or_else(|| {
        refused(
            "signer is required: {\"did\", \"verificationMethod\", \"created\", \"seed\", \
             \"mldsaSecretKey\", \"mldsaPublicKey\", \"postQuantum\"}",
        )
    })?;
    let signer = object(
        given,
        &[
            "did",
            "verificationMethod",
            "created",
            "seed",
            "mldsaSecretKey",
            "mldsaPublicKey",
            "postQuantum",
        ],
    )
    .map_err(|_| {
        refused(
            "signer must be an object with did, verificationMethod, created, seed, \
             mldsaSecretKey, mldsaPublicKey and postQuantum, and nothing else",
        )
    })?;
    let did = signer_text(signer, "did")?;
    let verification_method = match present(signer, "verificationMethod") {
        None => None,
        Some(_) => Some(signer_text(signer, "verificationMethod")?),
    };
    let created = match (present(signer, "created"), created) {
        (None, Created::Optional) => None,
        (None, Created::Required) => return Err(refused("signer.created is required")),
        (Some(_), _) => Some(signer_text(signer, "created")?),
    };
    let seed = match present(signer, "seed") {
        None => None,
        Some(Value::String(text)) => {
            let mut seed = Zeroizing::new(Vec::with_capacity(48));
            STANDARD
                .decode_vec(text, &mut seed)
                .map_err(|_| refused("signer.seed must be standard base64"))?;
            Some(seed)
        }
        Some(_) => return Err(refused("signer.seed must be standard base64 or null")),
    };
    let mldsa = crate::hybrid::record_signer(given, seed.is_some())?;
    Signer::new(did, verification_method, created, seed, mldsa)
}

impl Signer {
    /// A signer, checked: the DID is not empty, the method names a key of
    /// the DID (left out, it is the DID's Ed25519 method name), `created` is
    /// a protocol time, and the seed is 32 bytes and, for a did:key, the
    /// DID's own key.
    pub(crate) fn new(
        did: String,
        verification_method: Option<String>,
        created: Option<String>,
        seed: Option<Zeroizing<Vec<u8>>>,
        mldsa: Option<MlDsaKeyPair>,
    ) -> Result<Signer> {
        if did.is_empty() {
            return Err(refused("signer.did must not be empty"));
        }
        let verification_method =
            verification_method.unwrap_or_else(|| crate::verification_method::ed25519_method(&did));
        if !crate::verification_method::ed25519_method_names(&verification_method, &did) {
            return Err(refused(
                "signer.verificationMethod must name a key of signer.did",
            ));
        }
        if let Some(text) = &created {
            crate::time::parse_protocol_time_ns(text).map_err(|_| {
                refused("signer.created must be a protocol time such as 2026-01-01T00:00:00Z")
            })?;
        }
        if let Some(seed) = &seed {
            if seed.len() != 32 {
                return Err(refused("signer.seed must be 32 bytes"));
            }
            let pair = crate::keys::Ed25519KeyPair::from_seed_slice(seed)?;
            if !did_key_allows(&did, &pair.public_key()) {
                return Err(refused("signer.seed is not the key of signer.did"));
            }
        }
        Ok(Signer {
            did,
            verification_method,
            created,
            seed,
            mldsa,
        })
    }

    /// The time the proof is dated: `created`, or empty when none is set.
    pub(crate) fn created(&self) -> &str {
        self.created.as_deref().unwrap_or_default()
    }

    /// Date the proof `fallback` when the signer gave no `created`. For a
    /// rule that has a time of its own.
    pub(crate) fn created_or(&mut self, fallback: &str) {
        if self.created.is_none() {
            self.created = Some(fallback.to_string());
        }
    }

    /// The record with its proofs when there is a seed, and whether it is
    /// signed: the Ed25519 proof, and the ML-DSA proof beside it when there
    /// is an ML-DSA key. The record is checked again before it is handed back: it
    /// nests no deeper than the strict reader takes
    /// ([`crate::rule_request::MAX_NESTING`]), its text reads back strictly
    /// as the same record, and each proof on what was read back verifies.
    /// Anything else is refused.
    pub(crate) fn sign(&self, record: Value) -> Result<(Value, bool)> {
        if !record.is_object() {
            return Err(refused("a record must be a JSON object"));
        }
        if crate::rule_request::too_deep(&record) {
            return Err(refused(
                "the record nests too deeply for a reader to take it back",
            ));
        }
        let Some(seed) = &self.seed else {
            reads_back(&record)?;
            return Ok((record, false));
        };
        let created = self
            .created
            .as_deref()
            .ok_or_else(|| refused("signer.created is required"))?;
        let record = crate::hybrid::sign_record(
            &record,
            seed,
            &self.verification_method,
            self.mldsa.as_ref(),
            created,
        )?;
        let back = reads_back(&record)?;
        let pair = crate::keys::Ed25519KeyPair::from_seed_slice(seed)?;
        let mldsa = self.mldsa.as_ref().map(MlDsaKeyPair::public_key);
        let rule = ProofRule::as_signed(mldsa.as_deref());
        if signature_problem(&back, &self.did, &pair.public_key(), rule).is_some() {
            return Err(refused("the record's proof does not verify"));
        }
        Ok((record, true))
    }

    /// The answer of every builder: the record from [`Signer::sign`] as
    /// `{"document": its JSON text, "signed"}`.
    pub(crate) fn answer(&self, record: Value) -> Result<Value> {
        let (record, signed) = self.sign(record)?;
        Ok(json!({"document": record.to_string(), "signed": signed}))
    }
}

/// The record as a reader gets it back from its text. Refused unless it is
/// the same record.
fn reads_back(record: &Value) -> Result<Value> {
    let back = crate::rule_request::strict_json(&record.to_string())
        .map_err(|_| refused("the record does not read back from its text"))?;
    if &back != record {
        return Err(refused("the record does not read back from its text"));
    }
    Ok(back)
}

/// [`required_key`] as raw bytes. None is a key that is there and cannot be
/// used: nothing verifies under it.
pub(crate) fn required_raw_key(
    request: &Map<String, Value>,
    name: &str,
) -> Result<Option<[u8; 32]>> {
    Ok(required_key(request, name)?.raw().copied())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(signer: Value) -> Map<String, Value> {
        json!({ "signer": signer }).as_object().unwrap().clone()
    }

    fn did_key(n: u8) -> String {
        let public = crate::keys::Ed25519KeyPair::from_seed(&[n; 32]).public_key();
        format!(
            "did:key:{}",
            crate::multikey::encode_ed25519_public(&public).unwrap()
        )
    }

    #[test]
    fn a_signer_must_hold_its_own_key() {
        let b = did_key(2);
        let vm = format!("{b}#{}", b.trim_start_matches("did:key:"));
        let with_seed = |n: u8| {
            request(json!({"did": b, "verificationMethod": vm,
                           "created": "2026-12-24T10:00:00Z",
                           "seed": STANDARD.encode([n; 32]), "postQuantum": false}))
        };
        assert!(signer_member(&with_seed(2), Created::Required).is_ok());
        let wrong = signer_member(&with_seed(1), Created::Required)
            .err()
            .unwrap();
        assert!(wrong.to_string().contains("not the key of signer.did"));
        let other_did = request(json!({"did": "did:web:a.example",
                                       "verificationMethod": vm}));
        assert!(signer_member(&other_did, Created::Optional).is_err());
        let short = request(json!({"did": "did:web:a.example",
                                   "verificationMethod": "did:web:a.example#k",
                                   "seed": STANDARD.encode([1u8; 31]), "postQuantum": false}));
        assert!(signer_member(&short, Created::Optional).is_err());
        let no_time = request(json!({"did": "did:web:a.example",
                                     "verificationMethod": "did:web:a.example#k"}));
        assert!(signer_member(&no_time, Created::Required).is_err());
        assert!(signer_member(&no_time, Created::Optional).is_ok());
        let odd = request(json!({"did": "did:web:a.example",
                                 "verificationMethod": "did:web:a.example#k", "extra": 1}));
        assert!(signer_member(&odd, Created::Optional).is_err());
    }

    /// A record nested as deep as the strict reader takes is signed and
    /// verifies; one level more is refused before it is signed.
    #[test]
    fn a_record_is_signed_only_when_it_can_be_read_back() {
        let b = did_key(2);
        let vm = format!("{b}#{}", b.trim_start_matches("did:key:"));
        let signer = signer_member(
            &request(json!({"did": b, "verificationMethod": vm,
                            "created": "2026-12-24T10:00:00Z",
                            "seed": STANDARD.encode([2u8; 32]), "postQuantum": false})),
            Created::Required,
        )
        .unwrap();
        let record = |levels: usize| {
            let mut value = json!(1);
            for _ in 1..levels {
                value = json!({ "x": value });
            }
            json!({ "x": value })
        };
        let at_limit = signer
            .answer(record(crate::rule_request::MAX_NESTING))
            .unwrap();
        assert_eq!(at_limit["signed"], json!(true));
        let text = at_limit["document"].as_str().unwrap();
        let back = crate::rule_request::strict_json(text).unwrap();
        let public = crate::keys::Ed25519KeyPair::from_seed(&[2; 32]).public_key();
        assert!(crate::proof_json::verify_eddsa(&back, &public).unwrap());
        let past = signer
            .answer(record(crate::rule_request::MAX_NESTING + 1))
            .unwrap_err();
        assert!(past.to_string().contains("nests too deeply"), "{past}");
        assert!(signer.answer(json!([1])).is_err());
    }

    #[test]
    fn every_key_form_reads_the_same() {
        let public = crate::keys::Ed25519KeyPair::from_seed(&[3; 32]).public_key();
        let raw: [u8; 32] = public;
        let forms = [
            json!(STANDARD.encode(raw)),
            json!(crate::multikey::encode_ed25519_public(&public).unwrap()),
        ];
        for form in forms {
            assert!(Key::read(&form) == Key::Usable(raw), "{form}");
        }
        for unusable in [
            json!(""),
            json!("%%"),
            json!(STANDARD.encode([0u8; 32])),
            json!(5),
            json!(true),
            json!([]),
        ] {
            assert!(Key::read(&unusable) == Key::Unusable, "{unusable}");
        }
    }
}
