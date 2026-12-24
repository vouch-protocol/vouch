//! What every signed record of the accountability rules shares: who signs it,
//! how a key is given, and how a signed record is handed back.
//!
//! A signer is `{"did", "verificationMethod", "created", "seed"}`:
//!
//! - `verificationMethod` must name a key of `did`. Left out, it is the name
//!   the DID's Ed25519 key goes by: `<did>#key-1`, or for a did:key the key
//!   itself.
//! - `created` is a protocol time. Some rules take their own time when it is
//!   left out; the rule says so.
//! - `seed` is the 32-byte Ed25519 seed in standard base64. For a did:key it
//!   must be the key the DID holds. With no seed the record comes back
//!   unsigned, for the host to sign, and `signed` is false.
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

    /// The raw bytes, or none at all for a key that cannot be used, for a
    /// check that takes a slice: nothing verifies under an empty key.
    pub(crate) fn bytes(&self) -> &[u8] {
        self.raw().map_or(&[], |raw| raw.as_slice())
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
}

fn signer_text(signer: &Map<String, Value>, name: &str) -> Result<String> {
    match signer.get(name) {
        Some(Value::String(text)) => Ok(text.clone()),
        _ => Err(refused(format!("signer.{name} must be text"))),
    }
}

/// The `signer` member of a request, checked: the method names a key of the
/// DID, `created` is a protocol time, and the seed is 32 bytes and, for a
/// did:key, the DID's own key.
pub(crate) fn signer_member(request: &Map<String, Value>, created: Created) -> Result<Signer> {
    let given = present(request, "signer").ok_or_else(|| {
        refused("signer is required: {\"did\", \"verificationMethod\", \"created\", \"seed\"}")
    })?;
    let signer =
        object(given, &["did", "verificationMethod", "created", "seed"]).map_err(|_| {
            refused(
                "signer must be an object with did, verificationMethod, created and seed, and \
             nothing else",
            )
        })?;
    let did = signer_text(signer, "did")?;
    if did.is_empty() {
        return Err(refused("signer.did must not be empty"));
    }
    let verification_method = match present(signer, "verificationMethod") {
        None => crate::verification_method::ed25519_method(&did),
        Some(_) => signer_text(signer, "verificationMethod")?,
    };
    if !crate::verification_method::ed25519_method_names(&verification_method, &did) {
        return Err(refused(
            "signer.verificationMethod must name a key of signer.did",
        ));
    }
    let created = match (present(signer, "created"), created) {
        (None, Created::Optional) => None,
        (None, Created::Required) => return Err(refused("signer.created is required")),
        (Some(_), _) => {
            let text = signer_text(signer, "created")?;
            crate::time::parse_protocol_time_ns(&text).map_err(|_| {
                refused("signer.created must be a protocol time such as 2026-01-01T00:00:00Z")
            })?;
            Some(text)
        }
    };
    let seed = match present(signer, "seed") {
        None => None,
        Some(Value::String(text)) => {
            let mut seed = Zeroizing::new(Vec::with_capacity(48));
            STANDARD
                .decode_vec(text, &mut seed)
                .map_err(|_| refused("signer.seed must be standard base64"))?;
            if seed.len() != 32 {
                return Err(refused("signer.seed must be 32 bytes"));
            }
            let pair = crate::keys::Ed25519KeyPair::from_seed_slice(&seed)?;
            if !did_key_allows(&did, &pair.public_key()) {
                return Err(refused("signer.seed is not the key of signer.did"));
            }
            Some(seed)
        }
        Some(_) => return Err(refused("signer.seed must be standard base64 or null")),
    };
    Ok(Signer {
        did,
        verification_method,
        created,
        seed,
    })
}

impl Signer {
    /// The record with its proof when there is a seed, dated `created`, and
    /// whether it is signed. A proof that does not verify is refused.
    pub(crate) fn sign(&self, record: Value, created: &str) -> Result<(Value, bool)> {
        let Some(seed) = &self.seed else {
            return Ok((record, false));
        };
        let options =
            crate::data_integrity::BuildProofOptions::new(&self.verification_method, created);
        let proof = crate::data_integrity::build_proof(&record, seed, &options)?;
        let mut record = record;
        record
            .as_object_mut()
            .ok_or_else(|| refused("a record must be a JSON object"))?
            .insert("proof".into(), proof);
        let pair = crate::keys::Ed25519KeyPair::from_seed_slice(seed)?;
        if !crate::proof_json::verify_eddsa(&record, &pair.public_key())? {
            return Err(refused("the record's proof does not verify"));
        }
        Ok((record, true))
    }
}

/// [`required_key`] as raw bytes. None is a key that is there and cannot be
/// used: nothing verifies under it.
pub(crate) fn required_raw_key(
    request: &Map<String, Value>,
    name: &str,
) -> Result<Option<[u8; 32]>> {
    Ok(required_key(request, name)?.raw().copied())
}

/// The answer of every builder: the record's JSON text, and whether it is
/// signed.
pub(crate) fn document_answer(record: &Value, signed: bool) -> Value {
    json!({"document": record.to_string(), "signed": signed})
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
                           "seed": STANDARD.encode([n; 32])}))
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
                                   "seed": STANDARD.encode([1u8; 31])}));
        assert!(signer_member(&short, Created::Optional).is_err());
        let no_time = request(json!({"did": "did:web:a.example",
                                     "verificationMethod": "did:web:a.example#k"}));
        assert!(signer_member(&no_time, Created::Required).is_err());
        assert!(signer_member(&no_time, Created::Optional).is_ok());
        let odd = request(json!({"did": "did:web:a.example",
                                 "verificationMethod": "did:web:a.example#k", "extra": 1}));
        assert!(signer_member(&odd, Created::Optional).is_err());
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
