//! Choosing a DID's assertion key from its DID document, with the rules of
//! the Python reference (`vouch.did_web.DIDDocument.assertion_key` and
//! `publishes_mldsa_assertion_key`).
//!
//! The core never fetches a DID document. These rules run on a document the
//! caller already holds, such as the verified state of a did:webvh log
//! ([`crate::did_webvh::verify_log`]).

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeSet;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{Map, Value};

use crate::error::{CoreError, Result};
use crate::multikey;

/// The Ed25519 algorithm name, as [`multikey::decode`] reports it.
pub const ED25519: &str = "Ed25519";
/// Any ML-DSA key, of any of the three levels, for [`assertion_key`]: the
/// key's own header says its level ([`multikey::decode`] reports
/// `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`).
pub const MLDSA: &str = "ML-DSA";
/// The SLH-DSA-SHA2-128s algorithm name, as [`multikey::decode`] reports it.
pub const SLHDSA128: &str = multikey::SLHDSA128;

fn refuse(text: &str) -> CoreError {
    CoreError::InvalidDid(text.to_string())
}

fn list<'a>(document: &'a Value, name: &str) -> &'a [Value] {
    document
        .get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// An id written relative to the document ("#key-1") made absolute.
fn absolute(reference: Option<&Value>, did: &str) -> Option<String> {
    let text = reference?.as_str()?;
    if text.is_empty() {
        return None;
    }
    Some(if text.starts_with('#') {
        format!("{did}{text}")
    } else {
        text.to_string()
    })
}

/// Every method object: the verificationMethod list, then the methods
/// embedded in assertionMethod.
fn all_methods(document: &Value) -> Vec<&Map<String, Value>> {
    list(document, "verificationMethod")
        .iter()
        .chain(list(document, "assertionMethod"))
        .filter_map(Value::as_object)
        .collect()
}

/// The ids the document lists in assertionMethod, by reference or embedded.
/// A set: a document can list tens of thousands, and each method is looked up.
fn assertion_ids(document: &Value, did: &str) -> BTreeSet<String> {
    list(document, "assertionMethod")
        .iter()
        .filter_map(|r| {
            let target = if r.is_object() { r.get("id") } else { Some(r) };
            absolute(target, did)
        })
        .collect()
}

fn document_id(document: &Value) -> &str {
    document.get("id").and_then(Value::as_str).unwrap_or("")
}

/// The raw public key a proof names, when `document` lets `did` use it for
/// assertions. Every rule must hold, or the key is refused:
///
/// - the document's `id` is exactly `did`;
/// - `verification_method` is `did` plus a fragment (or just the fragment),
///   and exactly one method in the document has that id (ids written
///   relative to the document, "#key-1", count);
/// - the method's `controller` is `did`;
/// - the method is listed in `assertionMethod`, by reference (absolute or
///   relative) or embedded there;
/// - the method carries one kind of key material, of the right kind:
///   `Multikey` or `Ed25519VerificationKey2020` with `publicKeyMultibase`, or
///   `JsonWebKey2020` / `JsonWebKey` (or the earlier
///   `Ed25519VerificationKey2020`) with a public Ed25519 `publicKeyJwk` meant
///   for signatures;
/// - the key is a well-formed `algorithm` key ([`ED25519`], [`MLDSA`] for an
///   ML-DSA key of any level, or [`SLHDSA128`]), decoded strictly.
pub fn assertion_key(
    document: &Value,
    did: &str,
    verification_method: &str,
    algorithm: &str,
) -> Result<Vec<u8>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); document);
    if document_id(document) != did {
        return Err(refuse("the DID document's id is not the DID"));
    }
    let vm_id = absolute(Some(&Value::String(verification_method.to_string())), did)
        .filter(|id| id.split('#').next() == Some(did) && id.contains('#'))
        .ok_or_else(|| refuse("the verificationMethod is not a key of this DID"))?;
    let matches: Vec<&Map<String, Value>> = all_methods(document)
        .into_iter()
        .filter(|vm| absolute(vm.get("id"), did).as_deref() == Some(vm_id.as_str()))
        .collect();
    let vm = match matches.as_slice() {
        [] => return Err(refuse("the verificationMethod is not in the DID document")),
        [one] => *one,
        _ => {
            return Err(refuse(
                "the DID document lists the verificationMethod more than once",
            ))
        }
    };
    if vm.get("controller").and_then(Value::as_str) != Some(did) {
        return Err(refuse(
            "the verificationMethod is not controlled by the DID",
        ));
    }
    if !assertion_ids(document, did).contains(&vm_id) {
        return Err(refuse(
            "the verificationMethod is not listed in assertionMethod",
        ));
    }
    key_material(vm, algorithm)
}

/// The keys a DID document gives a DID for one proof (see [`proof_keys`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProofKeys {
    /// The Ed25519 key the proof's Ed25519 verificationMethod names, when the
    /// document lets the DID use it for assertions.
    pub ed25519: Option<Vec<u8>>,
    /// The ML-DSA key (of any level) the proof's ML-DSA verificationMethod
    /// names, the same way.
    pub mldsa: Option<Vec<u8>>,
    /// The SLH-DSA-SHA2-128s key the proof's SLH-DSA verificationMethod
    /// names, the same way.
    pub slhdsa128: Option<Vec<u8>>,
    /// The document publishes an ML-DSA assertion key, so the ML-DSA proof is
    /// required.
    pub requires_post_quantum: bool,
    /// The document publishes an SLH-DSA-SHA2-128s assertion key, so the
    /// SLH-DSA proof is required.
    pub requires_slhdsa128: bool,
}

impl ProofKeys {
    /// The proofs the document's published keys require.
    pub fn required(&self) -> crate::hybrid::Required {
        crate::hybrid::Required {
            post_quantum: false,
            mldsa: self.requires_post_quantum,
            mldsa_levels: 0,
            slhdsa128: self.requires_slhdsa128,
        }
    }
}

/// The verificationMethods a proof names, by suite.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProofMethodRefs<'a> {
    pub ed25519: Option<&'a str>,
    pub mldsa: Option<&'a str>,
    pub slhdsa128: Option<&'a str>,
}

/// The keys `document` gives `did` for a proof whose members name `methods`
/// (only the Ed25519 one for a single classical proof), each chosen with the
/// rules of [`assertion_key`], and whether the document publishes a
/// post-quantum assertion key ([`publishes_mldsa_assertion_key`],
/// [`publishes_slhdsa128_assertion_key`]). A key the document does not allow
/// is None.
pub fn proof_keys_for(document: &Value, did: &str, methods: ProofMethodRefs<'_>) -> ProofKeys {
    crate::nesting::deep_guard!(ProofKeys::default(); document);
    let key = |vm: Option<&str>, algorithm: &str| {
        vm.and_then(|vm| assertion_key(document, did, vm, algorithm).ok())
    };
    ProofKeys {
        ed25519: key(methods.ed25519, ED25519),
        mldsa: key(methods.mldsa, MLDSA),
        slhdsa128: key(methods.slhdsa128, SLHDSA128),
        requires_post_quantum: publishes_mldsa_assertion_key(document, did),
        requires_slhdsa128: publishes_slhdsa128_assertion_key(document, did),
    }
}

/// [`proof_keys_for`] for a proof with an Ed25519 member and, in a set, an
/// ML-DSA member.
pub fn proof_keys(
    document: &Value,
    did: &str,
    ed25519_method: Option<&str>,
    mldsa_method: Option<&str>,
) -> ProofKeys {
    crate::nesting::deep_guard!(ProofKeys::default(); document);
    proof_keys_for(
        document,
        did,
        ProofMethodRefs {
            ed25519: ed25519_method,
            mldsa: mldsa_method,
            slhdsa128: None,
        },
    )
}

/// The methods the document lists for `did`'s assertions and that `did`
/// controls.
fn assertion_methods<'a>(document: &'a Value, did: &str) -> Vec<&'a Map<String, Value>> {
    if document_id(document) != did {
        return Vec::new();
    }
    let assertion = assertion_ids(document, did);
    all_methods(document)
        .into_iter()
        .filter(|vm| {
            absolute(vm.get("id"), did).is_some_and(|id| assertion.contains(&id))
                && vm.get("controller").and_then(Value::as_str) == Some(did)
        })
        .collect()
}

/// True when the document lists, for `did`'s assertions, a method whose
/// Multikey names an ML-DSA codec, of any level. A verifier then requires the
/// ML-DSA proof, so it cannot be dropped from a credential. Only the header is
/// read. An ML-DSA header under the retired base58btc spelling counts too, so
/// a document written the old way still requires the proof (whose key it
/// cannot then give).
pub fn publishes_mldsa_assertion_key(document: &Value, did: &str) -> bool {
    crate::nesting::deep_guard!(true; document);
    let mldsa_header = |raw: &[u8]| {
        raw.len() >= 2
            && crate::pq::MlDsaLevel::ALL
                .into_iter()
                .any(|l| raw[..2] == multikey::mldsa_pub_prefix(l))
    };
    assertion_methods(document, did).into_iter().any(|vm| {
        let Some(value) = vm.get("publicKeyMultibase").and_then(Value::as_str) else {
            return false;
        };
        if let Some(body) = value.strip_prefix('u') {
            // The first four characters hold the first three bytes.
            return body
                .get(..4)
                .and_then(|head| URL_SAFE_NO_PAD.decode(head).ok())
                .is_some_and(|raw| mldsa_header(&raw));
        }
        value
            .strip_prefix('z')
            .and_then(|body| multikey::decode_base58_bounded(body).ok())
            .is_some_and(|raw| mldsa_header(&raw))
    })
}

/// True when the document lists, for `did`'s assertions, a method whose
/// Multikey names the SLH-DSA-SHA2-128s codec (base64url, as that key is
/// written). A verifier then requires the SLH-DSA proof, so it cannot be
/// dropped from a credential.
pub fn publishes_slhdsa128_assertion_key(document: &Value, did: &str) -> bool {
    crate::nesting::deep_guard!(true; document);
    assertion_methods(document, did).into_iter().any(|vm| {
        let Some(body) = vm
            .get("publicKeyMultibase")
            .and_then(Value::as_str)
            .and_then(|v| v.strip_prefix('u'))
        else {
            return false;
        };
        // Only the prefix is read: the first three characters hold the first
        // two bytes, whatever follows.
        body.len() <= 64
            && URL_SAFE_NO_PAD
                .decode(body)
                .is_ok_and(|raw| raw.len() >= 2 && raw[..2] == multikey::SLHDSA128_PUB_PREFIX)
    })
}

/// The raw key of one verification method, checked strictly (the method's
/// type, one kind of key material, the algorithm, the strict decoding), with
/// no rule about the document it sits in: for display and tooling that lists
/// a document's keys. A proof's key comes from [`assertion_key`].
pub fn method_key(vm: &Map<String, Value>, algorithm: &str) -> Result<Vec<u8>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); vm);
    key_material(vm, algorithm)
}

/// The raw key of a verification method, checked strictly.
fn key_material(vm: &Map<String, Value>, algorithm: &str) -> Result<Vec<u8>> {
    let has_multibase = vm.contains_key("publicKeyMultibase");
    let has_jwk = vm.contains_key("publicKeyJwk");
    if has_multibase && has_jwk {
        return Err(refuse("the verificationMethod carries more than one key"));
    }
    let vm_type = vm.get("type").and_then(Value::as_str);
    // The reference names the type as Python's repr does ('Multikey', or None
    // for a type that is not text).
    let cannot_carry = || {
        let named = vm_type.map_or_else(|| "None".to_string(), crate::grant_chain::py_repr_str);
        refuse(&format!(
            "a {named} verificationMethod cannot carry this key"
        ))
    };
    if has_multibase {
        let allowed: &[&str] = match vm_type {
            Some("Multikey") => &[ED25519, MLDSA, SLHDSA128],
            Some("Ed25519VerificationKey2020") => &[ED25519],
            _ => &[],
        };
        if !allowed.contains(&algorithm) {
            return Err(cannot_carry());
        }
        // The reference's Multikey reader and its refusals.
        let value = match vm.get("publicKeyMultibase") {
            Some(Value::String(v)) => v.as_str(),
            _ => "",
        };
        // A key the strict Ed25519 rules refuse stays a weak-key refusal.
        let (alg, raw) = crate::proof_json::multikey_decode(value).map_err(|e| match e {
            CoreError::Json(m) => refuse(&m),
            other => other,
        })?;
        let family = if algorithm == MLDSA && multikey::mldsa_level_of(alg).is_some() {
            MLDSA
        } else {
            alg
        };
        if family != algorithm {
            return Err(refuse(&format!(
                "the verificationMethod holds an {alg} key, not {algorithm}"
            )));
        }
        return Ok(raw);
    }
    if has_jwk {
        let jwk_type = matches!(
            vm_type,
            Some("JsonWebKey2020" | "JsonWebKey" | "Ed25519VerificationKey2020")
        );
        if !jwk_type || algorithm != ED25519 {
            return Err(cannot_carry());
        }
        let jwk = vm
            .get("publicKeyJwk")
            .and_then(Value::as_object)
            .ok_or_else(|| refuse("the publicKeyJwk is not an Ed25519 key"))?;
        let text = |name: &str| jwk.get(name).and_then(Value::as_str);
        if text("kty") != Some("OKP") || text("crv") != Some("Ed25519") {
            return Err(refuse("the publicKeyJwk is not an Ed25519 key"));
        }
        if jwk.contains_key("d") {
            return Err(refuse("the publicKeyJwk carries a private key"));
        }
        if jwk.contains_key("use") && text("use") != Some("sig") {
            return Err(refuse("the publicKeyJwk is not meant for signatures"));
        }
        if let Some(ops) = jwk.get("key_ops") {
            let verifies = ops
                .as_array()
                .is_some_and(|ops| ops.iter().any(|o| o.as_str() == Some("verify")));
            if !verifies {
                return Err(refuse(
                    "the publicKeyJwk is not meant for verifying signatures",
                ));
            }
        }
        if jwk.contains_key("alg") && !matches!(text("alg"), Some("EdDSA" | "Ed25519")) {
            return Err(refuse("the publicKeyJwk names another algorithm"));
        }
        let x = text("x")
            .filter(|x| {
                x.len() == 43
                    && x.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            })
            .ok_or_else(|| refuse("the publicKeyJwk x is not a 32-byte base64url value"))?;
        let raw = URL_SAFE_NO_PAD
            .decode(x)
            .ok()
            .filter(|raw| URL_SAFE_NO_PAD.encode(raw) == x)
            .ok_or_else(|| refuse("the publicKeyJwk x is not canonical base64url"))?;
        if let Some(problem) = crate::proof_json::ed25519_public_key_problem(&raw) {
            return Err(CoreError::Crypto(problem));
        }
        return Ok(raw);
    }
    Err(refuse("the verificationMethod carries no public key"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DID: &str = "did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com";

    fn ed_multikey() -> String {
        crate::keys::Ed25519KeyPair::from_seed(&[5u8; 32]).public_multikey()
    }

    fn doc(vm: Value, assertion: Value) -> Value {
        json!({"id": DID, "verificationMethod": [vm], "assertionMethod": assertion})
    }

    fn method(id: &str) -> Value {
        json!({"id": id, "type": "Multikey", "controller": DID, "publicKeyMultibase": ed_multikey()})
    }

    #[test]
    fn a_document_with_tens_of_thousands_of_keys_is_read_quickly() {
        let mut methods: Vec<Value> = (0..30_000)
            .map(|i| json!({"id": format!("#{i}")}))
            .collect();
        let mut ids: Vec<Value> = methods.iter().map(|m| m["id"].clone()).collect();
        let key = format!("{DID}#key-1");
        methods.push(method(&key));
        ids.push(json!(key));
        let document = json!({"id": DID, "verificationMethod": methods, "assertionMethod": ids});
        let began = std::time::Instant::now();
        assert!(!publishes_mldsa_assertion_key(&document, DID));
        assert!(assertion_key(&document, DID, &key, ED25519).is_ok());
        assert!(began.elapsed().as_secs() < 5);
    }

    #[test]
    fn every_rule_of_the_assertion_key() {
        let key = format!("{DID}#key-1");
        let good = doc(method(&key), json!([key]));
        assert!(assertion_key(&good, DID, &key, ED25519).is_ok());
        assert!(assertion_key(&good, DID, "#key-1", ED25519).is_ok());
        // Relative ids in the document count too.
        assert!(assertion_key(
            &doc(method("#key-1"), json!(["#key-1"])),
            DID,
            &key,
            ED25519
        )
        .is_ok());
        // Embedded in assertionMethod.
        let embedded = json!({"id": DID, "assertionMethod": [method(&key)]});
        assert!(assertion_key(&embedded, DID, &key, ED25519).is_ok());
        // The document is another DID's; the method is another DID's; the
        // method is not listed for assertions; listed twice; another
        // controller; the wrong algorithm.
        assert!(assertion_key(&good, "did:webvh:other", &key, ED25519).is_err());
        assert!(assertion_key(&good, DID, "did:webvh:other#key-1", ED25519).is_err());
        assert!(assertion_key(&good, DID, DID, ED25519).is_err());
        assert!(assertion_key(&doc(method(&key), json!([])), DID, &key, ED25519).is_err());
        let twice = json!({"id": DID, "verificationMethod": [method(&key), method("#key-1")], "assertionMethod": [key]});
        assert!(assertion_key(&twice, DID, &key, ED25519).is_err());
        let mut other = method(&key);
        other["controller"] = json!("did:webvh:other");
        assert!(assertion_key(&doc(other, json!([key])), DID, &key, ED25519).is_err());
        assert!(assertion_key(&good, DID, &key, MLDSA).is_err());
        assert!(!publishes_mldsa_assertion_key(&good, DID));
    }

    #[test]
    fn jwk_keys_follow_the_reference_rules() {
        let key = format!("{DID}#key-1");
        let raw = crate::keys::Ed25519KeyPair::from_seed(&[5u8; 32]).public_key();
        let x = URL_SAFE_NO_PAD.encode(raw);
        let with_jwk = |jwk: Value| {
            doc(
                json!({"id": key, "type": "JsonWebKey2020", "controller": DID, "publicKeyJwk": jwk}),
                json!([key]),
            )
        };
        let ok = with_jwk(json!({"kty": "OKP", "crv": "Ed25519", "x": x}));
        assert_eq!(
            assertion_key(&ok, DID, &key, ED25519).unwrap(),
            raw.to_vec()
        );
        for bad in [
            json!({"kty": "OKP", "crv": "Ed25519", "x": x, "d": x}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": x, "use": "enc"}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": x, "key_ops": ["sign"]}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": x, "alg": "ES256"}),
            json!({"kty": "OKP", "crv": "X25519", "x": x}),
            json!({"kty": "OKP", "crv": "Ed25519", "x": format!("{x}=")}),
        ] {
            assert!(
                assertion_key(&with_jwk(bad.clone()), DID, &key, ED25519).is_err(),
                "{bad}"
            );
        }
    }
}
