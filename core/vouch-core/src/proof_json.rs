//! Data Integrity proofs and key formats for the language SDKs, as JSON.
//!
//! The Python reference's `vouch.crypto` primitives (`data_integrity`,
//! `data_integrity_hybrid`, `multikey`, `ed25519_check`, `mldsa_check`),
//! once, with the reference's behavior: the same checks in the same order,
//! the same answer (a verdict, or a refusal with the reference's text). The
//! language SDKs keep only key objects and the Ed25519 / ML-DSA / SLH-DSA
//! signing calls; the signing input, the proof shape, the proofValue
//! encodings, the strict key and signature rules and every verification run
//! here.
//!
//! These are the primitives. One proof is checked against the key the caller
//! names, and who signed is the caller's to compare. A proof set speaks for
//! the document's issuer: every proof in it is for "assertionMethod" and names
//! a key of the issuer, as in the verifier's decision ([`crate::decision`]).
//!
//! One entry, [`rules_json`], `{"op": ...}` in, JSON out; bytes are standard
//! base64. A refusal is an `Err`: [`CoreError::Crypto`] for a key or
//! signature the strict Ed25519 rules refuse (the reference's
//! `WeakKeyError`), [`CoreError::Json`] for anything else (`ValueError`).

#[allow(unused_imports)]
use crate::prelude::*;

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::data_integrity::{self, CRYPTOSUITE_ID as EDDSA, PROOF_TYPE};
use crate::error::{CoreError, Result};
use crate::hybrid::{
    MLDSA44_CRYPTOSUITE_ID as MLDSA44, MLDSA65_CRYPTOSUITE_ID as MLDSA65,
    MLDSA87_CRYPTOSUITE_ID as MLDSA87, SLHDSA128_CRYPTOSUITE_ID as SLHDSA128,
};
use crate::multikey;
use crate::pq::MlDsaLevel;
use crate::record_proof::SecondProof;

pub const ED25519_SIGNATURE_SIZE: usize = 64;
pub const SLHDSA128_SIGNATURE_SIZE: usize = 7856;
pub const SLHDSA128_PUBLIC_KEY_SIZE: usize = 32;
/// The cryptosuites a proof set can carry, in the order they are written.
/// The most bytes base58Encode writes (an SLH-DSA signature is 7,856).
pub const MAX_BASE58_ENCODE_BYTES: usize = 8192;
pub const PROOF_SET_SUITES: [&str; 5] = [EDDSA, MLDSA44, MLDSA65, MLDSA87, SLHDSA128];

/// The ML-DSA level of a cryptosuite this build accepts (`mldsa87-jcs-2024`
/// only with the `mldsa87-draft` feature).
fn mldsa_level_of_suite(suite: &str) -> Option<MlDsaLevel> {
    crate::hybrid::Suite::of(suite).and_then(crate::hybrid::Suite::mldsa_level)
}

/// The refusal for a cryptosuite this build does not make or check.
fn no_proof_of(suite: &str) -> CoreError {
    if suite == MLDSA87 && !crate::hybrid::MLDSA87_ON {
        return value_error(crate::hybrid::REASON_SUITE_NOT_DEFINED);
    }
    value_error(format!(
        "no proof of cryptosuite {}",
        crate::grant_chain::py_repr_str(suite)
    ))
}
const SLHDSA128_ALG: &str = multikey::SLHDSA128;

/// The Ed25519 group order L, little-endian (from
/// test-vectors/ed25519-strict/vector.json, field "l").
const GROUP_ORDER_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn value_error(msg: impl Into<String>) -> CoreError {
    CoreError::Json(msg.into())
}

fn weak(msg: impl Into<String>) -> CoreError {
    CoreError::Crypto(msg.into())
}

/// Python's `str()` of a JSON value: text as it is, anything else as `repr`.
fn py_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        other => crate::grant_chain::py_repr(other),
    }
}

// ---------------------------------------------------------------------------
// Strict Ed25519 (vouch.crypto.ed25519_check)
// ---------------------------------------------------------------------------

/// Why a 32-byte encoding is refused as a point (`what` names it in the
/// text): y not below p, or a point of small order. None when neither.
fn point_encoding_problem(encoded: &[u8; 32], what: &str) -> Option<String> {
    if !crate::keys::is_canonical_point_encoding(encoded) {
        return Some(format!("{what} is not a canonical encoding"));
    }
    // A point on the curve decodes; a small-order one is weak. (An encoding
    // off the curve is not of small order: the public key check names it.)
    match ed25519_dalek::VerifyingKey::from_bytes(encoded) {
        Ok(point) if point.is_weak() => Some(format!("{what} is a small-order point")),
        _ => None,
    }
}

/// Why the strict rules refuse an Ed25519 public key, or None: not 32
/// bytes, y >= p, a point of small order, or not a point on the curve.
pub fn ed25519_public_key_problem(raw: &[u8]) -> Option<String> {
    let Ok(encoded) = <[u8; 32]>::try_from(raw) else {
        return Some("Ed25519 public key must be 32 bytes".into());
    };
    if let Some(problem) = point_encoding_problem(&encoded, "Ed25519 public key") {
        return Some(problem);
    }
    if ed25519_dalek::VerifyingKey::from_bytes(&encoded).is_err() {
        return Some("Ed25519 public key is not a point on the curve".into());
    }
    None
}

/// Why the strict rules refuse a 64-byte Ed25519 signature, or None: R not
/// canonical or of small order, or S not below the group order L.
pub fn ed25519_signature_problem(signature: &[u8]) -> Option<String> {
    if signature.len() != ED25519_SIGNATURE_SIZE {
        return Some("Ed25519 signature must be 64 bytes".into());
    }
    let mut r = [0u8; 32];
    r.copy_from_slice(&signature[..32]);
    if let Some(problem) = point_encoding_problem(&r, "Ed25519 signature R") {
        return Some(problem);
    }
    // S as a little-endian number, compared with L from the top byte down.
    let s = &signature[32..];
    for i in (0..32).rev() {
        if s[i] != GROUP_ORDER_LE[i] {
            return (s[i] > GROUP_ORDER_LE[i])
                .then(|| "Ed25519 signature S is not below the group order".into());
        }
    }
    Some("Ed25519 signature S is not below the group order".into())
}

fn check_public_key(raw: &[u8]) -> Result<()> {
    ed25519_public_key_problem(raw).map_or(Ok(()), |p| Err(weak(p)))
}

// ---------------------------------------------------------------------------
// base58btc and base64url, with the reference's refusals
// ---------------------------------------------------------------------------

const B58_ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn b58decode(s: &str) -> Result<Vec<u8>> {
    if s.chars().count() > multikey::MAX_BASE58_LEN {
        return Err(value_error(format!(
            "base58 value is longer than {} characters",
            multikey::MAX_BASE58_LEN
        )));
    }
    if let Some(bad) = s.chars().find(|c| !B58_ALPHABET.contains(*c)) {
        return Err(value_error(format!(
            "Invalid base58 character: {}",
            crate::grant_chain::py_repr_str(&bad.to_string())
        )));
    }
    if s.is_empty() {
        return Ok(Vec::new());
    }
    multikey::decode_base58_bounded(s)
}

fn b58decode_exact(s: &str, size: usize) -> Result<Vec<u8>> {
    let decoded = b58decode(s)?;
    if decoded.len() != size {
        return Err(value_error(format!(
            "base58 value decodes to {} bytes, expected {size}",
            decoded.len()
        )));
    }
    Ok(decoded)
}

fn is_b64u_body(body: &str) -> bool {
    body.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The base64url text (no padding) of `n` bytes is this long.
const fn b64u_len(n: usize) -> usize {
    (n * 4).div_ceil(3)
}

// ---------------------------------------------------------------------------
// proofValue encodings
// ---------------------------------------------------------------------------

/// The 64-byte Ed25519 signature in an eddsa-jcs-2022 proofValue: base58btc
/// ("z"), exactly 64 bytes, and a signature the strict rules accept.
pub fn decode_eddsa_proof_value(proof_value: Option<&Value>) -> Result<Vec<u8>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); proof_value);
    let Some(text) = proof_value
        .and_then(Value::as_str)
        .filter(|t| t.starts_with('z'))
    else {
        return Err(value_error("Missing or malformed proofValue"));
    };
    let signature = b58decode_exact(&text[1..], ED25519_SIGNATURE_SIZE)?;
    if let Some(problem) = ed25519_signature_problem(&signature) {
        return Err(weak(problem));
    }
    Ok(signature)
}

/// A post-quantum proofValue: base64url without padding ("u"), exactly the
/// length the signature encodes to, canonical trailing bits.
fn decode_pq_proof_value(
    proof_value: Option<&Value>,
    size: usize,
    short: &str,
    long: &str,
) -> Result<Vec<u8>> {
    let text = match proof_value {
        Some(Value::String(t)) if !t.is_empty() => t,
        _ => return Err(value_error(format!("{short} proof missing proofValue"))),
    };
    let Some(body) = text.strip_prefix('u') else {
        return Err(value_error(format!(
            "an {long} proofValue is multibase base64url (u)"
        )));
    };
    if body.len() != b64u_len(size) || !is_b64u_body(body) {
        return Err(value_error(format!(
            "{long} proofValue is not a {size}-byte base64url value"
        )));
    }
    match URL_SAFE_NO_PAD.decode(body) {
        Ok(sig) if sig.len() == size => Ok(sig),
        _ => Err(value_error(format!(
            "{long} proofValue is not canonical base64url"
        ))),
    }
}

pub fn decode_mldsa_proof_value(level: MlDsaLevel, proof_value: Option<&Value>) -> Result<Vec<u8>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); proof_value);
    decode_pq_proof_value(proof_value, level.signature_len(), "ML-DSA", level.name())
}

pub fn decode_slhdsa128_proof_value(proof_value: Option<&Value>) -> Result<Vec<u8>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); proof_value);
    decode_pq_proof_value(proof_value, SLHDSA128_SIGNATURE_SIZE, "SLH-DSA", "SLH-DSA")
}

// ---------------------------------------------------------------------------
// The signing input
// ---------------------------------------------------------------------------

fn object<'a>(v: &'a Value, what: &str) -> Result<&'a Map<String, Value>> {
    v.as_object()
        .ok_or_else(|| value_error(format!("{what} must be a JSON object")))
}

/// The document with no `proof` member.
pub fn unsecured_document(document: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); document);
    let mut doc = object(document, "credential")?.clone();
    doc.remove("proof");
    Ok(Value::Object(doc))
}

/// A proof carrying an `@context` that the document's `@context` does not
/// start with (every value, in the same order) is refused.
fn check_proof_context(document: &Value, proof: &Map<String, Value>) -> Result<()> {
    if data_integrity::proof_context_matches(document, proof) {
        Ok(())
    } else {
        Err(value_error(PROOF_CONTEXT_REFUSED))
    }
}

/// The refusal for a proof `@context` the document's does not start with.
pub const PROOF_CONTEXT_REFUSED: &str = "the proof's @context is not the document's @context";

/// The 64-byte Data Integrity signing input of `document` under the unsigned
/// `proof` (its proofValue, if any, left out).
pub fn hash_data(document: &Value, proof: &Map<String, Value>) -> Result<[u8; 64]> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); document, proof);
    let base = unsecured_document(document)?;
    check_proof_context(&base, proof)?;
    data_integrity::hash_data(&base, proof)
}

/// The pre-alignment signing input (one SHA-256 over the document with the
/// unsigned proof attached).
pub fn legacy_digest(document: &Value, proof: &Map<String, Value>) -> Result<[u8; 32]> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); document, proof);
    object(document, "credential")?;
    let mut unsigned = proof.clone();
    unsigned.remove("proofValue");
    data_integrity::legacy_proof_digest(document, &unsigned)
}

fn unsigned_proof(
    cryptosuite: &str,
    created: &str,
    verification_method: &str,
    proof_purpose: &str,
) -> Map<String, Value> {
    let mut proof = Map::new();
    proof.insert("type".into(), PROOF_TYPE.into());
    proof.insert("cryptosuite".into(), cryptosuite.into());
    proof.insert("created".into(), created.into());
    proof.insert("verificationMethod".into(), verification_method.into());
    proof.insert("proofPurpose".into(), proof_purpose.into());
    proof
}

/// Attach a signature to an unsigned proof of its cryptosuite: base58btc
/// for Ed25519, base64url for ML-DSA (each level) and SLH-DSA-SHA2-128s.
pub fn attach(proof: &Map<String, Value>, signature: &[u8]) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); proof);
    let suite = proof
        .get("cryptosuite")
        .and_then(Value::as_str)
        .unwrap_or("");
    let value = match suite {
        EDDSA => {
            if signature.len() != ED25519_SIGNATURE_SIZE {
                return Err(value_error(
                    "the signing backend returned no valid Ed25519 signature",
                ));
            }
            format!("z{}", bs58::encode(signature).into_string())
        }
        MLDSA44 | MLDSA65 | MLDSA87 | SLHDSA128
            if suite == SLHDSA128 || mldsa_level_of_suite(suite).is_some() =>
        {
            let (size, name) = match mldsa_level_of_suite(suite) {
                Some(level) => (level.signature_len(), level.name()),
                None => (SLHDSA128_SIGNATURE_SIZE, "SLH-DSA"),
            };
            if signature.len() != size {
                return Err(value_error(format!(
                    "unexpected {name} sig size {}, want {size}",
                    signature.len()
                )));
            }
            format!("u{}", URL_SAFE_NO_PAD.encode(signature))
        }
        other => return Err(no_proof_of(other)),
    };
    let mut out = proof.clone();
    out.insert("proofValue".into(), Value::String(value));
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// Verification (the reference's primitives)
// ---------------------------------------------------------------------------

/// Verify the single eddsa-jcs-2022 proof of `document` with `public_key`.
/// Ok(false) is a signature that does not verify; Err is a malformed proof
/// or a key or signature the strict rules refuse. The pre-alignment signing
/// input is accepted too. The answer is about the signature and the key: the
/// proof may name someone other than the document's issuer (an endorsement).
pub fn verify_eddsa(document: &Value, public_key: &[u8]) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); document);
    let proof = document
        .get("proof")
        .and_then(Value::as_object)
        .ok_or_else(|| value_error("Credential has no proof object"))?;
    if proof.get("type").and_then(Value::as_str) != Some(PROOF_TYPE) {
        return Err(value_error(format!(
            "Unexpected proof type: {}",
            py_str(proof.get("type"))
        )));
    }
    if proof.get("cryptosuite").and_then(Value::as_str) != Some(EDDSA) {
        return Err(value_error(format!(
            "Unexpected cryptosuite: {}",
            py_str(proof.get("cryptosuite"))
        )));
    }
    let signature = decode_eddsa_proof_value(proof.get("proofValue"))?;
    check_public_key(public_key)?;
    let mut unsigned = proof.clone();
    unsigned.remove("proofValue");
    let base = unsecured_document(document)?;
    check_proof_context(&base, &unsigned)?;
    if crate::keys::verify(public_key, &hash_data(document, &unsigned)?, &signature)? {
        return Ok(true);
    }
    crate::keys::verify(public_key, &legacy_digest(document, &unsigned)?, &signature)
}

/// The suites of a document's proof as a verifier counts them: one
/// eddsa-jcs-2022 proof object is that suite; a proof set (exactly one
/// eddsa-jcs-2022 proof, at least one post-quantum proof, at most one
/// ML-DSA proof of any level and at most one SLH-DSA proof) is its members'
/// suites in [`PROOF_SET_SUITES`] order; else none.
pub fn proof_suites(document: &Value) -> Vec<&'static str> {
    crate::nesting::deep_guard!(Vec::new(); document);
    match document.get("proof") {
        Some(Value::Object(p)) => {
            if p.get("cryptosuite").and_then(Value::as_str) == Some(EDDSA) {
                vec![EDDSA]
            } else {
                Vec::new()
            }
        }
        Some(Value::Array(items)) => {
            let mut found: Vec<&'static str> = Vec::new();
            for member in items {
                let suite = member.get("cryptosuite").and_then(Value::as_str);
                let Some(known) = suite
                    .filter(|s| crate::hybrid::Suite::of(s).is_some())
                    .and_then(|s| PROOF_SET_SUITES.iter().find(|k| **k == s))
                else {
                    return Vec::new();
                };
                // At most one proof of a suite, and one ML-DSA proof in all.
                let mldsa = |s: &&str| mldsa_level_of_suite(s).is_some();
                if found.contains(known) || (mldsa(known) && found.iter().any(mldsa)) {
                    return Vec::new();
                }
                found.push(known);
            }
            if !found.contains(&EDDSA) || found.len() < 2 {
                return Vec::new();
            }
            PROOF_SET_SUITES
                .iter()
                .copied()
                .filter(|s| found.contains(s))
                .collect()
        }
        _ => Vec::new(),
    }
}

/// Which members of a proof set verified.
#[derive(Default)]
struct Seen {
    eddsa: bool,
    mldsa: bool,
    slhdsa128: bool,
}

/// Check one post-quantum member: `level` is the ML-DSA level of an ML-DSA
/// member (its key must be of that level), None for SLH-DSA.
fn verify_pq(
    base: &Value,
    proof: &Map<String, Value>,
    public_key: &[u8],
    level: Option<MlDsaLevel>,
) -> Result<bool> {
    if proof.get("type").and_then(Value::as_str) != Some(PROOF_TYPE) {
        return Err(value_error(format!(
            "Unexpected proof type: {}",
            py_str(proof.get("type"))
        )));
    }
    let (size, name) = match level {
        Some(level) => (level.public_len(), level.name()),
        None => (SLHDSA128_PUBLIC_KEY_SIZE, SLHDSA128_ALG),
    };
    if public_key.len() != size {
        // A key of another ML-DSA level checks nothing: the proof fails.
        if level.is_some() && MlDsaLevel::of_public_len(public_key.len()).is_some() {
            return Ok(false);
        }
        return Err(value_error(format!(
            "{name} public key must be {size} bytes"
        )));
    }
    let signature = match level {
        Some(level) => decode_mldsa_proof_value(level, proof.get("proofValue"))?,
        None => decode_slhdsa128_proof_value(proof.get("proofValue"))?,
    };
    let mut unsigned = proof.clone();
    unsigned.remove("proofValue");
    check_proof_context(base, &unsigned)?;
    let suite = proof
        .get("cryptosuite")
        .and_then(Value::as_str)
        .and_then(crate::hybrid::Suite::of)
        .ok_or_else(|| no_proof_of(""))?;
    let signing_input = data_integrity::hash_data_with(base, &unsigned, suite.hash())?;
    let Some(level) = level else {
        return Ok(crate::slh::verify(public_key, &signing_input, &signature).unwrap_or(false));
    };
    Ok(crate::pq::verify(level, public_key, &signing_input, &signature).unwrap_or(false))
}

fn verify_members(
    document: &Value,
    ed25519: &[u8],
    mldsa: Option<&[u8]>,
    slhdsa128: Option<&[u8]>,
) -> Result<Option<Seen>> {
    let Some(proofs) = document.get("proof").and_then(Value::as_array) else {
        return Err(value_error("A dual proof requires a proof array"));
    };
    if proof_suites(document).len() < 2 {
        return Ok(None);
    }
    // Every proof is for "assertionMethod" and names a key of the issuer.
    if !crate::credentials::proofs_bound_to_issuer(document, proofs) {
        return Ok(None);
    }
    let base = unsecured_document(document)?;
    let mut seen = Seen::default();
    for proof in proofs {
        let Some(member) = proof.as_object() else {
            continue;
        };
        match member.get("cryptosuite").and_then(Value::as_str) {
            Some(EDDSA) => {
                let mut candidate = base.as_object().cloned().unwrap_or_default();
                candidate.insert("proof".into(), proof.clone());
                if !verify_eddsa(&Value::Object(candidate), ed25519)? {
                    return Ok(None);
                }
                seen.eddsa = true;
            }
            Some(suite) if mldsa_level_of_suite(suite).is_some() => {
                let Some(key) = mldsa else {
                    return Ok(None);
                };
                if !verify_pq(&base, member, key, mldsa_level_of_suite(suite))? {
                    return Ok(None);
                }
                seen.mldsa = true;
            }
            Some(SLHDSA128) => {
                let Some(key) = slhdsa128 else {
                    return Ok(None);
                };
                if !verify_pq(&base, member, key, None)? {
                    return Ok(None);
                }
                seen.slhdsa128 = true;
            }
            _ => {}
        }
    }
    Ok(Some(seen))
}

/// Verify a proof set with the issuer's keys: the Ed25519 proof and every
/// post-quantum proof must verify, and a post-quantum proof whose key is not
/// given fails the set. So does a proof that is not the issuer's: each one is
/// for "assertionMethod" and names a key of the document's `issuer`.
pub fn verify_proof_set(
    document: &Value,
    ed25519: &[u8],
    mldsa: Option<&[u8]>,
    slhdsa128: Option<&[u8]>,
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); document);
    Ok(verify_members(document, ed25519, mldsa, slhdsa128)?
        .is_some_and(|s| s.eddsa && (s.mldsa || s.slhdsa128)))
}

/// Verify a proof set of exactly the Ed25519 and the ML-DSA proof
/// ([`verify_proof_set`]).
pub fn verify_dual(document: &Value, ed25519: &[u8], mldsa: &[u8]) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); document);
    Ok(verify_members(document, ed25519, Some(mldsa), None)?.is_some_and(|s| s.eddsa && s.mldsa))
}

// ---------------------------------------------------------------------------
// Multikey (vouch.crypto.multikey)
// ---------------------------------------------------------------------------

fn prefix_hex(prefix: &[u8]) -> String {
    prefix.iter().map(|b| format!("{b:02x}")).collect()
}

/// A public-key Multikey's algorithm and raw key, with the reference's
/// refusals: only a public-key codec, the algorithm's exact length, a strict
/// Ed25519 key in base58btc ("z"), and a post-quantum key (ML-DSA at each
/// level, SLH-DSA) in base64url ("u"), as the W3C draft writes them.
pub fn multikey_decode(multikey: &str) -> Result<(&'static str, Vec<u8>)> {
    if let Some(body) = multikey.strip_prefix('u') {
        let refused = || value_error("a base64url Multikey must be a post-quantum public key");
        if body.len() > b64u_len(2 + crate::pq::MLDSA87_PUBLIC_LEN) || !is_b64u_body(body) {
            return Err(refused());
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| value_error("Multikey is not canonical base64url"))?;
        if decoded.len() < 2 {
            return Err(value_error("Multikey too short"));
        }
        let prefix = [decoded[0], decoded[1]];
        let private = [
            multikey::ED25519_PRIV_PREFIX,
            multikey::MLDSA44_PRIV_PREFIX,
            multikey::MLDSA65_PRIV_PREFIX,
            multikey::MLDSA87_PRIV_PREFIX,
            multikey::SLHDSA128_PRIV_PREFIX,
        ];
        if private.contains(&prefix) {
            return Err(value_error(format!(
                "multicodec {} is a private key, not a public key",
                prefix_hex(&prefix)
            )));
        }
        let (alg, want) = if prefix == multikey::SLHDSA128_PUB_PREFIX {
            (SLHDSA128_ALG, SLHDSA128_PUBLIC_KEY_SIZE)
        } else if let Some(level) = MlDsaLevel::ALL
            .into_iter()
            .find(|l| prefix == multikey::mldsa_pub_prefix(*l))
        {
            (level.name(), level.public_len())
        } else {
            return Err(refused());
        };
        let raw = decoded[2..].to_vec();
        if raw.len() != want {
            return Err(value_error(format!(
                "{alg} public key must be {want} bytes, got {}",
                raw.len()
            )));
        }
        return Ok((alg, raw));
    }
    let Some(body) = multikey.strip_prefix('z') else {
        return Err(value_error(
            "Multikey must use base58btc encoding (z-prefix) for Ed25519, or base64url (u-prefix) for a post-quantum key",
        ));
    };
    let decoded = b58decode(body)?;
    if decoded.len() < 2 {
        return Err(value_error("Multikey too short"));
    }
    let prefix = [decoded[0], decoded[1]];
    let post_quantum = [
        multikey::MLDSA44_PUB_PREFIX,
        multikey::MLDSA65_PUB_PREFIX,
        multikey::MLDSA87_PUB_PREFIX,
        multikey::SLHDSA128_PUB_PREFIX,
    ];
    if post_quantum.contains(&prefix) {
        return Err(value_error(multikey::REASON_PQ_KEY_NOT_BASE64URL));
    }
    let public = match prefix {
        p if p == multikey::ED25519_PUB_PREFIX => true,
        p if p == multikey::ED25519_PRIV_PREFIX
            || p == multikey::MLDSA44_PRIV_PREFIX
            || p == multikey::MLDSA65_PRIV_PREFIX
            || p == multikey::MLDSA87_PRIV_PREFIX
            || p == multikey::SLHDSA128_PRIV_PREFIX =>
        {
            false
        }
        _ => {
            return Err(value_error(format!(
                "Unknown multicodec prefix: {}",
                prefix_hex(&prefix)
            )))
        }
    };
    if !public {
        return Err(value_error(format!(
            "multicodec {} is a private key, not a public key",
            prefix_hex(&prefix)
        )));
    }
    let raw = decoded[2..].to_vec();
    if raw.len() != 32 {
        return Err(value_error(format!(
            "Ed25519 public key must be 32 bytes, got {}",
            raw.len()
        )));
    }
    check_public_key(&raw)?;
    Ok(("Ed25519", raw))
}

/// A raw public key as a Multikey (no strict checks, as the reference).
pub fn multikey_encode(algorithm: &str, raw: &[u8]) -> Result<String> {
    let level = MlDsaLevel::of_name(algorithm);
    let (want, prefix) = match algorithm {
        "Ed25519" => (32, multikey::ED25519_PUB_PREFIX),
        _ if level.is_some() => {
            let level = level.unwrap_or(MlDsaLevel::L44);
            (level.public_len(), multikey::mldsa_pub_prefix(level))
        }
        SLHDSA128_ALG => (SLHDSA128_PUBLIC_KEY_SIZE, multikey::SLHDSA128_PUB_PREFIX),
        other => {
            return Err(value_error(format!(
                "no Multikey for algorithm {}",
                crate::grant_chain::py_repr_str(other)
            )))
        }
    };
    if raw.len() != want {
        return Err(value_error(format!(
            "{algorithm} public key must be {want} bytes, got {}",
            raw.len()
        )));
    }
    let mut bytes = prefix.to_vec();
    bytes.extend_from_slice(raw);
    Ok(if algorithm == "Ed25519" {
        format!("z{}", bs58::encode(bytes).into_string())
    } else {
        format!("u{}", URL_SAFE_NO_PAD.encode(bytes))
    })
}

/// The (ML-DSA, SLH-DSA) verificationMethods that pair with an Ed25519
/// one: the `#key-2` and `#key-3` slots of the same DID.
pub fn paired_methods(verification_method: &str) -> (String, String) {
    let base = if let Some(b) = verification_method.strip_suffix("#key-1") {
        b
    } else if let Some(i) = verification_method.find('#') {
        &verification_method[..i]
    } else {
        verification_method
    };
    (format!("{base}#key-2"), format!("{base}#key-3"))
}

// ---------------------------------------------------------------------------
// Secret keys as secretKeyMultibase (vouch.keys.keyfile)
// ---------------------------------------------------------------------------

const ED25519_SECRET_SIZE: usize = 32;
const SLHDSA128_SECRET_SIZE: usize = crate::slh::SLHDSA128_SECRET_LEN;

/// A secret key as a `secretKeyMultibase` value: the private-key multicodec
/// and the key, base58btc ("z") for Ed25519 (the 32-byte seed), base64url
/// ("u") for ML-DSA (the packed key of its level) and SLH-DSA-SHA2-128s, as
/// the W3C draft writes them.
pub fn secret_multikey_encode(algorithm: &str, raw: &[u8]) -> Result<zeroize::Zeroizing<String>> {
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(raw.len() + 2));
    let base58 = match (algorithm, raw.len()) {
        ("Ed25519", ED25519_SECRET_SIZE) => {
            bytes.extend_from_slice(&multikey::ED25519_PRIV_PREFIX);
            true
        }
        (name, size) if MlDsaLevel::of_name(name).is_some_and(|l| l.secret_len() == size) => {
            let prefix = match MlDsaLevel::of_name(name) {
                Some(MlDsaLevel::L65) => multikey::MLDSA65_PRIV_PREFIX,
                Some(MlDsaLevel::L87) => multikey::MLDSA87_PRIV_PREFIX,
                _ => multikey::MLDSA44_PRIV_PREFIX,
            };
            bytes.extend_from_slice(&prefix);
            false
        }
        (SLHDSA128_ALG, SLHDSA128_SECRET_SIZE) => {
            bytes.extend_from_slice(&multikey::SLHDSA128_PRIV_PREFIX);
            false
        }
        _ => {
            return Err(value_error(format!(
                "cannot encode a {}-byte {algorithm} secret key",
                raw.len()
            )))
        }
    };
    bytes.extend_from_slice(raw);
    // The text is written straight into one buffer sized up front, so no
    // temporary string or regrown buffer is left holding the key; the buffer
    // is wiped when the answer is dropped.
    let encode_error = |e: &dyn core::fmt::Display| value_error(format!("encode: {e}"));
    let mut text = zeroize::Zeroizing::new(Vec::new());
    if base58 {
        // At most 1.5 characters per byte (bs58's own bound).
        text.resize(1 + bytes.len() + bytes.len().div_ceil(2), 0);
        text[0] = b'z';
        let n = bs58::encode(&bytes[..])
            .onto(&mut text[1..])
            .map_err(|e| encode_error(&e))?;
        text.truncate(1 + n);
    } else {
        let size = base64::encoded_len(bytes.len(), false)
            .ok_or_else(|| value_error("encode: the key is too long"))?;
        text.resize(1 + size, 0);
        text[0] = b'u';
        let n = URL_SAFE_NO_PAD
            .encode_slice(&bytes[..], &mut text[1..])
            .map_err(|e| encode_error(&e))?;
        text.truncate(1 + n);
    }
    match String::from_utf8(core::mem::take(&mut *text)) {
        Ok(text) => Ok(zeroize::Zeroizing::new(text)),
        Err(e) => {
            // Never reached: both alphabets are ASCII.
            zeroize::Zeroize::zeroize(&mut e.into_bytes());
            Err(value_error("encode: the text is not ASCII"))
        }
    }
}

/// Read a `secretKeyMultibase` value: its algorithm and raw secret key, with
/// the reference's refusals (a public key, an unknown codec, a wrong size).
pub fn secret_multikey_decode(
    value: Option<&Value>,
) -> Result<(&'static str, zeroize::Zeroizing<Vec<u8>>)> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); value);
    use base64::engine::{
        general_purpose::GeneralPurpose, DecodePaddingMode, GeneralPurposeConfig,
    };
    let text = match value {
        Some(Value::String(t)) => t.as_str(),
        _ => "",
    };
    if let Some(body) = text.strip_prefix('u') {
        if body.len() < 3 || !is_b64u_body(body) || body.is_empty() {
            return Err(value_error("secretKeyMultibase is not base64url"));
        }
        if body.len() > b64u_len(2 + crate::pq::MLDSA87_SECRET_LEN) {
            return Err(value_error("secretKeyMultibase is too long"));
        }
        if body.len() % 4 == 1 {
            return Err(value_error("secretKeyMultibase is not base64url"));
        }
        // Read as the reference does (unused trailing bits allowed), then
        // require the one canonical spelling.
        let lax = GeneralPurpose::new(
            &base64::alphabet::URL_SAFE,
            GeneralPurposeConfig::new()
                .with_decode_allow_trailing_bits(true)
                .with_decode_padding_mode(DecodePaddingMode::RequireNone),
        );
        let raw = zeroize::Zeroizing::new(
            lax.decode(body)
                .map_err(|_| value_error("secretKeyMultibase is not base64url"))?,
        );
        // The spelling read back is the secret key too, so it is wiped.
        if *zeroize::Zeroizing::new(URL_SAFE_NO_PAD.encode(&raw[..])) != body {
            return Err(value_error("secretKeyMultibase is not canonical base64url"));
        }
        let public = [
            multikey::SLHDSA128_PUB_PREFIX,
            multikey::MLDSA44_PUB_PREFIX,
            multikey::MLDSA65_PUB_PREFIX,
            multikey::MLDSA87_PUB_PREFIX,
        ];
        if raw.len() >= 2 && public.contains(&[raw[0], raw[1]]) {
            return Err(value_error(
                "secretKeyMultibase carries a public key, not a secret key",
            ));
        }
        let kinds = [
            (
                multikey::SLHDSA128_PRIV_PREFIX,
                SLHDSA128_ALG,
                SLHDSA128_SECRET_SIZE,
            ),
            (
                multikey::MLDSA44_PRIV_PREFIX,
                "ML-DSA-44",
                crate::pq::MLDSA44_SECRET_LEN,
            ),
            (
                multikey::MLDSA65_PRIV_PREFIX,
                "ML-DSA-65",
                crate::pq::MLDSA65_SECRET_LEN,
            ),
            (
                multikey::MLDSA87_PRIV_PREFIX,
                "ML-DSA-87",
                crate::pq::MLDSA87_SECRET_LEN,
            ),
        ];
        let Some((_, algorithm, size)) = kinds
            .into_iter()
            .find(|(prefix, _, _)| raw.len() >= 2 && raw[..2] == *prefix)
        else {
            return Err(value_error(
                "secretKeyMultibase carries an unknown key type",
            ));
        };
        let secret = zeroize::Zeroizing::new(raw[2..].to_vec());
        if secret.len() != size {
            return Err(value_error(format!(
                "an {algorithm} secret key is {size} bytes, this one is {}",
                secret.len()
            )));
        }
        return Ok((algorithm, secret));
    }
    let Some(body) = text.strip_prefix('z') else {
        return Err(value_error(
            "secretKeyMultibase must use base58btc encoding (z-prefix) for an Ed25519 key, or base64url (u-prefix) for a post-quantum key",
        ));
    };
    if text.chars().count() > multikey::MAX_BASE58_LEN {
        return Err(value_error("secretKeyMultibase is too long"));
    }
    let raw = zeroize::Zeroizing::new(
        b58decode(body).map_err(|_| value_error("secretKeyMultibase is not base58btc"))?,
    );
    for (prefix, algorithm, size) in [(
        multikey::ED25519_PRIV_PREFIX,
        "Ed25519",
        ED25519_SECRET_SIZE,
    )] {
        if raw.starts_with(&prefix) {
            let secret = zeroize::Zeroizing::new(raw[2..].to_vec());
            if secret.len() != size {
                return Err(value_error(format!(
                    "an {algorithm} secret key is {size} bytes, this one is {}",
                    secret.len()
                )));
            }
            return Ok((algorithm, secret));
        }
    }
    if raw.starts_with(&multikey::ED25519_PUB_PREFIX) {
        return Err(value_error(
            "secretKeyMultibase carries a public key, not a secret key",
        ));
    }
    if [
        multikey::SLHDSA128_PRIV_PREFIX,
        multikey::MLDSA44_PRIV_PREFIX,
        multikey::MLDSA65_PRIV_PREFIX,
        multikey::MLDSA87_PRIV_PREFIX,
    ]
    .iter()
    .any(|p| raw.starts_with(p))
    {
        return Err(value_error(multikey::REASON_PQ_KEY_NOT_BASE64URL));
    }
    Err(value_error(
        "secretKeyMultibase carries an unknown key type",
    ))
}

// ---------------------------------------------------------------------------
// JSON entry
// ---------------------------------------------------------------------------

fn bytes_field(request: &Value, name: &str) -> Result<Vec<u8>> {
    let text = request
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| value_error(format!("{name} is required (standard base64)")))?;
    STANDARD
        .decode(text)
        .map_err(|_| value_error(format!("{name} must be standard base64")))
}

fn optional_bytes(request: &Value, name: &str) -> Result<Option<Vec<u8>>> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => bytes_field(request, name).map(Some),
    }
}

fn text_field<'a>(request: &'a Value, name: &str) -> Result<&'a str> {
    request
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| value_error(format!("{name} must be text")))
}

fn proof_field(request: &Value) -> Result<&Map<String, Value>> {
    request
        .get("proof")
        .and_then(Value::as_object)
        .ok_or_else(|| value_error("proof must be a JSON object"))
}

/// The proof rules, `{"op": ...}` in (bytes in standard base64):
///
/// * `hashData` `{document, proof}` -> `{hashData}`: the signing input.
/// * `legacyDigest` `{document, proof}` -> `{digest}`.
/// * `contentDigest` `{document}` -> `{digest}`: SHA-256 of the JCS form of
///   the document without its proof.
/// * `prepare` `{document, verificationMethod, created, proofPurpose?,
///   cryptosuite?}` -> `{proof, signingInput}`: the unsigned proof
///   (eddsa-jcs-2022 unless named) and what to sign.
/// * `attach` `{proof, signature}` -> `{proof}`.
/// * `verify` `{document, publicKey}` -> `{valid}`: the eddsa-jcs-2022 proof.
/// * `verifySet` `{document, ed25519Key, mldsaKey?, slhdsa128Key?,
///   dual?}` -> `{valid}`: a proof set (`dual`: exactly Ed25519 and
///   ML-DSA-44).
/// * `proofSuites` `{document}` -> `{suites}`.
/// * `decodeProofValue` `{cryptosuite, proofValue}` -> `{signature}`.
/// * `multikeyDecode` `{multikey}` -> `{algorithm, publicKey}`.
/// * `multikeyEncode` `{algorithm, publicKey}` -> `{multikey}`.
/// * `ed25519KeyProblem` `{publicKey}` / `ed25519SignatureProblem`
///   `{signature}` -> `{problem}` (null when the strict rules accept it).
/// * `ed25519Verify` `{publicKey, message, signature}` -> `{valid}`: strict;
///   a refused key or signature is not valid.
/// * `mldsaKeysMatch` `{publicKey, secretKey}` -> `{match}`.
/// * `mldsaPublicFromSecret` `{secretKey}` -> `{publicKey}` (null when the
///   bytes are no secret key).
/// * `pairedMethods` `{verificationMethod}` -> `{mldsa, slhdsa128}`.
/// * `signerMethod` `{did}` -> `{verificationMethod}`: the Ed25519 method a
///   signer names (`did:key:<mb>#<mb>` for a did:key, `<did>#key-1` else).
/// * `proofNamesIssuer` `{proof, issuer}` -> `{names}`: whether the proof's
///   verificationMethod names a key of the issuer
///   ([`crate::verification_method::proof_method_names`]).
/// * `proofBoundToIssuer` `{proof, issuer}` -> `{bound}`: the same, and the
///   issuer is a DID and the proof is for assertionMethod
///   ([`crate::credentials::proof_bound_to_issuer`]), the rule every member of
///   a credential's proof set follows.
/// * `secretMultikeyEncode` `{algorithm, secretKey}` ->
///   `{secretKeyMultibase}`; `secretMultikeyDecode` `{secretKeyMultibase}` ->
///   `{algorithm, secretKey}` (the key file's secret-key form; the request
///   text is wiped, the answer holds the secret for the host to wipe).
/// * `base58Encode` `{bytes}` -> `{text}`; `base58Decode` `{text, size?}` ->
///   `{bytes}` (the reference's refusals, longer than 8192 characters
///   refused).
/// * `keyFrom` `{key, algorithm?}` -> `{publicKey}` (null when the value is
///   not a usable key of the algorithm, Ed25519 unless named).
/// * `documentKey` `{document, did, verificationMethod, algorithm}` ->
///   `{publicKey}`: the assertion key a DID document gives the DID.
/// * `methodKey` `{method, algorithm}` -> `{publicKey}`: one verification
///   method's key, its type and material checked strictly (no document
///   rules: for display and tooling).
/// * `documentPublishes` `{document, did}` -> `{mldsa, slhdsa128}`.
/// * `recordProblem` `{document, party, publicKey, mldsaPublicKey?,
///   requirePostQuantum?}` -> `{problem}`: why a record is not one that
///   `party` signed, or null when it is. `mldsaPublicKey` is a "u" Multikey,
///   and `requirePostQuantum` a [`SecondProof`].
/// * `signatureProblem`: the same request and answer, for a caller that asks
///   on its own whether the Ed25519 proof names a key of `party`.
pub fn rules_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let op = request
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| value_error("op is required"))?;
    let document = || request.get("document").unwrap_or(&Value::Null);
    match op {
        "hashData" => {
            let mut proof = proof_field(request)?.clone();
            proof.remove("proofValue");
            let hash = proof
                .get("cryptosuite")
                .and_then(Value::as_str)
                .and_then(crate::hybrid::Suite::of)
                .map_or(data_integrity::DiHash::Sha256, |s| s.hash());
            let base = unsecured_document(document())?;
            check_proof_context(&base, &proof)?;
            let input = data_integrity::hash_data_with(&base, &proof, hash)?;
            Ok(json!({"hashData": STANDARD.encode(input)}))
        }
        "legacyDigest" => Ok(json!({
            "digest": STANDARD.encode(legacy_digest(document(), proof_field(request)?)?)
        })),
        "contentDigest" => {
            let base = unsecured_document(document())?;
            let digest = Sha256::digest(crate::jcs::canonicalize(&base));
            Ok(json!({"digest": STANDARD.encode(digest)}))
        }
        "prepare" => {
            let suite = match request.get("cryptosuite") {
                None | Some(Value::Null) => EDDSA,
                Some(Value::String(s))
                    if PROOF_SET_SUITES.contains(&s.as_str())
                        && crate::hybrid::Suite::of(s).is_some() =>
                {
                    PROOF_SET_SUITES.iter().find(|k| **k == s).copied().unwrap()
                }
                Some(Value::String(s)) => return Err(no_proof_of(s)),
                Some(other) => {
                    return Err(value_error(format!(
                        "no proof of cryptosuite {}",
                        crate::grant_chain::py_repr(Some(other))
                    )))
                }
            };
            let purpose = match request.get("proofPurpose") {
                None | Some(Value::Null) => "assertionMethod",
                Some(_) => text_field(request, "proofPurpose")?,
            };
            let mut proof = unsigned_proof(
                suite,
                text_field(request, "created")?,
                text_field(request, "verificationMethod")?,
                purpose,
            );
            let base = unsecured_document(document())?;
            data_integrity::add_document_context(&base, &mut proof);
            check_proof_context(&base, &proof)?;
            let hash = crate::hybrid::Suite::of(suite)
                .map_or(data_integrity::DiHash::Sha256, |s| s.hash());
            let signing_input = data_integrity::hash_data_with(&base, &proof, hash)?;
            Ok(json!({"proof": proof, "signingInput": STANDARD.encode(signing_input)}))
        }
        "attach" => Ok(json!({
            "proof": attach(proof_field(request)?, &bytes_field(request, "signature")?)?
        })),
        "verify" => Ok(json!({
            "valid": verify_eddsa(document(), &bytes_field(request, "publicKey")?)?
        })),
        "verifySet" => {
            let ed = bytes_field(request, "ed25519Key")?;
            let ml = optional_bytes(request, "mldsaKey")?;
            let valid = if request.get("dual").and_then(Value::as_bool) == Some(true) {
                let ml = ml.ok_or_else(|| value_error("mldsaKey is required"))?;
                verify_dual(document(), &ed, &ml)?
            } else {
                verify_proof_set(
                    document(),
                    &ed,
                    ml.as_deref(),
                    optional_bytes(request, "slhdsa128Key")?.as_deref(),
                )?
            };
            Ok(json!({ "valid": valid }))
        }
        "proofSuites" => Ok(json!({"suites": proof_suites(document())})),
        "decodeProofValue" => {
            let value = request.get("proofValue");
            let signature = match text_field(request, "cryptosuite")? {
                EDDSA => decode_eddsa_proof_value(value)?,
                SLHDSA128 => decode_slhdsa128_proof_value(value)?,
                other => match mldsa_level_of_suite(other) {
                    Some(level) => decode_mldsa_proof_value(level, value)?,
                    None => return Err(no_proof_of(other)),
                },
            };
            Ok(json!({"signature": STANDARD.encode(signature)}))
        }
        "multikeyDecode" => {
            let (algorithm, raw) = match request.get("multikey") {
                Some(Value::String(m)) => multikey_decode(m)?,
                _ => {
                    return Err(value_error(
                        "Multikey must use base58btc encoding (z-prefix) for Ed25519, or base64url (u-prefix) for a post-quantum key",
                    ))
                }
            };
            Ok(json!({"algorithm": algorithm, "publicKey": STANDARD.encode(raw)}))
        }
        "multikeyEncode" => Ok(json!({
            "multikey": multikey_encode(
                text_field(request, "algorithm")?,
                &bytes_field(request, "publicKey")?,
            )?
        })),
        "ed25519KeyProblem" => Ok(json!({
            "problem": ed25519_public_key_problem(&bytes_field(request, "publicKey")?)
        })),
        "ed25519SignatureProblem" => Ok(json!({
            "problem": ed25519_signature_problem(&bytes_field(request, "signature")?)
        })),
        "ed25519Verify" => {
            let key = bytes_field(request, "publicKey")?;
            let signature = bytes_field(request, "signature")?;
            let message = bytes_field(request, "message")?;
            let valid = ed25519_public_key_problem(&key).is_none()
                && ed25519_signature_problem(&signature).is_none()
                && crate::keys::verify(&key, &message, &signature).unwrap_or(false);
            Ok(json!({ "valid": valid }))
        }
        "mldsaKeysMatch" => {
            let secret = zeroize::Zeroizing::new(bytes_field(request, "secretKey")?);
            Ok(json!({"match": crate::mldsa_check::mldsa_keys_match(
                &bytes_field(request, "publicKey")?,
                &secret,
            )}))
        }
        "mldsaPublicFromSecret" => {
            let secret = zeroize::Zeroizing::new(bytes_field(request, "secretKey")?);
            Ok(
                json!({"publicKey": crate::mldsa_check::mldsa_public_from_secret(&secret)
                .map(|p| STANDARD.encode(p))}),
            )
        }
        "keyFrom" => {
            // A key as a caller writes one (Multikey text, or a JWK object or
            // its JSON text for Ed25519), read the reference's way: None when
            // it is not a usable key of the algorithm.
            let key = request.get("key").unwrap_or(&Value::Null);
            let raw = match request.get("algorithm").and_then(Value::as_str) {
                None | Some("Ed25519") => match crate::decision::key_entry_from_json(key) {
                    crate::decision::KeyEntry::Ed25519(k) => Some(k),
                    _ => None,
                },
                Some("ML-DSA") => crate::decision::mldsa_key_from_json(key),
                Some(SLHDSA128_ALG) => crate::decision::slhdsa128_key_from_json(key),
                Some(other) => {
                    return Err(value_error(format!(
                        "no key of algorithm {}",
                        crate::grant_chain::py_repr_str(other)
                    )))
                }
            };
            Ok(json!({"publicKey": raw.map(|k| STANDARD.encode(k))}))
        }
        "documentKey" => {
            // The key a DID document lets `did` use for assertions under
            // `verificationMethod` (refused with the reference's text).
            // An algorithm that is not text matches no key; it is quoted as the
            // reference quotes it, after the document's own checks.
            let algorithm = py_str(request.get("algorithm"));
            // A DID that is not text is never the document's id, and a
            // method that is not text is never a key of the DID: the
            // reference's first two rules, in its order.
            let Some(did) = request.get("did").and_then(Value::as_str) else {
                return Err(CoreError::InvalidDid(
                    "the DID document's id is not the DID".into(),
                ));
            };
            let method = request
                .get("verificationMethod")
                .and_then(Value::as_str)
                .unwrap_or("");
            let raw = crate::did_document::assertion_key(document(), did, method, &algorithm)?;
            Ok(json!({"publicKey": STANDARD.encode(raw)}))
        }
        "methodKey" => {
            let method = request
                .get("method")
                .and_then(Value::as_object)
                .ok_or_else(|| value_error("method must be a JSON object"))?;
            let algorithm = py_str(request.get("algorithm"));
            let raw = crate::did_document::method_key(method, &algorithm)?;
            Ok(json!({"publicKey": STANDARD.encode(raw)}))
        }
        "documentPublishes" => {
            let did = text_field(request, "did")?;
            Ok(json!({
                "mldsa": crate::did_document::publishes_mldsa_assertion_key(document(), did),
                "slhdsa128": crate::did_document::publishes_slhdsa128_assertion_key(document(), did),
            }))
        }
        "signerMethod" => Ok(json!({
            "verificationMethod": crate::verification_method::ed25519_method(text_field(request, "did")?)
        })),
        "proofNamesIssuer" => {
            let names = match (request.get("proof"), request.get("issuer")) {
                (Some(Value::Object(p)), Some(Value::String(issuer))) => {
                    crate::verification_method::proof_method_names(p, issuer)
                }
                _ => false,
            };
            Ok(json!({ "names": names }))
        }
        "recordProblem" | "signatureProblem" => {
            let key = bytes_field(request, "publicKey")?;
            let mldsa = crate::hybrid::mldsa_public_of(request, "mldsaPublicKey")?;
            let rule = SecondProof::from_json(request.get("requirePostQuantum"))?
                .with_key(mldsa.as_deref());
            let party = request.get("party").and_then(Value::as_str);
            let key = <&[u8; 32]>::try_from(key.as_slice())
                .map_err(|_| value_error("publicKey must be 32 bytes"))?;
            let problem = if op == "recordProblem" {
                crate::record_proof::record_problem(document(), party, Some(key), rule)
            } else {
                let party = party.unwrap_or_default();
                crate::record_proof::signature_problem(document(), party, key, rule)
            };
            Ok(json!({"problem": problem.map(|p| p.word())}))
        }
        "proofBoundToIssuer" => {
            let bound = match (request.get("proof"), request.get("issuer")) {
                (Some(proof @ Value::Object(_)), Some(Value::String(issuer))) => {
                    crate::credentials::proof_bound_to_issuer(proof, issuer)
                }
                _ => false,
            };
            Ok(json!({ "bound": bound }))
        }
        "secretMultikeyEncode" => {
            let secret = zeroize::Zeroizing::new(bytes_field(request, "secretKey")?);
            let text = secret_multikey_encode(text_field(request, "algorithm")?, &secret)?;
            Ok(json!({ "secretKeyMultibase": text.as_str() }))
        }
        "secretMultikeyDecode" => {
            let (algorithm, secret) = secret_multikey_decode(request.get("secretKeyMultibase"))?;
            Ok(json!({"algorithm": algorithm, "secretKey": STANDARD.encode(&secret[..])}))
        }
        "base58Encode" => {
            // Base58 costs time in the square of the length: the cap is far
            // above any key or signature.
            let raw = bytes_field(request, "bytes")?;
            if raw.len() > MAX_BASE58_ENCODE_BYTES {
                return Err(value_error(format!(
                    "base58 input too long: {} bytes > {MAX_BASE58_ENCODE_BYTES}",
                    raw.len()
                )));
            }
            Ok(json!({"text": bs58::encode(raw).into_string()}))
        }
        "base58Decode" => {
            let text = text_field(request, "text")?;
            let raw = match request.get("size") {
                None | Some(Value::Null) => b58decode(text)?,
                Some(n) => b58decode_exact(
                    text,
                    n.as_u64()
                        .ok_or_else(|| value_error("size must be a whole number"))?
                        as usize,
                )?,
            };
            Ok(json!({"bytes": STANDARD.encode(raw)}))
        }
        "pairedMethods" => {
            let (ml, slh) = paired_methods(text_field(request, "verificationMethod")?);
            Ok(json!({"mldsa": ml, "slhdsa128": slh}))
        }
        other => Err(value_error(format!(
            "unknown proof op {}",
            crate::grant_chain::py_repr_str(other)
        ))),
    }
}

/// [`rules_json`] on a request text that may hold a secret key: the text and
/// every string of the parsed request are wiped once the rule has run.
pub fn rules_json_text(request: String) -> Result<Value> {
    let request = zeroize::Zeroizing::new(request);
    // Read as deep as the reference canonicalizes (a document nested 499
    // levels is signed and verified like any other).
    let mut value = crate::jcs::parse_deep(&request)?;
    let out = rules_json(&value);
    crate::jcs::wipe_strings(&mut value);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Ed25519KeyPair;

    fn vector(rel: &str) -> Value {
        let path = format!("{}/../../test-vectors/{rel}", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    // proofBoundToIssuer is proofNamesIssuer plus the assertionMethod purpose.
    #[test]
    fn proof_bound_to_issuer_needs_the_purpose_and_the_name() {
        let did = "did:web:agent.example";
        let bound = |proof: Value, issuer: Value| {
            rules_json(&json!({"op": "proofBoundToIssuer", "proof": proof, "issuer": issuer}))
                .unwrap()["bound"]
                .as_bool()
                .unwrap()
        };
        let good = json!({"verificationMethod": format!("{did}#key-1"), "proofPurpose": "assertionMethod"});
        assert!(bound(good.clone(), json!(did)));
        for (proof, why) in [
            (
                json!({"verificationMethod": format!("{did}#key-1"), "proofPurpose": "authentication"}),
                "another purpose",
            ),
            (
                json!({"verificationMethod": format!("{did}#key-1")}),
                "no purpose",
            ),
            (
                json!({"verificationMethod": "did:web:other.example#key-1", "proofPurpose": "assertionMethod"}),
                "another DID",
            ),
            (
                json!({"verificationMethod": "", "proofPurpose": "assertionMethod"}),
                "an empty method",
            ),
            (json!({"proofPurpose": "assertionMethod"}), "no method"),
            (json!([good.clone()]), "a list"),
            (json!(null), "null"),
        ] {
            assert!(!bound(proof, json!(did)), "{why}");
        }
        assert!(!bound(good.clone(), json!(null)));
        assert!(!bound(good, json!([did])));
        // The issuer is a DID, as the full check needs.
        for (issuer, vm) in [
            ("https://a.example", "https://a.example#key-1"),
            ("did:", "did:#key-1"),
            ("", "#key-1"),
            ("a", "a"),
            (" ", " #k"),
        ] {
            let proof = json!({"verificationMethod": vm, "proofPurpose": "assertionMethod"});
            assert!(!bound(proof, json!(issuer)), "issuer {issuer:?}");
        }
    }

    #[test]
    fn base58_encode_is_capped_above_any_key_or_signature() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let encode = |n: usize| {
            rules_json(&json!({"op": "base58Encode", "bytes": STANDARD.encode(vec![1u8; n])}))
        };
        assert!(encode(SLHDSA128_SIGNATURE_SIZE).is_ok());
        assert!(encode(MAX_BASE58_ENCODE_BYTES).is_ok());
        let err = encode(MAX_BASE58_ENCODE_BYTES + 1).unwrap_err();
        assert!(
            err.to_string()
                .contains("base58 input too long: 8193 bytes > 8192"),
            "{err}"
        );
    }

    #[test]
    fn group_order_is_the_vectors() {
        let v = vector("ed25519-strict/vector.json");
        // l as little-endian bytes, from its decimal text.
        let mut n: Vec<u32> = v["l"]
            .as_str()
            .unwrap()
            .bytes()
            .map(|b| (b - b'0') as u32)
            .collect();
        let mut le = Vec::new();
        while !(n.is_empty() || n.len() == 1 && n[0] == 0) {
            let mut rem = 0u32;
            let mut q = Vec::new();
            for d in &n {
                let cur = rem * 10 + d;
                if !q.is_empty() || cur / 256 != 0 {
                    q.push(cur / 256);
                }
                rem = cur % 256;
            }
            le.push(rem as u8);
            n = q;
        }
        le.resize(32, 0);
        assert_eq!(le, GROUP_ORDER_LE);
    }

    #[test]
    fn strict_public_keys_match_the_vector() {
        let v = vector("ed25519-strict/vector.json");
        for case in v["publicKeys"].as_array().unwrap() {
            let raw = hex::decode(case["hex"].as_str().unwrap()).unwrap();
            let problem = ed25519_public_key_problem(&raw);
            assert_eq!(
                problem.is_none(),
                case["valid"].as_bool().unwrap(),
                "{}: {problem:?}",
                case["name"]
            );
        }
    }

    #[test]
    fn sign_prepare_attach_verify_round_trip() {
        let kp = Ed25519KeyPair::from_seed(&[7u8; 32]);
        let doc = json!({"@context": ["https://www.w3.org/ns/credentials/v2"], "a": 1});
        let prepared = rules_json(&json!({
            "op": "prepare", "document": doc, "verificationMethod": "did:example:1#key-1",
            "created": "2026-01-01T00:00:00Z",
        }))
        .unwrap();
        let input = STANDARD
            .decode(prepared["signingInput"].as_str().unwrap())
            .unwrap();
        let sig = kp.sign(&input);
        let proof = rules_json(&json!({
            "op": "attach", "proof": prepared["proof"], "signature": STANDARD.encode(sig),
        }))
        .unwrap()["proof"]
            .clone();
        let mut signed = doc.clone();
        signed["proof"] = proof.clone();
        // The same proof the core's own builder writes.
        let built = data_integrity::build_proof(
            &doc,
            &kp.seed(),
            &data_integrity::BuildProofOptions::new("did:example:1#key-1", "2026-01-01T00:00:00Z"),
        )
        .unwrap();
        assert_eq!(proof, built);
        let pk = STANDARD.encode(kp.public_key());
        let ok = rules_json(&json!({"op": "verify", "document": signed, "publicKey": pk})).unwrap();
        assert_eq!(ok["valid"], json!(true));
        signed["a"] = json!(2);
        let bad =
            rules_json(&json!({"op": "verify", "document": signed, "publicKey": pk})).unwrap();
        assert_eq!(bad["valid"], json!(false));
        // A proof @context that is not the document's is refused.
        signed["a"] = json!(1);
        signed["proof"]["@context"] = json!(["https://example.com"]);
        let err =
            rules_json(&json!({"op": "verify", "document": signed, "publicKey": pk})).unwrap_err();
        assert_eq!(
            err,
            CoreError::Json("the proof's @context is not the document's @context".into())
        );
    }

    #[test]
    fn multikey_round_trips_and_refuses_private_codecs() {
        let kp = Ed25519KeyPair::from_seed(&[9u8; 32]);
        let mk = multikey_encode("Ed25519", &kp.public_key()).unwrap();
        assert_eq!(
            mk,
            multikey::encode_ed25519_public(&kp.public_key()).unwrap()
        );
        assert_eq!(
            multikey_decode(&mk).unwrap(),
            ("Ed25519", kp.public_key().to_vec())
        );
        let mut private = multikey::ED25519_PRIV_PREFIX.to_vec();
        private.extend_from_slice(&[1u8; 32]);
        let text = format!("z{}", bs58::encode(private).into_string());
        assert_eq!(
            multikey_decode(&text).unwrap_err(),
            CoreError::Json("multicodec 8026 is a private key, not a public key".into())
        );
        assert_eq!(
            multikey_decode("z0OIl").unwrap_err(),
            CoreError::Json("Invalid base58 character: '0'".into())
        );
    }

    #[test]
    fn paired_methods_follow_the_slots() {
        assert_eq!(
            paired_methods("did:web:a#key-1"),
            ("did:web:a#key-2".into(), "did:web:a#key-3".into())
        );
        assert_eq!(
            paired_methods("did:web:a#k"),
            ("did:web:a#key-2".into(), "did:web:a#key-3".into())
        );
        assert_eq!(
            paired_methods("did:web:a"),
            ("did:web:a#key-2".into(), "did:web:a#key-3".into())
        );
    }

    #[test]
    fn jwk_x_is_base64url_with_its_own_padding_only() {
        let kp = Ed25519KeyPair::from_seed(&[3u8; 32]);
        let url = URL_SAFE_NO_PAD.encode(kp.public_key());
        let read = |x: &str| {
            rules_json(&json!({"op": "keyFrom", "key": {"kty": "OKP", "crv": "Ed25519", "x": x}}))
                .unwrap()["publicKey"]
                .clone()
        };
        let want = json!(STANDARD.encode(kp.public_key()));
        assert_eq!(read(&url), want);
        assert_eq!(read(&format!("{url}=")), want);
        // The standard alphabet ("+" and "/"), other padding, white space:
        // refused (RFC 7517/7518 base64url only).
        let standard = format!("+/{}", &url[2..]);
        for bad in [
            standard,
            format!("{url}=="),
            format!("{url}==="),
            format!("{url}\n"),
            format!(" {url}"),
        ] {
            assert_eq!(read(&bad), json!(null), "{bad:?}");
        }
    }

    #[test]
    fn document_key_checks_run_in_the_reference_order() {
        let doc = json!({"id": "did:web:a.example", "verificationMethod": []});
        let err = |did: Value, vm: Value| {
            rules_json(&json!({"op": "documentKey", "document": doc, "did": did,
                               "verificationMethod": vm, "algorithm": "Ed25519"}))
            .unwrap_err()
            .to_string()
        };
        assert!(err(json!(5), json!(5)).ends_with("the DID document's id is not the DID"));
        assert!(err(json!("did:web:a.example"), json!(5)).ends_with("not a key of this DID"));
    }

    #[test]
    fn a_missing_document_context_reads_as_null() {
        let kp = Ed25519KeyPair::from_seed(&[4u8; 32]);
        let doc = json!({"a": 1});
        let mut proof = data_integrity::build_proof(
            &doc,
            &kp.seed(),
            &data_integrity::BuildProofOptions::new("did:example:1#key-1", "2026-01-01T00:00:00Z"),
        )
        .unwrap();
        proof["@context"] = Value::Null;
        let mut signed = doc.clone();
        signed["proof"] = proof;
        // A null proof @context names no context the document starts with.
        let got = rules_json(&json!({"op": "verify", "document": signed,
                                     "publicKey": STANDARD.encode(kp.public_key())}));
        assert_eq!(got, Err(CoreError::Json(PROOF_CONTEXT_REFUSED.into())));
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "the std build's 512-level allowance")]
    fn a_deep_document_signs_through_the_text_entry() {
        let deep = format!("{}{}", "[".repeat(300), "]".repeat(300));
        let text = format!(
            r#"{{"op":"prepare","document":{{"a":{deep}}},"verificationMethod":"did:example:1#key-1","created":"2026-01-01T00:00:00Z"}}"#
        );
        assert!(rules_json_text(text).is_ok());
    }

    #[test]
    #[cfg_attr(feature = "std", ignore = "checks the no_std build")]
    fn no_std_text_entry_refuses_past_the_cap_before_parsing() {
        for n in [32, 129, 600] {
            let deep = format!("{}{}", "[".repeat(n), "]".repeat(n));
            let text = format!(
                r#"{{"op":"prepare","document":{{"a":{deep}}},"verificationMethod":"did:example:1#key-1","created":"2026-01-01T00:00:00Z"}}"#
            );
            assert_eq!(
                rules_json_text(text).unwrap_err(),
                crate::nesting::too_deep(),
                "{n} levels"
            );
        }
    }

    #[test]
    fn wipe_strings_clears_every_string() {
        let mut v = json!({"seed": "c2VjcmV0", "nested": [{"k": "abc"}], "n": 1});
        crate::jcs::wipe_strings(&mut v);
        assert_eq!(v["seed"], json!(""));
        assert_eq!(v["nested"][0]["k"], json!(""));
        assert_eq!(v["n"], json!(1));
    }
}
