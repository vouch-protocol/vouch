//! Proof that a service has the SDK built in and running with its own key.
//!
//! A badge that says "this service works with Vouch Protocol" is usually
//! given on someone's word. Here it is given on a test instead. The authority
//! makes a fresh question: a random nonce, the address the service answers
//! from, and what it must show. The service answers with a credential signed
//! by the key of its DID. The credential holds the nonce, the DID and a digest
//! of what was probed. The authority checks the signature, the nonce, the DID
//! and the digest. Then it can put a small block in the badge, so anyone can
//! check the answer again later against the service's DID.
//!
//! The digests are SHA-256 of the JCS form, written as multibase base64url
//! (`u...`), the same as the rest of the SDK.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::keys::Ed25519KeyPair;
use crate::pq::MlDsaKeyPair;
use crate::rule_request::object;
use crate::rule_text::{seed_member, text_member, to_second};
use crate::signed_record::{signature_problem, ProofProblem, ProofRule, SecondProof};
use crate::signed_tool::{now_member, parse_text};

/// The W3C credentials context.
pub const VC_CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
/// The Vouch Protocol context.
pub const VOUCH_CONTEXT_V1: &str = "https://vouch-protocol.com/contexts/v1";
/// The type of a question.
pub const CHALLENGE_TYPE: &str = "IntegrationChallenge";
/// The type of an answer.
pub const RESPONSE_TYPE: &str = "IntegrationResponseCredential";

/// What a check of an answer found.
#[derive(Debug, Clone, PartialEq)]
pub struct IntegrationCheck {
    /// True only when every check passed.
    pub valid: bool,
    /// Why not, in plain words. None when valid.
    pub reason: Option<&'static str>,
    /// What the answer says, once its signature has verified: `nonce`,
    /// `did`, `surface`, `capability`, `artifactDigest`, and `artifactMatch`
    /// when an artifact was given. Empty before that.
    pub details: Map<String, Value>,
}

impl IntegrationCheck {
    fn no(reason: &'static str, details: Map<String, Value>) -> Self {
        IntegrationCheck {
            valid: false,
            reason: Some(reason),
            details,
        }
    }
}

/// Multibase base64url (`u` and no padding) of SHA-256 of the JCS form.
fn digest_text(value: &Value) -> String {
    let digest = Sha256::digest(crate::jcs::canonicalize(value));
    format!("u{}", URL_SAFE_NO_PAD.encode(digest))
}

/// The digest of a probed artifact (a JSON object). With no artifact it is the
/// digest of `{}`, so the member is always there to check.
pub fn artifact_digest(artifact: Option<&Map<String, Value>>) -> String {
    crate::nesting::deep_guard!(String::new(); artifact);
    match artifact {
        Some(a) => digest_text(&Value::Object(a.clone())),
        None => digest_text(&Value::Object(Map::new())),
    }
}

/// A question: `nonce`, `surface`, `capability`. A missing or empty nonce is
/// 32 fresh random bytes as hex.
pub fn build_challenge(surface: &str, capability: &str, nonce: Option<&str>) -> Result<Value> {
    if surface.is_empty() {
        return Err(CoreError::Json("surface is required".into()));
    }
    if capability.is_empty() {
        return Err(CoreError::Json("capability is required".into()));
    }
    let nonce = match nonce {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => {
            let mut bytes = [0u8; 32];
            crate::random::fill(&mut bytes).map_err(|e| CoreError::Crypto(format!("rng: {e}")))?;
            crate::rule_text::hex(&bytes)
        }
    };
    Ok(json!({"nonce": nonce, "surface": surface, "capability": capability}))
}

/// An error: this function of 5.0.0 takes no ML-DSA key, and a record is signed
/// with both keys. Call [`answer_challenge_with`].
pub fn answer_challenge(
    _challenge: &Map<String, Value>,
    _seed: &[u8],
    _did: &str,
    _artifact: Option<&Map<String, Value>>,
    _now: &str,
) -> Result<Value> {
    Err(crate::hybrid::needs_both_keys("answer_challenge"))
}

/// The answer to a question: an IntegrationResponseCredential issued and
/// signed by `did`, dated `now` (a protocol time, written to the second),
/// whose subject holds the question's nonce, surface and capability and the
/// artifact's digest. The question's nonce must be text that is not empty.
/// For a did:key, the seed must be the key of that DID. With `mldsa` None it is
/// signed with the Ed25519 key alone.
pub fn answer_challenge_with(
    challenge: &Map<String, Value>,
    seed: &[u8],
    did: &str,
    mldsa: Option<&MlDsaKeyPair>,
    artifact: Option<&Map<String, Value>>,
    now: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); challenge, artifact);
    let nonce = match challenge.get("nonce") {
        Some(Value::String(n)) if !n.is_empty() => n.clone(),
        _ => return Err(CoreError::Json("challenge is missing a nonce".into())),
    };
    if did.is_empty() {
        return Err(CoreError::Json("did is required".into()));
    }
    let pair = Ed25519KeyPair::from_seed_slice(seed)?;
    if let Some(problem) = crate::issuance::did_key_mismatch(did, &pair.public_key()) {
        return Err(CoreError::InvalidDid(problem));
    }
    let now = to_second(now)?;
    let member = |name: &str| challenge.get(name).cloned().unwrap_or(Value::Null);
    let credential = json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", RESPONSE_TYPE],
        "id": crate::issuance::new_credential_id()?,
        "issuer": did,
        "validFrom": now,
        "credentialSubject": {
            "id": did,
            "nonce": nonce,
            "surface": member("surface"),
            "capability": member("capability"),
            "artifactDigest": artifact_digest(artifact),
        },
    });
    let method = crate::verification_method::ed25519_method(did);
    let signed = crate::hybrid::sign_record(&credential, seed, &method, mldsa, &now)?;
    // Check the new signatures once before the answer leaves.
    let mldsa = mldsa.map(MlDsaKeyPair::public_key);
    let rule = ProofRule::as_signed(mldsa.as_deref());
    if signature_problem(&signed, did, &pair.public_key(), rule).is_some() {
        return Err(CoreError::Crypto(
            "the new answer's signature does not verify".into(),
        ));
    }
    Ok(signed)
}

/// Check an answer against its question with the responder's public key (a
/// Multikey, or a JWK as an object or JSON text).
///
/// In order: the answer is an object of the response type; the key can be
/// used; the signature verifies with it; the subject is an object; its nonce
/// is the question's nonce (text, not empty); its surface and capability
/// are the question's; each proof names a key of the
/// subject's DID; for a did:key, the key given is that DID's own key; the
/// issuer is that DID; and, when an artifact is given, its digest is the one
/// in the answer.
pub fn verify_response(
    response: &Value,
    challenge: &Map<String, Value>,
    public_key: &Value,
    artifact: Option<&Map<String, Value>>,
) -> IntegrationCheck {
    verify_response_with(
        response,
        challenge,
        public_key,
        ProofRule::default(),
        artifact,
    )
}

/// [`verify_response`] with what is asked of the answer's ML-DSA proof.
pub fn verify_response_with(
    response: &Value,
    challenge: &Map<String, Value>,
    public_key: &Value,
    rule: ProofRule<'_>,
    artifact: Option<&Map<String, Value>>,
) -> IntegrationCheck {
    crate::nesting::deep_guard!(IntegrationCheck::no("the request nests too deep", Map::new()); response, challenge, public_key, artifact);
    let Some(answer) = response.as_object() else {
        return IntegrationCheck::no("the response is not a JSON object", Map::new());
    };
    let is_response = match answer.get("type") {
        None | Some(Value::Null) => false,
        Some(Value::String(t)) => t == RESPONSE_TYPE,
        Some(Value::Array(list)) => list.iter().any(|t| t.as_str() == Some(RESPONSE_TYPE)),
        Some(_) => false,
    };
    if !is_response {
        return IntegrationCheck::no(
            "the response is not an IntegrationResponseCredential",
            Map::new(),
        );
    }
    let Some(key) = crate::rule_text::public_key(public_key) else {
        return IntegrationCheck::no("the public key is not a usable Ed25519 key", Map::new());
    };
    let responder = answer
        .get("credentialSubject")
        .and_then(|s| s.get("id"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let problem = signature_problem(response, responder, &key, rule);
    if let Some(reason) = match problem {
        // Named below, once the rest of the answer has been read.
        None | Some(ProofProblem::NotByParty) => None,
        Some(ProofProblem::PostQuantumRequired) => {
            Some("the response is not signed with both keys: its post-quantum proof is missing")
        }
        Some(ProofProblem::MldsaKeyMissing) => {
            Some("the responder's ML-DSA public key is needed to check the response")
        }
        Some(_) => Some("the response's signature does not verify with the public key"),
    } {
        return IntegrationCheck::no(reason, Map::new());
    }
    // A subject that is missing or empty reads as an empty object, as in the
    // reference.
    let empty = Map::new();
    let subject = match answer.get("credentialSubject") {
        Some(s) if crate::grant_chain::truthy(Some(s)) => match s.as_object() {
            Some(o) => o,
            None => {
                return IntegrationCheck::no("the response's subject is not an object", Map::new())
            }
        },
        _ => &empty,
    };
    let field = |name: &str| subject.get(name).cloned().unwrap_or(Value::Null);
    let mut details = Map::new();
    for (shown, name) in [
        ("nonce", "nonce"),
        ("did", "id"),
        ("surface", "surface"),
        ("capability", "capability"),
        ("artifactDigest", "artifactDigest"),
    ] {
        details.insert(shown.into(), field(name));
    }

    let nonce_ok = match (subject.get("nonce"), challenge.get("nonce")) {
        (Some(Value::String(got)), Some(Value::String(asked))) => !got.is_empty() && got == asked,
        _ => false,
    };
    if !nonce_ok {
        return IntegrationCheck::no("the nonce is not the challenge's nonce", details);
    }
    // The answer must be for the surface and the capability that were asked
    // about, so a yes says what it seems to say.
    if subject
        .get("surface")
        .is_none_or(|s| Some(s) != challenge.get("surface"))
    {
        return IntegrationCheck::no("the answer is for another surface", details);
    }
    if subject
        .get("capability")
        .is_none_or(|c| Some(c) != challenge.get("capability"))
    {
        return IntegrationCheck::no("the answer is for another capability", details);
    }
    let did = match subject.get("id") {
        Some(Value::String(d)) if !d.is_empty() => d.as_str(),
        _ => return IntegrationCheck::no("the response names no responder DID", details),
    };
    let named = match answer.get("proof") {
        Some(Value::Array(set)) => set
            .iter()
            .all(|p| crate::credentials::proof_bound_to_issuer(p, did)),
        one => one
            .and_then(|p| p.get("verificationMethod"))
            .and_then(Value::as_str)
            .is_some_and(|m| crate::verification_method::ed25519_method_names(m, did)),
    };
    if problem.is_some() || !named {
        return IntegrationCheck::no(
            "the proof does not name a key of the responder's DID",
            details,
        );
    }
    if did.starts_with("did:key:")
        && crate::keys::did_key_to_ed25519(did).ok().as_deref() != Some(&key[..])
    {
        return IntegrationCheck::no(
            "the public key is not the key of the responder's did:key",
            details,
        );
    }
    if answer.get("issuer").and_then(Value::as_str) != Some(did) {
        return IntegrationCheck::no("the issuer is not the responder's DID", details);
    }
    if let Some(artifact) = artifact {
        let matches = Some(artifact_digest(Some(artifact)).as_str())
            == subject.get("artifactDigest").and_then(Value::as_str);
        details.insert("artifactMatch".into(), Value::Bool(matches));
        if !matches {
            return IntegrationCheck::no("the artifact's digest is not the one answered", details);
        }
    }
    IntegrationCheck {
        valid: true,
        reason: None,
        details,
    }
}

/// The block a badge carries: the question's nonce, the digest of the whole
/// answer, the surface that was asked about, the Ed25519 method that signed,
/// and when it was seen. Only for an answer that verifies
/// ([`verify_response`]); anything else is refused.
pub fn proof_block(
    response: &Value,
    challenge: &Map<String, Value>,
    public_key: &Value,
    artifact: Option<&Map<String, Value>>,
    observed_at: &str,
) -> Result<Value> {
    let rule = ProofRule::default();
    proof_block_with(response, challenge, public_key, rule, artifact, observed_at)
}

/// [`proof_block`] with what is asked of the answer's ML-DSA proof.
pub fn proof_block_with(
    response: &Value,
    challenge: &Map<String, Value>,
    public_key: &Value,
    rule: ProofRule<'_>,
    artifact: Option<&Map<String, Value>>,
    observed_at: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); response, challenge, public_key, artifact);
    let check = verify_response_with(response, challenge, public_key, rule, artifact);
    if !check.valid {
        return Err(CoreError::Json(format!(
            "the response does not verify: {}",
            check.reason.unwrap_or("refused")
        )));
    }
    let surface = challenge.get("surface").cloned().unwrap_or(Value::Null);
    Ok(json!({
        "nonce": challenge.get("nonce").cloned().unwrap_or(Value::Null),
        "responseDigest": digest_text(response),
        "surface": surface,
        "verificationMethod": crate::signed_record::proofs(response)
            .and_then(|proofs| proofs.iter().find(|p| {
                p.get("cryptosuite").and_then(Value::as_str)
                    == Some(crate::data_integrity::CRYPTOSUITE_ID)
            }))
            .and_then(|p| p.get("verificationMethod"))
            .cloned()
            .unwrap_or(Value::Null),
        "observedAt": to_second(observed_at)?,
    }))
}

// ---------------------------------------------------------------------------
// The JSON rules
// ---------------------------------------------------------------------------

fn challenge_member(obj: &Map<String, Value>) -> Result<&Map<String, Value>> {
    obj.get("challenge")
        .and_then(Value::as_object)
        .ok_or_else(|| CoreError::Json("\"challenge\" must be a JSON object".into()))
}

fn artifact_member(obj: &Map<String, Value>) -> Result<Option<&Map<String, Value>>> {
    match obj.get("artifact") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(a)) => Ok(Some(a)),
        Some(_) => Err(CoreError::Json("artifact must be a JSON object".into())),
    }
}

fn public_key_member(obj: &Map<String, Value>) -> Result<&Value> {
    obj.get("publicKey").ok_or_else(|| {
        CoreError::Json("\"publicKey\" must be given: a did:key, a Multikey or a JWK".into())
    })
}

/// The answer as text, read strictly. Text that does not parse is held as
/// null, which no check accepts.
fn response_member(obj: &Map<String, Value>) -> Result<Value> {
    Ok(parse_text(text_member(obj, "response")?).unwrap_or(Value::Null))
}

/// `{"surface", "capability", "nonce"?}` to `{"challenge": {"nonce",
/// "surface", "capability"}}` ([`build_challenge`]).
pub(crate) fn integration_challenge_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = object(request, &["fn", "surface", "capability", "nonce"])?;
    let required = |name: &str| match obj.get(name) {
        Some(Value::String(s)) if !s.is_empty() => Ok(s.as_str()),
        _ => Err(CoreError::Json(format!("{name} is required"))),
    };
    let nonce = match obj.get("nonce") {
        None | Some(Value::Null) => None,
        Some(Value::String(n)) => Some(n.as_str()),
        Some(_) => return Err(CoreError::Json("\"nonce\" must be a string".into())),
    };
    let challenge = build_challenge(required("surface")?, required("capability")?, nonce)?;
    Ok(json!({ "challenge": challenge }))
}

/// `{"challenge", "seedB64", "mldsaSecretKey"?, "mldsaPublicKey"?,
/// "postQuantum"?, "did", "artifact"?, "now"}` to `{"response": text}`
/// ([`answer_challenge_with`]).
pub(crate) fn integration_answer_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = object(
        request,
        &[
            "fn",
            "challenge",
            "seedB64",
            "mldsaSecretKey",
            "mldsaPublicKey",
            "postQuantum",
            "did",
            "artifact",
            "now",
        ],
    )?;
    let mldsa = crate::hybrid::record_signer(request, true)?;
    let challenge = challenge_member(obj)?;
    let seed = seed_member(obj, "seedB64")?;
    let did = text_member(obj, "did")?;
    let artifact = artifact_member(obj)?;
    let now = now_member(obj)?;
    let response =
        answer_challenge_with(challenge, &seed[..], did, mldsa.as_ref(), artifact, &now)?;
    Ok(json!({ "response": response.to_string() }))
}

/// `{"response": text, "challenge", "publicKey", "mldsaPublicKey"?,
/// "requirePostQuantum"?, "artifact"?}` to `{"valid",
/// "reason", "details"}` ([`verify_response`]).
pub(crate) fn integration_verify_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = object(
        request,
        &[
            "fn",
            "response",
            "challenge",
            "publicKey",
            "mldsaPublicKey",
            "requirePostQuantum",
            "artifact",
        ],
    )?;
    let mldsa = crate::hybrid::mldsa_public_of(request, "mldsaPublicKey")?;
    let response = response_member(obj)?;
    let check = verify_response_with(
        &response,
        challenge_member(obj)?,
        public_key_member(obj)?,
        SecondProof::from_json(obj.get("requirePostQuantum"))?.with_key(mldsa.as_deref()),
        artifact_member(obj)?,
    );
    Ok(json!({
        "valid": check.valid,
        "reason": check.reason,
        "details": check.details,
    }))
}

/// `{"response": text, "challenge", "publicKey", "mldsaPublicKey"?,
/// "requirePostQuantum"?, "artifact"?, "now"}` to
/// `{"block"}` ([`proof_block`]): refused unless the answer verifies.
pub(crate) fn integration_block_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = object(
        request,
        &[
            "fn",
            "response",
            "challenge",
            "publicKey",
            "mldsaPublicKey",
            "requirePostQuantum",
            "artifact",
            "now",
        ],
    )?;
    let mldsa = crate::hybrid::mldsa_public_of(request, "mldsaPublicKey")?;
    let response = response_member(obj)?;
    let block = proof_block_with(
        &response,
        challenge_member(obj)?,
        public_key_member(obj)?,
        SecondProof::from_json(obj.get("requirePostQuantum"))?.with_key(mldsa.as_deref()),
        artifact_member(obj)?,
        &now_member(obj)?,
    )?;
    Ok(json!({ "block": block }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [3; 32];

    fn did_and_key() -> (String, Value) {
        let pair = Ed25519KeyPair::from_seed_slice(&SEED).unwrap();
        let did = crate::keys::ed25519_to_did_key(&pair.public_key()).unwrap();
        let key = json!(crate::multikey::encode_ed25519_public(&pair.public_key()).unwrap());
        (did, key)
    }

    #[test]
    fn an_answer_verifies_and_a_replayed_one_does_not() {
        let (did, key) = did_and_key();
        let challenge = build_challenge("https://svc.example", "sign", Some("n1")).unwrap();
        let challenge = challenge.as_object().unwrap();
        let answer =
            answer_challenge_with(challenge, &SEED, &did, None, None, "2026-12-24T10:00:00Z")
                .unwrap();
        let once = SecondProof::Skipped.with_key(None);
        let check = verify_response_with(&answer, challenge, &key, once, None);
        assert!(check.valid, "{check:?}");
        // Asked for both signatures, an answer with one is refused.
        assert!(!verify_response(&answer, challenge, &key, None).valid);

        let other = build_challenge("https://svc.example", "sign", Some("n2")).unwrap();
        let check = verify_response_with(&answer, other.as_object().unwrap(), &key, once, None);
        assert!(!check.valid);
    }

    #[test]
    fn a_fresh_nonce_is_64_hex_letters() {
        let c = build_challenge("s", "c", None).unwrap();
        let n = c["nonce"].as_str().unwrap();
        assert_eq!(n.len(), 64);
        assert!(n.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}
