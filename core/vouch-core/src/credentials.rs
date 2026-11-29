//! Vouch Credential build and verify.
//!
//! Byte-exact port of the TypeScript `buildVouchCredential` (vc.ts): same JSON
//! shape and field ordering. The core is deterministic and clock-free, so the
//! caller supplies the credential id and the validity window (the SDK/wrapper
//! computes them); verification takes the current instant as a parameter.

use serde_json::{json, Map, Value};

use crate::data_integrity::{self, BuildProofOptions};
use crate::error::{CoreError, Result};
use crate::time::{check_clock_skew, parse_protocol_time_ns, window_state_ns, WindowState};

pub const VC_CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
pub const VOUCH_CONTEXT_V1: &str = "https://vouch-protocol.com/contexts/v1";
pub const VC_TYPE: &str = "VerifiableCredential";
pub const VOUCH_CREDENTIAL_TYPE: &str = "VouchCredential";
pub const PROTOCOL_VERSION: &str = "1.0";

/// Inputs to build an unsigned Vouch Credential.
#[derive(Debug, Clone)]
pub struct BuildCredentialOptions {
    pub issuer_did: String,
    pub credential_id: String,
    pub intent: Value,
    pub valid_from: String,
    pub valid_until: String,
    pub reputation_score: Option<i64>,
    pub delegation_chain: Option<Value>,
    pub credential_status: Option<Value>,
}

/// Validate that `intent` carries the REQUIRED non-empty action/target/resource
/// (Specification 5.4.1).
pub fn validate_intent(intent: &Value) -> Result<()> {
    let obj = intent
        .as_object()
        .ok_or_else(|| CoreError::Json("intent must be an object".into()))?;
    for req in ["action", "target", "resource"] {
        match obj.get(req).and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() => {}
            _ => {
                return Err(CoreError::Json(format!(
                    "intent.{req} is REQUIRED and must be a non-empty string"
                )))
            }
        }
    }
    Ok(())
}

/// Construct an unsigned Vouch Credential matching `buildVouchCredential`.
pub fn build_vouch_credential(opts: &BuildCredentialOptions) -> Result<Value> {
    validate_intent(&opts.intent)?;

    let mut subject = Map::new();
    subject.insert("id".into(), json!(opts.issuer_did));
    subject.insert("vouchVersion".into(), json!(PROTOCOL_VERSION));
    subject.insert("intent".into(), opts.intent.clone());
    if let Some(r) = opts.reputation_score {
        subject.insert("reputationScore".into(), json!(r.clamp(0, 100)));
    }
    if let Some(chain) = &opts.delegation_chain {
        if chain.as_array().map(|a| !a.is_empty()).unwrap_or(false) {
            subject.insert("delegationChain".into(), chain.clone());
        }
    }

    let mut vc = Map::new();
    vc.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    vc.insert("id".into(), json!(opts.credential_id));
    vc.insert("type".into(), json!([VC_TYPE, VOUCH_CREDENTIAL_TYPE]));
    vc.insert("issuer".into(), json!(opts.issuer_did));
    vc.insert("validFrom".into(), json!(opts.valid_from));
    vc.insert("validUntil".into(), json!(opts.valid_until));
    vc.insert("credentialSubject".into(), Value::Object(subject));
    if let Some(status) = &opts.credential_status {
        vc.insert("credentialStatus".into(), status.clone());
    }
    Ok(Value::Object(vc))
}

/// Build and sign a Vouch Credential in one step (eddsa-jcs-2022).
pub fn sign_vouch_credential(
    opts: &BuildCredentialOptions,
    raw_private_seed: &[u8],
    proof_opts: &BuildProofOptions,
) -> Result<Value> {
    let cred = build_vouch_credential(opts)?;
    data_integrity::sign(&cred, raw_private_seed, proof_opts)
}

/// Every `vouchVersion` this codebase has ever issued. A credential with a
/// missing or different version is refused.
pub const SUPPORTED_VOUCH_VERSIONS: &[&str] = &[PROTOCOL_VERSION];

/// The outcome of verifying a credential: the proof, the temporal window, and
/// the embedded delegation chain are reported separately so a caller can
/// distinguish "bad signature" from "expired" from "chain refused".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifyResult {
    /// The signature verifies with the key given, the key is the issuer's (for
    /// a `did:key` issuer, the key the DID encodes), and the proof is bound to
    /// the issuer: proofPurpose "assertionMethod" and a verificationMethod of
    /// the issuer's DID.
    pub proof_valid: bool,
    /// `now` is inside [validFrom, validUntil] (with the skew), the window is
    /// not inverted, and no proof has passed its `expires`.
    pub time_valid: bool,
    /// True when the credential has no delegation chain, or its chain verifies
    /// from one of the caller's trusted roots
    /// (`delegation::verify_delegation_chain_with`).
    pub chain_valid: bool,
}

impl VerifyResult {
    pub fn is_valid(&self) -> bool {
        self.proof_valid && self.time_valid && self.chain_valid
    }
}

/// The issuer DID of a credential: the `issuer` string, or the `id` of an
/// issuer object.
pub fn issuer_did(credential: &Value) -> Option<&str> {
    match credential.get("issuer") {
        Some(Value::String(s)) if !s.is_empty() => Some(s.as_str()),
        Some(Value::Object(o)) => o
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty()),
        _ => None,
    }
}

/// True when one proof is bound to `issuer`: its proofPurpose is
/// "assertionMethod" and its verificationMethod names a key of the issuer's
/// DID (the part before '#' equals the issuer DID). Applies to every member of
/// a proof set.
pub fn proof_bound_to_issuer(proof: &Value, issuer: &str) -> bool {
    let Some(p) = proof.as_object() else {
        return false;
    };
    if p.get("proofPurpose").and_then(|v| v.as_str()) != Some("assertionMethod") {
        return false;
    }
    match p.get("verificationMethod").and_then(|v| v.as_str()) {
        Some(vm) if !vm.is_empty() => vm.split('#').next() == Some(issuer),
        _ => false,
    }
}

/// Refuse a credential whose `credentialSubject.vouchVersion` is missing or
/// not one of [`SUPPORTED_VOUCH_VERSIONS`].
pub fn check_vouch_version(credential: &Value) -> Result<()> {
    let version = credential
        .get("credentialSubject")
        .and_then(|s| s.get("vouchVersion"));
    match version.and_then(|v| v.as_str()) {
        Some(v) if SUPPORTED_VOUCH_VERSIONS.contains(&v) => Ok(()),
        Some(v) => Err(CoreError::Json(format!(
            "unsupported vouchVersion {:?}",
            v.chars().take(32).collect::<String>()
        ))),
        None => Err(CoreError::Json(
            "credentialSubject.vouchVersion is required".into(),
        )),
    }
}

/// True when `s` is a syntactically valid URI (RFC 3986): a scheme (a letter,
/// then letters, digits, '+', '-' or '.') and ':', followed only by characters
/// a URI may carry (unreserved, reserved, or '%' with two hex digits). No
/// whitespace, control or non-ASCII characters.
pub fn is_uri(s: &str) -> bool {
    let b = s.as_bytes();
    let Some(colon) = b.iter().position(|&c| c == b':') else {
        return false;
    };
    if colon == 0 || !b[0].is_ascii_alphabetic() {
        return false;
    }
    if !b[1..colon]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'+' || c == b'-' || c == b'.')
    {
        return false;
    }
    let rest = &b[colon + 1..];
    let mut i = 0;
    while i < rest.len() {
        let c = rest[i];
        if c == b'%' {
            if i + 2 >= rest.len() {
                return false;
            }
            if !(rest[i + 1].is_ascii_hexdigit() && rest[i + 2].is_ascii_hexdigit()) {
                return false;
            }
            i += 3;
            continue;
        }
        let ok = c.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&c);
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

/// Refuse a credential whose `credentialSubject.intent.resource` is missing,
/// empty, not a string, or not a URI (Specification 5.4.1 and 15).
pub fn check_intent_resource(credential: &Value) -> Result<()> {
    let resource = credential
        .get("credentialSubject")
        .and_then(|s| s.get("intent"))
        .and_then(|i| i.get("resource"));
    match resource.and_then(|r| r.as_str()) {
        Some(r) if !r.is_empty() && is_uri(r) => Ok(()),
        _ => Err(CoreError::Json(
            "intent.resource is REQUIRED and must be a URI".into(),
        )),
    }
}

/// True when the key the caller supplied is the issuer's own key as far as
/// the core can tell offline: for a `did:key` issuer it must be exactly the key
/// the DID encodes. For other DID methods the caller resolved the key and the
/// proof's verificationMethod binding is checked instead.
fn key_matches_issuer(issuer: &str, raw_public_key: &[u8]) -> bool {
    if issuer.starts_with("did:key:") {
        return match crate::keys::did_key_to_ed25519(issuer) {
            Ok(k) => k.as_slice() == raw_public_key,
            Err(_) => false,
        };
    }
    true
}

/// Verify the Data Integrity proof, the validity window against `now_iso`, and
/// the embedded delegation chain (Specification 9.3).
///
/// A credential that carries a delegation chain is refused here
/// (`chain_valid` false) because no trusted starting point is named: use
/// [`verify_with_roots`] for those. A credential without a chain needs no
/// roots. Refused with an `Err`: a skew outside 0..120 seconds, a malformed
/// time, a missing or unsupported `vouchVersion`, or an `intent.resource` that
/// is not a URI.
pub fn verify(
    credential: &Value,
    raw_public_key: &[u8],
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<VerifyResult> {
    let opts = crate::delegation::ChainOptions::default();
    Ok(verify_explained(
        credential,
        raw_public_key,
        now_iso,
        clock_skew_seconds,
        &opts,
    )?
    .0)
}

/// [`verify`] with the trusted starting points for a delegation chain: the
/// chain's first grant must be issued by one of `trusted_roots`. With an empty
/// list a credential carrying a chain is refused.
pub fn verify_with_roots(
    credential: &Value,
    raw_public_key: &[u8],
    now_iso: &str,
    clock_skew_seconds: i64,
    trusted_roots: &[String],
) -> Result<VerifyResult> {
    let opts = crate::delegation::ChainOptions {
        trusted_roots: Some(trusted_roots),
        ..Default::default()
    };
    Ok(verify_explained(
        credential,
        raw_public_key,
        now_iso,
        clock_skew_seconds,
        &opts,
    )?
    .0)
}

/// The full verifier: returns the [`VerifyResult`] and, when the chain is
/// refused, its reason. `opts` carries the trusted roots, grant keys for
/// non-`did:key` issuers, the post-quantum requirement and any explicit budget
/// (see [`crate::delegation::ChainOptions`]).
pub fn verify_explained(
    credential: &Value,
    raw_public_key: &[u8],
    now_iso: &str,
    clock_skew_seconds: i64,
    opts: &crate::delegation::ChainOptions,
) -> Result<(VerifyResult, Option<String>)> {
    check_clock_skew(clock_skew_seconds)?;
    if !credential.is_object() {
        return Err(CoreError::Json("credential must be an object".into()));
    }
    check_vouch_version(credential)?;
    check_intent_resource(credential)?;

    let proof_valid = match (issuer_did(credential), credential.get("proof")) {
        (Some(issuer), Some(proof)) if proof.is_object() => {
            proof_bound_to_issuer(proof, issuer)
                && key_matches_issuer(issuer, raw_public_key)
                && data_integrity::verify_proof(credential, raw_public_key)?
        }
        // No issuer DID to bind the proof to, or no single proof object.
        _ => false,
    };
    let time_valid = verify_temporal(credential, now_iso, clock_skew_seconds)?;
    let chain_reason = crate::delegation::verify_delegation_chain_with(
        credential,
        now_iso,
        clock_skew_seconds,
        opts,
    );
    Ok((
        VerifyResult {
            proof_valid,
            time_valid,
            chain_valid: chain_reason.is_none(),
        },
        chain_reason,
    ))
}

/// Check that `now_iso` falls within [validFrom, validUntil] allowing
/// `clock_skew_seconds` of drift at each edge, at full fraction precision
/// ([`crate::time`]). An inverted window (validFrom after validUntil) is never
/// valid, and neither is a proof past its own `expires`. Errors on a missing
/// or malformed time and on a skew outside 0..120 seconds.
pub fn verify_temporal(credential: &Value, now_iso: &str, clock_skew_seconds: i64) -> Result<bool> {
    let skew = check_clock_skew(clock_skew_seconds)?;
    let obj = credential
        .as_object()
        .ok_or_else(|| CoreError::Json("credential must be an object".into()))?;
    let vf = obj
        .get("validFrom")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::Json("credential missing validFrom".into()))?;
    let vu = obj
        .get("validUntil")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::Json("credential missing validUntil".into()))?;
    let now = parse_protocol_time_ns(now_iso)?;
    let from = parse_protocol_time_ns(vf)?;
    let until = parse_protocol_time_ns(vu)?;
    if window_state_ns(now, Some(from), Some(until), skew) != WindowState::Ok {
        return Ok(false);
    }
    // A proof may carry its own `expires`: past it, the proof no longer
    // speaks for the credential.
    let proofs: Vec<&Value> = match obj.get("proof") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(p) => vec![p],
        None => Vec::new(),
    };
    for p in proofs {
        match p.get("expires") {
            None => {}
            Some(Value::String(e)) => {
                let expires = parse_protocol_time_ns(e)?;
                if window_state_ns(now, None, Some(expires), skew) != WindowState::Ok {
                    return Ok(false);
                }
            }
            Some(_) => {
                return Err(CoreError::Json(
                    "proof.expires must be a time string".into(),
                ))
            }
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> BuildCredentialOptions {
        BuildCredentialOptions {
            issuer_did: "did:web:agent.example.com".into(),
            credential_id: "urn:uuid:00000000-0000-4000-8000-000000000000".into(),
            intent: json!({
                "action": "read_database",
                "target": "users_table",
                "resource": "https://api.example.com/v1/users"
            }),
            valid_from: "2026-04-26T10:00:00Z".into(),
            valid_until: "2026-04-26T10:05:00Z".into(),
            reputation_score: Some(150),
            delegation_chain: None,
            credential_status: None,
        }
    }

    #[test]
    fn builds_expected_shape() {
        let vc = build_vouch_credential(&opts()).unwrap();
        assert_eq!(
            vc["type"],
            json!(["VerifiableCredential", "VouchCredential"])
        );
        assert_eq!(vc["credentialSubject"]["vouchVersion"], json!("1.0"));
        // reputationScore clamps to 100.
        assert_eq!(vc["credentialSubject"]["reputationScore"], json!(100));
    }

    #[test]
    fn rejects_missing_intent_fields() {
        let mut o = opts();
        o.intent = json!({ "action": "read", "target": "t" }); // no resource
        assert!(build_vouch_credential(&o).is_err());
    }

    #[test]
    fn sign_and_verify_within_window() {
        let seed = [5u8; 32];
        let proof_opts =
            BuildProofOptions::new("did:web:agent.example.com#key-1", "2026-04-26T10:00:00Z");
        let signed = sign_vouch_credential(&opts(), &seed, &proof_opts).unwrap();
        let pk = crate::keys::Ed25519KeyPair::from_seed(&seed).public_key();
        let r = verify(&signed, &pk, "2026-04-26T10:02:00Z", 30).unwrap();
        assert!(r.is_valid());
        // Expired.
        let r2 = verify(&signed, &pk, "2026-04-26T11:00:00Z", 30).unwrap();
        assert!(r2.proof_valid && !r2.time_valid);
    }

    fn signed_with(purpose: &str, vm: &str) -> Value {
        let seed = [5u8; 32];
        let mut proof_opts = BuildProofOptions::new(vm, "2026-04-26T10:00:00Z");
        proof_opts.proof_purpose = purpose.into();
        sign_vouch_credential(&opts(), &seed, &proof_opts).unwrap()
    }

    fn pk() -> [u8; 32] {
        crate::keys::Ed25519KeyPair::from_seed(&[5u8; 32]).public_key()
    }

    const NOW: &str = "2026-04-26T10:02:00Z";

    #[test]
    fn proof_must_be_an_assertion_by_the_issuer() {
        let ok = signed_with("assertionMethod", "did:web:agent.example.com#key-1");
        assert!(verify(&ok, &pk(), NOW, 30).unwrap().is_valid());
        let auth = signed_with("authentication", "did:web:agent.example.com#key-1");
        assert!(!verify(&auth, &pk(), NOW, 30).unwrap().proof_valid);
        let other = signed_with("assertionMethod", "did:web:other.example.com#key-1");
        assert!(!verify(&other, &pk(), NOW, 30).unwrap().proof_valid);
        let prefix = signed_with("assertionMethod", "did:web:agent.example.com.evil#key-1");
        assert!(!verify(&prefix, &pk(), NOW, 30).unwrap().proof_valid);
    }

    #[test]
    fn did_key_issuer_must_be_the_signing_key() {
        let seed = [6u8; 32];
        let kp = crate::keys::Ed25519KeyPair::from_seed(&seed);
        let did = kp.did_key();
        let mut o = opts();
        o.issuer_did = did.clone();
        let vm = format!("{did}#{}", did.trim_start_matches("did:key:"));
        let signed = sign_vouch_credential(
            &o,
            &seed,
            &BuildProofOptions::new(vm, "2026-04-26T10:00:00Z"),
        )
        .unwrap();
        assert!(verify(&signed, &kp.public_key(), NOW, 30)
            .unwrap()
            .is_valid());
        // The same credential re-signed by another key that claims the DID.
        let other = [7u8; 32];
        let vm = format!("{did}#{}", did.trim_start_matches("did:key:"));
        let impostor = sign_vouch_credential(
            &o,
            &other,
            &BuildProofOptions::new(vm, "2026-04-26T10:00:00Z"),
        )
        .unwrap();
        let other_pk = crate::keys::Ed25519KeyPair::from_seed(&other).public_key();
        assert!(!verify(&impostor, &other_pk, NOW, 30).unwrap().proof_valid);
    }

    #[test]
    fn vouch_version_and_resource_are_required() {
        let ok = signed_with("assertionMethod", "did:web:agent.example.com#key-1");
        for (path, value) in [
            ("vouchVersion", Value::Null),
            ("vouchVersion", json!("2.0")),
            ("vouchVersion", json!(1.0)),
        ] {
            let mut c = ok.clone();
            if value.is_null() {
                c["credentialSubject"].as_object_mut().unwrap().remove(path);
            } else {
                c["credentialSubject"][path] = value;
            }
            assert!(verify(&c, &pk(), NOW, 30).is_err(), "{path}");
        }
        for bad in [
            json!(""),
            json!("not a uri"),
            json!("users_table"),
            json!("https://x/a b"),
            json!("https://x/%zz"),
            json!("1http://x"),
            json!(42),
        ] {
            let mut c = ok.clone();
            c["credentialSubject"]["intent"]["resource"] = bad.clone();
            assert!(verify(&c, &pk(), NOW, 30).is_err(), "{bad}");
        }
        for good in [
            "https://api.example.com/v1/users",
            "urn:uuid:1",
            "postgresql://db.example/prod?sslmode=require",
            "mcp://server/tool",
        ] {
            assert!(is_uri(good), "{good}");
        }
    }

    #[test]
    fn window_rules() {
        let ok = signed_with("assertionMethod", "did:web:agent.example.com#key-1");
        // A skew outside 0..120 seconds is refused, never wrapped.
        for skew in [-1, 121, i64::MAX, i64::MIN] {
            assert!(verify(&ok, &pk(), NOW, skew).is_err(), "{skew}");
            assert!(verify_temporal(&ok, NOW, skew).is_err(), "{skew}");
        }
        // A naive or loose `now` is refused.
        for now in [
            "2026-04-26T10:02:00",
            "2026-04-26 10:02:00Z",
            "2026-04-26t10:02:00z",
        ] {
            assert!(verify_temporal(&ok, now, 30).is_err(), "{now}");
        }
        // Fractions count: one nanosecond past validUntil is expired at skew 0.
        assert!(verify_temporal(&ok, "2026-04-26T10:05:00Z", 0).unwrap());
        assert!(!verify_temporal(&ok, "2026-04-26T10:05:00.000000001Z", 0).unwrap());
        // An inverted window is never valid.
        let inverted =
            json!({"validFrom": "2026-04-26T10:05:00Z", "validUntil": "2026-04-26T10:00:00Z"});
        assert!(!verify_temporal(&inverted, "2026-04-26T10:02:00Z", 120).unwrap());
        // A proof past its own `expires` no longer speaks for the credential.
        let mut c = json!({"validFrom": "2026-04-26T10:00:00Z", "validUntil": "2026-04-26T10:05:00Z",
                           "proof": {"expires": "2026-04-26T10:01:00Z"}});
        assert!(!verify_temporal(&c, NOW, 30).unwrap());
        c["proof"]["expires"] = json!("2026-04-26T10:03:00Z");
        assert!(verify_temporal(&c, NOW, 30).unwrap());
        c["proof"]["expires"] = json!(5);
        assert!(verify_temporal(&c, NOW, 30).is_err());
    }

    #[test]
    fn proof_context_must_match_the_document() {
        let mut c = signed_with("assertionMethod", "did:web:agent.example.com#key-1");
        c["proof"]["@context"] = json!(["https://example.com/other"]);
        assert!(!verify(&c, &pk(), NOW, 30).unwrap().proof_valid);
    }

    #[test]
    fn issuer_object_is_bound_by_its_id() {
        let mut o = opts();
        o.issuer_did = "did:web:agent.example.com".into();
        let mut cred = build_vouch_credential(&o).unwrap();
        cred["issuer"] = json!({"id": "did:web:agent.example.com", "name": "Agent"});
        let signed = data_integrity::sign(
            &cred,
            &[5u8; 32],
            &BuildProofOptions::new("did:web:agent.example.com#key-1", "2026-04-26T10:00:00Z"),
        )
        .unwrap();
        assert!(verify(&signed, &pk(), NOW, 30).unwrap().is_valid());
        let mut bad = cred.clone();
        bad["issuer"] = json!(["did:web:agent.example.com"]);
        let signed = data_integrity::sign(
            &bad,
            &[5u8; 32],
            &BuildProofOptions::new("did:web:agent.example.com#key-1", "2026-04-26T10:00:00Z"),
        )
        .unwrap();
        assert!(!verify(&signed, &pk(), NOW, 30).unwrap().proof_valid);
    }
}
