//! Whether the reasons given for an action hold up.
//!
//! A reasoned action carries a digest of its justification: the action and
//! the evidence for it, each piece of evidence named by a reference and fixed
//! by its hash. Later the agent shows the justification itself. This checks,
//! in order:
//!
//! 1. The credential is a `ReasonedActionCredential` (`not_reasoned_action`)
//!    signed under the key given by its own issuer (`invalid_proof`), with
//!    two proofs: Ed25519 under `publicKey` and ML-DSA under
//!    `mldsaPublicKey`. A credential with the Ed25519 proof alone is refused
//!    unless `requirePostQuantum` is false and no ML-DSA key is given. Its
//!    times and any escrow receipt are checked by `checkReasonedAction`.
//! 2. It carries a commitment (`missing_commitment`), and the justification
//!    shown hashes to it (`justification_digest_mismatch`).
//! 3. The justification is for the action in the credential, down to the last
//!    member (`justification_intent_mismatch`).
//! 4. It names evidence (`unanchored_claim`), and each piece is found
//!    (`evidence_unresolved`) and has the hash written for it
//!    (`evidence_hash_mismatch`).
//!
//! The library never fetches anything. When the first three checks pass and
//! no `artifacts` are given, the answer is `{"ask": {"refs": [...]}}`: the
//! references to fetch. The host fetches them and asks again with the same
//! request and `artifacts`, one entry per reference: `{"text": ...}`,
//! `{"json": ...}`, `{"bytesB64": ...}`, or null when it could not be fetched.
//! Every other answer is `{"ok", "reason"}`.
//!
//! The credential and the justification are given as JSON text, so no number
//! changes on the way. A did:key issuer's proof must be made with the key its
//! DID holds.

use serde_json::{json, Map, Value};

use crate::error::Result;
use crate::reasoning::{
    is_for_action, REASONED_ACTION_TYPE, REASON_EVIDENCE_HASH_MISMATCH, REASON_EVIDENCE_UNRESOLVED,
    REASON_INVALID_PROOF, REASON_JUSTIFICATION_DIGEST_MISMATCH, REASON_MISSING_COMMITMENT,
    REASON_NOT_REASONED_ACTION, REASON_UNANCHORED_CLAIM,
};
use crate::rule_request::{get, has_type, obj, object, present, record_text, refused, too_deep};
use crate::signed_record::{required_key, Key};

pub use crate::reasoning::REASON_JUSTIFICATION_INTENT_MISMATCH;

/// What the check comes to: a reason (None is a yes), or the references the
/// host must fetch first.
enum Outcome {
    Done(Option<&'static str>),
    Ask(Vec<String>),
}

/// The credential is a reasoned action whose proofs name a key of its issuer
/// and holds under `key`. A did:key issuer signs only with its own key.
fn signed(
    credential: &Value,
    key: &Key,
    rule: crate::hybrid::RecordRule<'_>,
) -> core::result::Result<(), &'static str> {
    if !has_type(credential, REASONED_ACTION_TYPE) {
        return Err(REASON_NOT_REASONED_ACTION);
    }
    let Key::Usable(raw) = key else {
        return Err(REASON_INVALID_PROOF);
    };
    let named = match (
        crate::credentials::issuer_did(credential),
        credential.get("proof"),
    ) {
        (Some(did), Some(_)) => {
            crate::reasoning::proofs_bound(credential)
                && crate::signed_record::did_key_allows(did, raw)
        }
        _ => false,
    };
    if !named
        || too_deep(credential)
        || !matches!(
            crate::hybrid::verify_record(credential, raw.as_slice(), rule),
            Ok(true)
        )
    {
        return Err(REASON_INVALID_PROOF);
    }
    Ok(())
}

/// The hash of one fetched artifact. `Ok(None)`: it could not be fetched.
/// `Ok(Some(None))`: it has no hash (an artifact that is neither text nor a
/// JSON object). A form the host should not send is an error.
fn artifact_hash(form: Option<&Value>) -> Result<Option<Option<String>>> {
    let refusal = || refused("each artifact is null, {\"text\"}, {\"json\"} or {\"bytesB64\"}");
    let Some(form) = form.filter(|f| !f.is_null()) else {
        return Ok(None);
    };
    let members = form
        .as_object()
        .filter(|m| m.len() == 1)
        .ok_or_else(refusal)?;
    let (kind, value) = members.iter().next().ok_or_else(refusal)?;
    match (kind.as_str(), value) {
        ("text", Value::String(_)) => Ok(Some(crate::reasoning::artifact_digest(value).ok())),
        ("json", Value::Null) => Ok(None),
        ("json", _) => Ok(Some(crate::reasoning::artifact_digest(value).ok())),
        ("bytesB64", Value::String(text)) => {
            use base64::{engine::general_purpose::STANDARD, Engine};
            let bytes = STANDARD.decode(text).map_err(|_| refusal())?;
            Ok(Some(Some(crate::reasoning::artifact_digest_bytes(&bytes))))
        }
        _ => Err(refusal()),
    }
}

fn check(
    justification: &Value,
    credential: &Value,
    key: &Key,
    rule: crate::hybrid::RecordRule<'_>,
    artifacts: Option<&Map<String, Value>>,
) -> Result<Outcome> {
    if let Err(reason) = signed(credential, key, rule) {
        return Ok(Outcome::Done(Some(reason)));
    }
    let subject = obj(credential, &["credentialSubject"]);
    let committed = get(subject, "justification")
        .and_then(|j| j.get("commitment"))
        .and_then(|c| c.get("digest"))
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty());
    let Some(committed) = committed else {
        return Ok(Outcome::Done(Some(REASON_MISSING_COMMITMENT)));
    };
    let shown = justification
        .is_object()
        .then(|| crate::reasoning::justification_digest(justification).ok())
        .flatten();
    if shown.as_deref() != Some(committed) {
        return Ok(Outcome::Done(Some(REASON_JUSTIFICATION_DIGEST_MISMATCH)));
    }
    if !is_for_action(justification, get(subject, "intent")) {
        return Ok(Outcome::Done(Some(REASON_JUSTIFICATION_INTENT_MISMATCH)));
    }
    let anchors = match justification.get("evidenceAnchors") {
        Some(Value::Array(anchors)) if !anchors.is_empty() => anchors,
        _ => return Ok(Outcome::Done(Some(REASON_UNANCHORED_CLAIM))),
    };
    // Anchors are checked in order, and the first without a reference that
    // can be fetched stops the check.
    let refs: Vec<Option<&str>> = anchors
        .iter()
        .map(|a| a.get("ref").and_then(Value::as_str))
        .collect();
    let Some(artifacts) = artifacts else {
        let mut ask: Vec<String> = Vec::new();
        for reference in refs.iter().map_while(|r| *r) {
            if !ask.iter().any(|known| known == reference) {
                ask.push(reference.to_string());
            }
        }
        return Ok(if ask.is_empty() {
            Outcome::Done(Some(REASON_EVIDENCE_UNRESOLVED))
        } else {
            Outcome::Ask(ask)
        });
    };
    for (anchor, reference) in anchors.iter().zip(refs) {
        let Some(reference) = reference else {
            return Ok(Outcome::Done(Some(REASON_EVIDENCE_UNRESOLVED)));
        };
        let Some(hash) = artifact_hash(artifacts.get(reference))? else {
            return Ok(Outcome::Done(Some(REASON_EVIDENCE_UNRESOLVED)));
        };
        let expected = anchor.get("evidenceHash").and_then(Value::as_str);
        if hash.is_none() || hash.as_deref() != expected {
            return Ok(Outcome::Done(Some(REASON_EVIDENCE_HASH_MISMATCH)));
        }
    }
    Ok(Outcome::Done(None))
}

/// `{"justification": text, "credential": text, "publicKey",
/// "mldsaPublicKey"?, "requirePostQuantum"?, "artifacts"? {ref: form | null}}` to `{"ask": {"refs"}}` or `{"ok", "reason"}`. See the
/// module text for the checks and the forms. `ok` is true only when there is
/// no reason. A request that cannot be used is an error.
pub(crate) fn verify_justification_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let r = object(
        request,
        &[
            "fn",
            "justification",
            "credential",
            "publicKey",
            "mldsaPublicKey",
            "requirePostQuantum",
            "artifacts",
        ],
    )?;
    let justification =
        record_text(r, "justification")?.ok_or_else(|| refused("justification is required"))?;
    let credential =
        record_text(r, "credential")?.ok_or_else(|| refused("credential is required"))?;
    let key = required_key(r, "publicKey")?;
    let mldsa = crate::hybrid::mldsa_public_of(request, "mldsaPublicKey")?;
    let rule = crate::hybrid::RecordRule {
        require_post_quantum: crate::hybrid::require_post_quantum_of(request)?,
        mldsa_public: mldsa.as_deref(),
    };
    let artifacts = match present(r, "artifacts") {
        None => None,
        Some(Value::Object(artifacts)) => Some(artifacts),
        Some(_) => {
            return Err(refused(
                "artifacts must map each reference to what was fetched",
            ))
        }
    };
    Ok(
        match check(&justification, &credential, &key, rule, artifacts)? {
            Outcome::Ask(refs) => json!({"ask": {"refs": refs}}),
            Outcome::Done(reason) => {
                let ok = reason.is_none();
                json!({"ok": ok, "reason": reason})
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    const AGENT: &str = "did:web:agent.example";

    fn ml() -> &'static crate::pq::MlDsaKeyPair {
        static KEY: std::sync::OnceLock<crate::pq::MlDsaKeyPair> = std::sync::OnceLock::new();
        KEY.get_or_init(|| crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap())
    }

    fn ml_key() -> String {
        crate::multikey::encode_mldsa_public(&ml().public_key()).unwrap()
    }

    fn reasoning(request: Value) -> Value {
        crate::reasoning_json::rules_at(&request, "2026-12-24T10:00:00Z").unwrap()
    }

    fn anchor(claim: &str, reference: &str, evidence: Value) -> Value {
        reasoning(
            json!({"fn": "evidenceAnchor", "claim": claim, "reference": reference,
                         "evidence": evidence, "anchorType": "record"}),
        )
    }

    /// A signed action, its justification, and the right artifacts.
    fn case() -> (Value, Value, Value) {
        let intent = json!({"action": "pay", "target": "account:9911"});
        let anchors = json!([
            anchor("the owner asked", "urn:msg:42", json!({"text": "pay it"})),
            anchor(
                "the invoice is due",
                "urn:note:7",
                json!("invoice 7 is due")
            ),
        ]);
        let justification =
            reasoning(json!({"fn": "buildJustification", "intent": intent, "anchors": anchors}));
        let credential = reasoning(json!({
            "fn": "signReasonedAction", "seed": STANDARD.encode([5u8; 32]), "issuerDid": AGENT,
            "verificationMethod": format!("{AGENT}#key-1"), "intent": intent,
            "justification": justification, "validFrom": "2026-12-24T10:00:00Z",
            "credentialId": "urn:uuid:1",
            "mldsaSecretKey": STANDARD.encode(&*ml().secret_key()),
            "mldsaPublicKey": STANDARD.encode(ml().public_key()),
        }));
        let artifacts = json!({"urn:msg:42": {"json": {"text": "pay it"}},
                               "urn:note:7": {"text": "invoice 7 is due"}});
        (justification, credential, artifacts)
    }

    fn key() -> String {
        STANDARD.encode(crate::keys::Ed25519KeyPair::from_seed(&[5u8; 32]).public_key())
    }

    fn ask(justification: &Value, credential: &Value, artifacts: Value) -> Value {
        verify_justification_json(&json!({
            "fn": "verifyJustification", "justification": justification.to_string(),
            "credential": credential.to_string(), "publicKey": key(), "artifacts": artifacts,
            "mldsaPublicKey": ml_key(),
        }))
        .unwrap_or_else(|e| json!({"error": e.to_string()}))
    }

    fn reason(answer: &Value) -> Value {
        assert_eq!(answer["ok"], json!(answer["reason"].is_null()));
        answer["reason"].clone()
    }

    #[test]
    fn the_host_is_asked_then_the_evidence_is_checked() {
        let (j, c, artifacts) = case();
        let first = ask(&j, &c, Value::Null);
        assert_eq!(
            first,
            json!({"ask": {"refs": ["urn:msg:42", "urn:note:7"]}})
        );
        assert!(first.get("ok").is_none());
        assert_eq!(reason(&ask(&j, &c, artifacts.clone())), Value::Null);
        let mut missing = artifacts.clone();
        missing["urn:note:7"] = Value::Null;
        assert_eq!(
            reason(&ask(&j, &c, missing)),
            json!(REASON_EVIDENCE_UNRESOLVED)
        );
        let mut changed = artifacts;
        changed["urn:note:7"] = json!({"text": "invoice 8 is due"});
        assert_eq!(
            reason(&ask(&j, &c, changed)),
            json!(REASON_EVIDENCE_HASH_MISMATCH)
        );
    }

    #[test]
    fn the_signature_comes_before_anything_is_fetched() {
        let (j, mut c, _) = case();
        c["credentialSubject"]["intent"]["target"] = json!("account:1");
        assert_eq!(
            reason(&ask(&j, &c, Value::Null)),
            json!(REASON_INVALID_PROOF)
        );
        let (j, c, _) = case();
        let other = verify_justification_json(&json!({
            "fn": "verifyJustification", "justification": j.to_string(),
            "credential": c.to_string(),
            "publicKey": STANDARD.encode(crate::keys::Ed25519KeyPair::from_seed(&[6u8; 32]).public_key()),
        }))
        .unwrap();
        assert_eq!(reason(&other), json!(REASON_INVALID_PROOF));
    }

    #[test]
    fn both_proofs_are_needed_by_default() {
        let (j, c, artifacts) = case();
        let without = |extra: Value| {
            let mut request = json!({
                "fn": "verifyJustification", "justification": j.to_string(),
                "credential": c.to_string(), "publicKey": key(), "artifacts": artifacts,
            });
            for (k, v) in extra.as_object().unwrap() {
                request[k] = v.clone();
            }
            reason(&verify_justification_json(&request).unwrap())
        };
        // No ML-DSA key: the proof set cannot be checked.
        assert_eq!(without(json!({})), json!(REASON_INVALID_PROOF));
        // The Ed25519 proof alone is refused, unless the verifier opts out.
        let mut alone = c.clone();
        alone["proof"] = c["proof"][0].clone();
        let request = |cred: &Value, extra: Value| {
            let mut r = json!({
                "fn": "verifyJustification", "justification": j.to_string(),
                "credential": cred.to_string(), "publicKey": key(), "artifacts": artifacts,
            });
            for (k, v) in extra.as_object().unwrap() {
                r[k] = v.clone();
            }
            reason(&verify_justification_json(&r).unwrap())
        };
        assert_eq!(request(&alone, json!({})), json!(REASON_INVALID_PROOF));
        assert_eq!(
            request(&alone, json!({"requirePostQuantum": false})),
            Value::Null
        );
        // A known ML-DSA key always needs its proof.
        assert_eq!(
            request(
                &alone,
                json!({"requirePostQuantum": false, "mldsaPublicKey": ml_key()})
            ),
            json!(REASON_INVALID_PROOF)
        );
    }

    #[test]
    fn a_justification_for_another_action_is_refused() {
        let (mut j, c, artifacts) = case();
        j["intent"]["target"] = json!("account:1");
        // A changed justification no longer hashes to the commitment.
        assert_eq!(
            reason(&ask(&j, &c, artifacts)),
            json!(REASON_JUSTIFICATION_DIGEST_MISMATCH)
        );
        let named = |intent: Value| json!({ "intent": intent });
        assert!(!is_for_action(
            &named(json!({"a": 2})),
            Some(&json!({"a": 1}))
        ));
        assert!(!is_for_action(&named(json!([1])), Some(&json!([1]))));
        assert!(!is_for_action(&named(json!({})), None));
        assert!(is_for_action(
            &named(json!({"b": 2, "a": 1})),
            Some(&json!({"a": 1, "b": 2}))
        ));
    }

    #[test]
    fn a_bad_form_is_an_error_never_a_yes() {
        let (j, c, _) = case();
        for form in [
            json!({"text": 5}),
            json!({"bytes": "aa"}),
            json!({"text": "a", "json": {}}),
            json!("pay it"),
            json!({"bytesB64": "%%"}),
        ] {
            let answer = ask(&j, &c, json!({"urn:msg:42": form, "urn:note:7": null}));
            assert!(answer.get("error").is_some(), "{form}: {answer}");
        }
        assert!(ask(&j, &c, json!([])).get("error").is_some());
        let extra = verify_justification_json(&json!({
            "fn": "verifyJustification", "justification": j.to_string(),
            "credential": c.to_string(), "publicKey": key(), "resolver": true,
        }));
        assert!(extra.is_err());
        let as_object = verify_justification_json(&json!({
            "fn": "verifyJustification", "justification": j, "credential": c.to_string(),
            "publicKey": key(),
        }));
        assert!(as_object.is_err());
    }
}
