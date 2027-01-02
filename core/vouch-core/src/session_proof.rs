//! The session proof: a call signed again by the agent's session key.
//!
//! A job pass from the card's vitals names the agent's session key. That key
//! is made in memory when the agent starts its session and is never saved.
//! Each call under a card counted at a vitals carries, beside the signed call
//! credential, one Data Integrity proof by that key:
//!
//! ```json
//! {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022",
//!  "verificationMethod": "did:key:<sessionKey>#<sessionKey>",
//!  "proofPurpose": "assertionMethod", "created": "...", "proofValue": "z..."}
//! ```
//!
//! By default the session proof is a list of two: that proof, and one of the
//! suite `mldsa44-jcs-2024` by the session's ML-DSA key, which the pass names
//! as `sessionMldsaKey`. Its method is `did:key:<sessionKey>#key-2`. Both are
//! made in memory for one session.
//!
//! Each signs the document `{"call": <the signed call credential, its proofs
//! included>}`, the eddsa-jcs-2022 way: SHA-256 of the JCS of the proof
//! options, then SHA-256 of the JCS of that document. So a copy of the
//! agent's DID key alone cannot make a call the guard takes: it also needs
//! the session key, which never leaves the running agent. A proof is bound to
//! one call credential, so it cannot be moved to another call.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use crate::data_integrity::{hash_data, CRYPTOSUITE_ID, PROOF_TYPE};
use crate::error::{CoreError, Result};
use crate::job::{JOB_PASS_SECONDS, JOB_SKEW_SECONDS};
use crate::keys::{self, Ed25519KeyPair};
use crate::multikey;
use crate::pq::MlDsaKeyPair;
use crate::record_proof::SecondProof;

/// The members of a session proof, sorted.
const MEMBERS: [&str; 6] = [
    "created",
    "cryptosuite",
    "proofPurpose",
    "proofValue",
    "type",
    "verificationMethod",
];

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

/// The verification method of a session key: `did:key:<key>#<key>`.
pub fn method_of(session_key: &str) -> String {
    format!("did:key:{session_key}#{session_key}")
}

/// The raw Ed25519 key of a session key (a Multikey), or None.
pub fn session_key_bytes(session_key: &str) -> Option<Vec<u8>> {
    let decoded = multikey::decode(session_key).ok()?;
    (decoded.algorithm == "Ed25519" && decoded.raw_key.len() == 32).then_some(decoded.raw_key)
}

/// The verification method of a session's ML-DSA key.
fn mldsa_method_of(session_key: &str) -> String {
    format!("did:key:{session_key}#key-2")
}

/// The raw key of a session's ML-DSA key (a "u" Multikey), or None.
pub fn session_mldsa_key_bytes(session_mldsa_key: &str) -> Option<Vec<u8>> {
    crate::decision::mldsa_key_from_json(&json!(session_mldsa_key))
}

fn document(call: &Value) -> Value {
    json!({ "call": call })
}

fn options(session_key: &str, created: &str) -> Map<String, Value> {
    let mut proof = Map::new();
    proof.insert("type".into(), json!(PROOF_TYPE));
    proof.insert("cryptosuite".into(), json!(CRYPTOSUITE_ID));
    proof.insert("created".into(), json!(created));
    proof.insert("verificationMethod".into(), json!(method_of(session_key)));
    proof.insert("proofPurpose".into(), json!("assertionMethod"));
    proof
}

/// The session key (a Multikey) of a session seed.
pub fn session_key_of(seed: &[u8]) -> Result<String> {
    let kp = Ed25519KeyPair::from_seed_slice(seed)?;
    multikey::encode_ed25519_public(&kp.public_key())
}

/// The session proof has two signatures, and this has no place for the ML-DSA
/// key: call [`build_with`].
pub fn build(call: &Value, _seed: &[u8], _created: &str) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); call);
    let _ = call;
    Err(crate::hybrid::needs_both_keys("build"))
}

/// The session proof of `call` (the signed call credential) by the session
/// key with this seed and the session's ML-DSA key, made at `created` (a
/// protocol time). With None it is the Ed25519 proof alone.
pub fn build_with(
    call: &Value,
    seed: &[u8],
    mldsa: Option<&MlDsaKeyPair>,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); call);
    if !call.is_object() {
        return Err(bad(
            "\"call\" must be the signed call credential, as an object",
        ));
    }
    crate::time::parse_protocol_time_ns(created)
        .map_err(|_| bad("\"created\" must be a protocol time"))?;
    let kp = Ed25519KeyPair::from_seed_slice(seed)?;
    let session_key = multikey::encode_ed25519_public(&kp.public_key())?;
    if let Some(key) = mldsa {
        let second = crate::hybrid::PqSigner {
            key,
            verification_method: &mldsa_method_of(&session_key),
        };
        return crate::hybrid::build_proof_set(
            &document(call),
            seed,
            &method_of(&session_key),
            Some(second),
            None,
            created,
        );
    }
    let mut proof = options(&session_key, created);
    let input = hash_data(&document(call), &proof)?;
    let signature = kp.sign(&input);
    proof.insert(
        "proofValue".into(),
        json!(format!("z{}", bs58::encode(signature).into_string())),
    );
    Ok(Value::Object(proof))
}

/// [`problem_with`] for a caller that has no ML-DSA key: both signatures are
/// asked for, so it never holds.
pub fn problem(proof: &Value, call: &Value, session_key: &str, now_s: i64) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); proof, call);
    problem_with(proof, call, session_key, None, SecondProof::Required, now_s)
}

/// Why `proof` is not the session's proof of `call` at `now_s` (Unix
/// seconds), or None when it holds. The proof must be made within the life of
/// a job pass: at most [`JOB_PASS_SECONDS`] before now, and at most
/// [`JOB_SKEW_SECONDS`] after. `session_mldsa_key` is what the verified pass
/// names. With [`SecondProof::Skipped`] the Ed25519 proof alone is checked.
pub fn problem_with(
    proof: &Value,
    call: &Value,
    session_key: &str,
    session_mldsa_key: Option<&str>,
    second: SecondProof,
    now_s: i64,
) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); proof, call);
    let (first, mldsa) = match proof {
        Value::Array(set) => {
            let Some(found) = crate::hybrid::set_members(set).filter(|m| m.slhdsa128.is_none())
            else {
                return Some("the session proof is not one Ed25519 and one ML-DSA proof".into());
            };
            (found.eddsa, found.mldsa)
        }
        one => (one, None),
    };
    if second == SecondProof::Required && mldsa.is_none() {
        return Some(ONE_SIGNATURE.into());
    }
    if let Some(why) = first_problem(first, call, session_key, now_s) {
        return Some(why);
    }
    if second == SecondProof::Skipped {
        return None;
    }
    let Some(key) = session_mldsa_key.and_then(session_mldsa_key_bytes) else {
        return Some(NO_SESSION_MLDSA_KEY.into());
    };
    let options_ok = mldsa.and_then(Value::as_object).is_some_and(|m| {
        let mut names: Vec<&str> = m.keys().map(String::as_str).collect();
        names.sort_unstable();
        names == MEMBERS
            && m.get("created") == first.get("created")
            && m.get("verificationMethod").and_then(Value::as_str)
                == Some(mldsa_method_of(session_key).as_str())
    });
    let raw = session_key_bytes(session_key)?;
    let mut signed = document(call);
    signed["proof"] = proof.clone();
    let did = format!("did:key:{session_key}");
    if options_ok
        && matches!(
            crate::hybrid::verify_dual_signed_by(&signed, &did, &raw, &key),
            Ok(true)
        )
    {
        return None;
    }
    Some("the session proof's ML-DSA signature does not hold for this call".into())
}

/// The refusal of a session proof with one signature.
pub const ONE_SIGNATURE: &str = "post_quantum_required: the session proof has one signature and \
     needs two. Update the agent, or set credential.requirePostQuantum to false on this side";
/// The refusal of a pass that names no ML-DSA session key.
pub const NO_SESSION_MLDSA_KEY: &str = "mldsa_key_missing: the pass names no sessionMldsaKey, so \
     the second signature cannot be checked. Update the agent and the vitals service, or set \
     credential.requirePostQuantum to false on this side";

fn first_problem(proof: &Value, call: &Value, session_key: &str, now_s: i64) -> Option<String> {
    let Some(members) = proof.as_object() else {
        return Some("the session proof is not an object".into());
    };
    let mut names: Vec<&str> = members.keys().map(String::as_str).collect();
    names.sort_unstable();
    if names != MEMBERS {
        return Some(format!(
            "a session proof holds exactly: {}",
            MEMBERS.join(", ")
        ));
    }
    let text = |name: &str| members.get(name).and_then(Value::as_str);
    if text("type") != Some(PROOF_TYPE)
        || text("cryptosuite") != Some(CRYPTOSUITE_ID)
        || text("proofPurpose") != Some("assertionMethod")
    {
        return Some("the session proof is not an eddsa-jcs-2022 assertion proof".into());
    }
    let Some(key) = session_key_bytes(session_key) else {
        return Some("the job pass's session key is not an Ed25519 Multikey".into());
    };
    if text("verificationMethod") != Some(method_of(session_key).as_str()) {
        return Some("the session proof is by another key than the pass's session key".into());
    }
    let Some(created) = text("created") else {
        return Some("the session proof has no time".into());
    };
    let Ok(made_ns) = crate::time::parse_protocol_time_ns(created) else {
        return Some("the session proof's time is not a protocol time".into());
    };
    let made = (made_ns / 1_000_000_000) as i64;
    if made > now_s + JOB_SKEW_SECONDS {
        return Some("the session proof was made in the future".into());
    }
    if now_s - made > JOB_PASS_SECONDS + JOB_SKEW_SECONDS {
        return Some("the session proof is older than a job pass lasts".into());
    }
    if !call.is_object() {
        return Some("there is no signed call for the session proof".into());
    }
    let Some(signature) =
        text("proofValue").and_then(|v| crate::data_integrity::decode_ed25519_proof_value(v).ok())
    else {
        return Some("the session proof's value is not an Ed25519 signature".into());
    };
    let mut unsigned = members.clone();
    unsigned.remove("proofValue");
    let Ok(input) = hash_data(&document(call), &unsigned) else {
        return Some("the signed call cannot be read".into());
    };
    match keys::verify(&key, &input, &signature) {
        Ok(true) => None,
        _ => Some("the session proof does not hold for this call".into()),
    }
}

fn seed_of(value: Option<&Value>) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    value
        .and_then(Value::as_str)
        .filter(|s| s.len() == 64 && s.is_ascii())
        .and_then(|s| {
            (0..32)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>()
        })
        .map(zeroize::Zeroizing::new)
        .ok_or_else(|| bad("\"sessionSeed\" must be 64 hex digits"))
}

/// Whether `value` has the shape of a session proof: one proof, or the list
/// of two proofs. The proofs themselves are checked later.
pub(crate) fn is_proof(value: &Value) -> bool {
    value.is_object()
        || value
            .as_array()
            .is_some_and(|a| a.len() == 2 && a.iter().all(Value::is_object))
}

/// `job.sessionProofBuild`: `{call, sessionSeed, created, mldsaSecretKey?,
/// mldsaPublicKey?, postQuantum?}` to `{sessionProof, sessionKey,
/// sessionMldsaKey?}`. The seed is the session key's Ed25519 seed, 64 hex
/// digits, and the ML-DSA key pair is the session's own, in standard base64.
/// Without the pair, `postQuantum` false makes the Ed25519 proof alone.
pub fn build_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = crate::rule_request::object(
        request,
        &[
            "fn",
            "call",
            "sessionSeed",
            "created",
            "mldsaSecretKey",
            "mldsaPublicKey",
            "postQuantum",
        ],
    )?;
    let seed = seed_of(m.get("sessionSeed"))?;
    let mldsa = crate::hybrid::record_signer(request, true)?;
    let created = m
        .get("created")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"created\" must be a protocol time"))?;
    let call = m.get("call").unwrap_or(&Value::Null);
    let mut answer = json!({
        "sessionProof": build_with(call, &seed, mldsa.as_ref(), created)?,
        "sessionKey": session_key_of(&seed)?,
    });
    if let Some(pair) = &mldsa {
        answer["sessionMldsaKey"] = json!(multikey::encode_mldsa_public(&pair.public_key())?);
    }
    Ok(answer)
}

/// `job.sessionProofVerify`: `{sessionProof, call, sessionKey,
/// sessionMldsaKey?, requirePostQuantum?, now}` to `{ok, problem}`.
pub fn verify_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = crate::rule_request::object(
        request,
        &[
            "fn",
            "sessionProof",
            "call",
            "sessionKey",
            "sessionMldsaKey",
            "requirePostQuantum",
            "now",
        ],
    )?;
    let now = m
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"now\" must be a protocol time"))?;
    let now_s = (crate::time::parse_protocol_time_ns(now)
        .map_err(|_| bad("\"now\" must be a protocol time"))?
        / 1_000_000_000) as i64;
    let session_key = m
        .get("sessionKey")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"sessionKey\" must be a Multikey"))?;
    let why = problem_with(
        m.get("sessionProof").unwrap_or(&Value::Null),
        m.get("call").unwrap_or(&Value::Null),
        session_key,
        m.get("sessionMldsaKey").and_then(Value::as_str),
        SecondProof::from_json(m.get("requirePostQuantum"))?,
        now_s,
    );
    Ok(json!({"ok": why.is_none(), "problem": why}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7u8; 32];
    const OTHER: [u8; 32] = [9u8; 32];
    const T0: &str = "2026-12-29T10:00:00Z";
    const T0_S: i64 = 1_798_538_400;

    /// One Ed25519 proof, and its check.
    fn build(call: &Value, seed: &[u8], created: &str) -> Result<Value> {
        build_with(call, seed, None, created)
    }

    fn problem(proof: &Value, call: &Value, key: &str, now_s: i64) -> Option<String> {
        problem_with(proof, call, key, None, SecondProof::Skipped, now_s)
    }

    // Makes fresh ML-DSA keys, which a no_std build has no randomness for.
    #[cfg(feature = "std")]
    #[test]
    fn both_signatures_are_asked_for() {
        use crate::pq::MlDsaLevel;
        let key = session_key_of(&SEED).unwrap();
        let own = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        let named = multikey::encode_mldsa_public(&own.public_key()).unwrap();
        let other = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        let both = |proof: &Value, call: &Value, named: Option<&str>| {
            problem_with(proof, call, &key, named, SecondProof::Required, T0_S)
        };
        let proof = build_with(&call("n1"), &SEED, Some(&own), T0).unwrap();
        assert_eq!(both(&proof, &call("n1"), Some(&named)), None);
        assert_eq!(problem(&proof, &call("n1"), &key, T0_S), None);
        // Another call, a pass that names no ML-DSA key, and one signature.
        assert!(both(&proof, &call("n2"), Some(&named)).is_some());
        let why = both(&proof, &call("n1"), None).unwrap();
        assert!(why.starts_with("mldsa_key_missing: "), "{why}");
        for one in [&proof[0], &json!([proof[0]]), &json!([])] {
            assert!(both(one, &call("n1"), Some(&named)).is_some());
        }
        let why = both(&proof[0], &call("n1"), Some(&named)).unwrap();
        assert!(why.starts_with("post_quantum_required: "), "{why}");
        // The second signature by another ML-DSA key than the pass names.
        let forged = build_with(&call("n1"), &SEED, Some(&other), T0).unwrap();
        assert!(both(&forged, &call("n1"), Some(&named)).is_some());
        // Two proofs of two calls, or of two times.
        let moved = build_with(&call("n2"), &SEED, Some(&own), T0).unwrap();
        assert!(both(&json!([proof[0], moved[1]]), &call("n1"), Some(&named)).is_some());
        let later = build_with(&call("n1"), &SEED, Some(&own), "2026-12-29T10:00:01Z").unwrap();
        assert!(both(&json!([proof[0], later[1]]), &call("n1"), Some(&named)).is_some());
        // The function of 5.0.0 never makes one signature.
        assert!(super::build(&call("n1"), &SEED, T0).is_err());
        assert!(super::problem(&proof[0], &call("n1"), &key, T0_S).is_some());
    }

    fn call(nonce: &str) -> Value {
        json!({"type": ["VerifiableCredential"], "credentialSubject": {"nonce": nonce},
               "proof": [{"type": "DataIntegrityProof", "proofValue": "zabc"}]})
    }

    #[test]
    fn the_time_constant_is_right() {
        assert_eq!(crate::time::iso_to_epoch_seconds(T0).unwrap(), T0_S);
    }

    #[test]
    fn a_proof_holds_for_its_call_and_key() {
        let key = session_key_of(&SEED).unwrap();
        let proof = build(&call("n1"), &SEED, T0).unwrap();
        assert_eq!(problem(&proof, &call("n1"), &key, T0_S), None);
        assert_eq!(proof["verificationMethod"], json!(method_of(&key)));
    }

    #[test]
    fn a_proof_moved_to_another_call_is_refused() {
        let key = session_key_of(&SEED).unwrap();
        let proof = build(&call("n1"), &SEED, T0).unwrap();
        assert!(problem(&proof, &call("n2"), &key, T0_S).is_some());
        // Taking a proof off the call breaks it too: the proofs are signed.
        let mut stripped = call("n1");
        stripped["proof"] = json!([]);
        assert!(problem(&proof, &stripped, &key, T0_S).is_some());
    }

    #[test]
    fn a_proof_by_another_key_is_refused() {
        let key = session_key_of(&SEED).unwrap();
        let forged = build(&call("n1"), &OTHER, T0).unwrap();
        assert!(problem(&forged, &call("n1"), &key, T0_S).is_some());
        // The other key's proof with the method changed to the pass's key.
        let mut relabeled = forged.clone();
        relabeled["verificationMethod"] = json!(method_of(&key));
        assert!(problem(&relabeled, &call("n1"), &key, T0_S).is_some());
    }

    #[test]
    fn an_old_or_future_proof_is_refused() {
        let key = session_key_of(&SEED).unwrap();
        let proof = build(&call("n1"), &SEED, T0).unwrap();
        assert_eq!(problem(&proof, &call("n1"), &key, T0_S + 35), None);
        assert!(problem(&proof, &call("n1"), &key, T0_S + 36).is_some());
        assert_eq!(problem(&proof, &call("n1"), &key, T0_S - 5), None);
        assert!(problem(&proof, &call("n1"), &key, T0_S - 6).is_some());
    }

    #[test]
    fn a_proof_with_another_shape_is_refused() {
        let key = session_key_of(&SEED).unwrap();
        let proof = build(&call("n1"), &SEED, T0).unwrap();
        let mut extra = proof.clone();
        extra["domain"] = json!("x");
        assert!(problem(&extra, &call("n1"), &key, T0_S).is_some());
        let mut suite = proof.clone();
        suite["cryptosuite"] = json!("eddsa-rdfc-2022");
        assert!(problem(&suite, &call("n1"), &key, T0_S).is_some());
        assert!(problem(&json!([proof]), &call("n1"), &key, T0_S).is_some());
        assert!(problem(&proof, &call("n1"), "not-a-key", T0_S).is_some());
    }
}
