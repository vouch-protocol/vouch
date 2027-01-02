//! WASM bindings for the Vouch Protocol core.
//!
//! A thin wasm-bindgen layer over `vouch-core`. Binary values (keys, messages,
//! signatures) cross the JS boundary as base64 strings; credentials and proofs
//! cross as JSON strings. Every function delegates to the canonical core, so the
//! browser/Node output is byte-identical to the native and other-language SDKs.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

use vouch_core::attenuation::MAX_SAFE_INTEGER;
use vouch_core::record_proof::SecondProof;
use vouch_core::{
    authority_state, credentials, data_integrity, delegation, hybrid, keys, lineage, multikey, pq,
    reasoning, robotics_json as rjson, status_list, threshold_json,
};

// --------------------------------------------------------------------------
// small helpers
// --------------------------------------------------------------------------

fn b64d(s: &str) -> Result<Vec<u8>, JsError> {
    STANDARD
        .decode(s)
        .map_err(|e| JsError::new(&format!("base64: {e}")))
}
fn b64e(b: &[u8]) -> String {
    STANDARD.encode(b)
}
// The JavaScript clock. A browser gives WebAssembly no system clock, so the
// did:webvh logs a credential verification uses are checked against Date.now(),
// as the reference checks them against the time now (never the credential's).
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = Date, js_name = now)]
    fn date_now() -> f64;
}

/// The clock did:webvh logs are checked against: Date.now() in WebAssembly,
/// the system clock in a native build of this crate.
fn log_clock() -> vouch_core::did_webvh::LogClock {
    #[cfg(target_arch = "wasm32")]
    {
        vouch_core::did_webvh::LogClock::At((date_now() as i128) * 1_000_000)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        vouch_core::did_webvh::LogClock::System
    }
}

/// The host clock as a protocol time, for robotics verifiers whose caller gives
/// no `now`: Date.now() in WebAssembly, the system clock in a native build of
/// this crate. The core never skips a window check for want of a clock.
fn host_now_iso() -> String {
    #[cfg(target_arch = "wasm32")]
    let secs = (date_now() / 1000.0).floor() as i64;
    #[cfg(not(target_arch = "wasm32"))]
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    vouch_core::time::epoch_seconds_to_iso(secs)
}

/// A caller's `now`, or the JavaScript clock when none is given.
fn now_or_host(now_iso: Option<String>) -> String {
    now_iso.unwrap_or_else(host_now_iso)
}

/// JSON text from the caller, read strictly: a key named twice in one object
/// is refused (readers disagree on which copy wins), as are NaN and Infinity.
fn parse(s: &str) -> Result<Value, JsError> {
    vouch_core::authority_state::parse_json_no_duplicates(s).map_err(|e| jerr(format!("json: {e}")))
}

/// A credential's JSON text, read strictly: a key named twice in one object
/// is refused (readers disagree on which copy wins), so the verifier and
/// whoever reads the credential after it see the same values.
fn parse_credential(s: &str) -> Result<Value, JsError> {
    vouch_core::authority_state::parse_json_no_duplicates(s).map_err(|e| jerr(format!("json: {e}")))
}
fn jerr<E: std::fmt::Display>(e: E) -> JsError {
    JsError::new(&vouch_core::error::plain_words(e.to_string()))
}

/// A clock skew from JavaScript: a number that is a whole count of seconds
/// from 0 to 120. Anything else (a string, a boolean, NaN, 30.5, 2^32 + 30)
/// is refused rather than coerced.
fn skew_arg(v: &JsValue) -> Result<i64, JsError> {
    let n = v
        .as_f64()
        .ok_or_else(|| JsError::new("clockSkewSeconds must be a number"))?;
    if !n.is_finite() || n.fract() != 0.0 || !(0.0..=120.0).contains(&n) {
        return Err(JsError::new(
            "clockSkewSeconds must be a whole number of seconds from 0 to 120",
        ));
    }
    Ok(n as i64)
}

/// A JavaScript number that is a whole number from `min` to `max`, or none.
/// A string, a boolean, an array, null, NaN, a fraction or a number out of
/// range (such as 2^32 + 3) gives none: it is never coerced or wrapped.
fn whole_in(v: &JsValue, min: i64, max: i64) -> Option<i64> {
    let n = v.as_f64()?;
    (n.is_finite() && n.fract() == 0.0 && n >= min as f64 && n <= max as f64).then_some(n as i64)
}

/// A whole number from JavaScript, from `min` to `max`, refused otherwise
/// with "{name} must be a whole number".
fn whole_arg(v: &JsValue, name: &str, min: i64, max: i64) -> Result<i64, JsError> {
    whole_in(v, min, max).ok_or_else(|| JsError::new(&format!("{name} must be a whole number")))
}

/// [`whole_arg`] for a number that may be left out: null or undefined is none.
fn opt_whole_arg(v: &JsValue, name: &str, min: i64, max: i64) -> Result<Option<i64>, JsError> {
    given(v).map(|v| whole_arg(v, name, min, max)).transpose()
}

/// A value that was given: none for null or undefined.
fn given(v: &JsValue) -> Option<&JsValue> {
    (!v.is_null() && !v.is_undefined()).then_some(v)
}

/// A 64-bit whole number from JavaScript: a BigInt in range, never a number,
/// a string or a boolean, and never wrapped into 64 bits.
fn bigint_arg<T: TryFrom<JsValue>>(v: &JsValue, name: &str) -> Result<T, JsError> {
    T::try_from(v.clone())
        .map_err(|_| JsError::new(&format!("{name} must be a whole number (a BigInt)")))
}

/// [`bigint_arg`] for a count that may be left out: null or undefined is none.
fn opt_bigint_arg<T: TryFrom<JsValue>>(v: &JsValue, name: &str) -> Result<Option<T>, JsError> {
    given(v).map(|v| bigint_arg(v, name)).transpose()
}

/// An authority epoch from JavaScript: a whole number from 0 to 2^53-1.
/// Anything else (a fraction, NaN, a negative, 2^32 + 5, a string, a
/// boolean, an array or null) is refused, never truncated or read as 0.
fn epoch_arg(v: &JsValue, name: &str) -> Result<i64, JsError> {
    whole_in(v, 0, authority_state::MAX_AUTHORITY_EPOCH)
        .ok_or_else(|| JsError::new(&format!("{name} must be a whole number from 0 to 2^53-1")))
}

/// An epoch that may be unknown: null or undefined is none, anything else
/// must pass [`epoch_arg`].
fn opt_epoch_arg(v: &JsValue, name: &str) -> Result<Option<i64>, JsError> {
    given(v).map(|v| epoch_arg(v, name)).transpose()
}

/// A flag from JavaScript: a real boolean, never a truthy or falsy value.
fn bool_arg(v: &JsValue, name: &str) -> Result<bool, JsError> {
    v.as_bool()
        .ok_or_else(|| JsError::new(&format!("{name} must be true or false")))
}

/// A flag that may be left out: null or undefined is none, any other value
/// must be a real boolean. `nullable` picks the refusal text: "true, false
/// or null" where null has its own meaning, "true or false" otherwise.
fn opt_bool_arg(v: &JsValue, name: &str, nullable: bool) -> Result<Option<bool>, JsError> {
    let Some(v) = given(v) else {
        return Ok(None);
    };
    v.as_bool().map(Some).ok_or_else(|| {
        JsError::new(&if nullable {
            format!("{name} must be true, false or null")
        } else {
            format!("{name} must be true or false")
        })
    })
}

// --------------------------------------------------------------------------
// Refusal help
// --------------------------------------------------------------------------

/// Help for a refusal reason (and its detail): one or two plain sentences on
/// what to do next. Returns undefined when the table has none. Fixed text.
#[wasm_bindgen(js_name = helpFor)]
pub fn help_for(reason: &str, detail: Option<String>) -> Option<String> {
    vouch_core::help::help_for(reason, detail.as_deref()).map(str::to_owned)
}

/// Help for an error a command or server prints, by its text and, when known,
/// its exit code. Always returns help: an exit code that is not a whole
/// number in 32 bits is left out, as Python and TypeScript do.
#[wasm_bindgen(js_name = helpForMessage)]
pub fn help_for_message(
    text: &str,
    #[wasm_bindgen(unchecked_param_type = "number | null | undefined")] exit_code: JsValue,
) -> String {
    let exit_code = whole_in(&exit_code, i32::MIN as i64, i32::MAX as i64).map(|c| c as i32);
    vouch_core::help::help_for_message(text, exit_code).to_owned()
}

/// The fixed code for a refusal reason (and its detail), such as
/// "scope_exceeds_parent" or "nonce_replay": one word, spelled the same in
/// every language. Returns undefined when the refusal has none.
#[wasm_bindgen(js_name = codeFor)]
pub fn code_for(reason: &str, detail: Option<String>) -> Option<String> {
    vouch_core::help::code_for(reason, detail.as_deref()).map(str::to_owned)
}

// --------------------------------------------------------------------------
// JCS
// --------------------------------------------------------------------------

/// RFC 8785 canonicalization of a JSON string.
#[wasm_bindgen]
pub fn canonicalize(json_str: &str) -> Result<String, JsError> {
    // JCS reads any JSON number (an integer past 64 bits as its nearest
    // double), so canonicalization keeps the plain reader.
    let value: Value = serde_json::from_str(json_str).map_err(|e| jerr(format!("json: {e}")))?;
    Ok(vouch_core::jcs::canonicalize_to_string(&value))
}

// --------------------------------------------------------------------------
// Ed25519 / multikey / did:key
// --------------------------------------------------------------------------

/// Generate an Ed25519 key pair. Returns {seed_b64, public_b64, multikey, did_key}.
#[wasm_bindgen(js_name = generateEd25519)]
pub fn generate_ed25519() -> Result<String, JsError> {
    let kp = keys::Ed25519KeyPair::generate().map_err(jerr)?;
    Ok(json!({
        "seed_b64": b64e(&kp.seed()),
        "public_b64": b64e(&kp.public_key()),
        "multikey": kp.public_multikey(),
        "did_key": kp.did_key(),
    })
    .to_string())
}

#[wasm_bindgen(js_name = ed25519Sign)]
pub fn ed25519_sign(seed_b64: &str, message_b64: &str) -> Result<String, JsError> {
    let kp = keys::Ed25519KeyPair::from_seed_slice(&b64d(seed_b64)?).map_err(jerr)?;
    Ok(b64e(&kp.sign(&b64d(message_b64)?)))
}

#[wasm_bindgen(js_name = ed25519Verify)]
pub fn ed25519_verify(
    public_b64: &str,
    message_b64: &str,
    signature_b64: &str,
) -> Result<bool, JsError> {
    keys::verify(
        &b64d(public_b64)?,
        &b64d(message_b64)?,
        &b64d(signature_b64)?,
    )
    .map_err(jerr)
}

#[wasm_bindgen(js_name = encodeEd25519Multikey)]
pub fn encode_ed25519_multikey(public_b64: &str) -> Result<String, JsError> {
    multikey::encode_ed25519_public(&b64d(public_b64)?).map_err(jerr)
}

/// The Multikey text (`u...`) of a raw ML-DSA public key in standard
/// base64, the form a check's `mldsaKeys` takes.
#[wasm_bindgen(js_name = encodeMldsaMultikey)]
pub fn encode_mldsa_multikey(public_b64: &str) -> Result<String, JsError> {
    multikey::encode_mldsa_public(&b64d(public_b64)?).map_err(jerr)
}

#[wasm_bindgen(js_name = decodeMultikey)]
pub fn decode_multikey(multikey_str: &str) -> Result<String, JsError> {
    let d = multikey::decode(multikey_str).map_err(jerr)?;
    Ok(json!({ "algorithm": d.algorithm, "raw_b64": b64e(&d.raw_key) }).to_string())
}

#[wasm_bindgen(js_name = didKeyFromEd25519)]
pub fn did_key_from_ed25519(public_b64: &str) -> Result<String, JsError> {
    keys::ed25519_to_did_key(&b64d(public_b64)?).map_err(jerr)
}

#[wasm_bindgen(js_name = ed25519FromDidKey)]
pub fn ed25519_from_did_key(did: &str) -> Result<String, JsError> {
    Ok(b64e(&keys::did_key_to_ed25519(did).map_err(jerr)?))
}

// --------------------------------------------------------------------------
// Data Integrity (eddsa-jcs-2022)
// --------------------------------------------------------------------------

#[wasm_bindgen(js_name = buildProof)]
pub fn build_proof(
    credential_json: &str,
    seed_b64: &str,
    verification_method: &str,
    created: &str,
) -> Result<String, JsError> {
    let opts = data_integrity::BuildProofOptions::new(verification_method, created);
    let proof =
        data_integrity::build_proof(&parse_credential(credential_json)?, &b64d(seed_b64)?, &opts)
            .map_err(jerr)?;
    Ok(proof.to_string())
}

/// Add one Ed25519 proof (eddsa-jcs-2022) to a finished credential and return
/// the signed credential as a JSON string. A proof already there is replaced.
#[wasm_bindgen(js_name = attachProof)]
pub fn attach_proof(
    credential_json: &str,
    seed_b64: &str,
    verification_method: &str,
    created: &str,
) -> Result<String, JsError> {
    let opts = data_integrity::BuildProofOptions::new(verification_method, created);
    let signed = data_integrity::sign(&parse_credential(credential_json)?, &b64d(seed_b64)?, &opts)
        .map_err(jerr)?;
    Ok(signed.to_string())
}

#[wasm_bindgen(js_name = verifyProof)]
pub fn verify_proof(credential_json: &str, public_b64: &str) -> Result<bool, JsError> {
    data_integrity::verify_proof(&parse_credential(credential_json)?, &b64d(public_b64)?)
        .map_err(jerr)
}

// --------------------------------------------------------------------------
// Credentials + verification (with temporal window)
// --------------------------------------------------------------------------

/// The trusted root a delegation chain must begin from, as the caller gave it:
/// a JSON array of DIDs, or a JSON object of DID to base64 Ed25519 key. The
/// keys of an object also resolve chain grants whose issuer is not a did:key.
struct TrustedRoot {
    dids: Vec<String>,
    keys: Option<std::collections::BTreeMap<String, Vec<u8>>>,
}

fn trusted_root_arg(json_text: &str) -> Result<TrustedRoot, JsError> {
    const SHAPE: &str =
        "trustedRoot must be a JSON array of DIDs or a JSON object of DID to base64 key";
    let value = vouch_core::authority_state::parse_json_no_duplicates(json_text)
        .map_err(|_| JsError::new(SHAPE))?;
    if value.is_object() {
        let keys = key_map(json_text, "trustedRoot")?;
        let dids = keys.keys().cloned().collect();
        return Ok(TrustedRoot {
            dids,
            keys: Some(keys),
        });
    }
    let dids: Vec<String> = serde_json::from_value(value).map_err(|_| JsError::new(SHAPE))?;
    Ok(TrustedRoot { dids, keys: None })
}

#[allow(clippy::too_many_arguments)]
fn verify_keys_verdict(
    credential_json: &str,
    public_b64: &str,
    mldsa_public_b64: Option<String>,
    slhdsa128_public_b64: Option<String>,
    now_iso: &str,
    clock_skew_seconds: i64,
    root: Option<&TrustedRoot>,
    grant_mldsa_keys_json: Option<String>,
    require_pq: bool,
) -> Result<String, JsError> {
    let ml = match mldsa_public_b64 {
        Some(s) => Some(b64d(&s)?),
        None => None,
    };
    let slh = match slhdsa128_public_b64 {
        Some(s) => Some(b64d(&s)?),
        None => None,
    };
    let grant_ml = grant_mldsa_keys_arg(grant_mldsa_keys_json)?;
    let opts = delegation::ChainOptions {
        trusted_root: root.map(|r| r.dids.as_slice()),
        grant_keys: root.and_then(|r| r.keys.as_ref()),
        mldsa_keys: grant_ml.as_ref(),
        require_pq,
        slhdsa128_key: slh.as_deref(),
        ..Default::default()
    };
    let (r, reason) = credentials::verify_with_keys(
        &parse_credential(credential_json)?,
        &b64d(public_b64)?,
        ml.as_deref(),
        now_iso,
        clock_skew_seconds,
        &opts,
    )
    .map_err(jerr)?;
    Ok(json!({
        "proofValid": r.proof_valid,
        "timeValid": r.time_valid,
        "chainValid": r.chain_valid,
        "valid": r.is_valid(),
        "chainReason": reason,
    })
    .to_string())
}

/// Verify a credential's proof, validity window and delegation chain. Returns
/// {proofValid, timeValid, chainValid, valid, chainReason} as a JSON string. A
/// credential that carries a delegation chain is refused here because no
/// trusted starting point is named: use verifyWithKeys for those.
/// `clockSkewSeconds` is a whole number from 0 to 120. credentialStatus is not
/// checked here (call checkCredentialStatus), and the core keeps no replay
/// store: the caller keeps one.
#[wasm_bindgen(js_name = verify)]
pub fn verify(
    credential_json: &str,
    public_b64: &str,
    now_iso: &str,
    clock_skew_seconds: JsValue,
) -> Result<String, JsError> {
    verify_keys_verdict(
        credential_json,
        public_b64,
        None,
        None,
        now_iso,
        skew_arg(&clock_skew_seconds)?,
        None,
        None,
        true,
    )
}

/// The grant issuers' ML-DSA keys: a JSON object of DID to ML-DSA Multikey
/// ("u", base64url), or None when left out.
fn grant_mldsa_keys_arg(
    grant_mldsa_keys_json: Option<String>,
) -> Result<Option<std::collections::BTreeMap<String, Vec<u8>>>, JsError> {
    Ok(match grant_mldsa_keys_json {
        None => None,
        Some(text) => {
            let bad = || {
                JsError::new(
                    "grantMldsaKeys must be a JSON object of DID to ML-DSA Multikey (\"u\", base64url)",
                )
            };
            let Value::Object(m) =
                vouch_core::authority_state::parse_json_no_duplicates(&text).map_err(|_| bad())?
            else {
                return Err(bad());
            };
            let mut keys = std::collections::BTreeMap::new();
            for (did, key) in m {
                keys.insert(
                    did,
                    vouch_core::decision::mldsa_key_from_json(&key).ok_or_else(bad)?,
                );
            }
            Some(keys)
        }
    })
}

/// The top-level verifier for every proof shape: one eddsa-jcs-2022 proof, or
/// a proof set (the Ed25519 proof with an ML-DSA-44 proof, an SLH-DSA proof,
/// or both). The earlier composite proof is refused. Pass the ML-DSA-44 key
/// (1312 bytes) and, as the last argument, the SLH-DSA-SHA2-128s key (32
/// bytes) for the proofs the set carries, or null for a key that is not
/// known. A supplied post-quantum key means that suite's proof is required
/// for this credential, and a set member with no key is refused.
/// `requirePostQuantum` (a real boolean, true when left out) refuses a
/// credential or grant without its ML-DSA proof; a known ML-DSA key always
/// needs its proof. The last argument, `grantMldsaKeysJson`, is a JSON object
/// of DID to ML-DSA Multikey ("u", base64url) for the chain's grant issuers.
/// `trustedRootJson` names the trusted starting points a delegation chain must
/// begin from: a JSON array of DIDs, for example '["did:web:yourcompany.com"]'
/// (a bare domain means its did:web), or a JSON object of DID to base64
/// Ed25519 key, whose keys also resolve chain grants whose issuer is not a
/// did:key. An empty array or object trusts nobody. A credential without a
/// chain needs none.
/// Returns the same verdict as verify; status and replay are the caller's.
#[wasm_bindgen(js_name = verifyWithKeys)]
#[allow(clippy::too_many_arguments)]
pub fn verify_with_keys(
    credential_json: &str,
    ed25519_public_b64: &str,
    mldsa_public_b64: Option<String>,
    now_iso: &str,
    clock_skew_seconds: JsValue,
    trusted_root_json: &str,
    require_post_quantum: JsValue,
    slhdsa128_public_b64: Option<String>,
    grant_mldsa_keys_json: Option<String>,
) -> Result<String, JsError> {
    let root = trusted_root_arg(trusted_root_json)?;
    // Left out means the default, required. Any other value must be a real boolean.
    let require_pq = if require_post_quantum.is_undefined() {
        true
    } else {
        bool_arg(&require_post_quantum, "requirePostQuantum")?
    };
    verify_keys_verdict(
        credential_json,
        ed25519_public_b64,
        mldsa_public_b64,
        slhdsa128_public_b64,
        now_iso,
        skew_arg(&clock_skew_seconds)?,
        Some(&root),
        grant_mldsa_keys_json,
        require_pq,
    )
}

/// The replay key for a credential: lowercase hex of SHA-256(issuer || 0x00 ||
/// SHA-256(proofValue)). The core keeps no state; the caller's replay store
/// marks this key once a credential verifies.
#[wasm_bindgen(js_name = replayKey)]
pub fn replay_key(issuer: &str, proof_value: &str) -> Result<String, JsError> {
    credentials::replay_key(issuer, proof_value).map_err(jerr)
}

/// The digest of a signed grant (a JSON string of an object, proof included),
/// the value a sub-grant carries in credentialSubject.parentGrantDigest: "u" +
/// base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))). Digests compare as exact
/// strings. Throws when the JSON does not parse or is not an object.
#[wasm_bindgen(js_name = grantDigest)]
pub fn grant_digest(grant_json: &str) -> Result<String, JsError> {
    vouch_core::grant_chain::grant_digest(&parse(grant_json)?).map_err(jerr)
}

/// A did:webvh DID (DIF did:webvh v1.0) split into its parts. Returns a JSON
/// string {"scid", "host", "port", "path", "url"}, where url is the HTTPS URL
/// of the DID's log (did.jsonl), or {"error": {"code", "text"}} for a refused
/// DID. The core never fetches: the caller fetches the log from url.
#[wasm_bindgen(js_name = parseDidWebvh)]
pub fn parse_did_webvh(did: &str) -> String {
    vouch_core::did_webvh::parse_json(did).to_string()
}

/// Verify a did:webvh log the caller fetched and resolve one version of it,
/// offline. request_json is {"did", "log" or "logB64", "now", "options"}
/// (options: at most one of versionId, versionTime and versionNumber, plus
/// seenVersionId and limits). Returns a JSON string {"document", "metadata",
/// "versionNumber", "latestVersionId"}, or {"error": {"code", "text",
/// "entry"}} when the DID or the log is refused. Throws on a malformed
/// request.
#[wasm_bindgen(js_name = verifyDidWebvhLog)]
pub fn verify_did_webvh_log(request_json: &str) -> Result<String, JsError> {
    vouch_core::did_webvh::verify_log_json(&parse(request_json)?)
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// Create a new did:webvh DID for an Ed25519 key, with its log.
/// request_json is {"seed" (base64, 32 bytes), "domain", "path" (null, a
/// text or a list of texts), "now"}. Returns a JSON string {"did", "log",
/// "url"}, or {"error": {"code", "text"}} when the domain or path breaks a
/// did:webvh rule. Throws on a malformed request.
#[wasm_bindgen(js_name = createDidWebvhLog)]
pub fn create_did_webvh_log(request_json: &str) -> Result<String, JsError> {
    vouch_core::did_webvh::create_log_json_text(request_json.to_string())
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// Verify a credential whose issuer is a did:webvh DID, with the issuer's log
/// (fetched by the caller): the key comes from the latest verified state,
/// listed in its assertionMethod, and a state that lists an ML-DSA-44
/// assertion key requires the post-quantum proof. request_json is
/// {"credential", "issuerLog" or "issuerLogB64", "seenVersionId"} plus the
/// members of verifyCredentialRequest. Every log is checked against
/// Date.now() (or logNow), never against the credential's now. Returns a JSON
/// string {"proofValid", "timeValid", "chainValid", "valid", "chainReason",
/// "issuerVersionId", "issuerLogError", "grantVersionIds",
/// "grantLogErrors"}. Throws on a malformed request.
#[wasm_bindgen(js_name = verifyWithDidWebvhLog)]
pub fn verify_with_did_webvh_log(request_json: &str) -> Result<String, JsError> {
    vouch_core::did_webvh::verify_credential_json_with_clock(&parse(request_json)?, log_clock())
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// Verify a credential with the issuer's keys the caller holds, as one JSON
/// request that keeps a delegation chain's grant keys apart from its trusted
/// roots. request_json is {"credential", "publicKey" (base64 Ed25519),
/// "mldsaPublicKey" (optional; giving it requires the post-quantum proof),
/// "now", "clockSkewSeconds", "trustedRoot", "requirePostQuantum",
/// "grantKeys" (DID to base64 key: resolves a grant signature, never makes a
/// trusted root), "grantMldsaKeys", "grantLogs" or "grantLogsB64" (DID to a
/// did:webvh grant issuer's did.jsonl, fetched by the caller),
/// "grantSeenVersionIds", "limits", "logNow"}. Logs are checked against
/// Date.now() unless logNow is given. Returns a JSON string {"proofValid",
/// "timeValid", "chainValid", "valid", "chainReason", "grantVersionIds",
/// "grantLogErrors"}. Throws on a malformed request.
#[wasm_bindgen(js_name = verifyCredentialRequest)]
pub fn verify_credential_request(request_json: &str) -> Result<String, JsError> {
    credentials::verify_request_json_with_clock(&parse(request_json)?, log_clock())
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// Build a delegation link. Pass null/undefined for the optional validFrom,
/// validUntil, parentProofValue. Returns the link as a JSON string.
#[wasm_bindgen(js_name = buildDelegationLink)]
pub fn build_delegation_link(
    issuer: &str,
    subject: &str,
    intent_json: &str,
    valid_from: Option<String>,
    valid_until: Option<String>,
    parent_proof_value: Option<String>,
) -> Result<String, JsError> {
    let intent = parse(intent_json)?;
    let input = vouch_core::delegation::DelegationLinkInput {
        issuer: issuer.to_string(),
        subject: subject.to_string(),
        intent,
        valid_from,
        valid_until,
        parent_proof_value,
    };
    Ok(vouch_core::delegation::build_delegation_link(&input).to_string())
}

/// Validate the time-bound rule over a delegation chain (JSON array of links).
#[wasm_bindgen(js_name = verifyChainTimeBound)]
pub fn verify_chain_time_bound(
    chain_json: &str,
    now_iso: &str,
    clock_skew_seconds: JsValue,
) -> Result<bool, JsError> {
    let chain = parse(chain_json)?;
    let arr = chain
        .as_array()
        .ok_or_else(|| JsError::new("chain must be a JSON array"))?;
    delegation::verify_chain_time_bound(arr, now_iso, skew_arg(&clock_skew_seconds)?).map_err(jerr)
}

/// v1.7 capability-attenuation chain validation. Infallible JSON boundary:
/// returns a `{"valid": bool, ...}` verdict string (see core::attenuation).
#[wasm_bindgen(js_name = validateDelegationChain)]
pub fn validate_delegation_chain(request_json: &str) -> String {
    vouch_core::attenuation::validate_chain_json(request_json)
}

// --------------------------------------------------------------------------
// FROST(Ed25519, SHA-512) threshold signing (RFC 9591). The aggregated
// signature is a standard Ed25519 signature, verifiable with ed25519Verify
// like any other; no new proof type. See vouch_core::threshold for the
// ceremony and why the full private key is never reconstructed.
// --------------------------------------------------------------------------

/// Mint a fresh threshold-native Ed25519 identity: maxSigners key shares, any
/// minSigners of which can sign together. Returns JSON
/// {shares: [{identifier, key_package}, ...], group_public_key: {verifying_key, public_key_package}}.
#[wasm_bindgen(js_name = thresholdGenerateKey)]
pub fn threshold_generate_key(
    #[wasm_bindgen(unchecked_param_type = "number")] min_signers: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] max_signers: JsValue,
) -> Result<String, JsError> {
    let min = whole_arg(&min_signers, "minSigners", 0, MAX_SAFE_INTEGER)?;
    let max = whole_arg(&max_signers, "maxSigners", 0, MAX_SAFE_INTEGER)?;
    // The core's own range check, before the numbers are narrowed to 16 bits.
    if min < 2 || min > max {
        return Err(JsError::new(&format!(
            "require 2 <= min_signers <= max_signers, got min={min} max={max}"
        )));
    }
    if max > u16::MAX as i64 {
        return Err(JsError::new(&format!(
            "require max_signers <= 65535, got max={max}"
        )));
    }
    threshold_json::generate_key(min as u16, max as u16).map_err(jerr)
}

/// Round 1 for one signer (one entry from thresholdGenerateKey's shares
/// array). Returns JSON {nonces, commitments}. nonces is SECRET: keep it on
/// this signer's device only, use it for exactly one thresholdSignShare call,
/// then discard it.
#[wasm_bindgen(js_name = thresholdCommit)]
pub fn threshold_commit(key_share_json: &str) -> Result<String, JsError> {
    threshold_json::commit(key_share_json).map_err(jerr)
}

/// Round 2 for one signer. messageB64 is the base64-encoded bytes to sign.
/// commitmentsJson maps every participating signer's base64 identifier to its
/// base64 commitment, including this signer's own. Returns the
/// base64-encoded signature share.
#[wasm_bindgen(js_name = thresholdSignShare)]
pub fn threshold_sign_share(
    message_b64: &str,
    key_share_json: &str,
    nonces_b64: &str,
    commitments_json: &str,
) -> Result<String, JsError> {
    let message = b64d(message_b64)?;
    threshold_json::sign_share(&message, key_share_json, nonces_b64, commitments_json).map_err(jerr)
}

/// Combine signature shares into the final signature. commitmentsJson and
/// sharesJson map each signer's base64 identifier to its base64 commitment /
/// signature share. groupPublicKeyJson is the group_public_key object from
/// thresholdGenerateKey. Returns the base64-encoded 64-byte Ed25519 signature.
#[wasm_bindgen(js_name = thresholdAggregate)]
pub fn threshold_aggregate(
    message_b64: &str,
    commitments_json: &str,
    shares_json: &str,
    group_public_key_json: &str,
) -> Result<String, JsError> {
    let message = b64d(message_b64)?;
    let sig = threshold_json::aggregate(
        &message,
        commitments_json,
        shares_json,
        group_public_key_json,
    )
    .map_err(jerr)?;
    Ok(b64e(&sig))
}

// --------------------------------------------------------------------------
// Post-quantum: ML-DSA (each level) and dual proofs
// --------------------------------------------------------------------------

/// Generate an ML-DSA key pair of a level: "ML-DSA-44" (also when none is
/// given), "ML-DSA-65" or "ML-DSA-87". Returns {secret_b64, public_b64}.
#[wasm_bindgen(js_name = generateMldsa)]
pub fn generate_mldsa(level: Option<String>) -> Result<String, JsError> {
    let level = match level.as_deref() {
        None => vouch_core::pq::MlDsaLevel::L44,
        Some(name) => vouch_core::pq::MlDsaLevel::of_name(name)
            .ok_or_else(|| JsError::new("the ML-DSA level is ML-DSA-44, ML-DSA-65 or ML-DSA-87"))?,
    };
    let kp = pq::MlDsaKeyPair::generate(level).map_err(jerr)?;
    Ok(
        json!({ "secret_b64": b64e(&kp.secret_key()), "public_b64": b64e(&kp.public_key()) })
            .to_string(),
    )
}

/// Sign raw bytes with an ML-DSA key. The signature carries the fixed
/// context "vouch-raw-v1", so it never checks as a credential proof;
/// mldsaVerify checks it.
#[wasm_bindgen(js_name = mldsaSign)]
pub fn mldsa_sign(
    secret_b64: &str,
    public_b64: &str,
    message_b64: &str,
) -> Result<String, JsError> {
    let kp = pq::MlDsaKeyPair::from_bytes(&b64d(secret_b64)?, &b64d(public_b64)?).map_err(jerr)?;
    Ok(b64e(&kp.sign_raw(&b64d(message_b64)?).map_err(jerr)?))
}

#[wasm_bindgen(js_name = mldsaVerify)]
pub fn mldsa_verify(
    public_b64: &str,
    message_b64: &str,
    signature_b64: &str,
) -> Result<bool, JsError> {
    let public = b64d(public_b64)?;
    let level = vouch_core::pq::MlDsaLevel::of_public_len(public.len())
        .ok_or_else(|| JsError::new("not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 public key"))?;
    pq::verify_raw(level, &public, &b64d(message_b64)?, &b64d(signature_b64)?).map_err(jerr)
}

/// Build a dual proof (Ed25519 + ML-DSA-44) and attach it to the credential.
#[wasm_bindgen(js_name = signDual)]
pub fn sign_dual(
    credential_json: &str,
    ed25519_seed_b64: &str,
    mldsa_secret_b64: &str,
    mldsa_public_b64: &str,
    ed25519_vm: &str,
    mldsa_vm: &str,
    created: &str,
) -> Result<String, JsError> {
    let ml = pq::MlDsaKeyPair::from_bytes(&b64d(mldsa_secret_b64)?, &b64d(mldsa_public_b64)?)
        .map_err(jerr)?;
    let signed = hybrid::sign_dual(
        &parse_credential(credential_json)?,
        &b64d(ed25519_seed_b64)?,
        &ml,
        ed25519_vm,
        mldsa_vm,
        created,
    )
    .map_err(jerr)?;
    Ok(signed.to_string())
}

#[wasm_bindgen(js_name = verifyDual)]
pub fn verify_dual(
    credential_json: &str,
    ed25519_public_b64: &str,
    mldsa_public_b64: &str,
) -> Result<bool, JsError> {
    hybrid::verify_dual(
        &parse_credential(credential_json)?,
        &b64d(ed25519_public_b64)?,
        &b64d(mldsa_public_b64)?,
    )
    .map_err(jerr)
}

/// Verify a proof set with the issuer's keys (base64): the Ed25519 proof and
/// every post-quantum proof in it must verify. Pass null or undefined for a
/// post-quantum key that is not known: a proof of that suite then fails the
/// set.
#[wasm_bindgen(js_name = verifyProofSet)]
pub fn verify_proof_set(
    credential_json: &str,
    ed25519_public_b64: &str,
    mldsa_public_b64: Option<String>,
    slhdsa_public_b64: Option<String>,
) -> Result<bool, JsError> {
    let ml = mldsa_public_b64.as_deref().map(b64d).transpose()?;
    let slh = slhdsa_public_b64.as_deref().map(b64d).transpose()?;
    hybrid::verify_set(
        &parse_credential(credential_json)?,
        &b64d(ed25519_public_b64)?,
        ml.as_deref(),
        slh.as_deref(),
    )
    .map_err(jerr)
}

// --------------------------------------------------------------------------
// Post-quantum: SLH-DSA-SHA2-128s (FIPS 205), the signature of the
// slhdsa128-jcs-2024 cryptosuite
// --------------------------------------------------------------------------

/// Generate an SLH-DSA-SHA2-128s key pair. Returns a JSON string
/// {publicKey, secretKey} (standard base64: 32 and 64 bytes) and
/// publicKeyMultibase (the Multikey: "u" plus base64url).
#[wasm_bindgen(js_name = generateSlhdsa128)]
pub fn generate_slhdsa128() -> Result<String, JsError> {
    vouch_core::slh::generate_json(&json!({}))
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// The public key of a saved SLH-DSA-SHA2-128s secret key: {"secretKey"}
/// (base64, 64 bytes) to a JSON string {publicKey, publicKeyMultibase}. A
/// secret key that does not hold its own public key is refused.
#[wasm_bindgen(js_name = slhdsa128PublicKey)]
pub fn slhdsa128_public_key(request_json: &str) -> Result<String, JsError> {
    vouch_core::slh::public_key_json(&parse(request_json)?)
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// Sign a message with SLH-DSA-SHA2-128s: {"secretKey" (base64, 64 bytes),
/// "message" (base64)} to a JSON string {signature} (base64, 7856 bytes).
/// Signing is hedged, so two signatures over one message differ.
#[wasm_bindgen(js_name = slhdsa128Sign)]
pub fn slhdsa128_sign(request_json: &str) -> Result<String, JsError> {
    // The core wipes its copies of the secret key (the JavaScript string
    // itself is the caller's).
    vouch_core::slh::sign_json_text(request_json.to_string())
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// Verify an SLH-DSA-SHA2-128s signature: {"publicKey" (base64, 32 bytes) or
/// "publicKeyMultibase", "message", "signature" (base64)} to a JSON string
/// {valid}. A key or a signature of the wrong length is not valid.
#[wasm_bindgen(js_name = slhdsa128Verify)]
pub fn slhdsa128_verify(request_json: &str) -> Result<String, JsError> {
    vouch_core::slh::verify_json(&parse(request_json)?)
        .map(|v| v.to_string())
        .map_err(jerr)
}

// --------------------------------------------------------------------------
// Revocation (BitstringStatusList)
// --------------------------------------------------------------------------

/// Apply the strict status list profile and read the bit. This does not check
/// the list's signature, issuer or window: a verifier must call
/// checkCredentialStatus instead.
#[wasm_bindgen(js_name = verifyStatus)]
pub fn verify_status(
    credential_status_json: &str,
    status_list_credential_json: &str,
) -> Result<bool, JsError> {
    status_list::verify_status(
        &parse(credential_status_json)?,
        &parse(status_list_credential_json)?,
    )
    .map_err(jerr)
}

/// The full status check a verifier must run for a credential that carries
/// credentialStatus. `status_lists_json` maps each statusListCredential URL to
/// the list fetched from it. Pass null/undefined for the issuer keys to take a
/// did:key issuer's key from the DID; the ML-DSA-44 key is needed only for a
/// list with a dual proof. Returns {ok, reason, detail} as a JSON string.
#[wasm_bindgen(js_name = checkCredentialStatus)]
pub fn check_credential_status(
    credential_json: &str,
    status_lists_json: &str,
    issuer_public_b64: Option<String>,
    issuer_mldsa_public_b64: Option<String>,
    now_iso: &str,
    clock_skew_seconds: JsValue,
) -> Result<String, JsError> {
    let skew = skew_arg(&clock_skew_seconds)?;
    let lists = parse(status_lists_json)?;
    let lists = lists
        .as_object()
        .ok_or_else(|| JsError::new("status lists must be a JSON object"))?;
    let ed = match issuer_public_b64 {
        Some(s) => Some(b64d(&s)?),
        None => None,
    };
    let ml = match issuer_mldsa_public_b64 {
        Some(s) => Some(b64d(&s)?),
        None => None,
    };
    let r = status_list::check_credential_status(
        &parse_credential(credential_json)?,
        lists,
        ed.as_deref(),
        ml.as_deref(),
        now_iso,
        skew,
    )
    .map_err(jerr)?;
    Ok(json!({"ok": r.ok, "reason": r.reason, "detail": r.detail}).to_string())
}

// --------------------------------------------------------------------------
// Authority Freshness (state change as an input to trust freshness)
// --------------------------------------------------------------------------

/// Build an unsigned AuthorityState credential. Pass null/undefined for the
/// optional subjectDid, which defaults to the issuer. Returns the credential as
/// a JSON string.
#[wasm_bindgen(js_name = buildAuthorityState)]
pub fn build_authority_state(
    issuer_did: &str,
    credential_id: &str,
    #[wasm_bindgen(unchecked_param_type = "number")] authority_epoch: JsValue,
    status: &str,
    valid_from: &str,
    valid_until: &str,
    subject_did: Option<String>,
) -> Result<String, JsError> {
    let opts = authority_state::BuildAuthorityStateOptions {
        issuer_did: issuer_did.to_string(),
        credential_id: credential_id.to_string(),
        authority_epoch: epoch_arg(&authority_epoch, "authorityEpoch")?,
        status: status.to_string(),
        valid_from: valid_from.to_string(),
        valid_until: valid_until.to_string(),
        subject_did,
    };
    Ok(authority_state::build_authority_state(&opts)
        .map_err(jerr)?
        .to_string())
}

/// What a check asks of the ML-DSA proof, from `requirePostQuantum`: true,
/// false, or nothing. Any other value is refused.
fn second_proof(both: Option<JsValue>) -> Result<SecondProof, JsError> {
    Ok(match both {
        None => SecondProof::Required,
        Some(both) if bool_arg(&both, "requirePostQuantum")? => SecondProof::Required,
        Some(_) => SecondProof::Skipped,
    })
}

/// An issuer's ML-DSA key, a "u" Multikey, as its raw bytes.
fn mldsa_arg(key: Option<String>) -> Result<Option<Vec<u8>>, JsError> {
    let request = json!({ "mldsaPublicKey": key });
    vouch_core::hybrid::mldsa_public_of(&request, "mldsaPublicKey").map_err(jerr)
}

/// Build and sign an AuthorityState credential in one step, with the Ed25519
/// seed and the ML-DSA key pair (base64). `postQuantum` false signs with the
/// Ed25519 key alone.
#[wasm_bindgen(js_name = signAuthorityState)]
pub fn sign_authority_state(
    issuer_did: &str,
    credential_id: &str,
    #[wasm_bindgen(unchecked_param_type = "number")] authority_epoch: JsValue,
    status: &str,
    valid_from: &str,
    valid_until: &str,
    subject_did: Option<String>,
    seed_b64: &str,
    verification_method: &str,
    created: &str,
    mldsa_secret_b64: Option<String>,
    mldsa_public_b64: Option<String>,
    #[wasm_bindgen(unchecked_param_type = "boolean | null | undefined")] post_quantum: JsValue,
) -> Result<String, JsError> {
    // Left out or null signs with both keys; any other value must be a real boolean.
    let post_quantum = opt_bool_arg(&post_quantum, "postQuantum", false)?;
    let opts = authority_state::BuildAuthorityStateOptions {
        issuer_did: issuer_did.to_string(),
        credential_id: credential_id.to_string(),
        authority_epoch: epoch_arg(&authority_epoch, "authorityEpoch")?,
        status: status.to_string(),
        valid_from: valid_from.to_string(),
        valid_until: valid_until.to_string(),
        subject_did,
    };
    let keys = json!({
        "mldsaSecretKey": mldsa_secret_b64,
        "mldsaPublicKey": mldsa_public_b64,
        "postQuantum": post_quantum,
    });
    let seed = b64d(seed_b64)?;
    let mldsa = vouch_core::hybrid::record_signer(&keys, true).map_err(jerr)?;
    let state = authority_state::sign_authority_state_with(
        &opts,
        &seed,
        verification_method,
        mldsa.as_ref(),
        created,
    );
    Ok(state.map_err(jerr)?.to_string())
}

/// Verify an AuthorityState credential's proof and validity window. With
/// `mldsaPublicKey`, the issuer's ML-DSA key as a "u" Multikey, it must carry
/// both proofs. `requirePostQuantum` true always asks for both, and false
/// checks the Ed25519 proof alone.
/// Returns {proofValid, timeValid, valid}.
#[wasm_bindgen(js_name = verifyAuthorityState)]
pub fn verify_authority_state(
    credential_json: &str,
    public_b64: &str,
    now_iso: &str,
    clock_skew_seconds: JsValue,
    mldsa_public_key: Option<String>,
    require_post_quantum: Option<JsValue>,
) -> Result<String, JsError> {
    authority_state::check_epoch_literal(credential_json).map_err(jerr)?;
    let mldsa = mldsa_arg(mldsa_public_key)?;
    let r = authority_state::verify_with(
        &parse_credential(credential_json)?,
        &b64d(public_b64)?,
        second_proof(require_post_quantum)?.with_key(mldsa.as_deref()),
        now_iso,
        skew_arg(&clock_skew_seconds)?,
    )
    .map_err(jerr)?;
    Ok(
        json!({ "proofValid": r.proof_valid, "timeValid": r.time_valid, "valid": r.is_valid() })
            .to_string(),
    )
}

/// Read credentialSubject.authorityEpoch without verifying the proof.
#[wasm_bindgen(js_name = readAuthorityEpoch)]
pub fn read_authority_epoch(credential_json: &str) -> Result<f64, JsError> {
    authority_state::check_epoch_literal(credential_json).map_err(jerr)?;
    let epoch =
        authority_state::read_authority_epoch(&parse_credential(credential_json)?).map_err(jerr)?;
    // 0..2^53-1, so the conversion to a JavaScript number is exact.
    Ok(epoch as f64)
}

/// Read credentialSubject.status without verifying the proof.
#[wasm_bindgen(js_name = readAuthorityStatus)]
pub fn read_authority_status(credential_json: &str) -> Result<String, JsError> {
    authority_state::read_authority_status(&parse_credential(credential_json)?).map_err(jerr)
}

/// Evaluate the Authority Freshness gate for an action. Pass null/undefined for
/// an unknown epoch, an unknown status, or an unevaluated live co-sign. Returns
/// {allow, tier, reason}, where reason is the shared cross-language reason code.
#[wasm_bindgen(js_name = evaluateAuthorityFreshness)]
pub fn evaluate_authority_freshness(
    tier: &str,
    #[wasm_bindgen(unchecked_param_type = "number | null | undefined")] live_pass_epoch: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number | null | undefined")] last_seen_epoch: JsValue,
    current_status: Option<String>,
    #[wasm_bindgen(unchecked_param_type = "boolean | null | undefined")] live_cosign_ok: JsValue,
) -> Result<String, JsError> {
    // An epoch that is not a whole number from 0 to 2^53-1 is refused, never
    // truncated, wrapped or coerced into a different number.
    let live_pass_epoch = opt_epoch_arg(&live_pass_epoch, "livePassEpoch")?;
    let last_seen_epoch = opt_epoch_arg(&last_seen_epoch, "lastSeenEpoch")?;
    // The co-sign counts only as a real boolean; null or undefined is unevaluated.
    let live_cosign_ok = opt_bool_arg(&live_cosign_ok, "liveCosignOk", true)?;
    let verdict = authority_state::evaluate_authority_freshness(
        tier,
        live_pass_epoch,
        last_seen_epoch,
        current_status.as_deref(),
        live_cosign_ok,
    )
    .map_err(jerr)?;
    Ok(
        json!({ "allow": verdict.allow, "tier": verdict.tier, "reason": verdict.reason })
            .to_string(),
    )
}

/// Verify an AuthorityState under its own issuer's key. `trustedJson` is
/// {DID: base64 key, or null for a did:key} or a list of did:key DIDs, or
/// null. For an authority that signs with two keys, give {"ed25519": base64
/// key or null, "mldsa": "u" Multikey} as its key, and both proofs are
/// checked. `publicB64` (or null) is a key taken on the caller's word, for which
/// `issuerDid` names the issuer the state must name. With neither, only a
/// did:key issuer verifies, under its own key. Text with a key named twice is
/// refused. Returns {valid, passport} where passport is {issuerDid,
/// subjectDid, authorityEpoch, status, validFrom, validUntil} or null.
#[wasm_bindgen(js_name = verifyAuthorityStateBound)]
pub fn verify_authority_state_bound(
    credential_json: &str,
    trusted_json: Option<String>,
    public_b64: Option<String>,
    issuer_did: Option<String>,
    now_iso: &str,
    clock_skew_seconds: JsValue,
    mldsa_public_key: Option<String>,
    require_post_quantum: Option<JsValue>,
) -> Result<String, JsError> {
    let skew = skew_arg(&clock_skew_seconds)?;
    let mldsa = mldsa_arg(mldsa_public_key)?;
    let trusted = match trusted_json {
        Some(t) => {
            Some(authority_state::trusted_authority_pins_from_json(&parse(&t)?).map_err(jerr)?)
        }
        None => None,
    };
    let key = public_b64.as_deref().map(b64d).transpose()?;
    let second = second_proof(require_post_quantum)?;
    let passport = authority_state::verify_authority_state_bound_text_with(
        credential_json,
        key.as_deref(),
        trusted.as_ref(),
        issuer_did.as_deref(),
        second.with_key(mldsa.as_deref()),
        now_iso,
        skew,
    )
    .map_err(jerr)?;
    Ok(authority_state::bound_answer(passport.as_ref(), second).to_string())
}

/// The content digest of an AuthorityState ("u" + base64url_nopad(0x12 0x20 ||
/// SHA-256(JCS(credential without proof)))), what a heartbeat signs as
/// authorityStateDigest and a LivePass records. Text with a key named
/// twice is refused with an error.
#[wasm_bindgen(js_name = authorityStateDigest)]
pub fn authority_state_digest(credential_json: &str) -> Result<String, JsError> {
    authority_state::authority_state_digest_text(credential_json).map_err(jerr)
}

/// Why a live pass's authority fields (authorityStateDigest, authorityEpoch,
/// authorityStatus, authorityIssuer: all four or none) are not well formed,
/// given its credentialSubject, or null. A lone authorityEpoch is no problem
/// and counts as no authority.
#[wasm_bindgen(js_name = livePassAuthorityProblem)]
pub fn live_pass_authority_problem(subject_json: &str) -> Result<Option<String>, JsError> {
    Ok(authority_state::live_pass_authority_problem(&parse(
        subject_json,
    )?))
}

/// A live pass's authority record {digest, epoch, status, issuer}, or null when
/// it carries none (a lone authorityEpoch counts as none).
#[wasm_bindgen(js_name = livePassAuthority)]
pub fn live_pass_authority(live_pass_json: &str) -> Result<String, JsError> {
    Ok(authority_state::live_pass_authority_json(&parse(live_pass_json)?).to_string())
}

/// Check the AuthorityState attached to a call (text, or null) against the
/// trusted authorities and the call's live pass (or null): {ok, reason,
/// passport}. Reasons: authority_state_missing, authority_issuer_untrusted,
/// authority_state_digest_mismatch.
#[wasm_bindgen(js_name = checkAttachedAuthorityState)]
pub fn check_attached_authority_state(
    state_json: Option<String>,
    trusted_json: &str,
    live_pass_json: Option<String>,
    caller: Option<String>,
    now_iso: &str,
    clock_skew_seconds: JsValue,
    require_post_quantum: Option<JsValue>,
) -> Result<String, JsError> {
    let skew = skew_arg(&clock_skew_seconds)?;
    let trusted =
        authority_state::trusted_authority_pins_from_json(&parse(trusted_json)?).map_err(jerr)?;
    let live_pass = live_pass_json.as_deref().map(parse).transpose()?;
    let second = second_proof(require_post_quantum)?;
    let verdict = authority_state::check_attached_authority_state_text_with(
        state_json.as_deref(),
        &trusted,
        live_pass.as_ref(),
        caller.as_deref(),
        second,
        now_iso,
        skew,
    )
    .map_err(jerr)?;
    Ok(authority_state::attached_answer(verdict.as_ref().map_err(|e| *e), second).to_string())
}

/// Check a heartbeat equivocation proof against the agent's key (a did:key
/// DID or the raw key in base64) and its ML-DSA key (a "u" Multikey). Returns
/// {valid, reason}; reason is equivocation_proven or the shared refusal
/// reason. `requirePostQuantum` false checks the Ed25519 signatures alone.
#[wasm_bindgen(js_name = verifyEquivocationProof)]
pub fn verify_equivocation_proof(
    proof_json: &str,
    public_key: &str,
    mldsa_public_key: Option<String>,
    require_post_quantum: Option<JsValue>,
) -> Result<String, JsError> {
    let proof = parse(proof_json)?;
    let mldsa = mldsa_arg(mldsa_public_key)?;
    let rule = second_proof(require_post_quantum)?.with_key(mldsa.as_deref());
    Ok(
        lineage::verify_equivocation_proof_text_key_with(&proof, public_key, rule)
            .to_json()
            .to_string(),
    )
}

/// Library version (matches the crate version).
#[wasm_bindgen(js_name = version)]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

// --------------------------------------------------------------------------
// Robotics (Phase 5). Keys as base64; everything else as JSON strings, over the
// shared core facades, so the browser gets the same robotics surface.
// --------------------------------------------------------------------------

/// The status list rules for a host that fetches and caches lists itself
/// (see `vouch_core::status_list::rules_json`): `{op: "keysNeeded" |
/// "validate" | "bit" | "decode", ...}` to that rule's JSON answer.
#[wasm_bindgen(js_name = statusListRules)]
pub fn status_list_rules(request_json: &str) -> Result<String, JsError> {
    let request = parse(request_json)?;
    vouch_core::status_list::rules_json(&request)
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// Data Integrity proofs and key formats (see
/// `vouch_core::proof_json::rules_json`): `{op, ...}` to that rule's JSON
/// answer. A refusal's message is the reference's words; a key or signature
/// the strict Ed25519 rules refuse starts "Ed25519 public key " or
/// "Ed25519 signature ".
#[wasm_bindgen(js_name = proofRules)]
pub fn proof_rules(request_json: &str) -> Result<String, JsError> {
    vouch_core::proof_json::rules_json_text(request_json.to_string())
        // The answer's strings are wiped; the text itself goes to
        // JavaScript, which keeps its own copy.
        .map(vouch_core::jcs::secret_json_text)
        .map_err(jerr)
}

/// The protocol time rules (see `vouch_core::time_json::rules_json`).
#[wasm_bindgen(js_name = timeRules)]
pub fn time_rules(request_json: &str) -> Result<String, JsError> {
    vouch_core::time_json::rules_json(&parse(request_json)?)
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// The authority-state rules as one entry (see
/// `vouch_core::authority_state::rules_json`): `{fn: "build" | "verify" |
/// "readEpoch" | "readStatus" | "freshnessRule" | "cosignSigningInput" |
/// "verifyLiveCosign", ...}`.
#[wasm_bindgen(js_name = authorityStateRules)]
pub fn authority_state_rules(request_json: &str) -> Result<String, JsError> {
    vouch_core::authority_state::rules_json(&parse(request_json)?)
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// The root of trust rules (see `vouch_core::root_of_trust::rules_json`).
#[wasm_bindgen(js_name = rootOfTrustRules)]
pub fn root_of_trust_rules(request_json: &str) -> Result<String, JsError> {
    vouch_core::root_of_trust::rules_json_text(request_json)
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// The recovery rules (see `vouch_core::recovery_json::rules_json_text`).
#[wasm_bindgen(js_name = recoveryRules)]
pub fn recovery_rules(request_json: &str) -> Result<String, JsError> {
    vouch_core::recovery_json::rules_json_text(request_json.to_string())
        // The answer's strings are wiped; the text itself goes to
        // JavaScript, which keeps its own copy.
        .map(vouch_core::jcs::secret_json_text)
        .map_err(jerr)
}

/// The reasoned-action and intent-recheck rules as one entry (see
/// `vouch_core::reasoning_json::rules`): `{fn, ...}`.
#[wasm_bindgen(js_name = reasoningRules)]
pub fn reasoning_rules(request_json: &str) -> Result<String, JsError> {
    vouch_core::reasoning_json::rules_json_text_at(request_json.to_string(), &host_now_iso())
        // The answer's strings are wiped; the text itself goes to
        // JavaScript, which keeps its own copy.
        .map(vouch_core::jcs::secret_json_text)
        .map_err(jerr)
}

/// Every robotics facade through one entry point (see
/// `vouch_core::robotics_call`): the facade's name and a JSON request with its
/// arguments in camelCase (bytes as standard base64, JSON arguments as JSON
/// values, an optional `now`; the JavaScript clock otherwise). Answers in JSON.
#[wasm_bindgen(js_name = roboticsCall)]
pub fn robotics_call(name: &str, request_json: &str) -> Result<String, JsError> {
    vouch_core::robotics_call::call(name, request_json, &host_now_iso()).map_err(jerr)
}

/// [`robotics_call`] with the host's limits for the log and history facades
/// (from the operator's policy; 0 keeps the default of 64 MiB and 1,000,000
/// items). WASM memory is at most 4 GiB, so the ceiling here is 256 MiB and
/// 5,000,000 items, below the native 1 GiB and 50,000,000; above it the call
/// is refused and says so. A longer log is checked in segments.
#[wasm_bindgen(js_name = roboticsCallLimited)]
pub fn robotics_call_limited(
    name: &str,
    request_json: &str,
    #[wasm_bindgen(unchecked_param_type = "number")] max_input_bytes: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] max_items: JsValue,
) -> Result<String, JsError> {
    // A real number only: text such as "" or "5" is refused, never read as a limit.
    let whole = |v: &JsValue, k: &str| -> Result<u64, JsError> {
        whole_in(v, 0, MAX_SAFE_INTEGER)
            .map(|n| n as u64)
            .ok_or_else(|| JsError::new(&format!("{k} must be a whole number from 0")))
    };
    let defaults = vouch_core::robotics_json::LogLimits::DEFAULT;
    let bytes = match whole(&max_input_bytes, "maxInputBytes")? {
        0 => defaults.max_bytes as u64,
        n => n,
    };
    let items = match whole(&max_items, "maxItems")? {
        0 => defaults.max_items as u64,
        n => n,
    };
    let limits = vouch_core::robotics_json::LogLimits::new_wasm(bytes, items).map_err(jerr)?;
    vouch_core::robotics_call::call_limited(name, request_json, &host_now_iso(), limits)
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsMintIdentity)]
pub fn robotics_mint_identity(robot_seed_b64: &str, params_json: &str) -> Result<String, JsError> {
    rjson::mint_robot_identity(&b64d(robot_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyIdentity)]
pub fn robotics_verify_identity(
    credential_json: &str,
    robot_public_b64: &str,
    issuer_did: Option<String>,
    hardware_root_mb: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_robot_identity(
        credential_json,
        &b64d(robot_public_b64)?,
        issuer_did.as_deref(),
        hardware_root_mb.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsConfigHash)]
pub fn robotics_config_hash(config_json: &str) -> Result<String, JsError> {
    rjson::config_hash(config_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildProvenance)]
pub fn robotics_build_provenance(
    signer_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_provenance_attestation(&b64d(signer_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyProvenance)]
pub fn robotics_verify_provenance(
    attestation_json: &str,
    public_b64: &str,
    config_json: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_provenance_attestation(
        attestation_json,
        &b64d(public_b64)?,
        config_json.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildScope)]
pub fn robotics_build_scope(signer_seed_b64: &str, params_json: &str) -> Result<String, JsError> {
    rjson::build_physical_scope_credential(&b64d(signer_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsCheckAction)]
pub fn robotics_check_action(
    scope_credential_json: &str,
    action_json: &str,
    public_b64: &str,
    issuer_did: Option<String>,
    robot_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::check_physical_action(
        scope_credential_json,
        action_json,
        &b64d(public_b64)?,
        issuer_did.as_deref(),
        robot_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsAttenuates)]
pub fn robotics_attenuates(parent_json: &str, child_json: &str) -> Result<bool, JsError> {
    rjson::attenuates(parent_json, child_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildHello)]
pub fn robotics_build_hello(signer_seed_b64: &str, params_json: &str) -> Result<String, JsError> {
    rjson::build_hello(&b64d(signer_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildAccept)]
pub fn robotics_build_accept(
    signer_seed_b64: &str,
    hello_json: &str,
    hello_public_b64: &str,
    policy_json: &str,
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::build_accept(
        &b64d(signer_seed_b64)?,
        hello_json,
        &b64d(hello_public_b64)?,
        policy_json,
        params_json,
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyAccept)]
pub fn robotics_verify_accept(
    accept_json: &str,
    accept_public_b64: &str,
    hello_json: &str,
    expected_nonce: Option<String>,
    policy_json: Option<String>,
    responder_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_accept(
        accept_json,
        &b64d(accept_public_b64)?,
        hello_json,
        expected_nonce.as_deref(),
        policy_json.as_deref(),
        responder_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildConfirm)]
pub fn robotics_build_confirm(
    signer_seed_b64: &str,
    from_did: &str,
    session_json: &str,
    created: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_confirm(
        &b64d(signer_seed_b64)?,
        from_did,
        session_json,
        created,
        params_json,
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyConfirm)]
pub fn robotics_verify_confirm(
    confirm_json: &str,
    confirm_public_b64: &str,
    accept_json: &str,
    initiator_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<bool, JsError> {
    rjson::verify_confirm(
        confirm_json,
        &b64d(confirm_public_b64)?,
        accept_json,
        initiator_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsGenesisPrevHash)]
pub fn robotics_genesis_prev_hash() -> String {
    rjson::genesis_prev_hash()
}
#[wasm_bindgen(js_name = roboticsBlackboxAppend)]
pub fn robotics_blackbox_append(
    key_b64: &str,
    #[wasm_bindgen(unchecked_param_type = "bigint")] seq: JsValue,
    event: &str,
    payload_json: &str,
    timestamp: &str,
    prev_hash: &str,
) -> Result<String, JsError> {
    rjson::blackbox_append_entry(
        &b64d(key_b64)?,
        bigint_arg::<u64>(&seq, "seq")?,
        event,
        payload_json,
        timestamp,
        prev_hash,
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBlackboxOpen)]
pub fn robotics_blackbox_open(entry_json: &str, key_b64: &str) -> Result<String, JsError> {
    rjson::blackbox_open_entry(entry_json, &b64d(key_b64)?).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyChain)]
pub fn robotics_verify_chain(
    entries_json: &str,
    genesis_prev_hash: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_blackbox_chain(entries_json, genesis_prev_hash.as_deref()).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildKillswitch)]
pub fn robotics_build_killswitch(
    authority_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_killswitch_credential(&b64d(authority_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyKillswitch)]
pub fn robotics_verify_killswitch(
    credential_json: &str,
    public_b64: &str,
    trusted_authorities_json: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_killswitch_credential(
        credential_json,
        &b64d(public_b64)?,
        trusted_authorities_json.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildPassport)]
pub fn robotics_build_passport(
    signer_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_passport(&b64d(signer_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsEncodePassport)]
pub fn robotics_encode_passport(passport_json: &str) -> Result<String, JsError> {
    rjson::encode_passport(passport_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsDecodePassport)]
pub fn robotics_decode_passport(uri: &str) -> Result<String, JsError> {
    rjson::decode_passport(uri).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyPassport)]
pub fn robotics_verify_passport(
    passport_json: &str,
    public_b64: &str,
    now_iso: Option<String>,
    issuer_did: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_passport(
        passport_json,
        &b64d(public_b64)?,
        &now_or_host(now_iso),
        issuer_did.as_deref(),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyPassportUri)]
pub fn robotics_verify_passport_uri(
    uri: &str,
    public_b64: &str,
    now_iso: Option<String>,
    issuer_did: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_passport_uri(
        uri,
        &b64d(public_b64)?,
        &now_or_host(now_iso),
        issuer_did.as_deref(),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}

// Liveness heartbeat (Phase 5.7).
#[wasm_bindgen(js_name = roboticsMotionDigest)]
pub fn robotics_motion_digest(params_json: &str) -> Result<String, JsError> {
    rjson::motion_digest(params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsValidateMotionDigest)]
pub fn robotics_validate_motion_digest(digest_json: &str) -> Result<bool, JsError> {
    rjson::validate_motion_digest(digest_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildHeartbeat)]
pub fn robotics_build_heartbeat(
    robot_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_robot_heartbeat(&b64d(robot_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyHeartbeat)]
pub fn robotics_verify_heartbeat(
    credential_json: &str,
    robot_public_b64: &str,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_robot_heartbeat(
        credential_json,
        &b64d(robot_public_b64)?,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsIsLive)]
pub fn robotics_is_live(
    credential_json: &str,
    now_iso: &str,
    #[wasm_bindgen(unchecked_param_type = "bigint | null | undefined")] interval_seconds: JsValue,
    #[wasm_bindgen(unchecked_param_type = "bigint")] grace_intervals: JsValue,
) -> Result<bool, JsError> {
    let interval = opt_bigint_arg::<i64>(&interval_seconds, "intervalSeconds")?;
    let grace = bigint_arg::<i64>(&grace_intervals, "graceIntervals")?;
    rjson::is_live(credential_json, now_iso, interval, grace).map_err(jerr)
}

// Per-credential revocation (Phase 5.8).
#[wasm_bindgen(js_name = roboticsBuildStatusEntry)]
pub fn robotics_build_status_entry(
    status_list_credential: &str,
    #[wasm_bindgen(unchecked_param_type = "bigint")] status_list_index: JsValue,
    status_purpose: &str,
    entry_id: Option<String>,
) -> Result<String, JsError> {
    rjson::build_status_list_entry(
        status_list_credential,
        bigint_arg::<i64>(&status_list_index, "statusListIndex")?,
        status_purpose,
        entry_id.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsAttachStatus)]
pub fn robotics_attach_status(
    credential_json: &str,
    signer_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::attach_credential_status(credential_json, &b64d(signer_seed_b64)?, params_json)
        .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsCheckStatus)]
pub fn robotics_check_status(
    credential_json: &str,
    status_list_credential_json: &str,
    status_purpose: &str,
) -> Result<bool, JsError> {
    rjson::check_credential_status(credential_json, status_list_credential_json, status_purpose)
        .map_err(jerr)
}

// Accountable safety record (Phase 5.9).
#[wasm_bindgen(js_name = roboticsSafetyAppend)]
pub fn robotics_safety_append(params_json: &str) -> Result<String, JsError> {
    rjson::safety_append_entry(params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifySafetyLog)]
pub fn robotics_verify_safety_log(
    entries_json: &str,
    genesis_prev_hash: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_safety_log(entries_json, genesis_prev_hash.as_deref()).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsSummarizeSafety)]
pub fn robotics_summarize_safety(
    entries_json: &str,
    head: Option<String>,
) -> Result<String, JsError> {
    rjson::summarize_entries(entries_json, head.as_deref()).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildSafetyRecord)]
pub fn robotics_build_safety_record(
    signer_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_safety_record(&b64d(signer_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifySafetyRecord)]
pub fn robotics_verify_safety_record(
    credential_json: &str,
    public_b64: &str,
    entries_json: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_safety_record(
        credential_json,
        &b64d(public_b64)?,
        entries_json.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}

// Perception provenance (Phase 5.10).
#[wasm_bindgen(js_name = roboticsHashFrame)]
pub fn robotics_hash_frame(frame_b64: &str) -> Result<String, JsError> {
    Ok(rjson::hash_frame(&b64d(frame_b64)?))
}
#[wasm_bindgen(js_name = roboticsPerceptionRecord)]
pub fn robotics_perception_record(params_json: &str) -> Result<String, JsError> {
    rjson::perception_record_entry(params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyPerceptionLog)]
pub fn robotics_verify_perception_log(
    entries_json: &str,
    genesis_prev_hash: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_perception_log(entries_json, genesis_prev_hash.as_deref()).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildPerception)]
pub fn robotics_build_perception(
    robot_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_perception_attestation(&b64d(robot_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyPerception)]
pub fn robotics_verify_perception(
    credential_json: &str,
    public_b64: &str,
    frame_mb: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_perception_attestation(
        credential_json,
        &b64d(public_b64)?,
        frame_mb.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}

// Delegation lease (Phase 5.11).
#[wasm_bindgen(js_name = roboticsBuildLease)]
pub fn robotics_build_lease(signer_seed_b64: &str, params_json: &str) -> Result<String, JsError> {
    rjson::build_delegation_lease(&b64d(signer_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyLease)]
pub fn robotics_verify_lease(
    credential_json: &str,
    public_b64: &str,
    now_iso: Option<String>,
    parent_scope_json: Option<String>,
    issuer_did: Option<String>,
    expected_robot: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    // No `now` means the JavaScript clock; an empty or malformed `now` is an
    // error. The lease must be for `expected_robot` (required).
    let robot = expected_robot.ok_or_else(|| JsError::new("expected_robot is required"))?;
    rjson::verify_delegation_lease(
        credential_json,
        &b64d(public_b64)?,
        &now_or_host(now_iso),
        parent_scope_json.as_deref(),
        issuer_did.as_deref(),
        &robot,
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsLeasePermits)]
pub fn robotics_lease_permits(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<bool, JsError> {
    rjson::lease_permits(params_json, &host_now_iso(), post_quantum_json.as_deref()).map_err(jerr)
}

// Physical quorum (Phase 5.12).
#[wasm_bindgen(js_name = roboticsBuildActionApproval)]
pub fn robotics_build_action_approval(
    approver_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_action_approval(&b64d(approver_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyActionAuthorization)]
pub fn robotics_verify_action_authorization(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_action_authorization(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

// Robot lifecycle (Phase 5.13).
#[wasm_bindgen(js_name = roboticsBuildOwnershipTransfer)]
pub fn robotics_build_ownership_transfer(
    current_owner_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_ownership_transfer(&b64d(current_owner_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyOwnershipTransfer)]
pub fn robotics_verify_ownership_transfer(
    credential_json: &str,
    public_b64: &str,
    issuer_did: Option<String>,
    robot_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_ownership_transfer(
        credential_json,
        &b64d(public_b64)?,
        issuer_did.as_deref(),
        robot_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyCustodyChain)]
pub fn robotics_verify_custody_chain(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_custody_chain(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildKeyRotation)]
pub fn robotics_build_key_rotation(
    old_key_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_key_rotation(&b64d(old_key_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyKeyRotation)]
pub fn robotics_verify_key_rotation(
    credential_json: &str,
    old_public_b64: &str,
    robot_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_key_rotation(
        credential_json,
        &b64d(old_public_b64)?,
        robot_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyKeyHistory)]
pub fn robotics_verify_key_history(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_key_history(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildDecommission)]
pub fn robotics_build_decommission(
    signer_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_decommission(&b64d(signer_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyDecommission)]
pub fn robotics_verify_decommission(
    credential_json: &str,
    public_b64: &str,
    trusted_authorities_json: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_decommission(
        credential_json,
        &b64d(public_b64)?,
        trusted_authorities_json.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsCheckConformance)]
pub fn robotics_check_conformance(
    credentials_json: &str,
    profile_id: &str,
) -> Result<String, JsError> {
    rjson::check_conformance(credentials_json, profile_id).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsReportDigest)]
pub fn robotics_report_digest(report_json: &str) -> Result<String, JsError> {
    rjson::report_digest(report_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildConformanceAttestation)]
pub fn robotics_build_conformance_attestation(
    signer_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_conformance_attestation(&b64d(signer_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyConformanceAttestation)]
pub fn robotics_verify_conformance_attestation(
    credential_json: &str,
    public_b64: &str,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_conformance_attestation(
        credential_json,
        &b64d(public_b64)?,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}

// --------------------------------------------------------------------------
// Robotics: post-quantum robot credentials
// --------------------------------------------------------------------------

#[wasm_bindgen(js_name = roboticsSignPq)]
pub fn robotics_sign_pq(
    credential_json: &str,
    ed25519_seed_b64: &str,
    mldsa_secret_b64: &str,
    mldsa_public_b64: &str,
    created: &str,
) -> Result<String, JsError> {
    rjson::sign_pq(
        credential_json,
        &b64d(ed25519_seed_b64)?,
        &b64d(mldsa_secret_b64)?,
        &b64d(mldsa_public_b64)?,
        created,
    )
    .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsIsPq)]
pub fn robotics_is_pq(credential_json: &str) -> Result<bool, JsError> {
    rjson::is_pq(credential_json).map_err(jerr)
}

/// Verify a hybrid robot credential. `mldsa_public_b64` is base64 of raw
/// 1312-byte bytes or of an ML-DSA-44 Multikey string (UTF-8).
#[wasm_bindgen(js_name = roboticsVerifyPq)]
pub fn robotics_verify_pq(
    credential_json: &str,
    ed25519_public_b64: &str,
    mldsa_public_b64: &str,
) -> Result<bool, JsError> {
    rjson::verify_pq(
        credential_json,
        &b64d(ed25519_public_b64)?,
        &b64d(mldsa_public_b64)?,
    )
    .map_err(jerr)
}

/// Dual verify auto-detected from the proof. `mldsa_public_b64`, when present,
/// is base64 of raw key bytes or of an ML-DSA Multikey string (UTF-8); a
/// hybrid credential requires it. A classical credential is refused unless
/// `requirePostQuantum` is false and no ML-DSA key is given.
#[wasm_bindgen(js_name = roboticsVerifyRobotCredential)]
pub fn robotics_verify_robot_credential(
    credential_json: &str,
    ed25519_public_b64: &str,
    mldsa_public_b64: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    #[wasm_bindgen(unchecked_param_type = "boolean | null | undefined")]
    require_post_quantum: JsValue,
) -> Result<bool, JsError> {
    // Left out or null means the default, required; any other value must be a real boolean.
    let require_post_quantum = opt_bool_arg(&require_post_quantum, "requirePostQuantum", false)?;
    let ml = match mldsa_public_b64 {
        Some(b) => Some(b64d(&b)?),
        None => None,
    };
    rjson::verify_robot_credential(
        credential_json,
        &b64d(ed25519_public_b64)?,
        ml.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        require_post_quantum.unwrap_or(true),
    )
    .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsMigrateToPq)]
pub fn robotics_migrate_to_pq(
    credential_json: &str,
    ed25519_seed_b64: &str,
    mldsa_secret_b64: &str,
    mldsa_public_b64: &str,
    created: &str,
) -> Result<String, JsError> {
    rjson::migrate_to_pq(
        credential_json,
        &b64d(ed25519_seed_b64)?,
        &b64d(mldsa_secret_b64)?,
        &b64d(mldsa_public_b64)?,
        created,
    )
    .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildEmbodiment)]
pub fn robotics_build_embodiment(
    agent_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_embodiment(&b64d(agent_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyEmbodiment)]
pub fn robotics_verify_embodiment(
    credential_json: &str,
    agent_public_b64: &str,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_embodiment(
        credential_json,
        &b64d(agent_public_b64)?,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyContinuityChain)]
pub fn robotics_verify_continuity_chain(
    params_json: &str,
    agent_public_b64: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_continuity_chain(
        params_json,
        &b64d(agent_public_b64)?,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsCheckNoFork)]
pub fn robotics_check_no_fork(params_json: &str) -> Result<String, JsError> {
    rjson::check_no_fork(params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildHandoff)]
pub fn robotics_build_handoff(
    receiver_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_handoff(&b64d(receiver_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyHandoff)]
pub fn robotics_verify_handoff(
    credential_json: &str,
    receiver_public_b64: &str,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_handoff(
        credential_json,
        &b64d(receiver_public_b64)?,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyHandoffChain)]
pub fn robotics_verify_handoff_chain(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_handoff_chain(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsHolderAt)]
pub fn robotics_holder_at(params_json: &str) -> Result<String, JsError> {
    rjson::holder_at(params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsLocateConditionChange)]
pub fn robotics_locate_condition_change(params_json: &str) -> Result<String, JsError> {
    rjson::locate_condition_change(params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildAccessGrant)]
pub fn robotics_build_access_grant(
    operator_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_access_grant(&b64d(operator_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyAccessGrant)]
pub fn robotics_verify_access_grant(
    credential_json: &str,
    operator_public_b64: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_access_grant(
        credential_json,
        &b64d(operator_public_b64)?,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildAccessRequest)]
pub fn robotics_build_access_request(
    robot_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_access_request(&b64d(robot_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsAuthorizeAccess)]
pub fn robotics_authorize_access(
    params_json: &str,
    operator_public_b64: &str,
    robot_public_b64: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::authorize_access(
        params_json,
        &b64d(operator_public_b64)?,
        &b64d(robot_public_b64)?,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsAttenuatesGrant)]
pub fn robotics_attenuates_grant(params_json: &str) -> Result<String, JsError> {
    rjson::attenuates_grant(params_json).map_err(jerr)
}

// Fused-sensor provenance (Phase 5.18).
#[wasm_bindgen(js_name = roboticsFusionInputsDigest)]
pub fn robotics_fusion_inputs_digest(params_json: &str) -> Result<String, JsError> {
    rjson::fusion_inputs_digest(params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsHashFusedOutput)]
pub fn robotics_hash_fused_output(output_b64: &str) -> Result<String, JsError> {
    Ok(rjson::hash_fused_output(&b64d(output_b64)?))
}
#[wasm_bindgen(js_name = roboticsBuildFusedAttestation)]
pub fn robotics_build_fused_attestation(
    robot_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_fused_attestation(&b64d(robot_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyFusedAttestation)]
pub fn robotics_verify_fused_attestation(
    credential_json: &str,
    public_b64: &str,
    fused_output_mb: Option<String>,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_fused_attestation(
        credential_json,
        &b64d(public_b64)?,
        fused_output_mb.as_deref(),
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyFusionInputs)]
pub fn robotics_verify_fusion_inputs(params_json: &str) -> Result<String, JsError> {
    rjson::verify_fusion_inputs(params_json).map_err(jerr)
}

// Wear and degradation attestation (Phase 5.19).
#[wasm_bindgen(js_name = roboticsBuildWearAttestation)]
pub fn robotics_build_wear_attestation(
    robot_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_wear_attestation(&b64d(robot_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyWearAttestation)]
pub fn robotics_verify_wear_attestation(
    credential_json: &str,
    public_b64: &str,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_wear_attestation(
        credential_json,
        &b64d(public_b64)?,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyWearChain)]
pub fn robotics_verify_wear_chain(
    params_json: &str,
    public_b64: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_wear_chain(
        params_json,
        &b64d(public_b64)?,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsAttenuateForWear)]
pub fn robotics_attenuate_for_wear(params_json: &str) -> Result<String, JsError> {
    rjson::attenuate_for_wear(params_json).map_err(jerr)
}

// Bystander-consent evidence (Phase 5.20).
#[wasm_bindgen(js_name = roboticsHashCapture)]
pub fn robotics_hash_capture(capture_b64: &str) -> Result<String, JsError> {
    Ok(rjson::hash_capture(&b64d(capture_b64)?))
}
#[wasm_bindgen(js_name = roboticsBuildConsentToken)]
pub fn robotics_build_consent_token(
    bystander_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_consent_token(&b64d(bystander_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyConsentToken)]
pub fn robotics_verify_consent_token(
    params_json: &str,
    bystander_public_b64: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_consent_token(
        params_json,
        &b64d(bystander_public_b64)?,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsBuildConsentEvidence)]
pub fn robotics_build_consent_evidence(
    robot_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_consent_evidence(&b64d(robot_seed_b64)?, params_json).map_err(jerr)
}
#[wasm_bindgen(js_name = roboticsVerifyConsentEvidence)]
pub fn robotics_verify_consent_evidence(
    params_json: &str,
    robot_public_b64: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_consent_evidence(
        params_json,
        &b64d(robot_public_b64)?,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildSafetyEvidence)]
pub fn robotics_build_safety_evidence(
    signer_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_safety_evidence(&b64d(signer_seed_b64)?, params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifySafetyEvidence)]
pub fn robotics_verify_safety_evidence(
    credential_json: &str,
    robot_public_b64: &str,
    entries_json: &str,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_safety_evidence(
        credential_json,
        &b64d(robot_public_b64)?,
        entries_json,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildBlackboxHead)]
pub fn robotics_build_blackbox_head(
    robot_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_blackbox_head(&b64d(robot_seed_b64)?, params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyBlackboxHead)]
pub fn robotics_verify_blackbox_head(
    params_json: &str,
    robot_public_b64: &str,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_blackbox_head(
        params_json,
        &b64d(robot_public_b64)?,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyPerceptionSegment)]
pub fn robotics_verify_perception_segment(
    params_json: &str,
    public_b64: &str,
    issuer_did: Option<String>,
    now_iso: Option<String>,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_perception_segment(
        params_json,
        &b64d(public_b64)?,
        issuer_did.as_deref(),
        &now_or_host(now_iso),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildRelease)]
pub fn robotics_build_release(
    releaser_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_release(&b64d(releaser_seed_b64)?, params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyLeaseChain)]
pub fn robotics_verify_lease_chain(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_lease_chain(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

// --------------------------------------------------------------------------
// Robotics parity: ODD, human handover, PAD-120 validity witness, verified
// snapshot freshness, signed status check, passport summary. Each verify takes
// one params object (credential(s), `publicKeys` {did: base64url key}, optional
// `now`, else the host clock); each builder takes the signer seed (base64).
// --------------------------------------------------------------------------

#[wasm_bindgen(js_name = roboticsBuildOddCredential)]
pub fn robotics_build_odd_credential(
    operator_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_odd_credential(&b64d(operator_seed_b64)?, params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildOddConformance)]
pub fn robotics_build_odd_conformance(
    robot_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_odd_conformance(&b64d(robot_seed_b64)?, params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildHumanHandover)]
pub fn robotics_build_human_handover(
    robot_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_human_handover(&b64d(robot_seed_b64)?, params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildHandoverAck)]
pub fn robotics_build_handover_ack(
    recipient_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_handover_ack(&b64d(recipient_seed_b64)?, params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildValidityRoot)]
pub fn robotics_build_validity_root(
    authority_seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_validity_root(&b64d(authority_seed_b64)?, params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyOddCredential)]
pub fn robotics_verify_odd_credential(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_odd_credential(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyOddConformance)]
pub fn robotics_verify_odd_conformance(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_odd_conformance(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyHumanHandover)]
pub fn robotics_verify_human_handover(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_human_handover(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyHandoverAck)]
pub fn robotics_verify_handover_ack(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_handover_ack(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyValidityWitness)]
pub fn robotics_verify_validity_witness(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_validity_witness(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsEvaluateSnapshotFreshness)]
pub fn robotics_evaluate_snapshot_freshness(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::evaluate_snapshot_freshness(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsCheckCredentialStatusSigned)]
pub fn robotics_check_credential_status_signed(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::check_credential_status_signed(
        params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyPassportSummary)]
pub fn robotics_verify_passport_summary(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_passport_summary(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsCheckInDomain)]
pub fn robotics_check_in_domain(params_json: &str) -> Result<String, JsError> {
    rjson::check_in_domain(params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildValidityWitness)]
pub fn robotics_build_validity_witness(params_json: &str) -> Result<String, JsError> {
    rjson::build_validity_witness(params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildSwarmMembership)]
pub fn robotics_build_swarm_membership(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_swarm_membership(&b64d(seed_b64)?, params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifySwarmMembership)]
pub fn robotics_verify_swarm_membership(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_swarm_membership(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildCollectiveAction)]
pub fn robotics_build_collective_action(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_collective_action(&b64d(seed_b64)?, params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyCollectiveAction)]
pub fn robotics_verify_collective_action(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_collective_action(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildControlHandoff)]
pub fn robotics_build_control_handoff(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_control_handoff(&b64d(seed_b64)?, params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyControlHandoff)]
pub fn robotics_verify_control_handoff(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_control_handoff(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyControlChain)]
pub fn robotics_verify_control_chain(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_control_chain(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsControllerAt)]
pub fn robotics_controller_at(params_json: &str) -> Result<String, JsError> {
    rjson::controller_at(params_json).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsCheckControlContinuity)]
pub fn robotics_check_control_continuity(params_json: &str) -> Result<String, JsError> {
    rjson::check_control_continuity(params_json).map_err(jerr)
}

// --------------------------------------------------------------------------
// Reasoned Action Proofs + event-triggered intent recheck
// --------------------------------------------------------------------------

/// Multibase SHA-256 of an evidence artifact (JSON object or string).
#[wasm_bindgen(js_name = reasoningArtifactDigest)]
pub fn reasoning_artifact_digest(artifact_json: &str) -> Result<String, JsError> {
    reasoning::artifact_digest(&parse(artifact_json)?).map_err(jerr)
}

/// Build a justification from an intent object, an anchors array, and an optional
/// commitment level. Returns the justification as a JSON string.
#[wasm_bindgen(js_name = reasoningBuildJustification)]
pub fn reasoning_build_justification(
    intent_json: &str,
    anchors_json: &str,
    #[wasm_bindgen(unchecked_param_type = "number | null | undefined")] commitment_level: JsValue,
) -> Result<String, JsError> {
    let commitment_level = opt_whole_arg(
        &commitment_level,
        "commitmentLevel",
        -MAX_SAFE_INTEGER,
        MAX_SAFE_INTEGER,
    )?;
    let anchors = match parse(anchors_json)? {
        Value::Array(a) => a,
        _ => return Err(JsError::new("anchors must be a JSON array")),
    };
    let just = reasoning::build_justification(&parse(intent_json)?, &anchors, commitment_level)
        .map_err(jerr)?;
    Ok(just.to_string())
}

/// Multibase SHA-256 over the JCS-canonical justification.
#[wasm_bindgen(js_name = reasoningJustificationDigest)]
pub fn reasoning_justification_digest(justification_json: &str) -> Result<String, JsError> {
    reasoning::justification_digest(&parse(justification_json)?).map_err(jerr)
}

/// Classify an execution time against the pulse schedule. Returns
/// {in_window, in_gap, seconds_into_window} as a JSON string.
#[wasm_bindgen(js_name = reasoningPulseWindow)]
pub fn reasoning_pulse_window(
    last_pulse: &str,
    #[wasm_bindgen(unchecked_param_type = "number")] interval_seconds: JsValue,
    exec_time: &str,
) -> Result<String, JsError> {
    let interval = whole_arg(
        &interval_seconds,
        "intervalSeconds",
        -MAX_SAFE_INTEGER,
        MAX_SAFE_INTEGER,
    )?;
    let w = reasoning::pulse_window(last_pulse, interval, exec_time).map_err(jerr)?;
    Ok(json!({
        "in_window": w.in_window,
        "in_gap": w.in_gap,
        "seconds_into_window": w.seconds_into_window,
    })
    .to_string())
}

/// Verify intent freshness for a credential at a consequence tier, using the
/// reference tier policy, without an escrow key or a clock: a tier that needs a
/// fresh seal is refused (it needs a verified escrow receipt). A verifier
/// calls reasoningRules with "recheckIntentFreshness", which verifies the
/// escrow receipt and uses the verifier's clock.
#[wasm_bindgen(js_name = reasoningVerifyIntentFreshness)]
pub fn reasoning_verify_intent_freshness(
    credential_json: &str,
    #[wasm_bindgen(unchecked_param_type = "number")] tier: JsValue,
    last_pulse: &str,
) -> Result<Option<String>, JsError> {
    // A tier must be a real whole number: text, undefined, NaN or 2^32 is
    // refused, never read as tier 0.
    let tier = whole_arg(&tier, "tier", -MAX_SAFE_INTEGER, MAX_SAFE_INTEGER)?;
    reasoning::verify_intent_freshness(
        &parse_credential(credential_json)?,
        tier,
        last_pulse,
        reasoning::default_requirement(tier),
    )
    .map_err(jerr)
}

// --------------------------------------------------------------------------
// Disconnected edge, DTN and quorum trust (PAD-106 to PAD-124). Builders take
// the signer seed (base64) and JSON params; checks take JSON params. Both use
// the host clock unless the params carry `created` / `now`.
// --------------------------------------------------------------------------

#[wasm_bindgen(js_name = roboticsBuildRevocationAccumulatorRoot)]
pub fn robotics_build_revocation_accumulator_root(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_revocation_accumulator_root(&b64d(seed_b64)?, params_json, &host_now_iso())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildConditionalRevocation)]
pub fn robotics_build_conditional_revocation(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_conditional_revocation(&b64d(seed_b64)?, params_json, &host_now_iso())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildRevocationRenewal)]
pub fn robotics_build_revocation_renewal(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_revocation_renewal(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBindCredentialToBundle)]
pub fn robotics_bind_credential_to_bundle(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::bind_credential_to_bundle(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildCustodyTransfer)]
pub fn robotics_build_custody_transfer(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_custody_transfer(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildTimeQualityAttestation)]
pub fn robotics_build_time_quality_attestation(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_time_quality_attestation(&b64d(seed_b64)?, params_json, &host_now_iso())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildAutonomySchedule)]
pub fn robotics_build_autonomy_schedule(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_autonomy_schedule(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildIntegrityRiskAttestation)]
pub fn robotics_build_integrity_risk_attestation(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_integrity_risk_attestation(&b64d(seed_b64)?, params_json, &host_now_iso())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildFreshnessToken)]
pub fn robotics_build_freshness_token(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_freshness_token(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildGeoscopedGrant)]
pub fn robotics_build_geoscoped_grant(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_geoscoped_grant(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildRangeObservation)]
pub fn robotics_build_range_observation(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_range_observation(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildProofOfLocation)]
pub fn robotics_build_proof_of_location(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_proof_of_location(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildBeamPresence)]
pub fn robotics_build_beam_presence(seed_b64: &str, params_json: &str) -> Result<String, JsError> {
    rjson::build_beam_presence(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildPerceptionClaim)]
pub fn robotics_build_perception_claim(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_perception_claim(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildInteractionAttestation)]
pub fn robotics_build_interaction_attestation(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_interaction_attestation(&b64d(seed_b64)?, params_json, &host_now_iso())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildPresenceAttestation)]
pub fn robotics_build_presence_attestation(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_presence_attestation(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildDistressAttestation)]
pub fn robotics_build_distress_attestation(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_distress_attestation(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildTrustStateUpdate)]
pub fn robotics_build_trust_state_update(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_trust_state_update(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildKeyContinuityPredelegation)]
pub fn robotics_build_key_continuity_predelegation(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_key_continuity_predelegation(&b64d(seed_b64)?, params_json, &host_now_iso())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildContinuityApproval)]
pub fn robotics_build_continuity_approval(
    seed_b64: &str,
    params_json: &str,
) -> Result<String, JsError> {
    rjson::build_continuity_approval(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildRobotIdentity)]
pub fn robotics_build_robot_identity(seed_b64: &str, params_json: &str) -> Result<String, JsError> {
    rjson::build_robot_identity(&b64d(seed_b64)?, params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsSparseMerkleRoot)]
pub fn robotics_sparse_merkle_root(params_json: &str) -> Result<String, JsError> {
    rjson::sparse_merkle_root(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsBuildNonRevocationProof)]
pub fn robotics_build_non_revocation_proof(params_json: &str) -> Result<String, JsError> {
    rjson::build_non_revocation_proof(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyNonRevocationProof)]
pub fn robotics_verify_non_revocation_proof(params_json: &str) -> Result<String, JsError> {
    rjson::verify_non_revocation_proof(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyConditionalRevocation)]
pub fn robotics_verify_conditional_revocation(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_conditional_revocation(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsConditionalRevocationActive)]
pub fn robotics_conditional_revocation_active(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::conditional_revocation_active(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyNonRevocation)]
pub fn robotics_verify_non_revocation(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_non_revocation(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyBundleTrust)]
pub fn robotics_verify_bundle_trust(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_bundle_trust(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyCustodyTransfer)]
pub fn robotics_verify_custody_transfer(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_custody_transfer(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsCustodyChainOk)]
pub fn robotics_custody_chain_ok(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::custody_chain_ok(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyTimeQualityAttestation)]
pub fn robotics_verify_time_quality_attestation(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_time_quality_attestation(
        params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsTimeQualityPermits)]
pub fn robotics_time_quality_permits(params_json: &str) -> Result<String, JsError> {
    rjson::time_quality_permits(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsScheduleProblem)]
pub fn robotics_schedule_problem(params_json: &str) -> Result<String, JsError> {
    rjson::schedule_problem(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyAutonomySchedule)]
pub fn robotics_verify_autonomy_schedule(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_autonomy_schedule(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsSelectEnvelope)]
pub fn robotics_select_envelope(params_json: &str) -> Result<String, JsError> {
    rjson::select_envelope(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsAutonomyPermits)]
pub fn robotics_autonomy_permits(params_json: &str) -> Result<String, JsError> {
    rjson::autonomy_permits(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsIntegrityAttestationHash)]
pub fn robotics_integrity_attestation_hash(params_json: &str) -> Result<String, JsError> {
    rjson::integrity_attestation_hash(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyIntegrityRiskAttestation)]
pub fn robotics_verify_integrity_risk_attestation(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_integrity_risk_attestation(
        params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyIntegrityChain)]
pub fn robotics_verify_integrity_chain(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_integrity_chain(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsIntegrityAuthorityLevel)]
pub fn robotics_integrity_authority_level(params_json: &str) -> Result<String, JsError> {
    rjson::integrity_authority_level(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyFreshnessToken)]
pub fn robotics_verify_freshness_token(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_freshness_token(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsEpochGapBudget)]
pub fn robotics_epoch_gap_budget(params_json: &str) -> Result<String, JsError> {
    rjson::epoch_gap_budget(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsEpochAcceptable)]
pub fn robotics_epoch_acceptable(params_json: &str) -> Result<String, JsError> {
    rjson::epoch_acceptable(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsNonceAcceptable)]
pub fn robotics_nonce_acceptable(params_json: &str) -> Result<String, JsError> {
    rjson::nonce_acceptable(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsDecayWeight)]
pub fn robotics_decay_weight(params_json: &str) -> Result<String, JsError> {
    rjson::decay_weight(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsDecayPermits)]
pub fn robotics_decay_permits(params_json: &str) -> Result<String, JsError> {
    rjson::decay_permits(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsRegionContains)]
pub fn robotics_region_contains(params_json: &str) -> Result<String, JsError> {
    rjson::region_contains(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsRegionAttenuates)]
pub fn robotics_region_attenuates(params_json: &str) -> Result<String, JsError> {
    rjson::region_attenuates(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyGeoscopedGrant)]
pub fn robotics_verify_geoscoped_grant(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_geoscoped_grant(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsGeoscopePermits)]
pub fn robotics_geoscope_permits(params_json: &str) -> Result<String, JsError> {
    rjson::geoscope_permits(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyRangeObservation)]
pub fn robotics_verify_range_observation(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_range_observation(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsCountConsistent)]
pub fn robotics_count_consistent(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::count_consistent(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsLocationConfirmed)]
pub fn robotics_location_confirmed(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::location_confirmed(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsKinematicallyReachable)]
pub fn robotics_kinematically_reachable(params_json: &str) -> Result<String, JsError> {
    rjson::kinematically_reachable(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsWithinBeam)]
pub fn robotics_within_beam(params_json: &str) -> Result<String, JsError> {
    rjson::within_beam(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyBeamPresence)]
pub fn robotics_verify_beam_presence(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_beam_presence(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsPropagateTwoBody)]
pub fn robotics_propagate_two_body(params_json: &str) -> Result<String, JsError> {
    rjson::propagate_two_body(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsReachableTwoBody)]
pub fn robotics_reachable_two_body(params_json: &str) -> Result<String, JsError> {
    rjson::reachable_two_body(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyPerceptionClaim)]
pub fn robotics_verify_perception_claim(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_perception_claim(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsCrossCheckPerception)]
pub fn robotics_cross_check_perception(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::cross_check_perception(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyInteractionAttestation)]
pub fn robotics_verify_interaction_attestation(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_interaction_attestation(
        params_json,
        &host_now_iso(),
        post_quantum_json.as_deref(),
    )
    .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsNodeStanding)]
pub fn robotics_node_standing(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::node_standing(params_json, &host_now_iso(), post_quantum_json.as_deref()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsExpectedRangeM)]
pub fn robotics_expected_range_m(params_json: &str) -> Result<String, JsError> {
    rjson::expected_range_m(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsRadialVelocityMps)]
pub fn robotics_radial_velocity_mps(params_json: &str) -> Result<String, JsError> {
    rjson::radial_velocity_mps(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsExpectedDopplerHz)]
pub fn robotics_expected_doppler_hz(params_json: &str) -> Result<String, JsError> {
    rjson::expected_doppler_hz(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsCheckPresence)]
pub fn robotics_check_presence(params_json: &str) -> Result<String, JsError> {
    rjson::check_presence(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyPresenceAttestation)]
pub fn robotics_verify_presence_attestation(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_presence_attestation(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsProvenanceAttestationId)]
pub fn robotics_provenance_attestation_id(params_json: &str) -> Result<String, JsError> {
    rjson::provenance_attestation_id(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyProvenanceChain)]
pub fn robotics_verify_provenance_chain(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_provenance_chain(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyDistressAttestation)]
pub fn robotics_verify_distress_attestation(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_distress_attestation(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsIsQuarantined)]
pub fn robotics_is_quarantined(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::is_quarantined(params_json, &host_now_iso(), post_quantum_json.as_deref()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyTrustStateUpdate)]
pub fn robotics_verify_trust_state_update(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_trust_state_update(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsAcceptTrustStateUpdate)]
pub fn robotics_accept_trust_state_update(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::accept_trust_state_update(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyKeyContinuity)]
pub fn robotics_verify_key_continuity(
    params_json: &str,
    post_quantum_json: Option<String>,
) -> Result<String, JsError> {
    rjson::verify_key_continuity(params_json, &host_now_iso(), post_quantum_json.as_deref())
        .map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsPreservesOrNarrows)]
pub fn robotics_preserves_or_narrows(params_json: &str) -> Result<String, JsError> {
    rjson::preserves_or_narrows(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyRobotIdentityChain)]
pub fn robotics_verify_robot_identity_chain(params_json: &str) -> Result<String, JsError> {
    rjson::verify_robot_identity_chain(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsVerifyChainAgainstHead)]
pub fn robotics_verify_chain_against_head(params_json: &str) -> Result<String, JsError> {
    rjson::verify_chain_against_head(params_json, &host_now_iso()).map_err(jerr)
}

#[wasm_bindgen(js_name = roboticsValidateSafetySummary)]
pub fn robotics_validate_safety_summary(params_json: &str) -> Result<String, JsError> {
    rjson::validate_safety_summary(params_json, &host_now_iso()).map_err(jerr)
}

// --------------------------------------------------------------------------
// The verifier decision, issuance, replay identity and default trusted roots
// (I/O-free: JavaScript fetches, the core decides)
// --------------------------------------------------------------------------

/// Decide whether to accept a credential, as the reference verifier decides
/// it, with everything the caller fetched in one JSON request (see
/// vouch_core::decision::decide_json): {"credential", "now",
/// "clockSkewSeconds", "publicKey", "mldsaPublicKey", "trustedKeys",
/// "resolvedKeys", "mldsaKeys", "documents", "didLogs", "didLogsB64",
/// "seenVersionIds", "limits", "logNow", "trustedRoot",
/// "requirePostQuantum", "expectedResource", "checkStatus", "statusLists",
/// "maxDepth", "maxReplayWindowSeconds", "allowedIssuers"}. Returns a JSON
/// string {"valid", "reason", "passport", "replay", "didLogVersions",
/// "didLogErrors"}. did:webvh logs are checked against Date.now() unless
/// logNow is given. Throws on a malformed request, and with a message
/// starting "missing_mldsa_key" when the issuer's Ed25519 key was handed
/// over for a post-quantum proof and no ML-DSA-44 key is known.
#[wasm_bindgen(js_name = verifyDecision)]
pub fn verify_decision(request_json: &str) -> Result<String, JsError> {
    vouch_core::decision::decide_json_with_clock(&parse(request_json)?, log_clock())
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// What to fetch before verifyDecision: the decision request plus "phase":
/// "documents" (first) or "statusLists" (after the documents are in; named
/// only once every signature verifies). A refusal means nothing is to be
/// fetched. Returns a JSON string {"refusal", "dids", "statusLists",
/// "truncated"}. The caller keeps its own fetch time budget, SSRF rules and
/// response size cap.
#[wasm_bindgen(js_name = verifyInputsNeeded)]
pub fn verify_inputs_needed(request_json: &str) -> Result<String, JsError> {
    vouch_core::decision::fetch_plan_json_with_clock(&parse(request_json)?, log_clock())
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// The replay key and keep-until of a credential that has verified:
/// {"credential", "now", "clockSkewSeconds", "maxReplayWindowSeconds"} to a
/// JSON string {"key", "expiresAt", "singleUse"}.
#[wasm_bindgen(js_name = replayIdentity)]
pub fn replay_identity(request_json: &str) -> Result<String, JsError> {
    vouch_core::decision::replay_identity_json(&parse(request_json)?)
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// Issue a Vouch Credential as the reference Signer does (see
/// vouch_core::issuance::issue_json). Returns the signed credential as a
/// JSON string; throws with the reference's refusal.
#[wasm_bindgen(js_name = issueCredential)]
pub fn issue_credential(request_json: &str) -> Result<String, JsError> {
    // The core wipes its copies of the signing keys (the JavaScript string
    // itself is the caller's).
    vouch_core::issuance::issue_json_text(request_json.to_string())
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// Issue a replica grant, as sdk::AgentIdentity::issue_replica does: one DID
/// per running copy of an agent. The copy makes its own key
/// (generateEd25519) and the parent signs it a grant that names the copy as
/// delegatee and carries `replicaOf` (the parent's DID), so the copy may act
/// under it and never hand it on (replica_chain_too_long).
///
/// request_json is {"issuer" (the parent's DID), "ed25519Seed" (the parent's
/// seed, base64), "replica" (the copy's DID), "action", "target",
/// "resource", "validSeconds" (default 86400, one day), "credentialStatus"
/// (a status list entry, so the parent can revoke the grant), "now"
/// (default: the JavaScript clock), "mldsaSecretKey" and "mldsaPublicKey"
/// (the parent's ML-DSA key, base64, from generateMldsa), "postQuantum"
/// (default true: the grant carries both signatures, as every check asks for
/// by default; false signs with Ed25519 alone)}. Returns the signed grant as
/// a JSON string; throws on any other member, a missing field or key, or a
/// copy that has the parent's own DID. The grant is signed by the parent alone, never
/// under a grant of its own.
#[wasm_bindgen(js_name = issueReplicaGrant)]
pub fn issue_replica_grant(request_json: &str) -> Result<String, JsError> {
    const MEMBERS: [&str; 12] = [
        "issuer",
        "ed25519Seed",
        "mldsaSecretKey",
        "mldsaPublicKey",
        "postQuantum",
        "replica",
        "action",
        "target",
        "resource",
        "validSeconds",
        "credentialStatus",
        "now",
    ];
    let mut request = parse(request_json)?;
    let out = replica_grant(&mut request, &MEMBERS);
    // Wipe the signing keys from the parsed request (the text handed over is
    // the caller's).
    vouch_core::issuance::wipe_secrets(&mut request);
    out
}

fn replica_grant(request: &mut Value, members: &[&str]) -> Result<String, JsError> {
    let obj = request
        .as_object_mut()
        .ok_or_else(|| JsError::new("the request must be a JSON object"))?;
    // The name given is not repeated: a key pasted in the wrong place would
    // end up in a log.
    if obj.keys().any(|k| !members.contains(&k.as_str())) {
        return Err(JsError::new(&format!(
            "issueReplicaGrant takes only these members: {}",
            members.join(", ")
        )));
    }
    // null means not given, so the default below applies.
    for name in ["validSeconds", "now"] {
        if obj.get(name).is_some_and(Value::is_null) {
            obj.remove(name);
        }
    }
    let mut field = |name: &str| -> Result<Value, JsError> {
        match obj.remove(name) {
            Some(Value::String(s)) if !s.is_empty() => Ok(Value::String(s)),
            _ => Err(JsError::new(&format!("{name} must be a non-empty text"))),
        }
    };
    let (replica, action, target, resource) = (
        field("replica")?,
        field("action")?,
        field("target")?,
        field("resource")?,
    );
    let parent = match obj.get("issuer") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => return Err(JsError::new("issuer must be the parent's DID")),
    };
    if replica.as_str() == Some(parent.as_str()) {
        return Err(JsError::new("a replica needs a DID of its own"));
    }
    match obj.get("postQuantum") {
        None => {
            obj.insert("postQuantum".into(), Value::Bool(true));
        }
        Some(Value::Bool(_)) => {}
        Some(_) => return Err(JsError::new("postQuantum must be true or false")),
    }
    if obj["postQuantum"] == Value::Bool(true)
        && ["mldsaSecretKey", "mldsaPublicKey"]
            .iter()
            .any(|name| !matches!(obj.get(*name), Some(Value::String(s)) if !s.is_empty()))
    {
        return Err(JsError::new(
            "a replica grant is signed with both keys: give the parent's mldsaSecretKey and \
             mldsaPublicKey (from generateMldsa), or postQuantum: false to sign with Ed25519 alone",
        ));
    }
    let mut intent = serde_json::Map::new();
    intent.insert("action".into(), action);
    intent.insert("target".into(), target);
    intent.insert("resource".into(), resource);
    intent.insert("delegatee".into(), replica);
    intent.insert(
        vouch_core::grant_chain::REPLICA_OF.into(),
        Value::String(parent),
    );
    obj.insert("intent".into(), Value::Object(intent));
    obj.entry("validSeconds").or_insert(json!(86_400));
    if !obj.contains_key("now") {
        obj.insert("now".into(), Value::String(host_now_iso()));
    }
    vouch_core::issuance::issue_json(request)
        .map(|v| v.to_string())
        .map_err(jerr)
}

// --------------------------------------------------------------------------
// Rule entry points the TypeScript SDK calls (the SDK keeps only fetching,
// stores and keys; every rule is here).
// --------------------------------------------------------------------------

fn json_call(
    request_json: &str,
    f: fn(&Value) -> vouch_core::error::Result<Value>,
) -> Result<String, JsError> {
    f(&parse(request_json)?)
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// A credential's shape, dates and proof fields, no signature checked:
/// {"credential", "now", "clockSkewSeconds", "expectedResource"} to
/// {"problem"} (null when nothing is wrong).
#[wasm_bindgen(js_name = checkStructureOnly)]
pub fn check_structure_only(request_json: &str) -> Result<String, JsError> {
    json_call(request_json, vouch_core::decision::structure_only_json)
}

/// Only the embedded delegation chain (a decision request) to {"reason"}.
#[wasm_bindgen(js_name = verifyDelegationChainRequest)]
pub fn verify_delegation_chain_request(request_json: &str) -> Result<String, JsError> {
    vouch_core::decision::delegation_chain_json_with_clock(&parse(request_json)?, log_clock())
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// A trusted root as a DID: {"root"} to {"did"}; throws when it is neither
/// a DID nor a domain name.
#[wasm_bindgen(js_name = normalizeTrustedRoot)]
pub fn normalize_trusted_root(request_json: &str) -> Result<String, JsError> {
    json_call(request_json, vouch_core::decision::normalize_root_json)
}

/// The guard's session check (see vouch_core::live_pass).
#[wasm_bindgen(js_name = guardSessionRefusal)]
pub fn guard_session_refusal(request_json: &str) -> Result<String, JsError> {
    json_call(request_json, vouch_core::live_pass::session_refusal_json)
}

/// The guard's authority check, after the host asked its authority source.
#[wasm_bindgen(js_name = guardAuthorityRefusal)]
pub fn guard_authority_refusal(request_json: &str) -> Result<String, JsError> {
    json_call(request_json, vouch_core::live_pass::authority_refusal_json)
}

/// Verify a LivePass (one vitals service, or M of N): {"ok", "reason"}.
#[wasm_bindgen(js_name = verifyLivePass)]
pub fn verify_live_pass(request_json: &str) -> Result<String, JsError> {
    json_call(request_json, vouch_core::live_pass::verify_live_pass_json)
}

/// A LivePass's decayed trust at a moment, against a threshold.
#[wasm_bindgen(js_name = evaluateTrust)]
pub fn evaluate_trust(request_json: &str) -> Result<String, JsError> {
    json_call(request_json, vouch_core::live_pass::evaluate_trust_json)
}

/// Authority Freshness with the caller's own consequence -> rule map:
/// {"tier", "livePassEpoch", "lastSeenEpoch", "currentStatus",
/// "liveCosignOk", "policy": {tier: {enforceEpoch, requireLiveCosign}}} to
/// {allow, tier, reason}.
#[wasm_bindgen(js_name = evaluateAuthorityFreshnessPolicy)]
pub fn evaluate_authority_freshness_policy(request_json: &str) -> Result<String, JsError> {
    // The core's one reader, as every other binding uses: every policy flag
    // must be true or false, currentStatus text or null, and liveCosignOk
    // true, false or null. Anything else is an error, never a silent "off".
    let req = parse(request_json)?;
    Ok(authority_state::freshness_json(&req)
        .map_err(jerr)?
        .to_string())
}

/// The index of the first equivocation proof in `proofsJson` that holds for
/// `did` under `publicKey` (a did:key DID or the raw key in base64), or -1.
#[wasm_bindgen(js_name = equivocationProofAppliesTo)]
pub fn equivocation_proof_applies_to(
    proofs_json: &str,
    did: &str,
    public_key: &str,
) -> Result<i32, JsError> {
    let proofs = parse(proofs_json)?;
    let items: Vec<Value> = match proofs {
        Value::Array(a) => a,
        other => vec![other],
    };
    let key = lineage::public_key_from_text(public_key).unwrap_or_default();
    let found = lineage::proof_applies_to(&items, did, &key);
    Ok(found
        .and_then(|p| items.iter().position(|q| std::ptr::eq(q, p)))
        .map_or(-1, |i| i as i32))
}

/// Why a heartbeat's predecessor field is malformed, or null.
#[wasm_bindgen(js_name = lineagePredecessorProblem)]
pub fn lineage_predecessor_problem(value_json: &str) -> Result<Option<String>, JsError> {
    Ok(lineage::predecessor_problem(&parse(value_json)?))
}

/// The predecessor's key ("genesis" or "session:<id>").
#[wasm_bindgen(js_name = lineagePredecessorKey)]
pub fn lineage_predecessor_key(value_json: &str) -> Result<String, JsError> {
    Ok(lineage::predecessor_key(&parse(value_json)?))
}

/// Why a heartbeat request is malformed, or null.
#[wasm_bindgen(js_name = heartbeatRequestProblem)]
pub fn heartbeat_request_problem(value_json: &str) -> Result<Option<String>, JsError> {
    Ok(lineage::heartbeat_request_problem(&parse(value_json)?))
}

/// Throws when the text is not JSON or names a key twice in one object
/// (readers resolve that differently, so every reader must see the same
/// object). Keys are compared after unescaping, as the reference compares
/// them.
#[wasm_bindgen(js_name = checkJsonNoDuplicates)]
pub fn check_json_no_duplicates(text: &str) -> Result<(), JsError> {
    authority_state::parse_json_no_duplicates(text)
        .map(|_| ())
        .map_err(jerr)
}

/// True when the text is a DID as heartbeats and their proofs require.
#[wasm_bindgen(js_name = lineageIsDidSyntax)]
pub fn lineage_is_did_syntax(s: &str) -> bool {
    lineage::is_did_syntax(s)
}

/// True when the JSON value is a canary value (u + 43 base64url characters
/// of a 32-byte value, unused bits zero).
#[wasm_bindgen(js_name = lineageIsCanaryValue)]
pub fn lineage_is_canary_value(value_json: &str) -> Result<bool, JsError> {
    Ok(lineage::is_canary_value(&parse(value_json)?))
}

/// The delegation links for signing an intent under a parent grant or grant
/// chain: {"parentCredential", "intent", "signerDid", "now", and the keys at
/// hand as for checkParentGrants} to the links; throws with the reference's
/// refusal.
#[wasm_bindgen(js_name = delegationLinks)]
pub fn delegation_links(request_json: &str) -> Result<String, JsError> {
    json_call(request_json, vouch_core::issuance::delegation_links_json)
}

/// The intent as a signer signs it under a parent grant or grant chain:
/// {"parentCredential", "intent"} to the intent, with the currency the grants'
/// policy names added to an amount or a sub-grant's policy that has none.
#[wasm_bindgen(js_name = intentInGrantCurrency)]
pub fn intent_in_grant_currency(request_json: &str) -> Result<String, JsError> {
    json_call(
        request_json,
        vouch_core::issuance::intent_in_grant_currency_json,
    )
}

/// Check the proofs of a parent grant or grant chain with the keys at hand,
/// as signing under it does: {"parentCredential", "now", "documents"?,
/// "resolvedKeys"?, "mldsaKeys"?, "slhdsa128Keys"?} to {"refusal",
/// "unchecked": [{"did", "what", "grantDigest"}]}. Nothing is fetched.
#[wasm_bindgen(js_name = checkParentGrants)]
pub fn check_parent_grants(request_json: &str) -> Result<String, JsError> {
    json_call(request_json, vouch_core::issuance::check_parent_grants_json)
}

/// The grant chain rules (see vouch_core::grant_chain::rules_json):
/// {"fn", ...arguments} to {"ok"} or {"error", "kind"}.
#[wasm_bindgen(js_name = grantChainRules)]
pub fn grant_chain_rules(request_json: &str) -> Result<String, JsError> {
    json_call(request_json, vouch_core::grant_chain::rules_json)
}

/// The capability rules a binding's own walks use (see
/// vouch_core::attenuation::rules_json): {"fn", ...arguments} to {"ok"}.
#[wasm_bindgen(js_name = attenuationRules)]
pub fn attenuation_rules(request_json: &str) -> Result<String, JsError> {
    json_call(request_json, vouch_core::attenuation::rules_json)
}

// --------------------------------------------------------------------------
// Fleet chains, trusted root keys and root-identity recovery (the functions
// the C ABI and UniFFI export under the same names)
// --------------------------------------------------------------------------

fn text_list(json_text: &str, what: &str) -> Result<Vec<String>, JsError> {
    vouch_core::authority_state::parse_json_no_duplicates(json_text)
        .map_err(|e| e.to_string())
        .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
        .map_err(|_| JsError::new(&format!("{what} must be a JSON array of strings")))
}

fn key_map(
    json_text: &str,
    what: &str,
) -> Result<std::collections::BTreeMap<String, Vec<u8>>, JsError> {
    let given: std::collections::BTreeMap<String, String> =
        vouch_core::authority_state::parse_json_no_duplicates(json_text)
            .map_err(|e| e.to_string())
            .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
            .map_err(|_| {
                JsError::new(&format!(
                    "{what} must be a JSON object of DID to base64 key"
                ))
            })?;
    let mut out = std::collections::BTreeMap::new();
    for (did, key) in given {
        out.insert(did, b64d(&key)?);
    }
    Ok(out)
}

/// Why a presented chain (a JSON array of credential texts, root grant first)
/// is not bound credential to credential: "null", or {index, code, reason}.
#[wasm_bindgen(js_name = presentedChainProblem)]
pub fn presented_chain_problem(credentials_json: &str) -> Result<String, JsError> {
    let parsed: Vec<Value> = text_list(credentials_json, "credentials")?
        .iter()
        .map(|c| vouch_core::authority_state::parse_json_no_duplicates(c).unwrap_or(Value::Null))
        .collect();
    Ok(
        match vouch_core::grant_chain::presented_chain_problem(&parsed) {
            None => "null".into(),
            Some((index, code)) => json!({
                "index": index,
                "code": code,
                "reason": format!("credential {index}: {code}"),
            })
            .to_string(),
        },
    )
}

/// The identifiers the fleet revocation check asks about, as a JSON array.
#[wasm_bindgen(js_name = fleetRevocationCandidates)]
pub fn fleet_revocation_candidates(credentials_json: &str) -> Result<String, JsError> {
    let parsed: Vec<Value> = text_list(credentials_json, "credentials")?
        .iter()
        .map(|c| vouch_core::authority_state::parse_json_no_duplicates(c).unwrap_or(Value::Null))
        .collect();
    Ok(json!(vouch_core::fleet::revocation_candidates(&parsed)).to_string())
}

/// Verify a fleet chain (credential texts, root grant first, leaf last).
/// `trustedRootJson` is {root DID: base64 Ed25519 key}; `optionsJson` is
/// {"nowIso" (required), "clockSkewSeconds", "revoked", "requireAction",
/// "requireTarget", "requireResource", "checkStatus", "statusLists",
/// "maxDepth", "mldsaKeys" ({DID: "u" ML-DSA Multikey}, for issuers whose
/// ML-DSA key you pinned), "requirePostQuantum" (default true)}. Returns {"ok", "reason", "leaf", "rootDid"}, plus "limit"
/// ("size" or "depth") when the reason is verifier_budget_exceeded, and
/// "code" on a refusal that has one (see `codeFor`).
#[wasm_bindgen(js_name = verifyDelegatedChain)]
pub fn verify_delegated_chain(
    credentials_json: &str,
    trusted_root_json: &str,
    options_json: &str,
) -> Result<String, JsError> {
    let creds = text_list(credentials_json, "credentials")?;
    let roots = key_map(trusted_root_json, "trustedRoot")?;
    let opts: Value = parse(options_json)?;
    let opts = opts
        .as_object()
        .ok_or_else(|| JsError::new("options must be a JSON object"))?;
    let text = |k: &str| -> Result<Option<String>, JsError> {
        match opts.get(k) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(JsError::new(&format!("options.{k} must be a string"))),
        }
    };
    let now = text("nowIso")?.ok_or_else(|| JsError::new("options.nowIso is required"))?;
    let skew = match opts.get("clockSkewSeconds") {
        None => 30,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| JsError::new("options.clockSkewSeconds must be an integer"))?,
    };
    vouch_core::time::check_clock_skew(skew).map_err(jerr)?;
    vouch_core::time::parse_protocol_time_ns(&now).map_err(jerr)?;
    let revoked: Vec<String> = match opts.get("revoked") {
        None => Vec::new(),
        Some(v) => serde_json::from_value(v.clone())
            .map_err(|_| JsError::new("options.revoked must be a list of strings"))?,
    };
    let check_status = match opts.get("checkStatus") {
        None => true,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| JsError::new("options.checkStatus must be true or false"))?,
    };
    let lists = match opts.get("statusLists") {
        None => None,
        Some(Value::Object(m)) => Some(m),
        Some(_) => return Err(JsError::new("options.statusLists must be a JSON object")),
    };
    let (action, target, resource) = (
        text("requireAction")?,
        text("requireTarget")?,
        text("requireResource")?,
    );
    let max_depth = match opts.get("maxDepth") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|d| usize::try_from(d).ok())
                .ok_or_else(|| JsError::new("options.maxDepth must be a whole number from 0"))?,
        ),
    };
    let mldsa_keys = match opts.get("mldsaKeys") {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => {
            let mut keys = std::collections::BTreeMap::new();
            for (did, key) in m {
                let raw = vouch_core::decision::mldsa_key_from_json(key).ok_or_else(|| {
                    JsError::new(&format!(
                        "options.mldsaKeys[{did}] must be an ML-DSA Multikey (\"u\", base64url)"
                    ))
                })?;
                keys.insert(did.clone(), raw);
            }
            Some(keys)
        }
        Some(_) => return Err(JsError::new("options.mldsaKeys must be a JSON object")),
    };
    let require_post_quantum = match opts.get("requirePostQuantum") {
        None => true,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| JsError::new("options.requirePostQuantum must be true or false"))?,
    };
    let parsed: Vec<Value> = creds
        .iter()
        .map(|c| vouch_core::authority_state::parse_json_no_duplicates(c).unwrap_or(Value::Null))
        .collect();
    let r = vouch_core::fleet::verify_delegated_chain(
        &parsed,
        &vouch_core::fleet::FleetOptions {
            trusted_root: &roots,
            revoked: &revoked,
            now_iso: &now,
            clock_skew_seconds: skew,
            require_action: action.as_deref(),
            require_target: target.as_deref(),
            require_resource: resource.as_deref(),
            check_status,
            status_lists: lists,
            max_depth,
            mldsa_keys: mldsa_keys.as_ref(),
            require_post_quantum,
        },
    );
    Ok(r.to_json().to_string())
}

fn split_args(threshold: &JsValue, shares: &JsValue) -> Result<(u16, u16), JsError> {
    let threshold = whole_arg(threshold, "threshold", 0, MAX_SAFE_INTEGER)?;
    let shares = whole_arg(shares, "shares", 0, MAX_SAFE_INTEGER)?;
    if !(2..=255).contains(&threshold) || shares < threshold || shares > 255 {
        return Err(JsError::new("require 2 <= threshold <= shares <= 255"));
    }
    Ok((threshold as u16, shares as u16))
}

/// Shamir-split a secret (base64) into shares: a JSON array of share texts.
#[wasm_bindgen(js_name = recoverySplitSecret)]
pub fn recovery_split_secret(
    secret_b64: &str,
    #[wasm_bindgen(unchecked_param_type = "number")] threshold: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] shares: JsValue,
) -> Result<String, JsError> {
    let (t, n) = split_args(&threshold, &shares)?;
    vouch_core::recovery_json::split_secret(secret_b64, t, n).map_err(jerr)
}

/// Combine recovery shares (a JSON array) back into the secret (base64).
#[wasm_bindgen(js_name = recoveryCombineShares)]
pub fn recovery_combine_shares(shares_json: &str) -> Result<String, JsError> {
    vouch_core::recovery_json::combine_shares(shares_json).map_err(jerr)
}

/// Split an Ed25519 identity seed (base64) into recovery shares.
#[wasm_bindgen(js_name = recoverySplitIdentity)]
pub fn recovery_split_identity(
    seed_b64: &str,
    #[wasm_bindgen(unchecked_param_type = "number")] threshold: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] shares: JsValue,
) -> Result<String, JsError> {
    let (t, n) = split_args(&threshold, &shares)?;
    vouch_core::recovery_json::split_identity(seed_b64, t, n).map_err(jerr)
}

/// Split a whole identity ({"did"?, "seed", "keys"?}) into recovery shares.
#[wasm_bindgen(js_name = recoverySplitIdentityKeys)]
pub fn recovery_split_identity_keys(
    identity_json: &str,
    #[wasm_bindgen(unchecked_param_type = "number")] threshold: JsValue,
    #[wasm_bindgen(unchecked_param_type = "number")] shares: JsValue,
) -> Result<String, JsError> {
    let (t, n) = split_args(&threshold, &shares)?;
    vouch_core::recovery_json::split_identity_keys(identity_json, t, n).map_err(jerr)
}

/// Recover an identity from recovery shares (a JSON array); an empty did uses
/// the DID the shares carry. Returns {did, seed, public_key, keys}.
#[wasm_bindgen(js_name = recoveryRecoverIdentity)]
pub fn recovery_recover_identity(shares_json: &str, did: &str) -> Result<String, JsError> {
    vouch_core::recovery_json::recover_identity(shares_json, did).map_err(jerr)
}

/// The policy rules as one entry (see `vouch_core::policy::rules_json`):
/// `{fn: "load" | "allow" | "check", ...}`. An error means refuse.
#[wasm_bindgen(js_name = policyRules)]
pub fn policy_rules(request_json: &str) -> Result<String, JsError> {
    vouch_core::policy::rules_json(&parse(request_json)?)
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// The guard rules as one entry (see `vouch_core::guard::rules_json`): `{fn:
/// "start" | "reasons" | "toolCall" | "step", ...}`. An error means refuse.
#[wasm_bindgen(js_name = guardRules)]
pub fn guard_rules(request_json: &str) -> Result<String, JsError> {
    vouch_core::guard::rules_json(&parse(request_json)?)
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// Where a guard records its decisions, and the entry for one (see
/// `vouch_core::guard_audit::rules_json`): `{fn: "place" | "entry", ...}`.
/// The browser build writes no file: Node writes the trail itself.
#[wasm_bindgen(js_name = guardAudit)]
pub fn guard_audit(request_json: &str) -> Result<String, JsError> {
    vouch_core::guard_audit::rules_json(&parse(request_json)?)
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// Run a rule whose request may hold a secret. The library wipes its own
/// copies. JavaScript keeps the ones it has.
fn secret_rule(
    request_json: &str,
    rule: fn(String) -> vouch_core::Result<Value>,
) -> Result<String, JsError> {
    rule(request_json.to_string())
        .map(vouch_core::jcs::secret_json_text)
        .map_err(jerr)
}

/// The accountability rules as one entry (see
/// `vouch_core::accountability_json::rules_json_text`): the audit trail, the
/// public log, outcomes and history. An error means no.
#[wasm_bindgen(js_name = accountabilityRules)]
pub fn accountability_rules(request_json: &str) -> Result<String, JsError> {
    secret_rule(
        request_json,
        vouch_core::accountability_json::rules_json_text,
    )
}

/// The identity rules as one entry (see `vouch_core::identity::rules_json`).
/// An error means no.
#[wasm_bindgen(js_name = identityRules)]
pub fn identity_rules(request_json: &str) -> Result<String, JsError> {
    secret_rule(request_json, vouch_core::identity::rules_json_text)
}

/// The rules of every limit as one entry (see
/// `vouch_core::limits::rules_json`). An error means no.
#[wasm_bindgen(js_name = limitsRules)]
pub fn limits_rules(request_json: &str) -> Result<String, JsError> {
    secret_rule(request_json, vouch_core::limits::rules_json_text)
}

/// The job card rules as one entry (see `vouch_core::job::rules_json`). The
/// counter on disk is not in the browser build. An error means no.
#[wasm_bindgen(js_name = jobRules)]
pub fn job_rules(request_json: &str) -> Result<String, JsError> {
    secret_rule(request_json, vouch_core::job::rules_json_text)
}

/// The media rules as one entry (see `vouch_core::media_rules::rules_json`).
/// An error means no.
#[wasm_bindgen(js_name = mediaRules)]
pub fn media_rules(request_json: &str) -> Result<String, JsError> {
    secret_rule(request_json, vouch_core::media_rules::rules_json_text)
}

/// The transport rules as one entry (see
/// `vouch_core::transport_rules::rules_json`). An error means no.
#[wasm_bindgen(js_name = transportRules)]
pub fn transport_rules(request_json: &str) -> Result<String, JsError> {
    secret_rule(request_json, vouch_core::transport_rules::rules_json_text)
}

/// The tool rules as one entry (see `vouch_core::tool_rules::rules_json`).
/// `{"fn": "kernelRules", "scope": [...]}` compiles a kernel scope whose
/// entries may carry breaker labels (`private_data`, `untrusted_input`,
/// `exfiltration`); `"chainBreaker": true` checks it as one grant of a
/// chain that uses them, and `{"fn": "kernelChainBreaker", "grants": [...]}`
/// gives that flag for a chain. An error means no.
#[wasm_bindgen(js_name = toolRules)]
pub fn tool_rules(request_json: &str) -> Result<String, JsError> {
    secret_rule(request_json, vouch_core::tool_rules::rules_json_text)
}

/// The media rules that read a whole file or sound (see
/// `vouch_core::media_rules::bytes_json`). "watermarkEmbed" writes the marked
/// sound over `data`, and only when the call succeeds.
#[wasm_bindgen(js_name = mediaBytes)]
pub fn media_bytes(request_json: &str, data: &mut [u8]) -> Result<String, JsError> {
    let (answer, marked) =
        vouch_core::media_rules::bytes_json_text(request_json, data).map_err(jerr)?;
    if let Some(marked) = marked {
        if marked.len() != data.len() {
            return Err(JsError::new("the answer has another length than the data"));
        }
        data.copy_from_slice(&marked);
    }
    Ok(answer.to_string())
}

/// The heartbeat rules as one entry (see
/// `vouch_core::heartbeat::rules_json`). An error means no.
#[wasm_bindgen(js_name = heartbeatRules)]
pub fn heartbeat_rules(request_json: &str) -> Result<String, JsError> {
    vouch_core::heartbeat::rules_json(&parse(request_json)?)
        .map(|v| v.to_string())
        .map_err(jerr)
}

/// A new canary secret: 32 random bytes as a canary value. Keep it until
/// the next heartbeat shows it.
#[wasm_bindgen(js_name = canarySecret)]
pub fn canary_secret() -> Result<String, JsError> {
    Ok(vouch_core::canary::new_secret().map_err(jerr)?.to_string())
}

/// The commitment to a canary secret, for the heartbeat before the one that
/// shows it.
#[wasm_bindgen(js_name = canaryCommitment)]
pub fn canary_commitment(secret: &str) -> Result<String, JsError> {
    vouch_core::canary::commitment(secret).map_err(jerr)
}
