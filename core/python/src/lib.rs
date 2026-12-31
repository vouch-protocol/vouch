//! `vouch._core`: the Vouch Protocol core for Python.
//!
//! The protocol's rules (the verifier's decision, issuance, delegation
//! chains, capability attenuation, authority state, live passes,
//! heartbeat lineage, trusted roots, JCS) live once, in the `vouch-core`
//! crate. This module hands them to Python the same way the C ABI hands them
//! to Go and the WASM build hands them to TypeScript: JSON text in, JSON
//! text out. Python keeps only the host's jobs (fetching, stores, keys held
//! in the process, and the Python API).
//!
//! Every call releases the GIL while the core works, and a failed call
//! raises `vouch._core.CoreError` (a `ValueError`) with the core's message.

use pyo3::create_exception;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyString};
use serde_json::{json, Value};
use vouch_core::error::{CoreError as RustError, Result};
use vouch_core::record_proof::SecondProof;

create_exception!(
    _core,
    CoreError,
    PyValueError,
    "The Vouch Protocol core refused a request; the message says why."
);

type Entry = fn(&Value) -> Result<Value>;

fn webvh_system_clock(request: &Value) -> Result<Value> {
    vouch_core::decision::delegation_chain_json_with_clock(
        request,
        vouch_core::did_webvh::LogClock::System,
    )
}

/// The trusted authorities, time and clock skew of an authority request.
#[allow(clippy::type_complexity)]
fn authority_request(
    request: &Value,
) -> Result<(
    Option<std::collections::BTreeMap<String, vouch_core::authority_state::AuthorityKeys>>,
    String,
    i64,
)> {
    let trusted = match request.get("trustedAuthorities") {
        None | Some(Value::Null) => None,
        Some(t) => Some(vouch_core::authority_state::trusted_authority_pins_from_json(
            t,
        )?),
    };
    let now = request
        .get("nowIso")
        .and_then(Value::as_str)
        .ok_or_else(|| RustError::Json("nowIso is required".into()))?
        .to_string();
    let skew = match request.get("clockSkewSeconds") {
        None | Some(Value::Null) => 30,
        Some(v) => vouch_core::time::clock_skew_from_json(v)?,
    };
    Ok((trusted, now, skew))
}

fn text_field<'a>(request: &'a Value, name: &str) -> Result<&'a str> {
    request
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| RustError::Json(format!("{name} must be text")))
}

/// {"credential": JSON text} to {"digest"}.
fn authority_state_digest(request: &Value) -> Result<Value> {
    let digest = vouch_core::authority_state::authority_state_digest_text(text_field(
        request,
        "credential",
    )?)?;
    Ok(json!({ "digest": digest }))
}

/// {"credential": JSON text, "trustedAuthorities"?, "publicKeyB64"?,
/// "mldsaPublicKey"?, "requirePostQuantum"?, "issuerDid"?, "nowIso",
/// "clockSkewSeconds"?} to {"valid", "passport"}.
fn verify_authority_state_bound(request: &Value) -> Result<Value> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let (trusted, now, skew) = authority_request(request)?;
    let key = match request.get("publicKeyB64").and_then(Value::as_str) {
        Some(k) => Some(
            STANDARD
                .decode(k)
                .map_err(|e| RustError::Json(format!("base64: {e}")))?,
        ),
        None => None,
    };
    let mldsa = vouch_core::hybrid::mldsa_public_of(request, "mldsaPublicKey")?;
    let passport = vouch_core::authority_state::verify_authority_state_bound_text_with(
        text_field(request, "credential")?,
        key.as_deref(),
        trusted.as_ref(),
        request.get("issuerDid").and_then(Value::as_str),
        SecondProof::from_json(request.get("requirePostQuantum"))?.with_key(mldsa.as_deref()),
        &now,
        skew,
    )?;
    Ok(json!({
        "valid": passport.is_some(),
        "passport": passport.map(|p| p.to_json()),
    }))
}

/// {"livePass"} to {"authority", "problem"}.
fn live_pass_authority(request: &Value) -> Result<Value> {
    let live_pass = request.get("livePass").unwrap_or(&Value::Null);
    let problem = live_pass
        .get("credentialSubject")
        .and_then(vouch_core::authority_state::live_pass_authority_problem);
    Ok(json!({
        "authority": vouch_core::authority_state::live_pass_authority_json(live_pass),
        "problem": problem,
    }))
}

/// {"state": JSON text or null, "trustedAuthorities", "livePass"?, "caller"?,
/// "requirePostQuantum"?, "nowIso", "clockSkewSeconds"?} to {"ok", "reason",
/// "passport"}.
fn check_attached_authority_state(request: &Value) -> Result<Value> {
    let (trusted, now, skew) = authority_request(request)?;
    let trusted =
        trusted.ok_or_else(|| RustError::Json("trustedAuthorities is required".into()))?;
    let verdict = vouch_core::authority_state::check_attached_authority_state_text_with(
        request.get("state").and_then(Value::as_str),
        &trusted,
        request.get("livePass").filter(|v| !v.is_null()),
        request.get("caller").and_then(Value::as_str),
        SecondProof::from_json(request.get("requirePostQuantum"))?,
        &now,
        skew,
    )?;
    Ok(match verdict {
        Ok(p) => json!({"ok": true, "reason": null, "passport": p.to_json()}),
        Err(reason) => json!({"ok": false, "reason": reason, "passport": null}),
    })
}

/// An issuance request that carries no key, so nothing secret passes
/// through the generic JSON entry.
fn issue_prepare(request: &Value) -> Result<Value> {
    for name in vouch_core::issuance::SECRET_MEMBERS {
        if request.get(name).is_some_and(|v| !v.is_null()) {
            return Err(RustError::Json(
                "a request with a key goes to issue_credential".into(),
            ));
        }
    }
    let mut request = request.clone();
    if let Some(obj) = request.as_object_mut() {
        obj.insert("prepare".into(), Value::Bool(true));
    }
    vouch_core::issuance::issue_json(&request)
}

/// {"did"} to the did:webvh DID's parts or {"error"} (see
/// `vouch_core::did_webvh::parse_json`).
fn parse_did_webvh(request: &Value) -> Result<Value> {
    Ok(vouch_core::did_webvh::parse_json(text_field(
        request, "did",
    )?))
}

/// The JSON entry points, by name. Each takes one JSON request and answers
/// in JSON; the names match the C ABI's `vouch_<name>` functions.
fn entry(name: &str) -> Option<Entry> {
    Some(match name {
        "verify_decision" => vouch_core::decision::decide_json,
        "verify_inputs_needed" => vouch_core::decision::fetch_plan_json,
        "replay_identity" => vouch_core::decision::replay_identity_json,
        "check_structure_only" => vouch_core::decision::structure_only_json,
        "verify_delegation_chain_request" => webvh_system_clock,
        "normalize_trusted_root" => vouch_core::decision::normalize_root_json,
        // SLH-DSA-SHA2-128s: the public half of a saved key, and verify. A
        // request with a secret key to sign with goes to slhdsa128_sign.
        "slhdsa128_verify" => vouch_core::slh::verify_json,
        // Without a key: {"prepare": true} for the unsigned credential and
        // its signing input. A request with a key goes to issue_credential.
        "issue_credential_prepare" => issue_prepare,
        "delegation_links" => vouch_core::issuance::delegation_links_json,
        "intent_in_grant_currency" => vouch_core::issuance::intent_in_grant_currency_json,
        "check_parent_grants" => vouch_core::issuance::check_parent_grants_json,
        "grant_chain_rules" => vouch_core::grant_chain::rules_json,
        "revoked_list_file" => vouch_core::revoked_file::rules_json,
        "guard_audit" => vouch_core::guard_audit::rules_json,
        "attenuation_rules" => vouch_core::attenuation::rules_json,
        "lineage_rules" => vouch_core::lineage::rules_json,
        "guard_session_refusal" => vouch_core::live_pass::session_refusal_json,
        "guard_authority_refusal" => vouch_core::live_pass::authority_refusal_json,
        "verify_live_pass" => vouch_core::live_pass::verify_live_pass_json,
        "evaluate_trust" => vouch_core::live_pass::evaluate_trust_json,
        "evaluate_authority_freshness" => vouch_core::authority_state::freshness_json,
        "authority_state_rules" => vouch_core::authority_state::rules_json,
        "authority_state_digest" => authority_state_digest,
        "verify_authority_state_bound" => verify_authority_state_bound,
        "live_pass_authority" => live_pass_authority,
        "check_attached_authority_state" => check_attached_authority_state,
        "status_list_rules" => vouch_core::status_list::rules_json,
        "time_rules" => vouch_core::time_json::rules_json,
        "policy_rules" => vouch_core::policy::rules_json,
        "guard_rules" => vouch_core::guard::rules_json,
        "heartbeat_rules" => vouch_core::heartbeat::rules_json,
        "verify_did_webvh_log" => vouch_core::did_webvh::verify_log_json,
        "parse_did_webvh" => parse_did_webvh,
        _ => return None,
    })
}

/// A refusal as Python sees it: in the same plain words as every other
/// language (`vouch_core::error::plain_words`).
fn refused(e: impl ToString) -> PyErr {
    CoreError::new_err(vouch_core::error::plain_words(e.to_string()))
}

/// FROST-Ed25519 threshold signing (`vouch_core::threshold_json`), for
/// `vouch.identity.threshold`: `threshold(op, request)` with `op` one of
/// `generate_key` `{minSigners, maxSigners}`, `commit` `{keyShare}`,
/// `sign_share` `{message, keyShare, nonces, commitments}` and `aggregate`
/// `{message, commitments, shares, groupPublicKey}` (bytes as standard
/// base64, maps and key objects as JSON objects). Answers in JSON text. The
/// request holds secrets (key shares, nonces): its text is not kept.
#[pyfunction]
fn threshold(py: Python<'_>, op: &str, request: String) -> PyResult<Py<PyString>> {
    let request = zeroize::Zeroizing::new(request);
    let op = op.to_string();
    // The answer may hold secrets (key shares, nonces): its text is wiped
    // once Python has its own copy, and so is every parsed request string.
    let text = py
        .detach(
            move || -> std::result::Result<zeroize::Zeroizing<String>, String> {
                let mut v: Value = vouch_core::authority_state::parse_json_no_duplicates(&request)
                    .map_err(|e| format!("json: {e}"))?;
                let out = threshold_op(&op, &v);
                vouch_core::jcs::wipe_strings(&mut v);
                out.map(zeroize::Zeroizing::new)
            },
        )
        .map_err(refused)?;
    Ok(PyString::new(py, &text).unbind())
}

/// One threshold operation over its parsed request (see [`threshold`]).
fn threshold_op(op: &str, v: &Value) -> std::result::Result<String, String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use vouch_core::threshold_json as tj;
    {
        let text = |k: &str| -> std::result::Result<String, String> {
            match v.get(k) {
                Some(Value::String(s)) => Ok(s.clone()),
                Some(other) if other.is_object() => Ok(other.to_string()),
                _ => Err(format!("{k} is required")),
            }
        };
        let bytes = |k: &str| -> std::result::Result<Vec<u8>, String> {
            STANDARD
                .decode(text(k)?)
                .map_err(|_| format!("{k} must be standard base64"))
        };
        let number = |k: &str| -> std::result::Result<u16, String> {
            v.get(k)
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .ok_or_else(|| format!("{k} must be a whole number"))
        };
        let e = |x: RustError| x.to_string();
        match op {
            "generate_key" => {
                tj::generate_key(number("minSigners")?, number("maxSigners")?).map_err(e)
            }
            "commit" => {
                let share = zeroize::Zeroizing::new(text("keyShare")?);
                tj::commit(&share).map_err(e)
            }
            "sign_share" => {
                let share = zeroize::Zeroizing::new(text("keyShare")?);
                let nonces = zeroize::Zeroizing::new(text("nonces")?);
                let sig =
                    tj::sign_share(&bytes("message")?, &share, &nonces, &text("commitments")?)
                        .map_err(e)?;
                Ok(json!({ "signatureShare": sig }).to_string())
            }
            "aggregate" => {
                let sig = tj::aggregate(
                    &bytes("message")?,
                    &text("commitments")?,
                    &text("shares")?,
                    &text("groupPublicKey")?,
                )
                .map_err(e)?;
                Ok(json!({ "signature": STANDARD.encode(sig) }).to_string())
            }
            other => Err(format!("no threshold operation named {other:?}")),
        }
    }
}

/// Run one JSON entry point of the core: `call("verify_decision", text)`.
/// The request and the answer are JSON text.
#[pyfunction]
fn call(py: Python<'_>, name: &str, request: &str) -> PyResult<String> {
    if name == "root_of_trust_rules" {
        // Read with the nesting the reference's canonical form allows.
        let deep = vouch_core::jcs::needs_deep_stack(request);
        return py
            .detach(|| {
                vouch_core::jcs::on_deep_stack(deep, || {
                    vouch_core::root_of_trust::rules_json_text(request)
                        .map(|v| v.to_string())
                        .map_err(|e| e.to_string())
                })
            })
            .map_err(refused);
    }
    if name == "slhdsa128_public_key" {
        // The request carries a secret key: the core wipes its copies.
        let request = request.to_string();
        return py
            .detach(|| {
                vouch_core::slh::public_key_json_text(request)
                    .map(|v| v.to_string())
                    .map_err(|e| e.to_string())
            })
            .map_err(refused);
    }
    let f = entry(name).ok_or_else(|| refused(format!("no core entry point named {name:?}")))?;
    py.detach(|| {
        let request: Value = vouch_core::authority_state::parse_json_no_duplicates(request)
            .map_err(|e| format!("json: {e}"))?;
        f(&request)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
    .map_err(refused)
}

/// Run one rule entry whose request may carry a secret (a seed, an ML-DSA-44
/// secret key, recovery shares): `call_secret("proof_rules", text)`, also
/// "recovery_rules", "reasoning_rules" and the entries of the newer areas, such
/// as "accountability_rules". The core wipes its copy of the
/// request once it is parsed. Answers in JSON text.
#[pyfunction]
fn call_secret(py: Python<'_>, name: &str, request: String) -> PyResult<Py<PyString>> {
    let f: fn(String) -> Result<Value> = match name {
        "proof_rules" => vouch_core::proof_json::rules_json_text,
        "recovery_rules" => vouch_core::recovery_json::rules_json_text,
        "reasoning_rules" => vouch_core::reasoning_json::rules_json_text,
        "accountability_rules" => vouch_core::accountability_json::rules_json_text,
        "tool_rules" => vouch_core::tool_rules::rules_json_text,
        "transport_rules" => vouch_core::transport_rules::rules_json_text,
        "media_rules" => vouch_core::media_rules::rules_json_text,
        "limits_rules" => vouch_core::limits::rules_json_text,
        "job_rules" => vouch_core::job::rules_json_text,
        "identity_rules" => vouch_core::identity::rules_json_text,
        // The OS vault that keeps the lock of a saved identity (vaultPut,
        // vaultGet, vaultForget). The answer of vaultPut and vaultGet is the
        // lock.
        "identity_store" => vouch_core::identity_store::rules_json_text,
        other => return Err(refused(format!("no core entry point named {other:?}"))),
    };
    // The answer may hold a secret: its text is wiped once Python has its
    // own copy.
    let deep = vouch_core::jcs::needs_deep_stack(&request);
    let text = py
        .detach(|| {
            vouch_core::jcs::on_deep_stack(deep, || {
                f(request)
                    .map(|v| zeroize::Zeroizing::new(vouch_core::jcs::secret_json_text(v)))
                    .map_err(|e| e.to_string())
            })
        })
        .map_err(refused)?;
    Ok(PyString::new(py, &text).unbind())
}

/// The media rules that read a whole file or sound (see
/// `vouch_core::media_rules::bytes_json`): the answer in JSON text, and the
/// marked sound of "watermarkEmbed" (else None).
#[pyfunction]
fn media_bytes(
    py: Python<'_>,
    request: &str,
    data: &[u8],
) -> PyResult<(String, Option<Py<PyBytes>>)> {
    let (answer, marked) = py
        .detach(|| {
            vouch_core::media_rules::bytes_json_text(request, data).map_err(|e| e.to_string())
        })
        .map_err(refused)?;
    Ok((
        answer.to_string(),
        marked.map(|bytes| PyBytes::new(py, &bytes).unbind()),
    ))
}

/// The host clock as a protocol time (whole seconds, UTC).
fn host_now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    vouch_core::time::epoch_seconds_to_iso(secs)
}

/// Run one robotics facade (see `vouch_core::robotics_call`):
/// `robotics("verify_robot_identity", text)`. The request holds the facade's
/// arguments in camelCase (bytes as standard base64, JSON arguments as JSON
/// values, an optional `now`; the host clock otherwise). Answers in JSON text.
/// `max_input_bytes` and `max_items` are the host's limits for the log and
/// history facades (from the operator's policy; 0 keeps the default of 64
/// MiB and 1,000,000 items; refused above 1 GiB and 50,000,000 items).
#[pyfunction]
#[pyo3(signature = (name, request, max_input_bytes=0, max_items=0))]
fn robotics(
    py: Python<'_>,
    name: &str,
    request: String,
    max_input_bytes: u64,
    max_items: u64,
) -> PyResult<String> {
    py.detach(|| {
        let mut request = request;
        let defaults = vouch_core::robotics_json::LogLimits::DEFAULT;
        let out = vouch_core::robotics_json::LogLimits::new(
            if max_input_bytes == 0 {
                defaults.max_bytes as u64
            } else {
                max_input_bytes
            },
            if max_items == 0 {
                defaults.max_items as u64
            } else {
                max_items
            },
        )
        .and_then(|limits| {
            vouch_core::robotics_call::call_limited(name, &request, &host_now_iso(), limits)
        });
        // The request may carry a seed: wipe the core's copy.
        zeroize::Zeroize::zeroize(&mut request);
        out.map_err(|e| e.to_string())
    })
    .map_err(refused)
}

/// Issue a Vouch Credential as the reference Signer does (see
/// `vouch_core::issuance`). The request carries the signing key; the core
/// wipes its copy of the text once it is parsed.
#[pyfunction]
fn issue_credential(py: Python<'_>, request: String) -> PyResult<String> {
    py.detach(|| {
        vouch_core::issuance::issue_json_text(request)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
    .map_err(refused)
}

/// Generate an SLH-DSA-SHA2-128s (FIPS 205) key pair: JSON text
/// `{"publicKey", "secretKey", "publicKeyMultibase"}` (see
/// `vouch_core::slh::generate_json`).
#[pyfunction]
fn slhdsa128_generate(py: Python<'_>) -> PyResult<Py<PyString>> {
    // The answer holds the secret key: written into an exact buffer, every
    // copy wiped once Python has its own.
    let text = py
        .detach(|| {
            vouch_core::slh::generate_json(&json!({}))
                .map(|v| zeroize::Zeroizing::new(vouch_core::jcs::secret_json_text(v)))
                .map_err(|e| e.to_string())
        })
        .map_err(refused)?;
    Ok(PyString::new(py, &text).unbind())
}

/// Sign a message with SLH-DSA-SHA2-128s: `{"secretKey", "message"}` (both
/// base64) to `{"signature"}`. The request carries the secret key; the core
/// wipes its copy of the text once it is parsed.
#[pyfunction]
fn slhdsa128_sign(py: Python<'_>, request: String) -> PyResult<String> {
    py.detach(|| {
        vouch_core::slh::sign_json_text(request)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())
    })
    .map_err(refused)
}

/// Generate an ML-DSA (FIPS 204) key pair at `level` (44, 65, or 87 when this
/// build has it): `(public_key, secret_key)` as bytes. The core's copy of the
/// secret key is wiped once Python has its own.
#[pyfunction]
fn mldsa_generate<'py>(
    py: Python<'py>,
    level: u32,
) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
    let level = mldsa_level(level)?;
    let pair = py
        .detach(|| vouch_core::pq::MlDsaKeyPair::generate(level).map_err(|e| e.to_string()))
        .map_err(refused)?;
    let secret = pair.secret_key();
    Ok((
        PyBytes::new(py, &pair.public_key()),
        PyBytes::new(py, &secret),
    ))
}

/// Sign a credential proof's signing input with an ML-DSA secret key (pure
/// ML-DSA, empty context, hedged), the way every SDK signs the ML-DSA proof
/// of a proof set. The level comes from the key's length, and the secret key
/// must be one key generation makes (its public key is derived from it and
/// checked). Only for a proof's signing input, which the core makes.
#[pyfunction]
fn mldsa_sign_proof<'py>(
    py: Python<'py>,
    secret_key: &[u8],
    signing_input: &[u8],
) -> PyResult<Bound<'py, PyBytes>> {
    let secret = zeroize::Zeroizing::new(secret_key.to_vec());
    let message = signing_input.to_vec();
    let signature = py
        .detach(|| {
            let public = vouch_core::mldsa_check::mldsa_public_from_secret(&secret)
                .ok_or_else(|| "the ML-DSA secret key is not one key generation makes".to_string())?;
            vouch_core::pq::MlDsaKeyPair::from_bytes(&secret, &public)
                .and_then(|pair| pair.sign(&message))
                .map_err(|e| e.to_string())
        })
        .map_err(refused)?;
    Ok(PyBytes::new(py, &signature))
}

/// True when `signature` is the ML-DSA signature (pure ML-DSA, empty context,
/// the context of a credential proof) of `message` under `public_key`. The
/// level comes from the key's length; a key or signature of another length
/// is False.
#[pyfunction]
fn mldsa_verify_proof(py: Python<'_>, public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Some(level) = vouch_core::pq::MlDsaLevel::of_public_len(public_key.len()) else {
        return false;
    };
    if signature.len() != level.signature_len() {
        return false;
    }
    let (public, message, signature) = (public_key.to_vec(), message.to_vec(), signature.to_vec());
    py.detach(|| vouch_core::pq::verify(level, &public, &message, &signature).unwrap_or(false))
}

fn mldsa_level(level: u32) -> PyResult<vouch_core::pq::MlDsaLevel> {
    match level {
        44 => Ok(vouch_core::pq::MlDsaLevel::L44),
        65 => Ok(vouch_core::pq::MlDsaLevel::L65),
        87 => Ok(vouch_core::pq::MlDsaLevel::L87),
        _ => Err(refused("the ML-DSA level is 44, 65 or 87".to_string())),
    }
}

/// The v1.7 attenuation chain validation on a JSON request text ({"chain",
/// "trustedRoot", "revokedIndices", "budget", "nowIso",
/// "clockSkewSeconds"}). Never fails: a malformed request is a
/// malformed_delegation verdict.
#[pyfunction]
fn validate_delegation_chain(py: Python<'_>, request: &str) -> String {
    py.detach(|| vouch_core::attenuation::validate_chain_json(request))
}

/// The deepest nesting `canonicalize` reads (the Python side refuses deeper
/// values first, with ValueError).
const MAX_JCS_DEPTH: usize = 512;

/// The RFC 8785 (JCS) canonical form of a JSON text. Unlike the rule entry
/// points it reads values nested deeper than 128 levels (up to
/// MAX_JCS_DEPTH), because a hash over a log entry or a document must not
/// depend on its shape.
#[pyfunction]
fn canonicalize(py: Python<'_>, text: &str) -> PyResult<String> {
    let depth = nesting(text);
    if depth > MAX_JCS_DEPTH {
        return Err(refused("json: the value is nested too deeply".to_string()));
    }
    py.detach(|| {
        vouch_core::jcs::on_deep_stack(depth > vouch_core::jcs::SHALLOW_NESTING, || {
            let mut de = serde_json::Deserializer::from_str(text);
            de.disable_recursion_limit();
            let value: Value =
                serde::Deserialize::deserialize(&mut de).map_err(|e| format!("json: {e}"))?;
            de.end().map_err(|e| format!("json: {e}"))?;
            Ok::<_, String>(vouch_core::jcs::canonicalize_to_string(&value))
        })
    })
    .map_err(refused)
}

/// The deepest bracket nesting of a JSON text, outside strings.
fn nesting(text: &str) -> usize {
    let (mut depth, mut deepest, mut in_string, mut escaped) = (0usize, 0usize, false, false);
    for b in text.bytes() {
        if in_string {
            match (escaped, b) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

/// Raise CoreError when the text is not JSON or names a key twice in one
/// object (keys are compared after unescaping).
#[pyfunction]
fn check_json_no_duplicates(py: Python<'_>, text: &str) -> PyResult<()> {
    py.detach(|| vouch_core::authority_state::parse_json_no_duplicates(text).map(|_| ()))
        .map_err(refused)
}

/// The version of the Rust core this module was built from.
#[pyfunction]
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("CoreError", m.py().get_type::<CoreError>())?;
    m.add_function(wrap_pyfunction!(call, m)?)?;
    m.add_function(wrap_pyfunction!(call_secret, m)?)?;
    m.add_function(wrap_pyfunction!(media_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(threshold, m)?)?;
    m.add_function(wrap_pyfunction!(issue_credential, m)?)?;
    m.add_function(wrap_pyfunction!(robotics, m)?)?;
    m.add_function(wrap_pyfunction!(slhdsa128_generate, m)?)?;
    m.add_function(wrap_pyfunction!(slhdsa128_sign, m)?)?;
    m.add_function(wrap_pyfunction!(mldsa_generate, m)?)?;
    m.add_function(wrap_pyfunction!(mldsa_sign_proof, m)?)?;
    m.add_function(wrap_pyfunction!(mldsa_verify_proof, m)?)?;
    m.add_function(wrap_pyfunction!(validate_delegation_chain, m)?)?;
    m.add_function(wrap_pyfunction!(canonicalize, m)?)?;
    m.add_function(wrap_pyfunction!(check_json_no_duplicates, m)?)?;
    m.add_function(wrap_pyfunction!(version, m)?)?;
    Ok(())
}
