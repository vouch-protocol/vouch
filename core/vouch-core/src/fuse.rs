//! Waiting times that can be checked by working them out again.
//!
//! The larger a step in capability, the more SHA-256 hashes must be run one
//! after another before it may go ahead. The chain starts from the shared log
//! and the step's own registration, so it cannot be started early. It keeps
//! checkpoints, so a verifier can check its pieces separately.
//!
//! This is the same as `vouch/profiles/pacing/fuse.py`. The powers are worked
//! out by `steady_math`, so every language gets the same number of steps. The
//! core makes new credentials without a proof; the host signs them.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::grant_chain::truthy;
use crate::pace::{unsigned_credential, verify_credential};
use crate::recursion::py_int;
use crate::rule_request::{object, present, refuse, refused, text_member, unknown_rule};
use crate::rule_text::{py_b64decode, py_isspace, py_str};

const REASON_INVALID_PROOF: &str = "invalid_proof";
const REASON_SEED_MISMATCH: &str = "seed_mismatch";
const REASON_STEPS_INSUFFICIENT: &str = "sequential_steps_insufficient";
const REASON_DELAY_PROOF_INVALID: &str = "delay_proof_invalid";
const REASON_PARAMS_MISMATCH: &str = "delay_parameters_mismatch";
const REASON_INCREMENT_MISMATCH: &str = "increment_mismatch";
const REASON_PROOF_TOO_COSTLY: &str = "delay_proof_exceeds_verifier_limits";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    REASON_DELAY_PROOF_INVALID,
    REASON_INCREMENT_MISMATCH,
    REASON_INVALID_PROOF,
    REASON_PARAMS_MISMATCH,
    REASON_PROOF_TOO_COSTLY,
    REASON_SEED_MISMATCH,
    REASON_STEPS_INSUFFICIENT,
];

/// The rules of `pacing.fuse`.
const RULES: &[&str] = &[
    "pacing.fuse.requiredSteps",
    "pacing.fuse.deriveSeed",
    "pacing.fuse.evaluate",
    "pacing.fuse.verify",
    "pacing.fuse.advancementCredential",
    "pacing.fuse.checkAdvancement",
    "pacing.fuse.stageUnlock",
];

const ADVANCEMENT_TYPE: &str = "VouchAdvancementCredential";
const FUNCTION_NAME: &str = "sha256-chain-checkpointed/v1";
const DEFAULT_CHECKPOINT_INTERVAL: u64 = 1000;
const DEFAULT_MAX_CHECKPOINT_INTERVAL: u64 = 100_000;
/// The most checkpoints a proof made here may hold, so a request cannot ask
/// for more memory than there is.
const MAX_CHECKPOINTS: u64 = 1_000_000;

/// The rules of `pacing.fuse`, by the name after it.
pub(crate) fn fuse_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "requiredSteps" => required_steps_json(request),
        "deriveSeed" => derive_seed_json(request),
        "evaluate" => evaluate_json(request),
        "verify" => verify_json(request),
        "advancementCredential" => advancement_credential_json(request),
        "checkAdvancement" => check_advancement_json(request),
        "stageUnlock" => stage_unlock_json(request),
        _ => unknown_rule(RULES),
    }
}

/// `{"increment", "parameters"?}` to `{"steps"}`.
fn required_steps_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "increment", "parameters"])?;
    let parameters = parameters(members)?;
    let increment = number_of(members, "increment")?;
    Ok(json!({ "steps": required_steps(increment, &parameters)? }))
}

/// `{"logRoot", "registrationDigest"}` to `{"seed"}`, in multibase.
fn derive_seed_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "logRoot", "registrationDigest"])?;
    let seed = derive_seed(
        text_member(members, "logRoot")?,
        text_member(members, "registrationDigest")?,
    )?;
    Ok(json!({ "seed": crate::robotics::mb64(&seed) }))
}

/// `{"seed", "steps", "checkpointInterval"?}` to `{"proof"}`.
fn evaluate_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "seed", "steps", "checkpointInterval"])?;
    let seed = unmb64(text_member(members, "seed")?).ok_or_else(|| refused("malformed seed"))?;
    let steps = steps_of(members)?;
    let steps = u64::try_from(steps).map_err(|_| refused("steps must be non-negative"))?;
    Ok(json!({ "proof": evaluate(&seed, steps, interval_of(members)?)? }))
}

/// `{"seed", "steps", "proof"}` to `{"valid"}`.
fn verify_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "seed", "steps", "proof"])?;
    let seed = unmb64(text_member(members, "seed")?).ok_or_else(|| refused("malformed seed"))?;
    let proof = members.get("proof").unwrap_or(&Value::Null);
    let valid = verify_chain(&seed, steps_of(members)?, proof)?;
    Ok(json!({ "valid": valid }))
}

/// `{"operator", "stepId", "increment", "referencePoint", "measurement",
/// "logRoot", "registrationDigest", "parameters"?, "checkpointInterval"?,
/// "deploymentClass"?, "validFrom", "id"?}` to `{"credential"}`: the delay is
/// run here, and the record has no proof yet.
fn advancement_credential_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "operator",
            "stepId",
            "increment",
            "referencePoint",
            "measurement",
            "logRoot",
            "registrationDigest",
            "parameters",
            "checkpointInterval",
            "deploymentClass",
            "validFrom",
            "id",
        ],
    )?;
    let parameters = parameters(members)?;
    let increment = number_of(members, "increment")?;
    let steps = required_steps(increment, &parameters)?;
    let log_root = text_member(members, "logRoot")?;
    let registration = text_member(members, "registrationDigest")?;
    let seed = derive_seed(log_root, registration)?;
    let proof = evaluate(&seed, steps, interval_of(members)?)?;
    let operator = text_member(members, "operator")?;
    let float = |number: f64| {
        serde_json::Number::from_f64(number)
            .map(Value::Number)
            .ok_or_else(|| refused("a measurement must be finite"))
    };
    let mut subject = Map::new();
    subject.insert(
        "id".into(),
        members.get("stepId").cloned().unwrap_or(Value::Null),
    );
    subject.insert("operator".into(), operator.into());
    subject.insert(
        "referencePoint".into(),
        float(number_of(members, "referencePoint")?)?,
    );
    subject.insert(
        "measurement".into(),
        float(number_of(members, "measurement")?)?,
    );
    subject.insert("increment".into(), float(increment)?);
    let declared: Map<String, Value> = parameters
        .into_iter()
        .map(|(name, value)| (name.to_string(), value))
        .collect();
    subject.insert("delayParameters".into(), declared.into());
    subject.insert("requiredSteps".into(), steps.into());
    subject.insert("logRoot".into(), log_root.into());
    subject.insert("registrationDigest".into(), registration.into());
    subject.insert("delayProof".into(), proof);
    let internal = Value::from("internal");
    subject.insert(
        "deploymentClass".into(),
        members.get("deploymentClass").unwrap_or(&internal).clone(),
    );
    let credential = unsigned_credential(members, operator, ADVANCEMENT_TYPE, subject.into())?;
    Ok(json!({ "credential": credential }))
}

/// `{"credential", "operatorPublicKey", "logRoot", "registrationDigest",
/// "parameters"?, "expectedIncrement"?, "maxCheckpointInterval"?}` to
/// `{"reasons"}`. No reasons means the step may go ahead.
fn check_advancement_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "credential",
            "operatorPublicKey",
            "logRoot",
            "registrationDigest",
            "parameters",
            "expectedIncrement",
            "maxCheckpointInterval",
        ],
    )?;
    let log_root = text_member(members, "logRoot")?;
    let registration = text_member(members, "registrationDigest")?;
    let committed = parameters(members)?;
    let credential = members.get("credential").unwrap_or(&Value::Null);
    if !verify_credential(
        credential,
        members.get("operatorPublicKey"),
        ADVANCEMENT_TYPE,
    )? {
        return Ok(json!({ "reasons": [REASON_INVALID_PROOF] }));
    }
    let subject = credential
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("credential has no credentialSubject object"))?;
    let mut reasons = Vec::new();
    let is = |name: &str, text: &str| subject.get(name).and_then(Value::as_str) == Some(text);
    if !is("logRoot", log_root) || !is("registrationDigest", registration) {
        reasons.push(REASON_SEED_MISMATCH);
    }

    let increment = finite(subject.get("increment"));
    let off = |a: f64, b: f64| (a - b).abs() > 1e-9;
    match (
        increment,
        finite(subject.get("measurement")),
        finite(subject.get("referencePoint")),
    ) {
        (Some(declared), Some(measurement), Some(reference)) => {
            if off(declared, measurement - reference) {
                reasons.push(REASON_INCREMENT_MISMATCH);
            }
        }
        _ => reasons.push(REASON_INCREMENT_MISMATCH),
    }
    if let Some(expected) = present(members, "expectedIncrement") {
        match (finite(Some(expected)), increment) {
            (Some(expected), Some(declared)) if !off(declared, expected) => {}
            _ => reasons.push(REASON_INCREMENT_MISMATCH),
        }
    }

    let declared = subject.get("delayParameters").and_then(Value::as_object);
    let matching = declared.is_some_and(|declared| {
        committed.iter().all(|(name, value)| {
            let given = finite(declared.get(*name));
            given.is_some() && given == py_float(value)
        })
    });
    if !matching {
        reasons.push(REASON_PARAMS_MISMATCH);
    }

    if let Some(increment) = increment {
        match required_steps(increment, &committed)
            .and_then(|needed| Ok((needed, py_int(&committed["maxSteps"])?)))
        {
            Err(_) => reasons.push(REASON_PARAMS_MISMATCH),
            Ok((needed, max_steps)) => {
                let longest = members.get("maxCheckpointInterval");
                if let Some(reason) = delay_reason(
                    subject,
                    (log_root, registration),
                    needed,
                    max_steps,
                    longest,
                )? {
                    reasons.push(reason);
                }
            }
        }
    }
    Ok(json!({ "reasons": reasons }))
}

/// Why the record's delay does not count, or None when it does. Nothing is
/// hashed until the proof's size is within the verifier's limits.
fn delay_reason(
    subject: &Map<String, Value>,
    (log_root, registration): (&str, &str),
    needed: u64,
    max_steps: i128,
    longest: Option<&Value>,
) -> Result<Option<&'static str>> {
    let declared = match subject.get("requiredSteps").and_then(whole) {
        Some(steps) if steps >= i128::from(needed) => steps,
        _ => return Ok(Some(REASON_STEPS_INSUFFICIENT)),
    };
    if declared > max_steps {
        return Ok(Some(REASON_PROOF_TOO_COSTLY));
    }
    let Some(proof) = subject.get("delayProof").filter(|proof| proof.is_object()) else {
        return Ok(Some(REASON_DELAY_PROOF_INVALID));
    };
    if let Some(interval) = proof.get("checkpointInterval").filter(|i| !i.is_null()) {
        let Some(interval) = whole(interval).filter(|i| *i >= 1) else {
            return Ok(Some(REASON_PROOF_TOO_COSTLY));
        };
        let too_long = match longest {
            None => interval > i128::from(DEFAULT_MAX_CHECKPOINT_INTERVAL),
            Some(value) => match whole(value) {
                Some(limit) => interval > limit,
                None => match value.as_f64() {
                    Some(limit) => interval as f64 > limit,
                    None => return refuse("maxCheckpointInterval must be a number"),
                },
            },
        };
        if too_long {
            return Ok(Some(REASON_PROOF_TOO_COSTLY));
        }
    }
    let verified = derive_seed(log_root, registration)
        .and_then(|seed| verify_chain(&seed, declared, proof))
        .unwrap_or(false);
    Ok((!verified).then_some(REASON_DELAY_PROOF_INVALID))
}

/// `{"cumulativeSteps", "stages"}` to `{"unlocked": [class, ...]}`.
fn stage_unlock_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "cumulativeSteps", "stages"])?;
    let done = members.get("cumulativeSteps").unwrap_or(&Value::Null);
    let stages = members
        .get("stages")
        .and_then(Value::as_array)
        .ok_or_else(|| refused("stages must be a list"))?;
    let mut unlocked = Vec::new();
    for stage in stages {
        let stage = stage
            .as_object()
            .ok_or_else(|| refused("each stage must be an object"))?;
        // A boolean is a whole number to Python: 0 or 1.
        let needed = match stage.get("steps") {
            Some(Value::Bool(b)) => Some(i128::from(*b)),
            other => other.and_then(whole),
        };
        let (Some(needed), Some(class)) = (needed, stage.get("class").and_then(Value::as_str))
        else {
            continue;
        };
        let reached = match (whole(done), done) {
            (Some(done), _) => done >= needed,
            (None, Value::Bool(b)) => i128::from(*b) >= needed,
            (None, _) => match done.as_f64() {
                Some(done) => done >= needed as f64,
                None => return refuse("cumulativeSteps must be a number"),
            },
        };
        if reached {
            unlocked.push(class);
        }
    }
    Ok(json!({ "unlocked": unlocked }))
}

/// The delay parameters: the defaults, with the caller's over them.
fn parameters(members: &Map<String, Value>) -> Result<BTreeMap<&str, Value>> {
    let mut parameters = BTreeMap::new();
    parameters.insert("baseSteps", json!(1000));
    parameters.insert("stepsPerUnit", json!(500.0));
    parameters.insert("exponent", json!(1.5));
    parameters.insert("maxSteps", json!(100_000_000));
    match members.get("parameters") {
        Some(Value::Object(given)) => {
            for (name, value) in given {
                parameters.insert(name, value.clone());
            }
        }
        other if truthy(other) => return refuse("parameters must be an object"),
        _ => {}
    }
    Ok(parameters)
}

/// The hashes a step of this size needs. It never goes down as the increment
/// goes up.
fn required_steps(increment: f64, parameters: &BTreeMap<&str, Value>) -> Result<u64> {
    let get = |name: &str| parameters.get(name).unwrap_or(&Value::Null);
    let float = |name: &str| py_float(get(name)).ok_or_else(|| refused("not a number"));
    let base = py_int(get("baseSteps"))?;
    let per_unit = float("stepsPerUnit")?;
    let exponent = float("exponent")?;
    let ceiling = py_int(get("maxSteps"))?;
    if base < 0 || per_unit < 0.0 || exponent < 0.0 || ceiling < base {
        return refuse("delay parameters must be non-negative with maxSteps >= baseSteps");
    }
    // Python's max(0.0, x): 0 for NaN too.
    let delta = if increment > 0.0 { increment } else { 0.0 };
    let grown = crate::steady_math::py_pow(delta, exponent)
        .map(|power| per_unit * power)
        .filter(|grown| grown.is_finite())
        .ok_or_else(|| refused("the number of steps is too large"))?;
    // `as` cuts toward zero and stops at the end of i128; the ceiling is lower.
    let steps = base.saturating_add(grown as i128).min(ceiling);
    u64::try_from(steps).map_err(|_| refused("the number of steps is too large"))
}

/// The start of the chain: the log root and the step's own registration.
fn derive_seed(log_root: &str, registration: &str) -> Result<[u8; 32]> {
    if log_root.is_empty() {
        return refuse("log_root is required");
    }
    if registration.is_empty() {
        return refuse("registration_digest is required");
    }
    let mut hash = Sha256::new();
    hash.update(b"vouch-pacing-fuse-seed\x00");
    hash.update(log_root.as_bytes());
    hash.update([0]);
    hash.update(registration.as_bytes());
    Ok(hash.finalize().into())
}

/// Run the chain and keep its checkpoints.
fn evaluate(seed: &[u8], steps: u64, interval: u64) -> Result<Value> {
    if steps / interval > MAX_CHECKPOINTS {
        return refuse("too many checkpoints: use a longer checkpoint interval");
    }
    let mut state = seed.to_vec();
    let mut checkpoints = Vec::new();
    for index in 1..=steps {
        let next = Sha256::digest(&state);
        state.clear();
        state.extend_from_slice(&next);
        if index % interval == 0 && index != steps {
            checkpoints.push(crate::robotics::mb64(&state));
        }
    }
    Ok(json!({
        "function": FUNCTION_NAME,
        "steps": steps,
        "checkpointInterval": interval,
        "checkpoints": checkpoints,
        "output": crate::robotics::mb64(&state),
    }))
}

/// Run each piece between checkpoints again and compare. An error is where
/// Python raises. The work is at most `steps` hashes.
fn verify_chain(seed: &[u8], steps: i128, proof: &Value) -> Result<bool> {
    let Some(proof) = proof.as_object() else {
        return Ok(false);
    };
    if proof.get("function").and_then(Value::as_str) != Some(FUNCTION_NAME) {
        return Ok(false);
    }
    let claimed = proof.get("steps").map_or(Ok(-1), py_int)?;
    if claimed != steps || steps < 0 {
        return Ok(false);
    }
    let interval = proof.get("checkpointInterval").map_or(Ok(0), py_int)?;
    if interval < 1 {
        return Ok(false);
    }
    let (Some(Value::Array(checkpoints)), Some(Value::String(output))) =
        (proof.get("checkpoints"), proof.get("output"))
    else {
        return Ok(false);
    };
    let expected = if steps == 0 {
        0
    } else {
        (steps - 1) / interval
    };
    if checkpoints.len() as i128 != expected {
        return Ok(false);
    }
    let mut boundaries = Vec::with_capacity(checkpoints.len() + 1);
    for point in checkpoints.iter().map(|point| py_str(Some(point))) {
        match unmb64(&point) {
            Some(bytes) => boundaries.push(bytes),
            None => return Ok(false),
        }
    }
    match unmb64(output) {
        Some(bytes) => boundaries.push(bytes),
        None => return Ok(false),
    }
    let mut remaining = steps;
    let mut state = seed.to_vec();
    for (index, boundary) in boundaries.iter().enumerate() {
        let segment = if index + 1 < boundaries.len() {
            interval.min(remaining)
        } else {
            remaining
        };
        for _ in 0..segment {
            let next = Sha256::digest(&state);
            state.clear();
            state.extend_from_slice(&next);
        }
        if state != *boundary {
            return Ok(false);
        }
        remaining -= segment;
    }
    Ok(remaining == 0)
}

/// Python's `unmb64`: base64url after a `u`, read as leniently as
/// `base64.urlsafe_b64decode` reads it.
pub(crate) fn unmb64(value: &str) -> Option<Vec<u8>> {
    let body = value.strip_prefix('u')?;
    let mut text = body.replace('-', "+").replace('_', "/");
    for _ in 0..(4 - body.chars().count() % 4) % 4 {
        text.push('=');
    }
    py_b64decode(&text, false).map(|bytes| bytes.to_vec())
}

/// Python's `float()` of a JSON value: a number, a boolean, or text that
/// spells one.
fn py_float(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        Value::String(text) => {
            let text = text.trim_matches(py_isspace);
            // An underscore may stand only between two digits.
            let bytes = text.as_bytes();
            let digit = |at: usize| bytes.get(at).is_some_and(u8::is_ascii_digit);
            let placed = bytes
                .iter()
                .enumerate()
                .all(|(at, byte)| *byte != b'_' || (at > 0 && digit(at - 1) && digit(at + 1)));
            placed.then(|| text.replace('_', "").parse().ok())?
        }
        _ => None,
    }
}

/// A number that is not a boolean, as Python's `_finite` allows.
fn finite(value: Option<&Value>) -> Option<f64> {
    match value {
        Some(Value::Number(n)) => n.as_f64().filter(|f| f.is_finite()),
        _ => None,
    }
}

/// A whole number that is not a boolean or a float.
fn whole(value: &Value) -> Option<i128> {
    value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))
}

/// A member read with Python's `float()`.
fn number_of(members: &Map<String, Value>, name: &str) -> Result<f64> {
    members
        .get(name)
        .and_then(py_float)
        .ok_or_else(|| CoreError::Json(format!("{name} must be a number")))
}

fn steps_of(members: &Map<String, Value>) -> Result<i128> {
    members
        .get("steps")
        .and_then(whole)
        .ok_or_else(|| refused("steps must be a whole number"))
}

/// `checkpointInterval`, 1000 when left out, and at least 1.
fn interval_of(members: &Map<String, Value>) -> Result<u64> {
    let interval = match present(members, "checkpointInterval") {
        None => return Ok(DEFAULT_CHECKPOINT_INTERVAL),
        Some(value) => py_int(value)?,
    };
    u64::try_from(interval.max(1)).map_err(|_| refused("checkpointInterval is too large"))
}
