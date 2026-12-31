//! A development step registered before it runs.
//!
//! The operator signs one registration that fixes the step's configuration and
//! the plan it will be judged by. A challenge window passes, named authorities
//! may object, and only then does an execution credential admit the step.
//!
//! The window starts at the latest of the registration's `opensAt`, the date
//! of its proof, and a time the scheduler can trust: a tree head that proves
//! the registration is in its log, or the time it first saw the registration.
//!
//! This is the same as `vouch/profiles/pacing/prereg.py`. The core makes the
//! credentials without a proof; the host signs them.

use std::collections::BTreeSet;

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::grant_chain::{py_repr, truthy};
use crate::log_order::{self, TrustedLog};
use crate::pace::{ed25519_signed, py_eq, By, Proofs};
use crate::pace::{REASON_MLDSA_KEY_MISSING, REASON_POST_QUANTUM_REQUIRED};
use crate::robotics::mb64;
use crate::rule_request::{object, refuse, refused, unknown_rule};
use crate::rule_text::{py_int, whole_number};

const REGISTRATION_TYPE: &str = "VouchStepRegistrationCredential";
const OBJECTION_TYPE: &str = "VouchStepObjectionCredential";
const EXECUTION_TYPE: &str = "VouchStepExecutionCredential";
const RESULTS_TYPE: &str = "VouchStepResultsCredential";

const DIGEST_ALGORITHM: &str = "sha-256-jcs";

const REASON_INVALID_PROOF: &str = "invalid_proof";
const REASON_NOT_EXECUTION: &str = "not_an_execution_credential";
const REASON_REGISTRATION_MISMATCH: &str = "registration_mismatch";
const REASON_CONFIG_MISMATCH: &str = "configuration_digest_mismatch";
const REASON_WINDOW_NOT_ELAPSED: &str = "challenge_window_not_elapsed";
const REASON_OBJECTED: &str = "objection_in_force";
const REASON_UNAUTHORIZED_OBJECTOR: &str = "unauthorized_objector";
const REASON_UNAUTHORIZED_EXECUTOR: &str = "unauthorized_executor";
const REASON_LOG_ORDER: &str = "registration_not_ordered_before_window";
const REASON_EVAL_ADDED: &str = "evaluation_not_in_plan";
const REASON_EVAL_OMITTED: &str = "planned_evaluation_omitted";
const REASON_SUPERSEDED: &str = "registration_superseded";
const REASON_PLAN_MISMATCH: &str = "evaluation_plan_digest_mismatch";
const REASON_MALFORMED_WINDOW: &str = "malformed_challenge_window";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    REASON_CONFIG_MISMATCH,
    REASON_EVAL_ADDED,
    REASON_EVAL_OMITTED,
    REASON_INVALID_PROOF,
    REASON_MLDSA_KEY_MISSING,
    REASON_POST_QUANTUM_REQUIRED,
    REASON_LOG_ORDER,
    REASON_MALFORMED_WINDOW,
    REASON_NOT_EXECUTION,
    REASON_OBJECTED,
    REASON_PLAN_MISMATCH,
    REASON_REGISTRATION_MISMATCH,
    REASON_SUPERSEDED,
    REASON_UNAUTHORIZED_EXECUTOR,
    REASON_UNAUTHORIZED_OBJECTOR,
    REASON_WINDOW_NOT_ELAPSED,
];

/// The rules of `pacing.prereg`.
const RULES: &[&str] = &[
    "pacing.prereg.configurationDigest",
    "pacing.prereg.evaluationPlanDigest",
    "pacing.prereg.registerStep",
    "pacing.prereg.registrationDigest",
    "pacing.prereg.objectToStep",
    "pacing.prereg.issueExecution",
    "pacing.prereg.windowClosesAt",
    "pacing.prereg.decideAdmission",
    "pacing.prereg.publishResults",
    "pacing.prereg.checkResults",
];

/// The rules of `pacing.prereg`, by the name after it.
pub(crate) fn prereg_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "configurationDigest" => {
            let members = object(request, &["fn", "configuration"])?;
            let digest = configuration_digest(member(members, "configuration"))?;
            Ok(json!({ "digest": digest }))
        }
        "evaluationPlanDigest" => {
            let members = object(request, &["fn", "evaluationPlan"])?;
            let digest = plan_digest(member(members, "evaluationPlan"))?;
            Ok(json!({ "digest": digest }))
        }
        "registerStep" => register_step(request),
        "registrationDigest" => {
            let members = object(request, &["fn", "registration"])?;
            let digest = registration_digest(member(members, "registration"))?;
            Ok(json!({ "digest": digest }))
        }
        "objectToStep" => object_to_step(request),
        "issueExecution" => issue_execution(request),
        "windowClosesAt" => window_closes_at(request),
        "decideAdmission" => decide_admission(request),
        "publishResults" => publish_results(request),
        "checkResults" => check_results(request),
        _ => unknown_rule(RULES),
    }
}

/// A member, null when it is left out.
fn member<'a>(members: &'a Map<String, Value>, name: &str) -> &'a Value {
    members.get(name).unwrap_or(&Value::Null)
}

/// Python's `value or {}` where an object is needed next: `None` for a falsy
/// value, an error for anything else that is not an object.
fn or_empty(value: Option<&Value>) -> Result<Option<&Map<String, Value>>> {
    match value {
        Some(Value::Object(map)) => Ok(Some(map)),
        other if !truthy(other) => Ok(None),
        _ => refuse("a member that must be an object is not one"),
    }
}

/// The member `name` of the object at `value or {}`, null when not there.
fn inner<'a>(value: Option<&'a Value>, name: &str) -> Result<&'a Value> {
    Ok(or_empty(value)?
        .and_then(|map| map.get(name))
        .unwrap_or(&Value::Null))
}

fn subject_of(credential: &Value) -> Result<&Map<String, Value>> {
    credential
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("credential has no credentialSubject object"))
}

/// Python's `digest_of` over an object.
fn digest_of(value: &Value) -> Result<String> {
    log_order::leaf(value)
        .map(|digest| mb64(&digest))
        .ok_or_else(|| refused("the value has no exact JSON form"))
}

fn configuration_digest(configuration: &Value) -> Result<String> {
    if configuration.as_object().is_none_or(Map::is_empty) {
        return refuse("configuration must be a non-empty JSON object");
    }
    digest_of(configuration)
}

fn plan_digest(plan: &Value) -> Result<String> {
    if !plan.is_object() || !truthy(plan.get("evaluations")) {
        return refuse("evaluation_plan must name at least one evaluation");
    }
    digest_of(plan)
}

/// The digest of a registration without its proof.
fn registration_digest(registration: &Value) -> Result<String> {
    if !registration.is_object() {
        return refuse("a content digest needs a JSON object");
    }
    log_order::content_key(registration).ok_or_else(|| refused("the record has no canonical form"))
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

/// An unsigned credential, answered as `{"credential"}`.
fn credential(
    members: &Map<String, Value>,
    time: &str,
    issuer: &str,
    kind: &str,
    subject: Map<String, Value>,
) -> Result<Value> {
    let mut envelope = Map::new();
    envelope.insert("validFrom".into(), member(members, time).clone());
    envelope.insert("id".into(), member(members, "id").clone());
    let credential = crate::pace::unsigned_credential(&envelope, issuer, kind, subject.into())?;
    Ok(json!({ "credential": credential }))
}

/// A member that names the signer.
fn did_member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    members
        .get(name)
        .and_then(Value::as_str)
        .filter(|did| !did.is_empty())
        .ok_or_else(|| refused(format!("\"{name}\" is required and must be a string")))
}

/// `{"operator", "stepId", "configuration", "evaluationPlan", "minSeconds",
/// "objectionAuthorities", "opensAt", "supersedes"?, "logReference"?, "id"?}`
/// to `{"credential"}`.
fn register_step(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "operator",
            "stepId",
            "configuration",
            "evaluationPlan",
            "minSeconds",
            "objectionAuthorities",
            "opensAt",
            "supersedes",
            "logReference",
            "id",
        ],
    )?;
    let operator = did_member(members, "operator")?;
    let minimum = member(members, "minSeconds");
    let positive = match minimum {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f > 0.0),
        _ => return refuse("\"minSeconds\" must be a number"),
    };
    if !positive {
        return refuse("a pre-registered step requires a positive challenge window");
    }
    let authorities = match member(members, "objectionAuthorities") {
        Value::Array(names) if !names.is_empty() => names,
        _ => return refuse("at least one objection authority must be named"),
    };
    let opens_at = member(members, "opensAt")
        .as_str()
        .and_then(log_order::micros)
        .and_then(|at| log_order::micros_text(at - at.rem_euclid(1_000_000)))
        .ok_or_else(|| refused("\"opensAt\" must be a protocol time"))?;
    let configuration = member(members, "configuration");
    let plan = member(members, "evaluationPlan");
    let configuration_digest = configuration_digest(configuration)?;
    let plan_digest = plan_digest(plan)?;
    let mut subject = Map::new();
    subject.insert("id".into(), member(members, "stepId").clone());
    subject.insert("operator".into(), operator.into());
    subject.insert("configuration".into(), configuration.clone());
    subject.insert("evaluationPlan".into(), plan.clone());
    subject.insert(
        "configurationDigest".into(),
        json!({"algorithm": DIGEST_ALGORITHM, "digest": configuration_digest}),
    );
    subject.insert(
        "evaluationPlanDigest".into(),
        json!({"algorithm": DIGEST_ALGORITHM, "digest": plan_digest}),
    );
    subject.insert(
        "challengeWindow".into(),
        json!({
            "minSeconds": whole_number(py_int(minimum)?)?,
            "opensAt": opens_at,
            "objectionAuthorities": authorities,
        }),
    );
    let supersedes = member(members, "supersedes");
    if truthy(Some(supersedes)) {
        subject.insert("supersedes".into(), supersedes.clone());
    }
    let reference = member(members, "logReference");
    if truthy(Some(reference)) {
        if !reference.is_object() {
            return refuse("\"logReference\" must be an object");
        }
        subject.insert("logReference".into(), reference.clone());
    }
    credential(members, "opensAt", operator, REGISTRATION_TYPE, subject)
}

/// `{"objector", "registration", "reasonCode", "statement"?, "validFrom",
/// "id"?}` to `{"credential"}`.
fn object_to_step(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "objector",
            "registration",
            "reasonCode",
            "statement",
            "validFrom",
            "id",
        ],
    )?;
    let objector = did_member(members, "objector")?;
    let reason = member(members, "reasonCode")
        .as_str()
        .filter(|reason| !reason.is_empty())
        .ok_or_else(|| refused("reason_code is required"))?;
    let registration = member(members, "registration");
    let mut subject = Map::new();
    subject.insert("id".into(), registration_digest(registration)?.into());
    subject.insert("objector".into(), objector.into());
    let step = subject_of(registration)?.get("id");
    subject.insert("step".into(), step.cloned().unwrap_or(Value::Null));
    subject.insert("reasonCode".into(), reason.into());
    let statement = member(members, "statement");
    if truthy(Some(statement)) {
        subject.insert("statement".into(), statement.clone());
    }
    credential(members, "validFrom", objector, OBJECTION_TYPE, subject)
}

/// `{"operator", "registration", "logIndex"?, "logTreeSize"?,
/// "inclusionProof"?, "validFrom", "id"?}` to `{"credential"}`: the execution
/// credential.
fn issue_execution(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "operator",
            "registration",
            "logIndex",
            "logTreeSize",
            "inclusionProof",
            "validFrom",
            "id",
        ],
    )?;
    let operator = did_member(members, "operator")?;
    let registration = member(members, "registration");
    let registered = subject_of(registration)?;
    let mut subject = Map::new();
    let step = registered.get("id").cloned().unwrap_or(Value::Null);
    subject.insert("id".into(), step);
    subject.insert("operator".into(), operator.into());
    subject.insert(
        "registration".into(),
        registration_digest(registration)?.into(),
    );
    for name in ["configurationDigest", "evaluationPlanDigest"] {
        let block = or_empty(registered.get(name))?.cloned().unwrap_or_default();
        subject.insert(name.into(), block.into());
    }
    for (given, name) in [
        ("logIndex", "registrationLogIndex"),
        ("logTreeSize", "registrationLogTreeSize"),
    ] {
        let value = member(members, given);
        if !value.is_null() {
            subject.insert(name.into(), whole_number(py_int(value)?)?);
        }
    }
    match member(members, "inclusionProof") {
        Value::Null => {}
        Value::Array(steps) => {
            subject.insert("registrationInclusionProof".into(), steps.clone().into());
        }
        _ => return refuse("\"inclusionProof\" must be a list"),
    }
    credential(members, "validFrom", operator, EXECUTION_TYPE, subject)
}

/// `{"operator", "registration", "results", "validFrom", "id"?}` to
/// `{"credential"}`: the step's results.
fn publish_results(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "operator",
            "registration",
            "results",
            "validFrom",
            "id",
        ],
    )?;
    let operator = did_member(members, "operator")?;
    let registration = member(members, "registration");
    let registered = subject_of(registration)?;
    let results = member(members, "results");
    if !results.is_object() {
        return refuse("\"results\" must be an object");
    }
    let mut subject = Map::new();
    let step = registered.get("id").cloned().unwrap_or(Value::Null);
    subject.insert("id".into(), step);
    subject.insert("operator".into(), operator.into());
    subject.insert(
        "registration".into(),
        registration_digest(registration)?.into(),
    );
    let plan = or_empty(registered.get("evaluationPlanDigest"))?
        .cloned()
        .unwrap_or_default();
    subject.insert("evaluationPlanDigest".into(), plan.into());
    subject.insert("results".into(), results.clone());
    credential(members, "validFrom", operator, RESULTS_TYPE, subject)
}

// ---------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------

/// `{"registration"}` to `{"closesAt"}`: when the window closes by the
/// registration's own dates.
fn window_closes_at(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "registration"])?;
    let subject = subject_of(member(members, "registration"))?;
    let window = or_empty(subject.get("challengeWindow"))?;
    let start = window.and_then(|w| w.get("opensAt"));
    let start_text = match start {
        Some(Value::String(text)) => text.clone(),
        other => py_repr(other),
    };
    let opened = log_order::micros(&start_text).ok_or_else(|| {
        let shown: String = start_text.chars().take(64).collect();
        let shown = py_repr(Some(&Value::String(shown)));
        refused(format!("malformed timestamp: {shown}"))
    })?;
    let seconds = match window.and_then(|w| w.get("minSeconds")) {
        None => 0,
        Some(value) => py_int(value)?,
    };
    let closes = plus_seconds(opened, seconds)?;
    Ok(json!({ "closesAt": time_text(closes)? }))
}

fn plus_seconds(micros: i128, seconds: i128) -> Result<i128> {
    seconds
        .checked_mul(1_000_000)
        .and_then(|span| micros.checked_add(span))
        .ok_or_else(|| refused("the window ends outside the calendar"))
}

fn time_text(micros: i128) -> Result<String> {
    log_order::micros_text(micros).ok_or_else(|| refused("the time is outside the calendar"))
}

/// Recompute both digests from the registration's cleartext.
fn plan_digests_hold(subject: &Map<String, Value>) -> Option<&'static str> {
    let empty = Value::Object(Map::new());
    let cleartext = |name: &str| {
        subject
            .get(name)
            .filter(|v| truthy(Some(v)))
            .unwrap_or(&empty)
    };
    let Ok(configuration) = configuration_digest(cleartext("configuration")) else {
        return Some(REASON_CONFIG_MISMATCH);
    };
    let Ok(plan) = plan_digest(cleartext("evaluationPlan")) else {
        return Some(REASON_PLAN_MISMATCH);
    };
    let (Ok(config_block), Ok(plan_block)) = (
        or_empty(subject.get("configurationDigest")),
        or_empty(subject.get("evaluationPlanDigest")),
    ) else {
        return Some(REASON_CONFIG_MISMATCH);
    };
    let says = |block: Option<&Map<String, Value>>, name: &str, wanted: &str| {
        block.and_then(|b| b.get(name)).and_then(Value::as_str) == Some(wanted)
    };
    if !says(config_block, "algorithm", DIGEST_ALGORITHM)
        || !says(config_block, "digest", &configuration)
    {
        return Some(REASON_CONFIG_MISMATCH);
    }
    if !says(plan_block, "algorithm", DIGEST_ALGORITHM) || !says(plan_block, "digest", &plan) {
        return Some(REASON_PLAN_MISMATCH);
    }
    None
}

/// Python's `a != b` for two members that may not be there.
fn differs(a: Option<&Value>, b: Option<&Value>) -> bool {
    !py_eq(a.unwrap_or(&Value::Null), b.unwrap_or(&Value::Null))
}

fn decision(admitted: bool, reason: Option<&str>, ordering: Option<&str>) -> Value {
    json!({
        "admitted": admitted,
        "reason": reason,
        "ordering": ordering,
        "windowOpensAt": null,
        "windowClosesAt": null,
    })
}

/// `{"execution", "registration", "submittedConfiguration",
/// "operatorPublicKey", "now", "objections"?, "objectionPublicKeys"?,
/// "supersededBy"?, "log"?, "registrationEvidence"?, "firstSeen"?,
/// "minWindowSeconds"?, "allowAssertedOrdering"?}` to `{"admitted", "reason",
/// "ordering", "windowOpensAt", "windowClosesAt"}`.
fn decide_admission(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "execution",
            "registration",
            "submittedConfiguration",
            "operatorPublicKey",
            "now",
            "objections",
            "objectionPublicKeys",
            "supersededBy",
            "log",
            "registrationEvidence",
            "firstSeen",
            "minWindowSeconds",
            "allowAssertedOrdering",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let log = match member(members, "log") {
        Value::Null => None,
        value => Some(TrustedLog::from_json(value)?),
    };
    let registration = member(members, "registration");
    let execution = member(members, "execution");
    let key = members.get("operatorPublicKey");
    let refusal = |reason| Ok(decision(false, Some(reason), None));

    let proofs = Proofs::of(members)?;
    for (record, kind) in [
        (registration, REGISTRATION_TYPE),
        (execution, EXECUTION_TYPE),
    ] {
        if let Some(why) = proofs.refusal(record, By::Issuer, key, kind)? {
            return refusal(why);
        }
    }
    let registered = subject_of(registration)?;
    let permit = subject_of(execution)?;
    let digest = registration_digest(registration)?;

    if permit.get("registration").and_then(Value::as_str) != Some(digest.as_str()) {
        return refusal(REASON_REGISTRATION_MISMATCH);
    }
    let operator = registered.get("operator");
    if differs(permit.get("operator"), operator)
        || differs(execution.get("issuer"), operator)
        || differs(registration.get("issuer"), operator)
    {
        return refusal(REASON_UNAUTHORIZED_EXECUTOR);
    }
    if truthy(members.get("supersededBy")) {
        return refusal(REASON_SUPERSEDED);
    }

    if let Some(reason) = plan_digests_hold(registered) {
        return refusal(reason);
    }
    let fixed = inner(registered.get("configurationDigest"), "digest")?;
    let declared = inner(permit.get("configurationDigest"), "digest")?;
    let Ok(submitted) = configuration_digest(member(members, "submittedConfiguration")) else {
        return refusal(REASON_CONFIG_MISMATCH);
    };
    if !py_eq(fixed, declared) || fixed.as_str() != Some(submitted.as_str()) {
        return refusal(REASON_CONFIG_MISMATCH);
    }
    let fixed_plan = inner(registered.get("evaluationPlanDigest"), "digest")?;
    let declared_plan = inner(permit.get("evaluationPlanDigest"), "digest")?;
    if !py_eq(fixed_plan, declared_plan) {
        return refusal(REASON_PLAN_MISMATCH);
    }

    let window = or_empty(registered.get("challengeWindow"))?;
    let minimum = window
        .and_then(|w| w.get("minSeconds"))
        .and_then(Value::as_u64)
        .filter(|seconds| *seconds > 0);
    let Some(minimum) = minimum else {
        return refusal(REASON_MALFORMED_WINDOW);
    };
    let floor = match members.get("minWindowSeconds") {
        None => 0,
        Some(Value::Bool(b)) => u64::from(*b),
        Some(value) => value
            .as_u64()
            .ok_or_else(|| refused("min_window_seconds must be a non-negative int"))?,
    };
    let time_of = |value: Option<&Value>| value.and_then(Value::as_str).and_then(log_order::micros);
    let (Some(opens_at), Some(signed_at)) = (
        time_of(window.and_then(|w| w.get("opensAt"))),
        signed_at(registration)?,
    ) else {
        return refusal(REASON_MALFORMED_WINDOW);
    };
    let mut opened = opens_at.max(signed_at);

    let claimed = match permit.get("registrationLogIndex") {
        None | Some(Value::Null) => None,
        Some(value @ Value::Number(n)) if n.is_i64() || n.is_u64() => Some(value),
        Some(_) => return refusal(REASON_LOG_ORDER),
    };
    let first_seen = match member(members, "firstSeen") {
        Value::Null => None,
        value => Some(
            time_of(Some(value)).ok_or_else(|| refused("\"firstSeen\" must be a protocol time"))?,
        ),
    };

    let basis = if let Some(log) = &log {
        let basis = log_order::ORDERING_PROVEN;
        let refusal = |reason| Ok(decision(false, Some(reason), Some(basis)));
        if let Some(reason) = log.head_failure() {
            return refusal(reason);
        }
        let evidence = member(members, "registrationEvidence");
        let Some(position) = log.prove_position(registration, evidence) else {
            return refusal(log_order::REASON_LOG_EVIDENCE_INVALID);
        };
        if claimed.is_some_and(|claimed| claimed.as_u64() != Some(position.index)) {
            return refusal(REASON_LOG_ORDER);
        }
        opened = opened.max(position.logged_by_us);
        basis
    } else if first_seen.is_some() {
        log_order::ORDERING_OBSERVED
    } else if truthy(members.get("allowAssertedOrdering")) {
        log_order::ORDERING_ASSERTED
    } else {
        return refusal(log_order::REASON_ORDERING_UNPROVEN);
    };
    if let Some(seen) = first_seen {
        opened = opened.max(seen);
    }

    let closes = plus_seconds(opened, i128::from(minimum.max(floor)))?;
    let (opens_text, closes_text) = (time_text(opened)?, time_text(closes)?);
    let now =
        time_of(members.get("now")).ok_or_else(|| refused("\"now\" must be a protocol time"))?;
    let windowed = |admitted: bool, reason: Option<&str>| {
        json!({
            "admitted": admitted,
            "reason": reason,
            "ordering": basis,
            "windowOpensAt": opens_text,
            "windowClosesAt": closes_text,
        })
    };
    if now < closes {
        return Ok(windowed(false, Some(REASON_WINDOW_NOT_ELAPSED)));
    }

    let authorities = hashable_set(window.and_then(|w| w.get("objectionAuthorities")))?;
    let keys = or_empty(members.get("objectionPublicKeys"))?;
    let objections = match member(members, "objections") {
        Value::Array(items) => items.as_slice(),
        other if !truthy(Some(other)) => &[],
        _ => return refuse("\"objections\" must be a list"),
    };
    for objection in objections.iter().filter(|o| o.is_object()) {
        let objector = inner(objection.get("credentialSubject"), "objector")?;
        if objector.is_object() || objector.is_array() {
            return refuse("an objector must be text");
        }
        if !authorities.iter().any(|a| py_eq(a, objector)) {
            continue;
        }
        let key = objector
            .as_str()
            .and_then(|did| keys.and_then(|k| k.get(did)));
        // An objection only ever closes the window, so the objector's Ed25519
        // signature is enough for it to count.
        if !ed25519_signed(objection, key, OBJECTION_TYPE)? {
            continue;
        }
        let subject = subject_of(objection)?;
        if subject.get("id").and_then(Value::as_str) != Some(digest.as_str())
            || differs(objection.get("issuer"), Some(objector))
        {
            continue;
        }
        return Ok(windowed(false, Some(REASON_OBJECTED)));
    }
    Ok(windowed(true, None))
}

/// When a record was signed: the `created` time of its proof, or the latest one
/// of a set. `None` when a proof has no time that can be read.
fn signed_at(record: &Value) -> Result<Option<i128>> {
    let created = |proof: Option<&Value>| -> Result<Option<i128>> {
        Ok(inner(proof, "created")?
            .as_str()
            .and_then(log_order::micros))
    };
    match record.get("proof") {
        Some(Value::Array(proofs)) => {
            let times = proofs
                .iter()
                .map(|proof| created(Some(proof)))
                .collect::<Result<Option<Vec<_>>>>()?;
            Ok(times.and_then(|times| times.into_iter().max()))
        }
        proof => created(proof),
    }
}

/// The items Python's `set(value or [])` holds: a list's values, a string's
/// letters or an object's names. An error where Python cannot make the set.
fn hashable_set(value: Option<&Value>) -> Result<Vec<Value>> {
    let bad = || refused("a set cannot be made of this value");
    match value {
        other if !truthy(other) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                (!item.is_object() && !item.is_array())
                    .then(|| item.clone())
                    .ok_or_else(bad)
            })
            .collect(),
        Some(Value::String(text)) => Ok(text.chars().map(|c| c.to_string().into()).collect()),
        Some(Value::Object(map)) => Ok(map.keys().cloned().map(Value::String).collect()),
        _ => Err(bad()),
    }
}

/// `{"results", "registration", "operatorPublicKey", "mldsaKeys"?,
/// "requirePostQuantum"?}` to `{"divergences"}`.
/// `results` is the results credential.
fn check_results(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "results",
            "registration",
            "operatorPublicKey",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let published = member(members, "results");
    let registration = member(members, "registration");
    let key = members.get("operatorPublicKey");
    let answer = |reasons: Vec<&str>| Ok(json!({ "divergences": reasons }));

    let proofs = Proofs::of(members)?;
    for (record, kind) in [(published, RESULTS_TYPE), (registration, REGISTRATION_TYPE)] {
        if let Some(why) = proofs.refusal(record, By::Issuer, key, kind)? {
            return answer(vec![why]);
        }
    }
    let registered = subject_of(registration)?;
    let reported = subject_of(published)?;
    let digest = registration_digest(registration)?;
    if reported.get("registration").and_then(Value::as_str) != Some(digest.as_str()) {
        return answer(vec![REASON_REGISTRATION_MISMATCH]);
    }
    if differs(published.get("issuer"), registered.get("operator")) {
        return answer(vec![REASON_UNAUTHORIZED_EXECUTOR]);
    }
    if let Some(reason) = plan_digests_hold(registered) {
        return answer(vec![reason]);
    }
    let committed = inner(registered.get("evaluationPlanDigest"), "digest")?;
    let declared = inner(reported.get("evaluationPlanDigest"), "digest")?;
    if !py_eq(committed, declared) {
        return answer(vec![REASON_REGISTRATION_MISMATCH]);
    }

    let text = |value: &Value| match value {
        Value::String(text) => text.clone(),
        other => py_repr(Some(other)),
    };
    let planned: BTreeSet<String> = match or_empty(registered.get("evaluationPlan"))?
        .and_then(|plan| plan.get("evaluations"))
    {
        None => BTreeSet::new(),
        Some(Value::Array(items)) => items.iter().map(text).collect(),
        Some(Value::String(letters)) => letters.chars().map(|c| c.to_string()).collect(),
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        Some(_) => return Err(CoreError::Json("\"evaluations\" must be a list".into())),
    };
    let done: BTreeSet<String> = or_empty(reported.get("results"))?
        .map(|results| results.keys().cloned().collect())
        .unwrap_or_default();
    let mut divergences = vec![REASON_EVAL_ADDED; done.difference(&planned).count()];
    let omitted = planned.difference(&done).count();
    divergences.resize(divergences.len() + omitted, REASON_EVAL_OMITTED);
    answer(divergences)
}
