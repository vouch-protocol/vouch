//! Safety thresholds committed to a public log before anything is measured.
//!
//! Each threshold is committed under its own blinding, the commitments make a
//! tree of a known size, and the operator signs its root into a log. A later
//! change names the version it replaces. A verifier holding the log can show
//! that the policy it was given is the operator's latest one before the
//! measurement, and one threshold can be opened while the rest stay closed.
//!
//! This is the same as `vouch/profiles/pacing/redline.py`. Where Python keeps
//! a `PolicyCommitment`, a request carries it as
//! `{"thresholds", "blindings": {name: multibase}}`. The core makes the
//! credentials without a proof; the host signs them.

use std::collections::BTreeSet;

use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::dissent::blinded_commitment;
use crate::error::{CoreError, Result};
use crate::grant_chain::{py_repr, truthy};
use crate::log_order::{self, unmb64, TrustedLog};
use crate::merkle::{self, Hash};
use crate::pace::{ed25519_signed, py_eq, By, Proofs};
use crate::pace::{REASON_MLDSA_KEY_MISSING, REASON_POST_QUANTUM_REQUIRED};
use crate::robotics::mb64;
use crate::rule_request::{object, refuse, refused, unknown_rule};
use crate::rule_text::py_str;

const POLICY_TYPE: &str = "VouchThresholdPolicyCommitment";
const MEASUREMENT_TYPE: &str = "VouchMeasurementRecord";

const KNOWN_OPERATORS: [&str; 4] = [">=", "<=", ">", "<"];

const REASON_INVALID_PROOF: &str = "invalid_proof";
const REASON_UNKNOWN_THRESHOLD: &str = "unknown_threshold";
const REASON_BAD_OPENING: &str = "bad_threshold_opening";
const REASON_INCLUSION_FAILED: &str = "inclusion_proof_failed";
const REASON_ORDER_VIOLATION: &str = "policy_not_committed_before_measurement";
const REASON_COUNT_MISMATCH: &str = "threshold_count_mismatch";
const REASON_CHAIN_BROKEN: &str = "amendment_chain_broken";
const REASON_HISTORY_MISSING: &str = "policy_history_not_supplied";
const REASON_HISTORY_INCOMPLETE: &str = "policy_history_incomplete";
const REASON_SUPERSEDED: &str = "policy_superseded_before_measurement";
const REASON_OPERATOR_MISMATCH: &str = "policy_operator_mismatch";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    REASON_BAD_OPENING,
    REASON_CHAIN_BROKEN,
    REASON_COUNT_MISMATCH,
    REASON_HISTORY_INCOMPLETE,
    REASON_HISTORY_MISSING,
    REASON_INCLUSION_FAILED,
    REASON_INVALID_PROOF,
    REASON_MLDSA_KEY_MISSING,
    REASON_POST_QUANTUM_REQUIRED,
    REASON_OPERATOR_MISMATCH,
    REASON_ORDER_VIOLATION,
    REASON_SUPERSEDED,
    REASON_UNKNOWN_THRESHOLD,
];

/// The rules of `pacing.redline`.
const RULES: &[&str] = &[
    "pacing.redline.threshold",
    "pacing.redline.thresholdFromDict",
    "pacing.redline.crossed",
    "pacing.redline.commitPolicy",
    "pacing.redline.policyRoot",
    "pacing.redline.publishPolicy",
    "pacing.redline.measurementRecord",
    "pacing.redline.openThreshold",
    "pacing.redline.verifyOpen",
    "pacing.redline.checkOrdering",
    "pacing.redline.verifyAmendmentChain",
];

/// The rules of `pacing.redline`, by the name after it.
pub(crate) fn redline_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "threshold" => {
            let members = object(request, &["fn", "threshold"])?;
            let threshold = Threshold::read(member(members, "threshold"))?;
            Ok(json!({ "threshold": threshold.to_json()? }))
        }
        "thresholdFromDict" => threshold_from_dict(request),
        "crossed" => {
            let members = object(request, &["fn", "threshold", "measured"])?;
            let threshold = Threshold::read(member(members, "threshold"))?;
            let crossed = threshold.crossed(py_float(member(members, "measured"))?)?;
            Ok(json!({ "crossed": crossed }))
        }
        "commitPolicy" => commit_policy(request),
        "policyRoot" => policy_root(request),
        "publishPolicy" => publish_policy(request),
        "measurementRecord" => measurement_record(request),
        "openThreshold" => open_threshold(request),
        "verifyOpen" => verify_open(request),
        "checkOrdering" => check_ordering(request),
        "verifyAmendmentChain" => verify_amendment_chain(request),
        _ => unknown_rule(RULES),
    }
}

/// A member, null when it is left out.
fn member<'a>(members: &'a Map<String, Value>, name: &str) -> &'a Value {
    members.get(name).unwrap_or(&Value::Null)
}

/// Python's `float()` of a value read from JSON, when the result is finite.
fn py_float(value: &Value) -> Result<f64> {
    crate::rule_text::py_float(value)
        .filter(|f| f.is_finite())
        .ok_or_else(|| refused("a finite number was expected"))
}

fn subject_of(credential: &Value) -> Result<&Map<String, Value>> {
    credential
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("credential has no credentialSubject object"))
}

/// A record's subject, null where Python reads `{}`.
fn loose_subject(record: &Value) -> &Value {
    record.get("credentialSubject").unwrap_or(&Value::Null)
}

// ---------------------------------------------------------------------------
// Thresholds and the committed set
// ---------------------------------------------------------------------------

/// One named red line.
struct Threshold<'a> {
    name: &'a str,
    measurement: &'a str,
    comparison: &'a str,
    value: &'a Value,
    consequence: &'a Value,
}

impl<'a> Threshold<'a> {
    fn read(value: &'a Value) -> Result<Threshold<'a>> {
        let members = object(
            value,
            &["name", "measurement", "comparison", "value", "consequence"],
        )?;
        let text = |name: &str| {
            members
                .get(name)
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .ok_or_else(|| refused("a threshold needs a name and a measurement reference"))
        };
        let (name, measurement) = (text("name")?, text("measurement")?);
        let comparison = member(members, "comparison");
        let comparison = comparison
            .as_str()
            .filter(|c| KNOWN_OPERATORS.contains(c))
            .ok_or_else(|| {
                let shown = py_repr(Some(comparison));
                refused(format!("unknown comparison operator: {shown}"))
            })?;
        Ok(Threshold {
            name,
            measurement,
            comparison,
            value: member(members, "value"),
            consequence: member(members, "consequence"),
        })
    }

    /// The canonical form, which is what gets committed.
    fn to_json(&self) -> Result<Value> {
        Ok(json!({
            "name": self.name,
            "measurement": self.measurement,
            "comparison": self.comparison,
            "value": py_float(self.value)?,
            "consequence": self.consequence,
        }))
    }

    fn crossed(&self, measured: f64) -> Result<bool> {
        let value = py_float(self.value)?;
        Ok(match self.comparison {
            ">=" => measured >= value,
            "<=" => measured <= value,
            ">" => measured > value,
            _ => measured < value,
        })
    }
}

fn threshold_from_dict(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "value"])?;
    let malformed = || refused("malformed threshold object");
    let value = member(members, "value").as_object().ok_or_else(malformed)?;
    let text = |name: &str| {
        value
            .get(name)
            .map(|v| py_str(Some(v)))
            .ok_or_else(malformed)
    };
    let number = py_float(value.get("value").ok_or_else(malformed)?).map_err(|_| malformed())?;
    let built = json!({
        "name": text("name")?,
        "measurement": text("measurement")?,
        "comparison": text("comparison")?,
        "value": number,
        "consequence": text("consequence")?,
    });
    Threshold::read(&built)?;
    Ok(json!({ "threshold": built }))
}

/// The committed set an operator holds.
struct Policy<'a> {
    /// Sorted by name, the committed order.
    thresholds: Vec<Threshold<'a>>,
    blindings: &'a Map<String, Value>,
}

/// The thresholds of a list, with names that differ, sorted by name.
fn thresholds(value: &Value) -> Result<Vec<Threshold<'_>>> {
    let items = value
        .as_array()
        .filter(|items| !items.is_empty())
        .ok_or_else(|| refused("a policy must contain at least one threshold"))?;
    let mut read = items
        .iter()
        .map(Threshold::read)
        .collect::<Result<Vec<_>>>()?;
    let names: BTreeSet<&str> = read.iter().map(|t| t.name).collect();
    if names.len() != read.len() {
        return refuse("threshold names must be distinct");
    }
    read.sort_by(|a, b| a.name.cmp(b.name));
    Ok(read)
}

/// A blinding, given in multibase.
fn bytes_of(value: Option<&Value>) -> Result<Zeroizing<Vec<u8>>> {
    let Some(text) = value.and_then(Value::as_str).filter(|t| t.starts_with('u')) else {
        let shown = py_repr(value);
        return refuse(format!("expected multibase base64url value, got {shown}"));
    };
    unmb64(text)
        .map(Zeroizing::new)
        .ok_or_else(|| refused("malformed multibase value"))
}

impl<'a> Policy<'a> {
    fn read(value: &'a Value) -> Result<Policy<'a>> {
        let members = object(value, &["thresholds", "blindings"])?;
        Ok(Policy {
            thresholds: thresholds(member(members, "thresholds"))?,
            blindings: member(members, "blindings")
                .as_object()
                .ok_or_else(|| refused("\"blindings\" must be an object"))?,
        })
    }

    fn leaf(&self, threshold: &Threshold<'_>) -> Result<Vec<u8>> {
        let blinding = bytes_of(self.blindings.get(threshold.name))?;
        let commitment = blinded_commitment(&threshold.to_json()?, &blinding, true)?;
        unmb64(&commitment).ok_or_else(|| refused("malformed multibase value"))
    }

    fn leaves(&self) -> Result<Vec<Vec<u8>>> {
        self.thresholds.iter().map(|t| self.leaf(t)).collect()
    }

    fn root(&self) -> Result<String> {
        Ok(mb64(&merkle::tree_hash(&self.leaves()?)))
    }
}

/// `{"thresholds", "blindings"?}` to `{"policy"}`, with a fresh blinding for
/// each threshold that has none.
fn commit_policy(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "thresholds", "blindings"])?;
    let given = member(members, "thresholds");
    let read = thresholds(given)?;
    let mut blindings = match member(members, "blindings") {
        Value::Null => Map::new(),
        Value::Object(map) => map.clone(),
        _ => return refuse("\"blindings\" must be an object"),
    };
    for threshold in &read {
        if !blindings.contains_key(threshold.name) {
            let mut fresh = Zeroizing::new([0u8; 32]);
            crate::random::fill(&mut fresh[..])
                .map_err(|e| CoreError::Crypto(format!("no random bytes for a blinding: {e}")))?;
            blindings.insert(threshold.name.to_string(), mb64(&fresh[..]).into());
        }
    }
    Ok(json!({ "policy": { "thresholds": given, "blindings": blindings } }))
}

/// `{"policy"}` to `{"names", "leaves", "root", "cardinality"}`.
fn policy_root(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "policy"])?;
    let policy = Policy::read(member(members, "policy"))?;
    let names: Vec<&str> = policy.thresholds.iter().map(|t| t.name).collect();
    let leaves: Vec<String> = policy.leaves()?.iter().map(|leaf| mb64(leaf)).collect();
    Ok(json!({
        "names": names,
        "leaves": leaves,
        "root": policy.root()?,
        "cardinality": policy.thresholds.len(),
    }))
}

/// `{"policy", "name"}` to `{"reveal"}`: one threshold opened.
fn open_threshold(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "policy", "name"])?;
    let policy = Policy::read(member(members, "policy"))?;
    let name = member(members, "name");
    let index = policy
        .thresholds
        .iter()
        .position(|t| name.as_str() == Some(t.name));
    let Some(index) = index else {
        let shown = py_repr(Some(name));
        return refuse(format!("unknown threshold: {shown}"));
    };
    let threshold = &policy.thresholds[index];
    let leaves = policy.leaves()?;
    let path =
        merkle::inclusion_proof(index, &leaves).ok_or_else(|| refused("index out of range"))?;
    let path: Vec<String> = path.iter().map(|step| mb64(step)).collect();
    Ok(json!({ "reveal": {
        "threshold": threshold.to_json()?,
        "blinding": policy.blindings.get(threshold.name),
        "index": index,
        "treeSize": leaves.len(),
        "inclusionProof": path,
        "root": mb64(&merkle::tree_hash(&leaves)),
    }}))
}

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

fn did_member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    members
        .get(name)
        .and_then(Value::as_str)
        .filter(|did| !did.is_empty())
        .ok_or_else(|| refused(format!("\"{name}\" is required and must be a string")))
}

/// A log index the signer writes, when one is given.
fn index_member(members: &Map<String, Value>, name: &str) -> Result<Option<Value>> {
    match member(members, name) {
        Value::Null => Ok(None),
        value @ Value::Number(n) if n.is_i64() || n.is_u64() => Ok(Some(value.clone())),
        _ => refuse(format!("\"{name}\" must be a whole number")),
    }
}

fn credential(
    members: &Map<String, Value>,
    issuer: &str,
    kind: &str,
    subject: Map<String, Value>,
) -> Result<Value> {
    let credential = crate::pace::unsigned_credential(members, issuer, kind, subject.into())?;
    Ok(json!({ "credential": credential }))
}

/// `{"operator", "policy", "logIndex"?, "supersedes"?, "supersedesIndex"?,
/// "validFrom", "id"?}` to `{"credential"}`: the policy commitment, which
/// shows no threshold.
fn publish_policy(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "operator",
            "policy",
            "logIndex",
            "supersedes",
            "supersedesIndex",
            "validFrom",
            "id",
        ],
    )?;
    let operator = did_member(members, "operator")?;
    let policy = Policy::read(member(members, "policy"))?;
    let root = policy.root()?;
    let mut subject = Map::new();
    subject.insert("id".into(), root.clone().into());
    subject.insert("operator".into(), operator.into());
    subject.insert("root".into(), root.into());
    subject.insert("cardinality".into(), policy.thresholds.len().into());
    if let Some(index) = index_member(members, "logIndex")? {
        subject.insert("logIndex".into(), index);
    }
    let supersedes = member(members, "supersedes");
    if truthy(Some(supersedes)) {
        subject.insert("supersedes".into(), supersedes.clone());
        if let Some(index) = index_member(members, "supersedesIndex")? {
            subject.insert("supersedesLogIndex".into(), index);
        }
    }
    credential(members, operator, POLICY_TYPE, subject)
}

/// `{"evaluator", "measurement", "value", "subjectOfMeasurement",
/// "logIndex"?, "validFrom", "id"?}` to `{"credential"}`.
fn measurement_record(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "evaluator",
            "measurement",
            "value",
            "subjectOfMeasurement",
            "logIndex",
            "validFrom",
            "id",
        ],
    )?;
    let evaluator = did_member(members, "evaluator")?;
    let mut subject = Map::new();
    subject.insert("id".into(), member(members, "subjectOfMeasurement").clone());
    subject.insert("evaluator".into(), evaluator.into());
    subject.insert("measurement".into(), member(members, "measurement").clone());
    let value = py_float(member(members, "value"))?;
    subject.insert("value".into(), value.into());
    if let Some(index) = index_member(members, "logIndex")? {
        subject.insert("logIndex".into(), index);
    }
    credential(members, evaluator, MEASUREMENT_TYPE, subject)
}

// ---------------------------------------------------------------------------
// Checks
// ---------------------------------------------------------------------------

/// `{"reveal", "policy", "operatorPublicKey", "mldsaKeys"?,
/// "requirePostQuantum"?}` to `{"reasons"}`. `policy` is the policy commitment credential.
fn verify_open(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "reveal",
            "policy",
            "operatorPublicKey",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let answer = |reason: Option<&str>| {
        let reasons: Vec<&str> = reason.into_iter().collect();
        Ok(json!({ "reasons": reasons }))
    };
    let policy = member(members, "policy");
    let key = members.get("operatorPublicKey");
    if let Some(why) = Proofs::of(members)?.refusal(policy, By::Issuer, key, POLICY_TYPE)? {
        return answer(Some(why));
    }
    let subject = subject_of(policy)?;
    let reveal = member(members, "reveal")
        .as_object()
        .ok_or_else(|| refused("\"reveal\" must be an object"))?;
    let threshold = member(reveal, "threshold");
    let (true, Some(path)) = (
        threshold.is_object(),
        member(reveal, "inclusionProof").as_array(),
    ) else {
        return answer(Some(REASON_BAD_OPENING));
    };
    // Python counts True and False as whole numbers here.
    let whole = |value: &Value| match value {
        Value::Bool(_) => true,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    };
    let (index, tree_size) = (member(reveal, "index"), member(reveal, "treeSize"));
    if !whole(index) || !whole(tree_size) {
        return answer(Some(REASON_BAD_OPENING));
    }
    if !py_eq(
        tree_size,
        subject.get("cardinality").unwrap_or(&Value::Null),
    ) {
        return answer(Some(REASON_COUNT_MISMATCH));
    }

    let decode = |value: Option<&Value>| unmb64(&py_str(value));
    let leaf = decode(reveal.get("blinding"))
        .map(Zeroizing::new)
        .and_then(|blinding| blinded_commitment(threshold, &blinding, false).ok())
        .and_then(|commitment| unmb64(&commitment));
    let steps: Option<Vec<Vec<u8>>> = path.iter().map(|step| decode(Some(step))).collect();
    let root = subject.get("root");
    let (Some(leaf), Some(steps), Some(expected)) = (leaf, steps, decode(root)) else {
        return answer(Some(REASON_BAD_OPENING));
    };

    let hash = |bytes: Vec<u8>| Hash::try_from(bytes).ok();
    let holds = || {
        let steps = steps.into_iter().map(hash).collect::<Option<Vec<_>>>()?;
        let expected = hash(expected)?;
        Some(merkle::verify_audit_path(
            &leaf,
            index.as_u64()?,
            tree_size.as_u64()?,
            &steps,
            &expected,
        ))
    };
    if holds() != Some(true) {
        return answer(Some(REASON_INCLUSION_FAILED));
    }
    if py_str(reveal.get("root")) != py_str(root) {
        return answer(Some(REASON_BAD_OPENING));
    }
    answer(None)
}

/// True when a log entry is a policy commitment signed with any of the
/// operator's keys, read in its signed form. Such an entry can only show a
/// newer policy, so the Ed25519 signature is enough for it to count.
fn is_operator_policy(record: &Value, keys: &[&Value]) -> Result<bool> {
    let record = log_order::signed_form(record);
    for key in keys {
        if ed25519_signed(&record, Some(key), POLICY_TYPE)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What the answer of the two ordering checks looks like.
fn ordered(reasons: Vec<&str>, ordering: Option<&str>) -> Result<Value> {
    Ok(json!({ "reasons": reasons, "ordering": ordering }))
}

fn log_member(members: &Map<String, Value>) -> Result<Option<TrustedLog<'_>>> {
    match member(members, "log") {
        Value::Null => Ok(None),
        value => TrustedLog::from_json(value).map(Some),
    }
}

/// `{"policy", "measurement", "operatorPublicKey"?, "evaluatorPublicKey",
/// "operatorPublicKeys"?, "operatorDid"?, "log"?, "logEntries"?,
/// "digestEntries"?, "policyHistory"?, "allowAssertedOrdering"?,
/// "mldsaKeys"?, "requirePostQuantum"?}` to `{"reasons", "ordering"}`.
fn check_ordering(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "policy",
            "measurement",
            "operatorPublicKey",
            "evaluatorPublicKey",
            "operatorPublicKeys",
            "operatorDid",
            "log",
            "logEntries",
            "digestEntries",
            "policyHistory",
            "allowAssertedOrdering",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let log = log_member(members)?;
    let digests = log_order::digest_entries(member(members, "digestEntries"))?;
    let mut keys: Vec<&Value> = Vec::new();
    let one = member(members, "operatorPublicKey");
    if !one.is_null() {
        keys.push(one);
    }
    match member(members, "operatorPublicKeys") {
        Value::Null => {}
        Value::Array(more) => keys.extend(more.iter().filter(|key| !key.is_null())),
        _ => return refuse("operator_public_keys must be a list of keys"),
    }
    if keys.is_empty() {
        return refuse("check_ordering needs at least one operator key");
    }
    let policy = member(members, "policy");
    let measurement = member(members, "measurement");

    let proofs = Proofs::of(members)?;
    // The words of a key that signed it, when one did.
    let mut refusal = Some(REASON_INVALID_PROOF);
    for key in &keys {
        match proofs.refusal(policy, By::Issuer, Some(key), POLICY_TYPE)? {
            Some(REASON_INVALID_PROOF) => {}
            other => {
                refusal = other;
                break;
            }
        }
    }
    if refusal.is_none() {
        let evaluator = members.get("evaluatorPublicKey");
        refusal = proofs.refusal(measurement, By::Issuer, evaluator, MEASUREMENT_TYPE)?;
    }
    if let Some(why) = refusal {
        return ordered(vec![why], None);
    }
    let operator = member(members, "operatorDid");
    if !operator.is_null() {
        let named = subject_of_or_error(policy, operator)?;
        let issuer = policy.get("issuer").unwrap_or(&Value::Null);
        if !operator.is_string() || !py_eq(issuer, operator) || !py_eq(named, operator) {
            return ordered(vec![REASON_OPERATOR_MISMATCH], None);
        }
    }
    let asserted = truthy(members.get("allowAssertedOrdering"));

    if let Some(log) = log {
        let mode = Some(log_order::ORDERING_PROVEN);
        let fail = |reason| ordered(vec![reason], mode);
        let entries = member(members, "logEntries");
        let scan = match log_order::read_log(&log, entries, &digests) {
            Ok(scan) => scan,
            Err((reason, _)) => return fail(reason),
        };
        let mut indexes = [0u64; 2];
        for (slot, record) in indexes.iter_mut().zip([policy, measurement]) {
            let Some(index) = scan.first_index(record) else {
                return fail(log_order::REASON_LOG_EVIDENCE_INVALID);
            };
            if log_order::claimed_index_conflicts(loose_subject(record), index, "logIndex") {
                return fail(log_order::REASON_LOG_INDEX_MISMATCH);
            }
            *slot = index;
        }
        let [policy_index, measurement_index] = indexes;
        if scan.opaque_below(measurement_index) {
            return fail(log_order::REASON_LOG_SCAN_INCOMPLETE);
        }
        if policy_index >= measurement_index {
            return fail(REASON_ORDER_VIOLATION);
        }
        let shown = log_order::content_key(policy);
        let between = scan
            .records()
            .skip_while(|(index, _)| *index <= policy_index)
            .take_while(|(index, _)| *index < measurement_index);
        for (_, record) in between {
            if !is_operator_policy(&record, &keys)? {
                continue;
            }
            let key = log_order::content_key(&record);
            if key.is_none() || key == shown {
                continue;
            }
            if scan
                .first_index(&record)
                .is_some_and(|first| first > policy_index)
            {
                return fail(REASON_SUPERSEDED);
            }
        }
        return ordered(Vec::new(), mode);
    }
    if !asserted {
        return ordered(vec![log_order::REASON_ORDERING_UNPROVEN], None);
    }

    let mode = Some(log_order::ORDERING_ASSERTED);
    let fail = |reason| ordered(vec![reason], mode);
    let (Some(policy_index), Some(measurement_index)) = (index_of(policy), index_of(measurement))
    else {
        return fail(REASON_ORDER_VIOLATION);
    };
    if policy_index >= measurement_index {
        return fail(REASON_ORDER_VIOLATION);
    }
    let history = member(members, "policyHistory")
        .as_array()
        .filter(|history| !history.is_empty());
    let Some(history) = history else {
        return fail(REASON_HISTORY_MISSING);
    };
    let shown = log_order::content_key(policy);
    for entry in history {
        let Some(record) = log_order::as_record(entry) else {
            continue;
        };
        if !is_operator_policy(&record, &keys)? || log_order::content_key(&record) == shown {
            continue;
        }
        let Some(index) = index_of(&record) else {
            return fail(log_order::REASON_ORDERING_UNPROVEN);
        };
        if policy_index < index && index < measurement_index {
            return fail(REASON_SUPERSEDED);
        }
    }
    ordered(Vec::new(), mode)
}

/// The log index a record writes for itself.
fn index_of(record: &Value) -> Option<u64> {
    log_order::asserted_index(loose_subject(record), "logIndex")
}

/// The operator the policy's subject names, or the verifier's own when the
/// subject names none.
fn subject_of_or_error<'a>(policy: &'a Value, operator: &'a Value) -> Result<&'a Value> {
    Ok(subject_of(policy)?.get("operator").unwrap_or(operator))
}

/// `{"credentials", "operatorPublicKey", "log"?, "evidence"?,
/// "allowAssertedOrdering"?, "mldsaKeys"?, "requirePostQuantum"?}` to `{"reasons", "ordering"}`: the versions of a
/// policy, oldest first.
fn verify_amendment_chain(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "credentials",
            "operatorPublicKey",
            "log",
            "evidence",
            "allowAssertedOrdering",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let log = log_member(members)?;
    let credentials = member(members, "credentials")
        .as_array()
        .ok_or_else(|| refused("\"credentials\" must be a list"))?;
    let key = members.get("operatorPublicKey");
    let proofs = Proofs::of(members)?;
    let evidence = member(members, "evidence");
    let mode = if log.is_none() {
        log_order::ORDERING_ASSERTED
    } else {
        log_order::ORDERING_PROVEN
    };
    let mut reasons: Vec<&str> = Vec::new();
    let mut check_indices = true;
    match &log {
        None => {
            if !truthy(members.get("allowAssertedOrdering")) && credentials.len() > 1 {
                reasons.push(log_order::REASON_ORDERING_UNPROVEN);
                check_indices = false;
            }
        }
        Some(log) => {
            if let Some(failure) = log.head_failure() {
                reasons.push(failure);
                check_indices = false;
            }
        }
    }

    // The subject and the index of the version before.
    let mut previous: Option<(&Map<String, Value>, Option<u64>)> = None;
    for credential in credentials {
        if let Some(why) = proofs.refusal(credential, By::Issuer, key, POLICY_TYPE)? {
            reasons.push(why);
            continue;
        }
        let subject = subject_of(credential)?;
        let mut current = None;
        if check_indices {
            match &log {
                None => {
                    current = log_order::asserted_index(loose_subject(credential), "logIndex");
                }
                Some(log) => {
                    let filed = log_order::evidence_for(evidence, credential);
                    match log.prove_position(credential, filed.unwrap_or(&Value::Null)) {
                        None => reasons.push(log_order::REASON_LOG_EVIDENCE_INVALID),
                        Some(position)
                            if log_order::claimed_index_conflicts(
                                loose_subject(credential),
                                position.index,
                                "logIndex",
                            ) =>
                        {
                            reasons.push(log_order::REASON_LOG_INDEX_MISMATCH)
                        }
                        Some(position) => current = Some(position.index),
                    }
                }
            }
        }
        if let Some((before, before_index)) = previous {
            let names = subject.get("supersedes").unwrap_or(&Value::Null);
            if !py_eq(names, before.get("root").unwrap_or(&Value::Null)) {
                reasons.push(REASON_CHAIN_BROKEN);
            }
            if check_indices {
                match (current, before_index) {
                    (Some(now), Some(then)) if now > then => {
                        if subject.contains_key("supersedesLogIndex")
                            && log_order::asserted_index(
                                loose_subject(credential),
                                "supersedesLogIndex",
                            ) != Some(then)
                        {
                            reasons.push(REASON_CHAIN_BROKEN);
                        }
                    }
                    _ => reasons.push(REASON_CHAIN_BROKEN),
                }
            }
        }
        previous = Some((subject, current));
    }
    ordered(reasons, Some(mode))
}
