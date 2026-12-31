//! How many hours of human review stand behind the hours of machine work.
//!
//! Oversight work is written down as a signed receipt that names the exact
//! artifacts it examined. A step is authorized only when the receipts bound to
//! its artifacts stand in at least a set ratio to the step's compute, and the
//! receipts it relies on are spent, so they cannot be used again.
//!
//! This is the same as `vouch/profiles/pacing/oversight.py`. The record of
//! what is spent (the ledger) comes in with a request and goes back out in the
//! answer, so the host keeps it. The core makes the credentials without a
//! proof; the host signs them.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::error::Result;
use crate::grant_chain::{py_repr, truthy};
use crate::pace::{unsigned_credential, By, Proofs};
use crate::pace::{REASON_MLDSA_KEY_MISSING, REASON_POST_QUANTUM_REQUIRED};
use crate::rule_request::{
    object, present, refuse, refused, required, text_member, too_deep, unknown_rule,
};

const REASON_INVALID_PROOF: &str = "invalid_proof";
const REASON_NO_ARTIFACT_OVERLAP: &str = "no_artifact_overlap";
const REASON_RECEIPT_CONSUMED: &str = "receipt_already_consumed";
const REASON_RATIO_NOT_MET: &str = "oversight_ratio_not_met";
const REASON_FLOOR_NOT_MET: &str = "class_floor_not_met";
const REASON_WRONG_PERIOD: &str = "wrong_period";
/// An authorization for another step than the one the verifier asked about.
const REASON_WRONG_STEP: &str = "wrong_step";
const REASON_UNKNOWN_CLASS: &str = "unknown_work_class";
const REASON_UNKNOWN_INDEPENDENCE: &str = "unknown_independence_label";
const REASON_DUPLICATE_RECEIPT: &str = "duplicate_receipt";
const REASON_MALFORMED_RECEIPT: &str = "malformed_receipt";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    REASON_FLOOR_NOT_MET,
    REASON_DUPLICATE_RECEIPT,
    REASON_INVALID_PROOF,
    REASON_MLDSA_KEY_MISSING,
    REASON_POST_QUANTUM_REQUIRED,
    REASON_MALFORMED_RECEIPT,
    REASON_NO_ARTIFACT_OVERLAP,
    REASON_RATIO_NOT_MET,
    REASON_RECEIPT_CONSUMED,
    REASON_UNKNOWN_INDEPENDENCE,
    REASON_UNKNOWN_CLASS,
    REASON_WRONG_PERIOD,
    REASON_WRONG_STEP,
];

/// The rules of `pacing.oversight`.
const RULES: &[&str] = &[
    "pacing.oversight.receiptKey",
    "pacing.oversight.oversightReceipt",
    "pacing.oversight.register",
    "pacing.oversight.available",
    "pacing.oversight.spend",
    "pacing.oversight.accumulate",
    "pacing.oversight.checkRatio",
    "pacing.oversight.authorizeStep",
    "pacing.oversight.verifyAuthorization",
    "pacing.oversight.receiptNonces",
];

const RECEIPT_TYPE: &str = "VouchOversightReceipt";
const AUTHORIZATION_TYPE: &str = "VouchOversightAuthorization";

const CLASS_WEIGHTS: [(&str, f64); 4] = [
    ("interpretability", 1.0),
    ("adversarial-evaluation", 1.0),
    ("coverage-evaluation", 0.75),
    ("human-review", 1.0),
];
const INDEPENDENCE_WEIGHTS: [(&str, f64); 2] = [("internal", 1.0), ("external", 1.5)];

/// The room left for rounding when amounts are compared.
const SLACK: f64 = 1e-9;

/// The rules of `pacing.oversight`, by the name after it.
pub(crate) fn oversight_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "receiptKey" => receipt_key_json(request),
        "oversightReceipt" => oversight_receipt_json(request),
        "register" => register_json(request),
        "available" => available_json(request),
        "spend" => spend_json(request),
        "accumulate" => accumulate_json(request),
        "checkRatio" => check_ratio_json(request),
        "authorizeStep" => authorize_step_json(request),
        "verifyAuthorization" => verify_authorization_json(request),
        "receiptNonces" => receipt_nonces_json(request),
        _ => unknown_rule(RULES),
    }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// A JSON number. `true` and `false` are not numbers here.
fn number(value: &Value, name: &str) -> Result<f64> {
    value
        .as_f64()
        .ok_or_else(|| refused(format!("{name} must be a number")))
}

/// A number that is finite and zero or more.
fn amount(value: Option<&Value>) -> Option<f64> {
    value
        .and_then(Value::as_f64)
        .filter(|n| n.is_finite() && *n >= 0.0)
}

/// The compute measure or the ratio, which must be finite and zero or more.
fn measure_member(members: &Map<String, Value>, name: &str) -> Result<f64> {
    amount(members.get(name))
        .ok_or_else(|| refused("compute_measure and ratio must be finite and non-negative"))
}

/// A number worked out here, which JSON can only write when it is finite.
fn finite(n: f64) -> Result<Value> {
    serde_json::Number::from_f64(n)
        .map(Value::Number)
        .ok_or_else(|| refused("an amount is too large"))
}

fn list<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a [Value]> {
    members
        .get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| refused(format!("{name} must be a list")))
}

fn object_member<'a>(
    members: &'a Map<String, Value>,
    name: &str,
) -> Result<&'a Map<String, Value>> {
    members
        .get(name)
        .and_then(Value::as_object)
        .ok_or_else(|| refused(format!("{name} must be an object")))
}

/// Python's `str()` of a value.
fn py_str(value: Option<&Value>) -> Result<String> {
    if value.is_some_and(too_deep) {
        return refuse("a value nests too deep to read");
    }
    Ok(crate::rule_text::py_str(value))
}

/// Python's `x or {}` for a receipt's subject. None when it is empty.
fn subject_or_empty(record: &Value) -> Result<Option<&Map<String, Value>>> {
    let Some(members) = record.as_object() else {
        return refuse("a receipt must be an object");
    };
    match members.get("credentialSubject") {
        Some(Value::Object(subject)) => Ok(Some(subject)),
        other if truthy(other) => refuse("a credentialSubject must be an object"),
        _ => Ok(None),
    }
}

fn key_of(performer: &str, nonce: &str) -> String {
    format!("{performer}\u{0}{nonce}")
}

// ---------------------------------------------------------------------------
// The ledger
// ---------------------------------------------------------------------------

/// Which receipts have been spent, and how much of each remains.
struct Ledger {
    remaining: Map<String, Value>,
    consumed: BTreeSet<String>,
}

impl Ledger {
    /// `{"remaining"?: {key: amount}, "consumed"?: [key]}`, or nothing for a
    /// new ledger.
    fn read(value: Option<&Value>) -> Result<Ledger> {
        let mut ledger = Ledger {
            remaining: Map::new(),
            consumed: BTreeSet::new(),
        };
        let Some(value) = value.filter(|v| !v.is_null()) else {
            return Ok(ledger);
        };
        let members = object(value, &["remaining", "consumed"])?;
        if let Some(consumed) = members.get("consumed") {
            ledger.consumed = consumed
                .as_array()
                .and_then(|items| {
                    items
                        .iter()
                        .map(|item| item.as_str().map(str::to_string))
                        .collect::<Option<BTreeSet<_>>>()
                })
                .ok_or_else(|| refused("the spent receipts must be a list or a set of keys"))?;
        }
        if let Some(remaining) = members.get("remaining") {
            let remaining = remaining
                .as_object()
                .ok_or_else(|| refused("the saved amounts must be a mapping from key to amount"))?;
            if !remaining.values().all(|left| amount(Some(left)).is_some()) {
                return refuse("a saved amount must be a finite number, zero or more");
            }
            ledger.remaining = remaining.clone();
        }
        Ok(ledger)
    }

    fn to_json(&self) -> Value {
        json!({ "remaining": self.remaining, "consumed": self.consumed })
    }

    fn left(&self, key: &str) -> Option<f64> {
        self.remaining.get(key).and_then(Value::as_f64)
    }

    /// The smaller of what is held and the receipt's own measure.
    fn held(&self, key: &str, full: f64) -> f64 {
        match self.left(key) {
            Some(left) if left <= full => left,
            _ => full,
        }
    }

    fn register(&mut self, key: &str, full: f64) -> Result<()> {
        let held = finite(self.held(key, full))?;
        self.remaining.insert(key.to_string(), held);
        Ok(())
    }

    fn available(&self, key: &str, measure: f64) -> f64 {
        if self.consumed.contains(key) {
            return 0.0;
        }
        self.held(key, measure)
    }

    fn spend(&mut self, key: &str, spent: f64) -> Result<()> {
        let left = self.left(key).unwrap_or(0.0) - spent;
        if left <= SLACK {
            self.remaining.insert(key.to_string(), finite(0.0)?);
            self.consumed.insert(key.to_string());
        } else {
            self.remaining.insert(key.to_string(), finite(left)?);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The accumulation
// ---------------------------------------------------------------------------

/// The weighted oversight available to one step.
#[derive(Default)]
struct Accumulation {
    total: f64,
    by_class: BTreeMap<String, f64>,
    receipts_used: Vec<String>,
    reasons: Vec<String>,
    skipped: Vec<String>,
    receipt_keys: Vec<String>,
    weights: BTreeMap<String, f64>,
    classes: BTreeMap<String, String>,
}

/// A table of numbers as JSON.
fn numbers(table: &BTreeMap<String, f64>) -> Result<Value> {
    let members = table
        .iter()
        .map(|(k, v)| Ok((k.clone(), finite(*v)?)))
        .collect::<Result<Map<String, Value>>>()?;
    Ok(Value::Object(members))
}

impl Accumulation {
    fn to_json(&self) -> Result<Value> {
        Ok(json!({
            "total": finite(self.total)?,
            "byClass": numbers(&self.by_class)?,
            "receiptsUsed": self.receipts_used,
            "reasons": self.reasons,
            "skipped": self.skipped,
            "receiptKeys": self.receipt_keys,
            "weights": numbers(&self.weights)?,
            "classes": self.classes,
        }))
    }

    /// The object `accumulate` answers with. `total`, `byClass`,
    /// `receiptsUsed` and `reasons` must be there; the rest may be left out.
    fn read(value: Option<&Value>) -> Result<Accumulation> {
        let members = object(
            value.ok_or_else(|| refused("accumulation is required"))?,
            &[
                "total",
                "byClass",
                "receiptsUsed",
                "reasons",
                "skipped",
                "receiptKeys",
                "weights",
                "classes",
            ],
        )?;
        let texts = |name: &str, needed: bool| -> Result<Vec<String>> {
            if !needed && !members.contains_key(name) {
                return Ok(Vec::new());
            }
            list(members, name)?
                .iter()
                .map(|item| {
                    item.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| refused(format!("{name} must be a list of text")))
                })
                .collect()
        };
        let table = |name: &str, needed: bool| -> Result<BTreeMap<String, f64>> {
            if !needed && !members.contains_key(name) {
                return Ok(BTreeMap::new());
            }
            object_member(members, name)?
                .iter()
                .map(|(k, v)| Ok((k.clone(), number(v, name)?)))
                .collect()
        };
        let mut classes = BTreeMap::new();
        if members.contains_key("classes") {
            for (key, class) in object_member(members, "classes")? {
                let class = class
                    .as_str()
                    .ok_or_else(|| refused("classes must map a key to text"))?;
                classes.insert(key.clone(), class.to_string());
            }
        }
        Ok(Accumulation {
            total: number(members.get("total").unwrap_or(&Value::Null), "total")?,
            by_class: table("byClass", true)?,
            receipts_used: texts("receiptsUsed", true)?,
            reasons: texts("reasons", true)?,
            skipped: texts("skipped", false)?,
            receipt_keys: texts("receiptKeys", false)?,
            weights: table("weights", false)?,
            classes,
        })
    }

    /// The totals worked out again from what the ledger holds now.
    fn backed_now(&self, book: &Ledger) -> Accumulation {
        let nonces: BTreeMap<&String, &String> =
            self.receipt_keys.iter().zip(&self.receipts_used).collect();
        let mut live = Accumulation {
            reasons: self.reasons.clone(),
            skipped: self.skipped.clone(),
            weights: self.weights.clone(),
            classes: self.classes.clone(),
            ..Accumulation::default()
        };
        for key in &self.receipt_keys {
            let weight = self.weights.get(key).copied().unwrap_or(0.0);
            let left = book.left(key).unwrap_or(0.0);
            if !weight.is_finite() || weight <= 0.0 || left <= 0.0 || book.consumed.contains(key) {
                continue;
            }
            live.total += left * weight;
            if let Some(class) = self.classes.get(key) {
                *live.by_class.entry(class.clone()).or_insert(0.0) += left * weight;
            }
            live.receipt_keys.push(key.clone());
            let nonce: &String = nonces.get(key).copied().unwrap_or(key);
            live.receipts_used.push(nonce.clone());
        }
        live
    }

    /// Debit the receipts that cover `required`, or refuse with nothing
    /// debited.
    fn spend_for_step(&self, book: &mut Ledger, required: f64) -> Result<()> {
        let mut plan: Vec<(&String, f64)> = Vec::new();
        let mut outstanding = required;
        for key in &self.receipt_keys {
            if outstanding <= SLACK {
                break;
            }
            let weight = self.weights.get(key).copied().unwrap_or(0.0);
            if weight <= 0.0 || book.consumed.contains(key) {
                continue;
            }
            let spend = book.left(key).unwrap_or(0.0).min(outstanding / weight);
            if spend <= 0.0 {
                continue;
            }
            plan.push((key, spend));
            outstanding -= spend * weight;
        }
        if outstanding > SLACK {
            return refuse("the ledger no longer holds enough unspent oversight for this step");
        }
        for (key, spend) in plan {
            book.spend(key, spend)?;
        }
        Ok(())
    }
}

/// The class floors, as `{class: measure}`. Anything empty is no floor.
fn floors(value: Option<&Value>) -> Result<Vec<(&String, f64)>> {
    match value {
        value if !truthy(value) => Ok(Vec::new()),
        Some(Value::Object(table)) => table
            .iter()
            .map(|(class, floor)| Ok((class, number(floor, "a class floor")?)))
            .collect(),
        _ => refuse("classFloors must be an object"),
    }
}

/// The reasons a step is refused. Empty when the ratio and floors are met.
fn check_ratio(
    compute_measure: f64,
    accumulation: &Accumulation,
    ratio: f64,
    class_floors: &[(&String, f64)],
) -> Vec<String> {
    let mut reasons = accumulation.reasons.clone();
    if accumulation.total + SLACK < ratio * compute_measure {
        reasons.push(REASON_RATIO_NOT_MET.into());
    }
    for (class, floor) in class_floors {
        if accumulation.by_class.get(*class).copied().unwrap_or(0.0) + SLACK < *floor {
            reasons.push(REASON_FLOOR_NOT_MET.into());
        }
    }
    reasons
}

/// The reasons once each, sorted, written the way Python writes a list.
fn listed(reasons: Vec<String>) -> String {
    let once: BTreeSet<String> = reasons.into_iter().collect();
    py_repr(Some(&json!(once)))
}

// ---------------------------------------------------------------------------
// The rules
// ---------------------------------------------------------------------------

/// `{"performer", "nonce"}` to `{"key"}`: the ledger key of one receipt.
fn receipt_key_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "performer", "nonce"])?;
    let key = key_of(
        text_member(members, "performer")?,
        text_member(members, "nonce")?,
    );
    Ok(json!({ "key": key }))
}

/// `{"performer", "workClass", "measure", "period", "artifactDigests",
/// "nonce", "independence"?, "unit"?, "validFrom", "id"?}` to
/// `{"credential"}`: a receipt with no proof yet.
fn oversight_receipt_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "performer",
            "workClass",
            "measure",
            "period",
            "artifactDigests",
            "nonce",
            "independence",
            "unit",
            "validFrom",
            "id",
        ],
    )?;
    let performer = text_member(members, "performer")?;
    let measure = number(required(members, "measure")?, "measure")?;
    if measure < 0.0 {
        return refuse("measure must be non-negative");
    }
    let artifacts = list(members, "artifactDigests")?;
    if artifacts.is_empty() {
        return refuse("a receipt must name the artifacts it examined");
    }
    let nonce = text_member(members, "nonce")?;
    if nonce.is_empty() {
        return refuse("nonce is required");
    }
    let mut digests = artifacts
        .iter()
        .map(|item| py_str(Some(item)))
        .collect::<Result<Vec<_>>>()?;
    digests.sort();
    let text_or = |name: &str, default: &'static str| match members.get(name) {
        None => Ok(default),
        Some(_) => text_member(members, name),
    };
    let subject = json!({
        "id": nonce,
        "performedBy": performer,
        "workClass": text_member(members, "workClass")?,
        "independence": text_or("independence", "internal")?,
        "measure": finite(measure)?,
        "unit": text_or("unit", "reviewer-hours")?,
        "period": text_member(members, "period")?,
        "artifacts": digests,
    });
    let credential = unsigned_credential(members, performer, RECEIPT_TYPE, subject)?;
    Ok(json!({ "credential": credential }))
}

/// `{"ledger"?, "key", "measure"}` to `{"ledger"}`: a receipt's measure is
/// made available. An amount held already stays, cut down to the measure.
fn register_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "ledger", "key", "measure"])?;
    let mut book = Ledger::read(members.get("ledger"))?;
    let measure = number(required(members, "measure")?, "measure")?;
    book.register(text_member(members, "key")?, measure)?;
    Ok(json!({ "ledger": book.to_json() }))
}

/// `{"ledger"?, "key", "measure"}` to `{"available"}`.
fn available_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "ledger", "key", "measure"])?;
    let book = Ledger::read(members.get("ledger"))?;
    let measure = number(required(members, "measure")?, "measure")?;
    let available = book.available(text_member(members, "key")?, measure);
    Ok(json!({ "available": finite(available)? }))
}

/// `{"ledger"?, "key", "amount"}` to `{"ledger"}`.
fn spend_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "ledger", "key", "amount"])?;
    let mut book = Ledger::read(members.get("ledger"))?;
    let spent = amount(members.get("amount"))
        .ok_or_else(|| refused("a spent amount must be a finite number, zero or more"))?;
    book.spend(text_member(members, "key")?, spent)?;
    Ok(json!({ "ledger": book.to_json() }))
}

/// A weight table: the defaults, changed by what the request gives.
fn weight_table(defaults: &[(&str, f64)], given: Option<&Value>) -> Result<BTreeMap<String, f64>> {
    let mut table: BTreeMap<String, f64> =
        defaults.iter().map(|(k, v)| (k.to_string(), *v)).collect();
    match given {
        given if !truthy(given) => {}
        Some(Value::Object(members)) => {
            for (label, weight) in members {
                table.insert(label.clone(), number(weight, "a weight")?);
            }
        }
        _ => return refuse("weights must be an object"),
    }
    Ok(table)
}

/// `{"receipts", "stepArtifacts", "period", "publicKeys", "ledger"?,
/// "classWeights"?, "independenceWeights"?, "mldsaKeys"?,
/// "requirePostQuantum"?}` to `{"accumulation", "ledger"}`.
fn accumulate_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "receipts",
            "stepArtifacts",
            "period",
            "publicKeys",
            "ledger",
            "classWeights",
            "independenceWeights",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let class_table = weight_table(&CLASS_WEIGHTS, members.get("classWeights"))?;
    let independence_table =
        weight_table(&INDEPENDENCE_WEIGHTS, members.get("independenceWeights"))?;
    let mut book = Ledger::read(members.get("ledger"))?;
    let wanted = list(members, "stepArtifacts")?
        .iter()
        .map(|item| py_str(Some(item)))
        .collect::<Result<BTreeSet<_>>>()?;
    let period = text_member(members, "period")?;
    let keys = object_member(members, "publicKeys")?;
    let proofs = Proofs::of(members)?;

    let mut found = Accumulation::default();
    let mut counted: BTreeSet<String> = BTreeSet::new();
    for receipt in list(members, "receipts")? {
        if !receipt.is_object() {
            found.reasons.push(REASON_INVALID_PROOF.into());
            continue;
        }
        let subject = subject_or_empty(receipt)?;
        let get = |name: &str| subject.and_then(|s| s.get(name));
        let Some(performer) = get("performedBy").and_then(Value::as_str) else {
            found.reasons.push(REASON_INVALID_PROOF.into());
            continue;
        };
        let by = By::Named(performer);
        if let Some(why) = proofs.refusal(receipt, by, keys.get(performer), RECEIPT_TYPE)? {
            found.reasons.push(why.into());
            continue;
        }
        if receipt.get("issuer").and_then(Value::as_str) != Some(performer) {
            found.reasons.push(REASON_INVALID_PROOF.into());
            continue;
        }
        let nonce = get("id").and_then(Value::as_str).filter(|n| !n.is_empty());
        let (Some(nonce), Some(measure)) = (nonce, amount(get("measure"))) else {
            found.reasons.push(REASON_MALFORMED_RECEIPT.into());
            continue;
        };
        let key = key_of(performer, nonce);
        if counted.contains(&key) {
            found.skipped.push(REASON_DUPLICATE_RECEIPT.into());
            continue;
        }
        if get("period").and_then(Value::as_str) != Some(period) {
            found.skipped.push(REASON_WRONG_PERIOD.into());
            continue;
        }
        if !overlaps(get("artifacts"), &wanted)? {
            found.skipped.push(REASON_NO_ARTIFACT_OVERLAP.into());
            continue;
        }
        let class = py_str(get("workClass"))?;
        let Some(class_weight) = class_table.get(&class) else {
            found.skipped.push(REASON_UNKNOWN_CLASS.into());
            continue;
        };
        let independence = py_str(get("independence"))?;
        let Some(independence_weight) = independence_table.get(&independence) else {
            found.skipped.push(REASON_UNKNOWN_INDEPENDENCE.into());
            continue;
        };
        book.register(&key, measure)?;
        let spendable = book.available(&key, measure);
        if spendable <= 0.0 {
            found.skipped.push(REASON_RECEIPT_CONSUMED.into());
            continue;
        }
        let weight = class_weight * independence_weight;
        if !weight.is_finite() || weight <= 0.0 {
            found.skipped.push(REASON_UNKNOWN_CLASS.into());
            continue;
        }
        counted.insert(key.clone());
        let contribution = spendable * weight;
        found.total += contribution;
        *found.by_class.entry(class.clone()).or_insert(0.0) += contribution;
        found.receipts_used.push(nonce.to_string());
        found.receipt_keys.push(key.clone());
        found.weights.insert(key.clone(), weight);
        found.classes.insert(key, class);
    }
    Ok(json!({ "accumulation": found.to_json()?, "ledger": book.to_json() }))
}

/// True when a receipt's artifacts hold one the step wants. Python walks a
/// list, the letters of a text or the names of an object.
fn overlaps(artifacts: Option<&Value>, wanted: &BTreeSet<String>) -> Result<bool> {
    let items: Vec<String> = match artifacts {
        value if !truthy(value) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| py_str(Some(item)))
            .collect::<Result<_>>()?,
        Some(Value::String(text)) => text.chars().map(|c| c.to_string()).collect(),
        Some(Value::Object(members)) => members.keys().cloned().collect(),
        _ => return refuse("a receipt's artifacts must be a list"),
    };
    Ok(items.iter().any(|item| wanted.contains(item)))
}

/// `{"computeMeasure", "accumulation", "ratio", "classFloors"?}` to
/// `{"reasons"}`.
fn check_ratio_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "computeMeasure",
            "accumulation",
            "ratio",
            "classFloors",
        ],
    )?;
    let accumulation = Accumulation::read(members.get("accumulation"))?;
    let reasons = check_ratio(
        measure_member(members, "computeMeasure")?,
        &accumulation,
        measure_member(members, "ratio")?,
        &floors(members.get("classFloors"))?,
    );
    Ok(json!({ "reasons": reasons }))
}

/// `{"operator", "stepId", "computeMeasure", "accumulation", "ratio",
/// "ledger", "policyReference"?, "classFloors"?, "validFrom", "id"?}` to
/// `{"credential", "ledger"}`: an authorization with no proof yet, and the
/// ledger with the receipts spent. The host keeps the new ledger once it has
/// signed the authorization.
fn authorize_step_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "operator",
            "stepId",
            "computeMeasure",
            "accumulation",
            "ratio",
            "ledger",
            "policyReference",
            "classFloors",
            "validFrom",
            "id",
        ],
    )?;
    let operator = text_member(members, "operator")?;
    let step_id = text_member(members, "stepId")?;
    let accumulation = Accumulation::read(members.get("accumulation"))?;
    let compute_measure = measure_member(members, "computeMeasure")?;
    let ratio = measure_member(members, "ratio")?;
    let class_floors = floors(members.get("classFloors"))?;
    let refusals = check_ratio(compute_measure, &accumulation, ratio, &class_floors);
    if !refusals.is_empty() {
        return refuse(format!(
            "oversight predicate not satisfied: {}",
            listed(refusals)
        ));
    }
    if present(members, "ledger").is_none() {
        return refuse("authorize_step needs the ledger the receipts were accumulated against");
    }
    let mut book = Ledger::read(members.get("ledger"))?;
    let live = accumulation.backed_now(&book);
    let short = check_ratio(compute_measure, &live, ratio, &class_floors);
    if !short.is_empty() {
        return refuse(format!(
            "the ledger no longer holds enough unspent oversight for this step: {}",
            listed(short)
        ));
    }
    live.spend_for_step(&mut book, ratio * compute_measure)?;
    let mut subject = Map::new();
    subject.insert("id".into(), step_id.into());
    subject.insert("operator".into(), operator.into());
    subject.insert("computeMeasure".into(), finite(compute_measure)?);
    subject.insert("oversightMeasure".into(), finite(live.total)?);
    subject.insert("requiredRatio".into(), finite(ratio)?);
    subject.insert("receipts".into(), json!(live.receipts_used));
    subject.insert("oversightByClass".into(), numbers(&live.by_class)?);
    if let Some(reference) = members.get("policyReference").filter(|v| truthy(Some(v))) {
        subject.insert("policyReference".into(), reference.clone());
    }
    if !class_floors.is_empty() {
        let mut table = Map::new();
        for (class, floor) in class_floors {
            table.insert(class.clone(), finite(floor)?);
        }
        subject.insert("classFloors".into(), table.into());
    }
    let credential = unsigned_credential(members, operator, AUTHORIZATION_TYPE, subject.into())?;
    Ok(json!({ "credential": credential, "ledger": book.to_json() }))
}

/// `{"authorization", "publicKey", "expectedRatio"?, "expectedStep"?,
/// "mldsaKeys"?, "requirePostQuantum"?}` to `{"reasons"}`.
fn verify_authorization_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "authorization",
            "publicKey",
            "expectedRatio",
            "expectedStep",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let authorization = members.get("authorization").unwrap_or(&Value::Null);
    let answer = |reasons: &[&str]| Ok(json!({ "reasons": reasons }));
    let expected_step = match present(members, "expectedStep") {
        None => None,
        Some(_) => Some(text_member(members, "expectedStep")?),
    };
    let key = members.get("publicKey");
    let proofs = Proofs::of(members)?;
    if let Some(why) = proofs.refusal(authorization, By::Issuer, key, AUTHORIZATION_TYPE)? {
        return answer(&[why]);
    }
    let Some(subject) = authorization
        .get("credentialSubject")
        .and_then(Value::as_object)
    else {
        return refuse("credential has no credentialSubject object");
    };
    let step = subject.get("id").and_then(Value::as_str);
    if expected_step.is_some_and(|expected| step != Some(expected)) {
        return answer(&[REASON_WRONG_STEP]);
    }
    // Each figure must be there and be a plain number, finite and zero or
    // more. A missing one, text, a boolean, null or a negative number cannot
    // show the ratio is met.
    let figure = |name: &str| amount(subject.get(name));
    let (Some(oversight), Some(compute_measure), Some(ratio)) = (
        figure("oversightMeasure"),
        figure("computeMeasure"),
        figure("requiredRatio"),
    ) else {
        return answer(&[REASON_RATIO_NOT_MET]);
    };
    if let Some(expected) = present(members, "expectedRatio") {
        match amount(Some(expected)) {
            Some(expected) if (ratio - expected).abs() <= SLACK => {}
            _ => return answer(&[REASON_RATIO_NOT_MET]),
        }
    }
    if oversight + SLACK < ratio * compute_measure {
        return answer(&[REASON_RATIO_NOT_MET]);
    }
    if !own_floors_met(subject) {
        return answer(&[REASON_FLOOR_NOT_MET]);
    }
    answer(&[])
}

/// Whether the record's `oversightByClass` reaches every floor its own
/// `classFloors` sets. A floor that is not a plain number is
/// not met.
fn own_floors_met(subject: &Map<String, Value>) -> bool {
    match subject.get("classFloors") {
        None => true,
        Some(Value::Object(floors)) => {
            let by_class = subject.get("oversightByClass").and_then(Value::as_object);
            floors.iter().all(|(class, floor)| {
                let given = by_class.and_then(|table| table.get(class));
                let given = given.map_or(Some(0.0), |value| amount(Some(value)));
                match (given, number(floor, "a class floor").ok()) {
                    (Some(given), Some(floor)) => given + SLACK >= floor,
                    _ => false,
                }
            })
        }
        Some(_) => false,
    }
}

/// `{"receipts"}` to `{"nonces"}`: the nonces the receipts carry, in order.
fn receipt_nonces_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "receipts"])?;
    let nonces = list(members, "receipts")?
        .iter()
        .map(|receipt| py_str(subject_or_empty(receipt)?.and_then(|s| s.get("id"))))
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({ "nonces": nonces }))
}
