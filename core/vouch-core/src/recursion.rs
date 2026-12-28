//! How far a piece of work is from the last person who looked at it.
//!
//! Every artifact carries a signed record of who made it. Its human distance
//! is the fewest steps from it to a record signed with a key held by a person.
//! A pipeline step runs only when every input is within the bound.
//!
//! This is the same as `vouch/profiles/pacing/recursion.py`. The graph is
//! carried in the request: the records in the order they are added, each with
//! its signer's key. The core makes new credentials without a proof; the host
//! signs them.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::grant_chain::{py_repr, truthy};
use crate::pace::{unsigned_credential, verify_credential};
use crate::rule_request::{object, present, refuse, refused, text_member, unknown_rule};
use crate::rule_text::py_str;

const REASON_INVALID_PROOF: &str = "invalid_proof";
const REASON_UNKNOWN_ARTIFACT: &str = "unknown_artifact";
const REASON_BOUND_EXCEEDED: &str = "human_distance_bound_exceeded";
const REASON_NO_HUMAN_PATH: &str = "no_path_to_human_custody";
const REASON_WITNESS_MISMATCH: &str = "witness_mismatch";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    REASON_BOUND_EXCEEDED,
    REASON_INVALID_PROOF,
    REASON_NO_HUMAN_PATH,
    REASON_UNKNOWN_ARTIFACT,
    REASON_WITNESS_MISMATCH,
];

/// The rules of `pacing.recursion`.
const RULES: &[&str] = &[
    "pacing.recursion.authorshipCredential",
    "pacing.recursion.humanReview",
    "pacing.recursion.distances",
    "pacing.recursion.stepCredential",
    "pacing.recursion.checkStep",
];

const AUTHORSHIP_TYPE: &str = "VouchAuthorshipCredential";
const REVIEW_TYPE: &str = "VouchHumanReviewCredential";
const STEP_TYPE: &str = "VouchPipelineStepCredential";

const CLASS_HUMAN: &str = "human";
const CLASS_AUTONOMOUS: &str = "autonomous";
const CUSTODY_HUMAN_PRESENCE: &str = "human-presence-authenticator";
const CUSTODY_SOFTWARE: &str = "software-held";

/// The rules of `pacing.recursion`, by the name after it.
pub(crate) fn recursion_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "authorshipCredential" => authorship_credential_json(request),
        "humanReview" => human_review_json(request),
        "distances" => distances_json(request),
        "stepCredential" => step_credential_json(request),
        "checkStep" => check_step_json(request),
        _ => unknown_rule(RULES),
    }
}

/// `{"author", "artifactDigest", "authorClass", "custodyClass"?,
/// "authorizedBy"?, "derivedFrom"?, "artifactClass"?, "validFrom", "id"?}` to
/// `{"credential"}`: an authorship record with no proof yet.
fn authorship_credential_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "author",
            "artifactDigest",
            "authorClass",
            "custodyClass",
            "authorizedBy",
            "derivedFrom",
            "artifactClass",
            "validFrom",
            "id",
        ],
    )?;
    let author_class = match members.get("authorClass").and_then(Value::as_str) {
        Some(class @ (CLASS_HUMAN | CLASS_AUTONOMOUS)) => class,
        _ => return refuse("unknown author class"),
    };
    let artifact = required_text(members, "artifactDigest")?;
    let software = Value::from(CUSTODY_SOFTWARE);
    let custody = members.get("custodyClass").unwrap_or(&software);
    if author_class == CLASS_HUMAN && custody.as_str() != Some(CUSTODY_HUMAN_PRESENCE) {
        return refuse("a human author must sign from a human presence authenticator");
    }
    let author = text_member(members, "author")?;
    let mut subject = Map::new();
    subject.insert("id".into(), artifact.into());
    subject.insert("author".into(), author.into());
    subject.insert("authorClass".into(), author_class.into());
    subject.insert("custodyClass".into(), custody.clone());
    let source = Value::from("source");
    subject.insert(
        "artifactClass".into(),
        members.get("artifactClass").unwrap_or(&source).clone(),
    );
    if let Some(by) = members.get("authorizedBy").filter(|v| truthy(Some(v))) {
        subject.insert("authorizedBy".into(), by.clone());
    }
    if let Some(from) = members.get("derivedFrom").filter(|v| truthy(Some(v))) {
        // Python's `list(derived_from)`.
        let parents = match from {
            Value::Array(items) => items.clone(),
            Value::String(text) => text.chars().map(|c| c.to_string().into()).collect(),
            Value::Object(map) => map.keys().map(|k| k.clone().into()).collect(),
            _ => return refuse("derivedFrom must be a list"),
        };
        subject.insert("derivedFrom".into(), parents.into());
    }
    let credential = unsigned_credential(members, author, AUTHORSHIP_TYPE, subject.into())?;
    Ok(json!({ "credential": credential }))
}

/// `{"reviewer", "artifactDigest", "custodyClass"?, "statement"?,
/// "validFrom", "id"?}` to `{"credential"}`: a review with no proof yet.
fn human_review_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "reviewer",
            "artifactDigest",
            "custodyClass",
            "statement",
            "validFrom",
            "id",
        ],
    )?;
    let presence = Value::from(CUSTODY_HUMAN_PRESENCE);
    let custody = members.get("custodyClass").unwrap_or(&presence);
    if custody.as_str() != Some(CUSTODY_HUMAN_PRESENCE) {
        return refuse("a human review must be signed from a human presence authenticator");
    }
    let artifact = required_text(members, "artifactDigest")?;
    let reviewer = text_member(members, "reviewer")?;
    let mut subject = Map::new();
    subject.insert("id".into(), artifact.into());
    subject.insert("reviewer".into(), reviewer.into());
    subject.insert("custodyClass".into(), custody.clone());
    if let Some(statement) = members.get("statement").filter(|v| truthy(Some(v))) {
        subject.insert("statement".into(), statement.clone());
    }
    let credential = unsigned_credential(members, reviewer, REVIEW_TYPE, subject.into())?;
    Ok(json!({ "credential": credential }))
}

/// `{"graph", "artifacts"}` to `{"admitted", "reasons", "distances",
/// "reviewed", "maxHumanDistance"}`. A distance with no path to a person is
/// null.
fn distances_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "graph", "artifacts"])?;
    let graph = Graph::from_request(members)?;
    let artifacts = texts(members, "artifacts")?;
    let mut distances = Map::new();
    let mut reviewed = Map::new();
    // The largest distance; None (no path) is larger than every number.
    let mut largest: Option<u64> = Some(0);
    for artifact in &artifacts {
        if distances.contains_key(*artifact) {
            continue;
        }
        reviewed.insert(
            (*artifact).to_string(),
            graph.has_human_review(artifact)?.into(),
        );
        let distance = graph.human_distance(artifact)?;
        largest = largest.zip(distance).map(|(a, b)| a.max(b));
        distances.insert((*artifact).to_string(), distance.into());
    }
    Ok(json!({
        "admitted": graph.admitted,
        "reasons": graph.reasons,
        "distances": distances,
        "reviewed": reviewed,
        "maxHumanDistance": largest.filter(|_| !artifacts.is_empty()),
    }))
}

/// `{"operator", "stepId", "inputs", "graph", "bound", "classBounds"?,
/// "policyReference"?, "validFrom", "id"?}` to `{"credential"}`: a pipeline
/// step with no proof yet, holding the distances measured from the graph.
fn step_credential_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "operator",
            "stepId",
            "inputs",
            "graph",
            "bound",
            "classBounds",
            "policyReference",
            "validFrom",
            "id",
        ],
    )?;
    let step_id = required_text(members, "stepId")?;
    let inputs = texts(members, "inputs")?;
    if inputs.is_empty() {
        return refuse("a step must name at least one input artifact");
    }
    let graph = Graph::from_request(members)?;
    let mut witness = Map::new();
    let mut largest: Option<u64> = Some(0);
    let mut finite = 0u64;
    for artifact in &inputs {
        if witness.contains_key(*artifact) {
            continue;
        }
        let distance = graph.human_distance(artifact)?;
        largest = largest.zip(distance).map(|(a, b)| a.max(b));
        finite += u64::from(distance.is_some());
        witness.insert((*artifact).to_string(), distance.into());
    }
    let operator = text_member(members, "operator")?;
    let mut subject = Map::new();
    subject.insert("id".into(), step_id.into());
    subject.insert("operator".into(), operator.into());
    subject.insert("inputs".into(), json!(inputs));
    subject.insert("humanDistanceWitness".into(), witness.into());
    subject.insert("maxHumanDistance".into(), largest.into());
    subject.insert(
        "declaredBound".into(),
        signed_int(members.get("bound").unwrap_or(&Value::Null))?,
    );
    subject.insert("finiteInputCount".into(), finite.into());
    match members.get("classBounds") {
        Some(Value::Object(bounds)) if !bounds.is_empty() => {
            let bounds = bounds
                .iter()
                .map(|(class, bound)| Ok((class.clone(), signed_int(bound)?)))
                .collect::<Result<Map<_, _>>>()?;
            subject.insert("classBounds".into(), bounds.into());
        }
        other if truthy(other) => return refuse("classBounds must be an object"),
        _ => {}
    }
    if let Some(policy) = members.get("policyReference").filter(|v| truthy(Some(v))) {
        subject.insert("policyReference".into(), policy.clone());
    }
    let credential = unsigned_credential(members, operator, STEP_TYPE, subject.into())?;
    Ok(json!({ "credential": credential }))
}

/// `{"step", "operatorPublicKey", "graph", "bound"?, "classBounds"?}` to
/// `{"reasons"}`. No reasons means the step may run.
fn check_step_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "step",
            "operatorPublicKey",
            "graph",
            "bound",
            "classBounds",
        ],
    )?;
    let graph = Graph::from_request(members)?;
    let step = members.get("step").unwrap_or(&Value::Null);
    let reasons = check_step(
        step,
        members.get("operatorPublicKey"),
        &graph,
        present(members, "bound"),
        present(members, "classBounds"),
    )?;
    Ok(json!({ "reasons": reasons }))
}

fn check_step(
    step: &Value,
    key: Option<&Value>,
    graph: &Graph,
    bound: Option<&Value>,
    class_bounds: Option<&Value>,
) -> Result<Vec<&'static str>> {
    if !verify_credential(step, key, STEP_TYPE)? {
        return Ok(vec![REASON_INVALID_PROOF]);
    }
    let subject = subject_of(step)?;
    let inputs = match subject.get("inputs") {
        Some(Value::Array(inputs)) if !inputs.is_empty() => inputs,
        _ => return Ok(vec![REASON_UNKNOWN_ARTIFACT]),
    };
    let bound = match bound.or_else(|| subject.get("declaredBound")) {
        Some(value) => py_int(value)?,
        None => 0,
    };
    let witness = subject
        .get("humanDistanceWitness")
        .filter(|v| truthy(Some(v)));
    // The caller's class bounds, else the record's. The caller's are compared
    // as they are; the record's are read as whole numbers first.
    let caller = class_bounds.filter(|v| truthy(Some(v)));
    let mut recorded: BTreeMap<&str, i128> = BTreeMap::new();
    let caller = match caller {
        Some(Value::Object(bounds)) => Some(bounds),
        Some(_) => return refuse("classBounds must be an object"),
        None => {
            match subject.get("classBounds") {
                Some(Value::Object(bounds)) => {
                    for (class, value) in bounds {
                        recorded.insert(class, py_int(value)?);
                    }
                }
                other if truthy(other) => return refuse("classBounds must be an object"),
                _ => {}
            }
            None
        }
    };

    let mut reasons = Vec::new();
    let mut measured_before: BTreeMap<String, Option<u64>> = BTreeMap::new();
    for artifact in inputs {
        let artifact = py_str(Some(artifact));
        let measured = match measured_before.get(&artifact) {
            Some(measured) => *measured,
            None => {
                let measured = graph.human_distance(&artifact)?;
                measured_before.insert(artifact.clone(), measured);
                measured
            }
        };
        let declared = match witness {
            None => None,
            Some(Value::Object(witness)) => witness.get(&artifact),
            Some(_) => return refuse("humanDistanceWitness must be an object"),
        };
        if !declared.is_some_and(|declared| same_distance(declared, measured)) {
            reasons.push(REASON_WITNESS_MISMATCH);
        }
        let Some(measured) = measured else {
            reasons.push(REASON_NO_HUMAN_PATH);
            continue;
        };
        let class = match graph.authorships.get(artifact.as_str()) {
            Some(record) => subject_of(record)?
                .get("artifactClass")
                .and_then(Value::as_str),
            None => None,
        };
        let mut over = i128::from(measured) > bound;
        if let Some(class) = class {
            match caller {
                Some(bounds) => {
                    if let Some(limit) = bounds.get(class) {
                        over |= exceeds(measured, limit)?;
                    }
                }
                None => {
                    over |= recorded
                        .get(class)
                        .is_some_and(|limit| i128::from(measured) > *limit);
                }
            }
        }
        if over {
            reasons.push(REASON_BOUND_EXCEEDED);
        }
    }
    reasons.extend(graph.reasons.iter().copied());
    Ok(reasons)
}

/// The credential graph, built from the records in the order given.
struct Graph<'a> {
    authorships: BTreeMap<&'a str, &'a Value>,
    reviews: BTreeMap<&'a str, Vec<&'a Value>>,
    /// For each record, whether it was admitted.
    admitted: Vec<bool>,
    reasons: Vec<&'static str>,
}

impl<'a> Graph<'a> {
    /// `graph`: a list of `{"add": "authorship" | "review", "credential",
    /// "publicKey"}`.
    fn from_request(members: &'a Map<String, Value>) -> Result<Graph<'a>> {
        let records = members
            .get("graph")
            .and_then(Value::as_array)
            .ok_or_else(|| refused("graph must be a list"))?;
        let mut graph = Graph {
            authorships: BTreeMap::new(),
            reviews: BTreeMap::new(),
            admitted: Vec::new(),
            reasons: Vec::new(),
        };
        for record in records {
            let record = object(record, &["add", "credential", "publicKey"])?;
            let (kind, signer) = match record.get("add").and_then(Value::as_str) {
                Some("authorship") => (AUTHORSHIP_TYPE, "author"),
                Some("review") => (REVIEW_TYPE, "reviewer"),
                _ => return refuse("add must be \"authorship\" or \"review\""),
            };
            let credential = record.get("credential").unwrap_or(&Value::Null);
            let refusal = graph.admit(credential, record.get("publicKey"), kind, signer)?;
            graph.admitted.push(refusal.is_none());
            graph.reasons.extend(refusal);
        }
        Ok(graph)
    }

    /// Verify one record and add it. Returns why it was not added.
    fn admit(
        &mut self,
        credential: &'a Value,
        key: Option<&Value>,
        kind: &str,
        signer: &str,
    ) -> Result<Option<&'static str>> {
        if !verify_credential(credential, key, kind)? {
            return Ok(Some(REASON_INVALID_PROOF));
        }
        let subject = subject_of(credential)?;
        let artifact = match subject.get("id") {
            Some(Value::String(id)) if !id.is_empty() => id.as_str(),
            _ => return Ok(Some(REASON_UNKNOWN_ARTIFACT)),
        };
        let issuer = credential.get("issuer").unwrap_or(&Value::Null);
        if !same_value(issuer, subject.get(signer).unwrap_or(&Value::Null)) {
            return Ok(Some(REASON_INVALID_PROOF));
        }
        if kind == AUTHORSHIP_TYPE {
            self.authorships.insert(artifact, credential);
        } else {
            self.reviews.entry(artifact).or_default().push(credential);
        }
        Ok(None)
    }

    fn has_human_review(&self, artifact: &str) -> Result<bool> {
        for review in self.reviews.get(artifact).into_iter().flatten() {
            if human_custody(subject_of(review)?)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The artifacts this one was derived from, plus the authority it acted
    /// under.
    fn parents(&self, artifact: &str) -> Result<Vec<String>> {
        let Some(record) = self.authorships.get(artifact) else {
            return Ok(Vec::new());
        };
        let subject = subject_of(record)?;
        let mut parents = Vec::new();
        if let Some(Value::Array(derived)) = subject.get("derivedFrom") {
            parents.extend(derived.iter().map(|item| match item {
                Value::String(text) => text.clone(),
                other => py_repr(Some(other)),
            }));
        }
        if let Some(Value::String(authority)) = subject.get("authorizedBy") {
            if !authority.is_empty() {
                parents.push(authority.clone());
            }
        }
        Ok(parents)
    }

    fn at_human_custody(&self, artifact: &str) -> Result<bool> {
        if self.has_human_review(artifact)? {
            return Ok(true);
        }
        let Some(record) = self.authorships.get(artifact) else {
            return Ok(false);
        };
        let subject = subject_of(record)?;
        Ok(
            subject.get("authorClass").and_then(Value::as_str) == Some(CLASS_HUMAN)
                && human_custody(subject)?,
        )
    }

    /// The fewest steps from an artifact to a person, or None with no path.
    fn human_distance(&self, artifact: &str) -> Result<Option<u64>> {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        seen.insert(artifact.to_string());
        let mut queue = VecDeque::new();
        queue.push_back((artifact.to_string(), 1u64));
        while let Some((current, distance)) = queue.pop_front() {
            if self.at_human_custody(&current)? {
                return Ok(Some(distance));
            }
            for parent in self.parents(&current)? {
                if seen.insert(parent.clone()) {
                    queue.push_back((parent, distance + 1));
                }
            }
        }
        Ok(None)
    }
}

/// Whether a record's custody class is a human one. Python cannot look a list
/// or an object up in its set, so those are errors.
fn human_custody(subject: &Map<String, Value>) -> Result<bool> {
    match subject.get("custodyClass") {
        Some(Value::Array(_) | Value::Object(_)) => refuse("custodyClass must be text"),
        custody => Ok(custody.and_then(Value::as_str) == Some(CUSTODY_HUMAN_PRESENCE)),
    }
}

/// Python's `==` on an issuer and a signer name.
fn same_value(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(_) | Value::Bool(_), Value::Number(_) | Value::Bool(_)) => {
            number(a) == number(b)
        }
        _ => a == b,
    }
}

/// A number or a boolean as Python compares it.
fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Bool(b) => Some(f64::from(u8::from(*b))),
        other => other.as_f64(),
    }
}

/// Python's `declared == expected`, where expected is a distance or None.
fn same_distance(declared: &Value, measured: Option<u64>) -> bool {
    match measured {
        None => declared.is_null(),
        // A distance is small, so it is exact as a float.
        Some(measured) => number(declared) == Some(measured as f64),
    }
}

/// `measured > limit` for a class bound the caller gave.
fn exceeds(measured: u64, limit: &Value) -> Result<bool> {
    match number(limit) {
        Some(limit) => Ok(measured as f64 > limit),
        None => refuse("a class bound must be a number"),
    }
}

/// Python's `int()` of a JSON value: a boolean is 0 or 1, a float is cut
/// toward zero, and text holds ASCII digits with single underscores between.
pub(crate) fn py_int(value: &Value) -> Result<i128> {
    let bad = || refused("not a whole number");
    match value {
        Value::Bool(b) => Ok(i128::from(*b)),
        Value::Number(n) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from))
            // `as` stops at the ends of i128, which no count here reaches.
            .or_else(|| n.as_f64().map(|f| f as i128))
            .ok_or_else(bad),
        Value::String(text) => {
            let text = text.trim_matches(crate::rule_text::py_isspace);
            let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
            let well_formed = digits.len() <= 4300
                && digits
                    .split('_')
                    .all(|run| !run.is_empty() && run.bytes().all(|b| b.is_ascii_digit()));
            if !well_formed {
                return Err(bad());
            }
            let size = digits
                .bytes()
                .filter(u8::is_ascii_digit)
                .fold(0i128, |n, d| {
                    n.saturating_mul(10).saturating_add(i128::from(d - b'0'))
                });
            Ok(if text.starts_with('-') { -size } else { size })
        }
        _ => Err(bad()),
    }
}

/// [`py_int`] for a number that is signed into a record, which holds whole
/// numbers of 64 bits.
fn signed_int(value: &Value) -> Result<Value> {
    let number = py_int(value)?;
    i64::try_from(number)
        .map(Value::from)
        .or_else(|_| u64::try_from(number).map(Value::from))
        .map_err(|_| refused("a whole number is outside the 64-bit range"))
}

/// The subject of a credential, which must be an object.
fn subject_of(credential: &Value) -> Result<&Map<String, Value>> {
    credential
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| CoreError::Json("credential has no credentialSubject object".into()))
}

/// A member that must be a string that is not empty.
fn required_text<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    members
        .get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| refused(format!("{name} is required")))
}

/// A member that must be a list of strings.
fn texts<'a>(members: &'a Map<String, Value>, name: &str) -> Result<Vec<&'a str>> {
    members
        .get(name)
        .and_then(Value::as_array)
        .and_then(|items| items.iter().map(Value::as_str).collect())
        .ok_or_else(|| refused(format!("{name} must be a list of strings")))
}
