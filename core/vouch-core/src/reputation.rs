//! An agent's score, worked out from signed receipts.
//!
//! The score is the same for everyone who holds the same receipts and picks
//! the same moment. A receipt counts only when its signature verifies, the
//! agent did not write it, and it has not been counted already. One that does
//! not count is left out, and the others are scored.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeSet;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::reputation_records::{
    finite, named, signed_by_issuer, subject_id, window, window_reason, IssuerKeys, DEFAULT_SKEW,
    MALFORMED, OUTCOME_ATTESTATION, PENALTY_RECEIPT, REVIEW, SNAPSHOT, STATE_RECEIPT,
    SUBJECT_MISMATCH, WINDOW_UNREADABLE,
};
use crate::rule_request::{
    has_type, object, optional_text, present, protocol_time, record_text, record_text_list, refuse,
    refused, text_member,
};

const VERSION: &str = "1.0";
const COMPLIANCE: &str = "compliance";
const HALF_LIFE_DAYS: f64 = 90.0;
const BASELINE: f64 = 50.0;
const SPAN: f64 = 50.0;
/// How far ahead of the checker's clock a penalty may be dated and count.
const FUTURE_ALLOWANCE_NS: i128 = 120 * 1_000_000_000;

const NO_AGENT: &str = "reputation_receipt_has_no_agent";
const NO_ISSUER: &str = "reputation_receipt_has_no_issuer";
const SELF_ISSUED: &str = "reputation_receipt_self_issued";
const UNREADABLE: &str = "reputation_receipt_unreadable";
const OTHER_AGENT: &str = "reputation_receipt_about_another_agent";
const DUPLICATE: &str = "reputation_receipt_already_counted";
const EXCLUDED: &str = "reputation_receipt_excluded";
const BAD_RATING: &str = "reputation_rating_not_a_number";
const NOT_A_SNAPSHOT: &str = "reputation_not_a_snapshot";
const STALE: &str = "reputation_snapshot_stale";
const NO_COMPOSITE: &str = "reputation_no_composite";
const POLICY_INVALID: &str = "reputation_policy_invalid";
const BELOW_COMPOSITE: &str = "reputation_below_composite";
const BELOW_DIMENSION: &str = "reputation_below_dimension";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    NO_AGENT,
    NO_ISSUER,
    SELF_ISSUED,
    UNREADABLE,
    OTHER_AGENT,
    DUPLICATE,
    EXCLUDED,
    BAD_RATING,
    NOT_A_SNAPSHOT,
    STALE,
    NO_COMPOSITE,
    POLICY_INVALID,
    BELOW_COMPOSITE,
    BELOW_DIMENSION,
];

fn multibase_sha256(value: &Value) -> String {
    let digest = Sha256::digest(crate::jcs::canonicalize(value));
    format!("u{}", URL_SAFE_NO_PAD.encode(digest))
}

/// `u` and the base64url SHA-256 of a record's JCS form without its `proof`.
pub(crate) fn content_digest(record: &Value) -> Result<String> {
    let mut members = record
        .as_object()
        .ok_or_else(|| refused("a receipt must be a JSON object"))?
        .clone();
    members.remove("proof");
    Ok(multibase_sha256(&Value::Object(members)))
}

// ---------------------------------------------------------------------------
// One receipt
// ---------------------------------------------------------------------------

/// The DID without its key, query or path, percent-decoded, in lower case.
fn bare(did: &str) -> String {
    let did = did.trim();
    let did = &did[..did.find(['/', '?', '#']).unwrap_or(did.len())];
    let bytes = did.as_bytes();
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match (bytes[at], hex(bytes.get(at + 1)), hex(bytes.get(at + 2))) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                at += 3;
            }
            (byte, _, _) => {
                out.push(byte);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_lowercase()
}

/// A rating or severity: a finite number, or plain digits with at most one
/// point.
fn number(value: &Value) -> Option<f64> {
    match value {
        Value::String(text) => {
            let mut parts = text.split('.');
            let digits =
                |p: &str| (1..=20).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit());
            let whole = parts.next().is_some_and(digits);
            let fraction = parts.next().is_none_or(digits);
            if !whole || !fraction || parts.next().is_some() {
                return None;
            }
            text.parse().ok()
        }
        other => finite(Some(other)),
    }
}

/// What one receipt says: a dimension, a value from -1 to 1, and its type.
struct Signal {
    dimension: String,
    value: f64,
    source: &'static str,
}

/// The signals of a receipt. An error holds why a value it carries cannot be
/// read. A penalty is never unreadable: a severity that cannot be read counts in full.
fn signals(receipt: &Value) -> core::result::Result<Vec<Signal>, &'static str> {
    let empty = Map::new();
    let subject = receipt
        .get("credentialSubject")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let mut out = Vec::new();
    let mut add = |dimension: &str, value: f64, source| {
        out.push(Signal {
            dimension: dimension.to_string(),
            value: value.clamp(-1.0, 1.0),
            source,
        })
    };
    let sign = |held: bool| if held { 1.0 } else { -1.0 };
    if has_type(receipt, STATE_RECEIPT) {
        match subject.get("result").and_then(Value::as_str) {
            Some("success") => add("reliability", 1.0, STATE_RECEIPT),
            Some("failure") => add("reliability", -1.0, STATE_RECEIPT),
            _ => {}
        }
        if let Some(met) = subject.get("slaMet").and_then(Value::as_bool) {
            add("performance", sign(met), STATE_RECEIPT);
        }
    } else if has_type(receipt, OUTCOME_ATTESTATION) {
        let outcome = subject.get("outcome");
        if let Some(held) = outcome
            .and_then(|o| o.get("matchesCommitment"))
            .and_then(Value::as_bool)
        {
            add("reliability", sign(held), OUTCOME_ATTESTATION);
        }
    } else if has_type(receipt, PENALTY_RECEIPT) {
        let dimension = subject
            .get("dimension")
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty())
            .unwrap_or(COMPLIANCE);
        let severity = subject.get("severity").map_or(Some(1.0), number);
        add(
            dimension,
            -severity.map_or(1.0, |s| s.clamp(0.0, 1.0)),
            PENALTY_RECEIPT,
        );
    } else if has_type(receipt, REVIEW) {
        match subject.get("ratings") {
            None | Some(Value::Null) => {}
            Some(Value::Object(ratings)) => {
                for (name, rating) in ratings {
                    let dimension = match name.as_str() {
                        "reliability" | "performance" | "compliance" | "satisfaction" => name,
                        _ => "satisfaction",
                    };
                    let rating = number(rating).ok_or(BAD_RATING)?;
                    add(dimension, (rating - 3.0) / 2.0, REVIEW);
                }
            }
            Some(_) => return Err(UNREADABLE),
        }
    }
    Ok(out)
}

/// What a receipt says, whatever its id, dates or signature: who issued it,
/// whom it is about, its type and what it rates. That is the interaction (with
/// a state receipt's action or a penalty's kind and dimension), or an
/// outcome's commitment. A receipt that names neither is known by its whole
/// subject. An issuer given as an object counts by its `id`. As Python's
/// `receipts.receipt_claim`. A dispute names it, so a copy signed again is
/// left out even where the disputed receipt itself was never given.
pub(crate) fn claim(receipt: &Value) -> String {
    let subject = receipt
        .get("credentialSubject")
        .filter(|s| s.is_object())
        .cloned()
        .unwrap_or_else(|| json!({}));
    let kind = [STATE_RECEIPT, OUTCOME_ATTESTATION, PENALTY_RECEIPT, REVIEW]
        .into_iter()
        .find(|name| has_type(receipt, name));
    let of = |name: &str| subject.get(name).cloned().unwrap_or(Value::Null);
    let did = |v: Option<&Value>| bare(named(v).unwrap_or_default());
    let interaction = of("interactionId");
    let rated = if !interaction.is_null() && interaction != json!("") {
        let mut rated = vec![interaction];
        if kind == Some(STATE_RECEIPT) {
            rated.push(of("action"));
        } else if kind == Some(PENALTY_RECEIPT) {
            rated.extend([of("kind"), of("dimension")]);
        }
        Some(Value::Array(rated))
    } else if kind == Some(OUTCOME_ATTESTATION) {
        Some(of("commitment")).filter(|c| !c.is_null())
    } else {
        None
    };
    let rated = rated.map_or_else(|| subject.clone(), |r| json!({ "rates": r }));
    multibase_sha256(&json!([
        did(receipt.get("issuer")),
        did(subject.get("id")),
        kind,
        rated
    ]))
}

/// A receipt that may count.
struct Admitted {
    receipt: Value,
    agent: String,
    issuer: String,
    signals: Vec<Signal>,
    from: i128,
    until: Option<i128>,
    digest: String,
    whole_digest: String,
    id: Option<String>,
    claim: String,
}

impl Admitted {
    /// What tells a resent receipt apart: its issuer and `id`.
    fn id_key(&self) -> Option<String> {
        let id = self.id.as_ref()?;
        Some(json!([self.issuer, id]).to_string())
    }
}

/// Every check a receipt passes before it may count.
fn admit(receipt: Value, keys: IssuerKeys<'_>) -> core::result::Result<Admitted, &'static str> {
    let agent = subject_id(&receipt).ok_or(NO_AGENT)?.to_string();
    let issuer = named(receipt.get("issuer")).ok_or(NO_ISSUER)?.to_string();
    let key = signed_by_issuer(&receipt, keys)?;

    // The agent wrote it, or rated itself in it: a claim, not evidence.
    let mut writers = vec![issuer.as_str()];
    if has_type(&receipt, REVIEW) {
        let rater = receipt
            .get("credentialSubject")
            .and_then(|s| s.get("rater"))
            .filter(|r| !r.is_null());
        if let Some(rater) = rater {
            writers.push(named(Some(rater)).ok_or(UNREADABLE)?);
        }
    }
    let own_key = crate::authority_state::did_key_ed25519(&agent)
        .is_some_and(|own| own.as_slice() == key.as_slice());
    if own_key || writers.iter().any(|w| bare(w) == bare(&agent)) {
        return Err(SELF_ISSUED);
    }

    let (from, until) = window(&receipt).ok_or(WINDOW_UNREADABLE)?;
    let signals = signals(&receipt)?;
    let digest = content_digest(&receipt).map_err(|_| UNREADABLE)?;
    let id = receipt
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .map(str::to_owned);
    Ok(Admitted {
        claim: claim(&receipt),
        agent,
        issuer,
        signals,
        from,
        until,
        digest,
        whole_digest: multibase_sha256(&receipt),
        id,
        receipt,
    })
}

/// Whether a receipt may count.
///
/// `{"fn": "reputation.admit", "receipt": text, "publicKey": key | null,
/// "mldsaPublicKey"?, "requirePostQuantum"?}` to
/// `{"allowed", "reasons", "numbers": null}` and, when allowed, `"agent"`,
/// `"issuer"`, `"id"` (text or null), `"digest"`, `"wholeDigest"` and
/// `"idKey"` (text or null). A ledger ignores a receipt whose `digest` or
/// `idKey` it already holds.
pub(crate) fn admit_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "receipt",
            "publicKey",
            "mldsaPublicKey",
            "requirePostQuantum",
        ],
    )?;
    let keys = IssuerKeys::read(members)?;
    let admitted = match record_text(members, "receipt") {
        Ok(Some(receipt)) => admit(receipt, keys),
        _ => Err(MALFORMED),
    };
    Ok(match admitted {
        Err(reason) => crate::limit_record::answer(&[reason], None),
        Ok(admitted) => {
            let mut out = crate::limit_record::answer(&[], None);
            out["idKey"] = json!(admitted.id_key());
            out["agent"] = json!(admitted.agent);
            out["issuer"] = json!(admitted.issuer);
            out["id"] = json!(admitted.id);
            out["digest"] = json!(admitted.digest);
            out["wholeDigest"] = json!(admitted.whole_digest);
            out
        }
    })
}

// ---------------------------------------------------------------------------
// The score
// ---------------------------------------------------------------------------

/// An object of finite numbers that may be left out.
fn weights<'a>(
    members: &'a Map<String, Value>,
    name: &str,
) -> Result<Option<&'a Map<String, Value>>> {
    match present(members, name) {
        None => Ok(None),
        Some(Value::Object(w)) if w.values().all(|v| finite(Some(v)).is_some()) => Ok(Some(w)),
        Some(_) => refuse(format!("{name} must be an object of numbers")),
    }
}

fn setting(members: &Map<String, Value>, name: &str, default: f64) -> Result<f64> {
    match present(members, name) {
        None => Ok(default),
        some => finite(some).ok_or_else(|| refused(format!("{name} must be a number"))),
    }
}

/// A list of text that may be left out.
fn texts(members: &Map<String, Value>, name: &str) -> Result<BTreeSet<String>> {
    let wrong = || refused(format!("{name} must be a list of text"));
    match present(members, name) {
        None => Ok(BTreeSet::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or_else(wrong))
            .collect(),
        Some(_) => Err(wrong()),
    }
}

/// Python's `round(x, places)`.
fn round(x: f64, places: usize) -> f64 {
    format!("{x:.places$}").parse().unwrap_or(x)
}

/// The score of a set of receipts.
///
/// `{"fn": "reputation.score", "agent", "receipts": [text], "publicKeys":
/// {issuer: key}, "mldsaPublicKeys"?: {issuer: key}, "requirePostQuantum"?,
/// "at", "halfLifeDays"?, "baseline"?, "span"?,
/// "typeWeights"?: {type: n}, "issuerWeights"?: {issuer: n}, "excludedIds"?:
/// [text], "excludedDigests"?: [text], "excludedClaims"?: [text]}` to `{"score": {"version",
/// "composite", "dimensions", "support", "count"}, "receiptCount",
/// "evidenceRoot": text | null, "leftOut": [{"index", "reason"}]}`.
///
/// What a receipt says for the agent counts from its `validFrom` to its
/// `validUntil`. What it says against the agent counts from its `validFrom`
/// (or up to two minutes before) and goes on fading after its `validUntil`.
pub(crate) fn score_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "agent",
            "receipts",
            "publicKeys",
            "mldsaPublicKeys",
            "requirePostQuantum",
            "at",
            "halfLifeDays",
            "baseline",
            "span",
            "typeWeights",
            "issuerWeights",
            "excludedIds",
            "excludedDigests",
            "excludedClaims",
        ],
    )?;
    let agent = text_member(members, "agent")?;
    let (_, at) = protocol_time(members, "at")?;
    let half_life = setting(members, "halfLifeDays", HALF_LIFE_DAYS)?;
    let baseline = setting(members, "baseline", BASELINE)?;
    let span = setting(members, "span", SPAN)?;
    let type_weights = weights(members, "typeWeights")?.filter(|w| !w.is_empty());
    let issuer_weights = weights(members, "issuerWeights")?;
    let excluded_ids = texts(members, "excludedIds")?;
    let excluded = texts(members, "excludedDigests")?;
    let excluded_claims = texts(members, "excludedClaims")?;
    let keys = match present(members, "publicKeys") {
        Some(Value::Object(keys)) => keys,
        _ => return refuse("publicKeys must be an object of one key per issuer"),
    };
    let empty = Map::new();
    let mldsa_keys = match present(members, "mldsaPublicKeys") {
        None => &empty,
        Some(Value::Object(keys)) => keys,
        _ => return refuse("mldsaPublicKeys must be an object of one key per issuer"),
    };
    for key in mldsa_keys.values() {
        crate::hybrid::mldsa_public_member(Some(key), "mldsaPublicKeys")?;
    }
    let second = crate::signed_record::SecondProof::from_json(members.get("requirePostQuantum"))?;

    let mut left_out = Vec::new();
    let mut seen_digests = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    let mut leaves = Vec::new();
    // In the order the dimensions first appear: (name, weighted sum, weight).
    let mut sums: Vec<(String, f64, f64)> = Vec::new();
    let mut count = 0u64;
    let held: Vec<core::result::Result<Admitted, &'static str>> =
        record_text_list(members, "receipts")?
            .into_iter()
            .map(|receipt| {
                let receipt = receipt.map_err(|_| MALFORMED)?;
                if subject_id(&receipt) != Some(agent) {
                    return Err(OTHER_AGENT);
                }
                let issuer = named(receipt.get("issuer")).map(str::to_owned);
                let of = |keys: &'_ Map<String, Value>| {
                    issuer.as_deref().and_then(|i| keys.get(i)).cloned()
                };
                let (key, mldsa) = (of(keys), of(mldsa_keys));
                admit(
                    receipt,
                    IssuerKeys {
                        key: key.as_ref(),
                        mldsa: mldsa.as_ref(),
                        second,
                    },
                )
            })
            .collect();
    let is_excluded = |a: &Admitted| {
        excluded.contains(&a.digest)
            || excluded.contains(&a.whole_digest)
            || a.id.as_ref().is_some_and(|id| excluded_ids.contains(id))
    };
    // Excluding a receipt excludes what it says: a copy signed again under a
    // new id or date does not count either, also when the disputed receipt
    // itself is not among these (a dispute names its claim).
    let mut claims: BTreeSet<String> = held
        .iter()
        .flatten()
        .filter(|a| is_excluded(a))
        .map(|a| a.claim.clone())
        .collect();
    claims.extend(excluded_claims.iter().cloned());
    for (index, admitted) in held.into_iter().enumerate() {
        let mut out = |reason: &str| left_out.push(json!({"index": index, "reason": reason}));
        let admitted = match admitted {
            Ok(admitted) => admitted,
            Err(reason) => {
                out(reason);
                continue;
            }
        };
        if is_excluded(&admitted) || claims.contains(&admitted.claim) {
            out(EXCLUDED);
            continue;
        }
        let id_key = admitted.id_key();
        if seen_digests.contains(&admitted.digest)
            || id_key.as_ref().is_some_and(|k| seen_ids.contains(k))
        {
            out(DUPLICATE);
            continue;
        }
        seen_digests.insert(admitted.digest.clone());
        seen_ids.extend(id_key);
        leaves.push(crate::jcs::canonicalize(&admitted.receipt));

        let started = at >= admitted.from;
        let current = started && admitted.until.is_none_or(|until| at <= until);
        let age_us = (at - admitted.from).div_euclid(1_000);
        let age_days = (crate::steady_math::ratio(age_us, 1_000_000) / 86_400.0).max(0.0);
        for signal in admitted.signals {
            let against = signal.value < 0.0;
            let counts =
                current || (against && (started || admitted.from - at <= FUTURE_ALLOWANCE_NS));
            if !counts {
                continue;
            }
            count += 1;
            let of_type = match type_weights {
                Some(w) => finite(w.get(signal.source)).unwrap_or(0.5),
                None if signal.source == REVIEW => 0.4,
                None => 1.0,
            };
            let decay = if half_life <= 0.0 {
                1.0
            } else {
                crate::steady_math::pow(0.5, age_days / half_life)
            };
            let of_issuer = issuer_weights
                .and_then(|w| finite(w.get(&admitted.issuer)))
                .unwrap_or(1.0);
            let weight = of_type * decay * of_issuer;
            if !weight.is_finite() || weight <= 0.0 {
                continue;
            }
            let found = sums.iter().position(|(name, ..)| *name == signal.dimension);
            let at_index = found.unwrap_or_else(|| {
                sums.push((signal.dimension.clone(), 0.0, 0.0));
                sums.len() - 1
            });
            sums[at_index].1 += signal.value * weight;
            sums[at_index].2 += weight;
        }
    }

    let mut dimensions = Map::new();
    let mut support = Map::new();
    let (mut weighted, mut total) = (0.0, 0.0);
    for (name, sum, weight) in sums {
        let value = round((baseline + span * (sum / weight)).clamp(0.0, 100.0), 2);
        let held = round(weight, 6);
        weighted += value * held;
        total += held;
        dimensions.insert(name.clone(), json!(value));
        support.insert(name, json!(held));
    }
    let composite = if total > 0.0 {
        weighted / total
    } else {
        baseline
    };
    if !composite.is_finite() {
        return refuse("the settings give a score that is not a number");
    }
    let root = crate::merkle::MerkleTree::new(&leaves).map(|tree| tree.root_multibase());
    Ok(json!({
        "score": {
            "version": VERSION,
            "composite": round(composite, 2),
            "dimensions": dimensions,
            "support": support,
            "count": count,
        },
        "receiptCount": leaves.len(),
        "evidenceRoot": root,
        "leftOut": left_out,
    }))
}

// ---------------------------------------------------------------------------
// The decision
// ---------------------------------------------------------------------------

struct Policy {
    min_composite: f64,
    min_dimensions: Vec<(String, f64)>,
    max_age_seconds: Option<f64>,
}

impl Policy {
    fn stakes(level: &str) -> Result<Policy> {
        let (min_composite, compliance) = match level {
            "high" => (75.0, Some(60.0)),
            "medium" => (60.0, None),
            "low" => (50.0, None),
            _ => return refuse("unknown stakes level"),
        };
        Ok(Policy {
            min_composite,
            min_dimensions: compliance
                .map(|c| (COMPLIANCE.to_string(), c))
                .into_iter()
                .collect(),
            max_age_seconds: None,
        })
    }

    /// None when a member is not what it must be. A threshold that is there
    /// and is not a number (null included) is never read as zero.
    fn read(given: &Value) -> Option<Policy> {
        let given = given.as_object()?;
        let known = ["minComposite", "minDimensions", "maxAgeSeconds"];
        if given.keys().any(|k| !known.contains(&k.as_str())) {
            return None;
        }
        let min_composite = match given.get("minComposite") {
            None => 0.0,
            some => finite(some)?,
        };
        let min_dimensions = match given.get("minDimensions") {
            None => Vec::new(),
            Some(v) => v
                .as_object()?
                .iter()
                .map(|(name, v)| Some((name.clone(), finite(Some(v))?)))
                .collect::<Option<Vec<_>>>()?,
        };
        let max_age_seconds = match present(given, "maxAgeSeconds") {
            None => None,
            some => Some(finite(some)?),
        };
        Some(Policy {
            min_composite,
            min_dimensions,
            max_age_seconds,
        })
    }
}

/// Whether a score is good enough for a call.
///
/// `{"fn": "reputation.evaluate", "subject": did, "at", "policy":
/// {"minComposite"?, "minDimensions"?: {name: n}, "maxAgeSeconds"?} |
/// "stakes": "high" | "medium" | "low", and either "snapshot": text with
/// "publicKey", "mldsaPublicKey"? and "requirePostQuantum"?, or
/// "computedScore": {"composite", "dimensions"}}` to
/// `{"allowed", "reasons", "numbers": {"composite", "below": [{"dimension",
/// "got", "required"}]}}`.
///
/// `computedScore` is a score the caller worked out itself with
/// `reputation.score`. Nothing signs it, so never fill it from what someone
/// else sent.
pub(crate) fn evaluate_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "subject",
            "at",
            "policy",
            "stakes",
            "snapshot",
            "publicKey",
            "mldsaPublicKey",
            "requirePostQuantum",
            "computedScore",
        ],
    )?;
    let keys = IssuerKeys::read(members)?;
    let subject = text_member(members, "subject")?;
    if subject.is_empty() {
        return refuse("subject is required");
    }
    let (_, at) = protocol_time(members, "at")?;
    let mut reasons: Vec<&'static str> = Vec::new();
    let policy = match (
        present(members, "policy"),
        optional_text(members, "stakes")?,
    ) {
        (Some(given), None) => Policy::read(given),
        (None, Some(level)) => Some(Policy::stakes(level)?),
        _ => return refuse("give one of policy and stakes"),
    };

    let score: Option<Value> = match (members.get("snapshot"), present(members, "computedScore")) {
        (Some(_), None) => match record_text(members, "snapshot") {
            Ok(Some(snapshot)) if has_type(&snapshot, SNAPSHOT) => {
                if let Err(reason) = signed_by_issuer(&snapshot, keys) {
                    reasons.push(reason);
                    None
                } else if subject_id(&snapshot) != Some(subject) {
                    reasons.push(SUBJECT_MISMATCH);
                    None
                } else {
                    let skew = crate::time::seconds_to_ns(DEFAULT_SKEW);
                    if let Some(reason) = window_reason(&snapshot, at, skew) {
                        reasons.push(reason);
                    } else if let (Some(max), Some((from, _))) = (
                        policy.as_ref().and_then(|p| p.max_age_seconds),
                        window(&snapshot),
                    ) {
                        let age_us = (at - from).div_euclid(1_000);
                        if crate::steady_math::ratio(age_us, 1_000_000) > max {
                            reasons.push(STALE);
                        }
                    }
                    snapshot
                        .get("credentialSubject")
                        .and_then(|s| s.get("score"))
                        .cloned()
                }
            }
            _ => {
                reasons.push(NOT_A_SNAPSHOT);
                None
            }
        },
        (None, Some(score)) => Some(score.clone()),
        _ => return refuse("give one of snapshot and computedScore"),
    };

    let composite = finite(score.as_ref().and_then(|s| s.get("composite")));
    if policy.is_none() {
        reasons.push(POLICY_INVALID);
    }
    let mut below = Vec::new();
    match composite {
        None => reasons.push(NO_COMPOSITE),
        Some(composite) => {
            if let Some(policy) = &policy {
                if composite < policy.min_composite {
                    reasons.push(BELOW_COMPOSITE);
                }
                let dimensions = score
                    .as_ref()
                    .and_then(|s| s.get("dimensions"))
                    .and_then(Value::as_object);
                for (name, required) in &policy.min_dimensions {
                    let got = match dimensions.and_then(|d| d.get(name)) {
                        None => Some(0.0),
                        some => finite(some),
                    };
                    if got.is_none_or(|got| got < *required) {
                        below.push(json!({"dimension": name, "got": got, "required": required}));
                    }
                }
                if !below.is_empty() {
                    reasons.push(BELOW_DIMENSION);
                }
            }
        }
    }
    Ok(crate::limit_record::answer(
        &reasons,
        Some(json!({"composite": composite.unwrap_or(0.0), "below": below})),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_issuer_object_counts_by_its_id_in_a_claim() {
        let receipt = json!({
            "type": ["VerifiableCredential", "StateReceipt"],
            "issuer": "did:web:rp.example",
            "credentialSubject": {"id": "did:web:agent.example", "interactionId": "1",
                                  "action": "pay"},
        });
        let mut as_object = receipt.clone();
        as_object["issuer"] = json!({"id": "did:web:rp.example", "name": "RP"});
        let mut other = receipt.clone();
        other["issuer"] = json!({"id": "did:web:other.example"});
        assert_eq!(claim(&as_object), claim(&receipt));
        assert_ne!(claim(&other), claim(&receipt));
    }
}
