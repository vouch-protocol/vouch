//! An agent's score, from signed receipts.
//!
//! [`ReputationLedger`] collects receipts that others signed about an agent
//! and works out the same score everyone else would from them.
//! [`ReputationEngine`] keeps a simple score of your own in a
//! [`LimitStore`]: it goes up with success and
//! down with failure. A store that cannot answer is an error, never a middle
//! score.
//!
//! The rules are those of `vouch.profiles.reputation` in Python. Records are
//! JSON text or values, and keys are a Multikey, a JWK or 32 bytes in base64.
//!
//! New in 5.0.0.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::SystemTime;

use serde_json::{json, Map, Value};

use super::limits::{
    allowed, default_limit_store, must_allow, named, reasons_of, refused, rule, run, taken,
    time_text, with_proofs, LimitStore, RecordSigner,
};
use super::second_signature::{note, SecondSignature};
use crate::error::Result;

const NO_ANSWER: &str = "the core gave no answer";

/// `params` without the members that are null.
fn given(params: Value) -> Value {
    match params {
        Value::Object(members) => {
            Value::Object(members.into_iter().filter(|(_, v)| !v.is_null()).collect())
        }
        other => other,
    }
}

fn ask(name: &str, params: Value) -> Result<Value> {
    rule(&Value::Object(named(name, &given(params))?))
}

// ---------------------------------------------------------------------------
// The kept score
// ---------------------------------------------------------------------------

/// An agent's kept score.
#[must_use]
#[derive(Debug, Clone, PartialEq)]
pub struct ReputationScore {
    pub score: f64,
    pub total_actions: u64,
    pub success_rate: f64,
    /// Seconds since 1970.
    pub last_action_at: Option<i64>,
    /// Whether it faded since the last action.
    pub decay_applied: bool,
    /// `exceptional`, `trusted`, `neutral`, `cautionary` or `untrusted`.
    pub tier: String,
}

type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Keeps one score for each agent. Every method fails, with the reason codes,
/// when the store cannot answer.
#[derive(Clone)]
pub struct ReputationEngine {
    store: Arc<dyn LimitStore>,
    config: Option<Value>,
    clock: Clock,
}

impl Default for ReputationEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ReputationEngine {
    pub fn new() -> Self {
        ReputationEngine {
            store: default_limit_store(),
            config: None,
            clock: Arc::new(SystemTime::now),
        }
    }

    /// Keep the scores in your own store.
    pub fn store(mut self, store: impl LimitStore + 'static) -> Self {
        self.store = Arc::new(store);
        self
    }

    /// `{"baseScore"?, "maxScore"?, "minScore"?, "successReward"?,
    /// "failurePenalty"?, "decayRate"?, "decayThresholdDays"?,
    /// "defaultScore"?}`.
    pub fn config(mut self, config: Value) -> Self {
        self.config = Some(config);
        self
    }

    /// Your own clock, in place of the computer's.
    pub fn clock(mut self, clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    pub fn record_success(&self, did: &str) -> Result<ReputationScore> {
        self.change("success", did, None)
    }

    pub fn record_failure(&self, did: &str) -> Result<ReputationScore> {
        self.change("failure", did, None)
    }

    pub fn slash(&self, did: &str, amount: f64) -> Result<ReputationScore> {
        self.change("slash", did, Some(amount))
    }

    pub fn boost(&self, did: &str, amount: f64) -> Result<ReputationScore> {
        self.change("boost", did, Some(amount))
    }

    pub fn get_score(&self, did: &str) -> Result<ReputationScore> {
        self.change("read", did, None)
    }

    /// Put the score back to the base score.
    pub fn reset(&self, did: &str) -> Result<ReputationScore> {
        self.change("reset", did, None)
    }

    fn change(&self, op: &str, did: &str, amount: Option<f64>) -> Result<ReputationScore> {
        let mut request = json!({
            "fn": "reputation.standing", "op": op, "did": did,
            "now": time_text(Some((self.clock)()))?,
        });
        if let Some(amount) = amount {
            request["amount"] = json!(amount);
        }
        if let Some(config) = &self.config {
            request["config"] = config.clone();
        }
        let answer = run(&*self.store, request)?;
        must_allow(&answer)?;
        let numbers = &answer["numbers"];
        let read = || {
            Some(ReputationScore {
                score: numbers["score"].as_f64()?,
                total_actions: numbers["totalActions"].as_u64()?,
                success_rate: numbers["successRate"].as_f64()?,
                last_action_at: numbers["lastActionAt"].as_i64(),
                decay_applied: numbers["decayApplied"].as_bool()?,
                tier: answer["tier"].as_str()?.to_owned(),
            })
        };
        read().ok_or_else(|| refused(NO_ANSWER))
    }
}

// ---------------------------------------------------------------------------
// Signed records
// ---------------------------------------------------------------------------

/// A record the rule `name` makes, signed by `issuer`.
fn signed(
    name: &str,
    issuer: &dyn RecordSigner,
    params: &Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    let mut request = named(name, params)?;
    request.insert("issuer".into(), json!(issuer.did()));
    request.insert("now".into(), json!(time_text(now)?));
    let unsigned = taken(rule(&Value::Object(request))?, "credential")?;
    with_proofs(issuer, unsigned, now)
}

fn receipt(
    kind: &str,
    issuer: &dyn RecordSigner,
    params: &Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    let mut params = params.clone();
    let members = params.as_object_mut();
    let members = members.ok_or_else(|| refused("the request must be an object"))?;
    members.insert("kind".into(), json!(kind));
    signed("reputation.receipt", issuer, &params, now)
}

/// A receipt for one interaction: `{"agent", "interactionId", "action",
/// "result": "success" | "failure", "slaMet"?, "credentialId"?}`.
pub fn build_state_receipt(
    issuer: &dyn RecordSigner,
    params: &Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    receipt("state", issuer, params, now)
}

/// A receipt for a penalty: `{"agent", "interactionId", "penaltyKind",
/// "severity"?, "dimension"?, "credentialId"?}`.
pub fn build_penalty_receipt(
    issuer: &dyn RecordSigner,
    params: &Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    receipt("penalty", issuer, params, now)
}

/// A dispute of a receipt.
pub fn build_dispute(
    challenger: &dyn RecordSigner,
    receipt: &Value,
    reason: &str,
    now: Option<SystemTime>,
) -> Result<Value> {
    let params = json!({"receipt": receipt.to_string(), "reason": reason});
    signed("reputation.dispute", challenger, &given(params), now)
}

/// An arbiter's answer to a dispute.
pub fn build_dispute_resolution(
    arbiter: &dyn RecordSigner,
    dispute: &Value,
    upheld: bool,
    rationale: Option<&str>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let params = json!({
        "dispute": dispute.to_string(), "upheld": upheld, "rationale": rationale,
    });
    signed("reputation.resolution", arbiter, &given(params), now)
}

/// A signed score at one moment: `{"agent", "score": {"version",
/// "composite", "dimensions"}, "evidenceRoot"?, "receiptCount"?,
/// "validSeconds"?, "credentialId"?}`.
pub fn build_reputation_credential(
    issuer: &dyn RecordSigner,
    params: &Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    signed("reputation.snapshot", issuer, params, now)
}

/// A proof of a score that says whether each predicate holds, and never the
/// score: `{"agent", "score": {"composite", "dimensions"}, "predicates":
/// [{"path", "op", "value"}], "audience"?, "evidenceRoot"?, "validSeconds"?,
/// "credentialId"?}`.
pub fn build_reputation_proof(
    issuer: &dyn RecordSigner,
    params: &Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    signed("reputation.proof", issuer, params, now)
}

/// Where an agent publishes its receipts, to put in a token before signing.
pub fn reputation_pointer(
    registry: &str,
    record: Option<&str>,
    subject: Option<&str>,
    evidence_root: Option<&str>,
) -> Result<Value> {
    let params = json!({
        "registry": registry, "record": record, "subject": subject,
        "evidenceRoot": evidence_root,
    });
    taken(ask("reputation.pointer", params)?, "pointer")
}

/// The content digest of a receipt: its canonical form without the proof.
pub fn receipt_digest(receipt: &Value) -> Result<String> {
    crate::reputation::content_digest(receipt)
}

/// What checking a record found.
#[must_use]
#[derive(Debug, Clone, PartialEq)]
pub struct RecordCheck {
    pub allowed: bool,
    pub reasons: Vec<String>,
    /// The record's `credentialSubject`, only when it is allowed.
    pub subject: Option<Value>,
    /// What a proof asserts.
    pub assertions: Option<Value>,
}

fn verify(
    kind: &str,
    record: &Value,
    public_key: &str,
    second: SecondSignature,
    more: Value,
) -> Result<RecordCheck> {
    let mut params = json!({
        "type": kind, "record": record.to_string(), "publicKey": public_key,
    });
    second.put_in(&mut params);
    if let (Some(params), Some(more)) = (params.as_object_mut(), more.as_object()) {
        params.extend(more.clone());
    }
    let answer = ask("reputation.verify", params)?;
    let held = |name: &str| Some(answer[name].clone()).filter(|v| !v.is_null());
    let (allowed, reasons) = (allowed(&answer), reasons_of(&answer)?);
    let why = reasons.join(", ");
    note(record, (!allowed).then_some(&why));
    Ok(RecordCheck {
        allowed,
        reasons,
        subject: held("subject"),
        assertions: held("assertions"),
    })
}

pub fn verify_state_receipt(receipt: &Value, public_key: &str) -> Result<RecordCheck> {
    verify_state_receipt_with(receipt, public_key, SecondSignature::default())
}

/// [`verify_state_receipt`] with what is asked of the second signature.
pub fn verify_state_receipt_with(
    receipt: &Value,
    public_key: &str,
    second: SecondSignature,
) -> Result<RecordCheck> {
    verify("state", receipt, public_key, second, Value::Null)
}

pub fn verify_penalty_receipt(receipt: &Value, public_key: &str) -> Result<RecordCheck> {
    verify_penalty_receipt_with(receipt, public_key, SecondSignature::default())
}

/// [`verify_penalty_receipt`] with what is asked of the second signature.
pub fn verify_penalty_receipt_with(
    receipt: &Value,
    public_key: &str,
    second: SecondSignature,
) -> Result<RecordCheck> {
    verify("penalty", receipt, public_key, second, Value::Null)
}

pub fn verify_dispute(dispute: &Value, public_key: &str) -> Result<RecordCheck> {
    verify_dispute_with(dispute, public_key, SecondSignature::default())
}

/// [`verify_dispute`] with what is asked of the second signature.
pub fn verify_dispute_with(
    dispute: &Value,
    public_key: &str,
    second: SecondSignature,
) -> Result<RecordCheck> {
    verify("dispute", dispute, public_key, second, Value::Null)
}

pub fn verify_dispute_resolution(resolution: &Value, public_key: &str) -> Result<RecordCheck> {
    verify_dispute_resolution_with(resolution, public_key, SecondSignature::default())
}

/// [`verify_dispute_resolution`] with what is asked of the second signature.
pub fn verify_dispute_resolution_with(
    resolution: &Value,
    public_key: &str,
    second: SecondSignature,
) -> Result<RecordCheck> {
    verify("resolution", resolution, public_key, second, Value::Null)
}

/// Check a signed score and its dates. `subject`, when given, must be the
/// agent it is about.
pub fn verify_reputation_credential(
    credential: &Value,
    public_key: &str,
    subject: Option<&str>,
    at: Option<SystemTime>,
) -> Result<RecordCheck> {
    let second = SecondSignature::default();
    verify_reputation_credential_with(credential, public_key, subject, at, second)
}

/// [`verify_reputation_credential`] with what is asked of the second
/// signature.
pub fn verify_reputation_credential_with(
    credential: &Value,
    public_key: &str,
    subject: Option<&str>,
    at: Option<SystemTime>,
    second: SecondSignature,
) -> Result<RecordCheck> {
    let more = json!({"subject": subject, "at": time_text(at)?});
    verify("snapshot", credential, public_key, second, more)
}

/// Check a proof of a score. `require` is a list of predicates it must show.
pub fn verify_reputation_proof(
    proof: &Value,
    public_key: &str,
    subject: Option<&str>,
    require: Option<&Value>,
    audience: Option<&str>,
    at: Option<SystemTime>,
) -> Result<RecordCheck> {
    let second = SecondSignature::default();
    verify_reputation_proof_with(proof, public_key, subject, require, audience, at, second)
}

/// [`verify_reputation_proof`] with what is asked of the second signature.
pub fn verify_reputation_proof_with(
    proof: &Value,
    public_key: &str,
    subject: Option<&str>,
    require: Option<&Value>,
    audience: Option<&str>,
    at: Option<SystemTime>,
    second: SecondSignature,
) -> Result<RecordCheck> {
    let more = json!({
        "subject": subject, "require": require, "audience": audience, "at": time_text(at)?,
    });
    verify("proof", proof, public_key, second, more)
}

// ---------------------------------------------------------------------------
// Deciding
// ---------------------------------------------------------------------------

/// How good a score must be.
#[derive(Debug, Clone, PartialEq)]
pub enum ReputationPolicy {
    Thresholds {
        min_composite: f64,
        min_dimensions: BTreeMap<String, f64>,
        max_age_seconds: Option<u64>,
    },
    /// The default for `high`, `medium` or `low` stakes.
    Stakes(String),
}

/// The default policy for `high`, `medium` or `low` stakes. Another word is
/// refused when the policy is used.
pub fn policy_for_stakes(level: &str) -> ReputationPolicy {
    ReputationPolicy::Stakes(level.to_owned())
}

/// The score to judge.
#[derive(Debug, Clone, Copy)]
pub enum ReputationValue<'a> {
    /// A signed score, and its issuer's key.
    Snapshot {
        credential: &'a Value,
        public_key: &'a str,
    },
    /// `{"composite", "dimensions"}` that you worked out yourself. Nothing
    /// signs it, so never fill it from what someone else sent.
    Computed(&'a Value),
}

/// Whether a score is good enough.
#[must_use]
#[derive(Debug, Clone, PartialEq)]
pub struct ReputationDecision {
    pub allowed: bool,
    pub reasons: Vec<String>,
    pub composite: Option<f64>,
    /// The dimensions that fell short: `{"dimension", "got", "required"}`.
    pub below: Vec<Value>,
}

pub fn evaluate_reputation(
    value: ReputationValue,
    policy: &ReputationPolicy,
    subject: &str,
    at: Option<SystemTime>,
) -> Result<ReputationDecision> {
    evaluate_reputation_with(value, policy, subject, at, SecondSignature::default())
}

/// [`evaluate_reputation`] with what is asked of a snapshot's second
/// signature.
pub fn evaluate_reputation_with(
    value: ReputationValue,
    policy: &ReputationPolicy,
    subject: &str,
    at: Option<SystemTime>,
    second: SecondSignature,
) -> Result<ReputationDecision> {
    let mut params = json!({"subject": subject, "at": time_text(at)?});
    match policy {
        ReputationPolicy::Stakes(level) => params["stakes"] = json!(level),
        ReputationPolicy::Thresholds {
            min_composite,
            min_dimensions,
            max_age_seconds,
        } => {
            params["policy"] = given(json!({
                "minComposite": min_composite, "minDimensions": min_dimensions,
                "maxAgeSeconds": max_age_seconds,
            }));
            // A number that JSON cannot hold must not read as no threshold.
            if !min_composite.is_finite() || min_dimensions.values().any(|m| !m.is_finite()) {
                return Err(refused("policy thresholds must be finite numbers"));
            }
        }
    }
    match value {
        ReputationValue::Snapshot {
            credential,
            public_key,
        } => {
            params["snapshot"] = json!(credential.to_string());
            params["publicKey"] = json!(public_key);
            second.put_in(&mut params);
        }
        ReputationValue::Computed(score) => params["computedScore"] = score.clone(),
    }
    let request = Value::Object(named("reputation.evaluate", &params)?);
    let answer = rule(&request)?;
    let (allowed, reasons) = (allowed(&answer), reasons_of(&answer)?);
    if let ReputationValue::Snapshot { credential, .. } = value {
        let why = reasons.join(", ");
        let why = (!allowed).then_some(why.as_str());
        note(credential, why);
    }
    Ok(ReputationDecision {
        allowed,
        reasons,
        composite: answer["numbers"]["composite"].as_f64(),
        below: answer["numbers"]["below"]
            .as_array()
            .cloned()
            .unwrap_or_default(),
    })
}

// ---------------------------------------------------------------------------
// The ledger
// ---------------------------------------------------------------------------

type KeyOf = Box<dyn Fn(&str) -> Option<String> + Send + Sync>;

struct Held {
    text: String,
    issuer: String,
    digest: String,
    whole_digest: String,
}

/// Verified receipts in memory, each counted once.
pub struct ReputationLedger {
    key_of: KeyOf,
    require_post_quantum: Option<bool>,
    receipts: BTreeMap<String, Vec<Held>>,
    seen: BTreeSet<String>,
    excluded_ids: BTreeSet<String>,
    excluded_digests: BTreeSet<String>,
    excluded_claims: BTreeSet<String>,
}

impl ReputationLedger {
    /// `key_of` gives an issuer's key, or `None` when you do not know it. For
    /// an issuer that signs with two keys, give both as JSON text:
    /// `{"ed25519": key, "mldsa": "u" Multikey}`.
    pub fn new(key_of: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Self {
        ReputationLedger {
            key_of: Box::new(key_of),
            require_post_quantum: None,
            receipts: BTreeMap::new(),
            seen: BTreeSet::new(),
            excluded_ids: BTreeSet::new(),
            excluded_digests: BTreeSet::new(),
            excluded_claims: BTreeSet::new(),
        }
    }

    /// What to ask of each receipt's second signature, as
    /// [`SecondSignature::require_post_quantum`] has it.
    pub fn require_post_quantum(mut self, both: Option<bool>) -> Self {
        self.require_post_quantum = both;
        self
    }

    /// Verify and admit a receipt. `false` when the ledger already holds it.
    /// An error holds why it cannot be admitted.
    pub fn append(&mut self, receipt: &str) -> Result<bool> {
        let read = crate::authority_state::parse_json_no_duplicates(receipt).ok();
        let issuer = read
            .as_ref()
            .and_then(|r| crate::reputation_records::named(r.get("issuer")).map(str::to_owned));
        let key = issuer.and_then(|did| super::guarded(|| (self.key_of)(&did)).flatten());
        let request = json!({
            "fn": "reputation.admit", "receipt": receipt, "publicKey": key,
            "requirePostQuantum": self.require_post_quantum,
        });
        let admitted = rule(&request)?;
        if let Some(read) = &read {
            let why = reasons_of(&admitted)?.join(", ");
            let why = (!allowed(&admitted)).then_some(why.as_str());
            note(read, why);
        }
        must_allow(&admitted)?;
        let text = |name: &str| admitted[name].as_str().map(str::to_owned);
        let (Some(agent), Some(issuer), Some(digest), Some(whole_digest)) = (
            text("agent"),
            text("issuer"),
            text("digest"),
            text("wholeDigest"),
        ) else {
            return Err(refused(NO_ANSWER));
        };
        // A digest and an issuer's id never look alike: one is a list.
        let by_id = Some(admitted["idKey"].clone()).filter(|k| !k.is_null());
        let by_id = by_id.map(|k| json!([k]).to_string());
        if self.seen.contains(&digest) || by_id.as_ref().is_some_and(|k| self.seen.contains(k)) {
            return Ok(false);
        }
        self.seen.insert(digest.clone());
        self.seen.extend(by_id);
        self.receipts.entry(agent).or_default().push(Held {
            text: receipt.to_owned(),
            issuer,
            digest,
            whole_digest,
        });
        Ok(true)
    }

    /// The score from the receipts that count: `{"score", "receiptCount",
    /// "evidenceRoot", "leftOut"}`.
    pub fn score(&self, agent: &str, at: Option<SystemTime>) -> Result<Value> {
        let held = self.receipts.get(agent).map_or(&[][..], Vec::as_slice);
        let mut keys = Map::new();
        for receipt in held {
            if let Some(key) = super::guarded(|| (self.key_of)(&receipt.issuer)).flatten() {
                keys.insert(receipt.issuer.clone(), json!(key));
            }
        }
        let texts: Vec<&str> = held.iter().map(|r| r.text.as_str()).collect();
        rule(&json!({
            "fn": "reputation.score",
            "agent": agent,
            "receipts": texts,
            "publicKeys": keys,
            "requirePostQuantum": self.require_post_quantum,
            "at": time_text(at)?,
            "excludedIds": self.excluded_ids,
            "excludedDigests": self.excluded_digests,
            "excludedClaims": self.excluded_claims,
        }))
    }

    /// How many receipts count for the agent.
    pub fn count(&self, agent: &str) -> Result<usize> {
        let left_out = self.score(agent, None)?["leftOut"]
            .as_array()
            .map(Vec::len)
            .ok_or_else(|| refused(NO_ANSWER))?;
        let held = self.receipts.get(agent).map_or(0, Vec::len);
        Ok(held.saturating_sub(left_out))
    }

    /// The Merkle root over the receipts that count, or `None` when there are
    /// none.
    pub fn root(&self, agent: &str) -> Result<Option<String>> {
        let score = self.score(agent, None)?;
        Ok(score["evidenceRoot"].as_str().map(str::to_owned))
    }

    /// Leave out the receipt with this id.
    pub fn exclude(&mut self, receipt_id: &str) {
        self.excluded_ids.insert(receipt_id.to_owned());
    }

    /// Leave out the receipt with this content digest ([`receipt_digest`]).
    pub fn exclude_digest(&mut self, digest: &str) {
        self.excluded_digests.insert(digest.to_owned());
    }

    /// Check an arbiter's resolution and, when it upholds the dispute, leave
    /// the receipt out. `true` when one the ledger holds now was left out.
    pub fn apply_resolution(
        &mut self,
        resolution: &Value,
        arbiter_public_key: &str,
    ) -> Result<bool> {
        self.apply_resolution_with(resolution, arbiter_public_key, SecondSignature::default())
    }

    /// [`Self::apply_resolution`] with what is asked of the resolution's
    /// second signature.
    pub fn apply_resolution_with(
        &mut self,
        resolution: &Value,
        arbiter_public_key: &str,
        second: SecondSignature,
    ) -> Result<bool> {
        let check = verify_dispute_resolution_with(resolution, arbiter_public_key, second)?;
        let Some(subject) = check.subject.filter(|_| check.allowed) else {
            return Err(refused(check.reasons.join(", ")));
        };
        if subject["upheld"] != Value::Bool(true) {
            return Ok(false);
        }
        let id = subject["receipt"]["id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| refused("the resolution names no receipt"))?;
        // What the receipt says: a copy signed again is left out too, also
        // when this ledger never held the disputed receipt.
        if let Some(claim) = subject["receipt"]["claim"]
            .as_str()
            .filter(|c| !c.is_empty())
        {
            self.excluded_claims.insert(claim.to_owned());
        }
        match subject["receipt"]["digest"].as_str() {
            Some(digest) if !digest.is_empty() => {
                self.exclude_digest(digest);
                Ok(self
                    .receipts
                    .values()
                    .flatten()
                    .any(|r| r.digest == digest || r.whole_digest == digest))
            }
            _ => {
                self.exclude(id);
                Ok(true)
            }
        }
    }

    /// A signed score of the agent as the ledger has it now.
    pub fn snapshot(
        &self,
        issuer: &dyn RecordSigner,
        agent: &str,
        at: Option<SystemTime>,
        valid_seconds: Option<i64>,
    ) -> Result<Value> {
        let score = self.score(agent, at)?;
        let params = json!({
            "agent": agent,
            "score": score["score"],
            "evidenceRoot": score["evidenceRoot"],
            "receiptCount": self.count(agent)?,
            "validSeconds": valid_seconds,
        });
        build_reputation_credential(issuer, &given(params), at)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::sdk::limits::{FileLimitStore, MemoryLimitStore};
    use crate::sdk::{AgentIdentity, BoxError};

    fn holds(want: &Value, got: &Value) -> bool {
        match (want, got) {
            (Value::Number(a), Value::Number(b)) => {
                (a.as_f64().unwrap() - b.as_f64().unwrap()).abs() <= 1e-12
            }
            (Value::Object(a), Value::Object(b)) => a
                .iter()
                .all(|(name, v)| b.get(name).is_some_and(|got| holds(v, got))),
            (Value::Array(a), Value::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(a, b)| holds(a, b))
            }
            _ => want == got,
        }
    }

    #[test]
    fn the_shared_reputation_vectors_hold() {
        let vector: Value = serde_json::from_str(include_str!(
            "../../../../test-vectors/reputation/vector.json"
        ))
        .unwrap();
        let mut stores: HashMap<String, MemoryLimitStore> = HashMap::new();
        for case in vector["cases"].as_array().unwrap() {
            let mut request = case["request"].clone();
            // The records of the vector carry the Ed25519 signature alone.
            let checks = ["admit", "evaluate", "score", "verify"];
            let name = request["fn"].as_str().unwrap_or_default();
            if checks.iter().any(|n| name == format!("reputation.{n}")) {
                request["requirePostQuantum"] = json!(false);
            }
            let got = match case["store"].as_str() {
                Some(name) => run(stores.entry(name.into()).or_default(), request),
                None => rule(&request),
            };
            let got = got.unwrap_or_else(|e| json!({"error": e.to_string()}));
            assert!(holds(&case["expect"], &got), "{}: {got}", case["name"]);
        }
    }

    fn key(agent: &AgentIdentity) -> String {
        crate::multikey::encode_ed25519_public(&agent.public_key()).unwrap()
    }

    fn mldsa(agent: &AgentIdentity) -> String {
        agent.public_key_mldsa_multikey().unwrap()
    }

    /// Both keys, as a ledger's lookup gives them.
    fn both(agent: &AgentIdentity) -> String {
        json!({"ed25519": key(agent), "mldsa": mldsa(agent)}).to_string()
    }

    #[test]
    fn a_kept_score_survives_a_restart_and_a_dead_store_is_no_score() {
        struct Down;
        impl LimitStore for Down {
            fn read(&self, _: &str) -> std::result::Result<Option<String>, BoxError> {
                Err("down".into())
            }
            fn swap(
                &self,
                _: &str,
                _: Option<&str>,
                _: &str,
                _: Option<f64>,
            ) -> std::result::Result<bool, BoxError> {
                Err("down".into())
            }
        }
        let path = crate::sdk::limits::test_limit_file("score");
        let open = || ReputationEngine::new().store(FileLimitStore::new(&path));
        assert_eq!(
            open().record_failure("did:web:a.example").unwrap().score,
            48.0
        );
        assert_eq!(open().get_score("did:web:a.example").unwrap().score, 48.0);
        assert!(open().slash("did:web:a.example", f64::NAN).is_err());
        let down = ReputationEngine::new().store(Down);
        assert!(down.get_score("did:web:a.example").is_err());
        assert!(down.record_success("did:web:a.example").is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_ledger_counts_once_and_an_upheld_dispute_leaves_a_receipt_out() {
        let bank = AgentIdentity::create().unwrap();
        let arbiter = AgentIdentity::create().unwrap();
        let (bank_did, bank_key) = (bank.did().to_string(), both(&bank));
        let (bank_pq, arbiter_pq) = (mldsa(&bank), mldsa(&arbiter));
        let by_bank = SecondSignature::with_key(&bank_pq);
        let by_arbiter = SecondSignature::with_key(&arbiter_pq);
        let mut ledger =
            ReputationLedger::new(move |did| (did == bank_did).then(|| bank_key.clone()));
        let agent = "did:web:agent.example";
        let receipt = build_state_receipt(
            &bank,
            &json!({"agent": agent, "interactionId": "i-1", "action": "pay",
                    "result": "failure"}),
            None,
        )
        .unwrap();
        let holds = |key: &str, second| {
            verify_state_receipt_with(&receipt, key, second)
                .unwrap()
                .allowed
        };
        assert!(holds(&key(&bank), by_bank));
        assert!(!holds(&key(&arbiter), by_arbiter));
        assert!(!holds(&key(&bank), by_arbiter));
        assert!(!verify_state_receipt(&receipt, &key(&bank)).unwrap().allowed);
        assert!(ledger.append(&receipt.to_string()).unwrap());
        assert!(!ledger.append(&receipt.to_string()).unwrap());
        let mut changed = receipt.clone();
        changed["credentialSubject"]["result"] = json!("success");
        assert!(ledger.append(&changed.to_string()).is_err());
        assert_eq!(ledger.count(agent).unwrap(), 1);
        assert!(ledger.root(agent).unwrap().is_some());

        let snapshot = ledger.snapshot(&arbiter, agent, None, Some(60)).unwrap();
        let checked = verify_reputation_credential_with(
            &snapshot,
            &key(&arbiter),
            Some(agent),
            None,
            by_arbiter,
        )
        .unwrap();
        assert!(checked.allowed, "{checked:?}");
        let judged = evaluate_reputation_with(
            ReputationValue::Snapshot {
                credential: &snapshot,
                public_key: &key(&arbiter),
            },
            &policy_for_stakes("high"),
            agent,
            None,
            by_arbiter,
        )
        .unwrap();
        assert!(!judged.allowed);

        let dispute = build_dispute(&arbiter, &receipt, "not so", None).unwrap();
        let ruled = build_dispute_resolution(&arbiter, &dispute, true, None, None).unwrap();
        let mut apply = |key: &str, second| ledger.apply_resolution_with(&ruled, key, second);
        assert!(apply(&key(&bank), by_bank).is_err());
        assert!(apply(&key(&arbiter), by_arbiter).unwrap());
        assert_eq!(ledger.count(agent).unwrap(), 0);
        assert_eq!(ledger.root(agent).unwrap(), None);
    }

    #[test]
    fn a_disputed_receipt_signed_again_is_left_out_where_the_original_never_arrived() {
        let bank = AgentIdentity::create().unwrap();
        let shop = AgentIdentity::create().unwrap();
        let arbiter = AgentIdentity::create().unwrap();
        let keys: HashMap<String, String> = [&bank, &shop]
            .into_iter()
            .map(|p| (p.did().to_string(), both(p)))
            .collect();
        let mut ledger = ReputationLedger::new(move |did| keys.get(did).cloned());
        let agent = "did:web:agent.example";
        let receipt = |by: &AgentIdentity, interaction: &str| {
            build_state_receipt(
                by,
                &json!({"agent": agent, "interactionId": interaction, "action": "pay",
                        "result": "failure"}),
                None,
            )
            .unwrap()
        };
        let original = receipt(&bank, "i-1");
        let dispute = build_dispute(&arbiter, &original, "not so", None).unwrap();
        let ruled = build_dispute_resolution(&arbiter, &dispute, true, None, None).unwrap();
        let again = receipt(&bank, "i-1");
        assert_ne!(again["id"], original["id"]);
        for one in [again, receipt(&bank, "i-2"), receipt(&shop, "i-1")] {
            assert!(ledger.append(&one.to_string()).unwrap());
        }
        let arbiter_pq = mldsa(&arbiter);
        let second = SecondSignature::with_key(&arbiter_pq);
        assert!(!ledger
            .apply_resolution_with(&ruled, &key(&arbiter), second)
            .unwrap());
        // Another receipt from the same issuer, and the other issuer's about
        // the same interaction, still count.
        assert_eq!(ledger.count(agent).unwrap(), 2);
        assert_eq!(
            ledger.score(agent, None).unwrap()["leftOut"],
            json!([{"index": 0, "reason": "reputation_receipt_excluded"}])
        );
    }

    #[test]
    fn a_threshold_that_is_no_number_is_refused() {
        let policy = ReputationPolicy::Thresholds {
            min_composite: f64::NAN,
            min_dimensions: BTreeMap::new(),
            max_age_seconds: None,
        };
        let score = json!({"composite": 1.0, "dimensions": {}});
        let value = ReputationValue::Computed(&score);
        assert!(evaluate_reputation(value, &policy, "did:web:a.example", None).is_err());
    }
}
