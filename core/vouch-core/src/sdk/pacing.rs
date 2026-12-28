//! The pacing records and their checks.
//!
//! A pace epoch says how fast permission fades. A quorum of holders signs it,
//! and every verifier applies it. The same fading decides whether a set of
//! model weights may be loaded, and how far. [`PaceKeeper`] keeps the pace in
//! force in a [`LimitStore`], so an older or slower
//! pace never comes back after a restart.
//!
//! The operator's device census and the sealed amounts are here too.
//!
//! The rules are those of `vouch.profiles.pacing.pace`, `load_auth`, `census`
//! and `_pedersen` in Python. Records are JSON values. An error is a
//! refusal.
//!
//! New in the next release.

use std::sync::Arc;
use std::time::SystemTime;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value};

use super::limits::{
    allowed, default_limit_store, named, reasons_of, refused, rule, run, taken, time_text,
    with_proof, LimitStore, RecordSigner,
};
use crate::error::Result;

const NO_ANSWER: &str = "the core gave no answer";

/// The rule `pacing.<name>` on the members of `params`, and its `member`.
fn ask(name: &str, params: Value, member: &str) -> Result<Value> {
    let request = Value::Object(named(&format!("pacing.{name}"), &params)?);
    taken(rule(&request)?, member)
}

/// `params` without the members that are null.
fn given(params: Value) -> Value {
    match params {
        Value::Object(members) => {
            Value::Object(members.into_iter().filter(|(_, v)| !v.is_null()).collect())
        }
        other => other,
    }
}

fn text(value: Value) -> Result<String> {
    match value {
        Value::String(text) => Ok(text),
        _ => Err(refused(NO_ANSWER)),
    }
}

fn yes(value: Value) -> Result<bool> {
    value.as_bool().ok_or_else(|| refused(NO_ANSWER))
}

fn number(value: Value) -> Result<f64> {
    value.as_f64().ok_or_else(|| refused(NO_ANSWER))
}

fn texts(value: &Value) -> Result<Vec<String>> {
    value
        .as_array()
        .and_then(|all| all.iter().map(|t| t.as_str().map(str::to_owned)).collect())
        .ok_or_else(|| refused(NO_ANSWER))
}

// ---------------------------------------------------------------------------
// Pace epochs
// ---------------------------------------------------------------------------

/// An unsigned pace epoch record: `{"epoch", "paceLambda", "effectiveFrom",
/// "scope"?, "classOverrides"?, "statement"?}`.
pub fn pace_epoch(params: &Value) -> Result<Value> {
    ask("pace.paceEpoch", params.clone(), "record")
}

/// What endorsements of a record bind to.
pub fn epoch_digest(record: &Value) -> Result<String> {
    text(ask(
        "pace.epochDigest",
        json!({"record": record}),
        "digest",
    )?)
}

/// One holder's signed endorsement of a pace epoch.
pub fn endorse_epoch(
    holder: &dyn RecordSigner,
    record: &Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    endorsed("pace.endorseEpoch", holder, record, now)
}

fn endorsed(
    name: &str,
    holder: &dyn RecordSigner,
    record: &Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    let params = json!({
        "holder": holder.did(), "record": record, "validFrom": time_text(now)?,
    });
    with_proof(holder, ask(name, params, "credential")?, now)
}

/// The holders of the pace control, and how many of them must agree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumPolicy {
    holders: Vec<String>,
    minimum: u64,
}

impl QuorumPolicy {
    /// An error for a quorum that could not protect anything.
    pub fn new(holders: &[&str], minimum: u64) -> Result<Self> {
        let request = json!({
            "fn": "pacing.pace.quorumPolicy", "holders": holders, "minimum": minimum,
        });
        let checked = rule(&request)?;
        Ok(QuorumPolicy {
            holders: texts(&checked["holders"])?,
            minimum: checked["minimum"]
                .as_u64()
                .ok_or_else(|| refused(NO_ANSWER))?,
        })
    }

    pub fn holders(&self) -> &[String] {
        &self.holders
    }

    pub fn minimum(&self) -> u64 {
        self.minimum
    }

    fn json(&self) -> Value {
        json!({"holders": self.holders, "minimum": self.minimum})
    }
}

/// Why a record is not in force. Empty: a quorum of distinct named holders
/// signed this exact record. `holder_public_keys` maps each holder's DID to
/// its key.
pub fn verify_epoch(
    record: &Value,
    endorsements: &[Value],
    policy: &QuorumPolicy,
    holder_public_keys: &Value,
) -> Result<Vec<String>> {
    let params = json!({
        "record": record, "endorsements": endorsements, "policy": policy.json(),
        "holderPublicKeys": holder_public_keys,
    });
    texts(&ask("pace.verifyEpoch", params, "reasons")?)
}

/// The epoch in force at `at` among records you already verified.
pub fn select_epoch(
    records: &[Value],
    at: Option<SystemTime>,
    floor_epoch: Option<i64>,
    last_accepted: Option<&Value>,
) -> Result<Option<Value>> {
    let params = given(json!({
        "records": records, "at": time_text(at)?, "floorEpoch": floor_epoch,
        "lastAccepted": last_accepted,
    }));
    let record = ask("pace.selectEpoch", params, "record")?;
    Ok(Some(record).filter(|r| !r.is_null()))
}

/// The fading rate to apply now: `{"record" (or null), "consequenceClass"?,
/// "defaultLambda"?, "lastObserved"?, "maxAgeSeconds"?, "staleLambda"?,
/// "at"?}`. Silence makes it faster, never slower.
pub fn effective_lambda(params: &Value) -> Result<f64> {
    number(ask("pace.effectiveLambda", params.clone(), "lambda")?)
}

/// What is left at `at` of standing granted at `anchored_at`.
pub fn effective_standing(
    anchored_at: SystemTime,
    initial_standing: f64,
    pace_lambda: f64,
    at: Option<SystemTime>,
) -> Result<f64> {
    let params = json!({
        "anchoredAt": time_text(Some(anchored_at))?, "initialStanding": initial_standing,
        "paceLambda": pace_lambda, "at": time_text(at)?,
    });
    number(ask("pace.effectiveStanding", params, "standing")?)
}

/// The classes of action this standing still permits. `thresholds` maps a
/// class to the standing it needs.
pub fn permitted_classes(standing: f64, thresholds: Option<&Value>) -> Result<Vec<String>> {
    let params = given(json!({"standing": standing, "thresholds": thresholds}));
    texts(&ask("pace.permittedClasses", params, "classes")?)
}

/// Whether an action of this class may proceed at this standing.
pub fn permits(consequence_class: &str, standing: f64, thresholds: Option<&Value>) -> Result<bool> {
    let params = given(json!({
        "consequenceClass": consequence_class, "standing": standing, "thresholds": thresholds,
    }));
    yes(ask("pace.permits", params, "permits")?)
}

/// How long standing takes to halve. Infinite when it never does.
pub fn half_life_seconds(pace_lambda: f64) -> Result<f64> {
    let seconds = ask(
        "pace.halfLifeSeconds",
        json!({"paceLambda": pace_lambda}),
        "seconds",
    )?;
    match seconds {
        Value::Null => Ok(f64::INFINITY),
        other => number(other),
    }
}

// ---------------------------------------------------------------------------
// The pace in force
// ---------------------------------------------------------------------------

/// What [`PaceKeeper::accept`] found. A refusal never means "use your default
/// rate": keep the last pace you had, or the stricter of that and your rate
/// for a stale pace.
#[must_use]
#[derive(Debug, Clone, PartialEq)]
pub struct PaceAnswer {
    pub allowed: bool,
    pub reasons: Vec<String>,
    /// The pace in force, when the answer allows.
    pub pace: Option<Value>,
    /// The pace the store holds, as far as this answer knows.
    pub stored_pace: Option<Value>,
    pub changed: bool,
    /// The reasons of each candidate, in the order they were given.
    pub candidates: Vec<Vec<String>>,
}

/// Keeps the pace in force, so it survives restarts and never goes back.
///
/// On first use a keeper says where it starts, with [`Self::floor_epoch`] or
/// [`Self::new_keeper`].
#[derive(Clone)]
pub struct PaceKeeper {
    policy: QuorumPolicy,
    holder_public_keys: Value,
    store: Arc<dyn LimitStore>,
    floor_epoch: Option<i64>,
    new_keeper: bool,
}

impl PaceKeeper {
    pub fn new(policy: QuorumPolicy, holder_public_keys: Value) -> Self {
        PaceKeeper {
            policy,
            holder_public_keys,
            store: default_limit_store(),
            floor_epoch: None,
            new_keeper: false,
        }
    }

    /// Keep the pace in your own store.
    pub fn store(mut self, store: impl LimitStore + 'static) -> Self {
        self.store = Arc::new(store);
        self
    }

    /// The epoch your earlier keeper last accepted, 1 or more.
    pub fn floor_epoch(mut self, epoch: i64) -> Self {
        self.floor_epoch = Some(epoch);
        self
    }

    /// This keeper never had a pace.
    pub fn new_keeper(mut self) -> Self {
        self.new_keeper = true;
        self
    }

    /// Check each candidate, choose the pace in force, and keep it. Each
    /// candidate is the JSON text of `{"record", "endorsements"}`, as you
    /// received it.
    pub fn accept(
        &self,
        candidates: &[&str],
        at: Option<SystemTime>,
        scope: Option<&[&str]>,
    ) -> Result<PaceAnswer> {
        let mut request = json!({
            "fn": "pacing.pace.accept",
            "policy": self.policy.json(),
            "holderPublicKeys": self.holder_public_keys,
            "candidates": candidates,
            "at": time_text(at)?,
        });
        if let Some(scope) = scope {
            request["scope"] = json!(scope);
        }
        if let Some(floor) = self.floor_epoch {
            request["floorEpoch"] = json!(floor);
        }
        if self.new_keeper {
            request["newKeeper"] = json!(true);
        }
        let answer = run(&*self.store, request)?;
        let held = |name: &str| Some(answer[name].clone()).filter(|v| !v.is_null());
        Ok(PaceAnswer {
            allowed: allowed(&answer),
            reasons: reasons_of(&answer)?,
            pace: held("pace"),
            stored_pace: held("storedPace"),
            changed: answer["changed"] == true,
            candidates: answer["candidates"]
                .as_array()
                .ok_or_else(|| refused(NO_ANSWER))?
                .iter()
                .map(texts)
                .collect::<Result<_>>()?,
        })
    }
}

// ---------------------------------------------------------------------------
// Permission to load a model
// ---------------------------------------------------------------------------

fn tensors_json(tensors: &[(&str, &[u8])]) -> Value {
    let one =
        |(name, bytes): &(&str, &[u8])| json!({"name": name, "bytes": STANDARD.encode(bytes)});
    Value::Array(tensors.iter().map(one).collect())
}

/// The digest of a set of named tensors.
pub fn canonical_tensor_digest(tensors: &[(&str, &[u8])]) -> Result<String> {
    let params = json!({"tensors": tensors_json(tensors)});
    text(ask("loadAuth.canonicalTensorDigest", params, "digest")?)
}

/// The identifier of the weights with this tensor digest.
pub fn derive_weight_identifier(tensor_digest: &str) -> Result<String> {
    let params = json!({"tensorDigest": tensor_digest});
    text(ask(
        "loadAuth.deriveWeightIdentifier",
        params,
        "identifier",
    )?)
}

/// The identifier the parameters name themselves by.
pub fn identifier_for(tensors: &[(&str, &[u8])]) -> Result<String> {
    let params = json!({"tensors": tensors_json(tensors)});
    text(ask("loadAuth.identifierFor", params, "identifier")?)
}

/// An unsigned load authorization: `{"weightIdentifier", "envelope",
/// "decayLambda", "anchoredAt", "initialStanding"?, "conditions"?,
/// "parentIdentifier"?, "runtimeClasses"?}`.
pub fn load_authorization(params: &Value) -> Result<Value> {
    ask("loadAuth.loadAuthorization", params.clone(), "record")
}

/// What endorsements of a load authorization bind to.
pub fn authorization_digest(record: &Value) -> Result<String> {
    let params = json!({"record": record});
    text(ask("loadAuth.authorizationDigest", params, "digest")?)
}

/// One holder's signed endorsement of a load authorization.
pub fn endorse_authorization(
    holder: &dyn RecordSigner,
    record: &Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    endorsed("loadAuth.endorseAuthorization", holder, record, now)
}

/// A runtime's signed statement of its own class and configuration.
pub fn runtime_attestation(
    runtime: &dyn RecordSigner,
    runtime_class: &str,
    configuration: &Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    let params = json!({
        "runtime": runtime.did(), "runtimeClass": runtime_class,
        "configuration": configuration, "validFrom": time_text(now)?,
    });
    let unsigned = ask("loadAuth.runtimeAttestation", params, "credential")?;
    with_proof(runtime, unsigned, now)
}

/// The envelope that is left at this standing.
pub fn attenuate_envelope(
    envelope: &Value,
    standing: f64,
    thresholds: Option<&Value>,
) -> Result<Value> {
    let params = given(json!({
        "envelope": envelope, "standing": standing, "thresholds": thresholds,
    }));
    ask("loadAuth.attenuateEnvelope", params, "envelope")
}

/// Whether `derived` grants nothing that `authorized` does not.
pub fn is_attenuation(derived: &Value, authorized: &Value) -> Result<bool> {
    let params = json!({"derived": derived, "authorized": authorized});
    yes(ask("loadAuth.isAttenuation", params, "attenuation")?)
}

/// Whether these exact parameters may be loaded now, and under what envelope.
/// `params` is `{"record", "endorsements", "policy": {"holders", "minimum"},
/// "holderPublicKeys", "deploymentClass", "at", "paceLambda"?, "thresholds"?,
/// "runtimeClass"?}`. To `{"admitted", "standing", "envelope", "reasons"}`.
pub fn check_load(params: &Value, tensors: &[(&str, &[u8])]) -> Result<Value> {
    let mut request: Map<String, Value> = named("pacing.loadAuth.checkLoad", params)?;
    request.insert("tensors".into(), tensors_json(tensors));
    rule(&Value::Object(request))
}

// ---------------------------------------------------------------------------
// The device census
// ---------------------------------------------------------------------------

/// An operator's enrolled devices for one period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Census {
    pub operator: String,
    pub root: String,
    pub cardinality: u64,
    pub device_dids: Vec<String>,
    pub commitment_digest: String,
}

impl Census {
    /// What is published: the operator, the root and the number of devices.
    pub fn commitment(&self) -> Value {
        json!({"operator": self.operator, "root": self.root, "cardinality": self.cardinality})
    }

    /// True when the device is in this census.
    pub fn contains(&self, device_did: &str) -> bool {
        self.device_dids.iter().any(|did| did == device_did)
    }

    fn json(&self) -> Value {
        json!({
            "operator": self.operator, "root": self.root, "cardinality": self.cardinality,
            "deviceDids": self.device_dids, "commitmentDigest": self.commitment_digest,
        })
    }

    fn read(value: &Value) -> Result<Census> {
        let one = |name: &str| text(value[name].clone());
        Ok(Census {
            operator: one("operator")?,
            root: one("root")?,
            cardinality: value["cardinality"]
                .as_u64()
                .ok_or_else(|| refused(NO_ANSWER))?,
            device_dids: texts(&value["deviceDids"])?,
            commitment_digest: one("commitmentDigest")?,
        })
    }
}

/// A census, or why there is none. With any reason there is no census.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CensusAnswer {
    pub census: Option<Census>,
    pub reasons: Vec<String>,
}

fn census_answer(name: &str, params: Value) -> Result<CensusAnswer> {
    let answer = rule(&Value::Object(named(&format!("pacing.{name}"), &params)?))?;
    let census = match &answer["census"] {
        Value::Null => None,
        census => Some(Census::read(census)?),
    };
    let reasons = texts(&answer["reasons"])?;
    if census.is_some() != reasons.is_empty() {
        return Err(refused(NO_ANSWER));
    }
    Ok(CensusAnswer { census, reasons })
}

/// The operator's signed record that a device joins its census. The hardware
/// attestation is carried as it is given. `device_class` is `"accelerator"`
/// when left out.
pub fn enroll_census_device(
    operator: &dyn RecordSigner,
    device_did: &str,
    device_id: &str,
    hardware_attestation: &Value,
    device_class: Option<&str>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let params = given(json!({
        "operator": operator.did(), "deviceDid": device_did, "deviceId": device_id,
        "hardwareAttestation": hardware_attestation, "deviceClass": device_class,
        "validFrom": time_text(now)?,
    }));
    with_proof(
        operator,
        ask("census.enrollDevice", params, "credential")?,
        now,
    )
}

/// The operator's signed record of why a device does no work in a period.
pub fn decommission_census_device(
    operator: &dyn RecordSigner,
    device_did: &str,
    period: &str,
    reason: &str,
    census_commitment: Option<&str>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let params = given(json!({
        "operator": operator.did(), "deviceDid": device_did, "period": period,
        "reason": reason, "censusCommitment": census_commitment,
        "validFrom": time_text(now)?,
    }));
    with_proof(
        operator,
        ask("census.decommissionDevice", params, "credential")?,
        now,
    )
}

/// The census over enrollments signed by the operator. `public_keys` maps the
/// operator's DID to its key.
pub fn build_census(
    operator: &str,
    enrollments: &[Value],
    public_keys: &Value,
) -> Result<CensusAnswer> {
    let params = json!({
        "operator": operator, "enrollments": enrollments, "publicKeys": public_keys,
    });
    census_answer("census.buildCensus", params)
}

/// The next period's census, from the last one and the signed changes.
/// `prior_enrollments` are the records behind `prior`.
pub fn chain_census(
    prior: &Census,
    period: &str,
    enrollments: &[Value],
    decommissions: &[Value],
    prior_enrollments: &[Value],
    public_keys: &Value,
) -> Result<CensusAnswer> {
    let params = json!({
        "prior": prior.json(), "period": period, "enrollments": enrollments,
        "decommissions": decommissions, "priorEnrollments": prior_enrollments,
        "publicKeys": public_keys,
    });
    census_answer("census.chainCensus", params)
}

/// The devices a set of enrollments names, in order.
pub fn census_device_dids(enrollments: &[Value]) -> Result<Vec<String>> {
    let params = json!({"enrollments": enrollments});
    texts(&ask("census.censusDeviceDids", params, "deviceDids")?)
}

// ---------------------------------------------------------------------------
// Sealed amounts
// ---------------------------------------------------------------------------

/// A sealed amount (a Pedersen commitment) and the secret that opens it.
#[derive(Clone, PartialEq, Eq)]
pub struct MagnitudeCommitment {
    pub commitment: String,
    pub blinding: String,
}

/// The blinding is secret, so it is not printed.
impl std::fmt::Debug for MagnitudeCommitment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MagnitudeCommitment")
            .field("commitment", &self.commitment)
            .finish_non_exhaustive()
    }
}

/// Seal `magnitude` units, below 2^53. With no `blinding`, a fresh one is
/// drawn. Keep the blinding secret: it opens the commitment.
pub fn commit_magnitude(magnitude: u64, blinding: Option<&str>) -> Result<MagnitudeCommitment> {
    let params = given(json!({"magnitude": magnitude, "blinding": blinding}));
    let answer = rule(&Value::Object(named("pacing.commit.commit", &params)?))?;
    Ok(MagnitudeCommitment {
        commitment: text(answer["commitment"].clone())?,
        blinding: text(answer["blinding"].clone())?,
    })
}

/// One commitment to the sum of the sealed amounts.
pub fn aggregate_commitments(commitments: &[&str]) -> Result<String> {
    let params = json!({"commitments": commitments});
    text(ask("commit.aggregate", params, "commitment")?)
}

/// The blinding that opens [`aggregate_commitments`] of the same records.
pub fn aggregate_blindings(blindings: &[&str]) -> Result<String> {
    let params = json!({"blindings": blindings});
    text(ask("commit.aggregateBlindings", params, "blinding")?)
}

/// Whether `magnitude` and `blinding` open `commitment`. `record_count` is how
/// many records were added up to make it, 1 for a single record.
pub fn verify_opening(
    commitment: &str,
    magnitude: u64,
    blinding: &str,
    record_count: u64,
) -> Result<bool> {
    let params = json!({
        "commitment": commitment, "magnitude": magnitude, "blinding": blinding,
        "recordCount": record_count,
    });
    yes(ask("commit.verifyOpening", params, "valid")?)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::sdk::limits::FileLimitStore;
    use crate::sdk::AgentIdentity;

    fn holders() -> (Vec<AgentIdentity>, QuorumPolicy, Value) {
        let all: Vec<_> = (0..3).map(|_| AgentIdentity::create().unwrap()).collect();
        let dids: Vec<&str> = all.iter().map(|a| a.did()).collect();
        let policy = QuorumPolicy::new(&dids, 2).unwrap();
        let mut keys = Map::new();
        for agent in &all {
            let key = crate::multikey::encode_ed25519_public(&agent.public_key()).unwrap();
            keys.insert(agent.did().into(), json!(key));
        }
        (all, policy, Value::Object(keys))
    }

    fn candidate(signers: &[AgentIdentity], epoch: u64, rate: f64) -> (Value, String) {
        let record = pace_epoch(&json!({
            "epoch": epoch, "paceLambda": rate, "effectiveFrom": "2026-01-01T00:00:00Z",
        }))
        .unwrap();
        let endorsements: Vec<Value> = signers
            .iter()
            .map(|s| endorse_epoch(s, &record, None).unwrap())
            .collect();
        let text = json!({"record": record, "endorsements": endorsements}).to_string();
        (record, text)
    }

    #[test]
    fn a_quorum_is_needed_and_a_forged_endorsement_does_not_count() {
        let (agents, policy, keys) = holders();
        let (record, _) = candidate(&agents[..2], 1, 0.5);
        let mut endorsements: Vec<Value> = agents[..2]
            .iter()
            .map(|a| endorse_epoch(a, &record, None).unwrap())
            .collect();
        assert!(verify_epoch(&record, &endorsements, &policy, &keys)
            .unwrap()
            .is_empty());
        endorsements[1]["proof"]["proofValue"] = endorsements[0]["proof"]["proofValue"].clone();
        let reasons = verify_epoch(&record, &endorsements, &policy, &keys).unwrap();
        assert!(
            reasons.contains(&"invalid_endorsement".to_owned()),
            "{reasons:?}"
        );
        assert!(
            reasons.contains(&"quorum_not_met".to_owned()),
            "{reasons:?}"
        );
    }

    #[test]
    fn the_stricter_pace_stays_after_a_restart() {
        let path = crate::sdk::limits::test_limit_file("pace");
        let (agents, policy, keys) = holders();
        let (_, old) = candidate(&agents[..2], 1, 0.1);
        let (_, strict) = candidate(&agents[..2], 2, 0.9);
        let open =
            || PaceKeeper::new(policy.clone(), keys.clone()).store(FileLimitStore::new(&path));
        let first = open().accept(&[&strict], None, None).unwrap();
        assert_eq!(first.reasons, ["floor_needed"]);
        let taken = open().new_keeper().accept(&[&strict], None, None).unwrap();
        assert!(taken.allowed && taken.changed, "{taken:?}");

        let replayed = open().accept(&[&old], None, None).unwrap();
        assert_eq!(replayed.pace.unwrap()["paceLambda"], 0.9);
        assert!(!replayed.changed);

        let (_, lone) = candidate(&agents[..1], 3, 0.0);
        let forged = open().accept(&[&lone], None, None).unwrap();
        assert!(!forged.candidates[0].is_empty());
        assert_eq!(forged.stored_pace.unwrap()["epoch"], 2);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn standing_fades_and_narrows_what_is_permitted() {
        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let half = half_life_seconds(0.001).unwrap();
        let later = start + Duration::from_secs_f64(half);
        let left = effective_standing(start, 1.0, 0.001, Some(later)).unwrap();
        assert!((left - 0.5).abs() < 1e-6, "{left}");
        assert!(permits("routine", left, None).unwrap());
        assert!(!permits("irreversible", left, None).unwrap());
        assert_eq!(
            permitted_classes(left, None).unwrap(),
            ["routine", "elevated"]
        );
        assert_eq!(half_life_seconds(0.0).unwrap(), f64::INFINITY);
    }

    #[test]
    fn the_shared_vectors() {
        let vector: Value =
            serde_json::from_str(include_str!("../../../../test-vectors/pacing/vector.json"))
                .unwrap();
        let census = &vector["census"];
        let keys = &census["publicKeys"];
        let list = |v: &Value| v.as_array().unwrap().clone();
        let expected = |one: &Value| {
            let reasons = texts(&one["reasons"]).unwrap();
            let census = match &one["census"] {
                Value::Null => None,
                made => Some(Census::read(made).unwrap()),
            };
            CensusAnswer { census, reasons }
        };
        for one in list(&census["build"]) {
            let made = build_census(
                one["operator"].as_str().unwrap(),
                &list(&one["enrollments"]),
                keys,
            )
            .unwrap();
            assert_eq!(made, expected(&one), "{}", one["name"]);
        }
        for one in list(&census["chain"]) {
            let made = chain_census(
                &Census::read(&one["prior"]).unwrap(),
                one["period"].as_str().unwrap(),
                &list(&one["enrollments"]),
                &list(&one["decommissions"]),
                &list(&one["priorEnrollments"]),
                keys,
            )
            .unwrap();
            assert_eq!(made, expected(&one), "{}", one["name"]);
            assert_eq!(
                census_device_dids(&list(&one["enrollments"])).unwrap(),
                texts(&one["deviceDids"]).unwrap()
            );
        }

        let commit = &vector["commit"];
        let word = |v: &Value| v.as_str().unwrap().to_owned();
        for one in list(&commit["commit"]) {
            let made = commit_magnitude(
                one["magnitude"].as_u64().unwrap(),
                Some(&word(&one["blinding"])),
            )
            .unwrap();
            assert_eq!(made.commitment, word(&one["commitment"]));
            assert_eq!(made.blinding, word(&one["blinding"]));
        }
        for one in list(&commit["refused"]) {
            let magnitude = one["magnitude"].as_u64().unwrap();
            assert!(
                commit_magnitude(magnitude, Some(&word(&one["blinding"]))).is_err(),
                "{}",
                one["name"]
            );
        }
        let sum = &commit["aggregate"];
        let all = |v: &Value| texts(v).unwrap();
        let (commitments, blindings) = (all(&sum["commitments"]), all(&sum["blindings"]));
        fn refs(v: &[String]) -> Vec<&str> {
            v.iter().map(String::as_str).collect()
        }
        assert_eq!(
            aggregate_commitments(&refs(&commitments)).unwrap(),
            word(&sum["commitment"])
        );
        assert_eq!(
            aggregate_blindings(&refs(&blindings)).unwrap(),
            word(&sum["blinding"])
        );
        for one in list(&commit["openings"]) {
            let valid = verify_opening(
                &word(&one["commitment"]),
                one["magnitude"].as_u64().unwrap(),
                &word(&one["blinding"]),
                one["recordCount"].as_u64().unwrap(),
            )
            .unwrap();
            assert_eq!(valid, one["valid"].as_bool().unwrap(), "{}", one["name"]);
        }
    }

    #[test]
    fn a_device_signed_record_builds_a_census_and_a_fresh_blinding_opens() {
        let operator = AgentIdentity::create().unwrap();
        let key = crate::multikey::encode_ed25519_public(&operator.public_key()).unwrap();
        let mut keys = Map::new();
        keys.insert(operator.did().into(), json!(key));
        let keys = Value::Object(keys);
        let record = enroll_census_device(
            &operator,
            "did:web:gpu.example",
            "serial-1",
            &json!({"quote": "q"}),
            None,
            None,
        )
        .unwrap();
        let made = build_census(operator.did(), std::slice::from_ref(&record), &keys).unwrap();
        let census = made.census.expect("a census");
        assert!(census.contains("did:web:gpu.example"));
        let gone = decommission_census_device(
            &operator,
            "did:web:gpu.example",
            "2026-02",
            "retired",
            Some(&census.commitment_digest),
            None,
        )
        .unwrap();
        let next = chain_census(
            &census,
            "2026-02",
            &[],
            std::slice::from_ref(&gone),
            std::slice::from_ref(&record),
            &keys,
        )
        .unwrap();
        assert_eq!(next.census.expect("a census").cardinality, 0);

        let sealed = commit_magnitude(7, None).unwrap();
        assert!(verify_opening(&sealed.commitment, 7, &sealed.blinding, 1).unwrap());
        assert!(!verify_opening(&sealed.commitment, 8, &sealed.blinding, 1).unwrap());
    }

    #[test]
    fn weights_name_themselves() {
        let tensors: &[(&str, &[u8])] = &[("b", b"2"), ("a", b"1")];
        let digest = canonical_tensor_digest(tensors).unwrap();
        assert_eq!(
            derive_weight_identifier(&digest).unwrap(),
            identifier_for(tensors).unwrap()
        );
        let wider = json!({"maxConsequenceClass": "routine", "extra": true});
        assert!(!is_attenuation(&wider, &json!({"maxConsequenceClass": "routine"})).unwrap());
    }
}
