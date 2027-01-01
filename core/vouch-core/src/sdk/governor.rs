//! The governor of one task.
//!
//! A governor decides what a worker agent may do for one request, and hands
//! it grants that hold only that: these tools, these arguments, this many
//! calls. The tool checks every call again with a [`TaskGrantGuard`], and
//! [`IssuingEpochs`] ends a worker's tasks at once.
//!
//! The pieces, in the order they are used:
//!
//! 1. [`InputLevels`] says which parts of a request may be acted on.
//! 2. [`compile_task`] turns the task policy into signed grants.
//! 3. The worker signs each call with [`sign_governed_call`].
//! 4. The tool checks it with [`TaskGrantGuard::check`].
//! 5. The governor records what it decided ([`build_decision_record`]).
//!
//! The rules are those of `vouch.profiles.governor` in Python, under the same
//! names.
//!
//! New in 5.0.0.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use serde_json::{json, Map, Value};

use super::limits::{
    attach_both, attach_proofs, default_limit_store, must_allow, named, read_stored, refused, rule,
    swap_step, taken, time_text, with_proofs, LimitStore, RecordSigner, MAX_SWAPS,
};
use super::replay::{mark, Marked};
use super::second_signature::{note, SecondSignature};
use super::{guarded, AuditEntry, AuditTrail, AuthorityEpochs, BoxError, Call, Decision, Guard};
use super::{Policy, PolicyError};
use crate::error::Result;
use crate::guard::{
    DETAIL_FAILED, DETAIL_STORE_UNAVAILABLE, REASON_DID_NOT_VERIFY, REASON_MISMATCH,
};

const NO_ANSWER: &str = "the core gave no answer";

fn text_of(value: &Value) -> Result<String> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| refused(NO_ANSWER))
}

/// A record given as a value or as its JSON text.
fn as_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// The owner's and a peer's side
// ---------------------------------------------------------------------------

fn input(kind: &str, params: Value) -> Result<Value> {
    let mut request = named("governor.request", &params)?;
    request.insert("kind".into(), json!(kind));
    rule(&Value::Object(request))
}

fn policy_from(answer: Value) -> std::result::Result<Policy, PolicyError> {
    Policy::from_json(&answer["policy"].to_string())
}

/// The policy of the governor's guard for [`InputLevels`]: the owner is the
/// root, and others speak only under the owner's grant. A credential needs
/// both proofs, Ed25519 and ML-DSA. `keys` pins keys by DID, as `trust.keys`
/// (`{did: {"ed25519": ..., "mldsa": ...}}`): a did:key names only its
/// Ed25519 key, so the guard finds a did:key's ML-DSA key there.
pub fn input_policy(
    owner_did: &str,
    governor_did: &str,
    max_lifetime: Option<&str>,
    keys: Option<&Value>,
) -> std::result::Result<Policy, PolicyError> {
    let mut params = json!({"owner": owner_did, "governor": governor_did});
    if let Some(lifetime) = max_lifetime {
        params["maxLifetime"] = json!(lifetime);
    }
    if let Some(keys) = keys {
        params["keys"] = keys.clone();
    }
    policy_from(input("inputPolicy", params).map_err(|e| PolicyError::new(e.to_string()))?)
}

/// The policy of a tool's guard: `{"owner", "target", "tools": {tool:
/// "routine" | "sensitive" | "critical"}, "vitals"?, "sealMaxAge"?, "keys"?}`.
/// A credential needs both proofs; `keys` pins keys by DID as in
/// [`input_policy`].
pub fn tool_policy(params: &Value) -> std::result::Result<Policy, PolicyError> {
    let answer = input("toolPolicy", params.clone());
    policy_from(answer.map_err(|e| PolicyError::new(e.to_string()))?)
}

fn hashed(content: &Value, member: &str) -> Result<String> {
    text_of(&input("hash", json!({"content": content}))?[member])
}

/// The SHA-256 of a request's content (text, an object or a list), in hex.
pub fn content_hash(content: &Value) -> Result<String> {
    hashed(content, "sha256")
}

/// The resource a credential for this content names.
pub fn input_resource(content: &Value) -> Result<String> {
    hashed(content, "resource")
}

fn signed_input(
    kind: &str,
    signer: &dyn RecordSigner,
    mut params: Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    params["did"] = json!(signer.did());
    params["now"] = json!(time_text(now)?);
    attach_both(signer, &input(kind, params)?)
}

/// The owner's credential for a request.
pub fn sign_owner_request(
    owner: &dyn RecordSigner,
    content: &Value,
    governor_did: &str,
    valid_seconds: i64,
    now: Option<SystemTime>,
) -> Result<Value> {
    let params = json!({
        "content": content, "governor": governor_did, "validSeconds": valid_seconds,
    });
    signed_input("ownerRequest", owner, params, now)
}

/// The owner's grant that lets a peer speak to the governor in these scopes.
pub fn peer_grant(
    owner: &dyn RecordSigner,
    peer_did: &str,
    scopes: &[&str],
    governor_did: &str,
    valid_seconds: i64,
    now: Option<SystemTime>,
) -> Result<Value> {
    let params = json!({
        "peer": peer_did, "scopes": scopes, "governor": governor_did,
        "validSeconds": valid_seconds,
    });
    signed_input("peerGrant", owner, params, now)
}

/// A peer's credential for one message, under its grant, saying what it read
/// (`anchors`).
#[allow(clippy::too_many_arguments)]
pub fn sign_peer_message(
    peer: &dyn RecordSigner,
    content: &Value,
    scope: &str,
    governor_did: &str,
    anchors: &Value,
    grant: Option<&Value>,
    valid_seconds: i64,
    now: Option<SystemTime>,
) -> Result<Value> {
    let mut params = json!({
        "content": content, "scope": scope, "governor": governor_did,
        "anchors": anchors, "validSeconds": valid_seconds,
    });
    if let Some(grant) = grant {
        params["grant"] = json!(as_text(grant));
    }
    signed_input("peerMessage", peer, params, now)
}

// ---------------------------------------------------------------------------
// Input levels
// ---------------------------------------------------------------------------

/// Says the level of every part of a request: the owner's word, vouched data,
/// or anything else.
pub struct InputLevels<'a> {
    guard: &'a Guard,
    owner_did: String,
    worker_did: Option<String>,
    owner_mode: Option<String>,
    level1_budget_bytes: Option<u64>,
}

impl<'a> InputLevels<'a> {
    /// `guard` is built from [`input_policy`].
    pub fn new(guard: &'a Guard, owner_did: &str) -> Self {
        InputLevels {
            guard,
            owner_did: owner_did.into(),
            worker_did: None,
            owner_mode: None,
            level1_budget_bytes: None,
        }
    }

    /// The governed agent: whatever it signs is level 0.
    pub fn worker_did(mut self, did: &str) -> Self {
        self.worker_did = Some(did.into());
        self
    }

    /// `strict` (the default) refuses an unsigned owner request; `compatible`
    /// accepts it and records that it was unsigned.
    pub fn owner_mode(mut self, mode: &str) -> Self {
        self.owner_mode = Some(mode.into());
        self
    }

    /// The most bytes of vouched data one request may carry.
    pub fn level1_budget_bytes(mut self, bytes: u64) -> Self {
        self.level1_budget_bytes = Some(bytes);
        self
    }

    /// The assignment of `request`: `{"owner_policy", "owner_signature"?,
    /// "peer_inputs"?, "untrusted_inputs"?, "worker_outputs"?}`, to
    /// `{"spans", "denied", ...}`.
    pub fn assign(&self, request: &Value) -> Result<Value> {
        let mut ask = json!({
            "fn": "governor.levels", "request": request, "owner": self.owner_did,
            "results": [],
        });
        if let Some(worker) = &self.worker_did {
            ask["worker"] = json!(worker);
        }
        if let Some(mode) = &self.owner_mode {
            ask["ownerMode"] = json!(mode);
        }
        if let Some(bytes) = self.level1_budget_bytes {
            ask["level1BudgetBytes"] = json!(bytes);
        }
        let mut results: Vec<Value> = Vec::new();
        // Each round judges one more part, so this is far past any request.
        for _ in 0..100_000 {
            ask["results"] = json!(results);
            let step = rule(&ask)?;
            match step["next"].as_str() {
                Some("done") => return taken(step, "assignment"),
                Some("check") => results.push(self.checked(&ask, &step)?),
                _ => break,
            }
        }
        Err(refused(NO_ANSWER))
    }

    /// One envelope, through the guard. The level is judged after every guard
    /// check and before the credential is marked used.
    fn checked(&self, ask: &Value, step: &Value) -> Result<Value> {
        let call = Call::new(text_of(&step["action"])?, text_of(&step["resource"])?);
        let judge = |first: &Decision| {
            let mut ask = ask.clone();
            ask["judge"] = json!({"passport": first.passport});
            let judged = rule(&ask).ok();
            if judged.as_ref().is_some_and(|j| j["allowed"] == true) {
                return None;
            }
            let why = judged.as_ref().and_then(|j| j["reason"].as_str());
            let mut refusal = Decision::denied("not a trusted input", why, None);
            refusal.issuer = first.issuer.clone();
            refusal.passport = first.passport.clone();
            Some(refusal)
        };
        let decision = self
            .guard
            .check_hooked(&as_text(&step["credential"]), &call, &judge, None);
        Ok(json!({
            "allowed": decision.allowed, "reason": decision.reason,
            "detail": decision.detail, "issuer": decision.issuer,
            "passport": decision.passport,
        }))
    }
}

// ---------------------------------------------------------------------------
// Compiling a task
// ---------------------------------------------------------------------------

/// A compiled task: the grant chain for each tool, where each argument came
/// from, and the hash of the policy.
#[derive(Debug, Clone)]
pub struct TaskPlan {
    pub grants: BTreeMap<String, Value>,
    pub sources: Value,
    pub policy_hash: String,
    pub valid_seconds: i64,
}

/// Check a task policy against the levels of its request, and sign a grant
/// for each tool.
///
/// `params` is `{"tools", "assignment", "standing", "worker", "target",
/// "validSeconds"?, "workerEpoch"?, "documents"?}`: `tools` is what your
/// policy compiler returned, `assignment` what [`InputLevels::assign`] said,
/// and `standing` the grant (or chain) the governor holds.
pub fn compile_task(
    governor: &dyn RecordSigner,
    params: &Value,
    now: Option<SystemTime>,
) -> Result<TaskPlan> {
    let mut request = named("governor.compile", params)?;
    let standing = request
        .get("standing")
        .cloned()
        .ok_or_else(|| refused("standing is required"))?;
    let standing_text = as_text(&standing);
    let standing = crate::authority_state::parse_json_no_duplicates(&standing_text)
        .map_err(|_| refused("standing is not valid JSON"))?;
    request.insert("standing".into(), json!(standing_text));
    request.insert("governor".into(), json!(governor.did()));
    request.insert("now".into(), json!(time_text(now)?));
    let out = rule(&Value::Object(request))?;
    let mut grants = BTreeMap::new();
    for (tool, unsigned) in out["grants"]
        .as_object()
        .ok_or_else(|| refused(NO_ANSWER))?
    {
        let grant = attach_both(governor, unsigned)?;
        let chain = crate::grant_chain::grant_chain(&standing, &grant)
            .map_err(|e| refused(e.to_string()))?;
        grants.insert(tool.clone(), Value::Array(chain));
    }
    Ok(TaskPlan {
        grants,
        sources: out["sources"].clone(),
        policy_hash: text_of(&out["policyHash"])?,
        valid_seconds: out["validSeconds"]
            .as_i64()
            .ok_or_else(|| refused(NO_ANSWER))?,
    })
}

// ---------------------------------------------------------------------------
// The worker's side
// ---------------------------------------------------------------------------

/// A signed call and its Reasoned Action Proof.
#[derive(Debug, Clone)]
pub struct GovernedCall {
    pub credential: Value,
    pub reasoned_action: Value,
}

/// What the escrow gives back: its receipt for the reason you deposit. It is
/// given the agent's DID and the digest of the reason.
pub type Escrow<'a> = &'a dyn Fn(&str, &str) -> std::result::Result<Value, BoxError>;

/// What [`sign_governed_call`] can also say.
#[derive(Default, Clone, Copy)]
pub struct CallOptions<'a> {
    /// Seals the reason before the call is signed, as a critical tool needs.
    pub escrow: Option<Escrow<'a>>,
    /// How long the call lasts. 60 seconds when left out.
    pub valid_seconds: Option<i64>,
    /// When. Left out: now.
    pub now: Option<SystemTime>,
}

/// The worker signs one call under `grant`, the chain issued for `tool`.
/// `arguments` is the JSON text of an object, and `anchors` say why.
pub fn sign_governed_call(
    worker: &dyn RecordSigner,
    grant: &Value,
    tool: &str,
    arguments: &str,
    target: &str,
    anchors: &Value,
    options: CallOptions,
) -> Result<GovernedCall> {
    let mut request = json!({
        "fn": "governor.prepareCall", "grant": as_text(grant), "tool": tool,
        "arguments": arguments, "target": target, "anchors": anchors,
        "did": worker.did(), "now": time_text(options.now)?,
    });
    if let Some(seconds) = options.valid_seconds {
        request["validSeconds"] = json!(seconds);
    }
    if options.escrow.is_some() {
        request["sealed"] = json!(true);
    }
    let mut step = rule(&request)?;
    if step["next"] == "seal" {
        let escrow = options.escrow.ok_or_else(|| refused(NO_ANSWER))?;
        let (did, digest) = (
            text_of(&step["agentDid"])?,
            text_of(&step["committedDigest"])?,
        );
        let receipt = guarded(|| escrow(&did, &digest))
            .and_then(std::result::Result::ok)
            .ok_or_else(|| refused("the escrow did not seal the reason"))?;
        request["escrowReceipt"] = json!(as_text(&receipt));
        request["signNow"] = json!(time_text(options.now)?);
        step = rule(&request)?;
    }
    Ok(GovernedCall {
        credential: attach_both(worker, &step)?,
        reasoned_action: attach_both(worker, &step["reasonedAction"])?,
    })
}

// ---------------------------------------------------------------------------
// The check at the tool
// ---------------------------------------------------------------------------

type EpochOf = Box<dyn Fn(&str) -> std::result::Result<Option<u64>, BoxError> + Send + Sync>;

/// The check at the tool, for calls made under task grants.
pub struct TaskGrantGuard {
    guard: Arc<Guard>,
    governor_did: String,
    max_task_seconds: Option<i64>,
    amounts: BTreeMap<String, String>,
    epochs: Option<EpochOf>,
}

/// A refusal as the core words it.
fn answered(answer: &Value) -> Decision {
    let text = |name: &str| answer[name].as_str();
    Decision::denied(
        text("reason").unwrap_or(REASON_DID_NOT_VERIFY),
        text("detail"),
        text("note").map(str::to_owned),
    )
}

fn unavailable(note: &str) -> Decision {
    Decision::denied(
        REASON_DID_NOT_VERIFY,
        Some(DETAIL_STORE_UNAVAILABLE),
        Some(note.into()),
    )
}

impl TaskGrantGuard {
    /// `guard` is the tool's guard, usually built from [`tool_policy`].
    pub fn new(guard: impl Into<Arc<Guard>>, governor_did: &str) -> Self {
        TaskGrantGuard {
            guard: guard.into(),
            governor_did: governor_did.into(),
            max_task_seconds: None,
            amounts: BTreeMap::new(),
            epochs: None,
        }
    }

    /// The longest task grant accepted.
    pub fn max_task_seconds(mut self, seconds: i64) -> Self {
        self.max_task_seconds = Some(seconds);
        self
    }

    /// This tool spends what the argument `argument` says, whatever the task
    /// grant says.
    pub fn amount(mut self, tool: &str, argument: &str) -> Self {
        self.amounts.insert(tool.into(), argument.into());
        self
    }

    /// The current epoch of a worker, such as
    /// `move |did| Ok(epochs.epoch(did).map(|e| e as u64))`. A call is then
    /// refused unless its grant holds exactly that epoch.
    pub fn epochs(
        mut self,
        epoch_of: impl Fn(&str) -> std::result::Result<Option<u64>, BoxError> + Send + Sync + 'static,
    ) -> Self {
        self.epochs = Some(Box::new(epoch_of));
        self
    }

    /// Decide one call. `arguments` is the JSON text of the tool's arguments
    /// alone. Run the tool with the arguments of the decision. A call refused
    /// here uses none of the grant's calls, and one refused before the guard
    /// marks its credential used can be sent again.
    pub fn check(&self, credential: &str, tool: &str, arguments: &str) -> Decision {
        let first = rule(&json!({
            "fn": "governor.task", "tool": tool, "arguments": arguments,
        }));
        let resource = match &first {
            Ok(step) if step["next"] == "call" => step["resource"].as_str(),
            _ => None,
        };
        let Some(resource) = resource else {
            let refusal = match &first {
                Ok(step) => answered(&step["answer"]),
                Err(_) => Decision::denied(REASON_MISMATCH, None, None),
            };
            return self.guard.refuse_call(&Call::new(tool, ""), refusal);
        };
        // The grant's rule is asked in the guard's last check, and one of its
        // calls is taken in the guard's take, after the credential is marked
        // used and checked again: a call refused at any step takes no call.
        let parsed = RefCell::new(None);
        let counting = RefCell::new(None);
        let taken = Cell::new(false);
        let last = |decision: &Decision| {
            match crate::authority_state::parse_json_no_duplicates(arguments) {
                Ok(value) => *parsed.borrow_mut() = Some(value),
                Err(_) => return Some(Decision::denied(REASON_MISMATCH, None, None)),
            }
            match self.refusal(credential, tool, arguments) {
                Ok(step) => {
                    *counting.borrow_mut() = Some(step);
                    None
                }
                Err(mut refusal) => {
                    refusal.issuer = decision.issuer.clone();
                    Some(refusal)
                }
            }
        };
        let take = || {
            let step = counting.borrow_mut().take();
            let Some(step) = step else {
                return Some(unavailable(NO_ANSWER));
            };
            let refusal = self.count(&step, self.guard.timing().2);
            taken.set(refusal.is_none());
            refusal
        };
        // A task grant counts for who signed it, so the guard checks the
        // governor with a key it knows, wherever in the chain it stands.
        let call = Call {
            callers_by_name: vec![self.governor_did.clone()],
            ..Call::new(tool, resource)
        };
        let mut decision = self.guard.check_hooked(credential, &call, &last, Some(&take));
        if decision.allowed && !taken.get() {
            // Never a yes that did not take one of the grant's calls.
            let mut refusal = unavailable(NO_ANSWER);
            refusal.issuer = decision.issuer;
            return refusal;
        }
        if decision.allowed {
            decision.arguments = parsed.into_inner();
        }
        decision
    }

    /// What the task grant says of a call the guard would allow: a refusal,
    /// or the core's counting step when it may run. The step is counted
    /// later, in the guard's take.
    fn refusal(
        &self,
        credential: &str,
        tool: &str,
        arguments: &str,
    ) -> std::result::Result<Value, Decision> {
        let (now, skew, _) = self.guard.timing();
        let mut request = json!({
            "fn": "governor.task", "tool": tool, "arguments": arguments,
            "credential": credential, "governor": self.governor_did,
            "clockSkewSeconds": skew, "amounts": self.amounts,
        });
        match time_text(Some(now)) {
            Ok(now) => request["now"] = json!(now),
            Err(_) => return Err(unavailable("clock")),
        }
        if let Some(seconds) = self.max_task_seconds {
            request["maxTaskSeconds"] = json!(seconds);
        }
        if self.epochs.is_some() {
            request["epochs"] = json!({});
        }
        let step = match self.asked(&mut request) {
            Ok(step) => step,
            Err(_) => {
                return Err(Decision::denied(
                    REASON_DID_NOT_VERIFY,
                    Some(DETAIL_FAILED),
                    None,
                ))
            }
        };
        match step["next"].as_str() {
            Some("done") => Err(answered(&step["answer"])),
            Some("mark") => Ok(step),
            _ => Err(unavailable(NO_ANSWER)),
        }
    }

    /// Ask the rule, with the epochs it asks for.
    fn asked(&self, request: &mut Value) -> Result<Value> {
        let step = rule(request)?;
        if step["next"] != "epochs" {
            return Ok(step);
        }
        let epoch_of = self.epochs.as_ref().ok_or_else(|| refused(NO_ANSWER))?;
        for did in step["dids"].as_array().ok_or_else(|| refused(NO_ANSWER))? {
            let did = did.as_str().ok_or_else(|| refused(NO_ANSWER))?;
            request["epochs"][did] = match guarded(|| epoch_of(did)) {
                Some(Ok(epoch)) => json!(epoch),
                _ => json!(false),
            };
        }
        rule(request)
    }

    /// Note the credential, then use one of the grant's calls.
    fn count(&self, step: &Value, store: &dyn super::ReplayStore) -> Option<Decision> {
        let then = |name: &str| Some(answered(&step[name]));
        let ends = step["endsAt"]
            .as_str()
            .and_then(|t| crate::time::parse_protocol_time_ns(t).ok());
        let Some(ends) = ends else {
            return then("ifFailed");
        };
        let ends = ends as f64 / 1e9;
        let clock = || self.guard.timing().0;
        let ended = || guarded(|| super::seconds(clock())).is_none_or(|now| now > ends);
        if ended() {
            return then("ifEnded");
        }
        let marked = |slot: &Value| {
            let key = slot["key"].as_str().unwrap_or_default();
            let until = slot["expiresAt"].as_f64().unwrap_or(f64::NAN);
            mark(store, key, until, &clock)
        };
        match marked(&step["counted"]) {
            Marked::First => {}
            Marked::Used => return then("ifReplayed"),
            Marked::Ended => return then("ifEnded"),
            Marked::Failed => return then("ifFailed"),
        }
        let Some(slots) = step["slots"].as_array() else {
            return then("ifFailed");
        };
        for slot in slots {
            match marked(slot) {
                Marked::First if ended() => return then("ifEnded"),
                Marked::First => return None,
                Marked::Used => {}
                Marked::Ended => return then("ifEnded"),
                Marked::Failed => return then("ifFailed"),
            }
        }
        then("ifUsedUp")
    }
}

// ---------------------------------------------------------------------------
// The worker's epoch
// ---------------------------------------------------------------------------

/// Cancels that could not be stored, for every object in this program: by
/// governor and worker, the number of the latest one.
static UNSTORED: Mutex<BTreeMap<(String, String), u64>> = Mutex::new(BTreeMap::new());
static CANCELS: AtomicU64 = AtomicU64::new(0);

fn held<T>(lock: &Mutex<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

type Publish<'a> =
    Box<dyn Fn(&Value) -> std::result::Result<Vec<u64>, BoxError> + Send + Sync + 'a>;

/// A `publish` function for tools this program can call: every tool gets the
/// state, and the answer is the epoch each one holds.
pub fn publish_to(
    tools: Vec<Arc<AuthorityEpochs>>,
) -> impl Fn(&Value) -> std::result::Result<Vec<u64>, BoxError> + Send + Sync {
    move |state| {
        if tools.is_empty() {
            return Err("publish_to needs at least one tool".into());
        }
        let text = state.to_string();
        // Every tool gets it, even when an earlier one did not take it.
        let answers: Vec<_> = tools.iter().map(|tool| tool.publish(&text)).collect();
        answers
            .into_iter()
            .map(|answer| Ok(u64::try_from(answer?)?))
            .collect()
    }
}

/// The worker's next authority state, at `after_epoch + 1`, signed by the
/// governor.
pub fn end_worker_authority(
    governor: &(dyn RecordSigner + Sync),
    worker_did: &str,
    after_epoch: u64,
    valid_seconds: u32,
    now: Option<SystemTime>,
) -> Result<Value> {
    if worker_did.is_empty() {
        return Err(refused("worker_did is required"));
    }
    let from = now.unwrap_or_else(SystemTime::now);
    let until = from + std::time::Duration::from_secs(valid_seconds.into());
    let state = crate::authority_state::build_authority_state(
        &crate::authority_state::BuildAuthorityStateOptions {
            issuer_did: governor.did().into(),
            credential_id: crate::issuance::new_credential_id()?,
            authority_epoch: after_epoch
                .checked_add(1)
                .and_then(|e| i64::try_from(e).ok())
                .ok_or_else(|| refused("after_epoch is too large"))?,
            status: crate::authority_state::STATUS_ACTIVE.into(),
            valid_from: super::protocol_time(from),
            valid_until: super::protocol_time(until),
            subject_did: Some(worker_did.into()),
        },
    )?;
    with_proofs(governor, state, now)
}

/// The governor's side of each worker's epoch: stored, published to every
/// tool, and only then used. A cancel succeeds only when the tools confirm
/// the new epoch.
///
/// Give it a store that outlives the program, so a restart carries on.
pub struct IssuingEpochs<'a> {
    governor: &'a (dyn RecordSigner + Sync),
    publish: Publish<'a>,
    store: Arc<dyn LimitStore>,
    valid_seconds: Option<i64>,
    started: Mutex<HashSet<String>>,
    /// For each worker, the highest epoch the tools answered this object.
    seen: Mutex<HashMap<String, u64>>,
}

impl<'a> IssuingEpochs<'a> {
    /// `publish` delivers a signed state to every tool and answers with the
    /// epoch each one holds (see [`publish_to`]).
    pub fn new(
        governor: &'a (dyn RecordSigner + Sync),
        publish: impl Fn(&Value) -> std::result::Result<Vec<u64>, BoxError> + Send + Sync + 'a,
    ) -> Self {
        IssuingEpochs {
            governor,
            publish: Box::new(publish),
            store: default_limit_store(),
            valid_seconds: None,
            started: Mutex::default(),
            seen: Mutex::default(),
        }
    }

    pub fn store(mut self, store: impl LimitStore + 'static) -> Self {
        self.store = Arc::new(store);
        self
    }

    /// How long each published state lasts. 300 seconds when left out.
    pub fn valid_seconds(mut self, seconds: i64) -> Self {
        self.valid_seconds = Some(seconds);
        self
    }

    fn mark_of(&self, worker: &str) -> (String, String) {
        (self.governor.did().into(), worker.into())
    }

    fn unsure(&self, worker: &str) -> bool {
        held(&UNSTORED).contains_key(&self.mark_of(worker))
    }

    /// Take away the mark of a cancel that failed before `number` was taken.
    fn through(&self, worker: &str, number: u64) {
        let mut unstored = held(&UNSTORED);
        let key = self.mark_of(worker);
        if unstored.get(&key).is_some_and(|mark| *mark < number) {
            unstored.remove(&key);
        }
    }

    /// Publish the worker's epoch and give the one to issue under. A second
    /// start of one worker is refused: raise its epoch with [`Self::cancel`].
    pub fn start(&self, worker_did: &str) -> Result<u64> {
        if held(&self.started).contains(worker_did) {
            return Err(refused(
                "this worker was already started; raise its epoch with cancel",
            ));
        }
        let unsure = self.unsure(worker_did);
        if unsure {
            // Finish the cancel that was not stored, so the epoch it was
            // meant to end is never published as open again.
            match self.cancel(worker_did) {
                Ok(epoch) => {
                    held(&self.started).insert(worker_did.into());
                    return Ok(epoch);
                }
                Err(e) if !e.to_string().contains("worker_unknown") => return Err(e),
                Err(_) => {}
            }
        }
        let number = CANCELS.fetch_add(1, Ordering::SeqCst) + 1;
        let epoch = self.epoch_of(&self.drive("start", worker_did, unsure)?)?;
        if unsure {
            self.through(worker_did, number);
        }
        held(&self.started).insert(worker_did.into());
        Ok(epoch)
    }

    /// End the worker's tasks, and give its new epoch once every tool has it.
    pub fn cancel(&self, worker_did: &str) -> Result<u64> {
        let number = CANCELS.fetch_add(1, Ordering::SeqCst) + 1;
        let answer = self.drive("cancel", worker_did, self.unsure(worker_did));
        if answer.as_ref().map_or(true, |a| a["unstored"] == true) {
            let mut unstored = held(&UNSTORED);
            let mark = unstored.entry(self.mark_of(worker_did)).or_default();
            *mark = (*mark).max(number);
        }
        let epoch = self.epoch_of(&answer?)?;
        self.through(worker_did, number);
        Ok(epoch)
    }

    /// The epoch to issue this worker's grants under. An error when it has
    /// none: never started, or its newest state is not yet everywhere.
    pub fn read(&self, worker_did: &str) -> Result<u64> {
        self.epoch_of(&self.drive("read", worker_did, self.unsure(worker_did))?)
    }

    fn epoch_of(&self, answer: &Value) -> Result<u64> {
        must_allow(answer)?;
        answer["numbers"]["epoch"]
            .as_u64()
            .ok_or_else(|| refused(NO_ANSWER))
    }

    /// The loop of `governor.epoch`.
    fn drive(&self, op: &str, worker: &str, unsure: bool) -> Result<Value> {
        let mut base = Map::new();
        base.insert("fn".into(), json!("governor.epoch"));
        base.insert("op".into(), json!(op));
        base.insert("governor".into(), json!(self.governor.did()));
        base.insert("worker".into(), json!(worker));
        base.insert("cancelUnsure".into(), json!(unsure));
        if let Some(seconds) = self.valid_seconds {
            base.insert("validSeconds".into(), json!(seconds));
        }
        let (mut state, mut published, mut stored) = (None::<Value>, None::<Value>, None::<Value>);
        let mut swaps = 0;
        // The rule bounds its own rounds; this is far past them.
        for _ in 0..200 {
            let mut request = base.clone();
            request.insert("now".into(), json!(time_text(None)?));
            let seen = held(&self.seen).get(worker).copied();
            for (name, value) in [
                ("seen", seen.map(Value::from)),
                ("state", state.clone()),
                ("published", published.clone()),
                ("stored", stored.clone()),
            ] {
                if let Some(value) = value {
                    request.insert(name.into(), value);
                }
            }
            let mut step = rule(&Value::Object(request))?;
            if let Some(high) = step["heard"].as_u64() {
                // The rule took the tools' answer: remember the highest epoch.
                let mut seen = held(&self.seen);
                let seen = seen.entry(worker.into()).or_default();
                *seen = (*seen).max(high);
            }
            match step["next"].as_str() {
                Some("done") => return taken(step, "answer"),
                Some("read") if stored.is_none() => match read_stored(&*self.store, &step["key"]) {
                    Some(found) => stored = Some(found),
                    None => return taken(step, "ifFailed"),
                },
                Some("publish") => {
                    // The Ed25519 proof alone, unless the governor's records
                    // carry both: the tools check the state with the governor
                    // keys they were given.
                    let signed = attach_proofs(self.governor, &step)?;
                    published = Some(self.told(&signed));
                    state = Some(step["state"].take());
                    stored = None;
                }
                Some("swap") => {
                    stored = None;
                    match swap_step(&*self.store, &step) {
                        None => return taken(step, "ifFailed"),
                        Some(false) => {
                            swaps += 1;
                            if swaps >= MAX_SWAPS {
                                return taken(step, "ifBusy");
                            }
                        }
                        Some(true) => match step.get_mut("then") {
                            Some(then) => {
                                state = Some(then.take());
                                published = None;
                            }
                            None => return taken(step, "ifSwapped"),
                        },
                    }
                }
                _ => break,
            }
        }
        Err(refused(NO_ANSWER))
    }

    /// Publish a state. The rule checks what the tools answered and says
    /// which epoch to remember (`heard`).
    fn told(&self, state: &Value) -> Value {
        match guarded(|| (self.publish)(state)) {
            Some(Ok(told)) => json!({"told": Some(told).filter(|t| !t.is_empty())}),
            _ => json!({"failed": true}),
        }
    }
}

// ---------------------------------------------------------------------------
// The decision record
// ---------------------------------------------------------------------------

/// The unsigned record of one decision: `{"assignment", "requestId",
/// "governor", "verdict": "allow" | "deny", "reasons"?, "tools"?,
/// "argumentSources"?, "grants"?, "weightsDigest"?, "configHash"?, "checks"?,
/// "timestamp"?}`.
pub fn build_decision_record(params: &Value) -> Result<Value> {
    let mut request = named("governor.record", params)?;
    if !request.contains_key("timestamp") {
        request.insert("now".into(), json!(time_text(None)?));
    }
    taken(rule(&Value::Object(request))?, "record")
}

/// The record with the governor's proof.
pub fn sign_decision_record(record: &Value, governor: &dyn RecordSigner) -> Result<Value> {
    if record.get("proof").is_some() {
        return Err(refused("the record is signed already"));
    }
    if record["governor"] != governor.did() {
        return Err(refused("the signer is not the record's governor"));
    }
    with_proofs(governor, record.clone(), None)
}

/// `(true, None)` for a well-formed record with the governor's own proof,
/// else `(false, why)`. The key is `public_key`, or the one a did:key
/// governor names.
pub fn verify_decision_record(
    record: &Value,
    governor_did: &str,
    public_key: Option<&str>,
) -> Result<(bool, Option<String>)> {
    let second = SecondSignature::default();
    verify_decision_record_with(record, governor_did, public_key, second)
}

/// [`verify_decision_record`] with what is asked of the record's second
/// signature.
pub fn verify_decision_record_with(
    record: &Value,
    governor_did: &str,
    public_key: Option<&str>,
    second: SecondSignature,
) -> Result<(bool, Option<String>)> {
    let mut request = json!({
        "fn": "governor.verifyRecord", "record": as_text(record), "governor": governor_did,
    });
    if let Some(key) = public_key {
        request["publicKey"] = json!(key);
    }
    second.put_in(&mut request);
    let answer = rule(&request)?;
    let ok = answer["ok"].as_bool().ok_or_else(|| refused(NO_ANSWER))?;
    let reason = answer["reason"].as_str();
    let why = (!ok).then_some(reason.unwrap_or_default());
    note(record, why);
    Ok((ok, reason.map(str::to_owned)))
}

/// Add a signed record to a hash-chained audit trail.
pub fn append_decision_record(trail: &mut AuditTrail, record: &Value) -> Result<Value> {
    let text = |name: &str| text_of(&record[name]);
    trail.append(AuditEntry {
        action: "tool_governor.decision".into(),
        actor: Some(text("governor")?),
        resource: Some(text("requestId")?),
        decision: Some(text("verdict")?),
        metadata: Some(json!({"requestId": record["requestId"], "record": record})),
        timestamp: Some(text("timestamp")?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sdk::limits::MemoryLimitStore;
    use crate::sdk::{AgentIdentity, Audit, GuardOptions, MemoryReplayStore, ReplayStore};

    fn vector() -> Value {
        serde_json::from_str(include_str!(
            "../../../../test-vectors/governor/vector.json"
        ))
        .unwrap()
    }

    /// A person of the vector, with the ML-DSA key the vector holds.
    fn person(v: &Value, name: &str) -> AgentIdentity {
        let person = &v["people"][name];
        let seed = hex::decode(person["seed"].as_str().unwrap()).unwrap();
        AgentIdentity::from_keys(&json!({
            "did": person["did"],
            "ed25519Seed": crate::identity::b64(&seed),
            "mldsaSecretKey": person["mldsaSecretKey"],
            "mldsaPublicKey": person["mldsaPublicKey"],
        }))
        .unwrap()
    }

    fn at(text: &str) -> SystemTime {
        let ns = crate::time::parse_protocol_time_ns(text).unwrap();
        SystemTime::UNIX_EPOCH + std::time::Duration::from_nanos(ns as u64)
    }

    /// The clock of a test's guard, which the test moves.
    fn options(now: &Arc<Mutex<SystemTime>>) -> GuardOptions {
        let now = now.clone();
        GuardOptions::new()
            .clock(move || *held(&now))
            .audit(Audit::off())
            .log(|_| {})
            .replay_store(MemoryReplayStore::new())
    }

    fn tool_guard(v: &Value, now: &Arc<Mutex<SystemTime>>) -> Guard {
        let tools = json!({"send_email": "routine", "transfer": "routine"});
        let policy = tool_policy(&json!({
            "owner": person(v, "owner").did(), "target": "bank-tool", "tools": tools,
            "keys": v["pins"],
        }))
        .unwrap();
        Guard::with_options(policy, options(now)).unwrap()
    }

    #[test]
    fn the_task_cases_of_the_shared_vector_hold() {
        let v = vector();
        for case in v["task"].as_array().unwrap() {
            let now = Arc::new(Mutex::new(SystemTime::now()));
            let governor = person(&v, "governor");
            let mut check = TaskGrantGuard::new(tool_guard(&v, &now), governor.did());
            if let Some(seconds) = case["maxTaskSeconds"].as_i64() {
                check = check.max_task_seconds(seconds);
            }
            for (tool, argument) in case["amounts"].as_object().into_iter().flatten() {
                check = check.amount(tool, argument.as_str().unwrap());
            }
            if let Some(epochs) = case.get("epochs").cloned() {
                check = check.epochs(move |did| match &epochs[did] {
                    Value::Bool(_) => Err("the source cannot answer".into()),
                    epoch => Ok(epoch.as_u64()),
                });
            }
            for step in case["steps"].as_array().unwrap() {
                *held(&now) = at(step["now"].as_str().unwrap());
                let got = check.check(
                    step["credential"].as_str().unwrap(),
                    step["tool"].as_str().unwrap(),
                    step["arguments"].as_str().unwrap(),
                );
                let want = &step["expect"];
                let name = &case["name"];
                assert_eq!(json!(got.allowed), want["allowed"], "{name}: {got:?}");
                if want["allowed"] == false {
                    assert_eq!(json!(got.reason), want["reason"], "{name}: {got:?}");
                    if !want["detail"].is_null() {
                        assert_eq!(json!(got.detail), want["detail"], "{name}: {got:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_compiled_task_is_checked_at_the_tool() {
        let v = vector();
        let c = &v["compile"];
        let now_text = c["request"]["now"].as_str().unwrap().to_string();
        let now = Arc::new(Mutex::new(at(&now_text)));
        let (governor, worker) = (person(&v, "governor"), person(&v, "worker"));
        let mut request = c["request"].clone();
        request.as_object_mut().unwrap().remove("governor");
        request.as_object_mut().unwrap().remove("now");
        let plan = compile_task(&governor, &request, Some(at(&now_text))).unwrap();
        assert_eq!(plan.sources, c["sources"]);
        assert_eq!(json!(plan.policy_hash), c["policyHash"]);

        let check = TaskGrantGuard::new(tool_guard(&v, &now), governor.did());
        let anchors = &v["signing"]["call"]["anchors"];
        let arguments = r#"{"to_account": "LANDLORD-7", "amount": 1200}"#;
        let sign = |arguments: &str| {
            let options = CallOptions {
                now: Some(at(&now_text)),
                ..CallOptions::default()
            };
            sign_governed_call(
                &worker,
                &plan.grants["transfer"],
                "transfer",
                arguments,
                "bank-tool",
                anchors,
                options,
            )
        };
        assert!(sign(r#"{"to_account": "LANDLORD-7", "amount": 1201}"#).is_err());
        let call = sign(arguments).unwrap().credential.to_string();
        let changed = check.check(
            &call,
            "transfer",
            r#"{"to_account": "EVE", "amount": 1200}"#,
        );
        assert!(!changed.allowed, "{changed:?}");
        let first = check.check(&call, "transfer", arguments);
        assert!(first.allowed, "{first:?}");
        assert_eq!(first.arguments.unwrap()["amount"], 1200);
        let replayed = check.check(&call, "transfer", arguments);
        assert!(!replayed.allowed, "{replayed:?}");
        // The grant's calls run out.
        let mut used = 1;
        loop {
            let call = sign(arguments).unwrap().credential.to_string();
            let next = check.check(&call, "transfer", arguments);
            if !next.allowed {
                assert_eq!(
                    next.detail.as_deref(),
                    Some("the task grant's calls are used up")
                );
                break;
            }
            used += 1;
            assert!(used < 100);
        }
    }

    /// The vector's transfer grant of two calls, checked by a tool whose
    /// guard keeps its marks in `store`, and a way to sign a fresh call.
    fn transfer_tool(
        store: Arc<dyn ReplayStore>,
    ) -> (TaskGrantGuard, impl Fn() -> String + Sync, &'static str) {
        let v = vector();
        let c = &v["compile"];
        let now_text = c["request"]["now"].as_str().unwrap().to_string();
        let now = Arc::new(Mutex::new(at(&now_text)));
        let (governor, worker) = (person(&v, "governor"), person(&v, "worker"));
        let mut request = c["request"].clone();
        request.as_object_mut().unwrap().remove("governor");
        request.as_object_mut().unwrap().remove("now");
        let plan = compile_task(&governor, &request, Some(at(&now_text))).unwrap();
        let tools = json!({"send_email": "routine", "transfer": "routine"});
        let policy = tool_policy(&json!({
            "owner": person(&v, "owner").did(), "target": "bank-tool", "tools": tools,
            "keys": v["pins"],
        }))
        .unwrap();
        let options = options(&now).replay_store(store);
        let check = TaskGrantGuard::new(
            Guard::with_options(policy, options).unwrap(),
            governor.did(),
        );
        let anchors = v["signing"]["call"]["anchors"].clone();
        let grant = plan.grants["transfer"].clone();
        let arguments = r#"{"to_account": "LANDLORD-7", "amount": 1200}"#;
        let sign = move || {
            let options = CallOptions {
                now: Some(at(&now_text)),
                ..CallOptions::default()
            };
            sign_governed_call(
                &worker,
                &grant,
                "transfer",
                arguments,
                "bank-tool",
                &anchors,
                options,
            )
            .unwrap()
            .credential
            .to_string()
        };
        (check, sign, arguments)
    }

    /// The replay key the guard marks for `credential`.
    fn replay_key_of(credential: &str) -> String {
        let credential: Value = serde_json::from_str(credential).unwrap();
        let issuer = credential["issuer"]["id"]
            .as_str()
            .or(credential["issuer"].as_str())
            .unwrap();
        let proofs = match &credential["proof"] {
            Value::Array(proofs) => proofs.clone(),
            proof => vec![proof.clone()],
        };
        let proof = proofs
            .iter()
            .find(|p| p["cryptosuite"] == "eddsa-jcs-2022")
            .unwrap();
        crate::credentials::replay_key(issuer, proof["proofValue"].as_str().unwrap()).unwrap()
    }

    /// The calls a tool still lets through, one fresh credential each.
    fn calls_left(check: &TaskGrantGuard, sign: &dyn Fn() -> String, arguments: &str) -> usize {
        let mut left = 0;
        while check.check(&sign(), "transfer", arguments).allowed {
            left += 1;
            assert!(left < 100);
        }
        left
    }

    #[test]
    fn a_call_refused_after_the_grant_rule_takes_no_call() {
        let store = Arc::new(MemoryReplayStore::new());
        let (check, sign, arguments) = transfer_tool(store.clone());
        // This credential was used already, elsewhere on the same store: the
        // guard's mark refuses it, after the grant's rule said yes.
        let used = sign();
        let far = super::super::seconds(SystemTime::now()) + 3600.0;
        assert!(store
            .check_and_mark(&replay_key_of(&used), far, 0.0)
            .unwrap());
        let refused = check.check(&used, "transfer", arguments);
        assert!(!refused.allowed, "{refused:?}");
        assert_eq!(
            refused.reason.as_deref(),
            Some(crate::guard::REASON_ALREADY_USED)
        );
        // A credential that does not verify is refused too.
        let mut wrong: Value = serde_json::from_str(&sign()).unwrap();
        wrong["credentialSubject"]["intent"]["target"] = json!("other-tool");
        assert!(
            !check
                .check(&wrong.to_string(), "transfer", arguments)
                .allowed
        );
        // The grant still has both of its calls.
        assert_eq!(calls_left(&check, &sign, arguments), 2);
    }

    #[test]
    fn a_call_the_replay_store_cannot_mark_takes_no_call() {
        // A store that cannot mark the guard's key of one credential, and
        // marks every other key.
        struct Fails(MemoryReplayStore, Mutex<String>);
        impl ReplayStore for Fails {
            fn check_and_mark(
                &self,
                key: &str,
                until: f64,
                now: f64,
            ) -> std::result::Result<bool, BoxError> {
                if *held(&self.1) == key {
                    return Err("the store is down".into());
                }
                self.0.check_and_mark(key, until, now)
            }
        }
        let store = Arc::new(Fails(MemoryReplayStore::new(), Mutex::new(String::new())));
        let (check, sign, arguments) = transfer_tool(store.clone());
        let failing = sign();
        *held(&store.1) = replay_key_of(&failing);
        assert!(!check.check(&failing, "transfer", arguments).allowed);
        assert_eq!(calls_left(&check, &sign, arguments), 2);
    }

    #[test]
    fn many_calls_at_once_never_run_past_the_grant() {
        let (check, sign, arguments) = transfer_tool(Arc::new(MemoryReplayStore::new()));
        let credentials: Vec<String> = (0..24).map(|_| sign()).collect();
        let allowed = AtomicU64::new(0);
        let start = std::sync::Barrier::new(credentials.len());
        std::thread::scope(|scope| {
            for credential in &credentials {
                let (check, allowed, start) = (&check, &allowed, &start);
                scope.spawn(move || {
                    start.wait();
                    if check.check(credential, "transfer", arguments).allowed {
                        allowed.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });
        assert_eq!(allowed.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn every_input_of_the_shared_vector_gets_its_level() {
        let v = vector();
        let (owner, governor) = (person(&v, "owner"), person(&v, "governor"));
        let worker = person(&v, "worker");
        for case in v["levels"].as_array().unwrap() {
            let signed = &case["request"]["owner_signature"]["credential"];
            let from = signed["validFrom"]
                .as_str()
                .or_else(|| v["compile"]["request"]["now"].as_str())
                .unwrap();
            let now = Arc::new(Mutex::new(at(from)));
            let policy = input_policy(owner.did(), governor.did(), None, Some(&v["pins"])).unwrap();
            let guard = Guard::with_options(policy, options(&now)).unwrap();
            let got = InputLevels::new(&guard, owner.did())
                .worker_did(worker.did())
                .assign(&case["request"])
                .unwrap();
            assert_eq!(got, case["assignment"], "{}", case["name"]);
        }
    }

    /// A store a test can copy, put back and wipe.
    #[derive(Default, Clone)]
    struct Kept(Arc<Mutex<HashMap<String, String>>>);

    impl LimitStore for Kept {
        fn read(&self, key: &str) -> std::result::Result<Option<String>, BoxError> {
            Ok(held(&self.0).get(key).cloned())
        }

        fn swap(
            &self,
            key: &str,
            old: Option<&str>,
            new: &str,
            _: Option<f64>,
        ) -> std::result::Result<bool, BoxError> {
            let mut all = held(&self.0);
            if all.get(key).map(String::as_str) != old {
                return Ok(false);
            }
            all.insert(key.into(), new.into());
            Ok(true)
        }
    }

    /// One tool, as `AuthorityEpochs` would be, that can also misbehave.
    #[derive(Default)]
    struct Tool {
        held: Option<u64>,
        mode: String,
        published: Vec<u64>,
    }

    fn publish(tool: &Mutex<Tool>, state: &Value) -> std::result::Result<Vec<u64>, BoxError> {
        let epoch = state["credentialSubject"]["authorityEpoch"]
            .as_u64()
            .unwrap();
        let mut tool = held(tool);
        tool.published.push(epoch);
        match tool.mode.as_str() {
            "fail" => Err("down".into()),
            "deaf" => Ok(Vec::new()),
            "stuck" => Ok(tool.held.into_iter().collect()),
            _ => {
                tool.held = tool.held.max(Some(epoch));
                Ok(tool.held.into_iter().collect())
            }
        }
    }

    #[test]
    fn the_epoch_cases_of_the_shared_vector_hold() {
        let v = vector();
        let (governor, worker) = (person(&v, "governor"), person(&v, "worker"));
        for case in v["epoch"].as_array().unwrap() {
            let store = Kept::default();
            let tool = Mutex::new(Tool::default());
            let open = || {
                IssuingEpochs::new(&governor, |state| publish(&tool, state)).store(store.clone())
            };
            let mut issuing = open();
            let mut saved = HashMap::new();
            for (at, step) in case["steps"].as_array().unwrap().iter().enumerate() {
                match step["op"].as_str().unwrap() {
                    "new" => issuing = open(),
                    "mode" => held(&tool).mode = step["mode"].as_str().unwrap().into(),
                    "save" => saved = held(&store.0).clone(),
                    "restore" => *held(&store.0) = saved.clone(),
                    "wipe" => held(&store.0).clear(),
                    op => {
                        let before = held(&tool).published.len();
                        let answer = issuing.drive(op, worker.did(), false).unwrap();
                        let name = format!("{}, step {at}: {answer}", case["name"]);
                        assert_eq!(answer["allowed"], step["ok"], "{name}");
                        if step["ok"] == true {
                            assert_eq!(answer["numbers"]["epoch"], step["epoch"], "{name}");
                        }
                        let published = json!(held(&tool).published[before..]);
                        assert_eq!(published, step["published"], "{name}");
                        let stored = held(&store.0).values().next().cloned();
                        assert_eq!(stored.as_deref(), step["stored"].as_str(), "{name}");
                    }
                }
            }
        }
    }

    /// `person` as a trusted authority: a did:key and its ML-DSA key.
    fn both_keys(person: &AgentIdentity) -> Value {
        json!({ person.did(): {"ed25519": null, "mldsa": person.public_key_mldsa_multikey()} })
    }

    #[test]
    fn a_cancel_after_a_restart_reaches_the_tools_and_a_wrong_key_does_not() {
        let (governor, other) = (
            AgentIdentity::create().unwrap(),
            AgentIdentity::create().unwrap(),
        );
        let worker = "did:web:worker.example";
        let trusted = both_keys(&governor);
        let tool = Arc::new(AuthorityEpochs::new(&trusted).unwrap());
        let store = Arc::new(MemoryLimitStore::new());
        let open = |signer| {
            IssuingEpochs::new(signer, publish_to(vec![tool.clone()])).store(store.clone())
        };
        let first = open(&governor);
        assert_eq!(first.start(worker).unwrap(), 0);
        assert!(first.start(worker).is_err());

        let restarted = open(&governor);
        assert_eq!(restarted.cancel(worker).unwrap(), 1);
        assert_eq!(restarted.read(worker).unwrap(), 1);
        assert_eq!(tool.epoch(worker), Some(1));

        let wrong = open(&other);
        assert!(wrong.start(worker).is_err());
        assert!(wrong.read(worker).is_err());
        assert_eq!(tool.epoch(worker), Some(1));

        let state = end_worker_authority(&governor, worker, 1, 300, None).unwrap();
        assert_eq!(tool.publish(&state.to_string()).unwrap(), 2);
    }

    #[test]
    fn a_wild_answer_is_refused_and_not_remembered() {
        let governor = AgentIdentity::create().unwrap();
        let worker = "did:web:worker.example";
        let tool = Arc::new(AuthorityEpochs::new(&both_keys(&governor)).unwrap());
        let wild = Arc::new(Mutex::new(false));
        let honest = publish_to(vec![tool.clone()]);
        let w = wild.clone();
        let issuing = IssuingEpochs::new(&governor, move |state: &Value| {
            let told = honest(state)?;
            Ok(if *held(&w) {
                vec![(1u64 << 53) - 1]
            } else {
                told
            })
        })
        .store(Arc::new(MemoryLimitStore::new()));
        assert_eq!(issuing.start(worker).unwrap(), 0);
        *held(&wild) = true;
        assert!(issuing.cancel(worker).is_err());
        // The tool answers truly again: the wild number did not stick.
        *held(&wild) = false;
        let epoch = issuing.cancel(worker).unwrap();
        assert!(epoch < 10, "epoch {epoch}");
        assert_eq!(tool.epoch(worker), Some(epoch as i64));
    }

    #[test]
    fn the_decision_record_is_the_shared_one_and_only_its_governor_signs_it() {
        let v = vector();
        let c = &v["record"];
        assert_eq!(build_decision_record(&c["request"]).unwrap(), c["record"]);
        let governor = person(&v, "governor");
        assert!(sign_decision_record(&c["record"], &person(&v, "mallory")).is_err());
        let signed = sign_decision_record(&c["record"], &governor).unwrap();
        let mldsa = governor.public_key_mldsa_multikey().unwrap();
        let check = |record: &Value| {
            let second = SecondSignature::with_key(&mldsa);
            verify_decision_record_with(record, governor.did(), None, second).unwrap()
        };
        assert_eq!(check(&signed), (true, None));
        let no_key = verify_decision_record(&signed, governor.did(), None).unwrap();
        assert_eq!(no_key, (false, Some("mldsa_key_missing".into())));
        let mut changed = signed.clone();
        changed["verdict"] = json!("deny");
        assert!(!check(&changed).0);
    }

    #[test]
    fn the_owner_and_a_peer_sign_what_the_levels_accept() {
        let v = vector();
        let (owner, governor) = (person(&v, "owner"), person(&v, "governor"));
        let now = Arc::new(Mutex::new(SystemTime::now()));
        let content = json!("pay the rent");
        let request = json!({
            "owner_policy": "pay the rent",
            "owner_signature": {"credential":
                sign_owner_request(&owner, &content, governor.did(), 300, None).unwrap()},
        });
        let policy = input_policy(owner.did(), governor.did(), None, Some(&v["pins"])).unwrap();
        let guard = Guard::with_options(policy, options(&now)).unwrap();
        *held(&now) = SystemTime::now();
        let levels = InputLevels::new(&guard, owner.did());
        assert_eq!(levels.assign(&request).unwrap()["denied"], json!([]));
        // The same signature a second time is a replay.
        assert_ne!(levels.assign(&request).unwrap()["denied"], json!([]));
    }
}
