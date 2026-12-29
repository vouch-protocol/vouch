//! A call made for a task, the check at the tool, and the worker's epoch.
//! The reference is `vouch/profiles/governor/calls.py` and `authority.py`
//! (`IssuingEpochs`).

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::argument_rules::{
    call_resource, check_arguments, is_amount, read_arguments, RESERVED_ARGUMENT,
};
use crate::authority_state::MAX_AUTHORITY_EPOCH;
use crate::error::Result;
use crate::guard::{
    DETAIL_FAILED, DETAIL_GRANT_EPOCH, DETAIL_RESOURCE, DETAIL_STORE_UNAVAILABLE,
    REASON_ALREADY_USED, REASON_DID_NOT_VERIFY, REASON_MISMATCH,
};
use crate::limit_record::{self, Stored};
use crate::rule_request::{
    object, optional_text, present, protocol_time, read_json_text, record_text, refuse, refused,
    required, text_member,
};
use crate::task_policy::{
    to_sign, By, AMOUNTS_KEY, ARGUMENTS_KEY, MAX_TASK_SECONDS, MAX_TOOL_CALLS,
};

/// Where a task grant records the worker's authority epoch.
pub(crate) const GRANT_EPOCH_KEY: &str = "delegateeEpoch";

const REASON_AUTHORITY: &str = "authority not fresh";
const DETAIL_NOT_TASK_GRANT: &str = "not signed under a task grant from the governor";
const DETAIL_ARGUMENTS: &str = "arguments outside the task grant";
const DETAIL_AMOUNT: &str = "intent.amount does not match the amount argument";
const DETAIL_CALLS: &str = "the task grant's calls are used up";
const DETAIL_RESERVED: &str = "the argument name 'credential' is reserved";
const DETAIL_NOT_CANONICAL: &str = "arguments cannot be canonicalized";
const NOTE_ENDED: &str = "the credential ended while it was being checked";

const WORKER_UNKNOWN: &str = "worker_unknown";
const NOT_CONFIRMED: &str = "epoch_not_confirmed";
const NO_EPOCH: &str = "no_issuing_epoch";
const USED_UP: &str = "epochs_used_up";
const PUBLISH_FAILED: &str = "publish_failed";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    DETAIL_NOT_TASK_GRANT,
    DETAIL_ARGUMENTS,
    DETAIL_AMOUNT,
    DETAIL_CALLS,
    DETAIL_RESERVED,
    WORKER_UNKNOWN,
    NOT_CONFIRMED,
    NO_EPOCH,
    USED_UP,
    PUBLISH_FAILED,
];

// The keys every language writes, so tools that share a replay store share
// the counts.
const COUNTED: &str = "tool-governor:counted:";
const USES: &str = "tool-governor:uses:";
const SLOT: &str = "tool-governor:use:";

/// How far ahead of the governor's own record a tool's answer may be and
/// still move it.
const CATCH_UP: u64 = 1_000_000;

/// A step that also carries `heard`: the highest epoch the tools answered,
/// once this rule has taken it (not far ahead, not past the last epoch). The
/// host remembers it as `seen`. An answer the rule refuses is never
/// remembered, so one tool that answers a wild number cannot use up the
/// worker's epochs for every later cancel.
fn heard(mut step: Value, high: u64) -> Value {
    step["heard"] = json!(high);
    step
}
/// How many times one cancel or start publishes before it gives up.
const ROUNDS: u64 = 3;

/// The task grant's own policy.
fn task_policy_of(grant: &Value) -> Option<&Value> {
    let last = match grant {
        Value::Array(grants) => grants.last()?,
        one => one,
    };
    last.get("credentialSubject")?.get("intent")?.get("policy")
}

fn entry<'a>(policy: Option<&'a Value>, key: &str, tool: &str) -> Option<&'a Value> {
    policy?.get(key)?.get(tool).filter(|v| !v.is_null())
}

/// `governor.prepareCall`: the call a worker signs under its tool's task
/// grant chain, with its Reasoned Action Proof, both left to sign.
///
/// `{"fn", "grant": text, "tool", "arguments": text, "target", "anchors",
/// "did", "now", "validSeconds"?, "sealed"?, "escrowReceipt"?: text,
/// "signNow"?, "verificationMethod"?, "documents"?}` to `{"resource",
/// "intent", "prepared", "signingInput", "reasonedAction": {"prepared",
/// "signingInput"}}`. With `sealed` and no receipt yet the answer is
/// `{"next": "seal", "agentDid", "committedDigest"}`: deposit it in the
/// escrow and ask again with the receipt, the same `now`, and `signNow`, the
/// time after the deposit. A call that breaks the grant's rules is an error.
pub(crate) fn prepare_call_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "grant",
            "tool",
            "arguments",
            "target",
            "anchors",
            "did",
            "now",
            "validSeconds",
            "sealed",
            "escrowReceipt",
            "signNow",
            "verificationMethod",
            "documents",
        ],
    )?;
    let mut by = By::read(m, "did")?;
    let tool = text_member(m, "tool")?;
    let arguments = read_arguments(text_member(m, "arguments")?)
        .ok_or_else(|| refused("the arguments are not a JSON object with one exact form"))?;
    if arguments.contains_key(RESERVED_ARGUMENT) {
        return refuse(DETAIL_RESERVED);
    }
    let (resource, _) = call_resource(&arguments);
    let grant = record_text(m, "grant")?.ok_or_else(|| refused("grant is required"))?;
    let policy = task_policy_of(&grant);
    if let Some(problem) = check_arguments(entry(policy, ARGUMENTS_KEY, tool), &arguments) {
        return refuse(format!(
            "{tool}: the arguments are outside the task grant ({problem})"
        ));
    }
    let mut intent = json!({
        "action": tool, "target": text_member(m, "target")?, "resource": resource,
    });
    if let Some(name) = entry(policy, AMOUNTS_KEY, tool) {
        let name = name.as_str().unwrap_or_default();
        let amount = arguments
            .get(name)
            .filter(|a| is_amount(a))
            .ok_or_else(|| {
                refused(format!(
                    "{tool}.{name}: the amount must be a number of zero or more"
                ))
            })?;
        intent["amount"] = amount.clone();
    } else if policy.and_then(|p| p.get("maxSpend")).is_some() {
        intent["amount"] = json!(0);
    }
    let anchors = required(m, "anchors")?
        .as_array()
        .ok_or_else(|| refused("anchors must be a list"))?;
    let justification = crate::reasoning::build_justification(&intent, anchors, None)?;
    let valid_seconds = match present(m, "validSeconds") {
        None => 60,
        Some(v) => v
            .as_i64()
            .filter(|s| *s > 0)
            .ok_or_else(|| refused("validSeconds must be a whole number above zero"))?,
    };
    let receipt = record_text(m, "escrowReceipt")?;
    let sealed = present(m, "sealed") == Some(&Value::Bool(true));
    if sealed && receipt.is_none() {
        return Ok(json!({
            "next": "seal",
            "agentDid": by.did,
            "committedDigest": crate::reasoning::justification_digest(&justification)?,
        }));
    }
    // The action is signed no earlier than the escrow's own time, so it never
    // looks done before it was sealed.
    let moment = by.now_ns;
    if present(m, "signNow").is_some() {
        let (_, later) = protocol_time(m, "signNow")?;
        by.now_ns = later;
        by.now = crate::issuance::format_protocol_time(later)?;
    }
    let mut act_at = by.now_ns;
    let mut sealed_at = None;
    if let Some(receipt) = &receipt {
        let deposited = receipt["credentialSubject"]["depositedAt"]
            .as_str()
            .and_then(|t| crate::time::parse_protocol_time_ns(t).ok())
            .ok_or_else(|| refused("the escrow receipt has no readable depositedAt"))?;
        act_at = act_at.max(deposited);
        sealed_at = Some(crate::issuance::format_protocol_time(
            moment.min(deposited),
        )?);
    }
    let act_at = crate::issuance::format_protocol_time(act_at)?;
    let mut credential = by.credential(&intent, valid_seconds, Some(&grant), Some(&act_at))?;
    let block = crate::trust_levels::justification_block(
        &by,
        &intent,
        &justification,
        receipt.clone(),
        sealed_at.clone(),
        &act_at,
    )?;
    credential["credentialSubject"]["justification"] = block;
    let mut out = to_sign(credential, &by.method, &by.created()?)?;
    let mut options = crate::reasoning::SignReasonedActionOptions::new();
    options.escrow_receipt = receipt;
    options.sealed_at = sealed_at;
    let reasoned = crate::reasoning::sign_reasoned_action_with(
        None,
        &by.did,
        &by.method,
        &intent,
        &justification,
        &act_at,
        &crate::issuance::new_credential_id()?,
        &options,
        None,
    )?;
    out["reasonedAction"] = to_sign(reasoned, &by.method, &by.created()?)?;
    out["intent"] = intent;
    out["resource"] = json!(resource);
    Ok(out)
}

/// A finished answer of the check at the tool.
fn verdict(reason: &str, detail: Option<&str>, note: Option<String>) -> Value {
    json!({"allowed": false, "reason": reason, "detail": detail, "note": note})
}

fn done(reason: &str, detail: &str, note: Option<String>) -> Value {
    limit_record::done(verdict(reason, Some(detail), note))
}

/// A value as an epoch: a whole number from 0 to 2^53 - 1. `3.0` reads as 3.
fn epoch_value(value: &Value) -> Option<u64> {
    let f = value.as_f64()?;
    (f >= 0.0 && f.fract() == 0.0 && f <= MAX_AUTHORITY_EPOCH as f64).then_some(f as u64)
}

/// The guard's grant-epoch rule on the verified chain's `(delegate, intent)`
/// pairs, root first. `known` holds what the host's source said for each DID:
/// a number, null when it knows none, false when it could not say.
fn grant_epoch_problem(links: &[&Value], known: &Map<String, Value>) -> Option<String> {
    for (i, intent) in links.iter().enumerate().rev() {
        let last = i + 1 == links.len();
        let note = |code: &str, more: &[String]| {
            let place = (!last).then(|| format!("link={i}"));
            let parts: Vec<String> = place.into_iter().chain(more.iter().cloned()).collect();
            Some(match parts.is_empty() {
                true => code.to_string(),
                false => format!("{code}:{}", parts.join(",")),
            })
        };
        let recorded = match intent.get(GRANT_EPOCH_KEY) {
            None if last => return note("grant_epoch_missing", &[]),
            None => continue,
            Some(v) => match epoch_value(v) {
                Some(epoch) => epoch,
                None => return note("grant_epoch_malformed", &[]),
            },
        };
        let Some(did) = intent["delegatee"].as_str().filter(|d| !d.is_empty()) else {
            return note("authority_epoch_unknown", &[]);
        };
        let current = match known.get(did) {
            Some(Value::Bool(false)) => return note("epoch_source_failed", &[]),
            other => match other.and_then(epoch_value) {
                Some(current) => current,
                None => return note("authority_epoch_unknown", &[]),
            },
        };
        let both = [format!("grant={recorded}"), format!("current={current}")];
        match recorded.cmp(&current) {
            core::cmp::Ordering::Less => return note("grant_epoch_stale", &both),
            core::cmp::Ordering::Greater => return note("grant_epoch_ahead", &both),
            core::cmp::Ordering::Equal => {}
        }
    }
    None
}

/// The last moment a credential or a grant counts: the earlier of its
/// `validUntil` and the `expires` of its proofs.
fn earliest_end(held: &Value) -> Option<i128> {
    let time = |v: &Value| crate::time::parse_protocol_time_ns(v.as_str()?).ok();
    let mut end = time(held.get("validUntil")?)?;
    let proofs = match held.get("proof") {
        Some(Value::Array(proofs)) => proofs.iter().collect(),
        Some(one) => vec![one],
        None => Vec::new(),
    };
    for proof in proofs {
        if let Some(expires) = proof.get("expires") {
            end = end.min(time(expires)?);
        }
    }
    Some(end)
}

fn window_of(grant: &Value) -> Option<(i128, i128)> {
    let time = |name: &str| crate::time::parse_protocol_time_ns(grant.get(name)?.as_str()?).ok();
    Some((time("validFrom")?, time("validUntil")?))
}

/// The task grant's `rate.limit`, when its rate is well formed and its window
/// covers the grant's lifetime.
fn limit_of(intent: &Value, start: i128, end: i128) -> Option<i64> {
    let rate = intent.get("rate")?;
    let limit = rate.get("limit")?.as_i64()?;
    if !(1..=MAX_TOOL_CALLS).contains(&limit) {
        return None;
    }
    let window = crate::attenuation::parse_duration_seconds(rate.get("window")?.as_str()?).ok()?;
    (i128::from(window) * 1_000_000_000 >= end - start).then_some(limit)
}

/// `governor.task`: what the check at the tool adds after the guard.
///
/// First, before the guard: `{"fn", "tool", "arguments": text}` to `{"next":
/// "call", "resource", "logArgs"}`, the resource the guard must be given.
///
/// Then, in the guard's last hook, with the credential text the guard just
/// verified and never any other: `{"fn", "tool", "arguments", "credential":
/// text, "governor", "now", "clockSkewSeconds"?, "maxTaskSeconds"?,
/// "amounts"?: {tool: argument}, "epochs"?: {did: number | null | false}}`.
/// Answers:
/// - `{"next": "done", "answer": {"allowed": false, "reason", "detail",
///   "note"}}`: refused, nothing to mark.
/// - `{"next": "epochs", "dids"}`: ask the epoch source about these, add
///   them to `epochs`, and ask again.
/// - `{"next": "mark", "endsAt", "counted": {key, expiresAt}, "use": {key,
///   limit, expiresAt}, "slots": [{key, expiresAt}], "ifAllowed",
///   "ifReplayed", "ifUsedUp", "ifEnded", "ifFailed"}`.
pub(crate) fn task_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "tool",
            "arguments",
            "credential",
            "governor",
            "now",
            "clockSkewSeconds",
            "maxTaskSeconds",
            "amounts",
            "epochs",
        ],
    )?;
    let tool = text_member(m, "tool")?;
    let Some(arguments) = read_arguments(text_member(m, "arguments")?) else {
        return Ok(done(
            REASON_MISMATCH,
            DETAIL_NOT_CANONICAL,
            Some("ValueError".into()),
        ));
    };
    if arguments.contains_key(RESERVED_ARGUMENT) {
        return Ok(done(REASON_MISMATCH, DETAIL_RESERVED, None));
    }
    let (resource, log_args) = call_resource(&arguments);
    if !m.contains_key("credential") {
        return Ok(json!({"next": "call", "resource": resource, "logArgs": log_args}));
    }

    let failed = |note: Option<String>| done(REASON_DID_NOT_VERIFY, DETAIL_FAILED, note);
    let not_task = |note: Option<&str>| {
        done(
            REASON_MISMATCH,
            DETAIL_NOT_TASK_GRANT,
            note.map(String::from),
        )
    };
    let governor = text_member(m, "governor")?;
    if governor.is_empty() {
        return refuse("governor is required");
    }
    let (now, now_ns) = protocol_time(m, "now")?;
    let skew = match present(m, "clockSkewSeconds") {
        None => 30,
        Some(v) => crate::time::clock_skew_from_json(v)?,
    };
    let max_task = match present(m, "maxTaskSeconds") {
        None => MAX_TASK_SECONDS,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| refused("maxTaskSeconds must be a whole number"))?,
    };
    let Ok(credential) = read_json_text(text_member(m, "credential")?) else {
        return Ok(failed(None));
    };
    let claimed = &credential["credentialSubject"]["intent"];
    if claimed["resource"] != resource.as_str() || claimed["action"] != tool {
        return Ok(done(REASON_MISMATCH, DETAIL_RESOURCE, None));
    }

    // The grants of the chain, each read from the signed grant itself.
    let chain: Option<Vec<&Value>> = credential["credentialSubject"]["delegationChain"]
        .as_array()
        .and_then(|links| {
            links
                .iter()
                .map(|l| l.get("parentCredential").filter(|g| g.is_object()))
                .collect()
        });
    let Some((grants, task)) = chain.as_ref().and_then(|c| c.last().map(|last| (c, *last))) else {
        return Ok(not_task(None));
    };
    let Some((start, end)) = window_of(task) else {
        return Ok(not_task(None));
    };
    if crate::decision::issuer_did(task) != Some(governor)
        || end - start > i128::from(max_task) * 1_000_000_000
    {
        return Ok(not_task(None));
    }
    let intent = &task["credentialSubject"]["intent"];
    let policy = intent.get("policy");

    if let Some(known) = present(m, "epochs") {
        let known = known
            .as_object()
            .ok_or_else(|| refused("epochs maps a DID to its epoch"))?;
        let intents: Vec<&Value> = grants
            .iter()
            .map(|g| &g["credentialSubject"]["intent"])
            .collect();
        let mut wanted: Vec<&str> = Vec::new();
        for (i, intent) in intents.iter().enumerate() {
            let counts = i + 1 == intents.len() || intent.get(GRANT_EPOCH_KEY).is_some();
            if let Some(did) = intent["delegatee"].as_str() {
                if counts && !did.is_empty() && !known.contains_key(did) && !wanted.contains(&did) {
                    wanted.push(did);
                }
            }
        }
        if !wanted.is_empty() {
            return Ok(json!({"next": "epochs", "dids": wanted}));
        }
        if let Some(problem) = grant_epoch_problem(&intents, known) {
            return Ok(done(REASON_AUTHORITY, DETAIL_GRANT_EPOCH, Some(problem)));
        }
    }

    if let Some(problem) = check_arguments(entry(policy, ARGUMENTS_KEY, tool), &arguments) {
        return Ok(done(REASON_MISMATCH, DETAIL_ARGUMENTS, Some(problem)));
    }

    // The amount argument: the grant's word and the tool's own.
    let mut names: Vec<&Value> = entry(policy, AMOUNTS_KEY, tool).into_iter().collect();
    if let Some(amounts) = present(m, "amounts") {
        let amounts = amounts
            .as_object()
            .filter(|a| a.values().all(Value::is_string))
            .ok_or_else(|| refused("amounts maps tool names to argument names"))?;
        names.extend(amounts.get(tool));
    }
    if let Some(first) = names.first() {
        let problem = if names.iter().any(|n| n != first) {
            Some("amount_argument_differs")
        } else {
            let stated = claimed.get("amount");
            let given = first.as_str().and_then(|n| arguments.get(n));
            match stated.filter(|s| is_amount(s)) {
                None if stated.is_none() => Some("amount_missing"),
                None => Some("amount_malformed"),
                Some(stated) => {
                    let same = given
                        .is_some_and(|g| is_amount(g) && crate::attenuation::json_equal(stated, g));
                    (!same).then_some("amount_differs")
                }
            }
        };
        if let Some(problem) = problem {
            return Ok(done(REASON_MISMATCH, DETAIL_AMOUNT, Some(problem.into())));
        }
    }

    let Some(limit) = limit_of(intent, start, end) else {
        return Ok(not_task(Some("rate")));
    };
    let skew_ns = i128::from(skew) * 1_000_000_000;
    let ends = core::iter::once(&credential)
        .chain(grants.iter().copied())
        .map(earliest_end)
        .try_fold(i128::MAX, |a, b| b.map(|b| a.min(b)));
    let Some(ends) = ends.map(|e| e + skew_ns).filter(|e| *e >= now_ns) else {
        return Ok(failed(Some(NOTE_ENDED.into())));
    };
    let replay = match crate::decision::replay_identity(&credential, now, skew, 86_400.0) {
        Ok(replay) => replay,
        Err(_) => return Ok(failed(None)),
    };
    let digest = crate::grant_chain::grant_digest(task).map_err(|_| refused("unreadable grant"))?;
    // The count lasts as long as a replay entry for the grant, plus a minute.
    let keep =
        (end.div_euclid(1000) as f64) / 1e6 + crate::time::MAX_CLOCK_SKEW_SECONDS as f64 + 60.0;
    let uses = format!("{USES}{digest}");
    let slots: Vec<Value> = (0..limit)
        .map(|i| {
            let named = crate::jcs::canonicalize(&json!([uses, i]));
            let hex: String = Sha256::digest(named)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            json!({"key": format!("{SLOT}{hex}"), "expiresAt": keep})
        })
        .collect();
    Ok(json!({
        "next": "mark",
        "endsAt": crate::decision::format_time_micros(ends)?,
        "counted": {"key": format!("{COUNTED}{}", replay.key), "expiresAt": replay.expires_at},
        "use": {"key": uses, "limit": limit, "expiresAt": keep},
        "slots": slots,
        "ifAllowed": {"allowed": true, "reason": null, "detail": null, "note": null},
        "ifReplayed": verdict(REASON_ALREADY_USED, None, None),
        "ifUsedUp": verdict(REASON_MISMATCH, Some(DETAIL_CALLS), Some(format!("limit={limit}"))),
        "ifEnded": verdict(REASON_DID_NOT_VERIFY, Some(DETAIL_FAILED), Some(NOTE_ENDED.into())),
        "ifFailed": verdict(REASON_DID_NOT_VERIFY, Some(DETAIL_STORE_UNAVAILABLE), None),
    }))
}

// ---------------------------------------------------------------------------
// The worker's epoch
// ---------------------------------------------------------------------------

/// The record of one worker, as every language writes it.
#[derive(Clone, Copy, PartialEq)]
struct Held {
    n: u64,
    epoch: u64,
    open: bool,
    /// The highest epoch a tool said it holds.
    told: Option<u64>,
}

fn whole(value: &Value) -> Option<u64> {
    value.as_u64().filter(|v| *v <= i64::MAX as u64)
}

fn read_held(text: &str, key: &str) -> Option<Held> {
    let record = limit_record::read(text, key)?;
    let f = &record.fields;
    let told = match f.get("told")? {
        Value::Null => None,
        v => Some(whole(v)?),
    };
    let held = Held {
        n: record.n,
        epoch: whole(f.get("epoch")?).filter(|e| *e <= MAX_AUTHORITY_EPOCH as u64)?,
        open: f.get("open")?.as_bool()?,
        told,
    };
    (f.len() == 6).then_some(held)
}

fn record_of(key: &str, n: u64, epoch: u64, open: bool, told: Option<u64>) -> Option<String> {
    let mut fields = Map::new();
    fields.insert("epoch".into(), json!(epoch));
    fields.insert("open".into(), json!(open));
    fields.insert("told".into(), json!(told));
    limit_record::write(key, n, fields)
}

/// One request of the epoch rule.
struct Epoch<'a> {
    request: &'a Map<String, Value>,
    op: &'a str,
    key: String,
    governor: &'a str,
    worker: &'a str,
    /// True while a failure means a cancel that may not be stored.
    unstored: bool,
}

impl Epoch<'_> {
    fn answer(&self, reason: Option<&str>, epoch: Option<u64>) -> Value {
        let reasons: Vec<&str> = reason.into_iter().collect();
        let numbers = epoch.map(|e| json!({ "epoch": e }));
        let mut answer = limit_record::answer(&reasons, numbers);
        answer["unstored"] = json!(self.unstored && reason.is_some());
        answer
    }

    fn done(&self, reason: &str) -> Value {
        limit_record::done(self.answer(Some(reason), None))
    }

    /// The record, or the answer that gets it read.
    fn held(&self, state: Option<&Value>) -> Result<core::result::Result<Option<Held>, Value>> {
        Ok(
            match limit_record::stored(&Value::Object(self.request.clone()), &self.key)? {
                Stored::NotRead => {
                    let failed = self.answer(Some(limit_record::UNAVAILABLE), None);
                    let mut ask = limit_record::ask_read(&self.key, failed);
                    if let Some(state) = state {
                        ask["state"] = state.clone();
                    }
                    Err(ask)
                }
                Stored::Nothing => Ok(None),
                Stored::NotText => Err(self.done(limit_record::UNREADABLE)),
                Stored::Text(text) => match read_held(text, &self.key) {
                    Some(held) => Ok(Some(held)),
                    None => Err(self.done(limit_record::UNREADABLE)),
                },
            },
        )
    }

    /// Write the record, then go on with `next`: a finished answer
    /// (`ifSwapped`) or a state to ask again with (`then`).
    fn swap(
        &self,
        old: Option<Held>,
        epoch: u64,
        open: bool,
        told: Option<u64>,
        next: core::result::Result<Value, Value>,
    ) -> Value {
        let n = old.map_or(1, |h| h.n + 1);
        let Some(new) = record_of(&self.key, n, epoch, open, told) else {
            return self.done(limit_record::FULL);
        };
        let old = old.and_then(|h| record_of(&self.key, h.n, h.epoch, h.open, h.told));
        let mut out = json!({
            "next": "swap", "key": self.key, "old": old, "new": new, "keepUntil": null,
            "ifFailed": self.answer(Some(limit_record::UNAVAILABLE), None),
            "ifBusy": self.answer(Some(limit_record::BUSY), None),
        });
        match next {
            Ok(answer) => out["ifSwapped"] = answer,
            Err(state) => out["then"] = state,
        }
        out
    }

    /// The signed state of one epoch is to be made and published.
    fn publish(&self, epoch: u64, state: Value) -> Result<Value> {
        let m = self.request;
        let (_, now) = protocol_time(m, "now")?;
        let valid = match present(m, "validSeconds") {
            None => 300,
            Some(v) => v
                .as_i64()
                .filter(|s| (1..=i64::from(i32::MAX)).contains(s))
                .ok_or_else(|| refused("validSeconds must be a whole number above zero"))?,
        };
        let from = crate::issuance::format_protocol_time(now)?;
        let until = crate::issuance::format_protocol_time(now + i128::from(valid) * 1_000_000_000)?;
        let credential = crate::authority_state::build_authority_state(
            &crate::authority_state::BuildAuthorityStateOptions {
                issuer_did: self.governor.into(),
                credential_id: crate::issuance::new_credential_id()?,
                authority_epoch: epoch as i64,
                status: crate::authority_state::STATUS_ACTIVE.into(),
                valid_from: from.clone(),
                valid_until: until,
                subject_did: Some(self.worker.into()),
            },
        )?;
        let method = match optional_text(m, "verificationMethod")? {
            Some(method) => method.to_string(),
            None => crate::verification_method::ed25519_method(self.governor),
        };
        let mut out = to_sign(credential, &method, &from)?;
        out["next"] = json!("publish");
        out["epoch"] = json!(epoch);
        out["state"] = state;
        Ok(out)
    }

    /// What the publisher answered: the epoch each tool holds, None when it
    /// did not say, or the refusal.
    fn published(&self) -> Result<Option<core::result::Result<Option<Vec<u64>>, Value>>> {
        let Some(published) = present(self.request, "published") else {
            return Ok(None);
        };
        let p = object(published, &["told", "failed"])?;
        if present(p, "failed").is_some_and(|f| f != &Value::Bool(false)) {
            return Ok(Some(Err(self.done(PUBLISH_FAILED))));
        }
        let told = present(p, "told")
            .and_then(Value::as_array)
            .filter(|t| !t.is_empty())
            .and_then(|t| {
                t.iter()
                    .map(|v| whole(v).filter(|e| *e <= MAX_AUTHORITY_EPOCH as u64))
                    .collect()
            });
        Ok(Some(Ok(told)))
    }

    /// Store the epoch to publish next.
    fn store_next(&self, unsure: bool) -> Result<Value> {
        let m = self.request;
        let held = match self.held(None)? {
            Ok(held) => held,
            Err(answer) => return Ok(answer),
        };
        let deliver = |epoch: u64, known: bool, cancelling: bool| {
            json!({"phase": "deliver", "epoch": epoch, "known": known,
                   "cancelling": cancelling, "round": 0})
        };
        let Some(held) = held else {
            if self.op == "cancel" {
                return Ok(self.done(WORKER_UNKNOWN));
            }
            return Ok(self.swap(None, 0, false, None, Err(deliver(0, true, false))));
        };
        let told = held.told.unwrap_or(0);
        if self.op == "start" && !unsure {
            // Publish the stored epoch again and leave the record as it is.
            let lower = held.told.is_some_and(|t| t < held.epoch);
            let known = held.open || lower || held.epoch == 0;
            return self.publish(held.epoch, deliver(held.epoch, known, false));
        }
        let seen = present(m, "seen").map(|v| {
            whole(v).ok_or_else(|| refused("seen must be a whole number of zero or more"))
        });
        let seen = seen.transpose()?;
        // This object has not heard the tools yet, or has heard more than the
        // store says: the store may have gone back to an older copy.
        let ask = seen.is_none_or(|s| held.epoch.max(told) < s);
        let epoch = held.epoch.max(told).max(seen.unwrap_or(0)) + 1;
        if epoch > MAX_AUTHORITY_EPOCH as u64 {
            return Ok(self.done(USED_UP));
        }
        let copied = present(m, "storeCopied") == Some(&Value::Bool(true));
        let known = held.told.is_some() && !copied;
        let next = match held.told {
            Some(told) if known && ask => {
                json!({"phase": "ask", "epoch": epoch, "told": told, "cancelling": true})
            }
            _ => deliver(epoch, known, true),
        };
        Ok(self.swap(Some(held), epoch, false, held.told, Err(next)))
    }

    /// Ask the tools what they hold before going past it.
    fn past_the_tools(&self, state: &Value, epoch: u64) -> Result<Value> {
        let told = state["told"]
            .as_u64()
            .ok_or_else(|| refused("state is not one this rule gave"))?;
        let answers = match self.published()? {
            None => return self.publish(told, state.clone()),
            Some(Err(refusal)) => return Ok(refusal),
            Some(Ok(None)) => return Ok(self.done(NOT_CONFIRMED)),
            Some(Ok(Some(answers))) => answers,
        };
        let high = answers.into_iter().max().unwrap_or(0);
        let held = match self.held(Some(state))? {
            Ok(Some(held)) => held,
            Ok(None) => return Ok(self.done(limit_record::UNAVAILABLE)),
            Err(answer) => return Ok(answer),
        };
        if high.saturating_sub(held.epoch) > CATCH_UP {
            return Ok(self.done(NOT_CONFIRMED));
        }
        let deliver = |epoch: u64| {
            json!({"phase": "deliver", "epoch": epoch, "known": true,
                   "cancelling": true, "round": 0})
        };
        if high != epoch && high <= held.epoch {
            // Every epoch the tools hold is one stored here. The record stays
            // as it is, and this cancel's epoch is published next.
            return Ok(heard(self.publish(epoch, deliver(epoch))?, high));
        }
        let higher = high.max(held.epoch) + 1;
        if higher > MAX_AUTHORITY_EPOCH as u64 {
            return Ok(self.done(USED_UP));
        }
        let seen = high.max(held.told.unwrap_or(0));
        let step = self.swap(Some(held), higher, false, Some(seen), Err(deliver(higher)));
        Ok(heard(step, high))
    }

    /// Publish an epoch, and open it once the tools hold it.
    fn deliver(&self, state: &Value, epoch: u64) -> Result<Value> {
        let flag = |name: &str| state[name] == Value::Bool(true);
        let cancelling = self.op == "cancel" || flag("cancelling");
        let known = flag("known");
        let round = state["round"].as_u64().unwrap_or(ROUNDS);
        let told = match self.published()? {
            None => return self.publish(epoch, state.clone()),
            Some(Err(refusal)) => return Ok(refusal),
            Some(Ok(told)) => told,
        };
        if told.is_none() && cancelling {
            return Ok(self.done(NOT_CONFIRMED));
        }
        let low = told.as_ref().and_then(|t| t.iter().min().copied());
        let high = told.as_ref().and_then(|t| t.iter().max().copied());
        let (low, high) = (low.unwrap_or(epoch), high.unwrap_or(epoch));
        let held = match self.held(Some(state))? {
            Ok(Some(held)) => held,
            Ok(None) => return Ok(self.done(limit_record::UNAVAILABLE)),
            Err(answer) => return Ok(answer),
        };
        if high.saturating_sub(held.epoch) > CATCH_UP {
            return Ok(self.done(NOT_CONFIRMED));
        }
        let seen = match told {
            Some(_) => Some(high.max(held.told.unwrap_or(0))),
            None => held.told,
        };
        if low < epoch || (known && high <= held.epoch) {
            let open = held.open || (held.epoch == epoch && low >= epoch);
            // A start issues under what the store holds now; a cancel has
            // ended everything before the epoch the tools just took.
            let answer = if low < epoch || (self.op == "start" && !open) {
                self.answer(Some(NOT_CONFIRMED), None)
            } else if self.op == "start" {
                self.answer(None, Some(held.epoch))
            } else {
                self.answer(None, Some(epoch))
            };
            let step = if (open, seen) == (held.open, held.told) {
                limit_record::done(answer)
            } else {
                self.swap(Some(held), held.epoch, open, seen, Ok(answer))
            };
            return Ok(match told {
                Some(_) => heard(step, high),
                None => step,
            });
        }
        let higher = held.epoch.max(high) + 1;
        if higher > MAX_AUTHORITY_EPOCH as u64 {
            return Ok(self.done(USED_UP));
        }
        let next = json!({"phase": "deliver", "epoch": higher, "known": true,
                          "cancelling": cancelling, "round": round + 1});
        let next = if round + 1 >= ROUNDS {
            Ok(self.answer(Some(NOT_CONFIRMED), None))
        } else {
            Err(next)
        };
        let step = self.swap(Some(held), higher, false, seen, next);
        Ok(match told {
            Some(_) => heard(step, high),
            None => step,
        })
    }
}

/// `governor.epoch`: start, cancel or read a worker's epoch. The epoch is
/// stored before it is published, and a cancel is allowed only once the
/// publisher said every tool holds the new epoch.
///
/// `{"fn", "op": "read" | "start" | "cancel", "governor", "worker", "now",
/// "seen"?, "cancelUnsure"?, "storeCopied"?, "validSeconds"?,
/// "verificationMethod"?, "stored"?, "state"?, "published"?: {"told": [n,
/// ...] | null} | {"failed": true}}`. Answers `read`, `swap` and `done` as the
/// other limits do, and `{"next": "publish", "epoch", "prepared",
/// "signingInput", "state"}`: sign, `attach`, publish, and ask again with
/// `state` and `published`. A `swap` with `then` and no `ifSwapped` means: when
/// it wrote, ask again with `state` set to `then`. A step that carries
/// `heard` (a whole number) took the tools' answer: the host keeps the highest
/// `heard` per worker and sends it back as `seen` on its next start or cancel.
pub(crate) fn epoch_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "op",
            "governor",
            "worker",
            "now",
            "seen",
            "cancelUnsure",
            "storeCopied",
            "validSeconds",
            "verificationMethod",
            "stored",
            "state",
            "published",
        ],
    )?;
    let op = text_member(m, "op")?;
    if !["read", "start", "cancel"].contains(&op) {
        return refuse("op must be read, start or cancel");
    }
    let governor = text_member(m, "governor")?;
    let worker = text_member(m, "worker")?;
    crate::issuance::check_issuer(governor)?;
    if worker.is_empty() {
        return refuse("worker is required");
    }
    let unsure = present(m, "cancelUnsure") == Some(&Value::Bool(true));
    let state = present(m, "state");
    let mut rule = Epoch {
        request: m,
        op,
        key: limit_record::key("epoch", &json!({"governor": governor, "worker": worker})),
        governor,
        worker,
        unstored: state.is_none() && (op == "cancel" || (op == "start" && unsure)),
    };
    if op == "read" {
        rule.unstored = false;
        return Ok(match rule.held(None)? {
            Err(answer) => answer,
            Ok(Some(held)) if held.open && !unsure => {
                limit_record::done(rule.answer(None, Some(held.epoch)))
            }
            Ok(_) => rule.done(NO_EPOCH),
        });
    }
    let Some(state) = state else {
        return rule.store_next(unsure);
    };
    let epoch = state["epoch"]
        .as_u64()
        .filter(|e| *e <= MAX_AUTHORITY_EPOCH as u64)
        .ok_or_else(|| refused("state is not one this rule gave"))?;
    match state["phase"].as_str() {
        Some("ask") => rule.past_the_tools(state, epoch),
        Some("deliver") => rule.deliver(state, epoch),
        _ => refuse("state is not one this rule gave"),
    }
}
