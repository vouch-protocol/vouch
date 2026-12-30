//! The guard's job step, in one order for every language.
//!
//! A call under a job card goes through five steps, always in this order:
//!
//! 1. **check**: the card's lines, on the verified credential;
//! 2. **mark**: the host marks the credential used in its replay store;
//! 3. **late**: the host runs its late checks again, on its own clock;
//! 4. **take**: the host asks its job store to take the counts (or, for a free
//!    call, to say whether the job was stopped);
//! 5. **answer**: the decision, from the check and what the store said.
//!
//! The order is the point. A call that the card refuses spends no replay
//! mark, and a call that anything else refuses takes no slot and spends no
//! owner's yes. The host never chooses the order: it asks `job.guard` what
//! to do next, does it, and asks again with what it did.
//!
//! The store sits behind one small interface, the same in every language:
//! `take(check, arguments, now)` for a limited or ask-first call and
//! `free(check)` for a free one. A memory store keeps what `job.takeStep`
//! says to keep; a folder store calls `job.storeTake` and `job.storeFree`.
//! Either way the core decides.

use crate::prelude::*;

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::job::{self, reason_for, CODE_OUTSIDE};
use crate::rule_request::object;

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

/// What the host does next for a call under a job card.
#[derive(Debug, PartialEq)]
pub(crate) enum Next {
    /// The call is not under a job card: the host goes on its own way.
    NotAJob,
    /// Mark the credential used. A refusal from the replay store ends the call.
    Mark,
    /// Run the late checks again. A refusal from them ends the call.
    Late,
    /// Ask the store. `store` is `take` or `free`.
    Take { store: &'static str },
    /// The answer: `{allowed, code?, reason?, detail?}`.
    Done(Value),
}

/// What the host has done so far for this call.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Done<'a> {
    pub marked: bool,
    pub late: bool,
    pub taken: Option<&'a Value>,
}

/// The check's refusal, as an answer, when it refused.
fn refused_answer(checked: &Value) -> Option<Value> {
    (checked.get("kind").and_then(Value::as_str) == Some("refused"))
        .then(|| job::answer(checked, &Value::Null))
        .and_then(core::result::Result::ok)
}

/// The job check. A card the core cannot read is a refusal, never an error a
/// host might take for "no job"; a request that is not a call is an error.
///
/// `pinned_owners` is set when the guard's policy has
/// `credential.requirePostQuantumJobCards`: each DID in `trust.keys` with an
/// ML-DSA-44 key, mapped to that key. A card is then used only when its owner
/// is one of them and the card names that same key, so the card, its yeses
/// and its stop are all checked under the owner's pinned key. The agent's own
/// call is left as it is.
pub(crate) fn checked(
    credential: &Value,
    chain: Option<&[Value]>,
    call: &Value,
    store_id: Option<&str>,
    pinned_owners: Option<&Map<String, Value>>,
) -> Result<Value> {
    match job::check(credential, chain, call, store_id) {
        Ok(checked) => Ok(match pinned_owners {
            Some(pins) => owner_pinned(checked, pins),
            None => checked,
        }),
        Err(e) => {
            let resource = call.get("resource").and_then(Value::as_str);
            if !resource.is_some_and(|r| job::under_card(credential, r)) {
                return Err(e);
            }
            Ok(json!({
                "kind": "refused",
                "refusal": {
                    "code": CODE_OUTSIDE,
                    "reason": reason_for(CODE_OUTSIDE),
                    "detail": format!("the job card could not be checked: {e}"),
                },
            }))
        }
    }
}

/// `checked`, or a refusal when its card's owner has no pinned ML-DSA-44 key
/// in `pins`, or the card names another key.
fn owner_pinned(checked: Value, pins: &Map<String, Value>) -> Value {
    if !matches!(
        checked.get("kind").and_then(Value::as_str),
        Some("free" | "limited" | "ask")
    ) {
        return checked;
    }
    let key = |v: Option<&Value>| v.and_then(crate::decision::mldsa44_key_from_json);
    let owner = checked
        .get("cardIssuer")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let refused = |detail: String| {
        json!({
            "kind": "refused",
            "refusal": {
                "code": job::CODE_NO_CARD,
                "reason": reason_for(job::CODE_NO_CARD),
                "detail": detail,
            },
        })
    };
    let Some(pinned) = key(pins.get(owner)) else {
        return refused(format!(
            "the job card's owner {owner} has no ML-DSA-44 key pinned in trust.keys, and \
             credential.requirePostQuantumJobCards asks for one"
        ));
    };
    if key(checked.get("cardMldsa44PublicKey")) != Some(pinned) {
        return refused(format!(
            "the job card does not name the ML-DSA-44 key pinned for its owner {owner}"
        ));
    }
    checked
}

/// The next step for a call whose job check said `checked`.
///
/// `consume` is false when the host does not mark this call used (a call that
/// only looks). The steps must come in order: a store answer handed over
/// before the mark or the late checks is an error, and so the host refuses.
pub(crate) fn next(checked: &Value, consume: bool, done: Done<'_>) -> Result<Next> {
    let kind = checked
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"check\" must be what job.check said"))?;
    if kind == "not_a_job" {
        return Ok(Next::NotAJob);
    }
    if let Some(answer) = refused_answer(checked) {
        return Ok(Next::Done(answer));
    }
    if !matches!(kind, "free" | "limited" | "ask") {
        return Err(bad("\"check.kind\" is not one job.check gives"));
    }
    let marked = done.marked || !consume;
    if let Some(taken) = done.taken {
        if !marked || !done.late {
            return Err(bad(
                "the job steps came out of order: the store answered before the mark and the late checks",
            ));
        }
        if !taken.is_object() {
            return Err(bad("\"taken\" must be what the store said, as an object"));
        }
        return Ok(Next::Done(job::answer(checked, taken)?));
    }
    if !marked {
        return Ok(Next::Mark);
    }
    if !done.late {
        return Ok(Next::Late);
    }
    Ok(Next::Take {
        store: if kind == "free" { "free" } else { "take" },
    })
}

/// True when the job answer allows the call.
#[cfg_attr(not(feature = "std"), allow(dead_code))]
pub(crate) fn allows(decision: &Value) -> bool {
    decision.get("allowed") == Some(&Value::Bool(true))
}

/// The JSON form of a step, for `job.guard`.
fn reply(checked: &Value, next: Next) -> Value {
    match next {
        Next::NotAJob => json!({"next": "done", "job": false}),
        Next::Mark => json!({"next": "mark", "job": true}),
        Next::Late => json!({"next": "late", "job": true}),
        Next::Take { store } => json!({
            "next": "take",
            "job": true,
            "store": store,
            // A device on its own counts at its own store, else the hub.
            "storeId": checked
                .get("countStore")
                .or_else(|| checked.get("cardStore"))
                .cloned()
                .unwrap_or(Value::Null),
            "check": checked,
        }),
        Next::Done(decision) => json!({"next": "done", "job": true, "decision": decision}),
    }
}

/// `job.guard`: the guard's job step for one call, one step at a time.
///
/// Request: `{credential, chain?, call: {action, target, resource, arguments},
/// storeId, consume?, done?: {marked, late, taken}, pinnedOwners?}`.
/// `credential` is the verified call credential. `storeId` is the store this
/// guard counts in, or null to count in the store the card names.
/// `pinnedOwners`, given when the policy has
/// `credential.requirePostQuantumJobCards`, maps each DID pinned in
/// `trust.keys` with an ML-DSA-44 key to that key (see [`checked`]).
///
/// Reply: `{next: "done", job: false}` for a call not under a card, and
/// otherwise `{next, job: true}` with `next` one of:
///
/// - `mark`: mark the credential used, then ask again with `done.marked`;
/// - `late`: run the late checks, then ask again with `done.late`;
/// - `take`: call the store's `store` (`take` or `free`) with `check`, then
///   ask again with its answer as `done.taken`;
/// - `done`: `decision` is `{allowed, code?, reason?, detail?}`.
///
/// A refusal from the host's own mark or late checks ends the call with that
/// refusal; the host does not ask again.
pub fn guard_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = object(
        request,
        &[
            "fn",
            "credential",
            "chain",
            "call",
            "storeId",
            "consume",
            "done",
            "pinnedOwners",
        ],
    )?;
    let credential = m
        .get("credential")
        .filter(|c| c.is_object())
        .ok_or_else(|| bad("\"credential\" must be the verified credential, as an object"))?;
    let chain = match m.get("chain") {
        None | Some(Value::Null) => None,
        Some(Value::Array(grants)) => Some(grants.as_slice()),
        Some(_) => return Err(bad("\"chain\" must be a list of grants, root first")),
    };
    let store = match m.get("storeId") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(bad("\"storeId\" must be text, or null")),
    };
    let consume = match m.get("consume") {
        None => true,
        Some(&Value::Bool(b)) => b,
        Some(_) => return Err(bad("\"consume\" must be true or false")),
    };
    let empty = Map::new();
    let done = match m.get("done") {
        None | Some(Value::Null) => &empty,
        Some(value) => value
            .as_object()
            .ok_or_else(|| bad("\"done\" must be an object"))?,
    };
    if let Some(name) = done
        .keys()
        .find(|k| !["marked", "late", "taken"].contains(&k.as_str()))
    {
        return Err(bad(format!("\"done.{name}\" is not a job step")));
    }
    let flag = |name: &str| match done.get(name) {
        None | Some(Value::Null) => Ok(false),
        Some(&Value::Bool(b)) => Ok(b),
        Some(_) => Err(bad(format!("\"done.{name}\" must be true or false"))),
    };
    let done = Done {
        marked: flag("marked")?,
        late: flag("late")?,
        taken: done.get("taken").filter(|t| !t.is_null()),
    };
    let pinned_owners = match m.get("pinnedOwners") {
        None | Some(Value::Null) => None,
        Some(Value::Object(pins)) => Some(pins),
        Some(_) => {
            return Err(bad(
                "\"pinnedOwners\" must map each pinned DID to its ML-DSA-44 key, or be null",
            ))
        }
    };
    let call = m.get("call").unwrap_or(&Value::Null);
    let checked = checked(credential, chain, call, store, pinned_owners)?;
    let step = next(&checked, consume, done)?;
    Ok(reply(&checked, step))
}

#[cfg(all(test, feature = "std"))]
#[path = "job_guard_tests.rs"]
mod tests;

#[cfg(all(test, feature = "std"))]
#[path = "job_pass_tests.rs"]
mod job_pass_tests;
