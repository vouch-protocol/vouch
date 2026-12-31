//! A job counter in memory, for a device that counts on its own: a robot, a
//! board or a laptop with no network.
//!
//! It keeps what [`crate::job::take_step`] says to keep, the same way the
//! Python, TypeScript and file stores do, and it needs no clock, no random
//! numbers and no operating system, so it runs in the `no_std` build. Each
//! take is one call on `&mut self`: one owner, so a take is never cut in two.
//!
//! A request filed here gets its id from the request itself
//! ([`crate::job::request_id`]), so the owner can sign a yes to it far away
//! and the yes can travel back as a file. The owner's signed stop
//! ([`crate::job_approval::verify_stop`]) ends every call of that card here,
//! free ones too.
//!
//! A counter in memory forgets everything when the device restarts: its
//! counts, its stops and the yeses it used. So each start gets its own `boot`
//! text (a random number, or a boot count the device keeps), and it goes into
//! every request id. A yes signed before a restart then names a request that
//! no longer exists, and is no yes. The host re-applies the owner's stop files
//! when it starts. Give an empty `boot` only when the counter's state itself
//! is kept across restarts.

use crate::prelude::*;

use alloc::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use crate::error::{CoreError, Result};
use crate::job;

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

/// One line's counts: calls taken, the total taken and the values seen.
#[derive(Default)]
struct Counts {
    n: u64,
    total: u64,
    values: BTreeSet<String>,
}

/// The counter of one store, in memory.
pub struct Counter {
    store_id: String,
    lines: BTreeMap<String, Counts>,
    creds: BTreeSet<String>,
    requests: Vec<Value>,
    calls: BTreeMap<String, u64>,
    approvals: BTreeMap<String, Value>,
    used: BTreeSet<String>,
    members: BTreeMap<String, Value>,
    stopped: bool,
    /// The cards the owner's signed stop ended here, by card digest.
    stopped_cards: BTreeSet<String>,
    boot: String,
}

/// The store a check is counted at: a device's own store when it counts on
/// its own, else the card's hub.
fn counting_store(check: &Value) -> &str {
    check
        .get("countStore")
        .or_else(|| check.get("cardStore"))
        .and_then(Value::as_str)
        .unwrap_or_default()
}

impl Counter {
    /// A new, empty counter for the store `store_id` (`st_` and 16 bytes in
    /// base58btc, or the vitals service's DID, as the card names it). `boot`
    /// is this start's own text (see the module notes); empty only when the
    /// counter's state survives a restart.
    pub fn new(store_id: &str, boot: &str) -> Result<Counter> {
        if !job::counter_id_ok(store_id) {
            return Err(bad(
                "the store id must be \"st_\" and 16 bytes in base58, or the vitals service's DID",
            ));
        }
        Ok(Counter {
            store_id: store_id.into(),
            lines: BTreeMap::new(),
            creds: BTreeSet::new(),
            requests: Vec::new(),
            calls: BTreeMap::new(),
            approvals: BTreeMap::new(),
            used: BTreeSet::new(),
            members: BTreeMap::new(),
            stopped: false,
            stopped_cards: BTreeSet::new(),
            boot: boot.into(),
        })
    }

    /// This counter's store id.
    pub fn store_id(&self) -> &str {
        &self.store_id
    }

    /// True when calls under the card of `check` may not run here.
    fn stopped_for(&self, check: &Value) -> bool {
        self.stopped
            || check
                .get("cardDigest")
                .and_then(Value::as_str)
                .is_some_and(|d| self.stopped_cards.contains(d))
    }

    fn record_members(&mut self, check: &Value) {
        for member in check
            .get("family")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(did) = member.get("did").and_then(Value::as_str) {
                self.members
                    .entry(did.to_string())
                    .or_insert_with(|| member.clone());
            }
        }
    }

    /// The open request kept for a request key, and its approval.
    fn open(&self, key: &str) -> (Value, Value) {
        let Some(n) = self.calls.get(key) else {
            return (Value::Null, Value::Null);
        };
        let request = self.requests[*n as usize - 1].clone();
        let id = request["requestId"].as_str().unwrap_or_default();
        if self.used.contains(id) {
            return (Value::Null, Value::Null);
        }
        let approval = self.approvals.get(id).cloned().unwrap_or(Value::Null);
        (request, approval)
    }

    /// One take of a limited or ask call, at `now`: `{answer, full?,
    /// request?}`, ready for [`job::answer`].
    pub fn take(&mut self, check: &Value, arguments: &Value, now: &str) -> Result<Value> {
        crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); check, arguments);
        if counting_store(check) != self.store_id {
            return Ok(json!({"answer": "wrong_store"}));
        }
        let key = check
            .get("requestKey")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let mut stored = serde_json::Map::new();
        for take in check
            .get("takes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let hex = take
                .get("keyHex")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let counts = self.lines.get(hex);
            let mut entry = json!({
                "n": counts.map_or(0, |c| c.n),
                "total": counts.map_or(0, |c| c.total),
            });
            if let Some(value) = take.get("valueDigest").and_then(Value::as_str) {
                entry["valueSeen"] = json!(counts.is_some_and(|c| c.values.contains(value)));
            }
            stored.insert(hex.to_string(), entry);
        }
        let (request, approval) = self.open(&key);
        let credential = check
            .get("credentialKey")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let step = job::take_step(&json!({
            "check": check,
            "arguments": arguments,
            "stored": stored,
            "credentialSeen": self.creds.contains(&credential),
            "request": request,
            "approval": approval,
            "stopped": self.stopped_for(check),
            "now": now,
        }))?;
        let answer = step["answer"].as_str().unwrap_or_default().to_string();
        let mut out = json!({ "answer": answer });
        if let Some(full) = step.get("full") {
            out["full"] = full.clone();
        }
        if answer == "allowed" {
            if let Some(used) = step.get("useApproval").and_then(Value::as_str) {
                self.used.insert(used.to_string());
                self.calls.remove(&key);
            }
            for write in step["writes"].as_array().into_iter().flatten() {
                let hex = write["keyHex"].as_str().unwrap_or_default().to_string();
                let counts = self.lines.entry(hex).or_default();
                counts.n = write["n"].as_u64().unwrap_or(counts.n);
                counts.total = write["total"].as_u64().unwrap_or(counts.total);
                if let Some(value) = write.get("value").and_then(Value::as_str) {
                    counts.values.insert(value.to_string());
                }
            }
            self.creds.insert(credential);
        } else if let Some(made) = step.get("newRequest") {
            let n = self.requests.len() as u64 + 1;
            let digest = made["cardDigest"].as_str().unwrap_or_default();
            let mut record = made.clone();
            record["n"] = json!(n);
            record["requestId"] =
                json!(job::request_id(digest, &self.store_id, &key, n, &self.boot));
            self.requests.push(record);
            self.calls.insert(key, n);
            out["request"] = json!(n);
        } else if let Some(n) = step.get("request") {
            out["request"] = n.clone();
        }
        self.record_members(check);
        Ok(out)
    }

    /// A free call: `{answer: "allowed" | "stopped" | "wrong_store"}`.
    pub fn free(&mut self, check: &Value) -> Value {
        crate::nesting::deep_guard!(json!({"answer": "unavailable", "why": crate::nesting::TOO_DEEP}); check);
        if counting_store(check) != self.store_id {
            return json!({"answer": "wrong_store"});
        }
        if self.stopped_for(check) {
            return json!({"answer": "stopped"});
        }
        self.record_members(check);
        json!({"answer": "allowed"})
    }

    /// Stop every call counted here, by the owner's hand on this device.
    pub fn stop(&mut self) {
        self.stopped = true;
    }

    /// Stop every call under `card` here on the owner's signed stop file,
    /// when it checks out against `card` at `now` and the card is counted
    /// here. It stops that one card: a stop signed for another card, by
    /// whoever signed that card, stops nothing else.
    pub fn stop_with(&mut self, stop: &Value, card: &Value, now: &str) -> Result<()> {
        crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); stop, card);
        crate::job_approval::verify_stop_at(stop, card, &self.store_id, now)?;
        self.stopped_cards.insert(job::card_digest(card)?);
        Ok(())
    }

    /// Keep the owner's yes to request `n`, when it checks out now. It is
    /// checked again each time a take would use it.
    pub fn approve(&mut self, n: u64, approval: &Value, card: &Value, now: &str) -> Result<()> {
        crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); approval, card);
        if n < 1 || n as usize > self.requests.len() {
            return Err(bad(format!("there is no request {n}")));
        }
        let request = &self.requests[n as usize - 1];
        if self.stopped_for(request) {
            return Err(bad("this job was stopped, so nothing can be approved"));
        }
        crate::job_approval::verify(approval, card, request, now)?;
        let id = request["requestId"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if self.used.contains(&id) {
            return Err(bad(format!("request {n} was approved and used already")));
        }
        // A kept yes that still checks out stays; one that ran out is replaced.
        if let Some(kept) = self.approvals.get(&id) {
            if crate::job_approval::verify(kept, card, request, now).is_ok() {
                return Err(bad(format!("request {n} is approved already")));
            }
        }
        self.approvals.insert(id, approval.clone());
        Ok(())
    }

    /// What the counter holds: `{storeId, stopped, stoppedCards, lines:
    /// [{keyHex, n, total, values}], requests: [... approved, used], members}`.
    /// `stopped` is the stop of every card here; `stoppedCards`, there only
    /// when a signed stop ended a card here, the digests of those cards.
    pub fn read(&self) -> Value {
        let lines: Vec<Value> = self
            .lines
            .iter()
            .map(|(hex, c)| json!({"keyHex": hex, "n": c.n, "total": c.total, "values": c.values.len()}))
            .collect();
        let requests: Vec<Value> = self
            .requests
            .iter()
            .map(|r| {
                let id = r["requestId"].as_str().unwrap_or_default();
                let mut copy = r.clone();
                copy["approved"] = json!(self.approvals.contains_key(id));
                copy["used"] = json!(self.used.contains(id));
                copy
            })
            .collect();
        let mut out = json!({
            "storeId": self.store_id,
            "stopped": self.stopped,
            "lines": lines,
            "requests": requests,
            "members": self.members.values().cloned().collect::<Vec<_>>(),
        });
        if !self.stopped_cards.is_empty() {
            out["stoppedCards"] = json!(self.stopped_cards.iter().collect::<Vec<_>>());
        }
        out
    }
}

#[cfg(all(test, feature = "std"))]
#[path = "job_counter_tests.rs"]
mod tests;
