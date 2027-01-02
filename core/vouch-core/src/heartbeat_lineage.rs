//! Which session of an agent follows which, and the text of the vitals
//! service's journal.
//!
//! A vitals service keeps one chain head per agent: the session whose opening
//! it took last. A new session names the session it follows (its
//! `predecessor`). Two openings that follow the same session, signed by the
//! same key, prove the key is held twice, and the agent is frozen for that key.
//!
//! The records are kept as the lines of a journal. The same lines, replayed,
//! give the same records, so the journal is also how the records are saved
//! and read back. This follows `vouch/heartbeat/lineage.py` (the reference).

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::heartbeat_request::{self, MAX_LINEAGE_LINKS};
use crate::lineage::{predecessor_key, strip_sidecars, EQUIVOCATION_TYPE, GENESIS};
use crate::py_json_line::{dumps_with, Style};
use crate::record_proof::{ProofRule, SecondProof};
use crate::rule_request::object;

/// The longest opening kept as text, in bytes of its JCS form. An opening with
/// both signatures is about 4.4 KB, and at most about 9 KB with the largest
/// ML-DSA keys and 16 vitals services. A longer one is still taken: a listed
/// agent's is kept whole with its succession, and of another agent's the size
/// is kept, so that a second opening after the same session still freezes the
/// DID.
pub const MAX_OPENING_BYTES: usize = 12_288;
/// How many freezes of agents that are not listed keep a heartbeat past
/// [`MAX_OPENING_BYTES`] in their proof. Past it the freeze is kept, with the
/// heartbeat's size alone.
pub const MAX_LONG_PROOFS: usize = 32;
/// The most chain heads of agents that are not listed.
pub const DEFAULT_MAX_HEADS: usize = 20_000;
/// The most opening text kept for agents that are not listed, all together.
pub const DEFAULT_MAX_UNLISTED_BYTES: usize = 32 * 1024 * 1024;
/// The most frozen agents that are not listed.
pub const DEFAULT_MAX_UNLISTED_FREEZES: usize = 5_000;
/// The most successions kept for one agent.
pub const MAX_SUCCESSORS_PER_AGENT: usize = 8;

/// The refusals of the lineage rules.
pub const PREDECESSOR_MISMATCH: &str = "predecessor_mismatch";
pub const PREDECESSOR_LAPSED: &str = "predecessor_lapsed";
pub const LINEAGE_REQUIRED: &str = "lineage_required";
pub const AGENT_FROZEN: &str = "agent_frozen";
pub const SESSION_SUPERSEDED: &str = "session_superseded";

/// How the journal is written: compact, names sorted, every character
/// outside plain ASCII as `\uXXXX`. The reference's
/// `json.dumps(entry, separators=(",", ":"), sort_keys=True)`.
const JOURNAL_STYLE: Style = Style {
    ascii: true,
    sort: true,
    compact: true,
};

/// Compact, in the order given, ASCII only: the reference's
/// `json.dumps(value, separators=(",", ":"))`.
pub(crate) const KEY_STYLE: Style = Style {
    ascii: true,
    sort: false,
    compact: true,
};

/// One journal line's text, without its line end.
pub fn journal_line(entry: &Value) -> String {
    dumps_with(entry, JOURNAL_STYLE, None).unwrap_or_default()
}

/// `session:<id>`, the key a succession is kept under.
pub fn session_key_of(session_id: &str) -> String {
    format!("session:{session_id}")
}

/// An opening as JCS text (its sidecars left out), whatever its size.
pub fn opening_text(heartbeat: &Value) -> Option<String> {
    let members = heartbeat.as_object()?;
    let stripped = Value::Object(strip_sidecars(members));
    let raw = crate::jcs::canonicalize(&stripped);
    String::from_utf8(raw).ok()
}

fn too_long(text: Option<&str>) -> bool {
    text.is_some_and(|t| t.len() > MAX_OPENING_BYTES)
}

/// The proof that an agent's key signed two openings that follow the same
/// session in two different sessions.
pub fn build_equivocation_proof(agent: &str, first: &Value, second: &Value) -> Value {
    let strip = |v: &Value| match v.as_object() {
        Some(m) => Value::Object(strip_sidecars(m)),
        None => v.clone(),
    };
    json!({
        "type": EQUIVOCATION_TYPE,
        "agent": agent,
        "heartbeats": [strip(first), strip(second)],
    })
}

/// What the lineage rules say of the first heartbeat a vitals service sees of
/// a session.
#[derive(Debug, Clone, PartialEq)]
pub struct LineageDecision {
    pub accept: bool,
    pub reason: Option<String>,
    pub proof: Option<Value>,
    /// The session the new one supersedes.
    pub superseded: Option<String>,
    /// (predecessor key, session id, opening text) to record.
    pub successions: Vec<(String, String, Option<String>)>,
    /// (session id, opening text) of the new chain head.
    pub new_head: Option<(String, Option<String>)>,
    /// With `predecessor_mismatch` or `lineage_required`: the head kept here,
    /// `{"session", "opening"}`.
    pub head: Option<Value>,
}

impl Default for LineageDecision {
    fn default() -> Self {
        Self {
            accept: true,
            reason: None,
            proof: None,
            superseded: None,
            successions: Vec::new(),
            new_head: None,
            head: None,
        }
    }
}

impl LineageDecision {
    fn refused(reason: &str) -> Self {
        Self {
            accept: false,
            reason: Some(reason.to_string()),
            ..Self::default()
        }
    }
}

/// The size of the longest opening `decision` records past
/// [`MAX_OPENING_BYTES`], or None when each one fits.
pub(crate) fn long_opening(decision: &LineageDecision) -> Option<usize> {
    decision
        .successions
        .iter()
        .filter_map(|(_, _, text)| text.as_deref().filter(|t| too_long(Some(t))))
        .map(str::len)
        .max()
}

fn head_view(head: &Map<String, Value>) -> Value {
    let opening = head
        .get("opening")
        .and_then(Value::as_str)
        .and_then(|text| serde_json::from_str::<Value>(text).ok());
    json!({"session": head.get("session").cloned().unwrap_or(Value::Null), "opening": opening})
}

/// Why a journal entry does not have the shape the reference writes, or None.
pub fn entry_problem(entry: &Value) -> Option<String> {
    let Some(members) = entry.as_object() else {
        return Some("an entry is not an object".into());
    };
    let op = members.get("op");
    let op_text = op.and_then(Value::as_str);
    let record_ok = |record: Option<&Value>| {
        record.and_then(Value::as_object).is_some_and(|r| {
            r.get("session").is_some_and(Value::is_string)
                && r.get("key").is_none_or(|k| k.is_null() || k.is_string())
                && r.get("opening")
                    .is_none_or(|o| o.is_null() || o.is_string())
        })
    };
    let named = ["head", "succ", "freeze", "drop_head", "unfreeze"];
    if op_text.is_some_and(|o| named.contains(&o))
        && !members.get("did").is_some_and(Value::is_string)
    {
        return Some(format!(
            "a {} entry names no DID",
            op_text.unwrap_or_default()
        ));
    }
    match op_text {
        Some("head") => {
            (!record_ok(members.get("entry"))).then(|| "a head entry is malformed".into())
        }
        Some("succ") => {
            let pred_ok = members.get("pred").is_some_and(Value::is_string);
            (!pred_ok || !record_ok(members.get("entry")))
                .then(|| "a succession entry is malformed".into())
        }
        Some("freeze") => {
            let keys = members
                .get("entry")
                .and_then(Value::as_object)
                .and_then(|r| r.get("keys"))
                .and_then(Value::as_object);
            match keys {
                Some(keys) if keys.values().all(Value::is_object) => None,
                _ => Some("a freeze entry is malformed".into()),
            }
        }
        Some("drop_head" | "unfreeze") => None,
        Some("auth") => {
            let epoch_ok = members
                .get("entry")
                .and_then(Value::as_object)
                .and_then(|r| r.get("epoch"))
                .is_some_and(|e| e.is_i64() || e.is_u64());
            (!members.get("key").is_some_and(Value::is_string) || !epoch_ok)
                .then(|| "an authority entry is malformed".into())
        }
        Some("auth_drop") => (!members.get("key").is_some_and(Value::is_string))
            .then(|| "an authority drop is malformed".into()),
        _ => Some(format!("unknown entry {}", py_repr(op))),
    }
}

/// How Python's `repr` writes the `op` of an unknown entry.
fn py_repr(op: Option<&Value>) -> String {
    match op {
        None | Some(Value::Null) => "None".into(),
        Some(Value::String(s)) => format!("'{s}'"),
        Some(Value::Bool(true)) => "True".into(),
        Some(Value::Bool(false)) => "False".into(),
        Some(other) => other.to_string(),
    }
}

fn opening_bytes(record: Option<&Value>) -> usize {
    record
        .and_then(|r| r.get("opening"))
        .and_then(Value::as_str)
        .map_or(0, |t| t.chars().count())
}

/// Put `key` last in an ordered map, with `value`.
pub(crate) fn put_last(map: &mut Map<String, Value>, key: &str, value: Value) {
    map.shift_remove(key);
    map.insert(key.to_string(), value);
}

/// A vitals service's lineage records: chain heads, successions, freezes with
/// their proofs, and the authority records. Heads of listed agents (`exempt`)
/// are never let go. Others are kept least recently used first, within
/// [`DEFAULT_MAX_HEADS`] heads and [`DEFAULT_MAX_UNLISTED_BYTES`] of opening
/// text.
#[derive(Debug, Clone, Default)]
pub struct LineageRegistry {
    exempt: Vec<String>,
    max_heads: usize,
    max_unlisted_freezes: usize,
    max_unlisted_bytes: usize,
    heads: Map<String, Value>,
    succ: Map<String, Value>,
    freezes: Map<String, Value>,
    authority: Map<String, Value>,
    bytes: Map<String, Value>,
    /// The unlisted heads a `kept` rule might still let go, least recently
    /// used first (values unused). A head the rule kept leaves it until the
    /// head changes or is dropped: what the rule keeps is a session that
    /// lapsed, and a lapse holds until a reset. So making room never asks
    /// the rule twice about one kept head.
    evictable: Map<String, Value>,
    /// How many heads are of unlisted agents.
    unlisted: usize,
    /// The opening text held for unlisted agents, in all (`bytes` summed).
    held: usize,
    /// The lines written since the host last took them.
    written: Vec<String>,
}

impl LineageRegistry {
    /// An empty registry with the reference's caps.
    pub fn new(exempt: &[String]) -> Self {
        Self {
            exempt: exempt.to_vec(),
            max_heads: DEFAULT_MAX_HEADS,
            max_unlisted_freezes: DEFAULT_MAX_UNLISTED_FREEZES,
            max_unlisted_bytes: DEFAULT_MAX_UNLISTED_BYTES,
            ..Self::default()
        }
    }

    /// Whether `did` is one of the listed agents.
    pub fn lists(&self, did: &str) -> bool {
        self.exempt.iter().any(|d| d == did)
    }

    /// Read a journal's text: each line one entry. A line torn at the very
    /// end (no line end) is left out. Any other damaged line is an error that
    /// names it.
    pub fn load(&mut self, text: &str) -> Result<()> {
        let complete = text.rfind('\n').map_or(0, |i| i + 1);
        for (number, line) in text[..complete].split('\n').enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry = serde_json::from_str::<Value>(line).ok();
            let problem = match &entry {
                None => Some("the line is not JSON".to_string()),
                Some(e) => entry_problem(e),
            };
            if let Some(problem) = problem {
                return Err(CoreError::Json(format!(
                    "the lineage journal is damaged at line {} ({problem}): restore it from a \
                     backup, or move it aside to start with no lineage records",
                    number + 1
                )));
            }
            if let Some(entry) = entry {
                self.replay(&entry);
            }
        }
        Ok(())
    }

    fn replay(&mut self, entry: &Value) {
        let Some(e) = entry.as_object() else { return };
        let op = e.get("op").and_then(Value::as_str).unwrap_or_default();
        let did = e.get("did").and_then(Value::as_str).map(str::to_string);
        let record = e.get("entry").cloned().unwrap_or(Value::Null);
        match (op, did) {
            ("head", Some(did)) => {
                let listed = self.lists(&did);
                if !listed && !self.heads.contains_key(&did) {
                    self.unlisted += 1;
                }
                put_last(&mut self.heads, &did, record);
                if !listed {
                    put_last(&mut self.evictable, &did, Value::Null);
                }
                self.recount(&did);
            }
            ("drop_head", Some(did)) => {
                if self.heads.shift_remove(&did).is_some() && !self.lists(&did) {
                    self.unlisted -= 1;
                }
                self.evictable.shift_remove(&did);
                self.succ.shift_remove(&did);
                self.set_bytes(&did, None);
            }
            ("succ", Some(did)) => {
                let pred = e.get("pred").and_then(Value::as_str).unwrap_or_default();
                let listed = self.lists(&did);
                let succ = self
                    .succ
                    .entry(did.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(succ) = succ.as_object_mut() {
                    put_last(succ, pred, record);
                    while succ.len() > MAX_SUCCESSORS_PER_AGENT {
                        let Some(first) = succ.keys().next().cloned() else {
                            break;
                        };
                        succ.shift_remove(&first);
                    }
                    if !listed {
                        let count = succ.len();
                        for (_, kept) in succ.iter_mut().take(count.saturating_sub(1)) {
                            if let Some(r) = kept.as_object_mut() {
                                if r.get("opening").is_some_and(|o| !o.is_null()) {
                                    r.insert("opening".into(), Value::Null);
                                }
                            }
                        }
                    }
                }
                self.recount(&did);
            }
            ("freeze", Some(did)) => put_last(&mut self.freezes, &did, record),
            ("unfreeze", Some(did)) => {
                self.freezes.shift_remove(&did);
            }
            ("auth", _) => {
                if let Some(key) = e.get("key").and_then(Value::as_str) {
                    self.authority.insert(key.to_string(), record);
                }
            }
            ("auth_drop", _) => {
                if let Some(key) = e.get("key").and_then(Value::as_str) {
                    self.authority.shift_remove(key);
                }
            }
            _ => {}
        }
    }

    fn recount(&mut self, did: &str) {
        if self.lists(did) {
            return;
        }
        let mut total = opening_bytes(self.heads.get(did));
        if let Some(succ) = self.succ.get(did).and_then(Value::as_object) {
            total += succ.values().map(|r| opening_bytes(Some(r))).sum::<usize>();
        }
        self.set_bytes(did, Some(total));
    }

    fn set_bytes(&mut self, did: &str, total: Option<usize>) {
        let old = self
            .bytes
            .get(did)
            .and_then(Value::as_u64)
            .map_or(0, |n| n as usize);
        self.held = self.held.saturating_sub(old);
        match total {
            Some(total) => {
                self.bytes.insert(did.to_string(), Value::from(total));
                self.held += total;
            }
            None => {
                self.bytes.shift_remove(did);
            }
        }
    }

    fn write(&mut self, entries: Vec<Value>) {
        for entry in &entries {
            self.replay(entry);
            self.written.push(journal_line(entry));
        }
    }

    /// The journal lines written since the last call, oldest first.
    pub fn take_written(&mut self) -> Vec<String> {
        core::mem::take(&mut self.written)
    }

    /// Every record as journal entries: replayed, they give these records.
    pub fn snapshot(&self) -> Vec<Value> {
        let mut out = Vec::new();
        for (did, entry) in &self.heads {
            out.push(json!({"op": "head", "did": did, "entry": entry}));
        }
        for (did, succ) in &self.succ {
            if let Some(succ) = succ.as_object() {
                for (pred, entry) in succ {
                    out.push(json!({"op": "succ", "did": did, "pred": pred, "entry": entry}));
                }
            }
        }
        for (did, entry) in &self.freezes {
            out.push(json!({"op": "freeze", "did": did, "entry": entry}));
        }
        for (key, entry) in &self.authority {
            out.push(json!({"op": "auth", "key": key, "entry": entry}));
        }
        out
    }

    /// The registry from its listed agents and a [`Self::snapshot`].
    pub fn from_snapshot(exempt: &[String], entries: &[Value]) -> Result<Self> {
        let mut registry = Self::new(exempt);
        for entry in entries {
            if let Some(problem) = entry_problem(entry) {
                return Err(CoreError::Json(format!("lineage record: {problem}")));
            }
            registry.replay(entry);
        }
        Ok(registry)
    }

    /// The chain head kept for `did`: `{"session", "key", "opening"}` and
    /// perhaps `at` and `seen`.
    pub fn head(&self, did: &str) -> Option<Map<String, Value>> {
        let mut head = self.heads.get(did).and_then(Value::as_object).cloned()?;
        if head.get("opening").is_none_or(Value::is_null) {
            // Kept once: with the succession that made it the head.
            let kept = self
                .succ
                .get(did)
                .and_then(Value::as_object)
                .into_iter()
                .flat_map(Map::values)
                .filter(|r| r.get("session") == head.get("session"))
                .filter_map(|r| r.get("opening").and_then(Value::as_str))
                .find(|text| !too_long(Some(text)));
            head.insert("opening".into(), kept.map_or(Value::Null, Value::from));
        }
        Some(head)
    }

    /// The heads of agents that are not listed, as (did, head) pairs.
    pub fn unlisted_heads(&self) -> Vec<(String, Map<String, Value>)> {
        self.heads
            .iter()
            .filter(|(d, _)| !self.lists(d))
            .filter_map(|(d, h)| h.as_object().map(|h| (d.clone(), h.clone())))
            .collect()
    }

    /// Record that `did`'s head session was still beating at `seen`.
    pub fn touch_head(&mut self, did: &str, session_id: &str, seen: &str) {
        let Some(mut head) = self.heads.get(did).and_then(Value::as_object).cloned() else {
            return;
        };
        if head.get("session").and_then(Value::as_str) != Some(session_id) {
            return;
        }
        head.insert("seen".into(), Value::from(seen));
        self.write(vec![json!({"op": "head", "did": did, "entry": head})]);
    }

    /// The operator's reset of `did`'s head when it is `session_id`.
    pub fn drop_head(&mut self, did: &str, session_id: &str) -> bool {
        match self.head(did) {
            Some(h) if h.get("session").and_then(Value::as_str) == Some(session_id) => {
                self.write(vec![json!({"op": "drop_head", "did": did})]);
                true
            }
            _ => false,
        }
    }

    /// The proof that freezes `did` for `key`, or None.
    pub fn frozen(&self, did: &str, key: Option<&str>) -> Option<Value> {
        let key = key?;
        self.freezes.get(did)?.get("keys")?.get(key).cloned()
    }

    /// The keys `did` is frozen for.
    pub fn frozen_keys(&self, did: &str) -> Vec<String> {
        self.freezes
            .get(did)
            .and_then(|e| e.get("keys"))
            .and_then(Value::as_object)
            .map(|k| k.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// The proofs kept for `did`, one for each frozen key.
    pub fn equivocations(&self, did: &str) -> Vec<Value> {
        self.freezes
            .get(did)
            .and_then(|e| e.get("keys"))
            .and_then(Value::as_object)
            .map(|k| k.values().cloned().collect())
            .unwrap_or_default()
    }

    /// The lineage verdict for the first heartbeat seen of `session_id`.
    /// `opening` is that heartbeat when it names a predecessor. `head_state`
    /// says whether a session is "lapsed", "broken", "superseded" or live
    /// (None). Nothing is recorded here.
    #[allow(clippy::too_many_arguments)]
    pub fn decide(
        &self,
        did: &str,
        key: Option<&str>,
        session_id: &str,
        opening: Option<&Value>,
        predecessor: Option<&Value>,
        links: Option<&Vec<Value>>,
        head_state: &mut dyn FnMut(&str) -> Option<&'static str>,
        lapse_requires_reset: bool,
    ) -> LineageDecision {
        self.decide_with(
            did,
            key,
            SecondProof::Required.with_key(None),
            session_id,
            opening,
            predecessor,
            links,
            head_state,
            lapse_requires_reset,
        )
    }

    /// [`Self::decide`], with `rule` for the second signature of each link.
    #[allow(clippy::too_many_arguments)]
    pub fn decide_with(
        &self,
        did: &str,
        key: Option<&str>,
        rule: ProofRule<'_>,
        session_id: &str,
        opening: Option<&Value>,
        predecessor: Option<&Value>,
        links: Option<&Vec<Value>>,
        head_state: &mut dyn FnMut(&str) -> Option<&'static str>,
        lapse_requires_reset: bool,
    ) -> LineageDecision {
        let mut text = opening.and_then(opening_text);
        let head = self.head(did);
        let mut pk = predecessor.map(predecessor_key);
        if pk.is_none() {
            if let (Some(links), Some(key)) = (links.filter(|l| !l.is_empty()), key) {
                for link in links.iter().take(MAX_LINEAGE_LINKS + 1) {
                    if let Some((p, s, t)) = checked_link_with(link, did, key, rule) {
                        if s == session_id {
                            pk = Some(p);
                            text = t;
                            break;
                        }
                    }
                }
            }
        }
        let Some(head) = head else {
            let mut decision = LineageDecision {
                new_head: Some((session_id.to_string(), text.clone())),
                ..LineageDecision::default()
            };
            if let Some(pk) = pk {
                decision
                    .successions
                    .push((pk, session_id.to_string(), text));
            }
            return decision;
        };
        let head_session = head
            .get("session")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if head_session == session_id {
            return LineageDecision::default();
        }
        let Some(pk) = pk else {
            let live = head_state(&head_session).is_none();
            return LineageDecision {
                accept: false,
                reason: Some(LINEAGE_REQUIRED.into()),
                new_head: Some((session_id.to_string(), text)),
                superseded: live.then(|| head_session.clone()),
                head: Some(head_view(&head)),
                ..LineageDecision::default()
            };
        };
        let empty = Map::new();
        let succ = self
            .succ
            .get(did)
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        if pk != GENESIS {
            if let Some(proof) = conflict(did, key, succ, &pk, session_id, text.as_deref()) {
                return LineageDecision {
                    proof: Some(proof),
                    ..LineageDecision::refused(AGENT_FROZEN)
                };
            }
        }
        let head_key = session_key_of(&head_session);
        let state = head_state(&head_session);
        if pk == head_key {
            if state == Some("lapsed") && lapse_requires_reset {
                return LineageDecision::refused(PREDECESSOR_LAPSED);
            }
            return LineageDecision {
                superseded: state.is_none().then(|| head_session.clone()),
                successions: vec![(pk, session_id.to_string(), text.clone())],
                new_head: Some((session_id.to_string(), text)),
                ..LineageDecision::default()
            };
        }
        let Some(path) = link_path(did, key, rule, &head_key, &pk, links) else {
            return LineageDecision {
                head: Some(head_view(&head)),
                ..LineageDecision::refused(PREDECESSOR_MISMATCH)
            };
        };
        for (link_pred, link_session, link_text) in &path {
            if let Some(proof) = conflict(
                did,
                key,
                succ,
                link_pred,
                link_session,
                link_text.as_deref(),
            ) {
                return LineageDecision {
                    proof: Some(proof),
                    ..LineageDecision::refused(AGENT_FROZEN)
                };
            }
        }
        if state == Some("lapsed") && lapse_requires_reset {
            return LineageDecision::refused(PREDECESSOR_LAPSED);
        }
        let mut successions = path;
        successions.push((pk, session_id.to_string(), text.clone()));
        LineageDecision {
            superseded: state.is_none().then(|| head_session.clone()),
            successions,
            new_head: Some((session_id.to_string(), text)),
            ..LineageDecision::default()
        }
    }

    /// Record an accepted decision. `at`, when given, is kept with a new head
    /// as the time its session started. `kept` says which heads may never be
    /// let go to make room.
    pub fn apply(
        &mut self,
        did: &str,
        key: Option<&str>,
        decision: &LineageDecision,
        at: Option<&str>,
        kept: &mut dyn FnMut(&str, &Map<String, Value>) -> bool,
    ) {
        let mut entries = Vec::new();
        let mut adding = 0usize;
        for (pred, session, text) in &decision.successions {
            let mut entry = json!({"session": session, "key": key, "opening": text});
            if too_long(text.as_deref()) {
                entry["bytes"] = json!(text.as_deref().map_or(0, str::len));
                if !self.lists(did) {
                    entry["opening"] = Value::Null;
                }
            }
            adding += entry["opening"].as_str().map_or(0, |t| t.chars().count());
            entries.push(json!({"op": "succ", "did": did, "pred": pred, "entry": entry}));
        }
        if let Some((session, text)) = &decision.new_head {
            // The succession keeps the opening, when there is one.
            let in_succession = decision
                .successions
                .iter()
                .any(|(_, s, t)| s == session && t.is_some());
            let text = text
                .as_deref()
                .filter(|t| !in_succession && !too_long(Some(t)));
            adding += text.map_or(0, |t| t.chars().count());
            let mut record = Map::new();
            record.insert("session".into(), Value::from(session.as_str()));
            record.insert("key".into(), key.map_or(Value::Null, Value::from));
            record.insert("opening".into(), text.map_or(Value::Null, Value::from));
            if let Some(at) = at {
                record.insert("at".into(), Value::from(at));
            }
            entries.push(json!({"op": "head", "did": did, "entry": record}));
        }
        let (evicted, _) = self.evict_plan(did, adding, kept);
        entries.extend(evicted);
        self.write(entries);
    }

    /// Whether a head for `did` fits under the caps, letting go only of heads
    /// `kept` does not keep.
    pub fn room_for(
        &mut self,
        did: &str,
        opening: Option<&Value>,
        kept: &mut dyn FnMut(&str, &Map<String, Value>) -> bool,
    ) -> bool {
        if self.lists(did) || self.heads.contains_key(did) {
            return true;
        }
        let size = opening
            .and_then(opening_text)
            .filter(|t| !too_long(Some(t)))
            .map_or(0, |t| t.chars().count());
        self.evict_plan(did, size, kept).1
    }

    /// The least recently used unlisted heads to let go while over a cap,
    /// and whether that brings the heads under the caps. A head `kept` keeps
    /// is skipped, and is not asked about again until it changes, so the work
    /// done is bounded by the heads let go plus the heads newly found kept.
    fn evict_plan(
        &mut self,
        adding: &str,
        adding_bytes: usize,
        kept: &mut dyn FnMut(&str, &Map<String, Value>) -> bool,
    ) -> (Vec<Value>, bool) {
        let mut over =
            self.unlisted + usize::from(!(self.heads.contains_key(adding) || self.lists(adding)));
        let mut held = self.held;
        if !self.lists(adding) {
            held += adding_bytes;
        }
        let mut out = Vec::new();
        let mut found_kept = Vec::new();
        for did in self.evictable.keys() {
            if !(over > self.max_heads || held > self.max_unlisted_bytes) {
                break;
            }
            if did == adding {
                continue;
            }
            if let Some(h) = self.heads.get(did).and_then(Value::as_object) {
                if kept(did, h) {
                    found_kept.push(did.clone());
                    continue;
                }
            }
            out.push(json!({"op": "drop_head", "did": did}));
            over -= 1;
            held = held.saturating_sub(
                self.bytes
                    .get(did)
                    .and_then(Value::as_u64)
                    .map_or(0, |n| n as usize),
            );
        }
        for did in &found_kept {
            self.evictable.shift_remove(did);
        }
        (
            out,
            !(over > self.max_heads || held > self.max_unlisted_bytes),
        )
    }

    /// Freeze `did` for `key` with its proof. A freeze never runs out.
    pub fn freeze(&mut self, did: &str, key: Option<&str>, proof: &Value) {
        let Some(key) = key else {
            return;
        };
        let existing = self.freezes.get(did).cloned();
        let mut keys = existing
            .as_ref()
            .and_then(|e| e.get("keys"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        if keys.contains_key(key) {
            return;
        }
        keys.insert(key.to_string(), self.proof_to_keep(did, proof));
        let mut entries = vec![json!({"op": "freeze", "did": did, "entry": {"keys": keys}})];
        if !self.lists(did) && existing.is_none() {
            let mut unlisted: Vec<String> = self
                .freezes
                .keys()
                .filter(|d| !self.lists(d) && *d != did)
                .cloned()
                .collect();
            while unlisted.len() + 1 > self.max_unlisted_freezes && !unlisted.is_empty() {
                let first = unlisted.remove(0);
                entries.push(json!({"op": "unfreeze", "did": first}));
            }
        }
        self.write(entries);
    }

    /// `proof`, without its heartbeats past [`MAX_OPENING_BYTES`] when `did`
    /// is not listed and [`MAX_LONG_PROOFS`] such proofs are kept already.
    fn proof_to_keep(&self, did: &str, proof: &Value) -> Value {
        let beats = proof
            .get("heartbeats")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let sizes: Vec<usize> = beats
            .iter()
            .map(|b| opening_text(b).map_or(0, |t| t.len()))
            .collect();
        if self.lists(did) || sizes.iter().all(|n| *n <= MAX_OPENING_BYTES) {
            return proof.clone();
        }
        let held = self
            .freezes
            .iter()
            .filter(|(other, _)| !self.lists(other))
            .filter_map(|(_, entry)| entry.get("keys").and_then(Value::as_object))
            .flat_map(Map::values)
            .filter(|kept| kept.get("long") == Some(&Value::Bool(true)))
            .count();
        let mut out = proof.clone();
        if held < MAX_LONG_PROOFS {
            out["long"] = Value::Bool(true);
            return out;
        }
        let mut gone = proof
            .get("notKept")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut short = Vec::new();
        for (beat, size) in beats.into_iter().zip(sizes) {
            if size <= MAX_OPENING_BYTES {
                short.push(beat);
            } else {
                gone.push(json!({"session": beat.get("session_id"), "bytes": size}));
            }
        }
        out["heartbeats"] = Value::Array(short);
        out["notKept"] = Value::Array(gone);
        out
    }

    /// The operator's reset after a key rotation. Refused for a frozen key.
    /// True when the DID was frozen.
    pub fn rotate_key(&mut self, did: &str, new_key: &str) -> Result<bool> {
        let existing = self.freezes.get(did).cloned();
        if existing
            .as_ref()
            .and_then(|e| e.get("keys"))
            .is_some_and(|k| k.get(new_key).is_some())
        {
            return Err(CoreError::Json("new_key_is_frozen".into()));
        }
        self.write(vec![json!({"op": "drop_head", "did": did})]);
        Ok(existing.is_some())
    }

    fn auth_key(issuer: &str, subject: &str) -> String {
        dumps_with(&json!([issuer, subject]), KEY_STYLE, None).unwrap_or_default()
    }

    /// What `issuer` said of `subject`, as kept.
    pub fn authority_record(&self, issuer: &str, subject: &str) -> Option<Map<String, Value>> {
        self.authority
            .get(&Self::auth_key(issuer, subject))
            .and_then(Value::as_object)
            .cloned()
    }

    /// Every authority record of `subject`, each with its `issuer`.
    pub fn authority_records_of(&self, subject: &str) -> Vec<Map<String, Value>> {
        let mut out = Vec::new();
        for (key, entry) in &self.authority {
            let Ok(Value::Array(pair)) = serde_json::from_str::<Value>(key) else {
                continue;
            };
            if pair.get(1).and_then(Value::as_str) == Some(subject) {
                let mut record = entry.as_object().cloned().unwrap_or_default();
                record.insert(
                    "issuer".into(),
                    pair.first().cloned().unwrap_or(Value::Null),
                );
                out.push(record);
            }
        }
        out
    }

    /// Keep a verified state when its epoch is at least the one held.
    pub fn put_authority(&mut self, issuer: &str, subject: &str, record: Map<String, Value>) {
        let key = Self::auth_key(issuer, subject);
        if let Some(held) = self.authority.get(&key) {
            let epoch = |v: &Value| v.get("epoch").and_then(Value::as_i64).unwrap_or(i64::MIN);
            if epoch(held)
                > record
                    .get("epoch")
                    .and_then(Value::as_i64)
                    .unwrap_or(i64::MIN)
            {
                return;
            }
            if held.as_object() == Some(&record) {
                return;
            }
        }
        self.write(vec![json!({"op": "auth", "key": key, "entry": record})]);
    }

    /// The operator's reset of a subject's authority records (all, or one
    /// issuer's). How many were dropped.
    pub fn reset_authority(&mut self, subject: &str, issuer: Option<&str>) -> usize {
        let keys: Vec<String> = self
            .authority
            .keys()
            .filter(|key| {
                let Ok(Value::Array(pair)) = serde_json::from_str::<Value>(key) else {
                    return false;
                };
                pair.get(1).and_then(Value::as_str) == Some(subject)
                    && issuer.is_none_or(|i| pair.first().and_then(Value::as_str) == Some(i))
            })
            .cloned()
            .collect();
        let count = keys.len();
        self.write(
            keys.into_iter()
                .map(|key| json!({"op": "auth_drop", "key": key}))
                .collect(),
        );
        count
    }
}

fn conflict(
    did: &str,
    key: Option<&str>,
    succ: &Map<String, Value>,
    pk: &str,
    session_id: &str,
    text: Option<&str>,
) -> Option<Value> {
    if pk == GENESIS {
        return None;
    }
    let prior = succ.get(pk)?;
    let key = key?;
    let text = text?;
    if prior.get("session").and_then(Value::as_str) == Some(session_id)
        || prior.get("key").and_then(Value::as_str) != Some(key)
    {
        return None;
    }
    let second = serde_json::from_str::<Value>(text).ok()?;
    let kept = prior
        .get("opening")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty());
    let Some(prior_text) = kept else {
        // The earlier opening's signature was checked when it came, and it was
        // too long to keep.
        let bytes = prior.get("bytes")?;
        return Some(json!({
            "type": EQUIVOCATION_TYPE,
            "agent": did,
            "heartbeats": [strip_sidecars(second.as_object()?)],
            "notKept": [{"session": prior.get("session"), "bytes": bytes}],
        }));
    };
    let first = serde_json::from_str::<Value>(prior_text).ok()?;
    Some(build_equivocation_proof(did, &first, &second))
}

type Link = (String, String, Option<String>);

fn link_path(
    did: &str,
    key: Option<&str>,
    rule: ProofRule<'_>,
    head_key: &str,
    target: &str,
    links: Option<&Vec<Value>>,
) -> Option<Vec<Link>> {
    let links = links.filter(|l| !l.is_empty())?;
    let key = key?;
    let mut checked: Vec<(String, (String, Option<String>))> = Vec::new();
    for link in links.iter().take(MAX_LINEAGE_LINKS + 1) {
        if let Some((pred, session, text)) = checked_link_with(link, did, key, rule) {
            if let Some(slot) = checked.iter_mut().find(|(p, _)| *p == pred) {
                slot.1 = (session, text);
            } else {
                checked.push((pred, (session, text)));
            }
        }
    }
    let mut path = Vec::new();
    let mut current = head_key.to_string();
    for _ in 0..MAX_LINEAGE_LINKS {
        let (session, text) = checked.iter().find(|(p, _)| *p == current)?.1.clone();
        path.push((current.clone(), session.clone(), text));
        current = session_key_of(&session);
        if current == target {
            return Some(path);
        }
    }
    None
}

/// True when `link` is a well formed opening of `did` signed with `key` (a
/// multikey), under any key name of `did`. An agent reads what a vitals
/// service shows it this way, since only its key can have signed it.
pub(crate) fn opening_signed_by(link: &Value, did: &str, key: &str) -> bool {
    let Some(members) = link.as_object() else {
        return false;
    };
    if opening_text(link).is_none() {
        return false;
    }
    let signed = strip_sidecars(members);
    if heartbeat_request::shape_problem(&Value::Object(signed.clone())).is_some()
        || signed.get("subject_did").and_then(Value::as_str) != Some(did)
        || signed.get("predecessor").is_none_or(Value::is_null)
    {
        return false;
    }
    let proofs = signed
        .get("proof")
        .map(crate::record_proof::proofs_in)
        .unwrap_or_default();
    let names_the_agent = !proofs.is_empty()
        && proofs.iter().all(|p| {
            p.get("verificationMethod")
                .and_then(Value::as_str)
                .is_some_and(|m| m.split('#').next() == Some(did))
        });
    names_the_agent
        && crate::multikey::decode(key).is_ok_and(|k| {
            k.algorithm == "Ed25519" && heartbeat_request::signature_verifies(&signed, &k.raw_key)
        })
}

/// [`checked_link_with`] for both signatures and no ML-DSA key: no link holds.
pub fn checked_link(link: &Value, did: &str, key: &str) -> Option<Link> {
    crate::nesting::deep_guard!(None; link);
    checked_link_with(link, did, key, SecondProof::Required.with_key(None))
}

/// (predecessor key, session id, text) of a lineage link that is a well
/// formed opening of `did` signed with `key` (a multikey) under a name the
/// key is published by, and with the agent's ML-DSA key as `rule` asks, else
/// None.
pub fn checked_link_with(link: &Value, did: &str, key: &str, rule: ProofRule<'_>) -> Option<Link> {
    crate::nesting::deep_guard!(None; link);
    let members = link.as_object()?;
    let text = opening_text(link)?;
    let signed = strip_sidecars(members);
    if heartbeat_request::shape_problem(&Value::Object(signed.clone())).is_some() {
        return None;
    }
    if signed.get("subject_did").and_then(Value::as_str) != Some(did) {
        return None;
    }
    let predecessor = signed.get("predecessor")?;
    if heartbeat_request::first_heartbeat_problem(&signed).is_some() {
        return None;
    }
    let decoded = crate::multikey::decode(key).ok()?;
    if decoded.algorithm != "Ed25519"
        || heartbeat_request::signature_problem(&signed, did, Some(&decoded.raw_key), rule)
            .is_some()
    {
        return None;
    }
    let session = signed.get("session_id")?.as_str()?.to_string();
    Some((predecessor_key(predecessor), session, Some(text)))
}

/// The records a journal gives, for the `journal` rule: `{"text",
/// "exempt"?}` to `{"records": [entries]}`, or an error that names the
/// damaged line.
pub(crate) fn journal_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "text", "exempt"])?;
    let text = members
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("text must be a string".into()))?;
    let exempt: Vec<String> = members
        .get("exempt")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|d| d.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let mut registry = LineageRegistry::new(&exempt);
    registry.load(text)?;
    Ok(json!({"records": registry.snapshot()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DID: &str = "did:web:agent.example";
    const KEY: &str = "zKey";

    fn opening(session: &str, after: &str, long: bool) -> Value {
        json!({
            "subject_did": DID, "session_id": session, "predecessor": {"session": after},
            "filler": "y".repeat(if long { MAX_OPENING_BYTES + 1 } else { 10 }),
        })
    }

    fn follow(registry: &mut LineageRegistry, session: &str, long: bool) -> LineageDecision {
        let opening = opening(session, "root", long);
        let decision = registry.decide(
            DID,
            Some(KEY),
            session,
            Some(&opening),
            opening.get("predecessor"),
            None,
            &mut |_| None,
            false,
        );
        if decision.accept {
            registry.apply(DID, Some(KEY), &decision, None, &mut |_, _| false);
        }
        decision
    }

    fn after_root(listed: bool) -> LineageRegistry {
        let exempt: Vec<String> = listed.then(|| DID.to_string()).into_iter().collect();
        let mut registry = LineageRegistry::new(&exempt);
        let root = LineageDecision {
            new_head: Some(("root".into(), None)),
            ..LineageDecision::default()
        };
        registry.apply(DID, Some(KEY), &root, None, &mut |_, _| false);
        registry
    }

    #[test]
    fn two_openings_after_one_session_freeze_the_key_whatever_their_size() {
        for listed in [true, false] {
            for (first, second) in [(true, true), (true, false), (false, true), (false, false)] {
                let mut registry = after_root(listed);
                let one = follow(&mut registry, "one", first);
                assert!(one.accept);
                assert_eq!(long_opening(&one).is_some(), first);
                let two = follow(&mut registry, "two", second);
                assert_eq!(two.reason.as_deref(), Some(AGENT_FROZEN));
                let proof = two.proof.unwrap();
                registry.freeze(DID, Some(KEY), &proof);
                assert!(registry.frozen(DID, Some(KEY)).is_some());
                let whole = listed || !first;
                let beats = proof["heartbeats"].as_array().unwrap();
                assert_eq!(beats.len(), if whole { 2 } else { 1 });
                assert_eq!(proof.get("notKept").is_none(), whole);
                assert_eq!(beats.last().unwrap()["session_id"], "two");
            }
        }
    }

    #[test]
    fn a_long_opening_sent_again_is_no_second_key() {
        let mut registry = after_root(false);
        assert!(follow(&mut registry, "one", true).accept);
        assert!(follow(&mut registry, "one", true).accept);
    }

    #[test]
    fn the_freeze_stays_when_there_is_no_room_for_a_long_proof() {
        let mut registry = LineageRegistry::new(&[]);
        for n in 0..=MAX_LONG_PROOFS {
            let did = format!("did:web:a{n}.example");
            let proof = build_equivocation_proof(
                &did,
                &opening("one", "root", false),
                &opening("two", "root", true),
            );
            registry.freeze(&did, Some(KEY), &proof);
            let kept = registry.frozen(&did, Some(KEY)).unwrap();
            let beats = kept["heartbeats"].as_array().unwrap().len();
            assert_eq!(beats, if n < MAX_LONG_PROOFS { 2 } else { 1 });
            assert_eq!(kept.get("notKept").is_some(), n == MAX_LONG_PROOFS);
        }
    }
}
