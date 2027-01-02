//! The vitals service's side: one heartbeat in, one answer out.
//!
//! A vitals service asks of every heartbeat "are you still alive, and still
//! you?". It checks the heartbeat's shape, its signature under the agent's
//! own key, who it is meant for, when it was sent, the agent's actions, the
//! order of the heartbeats in the session and the canary chain that links
//! them. When all is well it answers with a live pass for the agent (not yet
//! signed: the host signs it with the service's own key).
//!
//! It keeps what it knows of each session in a [`SessionStore`] and the
//! history of each agent's sessions in a [`LineageRegistry`]. The whole
//! service can be written as JSON and read back, so a language that calls the
//! core through JSON holds one text between calls.
//!
//! This follows `vouch/heartbeat/vitals.py` (the reference) check for check,
//! in the same order, with the same refusal reasons.

use std::collections::BTreeMap;

use base64::Engine;
use serde_json::{json, Map, Value};

use crate::authority_state::{self, AUTHORITY_ISSUER_UNTRUSTED, AUTHORITY_STATE_MISSING};
use crate::behavioral::{digest_problem, DEFAULT_MAX_RESOURCES};
use crate::canary::{self, VerifierState};
use crate::error::{CoreError, Result};
use crate::heartbeat_lineage::{
    put_last, LineageDecision, LineageRegistry, AGENT_FROZEN, KEY_STYLE, SESSION_SUPERSEDED,
};
use crate::heartbeat_request::{
    self, ShapeProblem, BODY_NOT_JSON, BODY_TOO_LARGE, MAX_AUTHORITY_STATE_BYTES,
    MAX_EVIDENCE_ITEMS,
};
use crate::lineage::strip_sidecars;
use crate::live_pass_build::{
    build_live_pass, quorum_live_pass_id, LivePassAuthority, LivePassParts,
};
use crate::py_json_line::dumps_with;
use crate::record_proof::SecondProof;
use crate::rule_request::object;

const NS: i128 = 1_000_000_000;

/// The refusal for a heartbeat from the vitals service's own identity: its
/// DID, or its key under another DID. An agent never gets a live pass from
/// itself.
pub const SUBJECT_IS_VITALS: &str = "subject_is_vitals";
/// The refusal reason of a broken canary chain.
pub const CHAIN_BROKEN: &str = "canary_chain_broken";
/// A heartbeat from an agent the service does not take.
pub const AGENT_NOT_ACCEPTED: &str = "agent_not_accepted";
/// The store holds as many sessions as it may.
pub const TOO_MANY_SESSIONS: &str = "too_many_sessions";
/// The store holds as many sessions of this agent as it may.
pub const TOO_MANY_SESSIONS_FOR_AGENT: &str = "too_many_sessions_for_agent";

/// The most sessions all agents hold together.
pub const DEFAULT_MAX_SESSIONS: usize = 20_000;
/// The most live sessions of one agent (and the most latched ones).
pub const DEFAULT_MAX_SESSIONS_PER_AGENT: usize = 100;
/// The smaller cap for agents that are not listed, on an open service.
pub const MAX_SESSIONS_PER_UNLISTED_AGENT: usize = 10;
/// A quiet session is forgotten after this many intervals at the least.
pub const SESSION_IDLE_INTERVALS: f64 = 10.0;
/// Latched sessions of agents that are not listed share at most this part
/// of the room (one in four), and are kept a day.
pub const UNLISTED_LATCH_SHARE_DIVISOR: usize = 4;
pub const DEFAULT_UNLISTED_LATCH_SECONDS: f64 = 24.0 * 3600.0;
/// In a quorum, a heartbeat may be at most this far ahead of the clock, and
/// at most this old.
pub const QUORUM_MAX_CLOCK_SKEW_SECONDS: i128 = 2;
pub const QUORUM_MAX_REQUEST_AGE_SECONDS: i128 = 15;

fn json_err(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

fn iso(ns: i128) -> String {
    crate::time::epoch_seconds_to_iso(ns.div_euclid(NS) as i64)
}

/// When a heartbeat came, to the microsecond, for the lapse clock. A beat
/// every 250 ms lapses after about a second, so whole seconds would make a
/// session look up to a second older than it is. A time on a whole second is
/// written as before, with no fraction, and the text matches the Python
/// reference (`_seen_iso`).
fn seen_iso(ns: i128) -> String {
    let mut text = iso(ns);
    let micros = ns.rem_euclid(NS) / 1_000;
    if micros != 0 {
        text.pop();
        let digits = format!("{micros:06}");
        text.push('.');
        text.push_str(digits.trim_end_matches('0'));
        text.push('Z');
    }
    text
}

fn parse_ns(value: Option<&Value>) -> Option<i128> {
    value
        .and_then(Value::as_str)
        .and_then(|t| crate::time::parse_protocol_time_ns(t).ok())
}

fn seconds(ns: i128) -> f64 {
    ns as f64 / 1e9
}

fn truthy(value: Option<&Value>) -> bool {
    crate::grant_chain::truthy(value)
}

/// The store key of one session: the JSON array `[did, session id]`.
pub fn session_key(did: &str, session_id: &str) -> String {
    dumps_with(&json!([did, session_id]), KEY_STYLE, None).unwrap_or_default()
}

fn agent_of_key(key: &str) -> String {
    if key.starts_with('[') {
        if let Ok(Value::Array(pair)) = serde_json::from_str::<Value>(key) {
            if let Some(did) = pair.first().and_then(Value::as_str) {
                return did.to_string();
            }
        }
    }
    key.split("::").next().unwrap_or_default().to_string()
}

/// True for a session that lapsed, broke or was superseded: it stays
/// refused until an operator resets it.
pub fn is_latched(state: &Map<String, Value>) -> bool {
    truthy(state.get("lapsed"))
        || truthy(state.get("canary_broken"))
        || truthy(state.get("superseded"))
}

// ---------------------------------------------------------------------------
// The session store
// ---------------------------------------------------------------------------

/// Where a vitals service keeps its sessions, in memory, with the reference's
/// bounds: a quiet live session is forgotten after `idle` seconds; each agent
/// holds at most its cap of live sessions and as many latched ones; all
/// agents together hold at most `max_total`; latches of agents that are not
/// listed share a quarter of the room and are kept a day. Listed agents are
/// never refused by the total and their latches never run out.
#[derive(Debug, Clone)]
pub struct SessionStore {
    idle: f64,
    evict_idle: Option<f64>,
    max_total: usize,
    max_per_agent: usize,
    max_per_other: Option<usize>,
    exempt: Vec<String>,
    max_unlisted_latched: usize,
    unlisted_latch_seconds: f64,
    /// Live sessions, oldest change first: key -> [changed, state].
    data: Map<String, Value>,
    /// Each agent's live sessions, oldest change first.
    live_of: Map<String, Value>,
    /// Latched sessions: key -> state.
    latched: Map<String, Value>,
    latched_of: Map<String, Value>,
    /// Latched sessions of agents that are not listed: key -> when.
    unlisted_latched: Map<String, Value>,
}

fn keys_of(map: &Map<String, Value>, agent: &str) -> Vec<String> {
    map.get(agent)
        .and_then(Value::as_object)
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

fn remove_key(map: &mut Map<String, Value>, agent: &str, key: &str) {
    let mut empty = false;
    if let Some(keys) = map.get_mut(agent).and_then(Value::as_object_mut) {
        keys.shift_remove(key);
        empty = keys.is_empty();
    }
    if empty {
        map.shift_remove(agent);
    }
}

fn add_key_last(map: &mut Map<String, Value>, agent: &str, key: &str) {
    let keys = map
        .entry(agent.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(keys) = keys.as_object_mut() {
        put_last(keys, key, Value::Null);
    }
}

impl SessionStore {
    #[allow(clippy::too_many_arguments)]
    fn new(
        idle: f64,
        evict_idle: Option<f64>,
        max_total: usize,
        max_per_agent: usize,
        max_per_other: Option<usize>,
        exempt: Vec<String>,
    ) -> Self {
        Self {
            idle,
            evict_idle,
            max_total,
            max_per_agent,
            max_per_other,
            exempt,
            max_unlisted_latched: (max_total / UNLISTED_LATCH_SHARE_DIVISOR).max(1),
            unlisted_latch_seconds: DEFAULT_UNLISTED_LATCH_SECONDS,
            data: Map::new(),
            live_of: Map::new(),
            latched: Map::new(),
            latched_of: Map::new(),
            unlisted_latched: Map::new(),
        }
    }

    fn listed(&self, agent: &str) -> bool {
        self.exempt.iter().any(|d| d == agent)
    }

    fn cap_for(&self, agent: &str) -> usize {
        match self.max_per_other {
            Some(other) if !self.listed(agent) => self.max_per_agent.min(other),
            _ => self.max_per_agent,
        }
    }

    fn changed(&self, key: &str) -> f64 {
        self.data
            .get(key)
            .and_then(|e| e.get(0))
            .and_then(Value::as_f64)
            .unwrap_or(f64::NEG_INFINITY)
    }

    fn unlist_live(&mut self, key: &str) -> String {
        self.data.shift_remove(key);
        let agent = agent_of_key(key);
        remove_key(&mut self.live_of, &agent, key);
        agent
    }

    fn drop_latched(&mut self, key: &str) {
        self.latched.shift_remove(key);
        self.unlisted_latched.shift_remove(key);
        let agent = agent_of_key(key);
        remove_key(&mut self.latched_of, &agent, key);
    }

    fn unlisted_latch_expired(&self, key: &str, now: f64) -> bool {
        self.unlisted_latched
            .get(key)
            .and_then(Value::as_f64)
            .is_some_and(|at| now - at >= self.unlisted_latch_seconds)
    }

    fn prune(&mut self, now: f64) {
        while let Some(first) = self.data.keys().next().cloned() {
            if now - self.changed(&first) < self.idle {
                break;
            }
            self.unlist_live(&first);
        }
        while let Some(first) = self.unlisted_latched.keys().next().cloned() {
            if !self.unlisted_latch_expired(&first, now) {
                break;
            }
            self.drop_latched(&first);
        }
    }

    fn make_own_room(&mut self, agent: &str, now: f64) -> core::result::Result<(), &'static str> {
        let Some(oldest) = keys_of(&self.live_of, agent).into_iter().next() else {
            return Ok(());
        };
        if let Some(evict) = self.evict_idle {
            if now - self.changed(&oldest) >= evict {
                self.unlist_live(&oldest);
                return Ok(());
            }
        }
        Err(TOO_MANY_SESSIONS_FOR_AGENT)
    }

    fn make_room(&mut self, agent: &str, now: f64) -> core::result::Result<(), &'static str> {
        if self.listed(agent) || self.data.len() + self.latched.len() < self.max_total {
            return Ok(());
        }
        if let Some(evict) = self.evict_idle {
            let mut victim = None;
            for key in self.data.keys() {
                if now - self.changed(key) < evict {
                    break;
                }
                if !self.listed(&agent_of_key(key)) {
                    victim = Some(key.clone());
                    break;
                }
            }
            if let Some(victim) = victim {
                self.unlist_live(&victim);
                return Ok(());
            }
        }
        Err(TOO_MANY_SESSIONS)
    }

    fn latch(
        &mut self,
        key: &str,
        agent: &str,
        state: &Map<String, Value>,
        now: f64,
    ) -> core::result::Result<(), &'static str> {
        if self.latched.contains_key(key) {
            self.latched
                .insert(key.to_string(), Value::Object(state.clone()));
            return Ok(());
        }
        if self.data.contains_key(key) {
            self.unlist_live(key);
        } else {
            self.make_room(agent, now)?;
        }
        loop {
            let keys = keys_of(&self.latched_of, agent);
            if keys.len() < self.cap_for(agent) {
                break;
            }
            self.drop_latched(&keys[0]);
        }
        if !self.listed(agent) {
            while self.unlisted_latched.len() >= self.max_unlisted_latched {
                let Some(first) = self.unlisted_latched.keys().next().cloned() else {
                    break;
                };
                self.drop_latched(&first);
            }
            self.unlisted_latched.insert(key.to_string(), json!(now));
        }
        add_key_last(&mut self.latched_of, agent, key);
        self.latched
            .insert(key.to_string(), Value::Object(state.clone()));
        Ok(())
    }

    /// The state of one session, or None.
    pub fn get(&mut self, key: &str, now: f64) -> Option<Map<String, Value>> {
        if let Some(latched) = self.latched.get(key).and_then(Value::as_object).cloned() {
            if self.unlisted_latch_expired(key, now) {
                self.drop_latched(key);
                return None;
            }
            return Some(latched);
        }
        if !self.data.contains_key(key) {
            return None;
        }
        if now - self.changed(key) >= self.idle {
            self.unlist_live(key);
            return None;
        }
        self.data
            .get(key)
            .and_then(|e| e.get(1))
            .and_then(Value::as_object)
            .cloned()
    }

    /// Keep `state` for one session. A refusal names the cap that is full.
    pub fn put(
        &mut self,
        key: &str,
        state: &Map<String, Value>,
        now: f64,
    ) -> core::result::Result<(), &'static str> {
        self.prune(now);
        let agent = agent_of_key(key);
        if is_latched(state) {
            return self.latch(key, &agent, state, now);
        }
        if self.latched.contains_key(key) {
            return Ok(());
        }
        if !self.data.contains_key(key) {
            if keys_of(&self.live_of, &agent).len() >= self.cap_for(&agent) {
                self.make_own_room(&agent, now)?;
            }
            self.make_room(&agent, now)?;
        }
        add_key_last(&mut self.live_of, &agent, key);
        put_last(
            &mut self.data,
            key,
            json!([now, Value::Object(state.clone())]),
        );
        Ok(())
    }

    /// Forget one session: the operator's reset.
    pub fn delete(&mut self, key: &str) {
        if self.latched.contains_key(key) {
            self.drop_latched(key);
        } else if self.data.contains_key(key) {
            self.unlist_live(key);
        }
    }

    /// The keys of every session kept.
    pub fn known_sessions(&mut self, now: f64) -> Vec<String> {
        self.prune(now);
        self.data
            .keys()
            .chain(self.latched.keys())
            .cloned()
            .collect()
    }

    fn to_json(&self) -> Value {
        json!({
            "data": self.data,
            "liveOf": self.live_of,
            "latched": self.latched,
            "latchedOf": self.latched_of,
            "unlistedLatched": self.unlisted_latched,
        })
    }

    fn read_json(&mut self, value: &Value) -> Result<()> {
        let part = |name: &str| -> Result<Map<String, Value>> {
            match value.get(name) {
                Some(Value::Object(m)) => Ok(m.clone()),
                _ => Err(json_err(format!("vitals.store.{name} must be an object"))),
            }
        };
        self.data = part("data")?;
        self.live_of = part("liveOf")?;
        self.latched = part("latched")?;
        self.latched_of = part("latchedOf")?;
        self.unlisted_latched = part("unlistedLatched")?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

/// How a vitals service treats session lineage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineageMode {
    Off,
    Report,
    Enforce,
}

/// A vitals service's settings, as checked.
#[derive(Debug, Clone)]
pub struct VitalsSettings {
    pub did: String,
    pub interval: f64,
    pub max_missed: u64,
    pub live_pass_validity: u64,
    pub require_audience: bool,
    pub quorum_members: Option<Vec<String>>,
    pub initial_trust: f64,
    pub decay_lambda: f64,
    pub max_ttl: u64,
    pub scope: Vec<String>,
    pub max_request_age: i128,
    pub require_action_leaf_hashes: bool,
    pub clock_skew: i128,
    pub session_lineage: LineageMode,
    pub trusted: BTreeMap<String, Vec<u8>>,
    pub max_authority_state_seconds: i128,
    pub lapse_requires_reset: bool,
    pub max_sessions: usize,
    /// The listed agents, when the service takes only some agents.
    pub agents: Option<Vec<String>>,
    pub accept_any_did_key: bool,
    /// Keys of agents that are not did:key, as multikeys. None: not known.
    pub agent_keys: BTreeMap<String, Option<String>>,
    pub revoked: Vec<String>,
    /// Refuse a heartbeat from the service's own DID or key.
    pub refuse_own: bool,
    pub own_key: Option<Vec<u8>>,
    /// The key the service signs its live passes with.
    pub verification_method: String,
    /// The settings as given, so the service can be written again.
    pub given: Map<String, Value>,
}

/// The setting for what is asked of an authority state's ML-DSA proof
/// ([`SecondProof`]).
const AUTHORITY_STATE_PROOFS: &str = "requirePostQuantumAuthorityStates";

/// The setting for what is asked of a heartbeat's ML-DSA proof.
const HEARTBEAT_PROOFS: &str = "requirePostQuantum";

/// The service's own ML-DSA public key ("u" Multikey): the second signature
/// of each live pass, for a host that signs them itself.
const OWN_MLDSA_KEY: &str = "ownMldsaKey";

/// The setting that signs live passes with the Ed25519 key alone.
const SIGN_BOTH: &str = "postQuantum";

const SETTINGS: &[&str] = &[
    "did",
    "interval",
    "maxMissed",
    "livePassValidity",
    "requireAudience",
    "quorumMembers",
    "initialTrust",
    "decayLambda",
    "maxTtl",
    "scope",
    "maxRequestAge",
    "requireActionLeafHashes",
    "clockSkewSeconds",
    "sessionLineage",
    "trustedAuthorities",
    AUTHORITY_STATE_PROOFS,
    HEARTBEAT_PROOFS,
    "maxAuthorityStateSeconds",
    "lapseRequiresReset",
    "maxSessions",
    "agents",
    "acceptAnyDidKey",
    "agentKeys",
    "revoked",
    "refuseOwn",
    "ownKey",
    OWN_MLDSA_KEY,
    SIGN_BOTH,
    "verificationMethod",
];

fn whole(members: &Map<String, Value>, name: &str, default: u64, least: u64) -> Result<u64> {
    match members.get(name) {
        None => Ok(default),
        Some(v) => match v.as_u64() {
            Some(n) if n >= least => Ok(n),
            _ => Err(json_err(format!(
                "settings.{name} must be a whole number of at least {least}"
            ))),
        },
    }
}

fn number(members: &Map<String, Value>, name: &str, default: f64) -> Result<f64> {
    match members.get(name) {
        None => Ok(default),
        Some(Value::Number(n)) => n
            .as_f64()
            .filter(|f| f.is_finite())
            .ok_or_else(|| json_err(format!("settings.{name} must be a number"))),
        Some(_) => Err(json_err(format!("settings.{name} must be a number"))),
    }
}

fn flag(members: &Map<String, Value>, name: &str, default: bool) -> Result<bool> {
    match members.get(name) {
        None => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(json_err(format!("settings.{name} must be true or false"))),
    }
}

fn did_list(members: &Map<String, Value>, name: &str) -> Result<Option<Vec<String>>> {
    match members.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|d| {
                d.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| json_err(format!("settings.{name} must be a list of DIDs")))
            })
            .collect::<Result<Vec<_>>>()
            .map(Some),
        Some(_) => Err(json_err(format!("settings.{name} must be a list of DIDs"))),
    }
}

fn raw_key(text: &str) -> Option<Vec<u8>> {
    let decoded = crate::multikey::decode(text).ok()?;
    (decoded.algorithm == "Ed25519").then_some(decoded.raw_key)
}

impl VitalsSettings {
    /// The settings from JSON, checked.
    pub fn from_json(value: &Value) -> Result<Self> {
        let members = object(value, SETTINGS)?;
        let did = members
            .get("did")
            .and_then(Value::as_str)
            .filter(|d| d.starts_with("did:"))
            .ok_or_else(|| json_err("settings.did must be the vitals service's DID"))?
            .to_string();
        let interval = number(members, "interval", 60.0)?;
        if interval <= 0.0 {
            return Err(json_err(
                "settings.interval must be a number of seconds above 0",
            ));
        }
        let session_lineage = match members.get("sessionLineage").map(Value::as_str) {
            None | Some(Some("report")) => LineageMode::Report,
            Some(Some("off")) => LineageMode::Off,
            Some(Some("enforce")) => LineageMode::Enforce,
            _ => {
                return Err(json_err(
                    "session_lineage must be one of off, report, enforce",
                ))
            }
        };
        let max_authority_state_seconds = whole(members, "maxAuthorityStateSeconds", 3600, 1)?;
        let quorum_members = match did_list(members, "quorumMembers")? {
            Some(list) if list.is_empty() => None,
            Some(list) => {
                let mut sorted = list.clone();
                sorted.sort();
                sorted.dedup();
                if sorted.len() < 2 || list.len() > crate::lineage::MAX_AUDIENCE {
                    return Err(json_err(format!(
                        "quorum_members must name 2 to {} vitals service DIDs",
                        crate::lineage::MAX_AUDIENCE
                    )));
                }
                if !sorted.contains(&did) {
                    return Err(json_err(
                        "quorum_members must include this vitals service's own DID",
                    ));
                }
                Some(sorted)
            }
            None => None,
        };
        let trusted = match members.get("trustedAuthorities") {
            None | Some(Value::Null) => BTreeMap::new(),
            Some(Value::Object(map)) if map.is_empty() => BTreeMap::new(),
            Some(Value::Object(map)) => {
                let mut entries = Vec::new();
                for (authority, given) in map {
                    let (key, _) = crate::record_proof::pin_keys(given).ok_or_else(|| {
                        json_err(format!(
                            "trusted authority {authority}: no usable ML-DSA key"
                        ))
                    })?;
                    let key = match key {
                        Value::Null => None,
                        Value::String(text) => Some(raw_key(&text).ok_or_else(|| {
                            json_err(format!(
                                "trusted authority {authority}: no usable Ed25519 key"
                            ))
                        })?),
                        _ => return Err(json_err("trustedAuthorities values must be multikeys")),
                    };
                    entries.push((authority.clone(), key));
                }
                authority_state::trusted_authority_keys(&entries)?
            }
            Some(Value::Array(list)) if list.is_empty() => BTreeMap::new(),
            Some(other) => authority_state::trusted_authorities_from_json(other)?,
        };
        SecondProof::from_json(members.get(AUTHORITY_STATE_PROOFS))?;
        SecondProof::from_json(members.get(HEARTBEAT_PROOFS))?;
        flag(members, SIGN_BOTH, true)?;
        if members
            .get(OWN_MLDSA_KEY)
            .is_some_and(|key| !key.is_null() && !crate::lineage::is_session_mldsa_key(key))
        {
            return Err(json_err("settings.ownMldsaKey must be an ML-DSA Multikey"));
        }
        let scope = match members.get("scope") {
            None => vec!["agent_actions".to_string()],
            Some(Value::Array(items)) => items
                .iter()
                .map(|s| {
                    s.as_str()
                        .map(str::to_string)
                        .ok_or_else(|| json_err("settings.scope must be a list of text"))
                })
                .collect::<Result<Vec<_>>>()?,
            Some(_) => return Err(json_err("settings.scope must be a list of text")),
        };
        let mut agent_keys = BTreeMap::new();
        if let Some(keys) = members.get("agentKeys") {
            let keys = keys
                .as_object()
                .ok_or_else(|| json_err("agentKeys must be an object"))?;
            for (agent, given) in keys {
                let (key, _) = crate::record_proof::pin_keys(given)
                    .ok_or_else(|| json_err(format!("agentKeys {agent}: no usable ML-DSA key")))?;
                agent_keys.insert(agent.clone(), key.as_str().map(str::to_string));
            }
        }
        let own_key = match members.get("ownKey") {
            None | Some(Value::Null) => None,
            Some(Value::String(text)) => Some(
                raw_key(text)
                    .ok_or_else(|| json_err("settings.ownKey must be an Ed25519 multikey"))?,
            ),
            Some(_) => return Err(json_err("settings.ownKey must be an Ed25519 multikey")),
        };
        let clock_skew = whole(members, "clockSkewSeconds", 30, 0)?;
        let verification_method = match members.get("verificationMethod") {
            None | Some(Value::Null) => crate::verification_method::ed25519_method(&did),
            Some(Value::String(m)) => m.clone(),
            Some(_) => return Err(json_err("settings.verificationMethod must be text")),
        };
        Ok(Self {
            verification_method,
            did,
            interval,
            max_missed: whole(members, "maxMissed", 2, 0)?,
            live_pass_validity: whole(members, "livePassValidity", 120, 1)?,
            require_audience: flag(members, "requireAudience", false)?,
            quorum_members,
            initial_trust: number(members, "initialTrust", 1.0)?,
            decay_lambda: number(members, "decayLambda", 0.01)?,
            max_ttl: whole(members, "maxTtl", 3600, 0)?,
            scope,
            max_request_age: i128::from(whole(members, "maxRequestAge", 120, 0)?),
            require_action_leaf_hashes: flag(members, "requireActionLeafHashes", true)?,
            clock_skew: i128::from(clock_skew),
            session_lineage,
            trusted,
            max_authority_state_seconds: i128::from(max_authority_state_seconds),
            lapse_requires_reset: flag(members, "lapseRequiresReset", false)?,
            max_sessions: whole(members, "maxSessions", DEFAULT_MAX_SESSIONS as u64, 1)? as usize,
            agents: did_list(members, "agents")?,
            accept_any_did_key: flag(members, "acceptAnyDidKey", false)?,
            agent_keys,
            revoked: did_list(members, "revoked")?.unwrap_or_default(),
            refuse_own: flag(members, "refuseOwn", false)?,
            own_key,
            given: members.clone(),
        })
    }

    /// The ML-DSA key the settings give an agent.
    fn agent_mldsa_key(&self, did: &str) -> Option<Vec<u8>> {
        let given = self.given.get("agentKeys")?.get(did)?;
        crate::record_proof::pin_keys(given)?.1
    }

    /// The key that makes the second signature of a live pass, or None when
    /// the settings say `postQuantum: false`.
    fn live_pass_mldsa(&self) -> Result<Option<Vec<u8>>> {
        if self.given.get(SIGN_BOTH) == Some(&Value::Bool(false)) {
            return Ok(None);
        }
        self.given
            .get(OWN_MLDSA_KEY)
            .and_then(crate::decision::mldsa_key_from_json)
            .map(Some)
            .ok_or_else(|| {
                json_err(
                    "a live pass has two signatures: give settings.ownMldsaKey, the vitals \
                     service's ML-DSA key (vouch init --add-post-quantum-key makes one), or \
                     settings.postQuantum: false to sign with the Ed25519 key alone",
                )
            })
    }

    /// What is asked of a heartbeat's ML-DSA proof.
    fn heartbeat_proofs(&self) -> SecondProof {
        SecondProof::from_json(self.given.get(HEARTBEAT_PROOFS)).unwrap_or(SecondProof::Required)
    }

    /// The trusted authorities, each with the ML-DSA key the settings give it.
    fn authority_pins(&self) -> BTreeMap<String, authority_state::AuthorityKeys> {
        let given = self.given.get("trustedAuthorities");
        self.trusted
            .iter()
            .map(|(did, ed25519)| {
                let keys = authority_state::AuthorityKeys {
                    ed25519: ed25519.clone(),
                    mldsa: given
                        .and_then(|all| all.get(did))
                        .and_then(crate::record_proof::pin_keys)
                        .and_then(|(_, mldsa)| mldsa),
                };
                (did.clone(), keys)
            })
            .collect()
    }

    fn keeps_lapses(&self) -> bool {
        self.lapse_requires_reset && self.session_lineage == LineageMode::Enforce
    }

    fn lapse_seconds(&self) -> f64 {
        (self.max_missed as f64 + 2.0) * self.interval
    }

    /// How long a quiet session must be kept.
    pub fn session_idle_seconds(&self) -> f64 {
        let interval = self.interval.max(1.0);
        (SESSION_IDLE_INTERVALS.max(self.max_missed as f64 + 3.0) * interval)
            .max((self.max_request_age + self.clock_skew) as f64 + interval)
            .max(self.live_pass_validity as f64)
    }

    /// How long a live session must be quiet before a new one may take its
    /// place in a full store.
    pub fn session_evict_seconds(&self) -> f64 {
        let interval = self.interval.max(1.0);
        ((self.max_missed as f64 + 2.0) * interval)
            .max((self.max_request_age + self.clock_skew) as f64 + interval)
    }

    fn revoked(&self, did: &str) -> bool {
        self.revoked.iter().any(|d| d == did)
    }

    fn listed(&self, did: &str) -> bool {
        self.agents
            .as_ref()
            .is_some_and(|a| a.iter().any(|d| d == did))
    }
}

// ---------------------------------------------------------------------------
// The answer
// ---------------------------------------------------------------------------

/// What a vitals service says to one heartbeat.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Verdict {
    pub ok: bool,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
    /// With `canary_chain_broken`: the heartbeats that broke the chain.
    pub evidence: Vec<Value>,
    /// With `agent_frozen`: the proof that froze the agent.
    pub equivocation: Option<Value>,
    /// With `predecessor_mismatch` or `lineage_required`: the head kept.
    pub lineage_head: Option<Value>,
    /// The live pass, not yet signed.
    pub live_pass: Option<Map<String, Value>>,
}

impl Verdict {
    fn no(reason: impl Into<String>) -> Self {
        Self {
            reasons: vec![reason.into()],
            ..Self::default()
        }
    }

    fn reasons(reasons: Vec<String>) -> Self {
        Self {
            reasons,
            ..Self::default()
        }
    }

    /// The answer as JSON: `{ok, reasons, warnings, evidence, equivocation,
    /// lineageHead, livePass}`.
    pub fn to_json(&self) -> Value {
        let words = (!self.ok).then(|| refusal_words(&self.reasons));
        json!({
            "words": words,
            "ok": self.ok,
            "reasons": self.reasons,
            "warnings": self.warnings,
            "evidence": self.evidence,
            "evidenceText": self.evidence.iter().map(|e| {
                String::from_utf8(crate::jcs::canonicalize(e)).unwrap_or_default()
            }).collect::<Vec<_>>(),
            "equivocation": self.equivocation,
            "lineageHead": self.lineage_head,
            "livePass": self.live_pass,
        })
    }
}

/// An authority state the service verified itself.
#[derive(Debug, Clone)]
struct AuthorityRecord {
    digest: String,
    epoch: i64,
    status: String,
    issuer: String,
    subject: String,
    valid_from_ns: i128,
    valid_until_ns: i128,
    state: String,
}

impl AuthorityRecord {
    fn stored(&self) -> Map<String, Value> {
        let mut out = Map::new();
        out.insert("digest".into(), Value::from(self.digest.as_str()));
        out.insert("epoch".into(), Value::from(self.epoch));
        out.insert("status".into(), Value::from(self.status.as_str()));
        out.insert("valid_until".into(), Value::from(iso(self.valid_until_ns)));
        out.insert("state".into(), Value::from(self.state.as_str()));
        out
    }
}

// ---------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------

/// One vitals service: its settings, its sessions and its lineage records.
#[derive(Debug, Clone)]
pub struct VitalsService {
    pub settings: VitalsSettings,
    store: SessionStore,
    lineage: LineageRegistry,
    started_ns: i128,
}

/// The condition of `did`'s chain head when lapses hold until a reset:
/// "lapsed", "broken", "superseded", or None for a session still beating.
fn head_condition(
    s: &VitalsSettings,
    store: &mut SessionStore,
    started: i128,
    now: i128,
    did: &str,
    head: &Map<String, Value>,
) -> Option<&'static str> {
    let session = head.get("session").and_then(Value::as_str);
    let state = session.and_then(|sid| store.get(&session_key(did, sid), seconds(now)));
    if let Some(state) = state.filter(|m| !m.is_empty()) {
        if truthy(state.get("lapsed")) {
            return Some("lapsed");
        }
        if truthy(state.get("canary_broken")) {
            return Some("broken");
        }
        if truthy(state.get("superseded")) {
            return Some("superseded");
        }
        return overdue(s, state.get("last_seen_at"), now).then_some("lapsed");
    }
    let last = [head.get("seen"), head.get("at")]
        .into_iter()
        .flatten()
        .find(|v| truthy(Some(v)));
    let since = match last {
        None => started,
        Some(last) => {
            // The record may be up to an interval behind the last heartbeat.
            let since_last = parse_ns(Some(last)).map(|t| seconds(started - t));
            if since_last.is_none_or(|q| q >= s.lapse_seconds() + s.interval) {
                return Some("lapsed");
            }
            parse_ns(Some(last)).unwrap_or(started).max(started)
        }
    };
    (seconds(now - since) >= s.lapse_seconds()).then_some("lapsed")
}

/// The rule that keeps a lineage head from being let go: with lapses that
/// hold until a reset, a head is kept unless its session still beats (or its
/// chain broke, which never holds a successor back).
fn kept_by<'a>(
    s: &'a VitalsSettings,
    store: &'a mut SessionStore,
    started: i128,
    now: i128,
) -> impl FnMut(&str, &Map<String, Value>) -> bool + 'a {
    let keeps = s.keeps_lapses();
    move |did: &str, head: &Map<String, Value>| {
        keeps
            && !matches!(
                head_condition(s, store, started, now, did, head),
                None | Some("broken")
            )
    }
}

fn overdue(s: &VitalsSettings, since: Option<&Value>, now: i128) -> bool {
    match parse_ns(since) {
        None => true,
        Some(seen) => seconds(now - seen) >= s.lapse_seconds(),
    }
}

fn session_condition(
    store: &mut SessionStore,
    now: i128,
    did: &str,
    sid: &str,
) -> Option<&'static str> {
    let state = store.get(&session_key(did, sid), seconds(now))?;
    if state.is_empty() {
        return None;
    }
    if truthy(state.get("lapsed")) {
        Some("lapsed")
    } else if truthy(state.get("canary_broken")) {
        Some("broken")
    } else if truthy(state.get("superseded")) {
        Some("superseded")
    } else {
        None
    }
}

fn sent_later(issued_ns: i128, accepted: Option<&Value>) -> bool {
    let Some(accepted) = parse_ns(accepted) else {
        return false;
    };
    issued_ns.div_euclid(NS) * NS > accepted
}

fn read_evidence(state: &Map<String, Value>) -> Vec<Value> {
    heartbeat_request::read_evidence(state.get("evidence").unwrap_or(&Value::Null))
}

fn new_state() -> Map<String, Value> {
    let mut state = Map::new();
    state.insert("last_commitment".into(), Value::Null);
    state.insert("expecting_reveal".into(), Value::Bool(false));
    state.insert("last_interval".into(), Value::Null);
    state.insert("last_seen_at".into(), Value::Null);
    state.insert("lapsed".into(), Value::Bool(false));
    state
}

impl VitalsService {
    /// A new service with no sessions. `now` is when it starts.
    pub fn new(settings: VitalsSettings, now_ns: i128) -> Self {
        let exempt = settings.agents.clone().unwrap_or_default();
        let max_per_other = (settings.agents.is_some()
            && (settings.accept_any_did_key || exempt.is_empty()))
        .then_some(MAX_SESSIONS_PER_UNLISTED_AGENT);
        let store = SessionStore::new(
            settings.session_idle_seconds(),
            Some(settings.session_evict_seconds()),
            settings.max_sessions,
            DEFAULT_MAX_SESSIONS_PER_AGENT,
            max_per_other,
            exempt.clone(),
        );
        Self {
            lineage: LineageRegistry::new(&exempt),
            settings,
            store,
            started_ns: now_ns.div_euclid(NS) * NS,
        }
    }

    /// The service's DID.
    pub fn did(&self) -> &str {
        &self.settings.did
    }

    /// Read a journal (the lineage records a file store kept) into the
    /// service before its first heartbeat.
    pub fn load_journal(&mut self, text: &str) -> Result<()> {
        self.lineage.load(text)
    }

    /// The journal lines written since the last call.
    pub fn take_journal(&mut self) -> Vec<String> {
        self.lineage.take_written()
    }

    fn agent_key(&self, did: &str) -> Option<Vec<u8>> {
        let given = self
            .settings
            .agent_keys
            .get(did)
            .and_then(|k| k.as_deref())
            .and_then(raw_key);
        given.or_else(|| heartbeat_request::did_key_public_key(did))
    }

    /// Take `pin` as the keys of the agent `did`: its ML-DSA "u" Multikey as
    /// `{"mldsa": key}`, with `"ed25519"` beside it for a DID that is not a
    /// did:key.
    pub fn trust_agent(&mut self, did: &str, pin: &Value) -> Result<()> {
        crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); pin);
        let mut given = self.settings.given.clone();
        let keys = given
            .entry("agentKeys")
            .or_insert_with(|| Value::Object(Map::new()));
        keys.as_object_mut()
            .ok_or_else(|| json_err("agentKeys must be an object"))?
            .insert(did.to_string(), pin.clone());
        self.settings = VitalsSettings::from_json(&Value::Object(given))?;
        Ok(())
    }

    /// One heartbeat, as text, at `now`.
    pub fn check_text(&mut self, text: &str, now: i128) -> Verdict {
        match heartbeat_request::read_request(text) {
            Ok(members) => self.check(&Value::Object(members), now),
            Err(reason) => {
                if self.settings.agents.is_some() {
                    return Verdict::no(AGENT_NOT_ACCEPTED);
                }
                match reason {
                    BODY_TOO_LARGE => Verdict::no(BODY_TOO_LARGE),
                    BODY_NOT_JSON => Verdict::no("schema_invalid:the heartbeat is not JSON"),
                    _ => Verdict::no("schema_invalid:not a JSON object"),
                }
            }
        }
    }

    /// One heartbeat, as JSON, at `now`.
    pub fn check(&mut self, request: &Value, now: i128) -> Verdict {
        if let Some(agents) = &self.settings.agents {
            let subject = request.get("subject_did").and_then(Value::as_str);
            let listed = subject.is_some_and(|s| agents.iter().any(|a| a == s));
            let any_key = (self.settings.accept_any_did_key || agents.is_empty())
                && subject.is_some_and(|s| s.starts_with("did:key:"));
            if !(listed || any_key) {
                return Verdict::no(AGENT_NOT_ACCEPTED);
            }
        }
        match self.validate(request, now) {
            Ok(verdict) => verdict,
            Err(limit) => Verdict::no(limit),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn validate(
        &mut self,
        request: &Value,
        now: i128,
    ) -> core::result::Result<Verdict, &'static str> {
        let Some(d) = request.as_object() else {
            return Ok(Verdict::no(
                "schema_invalid:heartbeat request must be a dict",
            ));
        };
        match heartbeat_request::shape_problem(request) {
            Some(ShapeProblem::Schema(why)) => {
                return Ok(Verdict::no(format!("schema_invalid:{why}")))
            }
            Some(ShapeProblem::Canary(why)) => {
                return Ok(Verdict::no(format!("canary_chain_error:{why}")))
            }
            None => {}
        }
        let content = heartbeat_request::content_digest(d, true);
        let chain_content = heartbeat_request::content_digest(d, false);
        if let Some(misplaced) = heartbeat_request::first_heartbeat_problem(d) {
            return Ok(Verdict::no(format!("schema_invalid:{misplaced}")));
        }
        let s = self.settings.clone();
        let subject = d["subject_did"].as_str().unwrap_or_default().to_string();
        let session_id = d["session_id"].as_str().unwrap_or_default().to_string();
        let interval = d["interval_index"].as_u64().unwrap_or_default() as i128;
        let issued_ns = parse_ns(d.get("issued_at")).unwrap_or_default();

        let agent_key = self.agent_key(&subject);
        let agent_mldsa = s.agent_mldsa_key(&subject);
        let rule = s.heartbeat_proofs().with_key(agent_mldsa.as_deref());
        if let Some(reason) =
            heartbeat_request::signature_problem(d, &subject, agent_key.as_deref(), rule)
        {
            return Ok(Verdict::no(reason));
        }
        let agent_key = agent_key.unwrap_or_default();
        if s.refuse_own && (subject == s.did || s.own_key.as_deref() == Some(agent_key.as_slice()))
        {
            return Ok(Verdict::no(SUBJECT_IS_VITALS));
        }

        match d.get("audience") {
            None => {
                if s.require_audience {
                    return Ok(Verdict::no("audience_missing"));
                }
            }
            Some(audience) => {
                let named = match audience {
                    Value::String(one) => *one == s.did,
                    Value::Array(list) => list.iter().any(|a| a.as_str() == Some(s.did.as_str())),
                    _ => false,
                };
                if !named {
                    return Ok(Verdict::no("audience_mismatch"));
                }
            }
        }

        let age = now - issued_ns;
        let (mut age_limit, mut future_limit) = (s.max_request_age, s.clock_skew);
        if s.quorum_members.is_some() {
            age_limit = age_limit.min(QUORUM_MAX_REQUEST_AGE_SECONDS);
            future_limit = future_limit.min(QUORUM_MAX_CLOCK_SKEW_SECONDS);
        }
        if age > age_limit * NS {
            return Ok(Verdict::no("issued_at_too_old"));
        }
        if -age > future_limit * NS {
            return Ok(Verdict::no("issued_at_in_future"));
        }

        if let Some(reason) =
            heartbeat_request::action_root_problem(d, s.require_action_leaf_hashes)
        {
            return Ok(Verdict::no(reason));
        }

        let mut reasons: Vec<String> = Vec::new();
        if let Some(problem) = digest_problem(&d["behavioralDigest"], DEFAULT_MAX_RESOURCES) {
            reasons.push(format!("behavioral_digest_invalid:{problem}"));
        }

        let key = session_key(&subject, &session_id);
        let mut live_pass_time = now;
        let now_f = seconds(now);
        let mode = s.session_lineage;
        let key_mk = crate::multikey::encode_ed25519_public(&agent_key).ok();
        let mut warnings: Vec<String> = Vec::new();
        if mode != LineageMode::Off {
            if let Some(frozen) = self.lineage.frozen(&subject, key_mk.as_deref()) {
                if mode == LineageMode::Enforce {
                    return Ok(Verdict {
                        equivocation: Some(frozen),
                        ..Verdict::no(AGENT_FROZEN)
                    });
                }
                warnings.push(AGENT_FROZEN.into());
            }
        }
        let loaded = self.store.get(&key, now_f);
        let mut state = loaded.clone().unwrap_or_else(new_state);
        if truthy(state.get("lapsed")) {
            return Ok(Verdict::no("session_lapsed"));
        }
        if truthy(state.get("canary_broken")) {
            return Ok(Verdict {
                evidence: read_evidence(&state),
                ..Verdict::no(CHAIN_BROKEN)
            });
        }
        if truthy(state.get("superseded")) {
            return Ok(Verdict::no(SESSION_SUPERSEDED));
        }

        let authority = match self.authority_check(d, &subject, now) {
            Err(reason) => return Ok(Verdict::no(reason)),
            Ok(record) => record,
        };

        let predecessor = d.get("predecessor");
        let opening = predecessor.map(|_| Value::Object(strip_sidecars(d)));
        let links = d.get("lineage").and_then(Value::as_array);
        let keeps = mode == LineageMode::Enforce && s.keeps_lapses();
        if keeps && loaded.is_none() {
            match self.lineage.head(&subject) {
                None => {
                    let listed = self.lineage.lists(&subject) || s.listed(&subject);
                    if !listed {
                        let mut kept = kept_by(&s, &mut self.store, self.started_ns, now);
                        if !self.lineage.room_for(&subject, opening.as_ref(), &mut kept) {
                            return Ok(Verdict::no(TOO_MANY_SESSIONS));
                        }
                    }
                }
                Some(head) => {
                    if head.get("session").and_then(Value::as_str) == Some(session_id.as_str())
                        && head_condition(
                            &s,
                            &mut self.store,
                            self.started_ns,
                            now,
                            &subject,
                            &head,
                        ) == Some("lapsed")
                    {
                        return Ok(Verdict::no("session_lapsed"));
                    }
                }
            }
        }

        let mut decision: Option<LineageDecision> = None;
        if mode != LineageMode::Off && loaded.is_none() {
            let started = self.started_ns;
            let store = &mut self.store;
            let lineage = &self.lineage;
            let mut head_state = |sid: &str| -> Option<&'static str> {
                if keeps {
                    let mut head = lineage.head(&subject).unwrap_or_default();
                    if head.get("session").and_then(Value::as_str) != Some(sid) {
                        head = Map::new();
                        head.insert("session".into(), Value::from(sid));
                    }
                    head_condition(&s, store, started, now, &subject, &head)
                } else {
                    session_condition(store, now, &subject, sid)
                }
            };
            let mut found = lineage.decide_with(
                &subject,
                key_mk.as_deref(),
                rule,
                &session_id,
                opening.as_ref(),
                predecessor,
                links,
                &mut head_state,
                s.lapse_requires_reset,
            );
            if let Some(proof) = found.proof.clone() {
                if mode == LineageMode::Enforce {
                    self.lineage.freeze(&subject, key_mk.as_deref(), &proof);
                    return Ok(Verdict {
                        equivocation: Some(proof),
                        ..Verdict::no(AGENT_FROZEN)
                    });
                }
                warnings.push(AGENT_FROZEN.into());
                found = LineageDecision {
                    new_head: Some((session_id.clone(), None)),
                    ..LineageDecision::default()
                };
            } else if !found.accept {
                let reason = found.reason.clone().unwrap_or_default();
                if mode == LineageMode::Enforce {
                    return Ok(Verdict {
                        lineage_head: found.head.clone(),
                        ..Verdict::no(reason)
                    });
                }
                warnings.push(reason);
                found.accept = true;
                found.superseded = None;
                if found.new_head.is_none() {
                    found.new_head = Some((session_id.clone(), None));
                }
            } else if mode != LineageMode::Enforce {
                found.superseded = None;
            }
            if let Some(size) = crate::heartbeat_lineage::long_opening(&found) {
                warnings.push(format!("opening_too_long:{size}"));
            }
            decision = Some(found);
        }

        let last_interval = state
            .get("last_interval")
            .and_then(Value::as_u64)
            .map(i128::from);
        let accepted_chain = state
            .get("last_chain_digest")
            .and_then(Value::as_str)
            .map(str::to_string);
        let same_heartbeat = match &accepted_chain {
            Some(chain) => *chain == chain_content,
            None => {
                state.get("last_request_digest").and_then(Value::as_str) == Some(content.as_str())
            }
        };
        let answered = [state.get("answered_issued_at"), state.get("last_issued_at")]
            .into_iter()
            .flatten()
            .find(|v| truthy(Some(v)))
            .cloned();
        let resend = reasons.is_empty()
            && last_interval == Some(interval)
            && same_heartbeat
            && truthy(state.get("last_seen_at"))
            && sent_later(issued_ns, answered.as_ref());
        if let Some(last) = last_interval {
            if !resend && interval <= last {
                if interval == last && accepted_chain.is_some() && !same_heartbeat {
                    return self.break_chain(&key, &state, request, now_f);
                }
                if interval < last && sent_later(issued_ns, state.get("last_issued_at")) {
                    return self.break_chain(&key, &state, request, now_f);
                }
                reasons.push(format!("stale_interval_index:{interval}<= last={last}"));
                return Ok(Verdict::reasons(reasons));
            }
        }

        let missed = self.missed_intervals(&state, interval, now);
        if reasons.is_empty() && missed > i128::from(s.max_missed) {
            if keeps && !overdue(&s, state.get("last_seen_at"), now) {
                return Ok(Verdict::no(format!(
                    "interval_index_ahead_of_clock:{interval}"
                )));
            }
            state.insert("lapsed".into(), Value::Bool(true));
            self.store.put(&key, &state, now_f)?;
            return Ok(Verdict::no(format!(
                "missed_heartbeats:{missed}>{}",
                s.max_missed
            )));
        }

        let mut accepted_issued = issued_ns;
        let mut live_pass_digest = content.clone();
        if resend {
            live_pass_time = parse_ns(state.get("last_seen_at")).unwrap_or(now);
            if let Some(t) = parse_ns(state.get("last_issued_at")) {
                accepted_issued = t;
            }
            if let Some(digest) = state.get("last_request_digest").and_then(Value::as_str) {
                live_pass_digest = digest.to_string();
            }
            state.insert("answered_issued_at".into(), Value::from(iso(issued_ns)));
            self.store.put(&key, &state, now_f)?;
        } else {
            let expecting = truthy(state.get("expecting_reveal"));
            let verifier = VerifierState {
                last_commitment: state
                    .get("last_commitment")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                expecting_reveal: expecting,
                broken: false,
            };
            let reveal = d.get("canaryReveal");
            let mut opening_reveal = reveal.cloned();
            let skipped = match last_interval {
                Some(last) if expecting => interval - last - 1,
                _ => 0,
            };
            if skipped > 0 {
                let earlier: Vec<Value> = d
                    .get("canaryEarlierReveals")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                opening_reveal = None;
                if reveal.is_some() && (earlier.len() as i128) < skipped {
                    reasons.push("missed_heartbeats_unverifiable".into());
                    if keeps {
                        return Ok(Verdict::reasons(reasons));
                    }
                    state.insert("lapsed".into(), Value::Bool(true));
                    self.store.put(&key, &state, now_f)?;
                    return Ok(Verdict::reasons(reasons));
                }
                if reveal.is_some() {
                    opening_reveal = Some(earlier[earlier.len() - skipped as usize].clone());
                }
            }
            let observed =
                canary::observe(&verifier, &d["canaryCommitment"], opening_reveal.as_ref());
            let (chain_ok, next) = match observed {
                Ok(result) => result,
                Err(e) => {
                    reasons.push(format!("canary_chain_error:{e}"));
                    (false, verifier.clone())
                }
            };
            if !chain_ok {
                reasons.push(CHAIN_BROKEN.into());
                if expecting {
                    let mut broken = self.break_chain(&key, &state, request, now_f)?;
                    broken.reasons = reasons;
                    return Ok(broken);
                }
            }
            if !reasons.is_empty() {
                return Ok(Verdict::reasons(reasons));
            }
            let mut fresh = Map::new();
            fresh.insert("last_commitment".into(), json!(next.last_commitment));
            fresh.insert(
                "expecting_reveal".into(),
                Value::Bool(next.expecting_reveal),
            );
            fresh.insert("last_interval".into(), json!(interval as u64));
            fresh.insert("last_seen_at".into(), Value::from(seen_iso(now)));
            fresh.insert("lapsed".into(), Value::Bool(false));
            fresh.insert("canary_broken".into(), Value::Bool(false));
            fresh.insert("last_request_digest".into(), Value::from(content.as_str()));
            fresh.insert(
                "last_chain_digest".into(),
                Value::from(chain_content.as_str()),
            );
            fresh.insert("last_issued_at".into(), Value::from(iso(issued_ns)));
            fresh.insert("answered_issued_at".into(), Value::from(iso(issued_ns)));
            let last = heartbeat_request::evidence_text(request);
            if last.is_none() {
                // Too long to keep: its size is said if the chain breaks.
                let size = crate::heartbeat_lineage::opening_text(request).map_or(0, |t| t.len());
                fresh.insert("last_heartbeat_bytes".into(), json!(size));
            }
            fresh.insert(
                "last_heartbeat".into(),
                last.map_or(Value::Null, Value::from),
            );
            self.store.put(&key, &fresh, now_f)?;
            if let Some(decision) = &decision {
                let at = keeps.then(|| seen_iso(now));
                self.apply_lineage(&subject, key_mk.as_deref(), decision, at.as_deref(), now)?;
            }
            if keeps {
                // Also the first heartbeat after a restart, which this vitals
                // service takes up again with no change of head.
                self.touch_head(&subject, &session_id, now);
            }
        }
        if let Some(record) = &authority {
            self.lineage
                .put_authority(&record.issuer, &subject, record.stored());
        }

        let pass_authority = authority.as_ref().map(|r| LivePassAuthority {
            digest: r.digest.clone(),
            epoch: r.epoch.max(0) as u64,
            status: r.status.clone(),
            issuer: r.issuer.clone(),
            valid_until_ns: r.valid_until_ns,
        });
        let (issuers, scope, issued_at, id) = match &s.quorum_members {
            Some(members) => {
                let mut scope = s.scope.clone();
                scope.sort();
                scope.dedup();
                let id = quorum_live_pass_id(&live_pass_digest, members).ok();
                (members.clone(), scope, accepted_issued, id)
            }
            None => (vec![s.did.clone()], s.scope.clone(), live_pass_time, None),
        };
        let parts = LivePassParts {
            subject_did: &subject,
            vitals_dids: &issuers,
            decay_lambda: s.decay_lambda,
            initial_trust: s.initial_trust,
            max_ttl_seconds: s.max_ttl,
            scope: &scope,
            valid_seconds: s.live_pass_validity,
            authority_epoch: None,
            issued_at_ns: issued_at,
            live_pass_id: id.as_deref(),
            authority: pass_authority.as_ref(),
            session_id: Some(&session_id),
            job: None,
        };
        match build_live_pass(&parts) {
            Ok(pass) => Ok(Verdict {
                ok: true,
                warnings,
                live_pass: Some(pass),
                ..Verdict::default()
            }),
            Err(e) => Ok(Verdict::no(format!("schema_invalid:{e}"))),
        }
    }

    fn missed_intervals(&self, state: &Map<String, Value>, interval: i128, now: i128) -> i128 {
        let mut missed: i128 = 0;
        if let Some(last) = state.get("last_interval").and_then(Value::as_u64) {
            missed = missed.max(interval - i128::from(last) - 1);
        }
        if truthy(state.get("last_seen_at")) {
            if let Some(seen) = parse_ns(state.get("last_seen_at")) {
                let elapsed = seconds(now - seen);
                if self.settings.interval > 0.0 {
                    missed = missed.max((elapsed / self.settings.interval).floor() as i128 - 1);
                }
            }
        }
        missed.max(0)
    }

    fn break_chain(
        &mut self,
        key: &str,
        state: &Map<String, Value>,
        request: &Value,
        now_f: f64,
    ) -> core::result::Result<Verdict, &'static str> {
        let mut warnings = Vec::new();
        if let Some(size) = state.get("last_heartbeat_bytes").and_then(Value::as_u64) {
            warnings.push(format!("evidence_too_long:{size}"));
        }
        let mut long_evidence = None;
        let breaking = heartbeat_request::evidence_text(request);
        if breaking.is_none() {
            // Too long for an answer: said with its size, and kept with the
            // session for an agent the operator lists.
            if let Some(whole) = crate::heartbeat_lineage::opening_text(request) {
                warnings.push(format!("evidence_too_long:{}", whole.len()));
                let did = request.get("subject_did").and_then(Value::as_str);
                if did.is_some_and(|did| self.lineage.lists(did) || self.settings.listed(did)) {
                    long_evidence = Some(whole);
                }
            }
        }
        let kept: Vec<Value> = [
            state.get("last_heartbeat").cloned(),
            breaking.map(Value::from),
        ]
        .into_iter()
        .flatten()
        .filter(Value::is_string)
        .take(MAX_EVIDENCE_ITEMS)
        .collect();
        let mut latched = state.clone();
        latched.insert("canary_broken".into(), Value::Bool(true));
        latched.insert("evidence".into(), Value::Array(kept));
        if let Some(whole) = long_evidence {
            latched.insert("long_evidence".into(), Value::from(whole));
        }
        latched.shift_remove("last_heartbeat");
        self.store.put(key, &latched, now_f)?;
        Ok(Verdict {
            evidence: read_evidence(&latched),
            warnings,
            ..Verdict::no(CHAIN_BROKEN)
        })
    }

    fn apply_lineage(
        &mut self,
        did: &str,
        key_mk: Option<&str>,
        decision: &LineageDecision,
        at: Option<&str>,
        now: i128,
    ) -> core::result::Result<(), &'static str> {
        let mut lineage = core::mem::take(&mut self.lineage);
        {
            let mut kept = kept_by(&self.settings, &mut self.store, self.started_ns, now);
            lineage.apply(did, key_mk, decision, at, &mut kept);
        }
        self.lineage = lineage;
        if let Some(superseded) = &decision.superseded {
            let old_key = session_key(did, superseded);
            let now_f = seconds(now);
            if let Some(mut old) = self.store.get(&old_key, now_f) {
                if !is_latched(&old) {
                    old.insert("superseded".into(), Value::Bool(true));
                    self.store.put(&old_key, &old, now_f)?;
                }
            }
        }
        Ok(())
    }

    fn touch_head(&mut self, did: &str, session_id: &str, now: i128) {
        let Some(head) = self.lineage.head(did) else {
            return;
        };
        if head.get("session").and_then(Value::as_str) != Some(session_id) {
            return;
        }
        let last = [head.get("seen"), head.get("at")]
            .into_iter()
            .flatten()
            .find(|v| truthy(Some(v)));
        let age = parse_ns(last).map_or(f64::INFINITY, |t| seconds(now - t));
        // At most one journal line per agent per interval; a restart allows
        // that much (`head_condition`).
        if age >= self.settings.interval {
            self.lineage.touch_head(did, session_id, &seen_iso(now));
        }
    }

    fn authority_records(&self, subject: &str) -> Vec<Map<String, Value>> {
        self.lineage
            .authority_records_of(subject)
            .into_iter()
            .filter(|r| {
                !r.get("issuer")
                    .and_then(Value::as_str)
                    .is_some_and(|i| self.settings.revoked(i))
            })
            .collect()
    }

    fn verified_authority(
        &self,
        state: &Value,
        subject: Option<&str>,
        now: i128,
    ) -> core::result::Result<AuthorityRecord, &'static str> {
        if !state.is_object()
            || !heartbeat_request::fits(
                state,
                2 * MAX_AUTHORITY_STATE_BYTES,
                heartbeat_request::FITS_DEPTH,
            )
        {
            return Err("authority_state_invalid");
        }
        let Ok(digest) = authority_state::authority_state_digest(state) else {
            return Err("authority_state_invalid");
        };
        let canonical = crate::jcs::canonicalize_to_string(state);
        if canonical.len() > MAX_AUTHORITY_STATE_BYTES {
            return Err("authority_state_too_large");
        }
        let issuer = match state.get("issuer") {
            Some(Value::Array(list)) if !list.is_empty() => list[0].as_str(),
            Some(Value::String(s)) => Some(s.as_str()),
            _ => None,
        };
        let Some(issuer) = issuer.filter(|i| self.settings.trusted.contains_key(*i)) else {
            return Err(AUTHORITY_ISSUER_UNTRUSTED);
        };
        if self.settings.revoked(issuer) {
            return Err("authority_revoked");
        }
        let text = serde_json::to_string(state).unwrap_or_default();
        let second = SecondProof::from_json(self.settings.given.get(AUTHORITY_STATE_PROOFS))
            .map_err(|_| "authority_state_invalid")?;
        let passport = authority_state::verify_authority_state_bound_text_with(
            &text,
            None,
            Some(&self.settings.authority_pins()),
            None,
            second.with_key(None),
            &iso(now),
            self.settings.clock_skew.min(120) as i64,
        )
        .ok()
        .flatten();
        let Some(passport) = passport else {
            let expired = parse_ns(state.get("validUntil")).is_some_and(|until| until < now);
            return Err(if expired {
                AUTHORITY_STATE_MISSING
            } else {
                "authority_state_invalid"
            });
        };
        if subject.is_some_and(|s| s != passport.subject_did) {
            return Err("authority_state_subject_mismatch");
        }
        let from = crate::time::parse_protocol_time_ns(&passport.valid_from).unwrap_or_default();
        let until = crate::time::parse_protocol_time_ns(&passport.valid_until).unwrap_or_default();
        if until - from > self.settings.max_authority_state_seconds * NS {
            return Err("authority_state_lifetime_too_long");
        }
        Ok(AuthorityRecord {
            digest,
            epoch: passport.authority_epoch,
            status: passport.status,
            issuer: passport.issuer_did,
            subject: passport.subject_did,
            valid_from_ns: from,
            valid_until_ns: until,
            state: canonical,
        })
    }

    fn authority_check(
        &self,
        d: &Map<String, Value>,
        subject: &str,
        now: i128,
    ) -> core::result::Result<Option<AuthorityRecord>, &'static str> {
        let held = self.authority_records(subject);
        let wanted = d.get("authorityStateDigest").and_then(Value::as_str);
        let mut state = d.get("authorityState").filter(|v| !v.is_null()).cloned();
        if state.is_none() {
            if let Some(wanted) = wanted {
                for record in &held {
                    let text = record
                        .get("state")
                        .and_then(Value::as_str)
                        .filter(|t| !t.is_empty());
                    if record.get("digest").and_then(Value::as_str) == Some(wanted) {
                        if let Some(text) = text {
                            state = authority_state::parse_authority_state_text(text).ok();
                            break;
                        }
                    }
                }
            }
        }
        let Some(state) = state else {
            if wanted.is_some() || !held.is_empty() {
                return Err(AUTHORITY_STATE_MISSING);
            }
            return Ok(None);
        };
        let Some(wanted) = wanted else {
            return Err(authority_state::AUTHORITY_STATE_DIGEST_MISMATCH);
        };
        if authority_state::authority_state_digest(&state)
            .ok()
            .as_deref()
            != Some(wanted)
        {
            return Err(authority_state::AUTHORITY_STATE_DIGEST_MISMATCH);
        }
        let record = self.verified_authority(&state, Some(subject), now)?;
        if let Some(mine) = self.lineage.authority_record(&record.issuer, subject) {
            if mine
                .get("epoch")
                .and_then(Value::as_i64)
                .unwrap_or(i64::MIN)
                > record.epoch
            {
                return Err("authority_state_stale");
            }
        }
        for other in &held {
            let replaced = other.get("issuer").and_then(Value::as_str)
                == Some(record.issuer.as_str())
                && other
                    .get("epoch")
                    .and_then(Value::as_i64)
                    .unwrap_or(i64::MAX)
                    <= record.epoch;
            if other.get("status").and_then(Value::as_str) != Some("active") && !replaced {
                return Err("authority_status_not_active");
            }
        }
        if record.status != "active" {
            return Err("authority_status_not_active");
        }
        if let Some(epoch) = d.get("authorityEpoch").and_then(Value::as_i64) {
            if epoch != record.epoch {
                return Err("authority_epoch_mismatch");
            }
        }
        Ok(Some(record))
    }

    /// Take a newer authority state from anyone: `(kept, reason)`.
    pub fn push_authority_state(&mut self, state: &Value, now: i128) -> (bool, String) {
        let record = match self.verified_authority(state, None, now) {
            Err(reason) => return (false, reason.to_string()),
            Ok(record) => record,
        };
        if let Some(held) = self
            .lineage
            .authority_record(&record.issuer, &record.subject)
        {
            let held_epoch = held
                .get("epoch")
                .and_then(Value::as_i64)
                .unwrap_or(i64::MIN);
            if held_epoch > record.epoch {
                return (false, "authority_state_stale".into());
            }
            if held_epoch == record.epoch {
                let held_from = held
                    .get("state")
                    .and_then(Value::as_str)
                    .and_then(|t| serde_json::from_str::<Value>(t).ok())
                    .and_then(|v| parse_ns(v.get("validFrom")));
                if held_from.is_none_or(|from| record.valid_from_ns <= from) {
                    return (false, "authority_state_stale".into());
                }
            }
        }
        let (issuer, subject) = (record.issuer.clone(), record.subject.clone());
        self.lineage
            .put_authority(&issuer, &subject, record.stored());
        (true, "kept".into())
    }

    /// The operator's reset of the authority records kept for an agent.
    pub fn reset_authority(&mut self, subject: &str, issuer: Option<&str>) -> usize {
        self.lineage.reset_authority(subject, issuer)
    }

    /// The operator's reset after an agent rotated its key. True when the
    /// agent was frozen. A frozen key is refused.
    pub fn rotate_agent_key(&mut self, subject: &str, new_key: &str) -> Result<bool> {
        let raw =
            raw_key(new_key).ok_or_else(|| json_err("new_key must be an Ed25519 public key"))?;
        let mk = crate::multikey::encode_ed25519_public(&raw)?;
        self.lineage.rotate_key(subject, &mk)
    }

    /// The operator's reset of one session. True when it was latched.
    pub fn reset_session(&mut self, subject: &str, session_id: &str, now: i128) -> bool {
        let key = session_key(subject, session_id);
        let now_f = seconds(now);
        let mut latched = self.store.get(&key, now_f).is_some_and(|s| is_latched(&s));
        if self.settings.keeps_lapses() {
            if let Some(head) = self.lineage.head(subject) {
                if head.get("session").and_then(Value::as_str) == Some(session_id) {
                    let s = self.settings.clone();
                    latched =
                        head_condition(&s, &mut self.store, self.started_ns, now, subject, &head)
                            == Some("lapsed")
                            || latched;
                    self.lineage.drop_head(subject, session_id);
                }
            }
        }
        self.store.delete(&key);
        latched
    }

    /// The state kept for one session, or None.
    pub fn session_state(
        &mut self,
        subject: &str,
        session_id: &str,
        now: i128,
    ) -> Option<Map<String, Value>> {
        self.store
            .get(&session_key(subject, session_id), seconds(now))
    }

    /// The keys of every session kept.
    pub fn known_sessions(&mut self, now: i128) -> Vec<String> {
        self.store.known_sessions(seconds(now))
    }

    /// An agent's lineage records: its head, frozen keys, proofs and
    /// authority records.
    pub fn lineage_view(&self, subject: &str) -> Value {
        let head = self.lineage.head(subject).map(Value::Object);
        let mut records = self.lineage.authority_records_of(subject);
        records.sort_by(|a, b| {
            a.get("issuer")
                .and_then(Value::as_str)
                .cmp(&b.get("issuer").and_then(Value::as_str))
        });
        json!({
            "head": head,
            "frozenKeys": self.lineage.frozen_keys(subject),
            "equivocations": self.lineage.equivocations(subject),
            "authority": records,
        })
    }

    /// The whole service as JSON, to keep between calls.
    pub fn to_json(&self) -> Value {
        json!({
            "settings": self.settings.given,
            "started": iso(self.started_ns),
            "store": self.store.to_json(),
            "lineage": self.lineage.snapshot(),
        })
    }

    /// The service from [`Self::to_json`].
    pub fn from_json(value: &Value) -> Result<Self> {
        let members = object(value, &["settings", "started", "store", "lineage"])?;
        let settings = VitalsSettings::from_json(
            members
                .get("settings")
                .ok_or_else(|| json_err("vitals.settings is required"))?,
        )?;
        let started = parse_ns(members.get("started"))
            .ok_or_else(|| json_err("vitals.started must be a protocol time"))?;
        let mut service = Self::new(settings, started);
        service.store.read_json(
            members
                .get("store")
                .ok_or_else(|| json_err("vitals.store is required"))?,
        )?;
        let entries = members
            .get("lineage")
            .and_then(Value::as_array)
            .ok_or_else(|| json_err("vitals.lineage must be a list"))?;
        let exempt = service.settings.agents.clone().unwrap_or_default();
        service.lineage = LineageRegistry::from_snapshot(&exempt, entries)?;
        Ok(service)
    }
}

// ---------------------------------------------------------------------------
// Signing the live pass, and refusals in plain words
// ---------------------------------------------------------------------------

/// The proof a live pass will carry (without its value) and the 64 bytes
/// the vitals service signs for it, dated `created`.
pub fn live_pass_to_sign(
    live_pass: &Map<String, Value>,
    verification_method: &str,
    created: &str,
) -> Result<(Map<String, Value>, [u8; 64])> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass);
    let mut unsigned = live_pass.clone();
    unsigned.shift_remove("proof");
    let mut proof = Map::new();
    proof.insert("type".into(), crate::data_integrity::PROOF_TYPE.into());
    proof.insert(
        "cryptosuite".into(),
        crate::data_integrity::CRYPTOSUITE_ID.into(),
    );
    proof.insert("created".into(), created.into());
    proof.insert("verificationMethod".into(), verification_method.into());
    proof.insert("proofPurpose".into(), "assertionMethod".into());
    let document = Value::Object(unsigned);
    crate::data_integrity::add_document_context(&document, &mut proof);
    let input = crate::proof_json::hash_data(&document, &proof)?;
    Ok((proof, input))
}

/// The live pass with the proof made from `signature`. The signature must
/// verify under `public_key`, the vitals service's own key, so a signer that
/// used another key is found before the live pass leaves.
pub fn attach_live_pass_signature(
    live_pass: &Map<String, Value>,
    proof: &Map<String, Value>,
    signature: &[u8],
    public_key: &[u8],
) -> Result<Map<String, Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass, proof);
    let mut signed = live_pass.clone();
    signed.shift_remove("proof");
    signed.insert("proof".into(), crate::proof_json::attach(proof, signature)?);
    if !crate::data_integrity::verify_proof(&Value::Object(signed.clone()), public_key)? {
        return Err(json_err(
            "the live pass's signature does not verify under the vitals service's key",
        ));
    }
    Ok(signed)
}

/// The unsigned ML-DSA member of a live pass, and the bytes it signs.
fn live_pass_second(
    live_pass: &Map<String, Value>,
    did: &str,
    public_key: &[u8],
    created: &str,
) -> Result<(Map<String, Value>, crate::pq::MlDsaLevel, Vec<u8>)> {
    let level = crate::pq::MlDsaLevel::of_public_len(public_key.len())
        .ok_or_else(|| json_err("settings.ownMldsaKey cannot be read"))?;
    let mut base = live_pass.clone();
    base.shift_remove("proof");
    let method = format!("{did}#key-2");
    let (proof, input) =
        crate::hybrid::mldsa_to_sign(&Value::Object(base), level, &method, created)?;
    Ok((proof, level, input))
}

/// The live pass signed with both of the vitals service's keys. `sign`
/// answers for the Ed25519 key, which may be held elsewhere.
pub fn sign_live_pass_with(
    live_pass: &Map<String, Value>,
    verification_method: &str,
    public_key: &[u8],
    sign: &mut dyn FnMut(&[u8]) -> Result<Vec<u8>>,
    mldsa: Option<crate::hybrid::PqSigner<'_, crate::pq::MlDsaKeyPair>>,
    created: &str,
) -> Result<Map<String, Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); live_pass);
    let (proof, input) = live_pass_to_sign(live_pass, verification_method, created)?;
    let mut signed = attach_live_pass_signature(live_pass, &proof, &sign(&input)?, public_key)?;
    if let Some(second) = mldsa {
        let mut base = live_pass.clone();
        base.shift_remove("proof");
        let base = Value::Object(base);
        let member =
            crate::hybrid::mldsa_member(&base, second.key, second.verification_method, created)?;
        signed.insert(
            "proof".into(),
            Value::Array(vec![signed["proof"].clone(), member]),
        );
    }
    Ok(signed)
}

const LAPSED: &str = "Too many heartbeats were missed, so the session lapsed. Start a new session: agent.start_heartbeats() does this on its own.";
const SECOND_COPY: &str =
    "A second copy of the agent's key may be sending heartbeats. Someone should look at it.";

fn reason_words(code: &str) -> Option<String> {
    let words = match code {
        SUBJECT_IS_VITALS => "This heartbeat comes from the vitals service's own key. A vitals service never gives a live pass to itself.",
        "signature_missing" => "The heartbeat is not signed. agent.heartbeat() makes signed ones.",
        "signature_invalid" => "The heartbeat's signature does not check out under the agent's key.",
        "post_quantum_required" => "The heartbeat has one signature and needs two. Update the agent, or take one: requirePostQuantum: false in the vitals service's settings (vouch vitals --no-require-post-quantum).",
        "mldsa_key_missing" => "The vitals service has no ML-DSA key for this agent, so it cannot check the heartbeat's second signature. Give it the key the agent prints with vouch whoami --mldsa-key: agentKeys {\"did:...\": {\"mldsa\": \"u...\"}} (vouch vitals --mldsa-key DID=KEY). Or check one signature: requirePostQuantum: false (vouch vitals --no-require-post-quantum).",
        "signature_key_unresolved" => "The vitals service cannot find the agent's key. A did:key agent works offline; for any other DID, give the vitals service a key_resolver.",
        "audience_missing" => "The heartbeat does not name this vitals service. Make it with agent.heartbeat(to=vitals.did).",
        "audience_mismatch" => "The heartbeat is meant for another vitals service.",
        "issued_at_too_old" => "The heartbeat is too old. Send a fresh one.",
        "issued_at_in_future" => "The heartbeat is dated in the future. Check the agent's clock.",
        "stale_interval_index" => "The vitals service already has a later heartbeat of this session. This one is old, or another copy of the agent's key is ahead of it.",
        CHAIN_BROKEN => return Some(format!("The heartbeats of this session do not follow each other. {SECOND_COPY} The session stays refused until an operator resets it.")),
        "session_lapsed" | "missed_heartbeats" | "missed_heartbeats_unverifiable" => LAPSED,
        "schema_invalid" => "The heartbeat is not in the right shape.",
        "action_leaf_hashes_missing" => "The heartbeat does not list its actions.",
        "action_leaf_hashes_invalid" => "The heartbeat's list of actions cannot be read.",
        "action_merkle_root_mismatch" => "The heartbeat's list of actions does not match its summary.",
        "behavioral_digest_invalid" => "The heartbeat's activity summary cannot be read.",
        "lineage_required" => "The vitals service needs to know which session this one follows. agent.start_heartbeats() handles this on its own.",
        "predecessor_mismatch" => return Some(format!("This session names another session before it than the one the vitals service has on record for this agent. {SECOND_COPY}")),
        "predecessor_lapsed" => "The session this one follows lapsed, and an operator must reset it first.",
        SESSION_SUPERSEDED => return Some(format!("A newer session of this agent is running. {SECOND_COPY}")),
        AGENT_FROZEN => "This agent is frozen: its key signed two different sessions, so it may be held twice. Replace the key.",
        "revoked" => "This agent was revoked.",
        "revocation_unavailable" => "The vitals service cannot tell right now whether the agent was revoked, so it refuses.",
        TOO_MANY_SESSIONS => "The vitals service holds too many sessions right now. Try again later.",
        TOO_MANY_SESSIONS_FOR_AGENT => "The vitals service holds too many sessions of this agent right now. Try again later.",
        _ => return None,
    };
    Some(words.to_string())
}

/// `text` for a message: cut to `limit` characters, with each character
/// that does not print written as its escape (as the reference's `_plain`).
pub fn plain(text: &str, limit: usize) -> String {
    let mut cut: String = text.chars().take(limit).collect();
    if text.chars().count() > limit {
        cut.push_str("...");
    }
    let mut out = String::with_capacity(cut.len());
    for c in cut.chars() {
        let printable = !(c.is_control()
            || matches!(c as u32, 0x7f..=0xa0 | 0xad | 0x2028 | 0x2029 | 0xfeff)
            || (c.is_whitespace() && c != ' '));
        if printable {
            out.push(c);
            continue;
        }
        match c {
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x100 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out
}

/// The first refusal reason in plain words, with its code, for a person:
/// "The heartbeat is meant for another vitals service. (audience_mismatch)".
pub fn refusal_words(reasons: &[String]) -> String {
    let Some(first) = reasons.first() else {
        return "The vitals service refused this heartbeat.".to_string();
    };
    let first = plain(first, 200);
    let code = first.split(':').next().unwrap_or_default();
    let words = reason_words(code)
        .or_else(|| {
            code.starts_with("authority_")
                .then(|| "The agent's authority statement cannot be used.".to_string())
        })
        .unwrap_or_else(|| "The vitals service refused this heartbeat.".to_string());
    format!("{words} ({first})")
}

// ---------------------------------------------------------------------------
// The JSON rules
// ---------------------------------------------------------------------------

fn now_of(members: &Map<String, Value>) -> Result<i128> {
    let text = members
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| json_err("now must be a protocol time"))?;
    crate::time::parse_protocol_time_ns(text)
}

/// A new vitals service: `{"settings", "now", "journal"?}` to
/// `{"vitals"}`, the text the host keeps and hands back to `vitalsStep`.
pub(crate) fn vitals_start_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "settings", "now", "journal", "asText"])?;
    let settings = VitalsSettings::from_json(
        members
            .get("settings")
            .ok_or_else(|| json_err("settings is required"))?,
    )?;
    if settings.own_key.is_some() {
        settings.live_pass_mldsa()?;
    }
    let mut service = VitalsService::new(settings, now_of(members)?);
    if let Some(text) = members.get("journal") {
        let text = text
            .as_str()
            .ok_or_else(|| json_err("journal must be the journal's text"))?;
        service.load_journal(text)?;
    }
    Ok(
        json!({"vitals": state_out(service.to_json(), crate::grant_chain::truthy(members.get("asText")))}),
    )
}

/// The state as the host keeps it: JSON, or JSON text (for a host whose own
/// JSON reader would change big or float numbers).
fn state_out(state: Value, as_text: bool) -> Value {
    if as_text {
        Value::String(state.to_string())
    } else {
        state
    }
}

/// The state the host handed back, as JSON or as JSON text, and whether it
/// came as text.
pub(crate) fn state_in(given: Option<&Value>, name: &str) -> Result<(Value, bool)> {
    match given {
        Some(Value::String(text)) => Ok((crate::jcs::parse_deep(text)?, true)),
        Some(v @ Value::Object(_)) => Ok((v.clone(), false)),
        _ => Err(json_err(format!("{name} is required"))),
    }
}

/// One event: `{"vitals", "now", "event"}` to `{"vitals", "answer",
/// "journal"}`. The host keeps the new `vitals` and appends the `journal`
/// lines to its file, if it keeps one, before it sends the answer.
///
/// Events: `heartbeat` `{"request": text}` (an accepted one answers with
/// `sign`: the proof and the bytes to sign for the live pass), `signed`
/// `{"livePass", "proof", "signature", "mldsaSignature"}` (answers the signed
/// `livePass`; `mldsaSignature` signs `sign.mldsaSigningInput`, and is left
/// out when the settings say `postQuantum: false`; give `mldsaSecretKey` and
/// `mldsaPublicKey` in its place and the core makes it),
/// `authorityState` `{"state"}`,
/// `reset` `{"did", "sessionId" | "newKey" | "authorityIssuer"}`,
/// `trustAgent` `{"did", "keys": {"mldsa", "ed25519"?}}` (the agent's keys as
/// Multikeys, from a place the host trusts),
/// `session` `{"did", "sessionId"}`, `lineage` `{"did"}`, `sessions`.
pub(crate) fn vitals_step_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "vitals", "now", "event"])?;
    let (state, as_text) = state_in(members.get("vitals"), "vitals")?;
    let mut service = VitalsService::from_json(&state)?;
    let now = now_of(members)?;
    let event = members
        .get("event")
        .and_then(Value::as_object)
        .ok_or_else(|| json_err("event must be an object"))?;
    let text = |name: &str| -> Result<&str> {
        event
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| json_err(format!("event.{name} must be text")))
    };
    let answer = match event.get("type").and_then(Value::as_str) {
        Some("heartbeat") => {
            let verdict = service.check_text(text("request")?, now);
            let mut answer = verdict.to_json();
            if let Some(pass) = &verdict.live_pass {
                let (proof, input) =
                    live_pass_to_sign(pass, &service.settings.verification_method, &iso(now))?;
                answer["sign"] = json!({
                    "proof": proof,
                    "signingInput": base64::engine::general_purpose::STANDARD.encode(input),
                });
                if service.settings.own_key.is_some() {
                    if let Some(key) = service.settings.live_pass_mldsa()? {
                        let (_, _, second) =
                            live_pass_second(pass, &service.settings.did, &key, &iso(now))?;
                        answer["sign"]["mldsaSigningInput"] =
                            json!(base64::engine::general_purpose::STANDARD.encode(second));
                    }
                }
            }
            answer
        }
        Some("signed") => {
            let pass = event
                .get("livePass")
                .and_then(Value::as_object)
                .ok_or_else(|| json_err("event.livePass must be the live pass"))?;
            let proof = event
                .get("proof")
                .and_then(Value::as_object)
                .ok_or_else(|| json_err("event.proof must be the proof to sign"))?;
            let signature = base64::engine::general_purpose::STANDARD
                .decode(text("signature")?)
                .map_err(|_| json_err("event.signature must be base64"))?;
            let key = service
                .settings
                .own_key
                .clone()
                .ok_or_else(|| json_err("settings.ownKey is needed to sign live passes"))?;
            let mut signed = attach_live_pass_signature(pass, proof, &signature, &key)?;
            let created = proof
                .get("created")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let did = &service.settings.did;
            let own_second = service.settings.live_pass_mldsa()?;
            let given = crate::heartbeat_agent::second_signature(event, || match &own_second {
                Some(key) => Ok(Some(live_pass_second(pass, did, key, created)?.2)),
                None => Ok(None),
            })?;
            match (own_second, given) {
                (None, None) => {}
                (None, Some(_)) => {
                    return Err(json_err(
                        "the settings say postQuantum: false, so event.mldsaSignature has no use",
                    ))
                }
                (Some(_), None) => {
                    return Err(json_err(
                        "event.mldsaSignature is needed: a live pass has two signatures",
                    ))
                }
                (Some(second_key), Some(second)) => {
                    let (member, level, _) = live_pass_second(pass, did, &second_key, created)?;
                    let member = crate::hybrid::attach_mldsa(member, level, &second)?;
                    signed.insert(
                        "proof".into(),
                        Value::Array(vec![signed["proof"].clone(), member]),
                    );
                    let whole = Value::Object(signed.clone());
                    if !crate::hybrid::verify_dual_signed_by(&whole, did, &key, &second_key)? {
                        return Err(json_err(
                            "the live pass's ML-DSA signature does not verify under \
                             settings.ownMldsaKey",
                        ));
                    }
                }
            }
            json!({ "livePass": signed })
        }
        Some("authorityState") => {
            let state = event.get("state").cloned().unwrap_or(Value::Null);
            let (kept, reason) = service.push_authority_state(&state, now);
            json!({"kept": kept, "reason": reason})
        }
        Some("reset") => {
            let did = text("did")?;
            if let Some(session) = event.get("sessionId").and_then(Value::as_str) {
                json!({"wasLatched": service.reset_session(did, session, now)})
            } else if let Some(key) = event.get("newKey").and_then(Value::as_str) {
                match service.rotate_agent_key(did, key) {
                    Ok(frozen) => json!({"wasFrozen": frozen}),
                    Err(CoreError::Json(why)) => json!({"error": why}),
                    Err(e) => json!({"error": e.to_string()}),
                }
            } else {
                let issuer = text("authorityIssuer")?;
                let dropped = service.reset_authority(did, (issuer != "*").then_some(issuer));
                json!({"dropped": dropped})
            }
        }
        Some("trustAgent") => {
            let keys = event
                .get("keys")
                .filter(|v| v.is_object())
                .ok_or_else(|| json_err("event.keys must be {\"mldsa\", \"ed25519\"?}"))?;
            service.trust_agent(text("did")?, keys)?;
            json!({"trusted": true})
        }
        Some("session") => {
            let state = service.session_state(text("did")?, text("sessionId")?, now);
            json!({"session": state})
        }
        Some("lineage") => service.lineage_view(text("did")?),
        Some("sessions") => json!({"sessions": service.known_sessions(now)}),
        _ => {
            return Err(json_err(
                "event.type must be heartbeat, signed, authorityState, reset, trustAgent, session, lineage or sessions",
            ))
        }
    };
    let journal = service.take_journal();
    Ok(
        json!({"vitals": state_out(service.to_json(), as_text), "answer": answer, "journal": journal}),
    )
}

#[cfg(test)]
mod seen_time_tests {
    use super::{seen_iso, NS};

    const T: i128 = 1_772_366_401; // 2026-03-01T12:00:01Z

    #[test]
    fn a_whole_second_is_written_as_before() {
        assert_eq!(seen_iso(T * NS), "2026-03-01T12:00:01Z");
    }

    #[test]
    fn a_fraction_is_kept_to_the_microsecond_with_no_trailing_zeros() {
        assert_eq!(seen_iso(T * NS + 250_000_000), "2026-03-01T12:00:01.25Z");
        assert_eq!(seen_iso(T * NS + 1_000), "2026-03-01T12:00:01.000001Z");
        // Below a microsecond is dropped, as the Python reference drops it.
        assert_eq!(seen_iso(T * NS + 999), "2026-03-01T12:00:01Z");
    }
}
