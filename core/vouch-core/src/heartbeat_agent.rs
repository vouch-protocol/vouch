//! The agent's side: what to send next.
//!
//! An agent sends a heartbeat to its vitals service every interval. Each
//! one reports the actions since the last one (as a Merkle root and its
//! leaves), a short summary of what the agent did (the behavioral digest)
//! and the next step of a canary chain: it shows the secret it promised in
//! the heartbeat before and promises a new one. The first heartbeat of a
//! session names the session it follows, so a vitals service can tell one
//! agent's sessions apart from a copy of its key.
//!
//! This follows `vouch/heartbeat/session.py` (the reference) step for step.
//! The whole session is one JSON text the host keeps between calls. Signing
//! is the host's: a step that makes a heartbeat answers with the bytes to
//! sign, and the `signed` step takes the signature back. The host keeps the
//! new session text only after signing has worked, so a signer that fails
//! moves nothing.
//!
//! No secret goes through here: the host keeps the canary chain (see
//! [`crate::canary::CanaryChain`]) and hands in, for each new heartbeat, the
//! commitment to its fresh secret and the secret it promised the heartbeat
//! before. The session checks that the secret opens that promise.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::behavioral::{self, Activity, DEFAULT_MAX_RESOURCES};
use crate::error::{CoreError, Result};
use crate::heartbeat_request::{
    self, MAX_ACTIONS_PER_HEARTBEAT, MAX_AUTHORITY_STATE_BYTES, MAX_LINEAGE_LINKS,
};
use crate::lineage::{predecessor_problem, strip_sidecars, GENESIS, MAX_AUDIENCE};
use crate::py_json_line::{dumps_with, Style};
use crate::rule_request::object;

/// The most earlier canary reveals a heartbeat carries.
pub const MAX_EARLIER_REVEALS: usize = 16;
/// How many earlier reveals a heartbeat carries by default.
pub const DEFAULT_EARLIER_REVEALS: usize = 2;
/// The longest DID an audience may name.
pub const MAX_DID_LENGTH: usize = 1024;
/// How many opening digests the agent keeps.
const MAX_OPENING_DIGESTS: usize = 64;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
/// The lineage file is written as Python's `json.dumps(data,
/// separators=(",", ":"))`.
const FILE_STYLE: Style = Style {
    ascii: true,
    sort: false,
    compact: true,
};

fn no(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

fn audience_problem() -> String {
    format!("audience must be a vitals service DID or a list of 1 to {MAX_AUDIENCE} of them")
}

/// Whether `audience` is one DID or a list of 1 to 16 of them.
pub fn audience_ok(audience: &Value) -> bool {
    let items: Vec<&Value> = match audience {
        Value::String(_) => vec![audience],
        Value::Array(list) => list.iter().collect(),
        _ => return false,
    };
    (1..=MAX_AUDIENCE).contains(&items.len())
        && items.iter().all(|item| {
            item.as_str()
                .is_some_and(|d| !d.is_empty() && d.chars().count() <= MAX_DID_LENGTH)
        })
}

fn self_message(did: &str) -> String {
    format!(
        "An agent cannot be its own vitals service: {} would sign its own live pass, \
         and every guard refuses that. Use a vitals service with its own identity.",
        crate::heartbeat_vitals::plain(did, 120)
    )
}

fn other_vitals_message(current: &[String]) -> String {
    let named: Vec<String> = current
        .iter()
        .map(|d| crate::heartbeat_vitals::plain(d, 120))
        .collect();
    format!(
        "This agent already sends its heartbeats to {}. To use several vitals services, name \
         them all in the first call: agent.heartbeat(to=[did_a, did_b]). To move to another \
         vitals service, call agent.stop_heartbeats() first.",
        named.join(", ")
    )
}

/// The vitals service DIDs `to` names (one DID or a list), each once, in
/// order. An agent never names itself.
pub fn vitals_dids(did: &str, to: &Value) -> Result<Vec<String>> {
    let items: Vec<&Value> = match to {
        Value::Array(list) => list.iter().collect(),
        other => vec![other],
    };
    let mut dids: Vec<String> = Vec::new();
    for item in items {
        let Some(d) = item.as_str().filter(|d| d.starts_with("did:")) else {
            return Err(no(
                "to must be the vitals service's DID, the Vitals service, or a list of them: \
                 agent.heartbeat(to=vitals.did)",
            ));
        };
        if !dids.iter().any(|x| x == d) {
            dids.push(d.to_string());
        }
    }
    if !(1..=MAX_AUDIENCE).contains(&dids.len()) {
        return Err(no(format!(
            "to must name 1 to {MAX_AUDIENCE} vitals services"
        )));
    }
    if dids.iter().any(|d| d == did) {
        return Err(no(self_message(did)));
    }
    Ok(dids)
}

/// The audience for the vitals services `dids`: the one DID, or the sorted
/// list.
pub fn audience_of(dids: &[String]) -> Value {
    if dids.len() == 1 {
        return Value::from(dids[0].as_str());
    }
    let mut sorted = dids.to_vec();
    sorted.sort();
    json!(sorted)
}

/// What the agent did since its last heartbeat, for the behavioral digest.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Collector {
    pub api_calls: u64,
    pub tokens: u64,
    /// The resources named in the digest, at most 64, each once.
    pub resources: Vec<String>,
    /// Other resources touched, each once, counted in `resourcesTotal`.
    pub more: Vec<String>,
    /// When the last call was (the `now` of the record that carried it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_call_at: Option<String>,
}

impl Collector {
    fn add_resource(&mut self, resource: &str) {
        if self.resources.iter().any(|r| r == resource) || self.more.iter().any(|r| r == resource) {
            return;
        }
        if self.resources.len() < DEFAULT_MAX_RESOURCES {
            self.resources.push(resource.to_string());
        } else {
            self.more.push(resource.to_string());
        }
    }

    fn add_tokens(&mut self, tokens: &Value) -> Result<()> {
        let count = match tokens.as_i64() {
            Some(n) if n < 0 => return Err(no(format!("tokens must be non-negative, got {n}"))),
            Some(n) => n as u64,
            None => tokens
                .as_u64()
                .ok_or_else(|| no("tokens must be a whole number"))?,
        };
        self.tokens = self
            .tokens
            .checked_add(count)
            .filter(|t| *t <= MAX_SAFE_INTEGER)
            .ok_or_else(|| no("tokens must stay below 2^53"))?;
        Ok(())
    }

    /// The `behavioralDigest` for what was collected.
    pub fn digest(&self) -> Result<Map<String, Value>> {
        behavioral::build(&Activity {
            api_calls: self.api_calls,
            tokens_consumed: self.tokens,
            resources: self.resources.clone(),
            resources_total: Some((self.resources.len() + self.more.len()) as u64),
            last_call_at: self.last_call_at.clone(),
        })
    }
}

/// The agent's lineage file: its chain head, the opening it sent for it
/// (until a vitals service confirms it), its last openings and the digests
/// of every opening it signed. Byte for byte the reference's file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LineageFile {
    pub data: Map<String, Value>,
    /// The file's text, or None while there is no file.
    pub text: Option<String>,
}

impl LineageFile {
    /// The file of `did` from its text (None: there is no file). With
    /// `create` (the key is new), a missing file starts at genesis.
    pub fn open(did: &str, text: Option<&str>, create: bool) -> Result<Self> {
        let mut file = match text {
            None => {
                let mut data = Map::new();
                data.insert("did".into(), Value::from(did));
                data.insert("head".into(), Value::Null);
                data.insert("pending".into(), Value::Null);
                data.insert("openings".into(), json!([]));
                data.insert("digests".into(), json!([]));
                Self { data, text: None }
            }
            Some(text) => {
                let value = crate::jcs::parse_deep(text)
                    .map_err(|e| no(format!("the lineage file is damaged: {e}")))?;
                let Value::Object(data) = value else {
                    return Err(no("the lineage file belongs to another DID"));
                };
                if data.get("did").and_then(Value::as_str) != Some(did) {
                    return Err(no("the lineage file belongs to another DID"));
                }
                Self {
                    data,
                    text: Some(text.to_string()),
                }
            }
        };
        if create && file.text.is_none() {
            file.data.insert("genesis".into(), Value::Bool(true));
            file.save();
        }
        Ok(file)
    }

    fn save(&mut self) {
        self.text = Some(
            dumps_with(&Value::Object(self.data.clone()), FILE_STYLE, None).unwrap_or_default(),
        );
    }

    fn head(&self) -> Option<String> {
        self.data
            .get("head")
            .and_then(Value::as_str)
            .map(str::to_string)
    }

    fn genesis(&self) -> bool {
        crate::grant_chain::truthy(self.data.get("genesis"))
    }

    fn list(&self, name: &str) -> Vec<Value> {
        self.data
            .get(name)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    }

    fn record_opening(&mut self, session_id: &str, opening: &Map<String, Value>, digest: &str) {
        let stripped = Value::Object(strip_sidecars(opening));
        let mut openings: Vec<Value> = self
            .list("openings")
            .into_iter()
            .filter(|o| o.get("session_id").and_then(Value::as_str) != Some(session_id))
            .collect();
        openings.push(stripped.clone());
        let openings = tail(&openings, MAX_LINEAGE_LINKS + 1);
        let mut digests: Vec<Value> = self
            .list("digests")
            .into_iter()
            .filter(|d| d.as_str() != Some(digest))
            .collect();
        digests.push(Value::from(digest));
        let digests = tail(&digests, MAX_OPENING_DIGESTS);
        self.data.insert("head".into(), Value::from(session_id));
        self.data.insert("pending".into(), stripped);
        self.data.insert("openings".into(), Value::Array(openings));
        self.data.insert("digests".into(), Value::Array(digests));
        self.save();
    }

    fn confirm(&mut self, session_id: &str) {
        let waiting = self
            .data
            .get("pending")
            .and_then(Value::as_object)
            .is_some_and(|p| p.get("session_id").and_then(Value::as_str) == Some(session_id));
        if waiting {
            self.data.insert("pending".into(), Value::Null);
            self.save();
        }
    }
}

/// What a heartbeat waiting for its signature becomes once signed.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SigningFor {
    /// A new heartbeat.
    Build,
    /// The last heartbeat sent again.
    Resend,
    /// The opening a restart found unconfirmed in the lineage file.
    OpeningResend,
    /// The last heartbeat, signed again without its audience.
    DropPending,
}

/// What an agent remembers of one heartbeat it signed: its content and the
/// times it was dated.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SignedNote {
    pub digest: String,
    pub interval: u64,
    pub first: i64,
    pub last: i64,
}

/// The most signed heartbeats a session remembers.
const MAX_SIGNED_REMEMBERED: usize = 64;

/// One refusal reason as it is read and shown: cut to 200 characters, each
/// character that does not print written as its escape, so it can never
/// look like a log line of its own.
fn reason_text(reason: &str) -> String {
    let mut out = String::new();
    for c in reason.chars().take(200) {
        if crate::py_printable::is_printable(c) {
            out.push(c);
            continue;
        }
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) <= 0xff => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) <= 0xffff => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out
}

/// A heartbeat that waits for the host's signature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Signing {
    pub kind: SigningFor,
    /// The heartbeat as it is sent, without its proof.
    pub request: Map<String, Value>,
}

/// One agent's heartbeat session.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentSession {
    pub did: String,
    /// The agent's Ed25519 public key, as a multikey.
    pub public_key: String,
    pub verification_method: String,
    /// The agent's ML-DSA public key ("u" Multikey), which makes the second
    /// signature of each heartbeat. None: the session signs with the Ed25519
    /// key alone, as it was asked to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa_public_key: Option<String>,
    pub session_id: String,
    pub interval_index: u64,
    pub audience: Value,
    pub earlier_reveals: usize,
    pub authority_epoch: Option<u64>,
    pub authority_state: Value,
    pub predecessor: Value,
    pub attach_lineage: bool,
    pub recent_openings: Vec<Value>,
    pub opening_digests: Vec<String>,
    pub resend_opening: Value,
    /// Leaf hashes of the actions waiting to be reported, oldest first.
    pub actions: Vec<String>,
    pub collector: Collector,
    /// The commitment the last heartbeat sent: the next one shows the
    /// secret behind it.
    pub canary_commitment: Option<String>,
    pub sent_reveals: Vec<String>,
    /// The last heartbeat built, as sent.
    pub pending: Value,
    /// The heartbeats of this session this agent signed, oldest first.
    #[serde(default)]
    pub signed_notes: Vec<SignedNote>,
    /// Heartbeats below this interval may have been let go from
    /// `signed_notes`.
    #[serde(default)]
    pub forgotten_below: u64,
    pub lineage: Option<LineageFile>,
    pub signing: Option<Signing>,
    /// The session's job members, sent in its opening only: its session key,
    /// the commitment to its restart secret (no heartbeat reveals it), and
    /// the restart secret of the session it follows.
    #[serde(default)]
    pub job_opening: Map<String, Value>,
    /// The heartbeat being built is the session's last (`sessionEnd`).
    #[serde(skip)]
    pub ending: bool,
}

/// A session that signs with both keys names both session keys.
const NO_SESSION_MLDSA_KEY: &str = "give sessionMldsaKey beside sessionKey: the session's \
     proofs have two signatures. Or start the session with postQuantum: false";

/// The job members of a new session as the host gives them: `sessionKey`
/// (an Ed25519 Multikey), `restartCommitment` and `predecessorReveal`
/// (canary values). A restart commitment needs a session key.
fn job_opening(members: &Map<String, Value>) -> Result<Map<String, Value>> {
    let mut out = Map::new();
    for name in [
        "sessionKey",
        "sessionMldsaKey",
        "restartCommitment",
        "predecessorReveal",
    ] {
        let Some(value) = members.get(name).filter(|v| !v.is_null()) else {
            continue;
        };
        let (fits, what) = match name {
            "sessionKey" => (crate::lineage::is_session_key(value), "an Ed25519 Multikey"),
            "sessionMldsaKey" => (
                crate::lineage::is_session_mldsa_key(value),
                "an ML-DSA Multikey",
            ),
            _ => (crate::lineage::is_canary_value(value), "a canary value"),
        };
        if !fits {
            return Err(no(format!("{name} must be {what}")));
        }
        out.insert(name.into(), value.clone());
    }
    if out.contains_key("restartCommitment") != out.contains_key("sessionKey") {
        return Err(no("a session key and a restart commitment go together"));
    }
    if out.contains_key("sessionMldsaKey") && !out.contains_key("sessionKey") {
        return Err(no("sessionMldsaKey comes beside a sessionKey"));
    }
    Ok(out)
}

fn whole_seconds(text: &str) -> Result<i64> {
    let ns = crate::time::parse_protocol_time_ns(text)?;
    Ok(ns.div_euclid(1_000_000_000) as i64)
}

fn issued_of(request: &Value) -> Option<i64> {
    request
        .get("issued_at")
        .and_then(Value::as_str)
        .and_then(|t| whole_seconds(t).ok())
}

fn iso(seconds: i64) -> String {
    crate::time::epoch_seconds_to_iso(seconds)
}

/// The live pass in a vitals service's answer (`livePass`), when it is an
/// object.
pub fn live_pass_of(answer: &Value) -> Option<&Value> {
    answer.get("livePass").filter(|pass| pass.is_object())
}

/// The digest an agent keeps of an opening it signed: its content without
/// issued_at, audience or sidecars. None for a heartbeat that is not well
/// formed.
pub fn opening_digest(heartbeat: &Map<String, Value>) -> Option<String> {
    let stripped = strip_sidecars(heartbeat);
    if heartbeat_request::shape_problem(&Value::Object(stripped.clone())).is_some() {
        return None;
    }
    Some(heartbeat_request::content_digest(&stripped, false))
}

fn tail<T: Clone>(list: &[T], n: usize) -> Vec<T> {
    list[list.len().saturating_sub(n)..].to_vec()
}

fn unsigned_body(request: &Map<String, Value>) -> Map<String, Value> {
    let mut body = strip_sidecars(request);
    body.shift_remove("proof");
    body
}

fn session_id_ok(session_id: &str) -> Result<()> {
    if session_id.is_empty() || session_id.chars().count() > crate::lineage::MAX_SESSION_ID_LENGTH {
        return Err(no(format!(
            "sessionId must be a session id of 1 to {} characters",
            crate::lineage::MAX_SESSION_ID_LENGTH
        )));
    }
    Ok(())
}

impl AgentSession {
    /// A new session from the start request (see [`agent_start_json`]).
    pub fn start(members: &Map<String, Value>) -> Result<Self> {
        let text = |name: &str| -> Result<String> {
            members
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| no(format!("{name} must be text")))
        };
        let did = text("did")?;
        let public_key = text("publicKey")?;
        let raw = crate::multikey::decode(&public_key)
            .ok()
            .filter(|d| d.algorithm == "Ed25519")
            .ok_or_else(|| no("publicKey must be an Ed25519 multikey"))?
            .raw_key;
        if did.starts_with("did:key:")
            && heartbeat_request::did_key_public_key(&did).as_deref() != Some(raw.as_slice())
        {
            return Err(no("the agent's key is not the one its DID carries"));
        }
        let verification_method = match members.get("verificationMethod") {
            None | Some(Value::Null) => crate::verification_method::ed25519_method(&did),
            Some(_) => text("verificationMethod")?,
        };
        let both = match members.get("postQuantum") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(no("postQuantum must be true or false")),
        };
        let mldsa_public_key = match members.get("mldsaPublicKey") {
            _ if !both => None,
            None | Some(Value::Null) => {
                return Err(no(
                    "a heartbeat has two signatures: give mldsaPublicKey, the agent's ML-DSA \
                     key (vouch init --add-post-quantum-key makes one), or postQuantum: false to \
                     sign with the Ed25519 key alone",
                ))
            }
            Some(key) if crate::lineage::is_session_mldsa_key(key) => {
                key.as_str().map(str::to_string)
            }
            Some(_) => return Err(no("mldsaPublicKey must be an ML-DSA Multikey")),
        };
        if both
            && members.get("sessionKey").is_some_and(|v| !v.is_null())
            && members.get("sessionMldsaKey").is_none_or(Value::is_null)
        {
            return Err(no(NO_SESSION_MLDSA_KEY));
        }
        let session_id = text("sessionId")?;
        session_id_ok(&session_id)?;
        let mut audience = members.get("audience").cloned().unwrap_or(Value::Null);
        if let Some(to) = members.get("to").filter(|v| !v.is_null()) {
            if !audience.is_null() {
                return Err(no("give the vitals services once: to or audience"));
            }
            audience = audience_of(&vitals_dids(&did, to)?);
        }
        if !audience.is_null() && !audience_ok(&audience) {
            return Err(no(audience_problem()));
        }
        let earlier_reveals = match members.get("earlierReveals") {
            None | Some(Value::Null) => DEFAULT_EARLIER_REVEALS,
            Some(v) => v
                .as_u64()
                .filter(|n| *n as usize <= MAX_EARLIER_REVEALS)
                .ok_or_else(|| {
                    no(format!(
                        "earlier_reveals must be a whole number from 0 to {MAX_EARLIER_REVEALS}"
                    ))
                })? as usize,
        };
        let authority_epoch =
            match members.get("authorityEpoch") {
                None | Some(Value::Null) => None,
                Some(v) => Some(v.as_u64().filter(|n| *n <= MAX_SAFE_INTEGER).ok_or_else(
                    || no("authority_epoch must be a whole number from 0 to 2^53 - 1"),
                )?),
            };
        let mut predecessor = members.get("predecessor").cloned().unwrap_or(Value::Null);
        if !predecessor.is_null() {
            if let Some(problem) = predecessor_problem(&predecessor) {
                return Err(no(problem));
            }
        }
        let mut session = Self {
            did: did.clone(),
            public_key,
            verification_method,
            mldsa_public_key,
            session_id,
            interval_index: 0,
            audience,
            earlier_reveals,
            authority_epoch,
            authority_state: Value::Null,
            predecessor: Value::Null,
            attach_lineage: false,
            recent_openings: Vec::new(),
            opening_digests: Vec::new(),
            resend_opening: Value::Null,
            actions: Vec::new(),
            collector: Collector::default(),
            canary_commitment: None,
            sent_reveals: Vec::new(),
            pending: Value::Null,
            signed_notes: Vec::new(),
            forgotten_below: 0,
            lineage: None,
            signing: None,
            job_opening: job_opening(members)?,
            ending: false,
        };
        if let Some(state) = members.get("authorityState").filter(|v| !v.is_null()) {
            session.set_authority_state(state)?;
        }
        if let Some(lineage) = members.get("lineage").filter(|v| !v.is_null()) {
            let spec = object(lineage, &["file", "create"])?;
            let file_text = match spec.get("file") {
                None | Some(Value::Null) => None,
                Some(Value::String(t)) => Some(t.as_str()),
                Some(_) => return Err(no("lineage.file must be the file's text")),
            };
            let create = crate::grant_chain::truthy(spec.get("create"));
            let file = LineageFile::open(&did, file_text, create)?;
            session.recent_openings = file.list("openings");
            session.opening_digests = file
                .list("digests")
                .iter()
                .filter_map(|d| d.as_str().map(str::to_string))
                .collect();
            if let Some(head) = file.head() {
                predecessor = json!({"session": head});
            } else if file.genesis() {
                predecessor = Value::from(GENESIS);
            }
            if let Some(pending) = file.data.get("pending").filter(|p| p.is_object()) {
                session.resend_opening = pending.clone();
            }
            session.lineage = Some(file);
        }
        session.predecessor = predecessor;
        Ok(session)
    }

    /// The lineage file's text now (None without a lineage file, or while
    /// there is no file).
    pub fn lineage_file(&self) -> Option<&str> {
        self.lineage.as_ref().and_then(|f| f.text.as_deref())
    }

    /// Carry `state` (a signed AuthorityState about this agent) from the
    /// next heartbeat on.
    pub fn set_authority_state(&mut self, state: &Value) -> Result<()> {
        let subject = state
            .get("credentialSubject")
            .and_then(Value::as_object)
            .and_then(|s| s.get("id"))
            .and_then(Value::as_str);
        if subject != Some(self.did.as_str()) {
            return Err(no("the AuthorityState must name this agent as its subject"));
        }
        crate::authority_state::authority_state_digest(state)
            .map_err(|e| no(format!("the AuthorityState cannot be used: {e}")))?;
        if crate::jcs::canonicalize(state).len() > MAX_AUTHORITY_STATE_BYTES {
            return Err(no("the AuthorityState is larger than 8 KiB"));
        }
        self.authority_state = state.clone();
        Ok(())
    }

    /// Record actions and calls the agent made since the last heartbeat.
    /// `now` (a protocol time) is when the calls were made: the digest's
    /// `lastCallAt`. Nothing is kept when any of them is refused.
    pub fn record(&mut self, members: &Map<String, Value>) -> Result<()> {
        if let Some(name) = members.keys().find(|k| {
            ![
                "type",
                "actions",
                "leafHashes",
                "calls",
                "tokens",
                "resources",
                "now",
            ]
            .contains(&k.as_str())
        }) {
            return Err(no(format!("a record takes no {name}")));
        }
        let now = match members.get("now") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_str()
                    .filter(|t| crate::time::parse_protocol_time_ns(t).is_ok())
                    .ok_or_else(|| no("now must be a protocol time"))?
                    .to_string(),
            ),
        };
        let mut next = self.clone();
        if let Some(actions) = members.get("actions") {
            for action in actions
                .as_array()
                .ok_or_else(|| no("actions must be a list of text"))?
            {
                let Value::String(action) = action else {
                    return Err(no("action_bytes must be bytes"));
                };
                next.actions
                    .push(crate::merkle::encode_multibase(&crate::merkle::hash_leaf(
                        action.as_bytes(),
                    )));
            }
        }
        if let Some(leaves) = members.get("leafHashes") {
            for leaf in leaves
                .as_array()
                .ok_or_else(|| no("leafHashes must be a list"))?
            {
                let text = leaf
                    .as_str()
                    .ok_or_else(|| no("leafHashes must be a list"))?;
                crate::merkle::decode_hash(text)
                    .ok_or_else(|| no("each leaf hash must be 'u' and 43 base64url characters"))?;
                next.actions.push(text.to_string());
            }
        }
        if let Some(calls) = members.get("calls") {
            for call in calls.as_array().ok_or_else(|| no("calls must be a list"))? {
                let call = object(call, &["endpoint", "tokens", "resource"])?;
                call.get("endpoint")
                    .and_then(Value::as_str)
                    .ok_or_else(|| no("endpoint must be text"))?;
                let tokens = call.get("tokens").cloned().unwrap_or(json!(0));
                if let Some(n) = tokens.as_i64().filter(|n| *n < 0) {
                    return Err(no(format!("tokens must be non-negative, got {n}")));
                }
                next.collector.api_calls += 1;
                next.collector.add_tokens(&tokens)?;
                if let Some(resource) = call.get("resource").filter(|r| !r.is_null()) {
                    next.collector.add_resource(
                        resource
                            .as_str()
                            .ok_or_else(|| no("resource must be text"))?,
                    );
                }
                if now.is_some() {
                    next.collector.last_call_at = now.clone();
                }
            }
        }
        if let Some(tokens) = members.get("tokens") {
            next.collector.add_tokens(tokens)?;
        }
        if let Some(resources) = members.get("resources") {
            for r in resources
                .as_array()
                .ok_or_else(|| no("resources must be a list"))?
            {
                let r = r
                    .as_str()
                    .filter(|r| !r.is_empty())
                    .ok_or_else(|| no("resource is required"))?;
                next.collector.add_resource(r);
            }
        }
        *self = next;
        Ok(())
    }

    fn lineage_links(&self, interval: u64) -> Vec<Value> {
        if interval == 0 {
            let earlier: Vec<Value> = self
                .recent_openings
                .iter()
                .filter(|o| {
                    o.get("session_id").and_then(Value::as_str) != Some(self.session_id.as_str())
                })
                .cloned()
                .collect();
            return tail(&earlier, MAX_LINEAGE_LINKS);
        }
        tail(&self.recent_openings, MAX_LINEAGE_LINKS + 1)
    }

    /// Make the next heartbeat from the host's canary step: `commitment`
    /// to a fresh secret, and `reveal`, the secret behind the commitment the
    /// last heartbeat sent (None for the first heartbeat of a session). The
    /// heartbeat waits for its signature in `signing`.
    pub fn build(&mut self, now: &str, commitment: &str, reveal: Option<&str>) -> Result<()> {
        let mut issued = whole_seconds(now)?;
        if let Some(floor) = issued_of(&self.pending) {
            issued = issued.max(floor);
        }
        if let Some(problem) =
            crate::canary::value_problem(&Value::from(commitment), "canaryCommitment")
        {
            return Err(no(problem));
        }
        match (&self.canary_commitment, reveal) {
            (None, None) => {}
            (None, Some(_)) => {
                return Err(no(
                    "the first heartbeat of a session shows no canary secret",
                ))
            }
            (Some(_), None) => {
                return Err(no(
                    "this heartbeat must show the canary secret the last one promised",
                ))
            }
            (Some(last), Some(shown)) => {
                if !crate::canary::verify_reveal(shown, last)? {
                    return Err(no(
                        "the canary secret does not open the commitment of the last heartbeat",
                    ));
                }
            }
        }
        let reveal = reveal.map(str::to_string);
        let taken = self.actions.len().min(MAX_ACTIONS_PER_HEARTBEAT);
        let leaves: Vec<crate::merkle::Hash> = self.actions[..taken]
            .iter()
            .map(|t| crate::merkle::decode_hash(t).ok_or_else(|| no("a waiting action is damaged")))
            .collect::<Result<_>>()?;
        let root = if leaves.is_empty() {
            crate::merkle::compute_action_merkle_root::<&[u8]>(&[])
        } else {
            crate::merkle::encode_multibase(
                &crate::merkle::root_from_leaf_hashes(&leaves)
                    .ok_or_else(|| no("no action root"))?,
            )
        };
        let digest = self.collector.digest()?;
        let earlier = if self.earlier_reveals > 0 {
            tail(&self.sent_reveals, self.earlier_reveals)
        } else {
            Vec::new()
        };
        let opening = self.interval_index == 0;
        let mut d = Map::new();
        d.insert("version".into(), json!("1.0"));
        d.insert("type".into(), json!("heartbeat_request"));
        d.insert("subject_did".into(), json!(self.did));
        d.insert("session_id".into(), json!(self.session_id));
        d.insert("interval_index".into(), json!(self.interval_index));
        d.insert("issued_at".into(), json!(iso(issued)));
        d.insert("actionMerkleRoot".into(), json!(root));
        d.insert("canaryCommitment".into(), json!(commitment));
        d.insert("behavioralDigest".into(), Value::Object(digest));
        if let Some(reveal) = &reveal {
            d.insert("canaryReveal".into(), json!(reveal));
        }
        if !earlier.is_empty() {
            d.insert("canaryEarlierReveals".into(), json!(earlier));
        }
        if let Some(epoch) = self.authority_epoch {
            d.insert("authorityEpoch".into(), json!(epoch));
        }
        d.insert("actionLeafHashes".into(), json!(self.actions[..taken]));
        if !self.audience.is_null() {
            d.insert("audience".into(), self.audience.clone());
        }
        if !self.authority_state.is_null() {
            let digest = crate::authority_state::authority_state_digest(&self.authority_state)?;
            d.insert("authorityStateDigest".into(), json!(digest));
        }
        if opening && !self.predecessor.is_null() {
            d.insert("predecessor".into(), self.predecessor.clone());
        }
        if self.ending {
            if opening {
                return Err(no("a session's first heartbeat cannot be its last"));
            }
            d.insert("sessionEnd".into(), json!(true));
        }
        if opening {
            for (name, value) in &self.job_opening {
                // Only an opening that follows a session shows its secret.
                if name != "predecessorReveal" || self.predecessor.is_object() {
                    d.insert(name.clone(), value.clone());
                }
            }
        }
        if !self.authority_state.is_null() {
            d.insert("authorityState".into(), self.authority_state.clone());
        }
        if opening || self.attach_lineage {
            let links = self.lineage_links(self.interval_index);
            if !links.is_empty() {
                d.insert("lineage".into(), Value::Array(links));
            }
        }
        if let Some(reveal) = reveal {
            self.sent_reveals.push(reveal);
            self.sent_reveals = tail(&self.sent_reveals, MAX_EARLIER_REVEALS);
        }
        self.canary_commitment = Some(commitment.to_string());
        self.interval_index += 1;
        self.actions.drain(..taken);
        self.collector = Collector::default();
        self.signing = Some(Signing {
            kind: SigningFor::Build,
            request: d,
        });
        Ok(())
    }

    /// The last heartbeat again, dated at least a second after its last
    /// send, waiting for its signature.
    pub fn resend(&mut self, now: &str) -> Result<()> {
        let Some(pending) = self.pending.as_object().cloned() else {
            return Err(no("there is no heartbeat to retry: build one first"));
        };
        let earliest = issued_of(&self.pending).unwrap_or(i64::MIN) + 1;
        let issued = whole_seconds(now)?.max(earliest);
        let mut request = pending;
        request.shift_remove("proof");
        request.insert("issued_at".into(), json!(iso(issued)));
        if self.attach_lineage {
            let interval = request
                .get("interval_index")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let links = self.lineage_links(interval);
            if links.is_empty() {
                request.shift_remove("lineage");
            } else {
                request.insert("lineage".into(), Value::Array(links));
            }
        }
        self.signing = Some(Signing {
            kind: SigningFor::Resend,
            request,
        });
        Ok(())
    }

    /// The unconfirmed opening the lineage file held at start, signed again
    /// with a fresh time, once. False when there is none.
    pub fn opening_resend(&mut self, now: &str) -> Result<bool> {
        let pending = core::mem::replace(&mut self.resend_opening, Value::Null);
        let Some(request) = pending.as_object() else {
            return Ok(false);
        };
        if heartbeat_request::shape_problem(&pending).is_some() {
            return Ok(false);
        }
        let mut issued = whole_seconds(now)?;
        if let Some(before) = issued_of(&pending) {
            if issued <= before {
                issued = before + 1;
            }
        }
        let mut request = request.clone();
        request.shift_remove("proof");
        request.insert("issued_at".into(), json!(iso(issued)));
        self.signing = Some(Signing {
            kind: SigningFor::OpeningResend,
            request,
        });
        Ok(true)
    }

    /// [`Self::signed_with`] for a session that signs with the Ed25519 key
    /// alone.
    pub fn signed(&mut self, signature: &[u8]) -> Result<Map<String, Value>> {
        self.signed_with(signature, None)
    }

    fn mldsa_signer(&self) -> Result<Option<heartbeat_request::MldsaSigner>> {
        let Some(key) = &self.mldsa_public_key else {
            return Ok(None);
        };
        let public_key = crate::decision::mldsa_key_from_json(&json!(key))
            .ok_or_else(|| no("the agent's ML-DSA key cannot be read"))?;
        let level = crate::pq::MlDsaLevel::of_public_len(public_key.len())
            .ok_or_else(|| no("the agent's ML-DSA key cannot be read"))?;
        Ok(Some(heartbeat_request::MldsaSigner {
            public_key,
            level,
            verification_method: format!("{}#key-2", self.did),
        }))
    }

    /// The heartbeat that waits, with the host's signatures: checked under
    /// the agent's keys, then ready to send. A session that signs with both
    /// keys needs `mldsa_signature` too; without it nothing moves.
    pub fn signed_with(
        &mut self,
        signature: &[u8],
        mldsa_signature: Option<&[u8]>,
    ) -> Result<Map<String, Value>> {
        let second = match (self.mldsa_signer()?, mldsa_signature) {
            (Some(signer), Some(given)) => Some((signer, given)),
            (Some(_), None) => {
                return Err(no(
                    "this heartbeat needs its ML-DSA signature too: give mldsaSignature, or \
                     start the session with postQuantum: false",
                ))
            }
            (None, Some(_)) => {
                return Err(no("this session signs with the Ed25519 key alone"));
            }
            (None, None) => None,
        };
        let signing = self
            .signing
            .take()
            .ok_or_else(|| no("no heartbeat waits for a signature"))?;
        let raw = crate::multikey::decode(&self.public_key)?.raw_key;
        let body = unsigned_body(&signing.request);
        let method = &self.verification_method;
        let mut wire = match &second {
            None => heartbeat_request::attach_signature(&body, method, signature, &raw)?,
            Some((signer, given)) => heartbeat_request::attach_both_signatures(
                &body, method, signature, &raw, signer, given,
            )?,
        };
        for sidecar in ["authorityState", "lineage"] {
            if let Some(v) = signing.request.get(sidecar) {
                wire.insert(sidecar.into(), v.clone());
            }
        }
        match signing.kind {
            SigningFor::Build => {
                if wire.get("interval_index").and_then(Value::as_u64) == Some(0) {
                    self.remember_opening(&wire);
                }
                self.note_signed(&wire);
                self.pending = Value::Object(wire.clone());
            }
            SigningFor::Resend | SigningFor::DropPending => {
                self.note_signed(&wire);
                self.pending = Value::Object(wire.clone());
            }
            SigningFor::OpeningResend => {}
        }
        Ok(wire)
    }

    fn note_signed(&mut self, wire: &Map<String, Value>) {
        let signed = strip_sidecars(wire);
        let digest = heartbeat_request::content_digest(&signed, true);
        let when = signed
            .get("issued_at")
            .and_then(Value::as_str)
            .and_then(|t| whole_seconds(t).ok())
            .unwrap_or(0);
        let interval = signed
            .get("interval_index")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let note = match self.signed_notes.iter().position(|n| n.digest == digest) {
            Some(at) => {
                let mut note = self.signed_notes.remove(at);
                note.first = note.first.min(when);
                note.last = note.last.max(when);
                note
            }
            None => SignedNote {
                digest,
                interval,
                first: when,
                last: when,
            },
        };
        self.signed_notes.push(note);
        while self.signed_notes.len() > MAX_SIGNED_REMEMBERED {
            let old = self.signed_notes.remove(0);
            self.forgotten_below = self.forgotten_below.max(old.interval + 1);
        }
    }

    /// False only when this session surely never made `heartbeat`.
    fn may_have_signed(&self, heartbeat: &Map<String, Value>) -> bool {
        if heartbeat.get("session_id").and_then(Value::as_str) != Some(self.session_id.as_str()) {
            return true;
        }
        let digest = heartbeat_request::content_digest(heartbeat, true);
        let Some(note) = self.signed_notes.iter().find(|n| n.digest == digest) else {
            return heartbeat
                .get("interval_index")
                .and_then(Value::as_u64)
                .is_some_and(|i| i < self.forgotten_below);
        };
        issued_of(&Value::Object(heartbeat.clone()))
            .is_some_and(|when| note.first <= when && when <= note.last)
    }

    /// True when `evidence` holds a heartbeat of the session of `sent` that
    /// verifies under the agent's own key and that this session never
    /// signed: only another holder of the key can have made it.
    fn proves_second_key(&self, sent: &Map<String, Value>, evidence: &Value) -> bool {
        let Ok(key) = crate::multikey::decode(&self.public_key) else {
            return false;
        };
        let items = evidence.as_array().map(Vec::as_slice).unwrap_or_default();
        items
            .iter()
            .take(heartbeat_request::MAX_EVIDENCE_ITEMS)
            .any(|item| {
                // Rough size first, so a large answer is never parsed or hashed.
                let Some(members) = item.as_object().filter(|_| {
                    heartbeat_request::fits(
                        item,
                        2 * heartbeat_request::MAX_EVIDENCE_BYTES,
                        heartbeat_request::FITS_DEPTH,
                    )
                }) else {
                    return false;
                };
                let signed = strip_sidecars(members);
                heartbeat_request::shape_problem(&Value::Object(signed.clone())).is_none()
                    && signed.get("subject_did") == sent.get("subject_did")
                    && signed.get("session_id") == sent.get("session_id")
                    && heartbeat_request::signature_precheck(&signed, &self.did).is_none()
                    && heartbeat_request::signature_verifies(&signed, &key.raw_key)
                    && !self.may_have_signed(&signed)
            })
    }

    /// What this agent reads in a freeze answer's equivocation proof:
    /// `key_copy_proven`, `key_copy_or_lineage_lost`, `lineage_bug` or
    /// `unproven`, as the reference's `freeze_verdict`.
    fn freeze_verdict(&self, proof: &Value) -> &'static str {
        if proof.get("agent").and_then(Value::as_str) != Some(self.did.as_str()) {
            return "unproven";
        }
        let Ok(key) = crate::multikey::decode(&self.public_key) else {
            return "unproven";
        };
        // What the Ed25519 key signed is enough to say that it was copied.
        let rule = crate::record_proof::SecondProof::Skipped.with_key(None);
        if !crate::lineage::verify_equivocation_proof_with(proof, &key.raw_key, rule).valid {
            return "unproven";
        }
        if self.opening_digests.is_empty() {
            return "key_copy_or_lineage_lost";
        }
        let mine = proof
            .get("heartbeats")
            .and_then(Value::as_array)
            .is_some_and(|beats| {
                beats.iter().all(|b| {
                    b.as_object()
                        .and_then(opening_digest)
                        .is_some_and(|d| self.opening_digests.contains(&d))
                })
            });
        if mine {
            "lineage_bug"
        } else {
            "key_copy_proven"
        }
    }

    fn remember_opening(&mut self, wire: &Map<String, Value>) {
        let signed = strip_sidecars(wire);
        let digest = opening_digest(&signed);
        if let (Some(file), Some(digest)) = (self.lineage.as_mut(), digest.as_deref()) {
            file.record_opening(&self.session_id, &signed, digest);
        }
        let openings: Vec<Value> = self
            .recent_openings
            .iter()
            .filter(|o| {
                o.get("session_id").and_then(Value::as_str) != Some(self.session_id.as_str())
            })
            .cloned()
            .collect();
        let mut openings = tail(&openings, MAX_LINEAGE_LINKS);
        openings.push(Value::Object(signed));
        self.recent_openings = openings;
        if let Some(digest) = digest {
            let digests: Vec<String> = self
                .opening_digests
                .iter()
                .filter(|d| **d != digest)
                .cloned()
                .collect();
            let mut digests = tail(&digests, MAX_OPENING_DIGESTS - 1);
            digests.push(digest);
            self.opening_digests = digests;
        }
    }

    /// Start a new session with the id `session_id`: a fresh canary chain
    /// and interval 0. It follows `follow`, or else this session.
    pub fn new_session(&mut self, session_id: &str, follow: Option<&str>) -> Result<()> {
        let predecessor = json!({"session": follow.unwrap_or(&self.session_id)});
        if let Some(problem) = predecessor_problem(&predecessor) {
            return Err(no(problem));
        }
        session_id_ok(session_id)?;
        self.predecessor = predecessor;
        self.session_id = session_id.to_string();
        self.canary_commitment = None;
        self.interval_index = 0;
        self.pending = Value::Null;
        self.sent_reveals.clear();
        self.signed_notes.clear();
        self.forgotten_below = 0;
        self.signing = None;
        // A session key belongs to one session: the new one has none until
        // the host gives it one (`jobKey`).
        self.job_opening = Map::new();
        Ok(())
    }

    /// Give this session its job members (see [`job_opening`]). Only before
    /// the session's first heartbeat is built.
    pub fn set_job_key(&mut self, members: &Map<String, Value>) -> Result<()> {
        if self.interval_index != 0 || !self.pending.is_null() || self.signing.is_some() {
            return Err(no("the session already built its first heartbeat"));
        }
        if self.mldsa_public_key.is_some()
            && members.get("sessionKey").is_some_and(|v| !v.is_null())
            && members.get("sessionMldsaKey").is_none_or(Value::is_null)
        {
            return Err(no(NO_SESSION_MLDSA_KEY));
        }
        self.job_opening = job_opening(members)?;
        Ok(())
    }

    /// Name `session_id` as the session this one follows. Only before the
    /// session's first heartbeat.
    pub fn follow(&mut self, session_id: &str) -> Result<()> {
        let predecessor = json!({"session": session_id});
        if let Some(problem) = predecessor_problem(&predecessor) {
            return Err(no(problem));
        }
        if self.interval_index != 0 {
            return Err(no("the session already sent its first heartbeat"));
        }
        self.predecessor = predecessor;
        Ok(())
    }

    /// A vitals service accepted a heartbeat of `session_id`.
    pub fn confirm(&mut self, session_id: &str) {
        if let Some(file) = self.lineage.as_mut() {
            file.confirm(session_id);
        }
    }

    /// Stop naming `audience`, when it is the audience set now. With
    /// `include_pending`, the last heartbeat is signed again without it
    /// (it then waits in `signing`).
    pub fn drop_audience(&mut self, audience: &Value, include_pending: bool) -> bool {
        if self.audience.is_null() || self.audience != *audience {
            return false;
        }
        if include_pending && self.pending.get("audience") == Some(audience) {
            if let Some(mut request) = self.pending.as_object().cloned() {
                request.shift_remove("proof");
                request.shift_remove("audience");
                self.signing = Some(Signing {
                    kind: SigningFor::DropPending,
                    request,
                });
            }
        }
        self.audience = Value::Null;
        true
    }

    /// Name `audience` from now on, when no audience is set yet.
    pub fn adopt_audience(&mut self, audience: &Value) -> Result<bool> {
        if !audience_ok(audience) {
            return Err(no(audience_problem()));
        }
        if !self.audience.is_null() {
            return Ok(false);
        }
        self.audience = audience.clone();
        Ok(true)
    }

    /// Refuse a heartbeat meant for other vitals services than the ones
    /// this session sends to.
    pub fn check_to(&self, to: &Value) -> Result<()> {
        let dids = vitals_dids(&self.did, to)?;
        let mut wanted = dids.clone();
        wanted.sort();
        let mut current: Vec<String> = match &self.audience {
            Value::String(d) => vec![d.clone()],
            Value::Array(list) => list
                .iter()
                .filter_map(|d| d.as_str().map(str::to_string))
                .collect(),
            _ => Vec::new(),
        };
        current.sort();
        if wanted != current {
            return Err(no(other_vitals_message(&current)));
        }
        Ok(())
    }

    /// True when `head` (a vitals service's chain head, `{"session",
    /// "opening"}`) is an opening signed with this agent's key that this
    /// session never signed: only another holder of the key can have made
    /// it. False when that cannot be shown.
    fn foreign_head(&self, head: &Map<String, Value>) -> bool {
        if self.opening_digests.is_empty() {
            return false;
        }
        let Some(opening) = head.get("opening").filter(|o| o.is_object()) else {
            return false;
        };
        if !crate::heartbeat_lineage::opening_signed_by(opening, &self.did, &self.public_key) {
            return false;
        }
        opening
            .as_object()
            .and_then(opening_digest)
            .is_some_and(|digest| !self.opening_digests.contains(&digest))
    }

    /// Read one vitals service's answer to the heartbeat sent last, as the
    /// reference's heartbeat timer does: an accepted one confirms the
    /// session; a lapse or a newer session starts a new session (named
    /// `new_session_id`) that follows this one; a session the service
    /// cannot place follows its chain head when this session named no
    /// predecessor, else sends its openings along. A broken canary chain,
    /// a frozen agent or a chain head this agent never signed starts
    /// nothing: someone has to look at it.
    ///
    /// Gives `{"outcome", "resend", "problem"}`: `outcome` is `pass`,
    /// `newSession`, `frozen`, `keyCopy`, `chainBroken` or `refused`; `resend` says
    /// whether the next beat sends the same heartbeat again; `problem` is
    /// null or what went wrong, in plain words.
    pub fn read_answer(
        &mut self,
        answer: &Value,
        new_session_id: &str,
    ) -> Result<Map<String, Value>> {
        let sent = self.pending.as_object().cloned().unwrap_or_default();
        let sent_session = sent
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::to_string);
        let outcome = |outcome: &str, resend: bool, problem: Option<String>| {
            let mut out = Map::new();
            out.insert("outcome".into(), json!(outcome));
            out.insert("resend".into(), json!(resend));
            out.insert("problem".into(), json!(problem));
            out
        };
        if answer.get("ok") == Some(&Value::Bool(true)) {
            // Accepted only with a live pass, as the reference reads it.
            if live_pass_of(answer).is_none() {
                return Ok(outcome(
                    "refused",
                    true,
                    Some(
                        "The answer is not a vitals service's answer: it says ok but carries \
                         no live pass. The next beat sends the same heartbeat again."
                            .into(),
                    ),
                ));
            }
            if let Some(session) = &sent_session {
                self.confirm(session);
            }
            self.attach_lineage = false;
            return Ok(outcome("pass", false, None));
        }
        let reasons: Vec<String> = answer
            .get("reasons")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .take(8)
                    .filter_map(Value::as_str)
                    .map(reason_text)
                    .collect()
            })
            .unwrap_or_default();
        let has = |name: &str| reasons.iter().any(|r| r == name);
        let listed = reasons.join(", ");
        let words = answer
            .get("words")
            .and_then(Value::as_str)
            .map(reason_text)
            .unwrap_or_else(|| crate::heartbeat_vitals::refusal_words(&reasons));
        if has("agent_frozen") {
            let proof = answer.get("equivocation").unwrap_or(&Value::Null);
            let meaning = match self.freeze_verdict(proof) {
                "key_copy_proven" => {
                    "a second holder of this agent's key opened a session (proven): rotate the key"
                }
                "key_copy_or_lineage_lost" => {
                    "a key copy, or this agent lost its lineage: the proof holds, and this agent \
                     keeps no record of the openings it signed"
                }
                "lineage_bug" => {
                    "both openings in the proof are this agent's own: it lost track of its own \
                     sessions"
                }
                _ => "the answer shows no proof that holds under this agent's key",
            };
            return Ok(outcome(
                "frozen",
                true,
                Some(format!(
                    "a vitals service froze this agent (agent_frozen): {meaning}"
                )),
            ));
        }
        if has("session_superseded") {
            self.new_session(new_session_id, None)?;
            return Ok(outcome(
                "newSession",
                false,
                Some(
                    "A newer session of this agent superseded this one (session_superseded): \
                     another holder of the key may be running. A new session that follows this \
                     one starts at the next heartbeat."
                        .into(),
                ),
            ));
        }
        let lineage: Vec<&str> = reasons
            .iter()
            .map(String::as_str)
            .filter(|r| {
                matches!(
                    *r,
                    "predecessor_mismatch" | "predecessor_lapsed" | "lineage_required"
                )
            })
            .collect();
        if !lineage.is_empty() {
            let head = answer.get("lineageHead").and_then(Value::as_object);
            if let Some(head) = head {
                if self.foreign_head(head) {
                    return Ok(outcome(
                        "keyCopy",
                        true,
                        Some(
                            "The vitals service's chain head for this agent is an opening signed \
                             with this agent's key that this agent never signed: another holder \
                             of the key reached that vitals service first (key_copy_suspected). \
                             Rotate the key and ask its operator for a reset that names the new key."
                                .into(),
                        ),
                    ));
                }
                let followed = head.get("session").and_then(Value::as_str);
                let unnamed = sent.get("predecessor").is_none_or(Value::is_null);
                let opening = sent.get("interval_index").and_then(Value::as_u64) == Some(0);
                if let Some(followed) = followed {
                    if unnamed
                        && opening
                        && Some(followed) != sent_session.as_deref()
                        && predecessor_problem(&json!({"session": followed})).is_none()
                    {
                        self.new_session(new_session_id, Some(followed))?;
                        return Ok(outcome(
                            "newSession",
                            false,
                            Some(format!(
                                "The vitals service keeps a chain head for this agent and this \
                                 session named no predecessor ({}): a new session that follows \
                                 the head starts at the next heartbeat.",
                                lineage.join(", ")
                            )),
                        ));
                    }
                }
            }
            self.attach_lineage = true;
            return Ok(outcome(
                "refused",
                true,
                Some(format!(
                    "The vitals service could not place this session in the agent's session \
                     chain: {}. The next heartbeats carry the agent's openings.",
                    lineage.join(", ")
                )),
            ));
        }
        if has("canary_chain_broken") {
            let evidence = answer.get("evidence").unwrap_or(&Value::Null);
            let problem = if self.proves_second_key(&sent, evidence) {
                format!(
                    "the vitals service holds this session's canary chain broken and shows a \
                     heartbeat signed with this agent's key that this agent never signed: a \
                     second copy of the key is sending heartbeats in this session: {listed}"
                )
            } else {
                format!(
                    "the vitals service answered that this session's canary chain is broken, but \
                     the claim could not be checked: it shows no heartbeat signed with this \
                     agent's key that this agent never signed: {listed}"
                )
            };
            return Ok(outcome("chainBroken", true, Some(problem)));
        }
        let lapsed = reasons.iter().any(|r| {
            matches!(
                r.as_str(),
                "session_lapsed" | "missed_heartbeats_unverifiable"
            ) || r.starts_with("missed_heartbeats:")
        });
        if lapsed && sent_session.as_deref() == Some(self.session_id.as_str()) {
            self.new_session(new_session_id, None)?;
            return Ok(outcome(
                "newSession",
                false,
                Some(format!(
                    "{words} A new session starts at the next heartbeat."
                )),
            ));
        }
        Ok(outcome("refused", true, Some(words)))
    }

    /// The session as JSON.
    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// The session from [`Self::to_json`].
    pub fn from_json(value: &Value) -> Result<Self> {
        serde_json::from_value(value.clone()).map_err(|e| no(format!("agent: {e}")))
    }

    /// The bytes to sign for the heartbeat that waits, or None.
    pub fn signing_input(&self) -> Result<Option<[u8; 64]>> {
        let Some(signing) = &self.signing else {
            return Ok(None);
        };
        let body = unsigned_body(&signing.request);
        let prepared = heartbeat_request::prepare_signature(&body, &self.verification_method)?;
        Ok(Some(prepared.signing_input))
    }

    /// The bytes the agent's ML-DSA key signs for the heartbeat that waits,
    /// or None: nothing waits, or the session signs with the Ed25519 key alone.
    pub fn mldsa_signing_input(&self) -> Result<Option<Vec<u8>>> {
        let (Some(signing), Some(signer)) = (&self.signing, self.mldsa_signer()?) else {
            return Ok(None);
        };
        let body = unsigned_body(&signing.request);
        Ok(Some(
            heartbeat_request::prepare_second_signature(&body, &signer)?.1,
        ))
    }

    fn signing_answer(&self) -> Result<Value> {
        Ok(match self.signing_input()? {
            None => Value::Null,
            Some(input) => {
                let mut answer = json!({
                    "signingInput": STANDARD.encode(input),
                    "verificationMethod": self.verification_method,
                });
                if let Some(second) = self.mldsa_signing_input()? {
                    answer["mldsaSigningInput"] = json!(STANDARD.encode(second));
                }
                answer
            }
        })
    }
}

/// A new agent session: `{"did", "publicKey", "mldsaPublicKey" (the agent's
/// ML-DSA "u" Multikey) or "postQuantum": false, "verificationMethod"?,
/// "sessionId", "to"? (the vitals service DIDs) or "audience"?, "earlierReveals"?, "predecessor"?,
/// "authorityState"?, "authorityEpoch"?, "lineage"?: {"file": text|null,
/// "create": bool}, "sessionKey"?, "sessionMldsaKey"?, "restartCommitment"?, "predecessorReveal"?}` to `{"agent", "lineageFile"}`. The host keeps `agent`
/// as private as the agent's key and saves `lineageFile` when it is text.
pub(crate) fn agent_start_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(
        request,
        &[
            "fn",
            "did",
            "publicKey",
            "mldsaPublicKey",
            "postQuantum",
            "verificationMethod",
            "sessionId",
            "to",
            "audience",
            "earlierReveals",
            "predecessor",
            "authorityState",
            "authorityEpoch",
            "lineage",
            "sessionKey",
            "sessionMldsaKey",
            "restartCommitment",
            "predecessorReveal",
            "asText",
        ],
    )?;
    let session = AgentSession::start(members)?;
    let mut agent = session.to_json();
    if crate::grant_chain::truthy(members.get("asText")) {
        agent = Value::String(agent.to_string());
    }
    Ok(json!({"agent": agent, "lineageFile": session.lineage_file()}))
}

/// The ML-DSA signature of a `signed` event: `mldsaSignature`, or one made here
/// with the event's `mldsaSecretKey` and `mldsaPublicKey` (standard base64)
/// over `input`, the bytes the rule itself asks to have signed. None when the
/// event has neither.
pub(crate) fn second_signature(
    event: &Map<String, Value>,
    input: impl FnOnce() -> Result<Option<Vec<u8>>>,
) -> Result<Option<Vec<u8>>> {
    let given = |name: &str| event.get(name).filter(|v| !v.is_null());
    let mut pair = Map::new();
    for name in ["mldsaSecretKey", "mldsaPublicKey"] {
        if let Some(key) = given(name) {
            pair.insert(name.into(), key.clone());
        }
    }
    let signature = given("mldsaSignature");
    if pair.is_empty() {
        return match signature {
            None => Ok(None),
            Some(Value::String(text)) => STANDARD
                .decode(text)
                .map(Some)
                .map_err(|_| no("mldsaSignature must be base64")),
            Some(_) => Err(no("event.mldsaSignature must be text")),
        };
    }
    if signature.is_some() {
        return Err(no("give mldsaSignature or the ML-DSA key pair, not both"));
    }
    let key = crate::hybrid::record_signer(&Value::Object(pair), true)?
        .ok_or_else(|| no("give mldsaSecretKey and mldsaPublicKey together"))?;
    match input()? {
        Some(input) => key.sign(&input).map(Some),
        None => Err(no(
            "one signature is asked for here (postQuantum: false), so the ML-DSA key has no use",
        )),
    }
}

/// One event of the session: `{"agent", "event"}` to `{"agent", ...}`.
///
/// Events: `record` `{"actions"?, "leafHashes"?, "calls"?, "tokens"?,
/// "resources"?, "now"?}` (`now`: when the calls were made); `build` `{"now", "commitment", "reveal", "end"?}` (the host's canary step; `end`: the session's signed last heartbeat), `resend` `{"now"}`
/// and `openingResend` `{"now"}` answer `{"sign": {"signingInput"}}` (`sign`
/// is null when there is no opening to send again); `signed`
/// `{"signature", "mldsaSignature"?}` (base64; the second one when `sign`
/// holds `mldsaSigningInput`; or `"mldsaSecretKey"` and `"mldsaPublicKey"`,
/// and the core makes it) answers `{"request"}` to send; `newSession`
/// `{"sessionId", "follow"?}`; `follow` `{"sessionId"}`; `jobKey`
/// `{"sessionKey", "sessionMldsaKey"?, "restartCommitment", "predecessorReveal"?}` (before the
/// session's first heartbeat; a new session drops the last one's); `answer`
/// `{"answer", "newSessionId"}` (one vitals service's answer to the
/// heartbeat sent last) answers `{"outcome", "resend", "problem",
/// "sessionId"}` (see [`AgentSession::read_answer`]); `confirm`
/// `{"sessionId"}`; `to` `{"to"}` (refuses other vitals services than the
/// session's); `dropAudience` `{"audience", "includePending"?}`;
/// `adoptAudience` `{"audience"}`; `authorityState` `{"state"}`. Every
/// answer carries `lineageFile` (the file's text, saved before the heartbeat
/// is sent) and `intervalIndex`.
pub(crate) fn agent_step_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(request, &["fn", "agent", "event"])?;
    let (state, as_text) = crate::heartbeat_vitals::state_in(members.get("agent"), "agent")?;
    let mut session = AgentSession::from_json(&state)?;
    let event = members
        .get("event")
        .and_then(Value::as_object)
        .ok_or_else(|| no("event must be an object"))?;
    let text = |name: &str| -> Result<&str> {
        event
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| no(format!("event.{name} must be text")))
    };
    let mut answer = Map::new();
    match event.get("type").and_then(Value::as_str) {
        Some("record") => session.record(event)?,
        Some("build") => {
            let reveal = match event.get("reveal") {
                None | Some(Value::Null) => None,
                Some(_) => Some(text("reveal")?),
            };
            session.ending = crate::grant_chain::truthy(event.get("end"));
            session.build(text("now")?, text("commitment")?, reveal)?;
            answer.insert("sign".into(), session.signing_answer()?);
        }
        Some("resend") => {
            session.resend(text("now")?)?;
            answer.insert("sign".into(), session.signing_answer()?);
        }
        Some("openingResend") => {
            session.opening_resend(text("now")?)?;
            answer.insert("sign".into(), session.signing_answer()?);
        }
        Some("signed") => {
            let signature = STANDARD
                .decode(text("signature")?)
                .map_err(|_| no("signature must be base64"))?;
            let second = second_signature(event, || session.mldsa_signing_input())?;
            let wire = session.signed_with(&signature, second.as_deref())?;
            answer.insert("request".into(), Value::Object(wire));
        }
        Some("newSession") => {
            let follow = event.get("follow").and_then(Value::as_str);
            session.new_session(text("sessionId")?, follow)?;
            answer.insert("sessionId".into(), json!(session.session_id));
        }
        Some("follow") => session.follow(text("sessionId")?)?,
        Some("jobKey") => {
            let given = Value::Object(event.clone());
            let keep = object(
                &given,
                &[
                    "type",
                    "sessionKey",
                    "sessionMldsaKey",
                    "restartCommitment",
                    "predecessorReveal",
                ],
            )?;
            session.set_job_key(keep)?
        }
        Some("answer") => {
            let given = event
                .get("answer")
                .ok_or_else(|| no("event.answer is required"))?;
            let read = session.read_answer(given, text("newSessionId")?)?;
            answer.extend(read);
            answer.insert("sessionId".into(), json!(session.session_id));
        }
        Some("to") => session.check_to(event.get("to").unwrap_or(&Value::Null))?,
        Some("confirm") => session.confirm(text("sessionId")?),
        Some("dropAudience") => {
            let audience = event.get("audience").cloned().unwrap_or(Value::Null);
            let include = crate::grant_chain::truthy(event.get("includePending"));
            let changed = session.drop_audience(&audience, include);
            answer.insert("changed".into(), json!(changed));
            answer.insert("sign".into(), session.signing_answer()?);
        }
        Some("adoptAudience") => {
            let audience = event.get("audience").cloned().unwrap_or(Value::Null);
            answer.insert("changed".into(), json!(session.adopt_audience(&audience)?));
        }
        Some("authorityState") => {
            session.set_authority_state(event.get("state").unwrap_or(&Value::Null))?
        }
        _ => {
            return Err(no(
                "event.type must be record, build, resend, openingResend, signed, newSession, \
                 follow, jobKey, answer, to, confirm, dropAudience, adoptAudience or \
                 authorityState",
            ))
        }
    }
    answer.insert("lineageFile".into(), json!(session.lineage_file()));
    answer.insert("intervalIndex".into(), json!(session.interval_index));
    let agent = session.to_json();
    answer.insert(
        "agent".into(),
        if as_text {
            Value::String(agent.to_string())
        } else {
            agent
        },
    );
    Ok(Value::Object(answer))
}
