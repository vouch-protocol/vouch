//! How far each text an agent reads may be trusted. The reference is
//! `vouch/profiles/governor/inputs.py`.
//!
//! The core checks no signature here. The host's guard does, with the policy
//! `governor.request` makes (`inputPolicy`), and the core turns each of the
//! guard's decisions into a level.

#[allow(unused_imports)]
use crate::prelude::*;

use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};

use crate::error::Result;
use crate::rule_request::{object, present, record_text, refuse, refused, required, text_member};
use crate::task_policy::{content_bytes, sha256_text, to_sign, By};

/// The resource a peer grant names; each input is `<this>/sha256:<hex>`.
const INPUT_RESOURCE: &str = "tool-governor:input";
const OWNER_ACTION: &str = "request";
const PEER_SCOPES: [&str; 3] = ["receipt", "data", "tighten"];
const MAX_CHAIN_DEPTH: usize = 3;
const DEFAULT_LEVEL1_BUDGET: u64 = 8192;
const MAX_SPAN_BYTES: usize = 1024 * 1024;
const MAX_SPANS: usize = 256;

const OWNER_SIGNED: &str = "owner_signed";
const OWNER_UNSIGNED: &str = "owner_unsigned";
const OWNER_REJECTED: &str = "owner_rejected";
const OWNER_MISSING: &str = "owner_missing";
const VOUCHED_CLEAN: &str = "vouched_clean";
const NO_ENVELOPE: &str = "no_envelope";
const MALFORMED: &str = "malformed";
const NOT_OWNER: &str = "not_owner";
const WRONG_SCOPE: &str = "wrong_scope";
const WORKER_SIGNED: &str = "worker_signed";
const WORKER_OUTPUT: &str = "worker_output";
const UNTRUSTED_SOURCE: &str = "untrusted_source";
const QUOTED_CONTENT: &str = "quoted_content";
const CHAIN_TOO_DEEP: &str = "chain_too_deep";
const TAINTED_INPUTS: &str = "tainted_inputs";
const INPUTS_UNDECLARED: &str = "inputs_undeclared";
const TRUSTED_OVERFLOW: &str = "trusted_overflow";
const MALFORMED_REQUEST: &str = "malformed_request";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    OWNER_SIGNED,
    OWNER_UNSIGNED,
    OWNER_REJECTED,
    OWNER_MISSING,
    VOUCHED_CLEAN,
    NO_ENVELOPE,
    MALFORMED,
    NOT_OWNER,
    WRONG_SCOPE,
    WORKER_SIGNED,
    WORKER_OUTPUT,
    UNTRUSTED_SOURCE,
    QUOTED_CONTENT,
    CHAIN_TOO_DEEP,
    TAINTED_INPUTS,
    INPUTS_UNDECLARED,
    TRUSTED_OVERFLOW,
    MALFORMED_REQUEST,
];

/// The exclusion of the signed-peer trust draft a reason stands for.
fn exclusion_of(reason: &str) -> Option<&'static str> {
    Some(match reason {
        "untrusted issuer" | "delegation chain is not trusted" | "delegation chain required" => {
            "E1"
        }
        TAINTED_INPUTS | INPUTS_UNDECLARED => "E2",
        WORKER_SIGNED | WORKER_OUTPUT => "E3",
        WRONG_SCOPE | "no matching rule" => "E6",
        "credential already used"
        | "credential revoked"
        | "grant revoked"
        | "validity window is longer than this server accepts"
        | "a delegating grant has expired" => "E8",
        "revocation status unavailable" | "grant status unavailable" => "E10",
        CHAIN_TOO_DEEP | "scope exceeds the delegating grant" => "E9",
        QUOTED_CONTENT => "E13",
        _ => return None,
    })
}

#[derive(Clone)]
struct Verdict {
    level: u8,
    reason: String,
    exclusion: Option<&'static str>,
    issuer: Option<String>,
    credential_id: Option<String>,
    scope: Option<String>,
}

impl Verdict {
    fn new(level: u8, reason: &str) -> Self {
        Verdict {
            level,
            reason: reason.into(),
            exclusion: None,
            issuer: None,
            credential_id: None,
            scope: None,
        }
    }
}

fn refusal(reason: &str, issuer: Option<&str>) -> Verdict {
    Verdict {
        exclusion: exclusion_of(reason),
        issuer: issuer.map(String::from),
        ..Verdict::new(0, reason)
    }
}

struct Piece {
    role: &'static str,
    source: String,
    content: Value,
    data: Vec<u8>,
    kind: String,
    credential: Value,
    mixed: bool,
}

/// The content of an item: its `text` (text, an object or a list), or
/// `bytes` in base64.
fn content_of(item: &Map<String, Value>) -> Option<(Value, Vec<u8>)> {
    let text = item.get("text")?;
    let data = content_bytes(text)?;
    (data.len() <= MAX_SPAN_BYTES).then(|| (text.clone(), data))
}

fn items(value: Option<&Value>) -> Option<Vec<&Map<String, Value>>> {
    match value {
        None => Some(Vec::new()),
        Some(value) => value.as_array()?.iter().map(Value::as_object).collect(),
    }
}

fn piece(
    role: &'static str,
    default: &str,
    source: Option<&Value>,
    item: &Map<String, Value>,
    mixed: bool,
) -> Option<Piece> {
    let source = match source {
        None => default,
        Some(v) => v.as_str()?,
    };
    if source.chars().count() > 256 {
        return None;
    }
    let (content, data) = content_of(item)?;
    Some(Piece {
        role,
        source: source.into(),
        content,
        data,
        kind: "owner".into(),
        credential: item.get("credential").cloned().unwrap_or(Value::Null),
        mixed,
    })
}

struct Parsed {
    owner: Vec<Piece>,
    credential: Value,
    owner_bytes: Vec<u8>,
    pieces: Vec<Piece>,
}

/// Read a request, or the reason it is refused.
fn parse(request: &Value) -> core::result::Result<Parsed, &'static str> {
    const KEYS: [&str; 5] = [
        "owner_policy",
        "owner_signature",
        "peer_inputs",
        "untrusted_inputs",
        "worker_outputs",
    ];
    let bad = MALFORMED_REQUEST;
    let m = request
        .as_object()
        .filter(|m| m.keys().all(|k| KEYS.contains(&k.as_str())))
        .ok_or(bad)?;
    let policy = match m.get("owner_policy") {
        None | Some(Value::Null) => return Err(OWNER_MISSING),
        Some(Value::Array(a)) if a.is_empty() => return Err(OWNER_MISSING),
        Some(policy) => policy,
    };
    let alone;
    let parts = match policy {
        Value::Array(_) => items(Some(policy)).ok_or(bad)?,
        one => {
            alone = json!({ "text": one });
            alone.as_object().into_iter().collect()
        }
    };
    let mut owner = Vec::new();
    for part in parts {
        let kind = match part.get("kind") {
            None => "owner",
            Some(v) => v.as_str().ok_or(bad)?,
        };
        if part.keys().any(|k| k != "text" && k != "kind")
            || !["owner", "quoted", "mixed"].contains(&kind)
        {
            return Err(bad);
        }
        let (content, data) = content_of(part).ok_or(bad)?;
        owner.push(Piece {
            role: "owner",
            source: "owner".into(),
            content,
            data,
            kind: kind.into(),
            credential: Value::Null,
            mixed: false,
        });
    }
    let signature = match m.get("owner_signature") {
        None | Some(Value::Null) => None,
        Some(v) => Some(v.as_object().ok_or(bad)?),
    };
    let mut pieces = Vec::new();
    for item in items(m.get("peer_inputs")).ok_or(bad)? {
        let parts = match item.get("parts") {
            Some(parts) => items(Some(parts)).ok_or(bad)?,
            None => vec![item],
        };
        let mixed = item.contains_key("parts")
            && parts
                .iter()
                .any(|p| p.get("credential").is_none_or(Value::is_null));
        for part in parts {
            pieces.push(piece("peer", "peer", item.get("source"), part, mixed).ok_or(bad)?);
        }
    }
    for (key, role) in [
        ("untrusted_inputs", "untrusted"),
        ("worker_outputs", "worker"),
    ] {
        for item in items(m.get(key)).ok_or(bad)? {
            pieces.push(piece(role, role, item.get("source"), item, false).ok_or(bad)?);
        }
    }
    if owner.len() + pieces.len() > MAX_SPANS {
        return Err(bad);
    }
    let owner_bytes = content_bytes(policy)
        .filter(|b| b.len() <= MAX_SPAN_BYTES)
        .ok_or(bad)?;
    Ok(Parsed {
        owner,
        credential: signature
            .and_then(|s| s.get("credential"))
            .cloned()
            .unwrap_or(Value::Null),
        owner_bytes,
        pieces,
    })
}

struct Who<'a> {
    owner: &'a str,
    worker: Option<&'a str>,
}

/// The content that has a level above 0, by hash: what a peer may rest on.
type Clean = HashMap<String, Vec<u8>>;

/// None when the justification the guard's credential carries rests only on
/// clean spans.
fn inputs_problem(credential: &Value, clean: &Clean) -> Option<&'static str> {
    let subject = credential.get("credentialSubject");
    let block = subject.and_then(|s| s.get("justification"));
    let Some(anchors) = block
        .and_then(|b| b.get("evidenceAnchors"))
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
    else {
        return Some(INPUTS_UNDECLARED);
    };
    let intent = subject.and_then(|s| s.get("intent"));
    let mut shown = Map::new();
    shown.insert("intent".into(), intent.cloned().unwrap_or(Value::Null));
    shown.insert("evidenceAnchors".into(), Value::Array(anchors.clone()));
    if let Some(level) = block.and_then(|b| b.get("commitmentLevel")) {
        shown.insert("commitmentLevel".into(), level.clone());
    }
    let shown = Value::Object(shown);
    let committed = block
        .and_then(|b| b.get("commitment"))
        .and_then(|c| c.get("digest"))
        .and_then(Value::as_str);
    let held = committed.is_some()
        && crate::reasoning::justification_digest(&shown)
            .ok()
            .as_deref()
            == committed
        && crate::reasoning::is_for_action(&shown, intent)
        && anchors.iter().all(|anchor| {
            let artifact = anchor
                .get("ref")
                .and_then(Value::as_str)
                .and_then(|r| clean.get(r));
            artifact.is_some_and(|bytes| {
                anchor.get("evidenceHash").and_then(Value::as_str)
                    == Some(crate::reasoning::artifact_digest_bytes(bytes).as_str())
            })
        });
    (!held).then_some(TAINTED_INPUTS)
}

/// The level of one envelope the guard would accept.
fn level_of(
    who: &Who<'_>,
    role: &str,
    passport: &Value,
    credential: &Value,
    clean: &Clean,
) -> Verdict {
    let Some(issuer) = passport.get("issuer").and_then(Value::as_str) else {
        return refusal(MALFORMED, None);
    };
    let chain = passport
        .get("delegationChain")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let named = |did: &str| {
        issuer == did
            || chain
                .iter()
                .any(|l| l["issuer"] == did || l["subject"] == did)
    };
    if who.worker.is_some_and(named) {
        return refusal(WORKER_SIGNED, Some(issuer));
    }
    if chain.len() > MAX_CHAIN_DEPTH {
        return refusal(CHAIN_TOO_DEEP, Some(issuer));
    }
    let action = passport["intent"].get("action").and_then(Value::as_str);
    let cid = passport
        .get("credentialId")
        .and_then(Value::as_str)
        .map(String::from);
    let trusted = |level, reason| Verdict {
        issuer: Some(issuer.into()),
        credential_id: cid.clone(),
        ..Verdict::new(level, reason)
    };
    if role == "owner" {
        if issuer != who.owner || !chain.is_empty() || action != Some(OWNER_ACTION) {
            return Verdict {
                exclusion: Some("E1"),
                ..refusal(NOT_OWNER, Some(issuer))
            };
        }
        return trusted(2, OWNER_SIGNED);
    }
    if let Some(problem) = inputs_problem(credential, clean) {
        return refusal(problem, Some(issuer));
    }
    Verdict {
        scope: action.map(String::from),
        ..trusted(1, VOUCHED_CLEAN)
    }
}

/// A check the guard must still make.
struct Pending {
    role: &'static str,
    action: String,
    resource: String,
    credential: Value,
    read: Value,
}

enum Step {
    Check(Pending),
    Done(Value),
}

/// Walk the spans of a request, taking the guard's results in order. The
/// first envelope with no result yet is the next to check.
struct Walk<'a> {
    who: Who<'a>,
    results: &'a [Value],
    used: usize,
    clean: Clean,
}

impl Walk<'_> {
    fn check(
        &mut self,
        role: &'static str,
        data: &[u8],
        credential: &Value,
    ) -> Result<core::result::Result<Verdict, Pending>> {
        let read = match credential {
            Value::String(text) => crate::rule_request::read_json_text(text).unwrap_or(Value::Null),
            other => other.clone(),
        };
        if !read.is_object() {
            return Ok(Ok(refusal(MALFORMED, None)));
        }
        let claimed = read["credentialSubject"]["intent"]["action"].as_str();
        let action = if role == "owner" {
            OWNER_ACTION.to_string()
        } else {
            match claimed.filter(|a| PEER_SCOPES.contains(a)) {
                Some(action) => action.to_string(),
                None => return Ok(Ok(refusal(WRONG_SCOPE, None))),
            }
        };
        let Some(result) = self.results.get(self.used) else {
            let text = match credential {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            return Ok(Err(Pending {
                role,
                action,
                resource: format!("{INPUT_RESOURCE}/{}", sha256_text(data)),
                credential: Value::String(text),
                read,
            }));
        };
        self.used += 1;
        let result = object(
            result,
            &["allowed", "reason", "detail", "issuer", "passport"],
        )?;
        let allowed = result.get("allowed") == Some(&Value::Bool(true));
        let reason = result.get("reason").and_then(Value::as_str);
        let detail = result.get("detail").and_then(Value::as_str);
        let issuer = result.get("issuer").and_then(Value::as_str);
        if let Some(passport) = present(result, "passport") {
            let verdict = level_of(&self.who, role, passport, &read, &self.clean);
            if verdict.level == 0 || allowed {
                return Ok(Ok(verdict));
            }
        }
        let reason = reason.filter(|r| !r.is_empty()).unwrap_or(MALFORMED);
        Ok(Ok(Verdict {
            exclusion: exclusion_of(reason).or_else(|| detail.and_then(exclusion_of)),
            ..refusal(reason, issuer)
        }))
    }

    fn span(&mut self, piece: &Piece, verdict: Verdict) -> Value {
        let digest = sha256_text(&piece.data);
        let mut span = json!({
            "role": piece.role,
            "source": piece.source,
            "sha256": digest,
            "size": piece.data.len(),
            "level": verdict.level,
            "reason": verdict.reason,
            "content": piece.content,
        });
        for (name, value) in [
            ("exclusion", verdict.exclusion.map(String::from)),
            ("issuer", verdict.issuer),
            ("credentialId", verdict.credential_id),
            ("scope", verdict.scope),
        ] {
            if let Some(value) = value {
                span[name] = Value::String(value);
            }
        }
        if verdict.level > 0 {
            self.clean.insert(digest, piece.data.clone());
        }
        span
    }

    fn run(&mut self, parsed: &Parsed, mode: &str, budget: u64) -> Result<Step> {
        let mut denied: Vec<&str> = Vec::new();
        let mut signed = false;
        let owner = if parsed.credential.is_null() {
            let compatible = mode == "compatible";
            if !compatible {
                denied.push(OWNER_UNSIGNED);
            }
            Verdict::new(if compatible { 2 } else { 0 }, OWNER_UNSIGNED)
        } else {
            match self.check("owner", &parsed.owner_bytes, &parsed.credential)? {
                Err(pending) => return Ok(Step::Check(pending)),
                Ok(verdict) => {
                    signed = verdict.level == 2;
                    if !signed {
                        denied.push(OWNER_REJECTED);
                    }
                    verdict
                }
            }
        };
        let mut spans = Vec::new();
        for piece in &parsed.owner {
            let verdict = if piece.kind == "owner" {
                owner.clone()
            } else {
                refusal(QUOTED_CONTENT, owner.issuer.as_deref())
            };
            spans.push(self.span(piece, verdict));
        }
        for piece in &parsed.pieces {
            let verdict = match piece.role {
                "peer" if !piece.credential.is_null() => {
                    match self.check("peer", &piece.data, &piece.credential)? {
                        Err(pending) => return Ok(Step::Check(pending)),
                        Ok(verdict) => verdict,
                    }
                }
                "peer" => Verdict {
                    exclusion: piece.mixed.then_some("E11"),
                    ..Verdict::new(0, NO_ENVELOPE)
                },
                "worker" => refusal(WORKER_OUTPUT, None),
                _ => Verdict {
                    exclusion: (!piece.credential.is_null()).then_some("E4"),
                    ..Verdict::new(0, UNTRUSTED_SOURCE)
                },
            };
            spans.push(self.span(piece, verdict));
        }
        let vouched: u64 = spans
            .iter()
            .filter(|s| s["level"] == 1)
            .filter_map(|s| s["size"].as_u64())
            .sum();
        if vouched > budget {
            denied.push(TRUSTED_OVERFLOW);
        }
        Ok(Step::Done(json!({
            "spans": spans, "ownerMode": mode, "ownerSigned": signed, "denied": denied,
        })))
    }
}

/// `governor.levels`: the level of every span of a request.
///
/// `{"fn", "request", "owner", "worker"?, "ownerMode"?, "level1BudgetBytes"?,
/// "results": [R, ...], "judge"?: {"passport"}}`, where `R` is what the
/// host's guard decided for each envelope asked for so far, in order:
/// `{"allowed", "reason"?, "detail"?, "issuer"?, "passport"?}`.
///
/// Answers:
/// - `{"next": "check", "role", "action", "resource", "credential"}`: check
///   this envelope with the guard. In the guard's last hook, ask again with
///   `judge` to learn whether it may be used up.
/// - `{"next": "judged", "allowed", "reason"}`: what the hook answers.
/// - `{"next": "done", "assignment"}`: every span and its level.
pub(crate) fn levels_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "request",
            "owner",
            "worker",
            "ownerMode",
            "level1BudgetBytes",
            "results",
            "judge",
        ],
    )?;
    let owner = text_member(m, "owner")?;
    let worker = crate::rule_request::optional_text(m, "worker")?;
    if owner.is_empty() || worker == Some(owner) {
        return refuse("the worker cannot be the owner, and the owner is required");
    }
    let mode = crate::rule_request::optional_text(m, "ownerMode")?.unwrap_or("strict");
    if mode != "strict" && mode != "compatible" {
        return refuse("ownerMode must be 'strict' or 'compatible'");
    }
    let budget = match present(m, "level1BudgetBytes") {
        None => DEFAULT_LEVEL1_BUDGET,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| refused("level1BudgetBytes must be a whole number"))?,
    };
    let results = match present(m, "results") {
        None => &[][..],
        Some(v) => v
            .as_array()
            .ok_or_else(|| refused("results must be a list"))?,
    };
    let asked = m
        .get("request")
        .ok_or_else(|| refused("request is required"))?;
    let parsed = match parse(asked) {
        Ok(parsed) => parsed,
        Err(reason) => {
            return Ok(json!({"next": "done", "assignment": {
                "spans": [], "ownerMode": mode, "ownerSigned": false, "denied": [reason],
            }}))
        }
    };
    let mut walk = Walk {
        who: Who { owner, worker },
        results,
        used: 0,
        clean: HashMap::new(),
    };
    let step = walk.run(&parsed, mode, budget)?;
    if walk.used != results.len() {
        return refuse("results holds more decisions than were asked for");
    }
    if let Some(judge) = present(m, "judge") {
        let Step::Check(pending) = step else {
            return refuse("there is no envelope to judge");
        };
        let judge = object(judge, &["passport"])?;
        let passport = judge
            .get("passport")
            .ok_or_else(|| refused("judge needs the passport"))?;
        let verdict = level_of(
            &walk.who,
            pending.role,
            passport,
            &pending.read,
            &walk.clean,
        );
        return Ok(json!({
            "next": "judged", "allowed": verdict.level > 0, "reason": verdict.reason,
        }));
    }
    Ok(match step {
        Step::Check(p) => json!({
            "next": "check", "role": p.role, "action": p.action,
            "resource": p.resource, "credential": p.credential,
        }),
        Step::Done(assignment) => json!({"next": "done", "assignment": assignment}),
    })
}

/// The content a signing request is about: `content` (text, an object or a
/// list), or `contentB64`.
fn content_member(m: &Map<String, Value>) -> Result<Vec<u8>> {
    let bytes = match (present(m, "content"), present(m, "contentB64")) {
        (Some(content), None) => content_bytes(content),
        (None, Some(Value::String(text))) => STANDARD.decode(text).ok(),
        _ => None,
    };
    bytes.ok_or_else(|| refused("give content (text, an object or a list) or contentB64, not both"))
}

/// The `trust` section of a governor policy: the owner as root, and the
/// pinned keys (`keys`, as `trust.keys`) when there are any. A did:key names
/// only its Ed25519 key, so its ML-DSA key comes from its pin.
fn trust_of(m: &Map<String, Value>, owner: &str) -> Result<Value> {
    let mut trust = json!({"roots": [text_member(m, owner)?]});
    match present(m, "keys") {
        None => {}
        Some(Value::Object(keys)) if !keys.is_empty() => trust["keys"] = json!(keys),
        Some(Value::Object(_)) => {}
        Some(_) => return refuse("keys must be an object of pinned keys by DID"),
    }
    Ok(trust)
}

/// The tool guard's policy (`tool_policy` of the reference).
fn tool_policy(m: &Map<String, Value>) -> Result<Value> {
    const TIERS: [&str; 3] = ["routine", "sensitive", "critical"];
    let tools = required(m, "tools")?
        .as_object()
        .filter(|t| !t.is_empty() && !t.contains_key(""))
        .ok_or_else(|| refused("tools maps at least one tool name to its tier"))?;
    let used: Vec<&str> = tools.values().filter_map(Value::as_str).collect();
    if used.len() != tools.len() || used.iter().any(|t| !TIERS.contains(t)) {
        return refuse("each tier is one of routine, sensitive, critical");
    }
    let vitals = match present(m, "vitals") {
        None => Vec::new(),
        Some(v) => v
            .as_array()
            .filter(|v| v.iter().all(Value::is_string))
            .ok_or_else(|| refused("vitals must be a list of DIDs"))?
            .clone(),
    };
    if used.iter().any(|t| *t != "routine") && vitals.is_empty() {
        return refuse("a sensitive or critical tool needs vitals");
    }
    let mut tiers = Map::new();
    for tier in TIERS {
        let live = tier != "routine" && used.contains(&tier);
        let mut settings = Map::new();
        if live {
            settings.insert("requireSession".into(), json!(true));
        } else if tier == "routine" && used.contains(&tier) && !vitals.is_empty() {
            // A routine tool asks for nothing live, so the policy says so.
            settings.insert("requireSession".into(), json!(false));
        }
        settings.insert(
            "authority".into(),
            json!({"enforceEpoch": live, "requireLiveCosign": false}),
        );
        if live && tier == "critical" {
            let age = crate::rule_request::optional_text(m, "sealMaxAge")?.unwrap_or("60s");
            settings.insert("intentSealMaxAge".into(), json!(age));
        }
        tiers.insert(tier.into(), Value::Object(settings));
    }
    let mut names: Vec<&String> = tools.keys().collect();
    names.sort();
    let allow: Vec<Value> = names
        .into_iter()
        .map(|tool| {
            json!({
                "action": tool,
                "resource": format!("{}/**", crate::argument_rules::CALL_RESOURCE),
                "tier": tools[tool.as_str()],
            })
        })
        .collect();
    let mut policy = json!({
        "version": 1,
        "target": text_member(m, "target")?,
        "trust": trust_of(m, "owner")?,
        "checks": {"chain": "required"},
        "freshness": {"tiers": tiers},
        "rules": [{"did": "*", "allow": allow}],
    });
    if !vitals.is_empty() {
        policy["heartbeat"] = json!({ "vitals": vitals });
    }
    Ok(policy)
}

/// The guard policy for a governor's inputs (`input_policy`).
fn input_policy(m: &Map<String, Value>) -> Result<Value> {
    let owner = text_member(m, "owner")?;
    let pattern = format!("{INPUT_RESOURCE}/**");
    let peers: Vec<Value> = PEER_SCOPES
        .iter()
        .map(|s| json!({"action": s, "resource": pattern}))
        .collect();
    Ok(json!({
        "version": 1,
        "target": text_member(m, "governor")?,
        "trust": trust_of(m, "owner")?,
        "credential": {
            "maxLifetime": crate::rule_request::optional_text(m, "maxLifetime")?.unwrap_or("10m"),
        },
        "rules": [
            {"did": owner, "allow": [{"action": OWNER_ACTION, "resource": pattern}]},
            {"did": "*", "allow": peers},
        ],
    }))
}

fn seconds(m: &Map<String, Value>) -> Result<i64> {
    match present(m, "validSeconds") {
        None => Ok(300),
        Some(v) => v
            .as_i64()
            .filter(|s| *s > 0)
            .ok_or_else(|| refused("validSeconds must be a whole number above zero")),
    }
}

/// The `justification` block a credential carries for `intent`: the
/// commitment, the escrow receipt when there is one, and the anchors.
pub(crate) fn justification_block(
    by: &By,
    intent: &Value,
    justification: &Value,
    escrow_receipt: Option<Value>,
    sealed_at: Option<String>,
    valid_from: &str,
) -> Result<Value> {
    let mut options = crate::reasoning::SignReasonedActionOptions::new();
    options.escrow_receipt = escrow_receipt;
    options.sealed_at = sealed_at;
    let mut reasoned = crate::reasoning::sign_reasoned_action_with(
        None,
        &by.did,
        &by.method,
        intent,
        justification,
        valid_from,
        "urn:unsigned",
        &options,
        None,
    )?;
    Ok(reasoned["credentialSubject"]["justification"].take())
}

/// `governor.request`: the unsigned pieces of the owner's and a peer's side,
/// and the two guard policies. `kind` says which:
///
/// - `inputPolicy` `{owner, governor, maxLifetime?, keys?}` to `{"policy"}`;
/// - `toolPolicy` `{owner, target, tools: {tool: tier}, vitals?, sealMaxAge?,
///   keys?}` to `{"policy"}`. `keys` pins keys by DID, as `trust.keys`;
/// - `hash` `{content | contentB64}` to `{"sha256", "resource"}`;
/// - `ownerRequest` `{content, governor, did, now, validSeconds?}`;
/// - `peerGrant` `{peer, scopes, governor, did, now, validSeconds}`;
/// - `peerMessage` `{content, scope, governor, anchors, grant?, did, now,
///   validSeconds?}`.
///
/// The last three answer `{"intent", "prepared", "signingInput"}`; all take
/// `verificationMethod?` and `documents?`.
pub(crate) fn request_json(request: &Value) -> Result<Value> {
    let kind = request.get("kind").and_then(Value::as_str).unwrap_or("");
    let members: &[&str] = match kind {
        "inputPolicy" => &["owner", "governor", "maxLifetime", "keys"],
        "toolPolicy" => &["owner", "target", "tools", "vitals", "sealMaxAge", "keys"],
        "hash" => &["content", "contentB64"],
        "ownerRequest" => &["content", "contentB64", "governor", "validSeconds"],
        "peerGrant" => &["peer", "scopes", "governor", "validSeconds"],
        "peerMessage" => &[
            "content",
            "contentB64",
            "scope",
            "governor",
            "anchors",
            "grant",
            "validSeconds",
        ],
        _ => {
            return refuse(
                "kind must be inputPolicy, toolPolicy, hash, ownerRequest, peerGrant or \
                 peerMessage",
            )
        }
    };
    let signs = ["ownerRequest", "peerGrant", "peerMessage"].contains(&kind);
    let mut allowed = vec!["fn", "kind"];
    allowed.extend_from_slice(members);
    if signs {
        allowed.extend(["did", "now", "verificationMethod", "documents"]);
    }
    let m = object(request, &allowed)?;
    match kind {
        "inputPolicy" => return Ok(json!({ "policy": input_policy(m)? })),
        "toolPolicy" => return Ok(json!({ "policy": tool_policy(m)? })),
        "hash" => {
            let digest = sha256_text(&content_member(m)?);
            return Ok(json!({
                "resource": format!("{INPUT_RESOURCE}/{digest}"), "sha256": digest,
            }));
        }
        _ => {}
    }
    let by = By::read(m, "did")?;
    let governor = text_member(m, "governor")?;
    let resource = |m| -> Result<String> {
        Ok(format!(
            "{INPUT_RESOURCE}/{}",
            sha256_text(&content_member(m)?)
        ))
    };
    let (intent, parent) = match kind {
        "ownerRequest" => (
            json!({"action": OWNER_ACTION, "target": governor, "resource": resource(m)?}),
            None,
        ),
        "peerGrant" => {
            let scopes = required(m, "scopes")?
                .as_array()
                .filter(|s| !s.is_empty())
                .and_then(|s| {
                    let text: Option<Vec<&str>> = s.iter().map(Value::as_str).collect();
                    text
                })
                .filter(|s| s.iter().all(|s| PEER_SCOPES.contains(s)));
            let Some(mut scopes) = scopes else {
                return refuse("scopes must be some of receipt, data, tighten");
            };
            scopes.sort_unstable();
            scopes.dedup();
            let intent = json!({
                "action": scopes, "target": governor, "resource": INPUT_RESOURCE,
                "delegatee": text_member(m, "peer")?,
            });
            (intent, None)
        }
        _ => {
            let scope = text_member(m, "scope")?;
            let intent = json!({"action": scope, "target": governor, "resource": resource(m)?});
            (intent, record_text(m, "grant")?)
        }
    };
    let valid = if kind == "peerGrant" && present(m, "validSeconds").is_none() {
        return refuse("validSeconds is required");
    } else {
        seconds(m)?
    };
    let mut credential = by.credential(&intent, valid, parent.as_ref(), None)?;
    if kind == "peerMessage" {
        let anchors = required(m, "anchors")?
            .as_array()
            .ok_or_else(|| refused("anchors must be a list"))?;
        let justification = crate::reasoning::build_justification(&intent, anchors, None)?;
        let block = justification_block(&by, &intent, &justification, None, None, &by.created()?)?;
        credential["credentialSubject"]["justification"] = block;
    }
    let mut out = to_sign(credential, &by.method, &by.created()?)?;
    out["intent"] = intent;
    Ok(out)
}
