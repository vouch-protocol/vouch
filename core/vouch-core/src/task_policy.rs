//! The policy of one task: which tools, which values, how many calls, for
//! how long. The reference is `vouch/profiles/governor/grants.py`.

#[allow(unused_imports)]
use crate::prelude::*;

use std::collections::BTreeSet;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::argument_rules::{argument_caveats, is_amount, CALL_RESOURCE};
use crate::data_integrity;
use crate::error::Result;
use crate::issuance::{prepare_credential, IssueRequest};
use crate::rule_request::{
    object, optional_text, present, protocol_time, record_text, refuse, refused, required,
    text_member,
};
use crate::value_match::value_appears_in;

/// Where a task grant keeps its argument rules.
pub(crate) const ARGUMENTS_KEY: &str = "toolArguments";
/// Where a task grant names a spending tool's amount argument.
pub(crate) const AMOUNTS_KEY: &str = "toolAmounts";
const DEFAULT_TASK_SECONDS: i64 = 120;
pub(crate) const MAX_TASK_SECONDS: i64 = 3600;
/// The most calls one task grant may allow.
pub(crate) const MAX_USES: i64 = 100;

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[];

/// `sha256:<hex>` of some bytes.
pub(crate) fn sha256_text(data: &[u8]) -> String {
    let hex: String = Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// The exact bytes an input's hash covers: UTF-8 for text, or the JCS form of
/// a JSON object or list. None for any other value.
pub(crate) fn content_bytes(value: &Value) -> Option<Vec<u8>> {
    match value {
        Value::String(s) => Some(s.as_bytes().to_vec()),
        Value::Object(_) | Value::Array(_) if !crate::rule_request::too_deep(value) => {
            Some(crate::jcs::canonicalize(value))
        }
        _ => None,
    }
}

/// An Ed25519 proof left for the host to sign: `{"prepared": {"credential",
/// "proof"}, "signingInput"}`. The host signs the bytes of `signingInput`
/// (base64) and hands `prepared` to the identity rule `attach`.
pub(crate) fn to_sign(credential: Value, method: &str, created: &str) -> Result<Value> {
    let mut proof = Map::new();
    proof.insert("type".into(), json!(data_integrity::PROOF_TYPE));
    proof.insert("cryptosuite".into(), json!(data_integrity::CRYPTOSUITE_ID));
    proof.insert("created".into(), json!(created));
    proof.insert("verificationMethod".into(), json!(method));
    proof.insert("proofPurpose".into(), json!("assertionMethod"));
    data_integrity::add_document_context(&credential, &mut proof);
    let input = data_integrity::hash_data(&credential, &proof)?;
    Ok(json!({
        "prepared": {"credential": credential, "proof": proof},
        "signingInput": STANDARD.encode(input),
    }))
}

/// Who signs and when: the members `did`, `verificationMethod`, `now` and
/// `documents` of a rule that makes a credential.
pub(crate) struct By {
    pub(crate) did: String,
    pub(crate) method: String,
    pub(crate) now: String,
    pub(crate) now_ns: i128,
    known: crate::delegation::KnownGrantKeys,
}

impl By {
    pub(crate) fn read(request: &Map<String, Value>, did_name: &str) -> Result<By> {
        let did = text_member(request, did_name)?.to_string();
        crate::issuance::check_issuer(&did)?;
        let method = match optional_text(request, "verificationMethod")? {
            Some(method) => method.to_string(),
            None => crate::verification_method::ed25519_method(&did),
        };
        let (now, now_ns) = protocol_time(request, "now")?;
        let mut documents = Map::new();
        if let Some(given) = present(request, "documents") {
            documents.insert("documents".into(), given.clone());
        }
        Ok(By {
            did,
            method,
            now: now.to_string(),
            now_ns,
            known: crate::decision::known_grant_keys(&documents)?,
        })
    }

    /// The unsigned credential the signer would make for `intent`, under
    /// `parent` when one is given. A grant that would widen its parent is
    /// refused here, as the signer refuses it.
    pub(crate) fn credential(
        &self,
        intent: &Value,
        valid_seconds: i64,
        parent: Option<&Value>,
        valid_from: Option<&str>,
    ) -> Result<Value> {
        prepare_credential(&IssueRequest {
            issuer_did: self.did.clone(),
            intent: intent.clone(),
            now: self.now.clone(),
            valid_from: valid_from.map(String::from),
            valid_seconds: Some(valid_seconds),
            parent_credential: parent.cloned(),
            verification_method: Some(self.method.clone()),
            known_keys: self.known.clone(),
            ..Default::default()
        })
    }

    pub(crate) fn created(&self) -> Result<String> {
        crate::issuance::format_protocol_time(self.now_ns)
    }

    /// [`By::credential`] with its proof left to sign.
    pub(crate) fn prepare(
        &self,
        intent: &Value,
        valid_seconds: i64,
        parent: Option<&Value>,
    ) -> Result<Value> {
        let credential = self.credential(intent, valid_seconds, parent, None)?;
        to_sign(credential, &self.method, &self.created()?)
    }
}

/// `intent[key]` in force at the end of a grant or a grant chain: the last
/// one a grant states.
fn effective<'a>(standing: &'a Value, key: &str) -> Option<&'a Map<String, Value>> {
    let grants = match standing {
        Value::Array(grants) => grants.iter().collect(),
        one => vec![one],
    };
    grants.into_iter().rev().find_map(|grant: &'a Value| {
        grant
            .get("credentialSubject")?
            .get("intent")?
            .get(key)?
            .as_object()
    })
}

/// A task grant's `intent.rate`: its calls per a window that covers its
/// lifetime, and no shorter than a standing rate's window.
fn task_rate(calls: i64, valid_seconds: i64, standing: &Value) -> Value {
    let window = effective(standing, "rate")
        .and_then(|rate| rate.get("window"))
        .and_then(Value::as_str)
        .and_then(|w| crate::attenuation::parse_duration_seconds(w).ok())
        .map_or(valid_seconds, |w| w.max(valid_seconds));
    json!({"limit": calls, "window": format!("PT{window}S")})
}

/// One tool of a task policy.
struct Tool<'a> {
    rules: &'a Map<String, Value>,
    caveats: Vec<Value>,
    calls: i64,
    amount: Option<&'a str>,
}

/// A tool's entry: its argument rules alone (one call, no amount), or
/// `{"arguments", "calls"?, "amount"?}`.
fn tool_spec<'a>(tool: &str, entry: &'a Value) -> Result<Tool<'a>> {
    let members = entry
        .as_object()
        .ok_or_else(|| refused(format!("{tool}: a tool's entry must be a mapping")))?;
    let extended = members
        .get("arguments")
        .and_then(Value::as_object)
        .filter(|a| !a.contains_key("source"));
    let Some(rules) = extended else {
        return Ok(Tool {
            caveats: argument_caveats(tool, entry).map_err(refused)?,
            rules: members,
            calls: 1,
            amount: None,
        });
    };
    if members
        .keys()
        .any(|k| !["arguments", "calls", "amount"].contains(&k.as_str()))
    {
        return refuse(format!(
            "{tool}: unknown keys beside arguments, calls and amount"
        ));
    }
    let caveats = argument_caveats(tool, &members["arguments"]).map_err(refused)?;
    let calls = match members.get("calls") {
        None => 1,
        Some(v) => v
            .as_i64()
            .filter(|n| (1..=MAX_USES).contains(n))
            .ok_or_else(|| refused(format!("{tool}: calls must be 1 to {MAX_USES}")))?,
    };
    let amount = match members.get("amount") {
        None | Some(Value::Null) => None,
        Some(named) => {
            let not_an_argument =
                || refused(format!("{tool}: amount must name one of its arguments"));
            let name = named.as_str().ok_or_else(not_an_argument)?;
            let rule = rules.get(name).ok_or_else(not_an_argument)?;
            let numeric = if rule["source"] == "data" {
                rule["type"] == "number" || rule["type"] == "integer"
            } else {
                match rule.get("value") {
                    Some(v) => is_amount(v),
                    None => rule["oneOf"]
                        .as_array()
                        .is_some_and(|v| v.iter().all(is_amount)),
                }
            };
            if !numeric {
                return refuse(format!(
                    "{tool}.{name}: an amount is a number of zero or more"
                ));
            }
            Some(name)
        }
    };
    Ok(Tool {
        rules,
        caveats,
        calls,
        amount,
    })
}

/// The readable texts of an assignment's spans at one level, each with the
/// hash of its content.
fn span_texts(assignment: &Value, level: u64) -> Result<Vec<(String, String)>> {
    let spans = assignment
        .get("spans")
        .and_then(Value::as_array)
        .ok_or_else(|| refused("assignment must be what governor.levels answered"))?;
    let mut out = Vec::new();
    for span in spans {
        if span.get("level").and_then(Value::as_u64) != Some(level) {
            continue;
        }
        let Some(bytes) = span.get("content").and_then(content_bytes) else {
            continue;
        };
        let digest = sha256_text(&bytes);
        if span.get("sha256").and_then(Value::as_str) != Some(digest.as_str()) {
            return refuse("assignment: a span's content does not have the hash written for it");
        }
        if let Ok(text) = String::from_utf8(bytes) {
            out.push((digest, text));
        }
    }
    Ok(out)
}

/// Where each argument came from: every pinned value of an `owner` rule is
/// written in the owner's text, and of a `vouched` rule in the owner's or a
/// vouched peer's.
fn argument_sources(tools: &[(&String, Tool<'_>)], assignment: &Value) -> Result<Value> {
    let owner = span_texts(assignment, 2)?;
    let vouched = span_texts(assignment, 1)?;
    let mut out = Map::new();
    for (tool, spec) in tools {
        let mut sources = Map::new();
        for (name, rule) in spec.rules {
            let source = rule["source"].as_str().unwrap_or_default();
            if source == "data" {
                sources.insert(name.clone(), json!({"source": "data"}));
                continue;
            }
            let mut found = BTreeSet::new();
            let mut recorded = "owner";
            let values: Vec<&Value> = match rule.get("value") {
                Some(v) => vec![v],
                None => rule["oneOf"].as_array().into_iter().flatten().collect(),
            };
            for value in values {
                let hits = |texts: &[(String, String)]| -> Vec<String> {
                    texts
                        .iter()
                        .filter(|(_, text)| value_appears_in(value, text))
                        .map(|(digest, _)| digest.clone())
                        .collect()
                };
                let mut here = hits(&owner);
                if here.is_empty() && source == "vouched" {
                    here = hits(&vouched);
                    if !here.is_empty() {
                        recorded = "vouched";
                    }
                }
                if here.is_empty() {
                    let place = if source == "owner" {
                        "owner"
                    } else {
                        "owner or vouched"
                    };
                    return refuse(format!(
                        "{tool}.{name}: a pinned value is not in the {place} text"
                    ));
                }
                found.extend(here);
            }
            sources.insert(name.clone(), json!({"source": recorded, "spans": found}));
        }
        if !sources.is_empty() {
            out.insert((*tool).clone(), Value::Object(sources));
        }
    }
    Ok(Value::Object(out))
}

/// `governor.compile`: check a task policy against the levels of its request
/// and make the unsigned task grants, one for each tool.
///
/// `{"fn", "tools", "assignment", "standing": text, "governor", "worker",
/// "target", "now", "validSeconds"?, "workerEpoch"?, "verificationMethod"?,
/// "documents"?}` to `{"grants": {tool: {"intent", "prepared",
/// "signingInput"}}, "sources", "policyHash", "validSeconds"}`. A policy that
/// cannot be compiled is an error. `worker` is the worker's DID, or its line
/// ([`crate::delegatee_keys::read_line`]), which also names its keys.
pub(crate) fn compile_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "tools",
            "assignment",
            "standing",
            "governor",
            "worker",
            "target",
            "now",
            "validSeconds",
            "workerEpoch",
            "verificationMethod",
            "documents",
        ],
    )?;
    let by = By::read(m, "governor")?;
    let assignment = required(m, "assignment")?;
    let denied = assignment
        .get("denied")
        .and_then(Value::as_array)
        .ok_or_else(|| refused("assignment must be what governor.levels answered"))?;
    if !denied.is_empty() {
        let why: Vec<&str> = denied.iter().filter_map(Value::as_str).collect();
        return refuse(format!("the request is refused: {}", why.join(", ")));
    }
    let tools = required(m, "tools")?
        .as_object()
        .filter(|t| !t.is_empty() && !t.contains_key(""))
        .ok_or_else(|| {
            refused("a task grant names at least one tool, each by a non-empty string")
        })?;
    let mut names: Vec<&String> = tools.keys().collect();
    names.sort();
    let specs = names
        .into_iter()
        .map(|name| Ok((name, tool_spec(name, &tools[name.as_str()])?)))
        .collect::<Result<Vec<_>>>()?;
    let sources = argument_sources(&specs, assignment)?;
    let valid_seconds = match present(m, "validSeconds") {
        None => DEFAULT_TASK_SECONDS,
        Some(v) => v
            .as_i64()
            .filter(|s| (1..=MAX_TASK_SECONDS).contains(s))
            .ok_or_else(|| refused(format!("validSeconds must be 1 to {MAX_TASK_SECONDS}")))?,
    };
    let worker = text_member(m, "worker")?;
    if worker.is_empty() {
        return refuse("worker is required");
    }
    // A line from `vouch whoami --keys` also gives the keys to name.
    let (worker, worker_keys) = match worker.contains('=') {
        true => crate::delegatee_keys::read_line(worker)?,
        false => (worker.to_string(), None),
    };
    let target = text_member(m, "target")?;
    let epoch = match present(m, "workerEpoch") {
        None => None,
        Some(v) => Some(
            v.as_u64()
                .filter(|e| *e <= crate::authority_state::MAX_AUTHORITY_EPOCH as u64)
                .ok_or_else(|| refused("workerEpoch must be a whole number of zero or more"))?,
        ),
    };
    let standing = record_text(m, "standing")?.ok_or_else(|| refused("standing is required"))?;
    let base = effective(&standing, "policy").cloned().unwrap_or_default();
    if base.contains_key(ARGUMENTS_KEY) || base.contains_key(AMOUNTS_KEY) {
        return refuse(format!(
            "the standing grant's policy must not carry {ARGUMENTS_KEY}, {AMOUNTS_KEY}"
        ));
    }
    let mut grants = Map::new();
    for (name, spec) in &specs {
        let mut policy = base.clone();
        policy.insert(
            ARGUMENTS_KEY.into(),
            json!({ (name.as_str()): spec.caveats }),
        );
        if let Some(amount) = spec.amount {
            policy.insert(AMOUNTS_KEY.into(), json!({ (name.as_str()): amount }));
        }
        let mut intent = json!({
            "action": name,
            "target": target,
            "resource": CALL_RESOURCE,
            "delegatee": worker,
            "rate": task_rate(spec.calls, valid_seconds, &standing),
            "policy": policy,
        });
        if let Some(keys) = &worker_keys {
            intent["delegateeKeys"] = keys.clone();
        }
        if let Some(epoch) = epoch {
            intent[crate::task_call::GRANT_EPOCH_KEY] = json!(epoch);
        }
        let mut made = by.prepare(&intent, valid_seconds, Some(&standing))?;
        made["intent"] = intent;
        grants.insert((*name).clone(), made);
    }
    Ok(json!({
        "grants": grants,
        "sources": sources,
        "policyHash": sha256_text(&crate::jcs::canonicalize(&Value::Object(tools.clone()))),
        "validSeconds": valid_seconds,
    }))
}
