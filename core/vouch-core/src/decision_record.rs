//! The signed record of a decision about a task. The reference is
//! `vouch/profiles/governor/records.py`.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use crate::data_integrity;
use crate::error::Result;
use crate::limit_record;
use crate::rule_request::{
    object, optional_text, present, read_json_text, refuse, refused, required, text_member,
};
use crate::task_policy::sha256_text;

const RECORD_TYPE: &str = "ToolGovernorDecisionRecord";
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const REQUIRED: [&str; 7] = [
    "type",
    "requestId",
    "timestamp",
    "governor",
    "inputs",
    "verdict",
    "reasons",
];
const OPTIONAL: [&str; 5] = ["policyHash", "argumentSources", "grants", "model", "checks"];
const PROOF_KEYS: [&str; 6] = [
    "type",
    "cryptosuite",
    "created",
    "verificationMethod",
    "proofPurpose",
    "proofValue",
];

const MALFORMED: &str = "malformed";
const WRONG_GOVERNOR: &str = "wrong_governor";
const MISSING_PROOF: &str = "missing_proof";
const BAD_PROOF: &str = "bad_proof";
const BAD_SIGNATURE: &str = "bad_signature";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    MALFORMED,
    WRONG_GOVERNOR,
    MISSING_PROOF,
    BAD_PROOF,
    BAD_SIGNATURE,
    crate::record_proof::POST_QUANTUM_REQUIRED,
    crate::record_proof::MLDSA_KEY_MISSING,
];

fn text(value: &Value, limit: usize) -> bool {
    value.as_str().is_some_and(|s| {
        !s.is_empty()
            && s.chars().count() <= limit
            && s.chars().all(crate::py_printable::is_printable)
    })
}

fn hash(value: &Value) -> bool {
    value
        .as_str()
        .and_then(|s| s.strip_prefix("sha256:"))
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn only(members: &Map<String, Value>, names: &[&str]) -> bool {
    members.keys().all(|k| names.contains(&k.as_str()))
}

fn input_ok(row: &Value) -> bool {
    let Some(row) = row.as_object() else {
        return false;
    };
    let names = [
        "role",
        "level",
        "reason",
        "sha256",
        "exclusion",
        "issuer",
        "credentialId",
        "scope",
    ];
    let get = |name: &str| row.get(name).unwrap_or(&Value::Null);
    let exclusion = |v: &Value| {
        v.as_str()
            .and_then(|s| s.strip_prefix('E'))
            .is_some_and(|n| (1..=13).any(|i: u8| n == i.to_string()))
    };
    only(row, &names)
        && matches!(
            get("role").as_str(),
            Some("owner" | "peer" | "untrusted" | "worker")
        )
        && matches!(get("level").as_u64(), Some(0..=2))
        && text(get("reason"), 128)
        && hash(get("sha256"))
        && row.get("exclusion").is_none_or(exclusion)
        && ["issuer", "credentialId", "scope"]
            .iter()
            .all(|k| row.get(*k).is_none_or(|v| text(v, 512)))
}

fn sources_ok(value: &Value) -> bool {
    let Some(tools) = value.as_object() else {
        return false;
    };
    tools.iter().all(|(tool, arguments)| {
        let Some(arguments) = arguments.as_object().filter(|a| !a.is_empty()) else {
            return false;
        };
        text(&json!(tool), 512)
            && arguments.iter().all(|(name, entry)| {
                let Some(entry) = entry.as_object() else {
                    return false;
                };
                let source = entry.get("source").and_then(Value::as_str);
                let spans = entry.get("spans").filter(|s| !s.is_null());
                text(&json!(name), 512)
                    && only(entry, &["source", "spans"])
                    && matches!(source, Some("owner" | "vouched" | "data"))
                    && (source == Some("data")) == spans.is_none()
                    && spans.is_none_or(|s| {
                        s.as_array()
                            .is_some_and(|s| !s.is_empty() && s.iter().all(hash))
                    })
            })
    })
}

/// The first malformed field of a record, or None.
fn record_problem(record: &Map<String, Value>) -> Option<&'static str> {
    if REQUIRED.iter().any(|k| !record.contains_key(*k))
        || record
            .keys()
            .any(|k| !REQUIRED.contains(&k.as_str()) && !OPTIONAL.contains(&k.as_str()))
    {
        return Some("keys");
    }
    let get = |name: &str| record.get(name).unwrap_or(&Value::Null);
    let optional = |name: &str, ok: &dyn Fn(&Value) -> bool| record.get(name).is_none_or(ok);
    let checks: [(&'static str, bool); 12] = [
        ("type", get("type") == RECORD_TYPE),
        ("requestId", text(get("requestId"), 256)),
        (
            "timestamp",
            get("timestamp")
                .as_str()
                .is_some_and(|t| crate::time::parse_protocol_time_ns(t).is_ok()),
        ),
        (
            "governor",
            text(get("governor"), 512)
                && get("governor")
                    .as_str()
                    .is_some_and(|g| g.starts_with("did:")),
        ),
        (
            "inputs",
            get("inputs")
                .as_array()
                .is_some_and(|rows| rows.iter().all(input_ok)),
        ),
        (
            "verdict",
            matches!(get("verdict").as_str(), Some("allow" | "deny")),
        ),
        (
            "reasons",
            get("reasons")
                .as_array()
                .is_some_and(|r| r.iter().all(|r| text(r, 128))),
        ),
        ("policyHash", optional("policyHash", &hash)),
        ("argumentSources", optional("argumentSources", &sources_ok)),
        (
            "grants",
            optional("grants", &|grants| {
                grants.as_object().is_some_and(|g| {
                    (1..=64).contains(&g.len())
                        && g.iter().all(|(tool, grant)| {
                            text(&json!(tool), 128)
                                && grant.as_object().is_some_and(|grant| {
                                    grant.len() == 2
                                        && only(grant, &["id", "digest"])
                                        && grant.values().all(|v| text(v, 512))
                                })
                        })
                })
            }),
        ),
        (
            "model",
            optional("model", &|model| {
                model.as_object().is_some_and(|m| {
                    !m.is_empty()
                        && only(m, &["weightsDigest", "configHash"])
                        && m.values().all(|v| text(v, 512))
                })
            }),
        ),
        (
            "checks",
            optional("checks", &|checks| {
                checks.as_object().is_some_and(|c| {
                    c.len() <= 64 && c.iter().all(|(k, v)| text(&json!(k), 128) && v.is_number())
                })
            }),
        ),
    ];
    if let Some((name, _)) = checks.iter().find(|(_, ok)| !ok) {
        return Some(name);
    }
    (get("verdict") == "allow" && !record.contains_key("grants")).then_some("grants")
}

fn row(span: &Value) -> Value {
    let mut out = Map::new();
    for name in [
        "role",
        "level",
        "reason",
        "sha256",
        "exclusion",
        "issuer",
        "credentialId",
        "scope",
    ] {
        if let Some(v) = span.get(name).filter(|v| !v.is_null()) {
            out.insert(name.into(), v.clone());
        }
    }
    Value::Object(out)
}

/// `governor.record`: the unsigned record of one decision.
///
/// `{"fn", "assignment", "requestId", "governor", "verdict": "allow" |
/// "deny", "reasons"?, "tools"?, "argumentSources"?, "grants"?: {tool: grant
/// chain}, "weightsDigest"?, "configHash"?, "checks"?, "timestamp"? | "now"}`
/// to `{"record"}`. The host signs it with the proof rules (`prepare`, then
/// `attach`) and sets the answer as the record's `proof`.
pub(crate) fn record_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "assignment",
            "requestId",
            "governor",
            "verdict",
            "reasons",
            "tools",
            "argumentSources",
            "grants",
            "weightsDigest",
            "configHash",
            "checks",
            "timestamp",
            "now",
        ],
    )?;
    let assignment = required(m, "assignment")?;
    let not_levels = || refused("assignment must be what governor.levels answered");
    let spans = assignment
        .get("spans")
        .and_then(Value::as_array)
        .ok_or_else(not_levels)?;
    let denied = assignment
        .get("denied")
        .and_then(Value::as_array)
        .ok_or_else(not_levels)?;
    let verdict = text_member(m, "verdict")?;
    let grants = match present(m, "grants") {
        None => None,
        Some(v) => Some(
            v.as_object()
                .ok_or_else(|| refused("grants maps a tool to its chain"))?,
        ),
    }
    .filter(|g| !g.is_empty());
    if verdict == "allow" && (!denied.is_empty() || grants.is_none()) {
        return refuse("an allow needs task grants and an assignment that is not refused");
    }
    let mut reasons: Vec<String> = Vec::new();
    let given = match present(m, "reasons") {
        None => &[][..],
        Some(v) => v
            .as_array()
            .ok_or_else(|| refused("reasons must be a list"))?,
    };
    for reason in denied.iter().chain(given) {
        let reason = reason
            .as_str()
            .ok_or_else(|| refused("each reason is text"))?;
        reasons.push(reason.into());
    }
    reasons.sort();
    reasons.dedup();
    let timestamp = match optional_text(m, "timestamp")?.filter(|t| !t.is_empty()) {
        Some(t) => t.to_string(),
        None => {
            let (_, now) = crate::rule_request::protocol_time(m, "now")?;
            crate::issuance::format_protocol_time(now)?
        }
    };
    let mut record = Map::new();
    record.insert("type".into(), json!(RECORD_TYPE));
    record.insert("requestId".into(), required(m, "requestId")?.clone());
    record.insert("timestamp".into(), json!(timestamp));
    record.insert("governor".into(), required(m, "governor")?.clone());
    record.insert("inputs".into(), spans.iter().map(row).collect());
    record.insert("verdict".into(), json!(verdict));
    record.insert("reasons".into(), json!(reasons));
    if let Some(tools) = present(m, "tools") {
        record.insert(
            "policyHash".into(),
            json!(sha256_text(&crate::jcs::canonicalize(tools))),
        );
    }
    if let Some(sources) = present(m, "argumentSources") {
        record.insert("argumentSources".into(), sources.clone());
    }
    if let Some(grants) = grants {
        let mut rows = Map::new();
        for (tool, chain) in grants {
            let last = chain
                .as_array()
                .and_then(|c| c.last())
                .ok_or_else(|| refused("grants maps a tool to its chain"))?;
            let digest = crate::grant_chain::grant_digest(last)
                .map_err(|_| refused("a grant must be a JSON object"))?;
            rows.insert(
                tool.clone(),
                json!({"id": last.get("id"), "digest": digest}),
            );
        }
        record.insert("grants".into(), Value::Object(rows));
    }
    let mut model = Map::new();
    for name in ["weightsDigest", "configHash"] {
        if let Some(v) = present(m, name) {
            model.insert(name.into(), v.clone());
        }
    }
    if !model.is_empty() {
        record.insert("model".into(), Value::Object(model));
    }
    if let Some(checks) = present(m, "checks") {
        record.insert("checks".into(), checks.clone());
    }
    if let Some(problem) = record_problem(&record) {
        return refuse(format!("malformed decision record: {problem}"));
    }
    Ok(json!({ "record": record }))
}

fn refusal_of(
    record: &Value,
    governor: &str,
    public_key: Option<&Value>,
    rule: crate::signed_record::ProofRule<'_>,
) -> Option<String> {
    let Some(members) = record.as_object() else {
        return Some(MALFORMED.into());
    };
    if crate::rule_request::too_deep(record)
        || limit_record::py_dumps_with(record, ",", ":").len() > MAX_RECORD_BYTES
    {
        return Some(MALFORMED.into());
    }
    if members.get("governor").and_then(Value::as_str) != Some(governor) {
        return Some(WRONG_GOVERNOR.into());
    }
    let Some(proofs) = crate::signed_record::proofs(record) else {
        return Some(MISSING_PROOF.into());
    };
    let suites: &[&str] = match &members["proof"] {
        Value::Array(_) => &[
            data_integrity::CRYPTOSUITE_ID,
            crate::hybrid::MLDSA44_CRYPTOSUITE_ID,
            crate::hybrid::MLDSA65_CRYPTOSUITE_ID,
        ],
        _ => &[data_integrity::CRYPTOSUITE_ID],
    };
    let shape = proofs.iter().all(|proof| {
        proof.as_object().is_some_and(|p| only(p, &PROOF_KEYS))
            && proof.get("type").and_then(Value::as_str) == Some(data_integrity::PROOF_TYPE)
            && proof
                .get("cryptosuite")
                .and_then(Value::as_str)
                .is_some_and(|suite| suites.contains(&suite))
            && crate::credentials::proof_bound_to_issuer(proof, governor)
    });
    if !shape {
        return Some(BAD_PROOF.into());
    }
    let key = match public_key {
        Some(given) => crate::signed_record::public_key(given),
        None => crate::authority_state::did_key_ed25519(governor).and_then(|k| k.try_into().ok()),
    };
    let problem = crate::signed_record::record_problem(record, Some(governor), key.as_ref(), rule);
    if let Some(problem) = problem {
        return Some(problem.reason(BAD_SIGNATURE).into());
    }
    let mut unsecured = members.clone();
    unsecured.remove("proof");
    record_problem(&unsecured).map(|p| format!("malformed:{p}"))
}

/// `governor.verifyRecord`: `{"fn", "record": text, "governor",
/// "publicKey"?, "mldsaPublicKey"?, "requirePostQuantum"?}` to `{"ok",
/// "reason"}`. The key is `publicKey`, or the one a did:key governor names.
/// Proofs that are not the governor's are `bad_signature`, and so is a record
/// with the Ed25519 proof alone, unless `requirePostQuantum` is false.
pub(crate) fn verify_record_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "record",
            "governor",
            "publicKey",
            "mldsaPublicKey",
            "requirePostQuantum",
        ],
    )?;
    let mldsa = crate::hybrid::mldsa_public_of(request, "mldsaPublicKey")?;
    let rule = crate::signed_record::SecondProof::from_json(m.get("requirePostQuantum"))?
        .with_key(mldsa.as_deref());
    let governor = text_member(m, "governor")?;
    let reason = match read_json_text(text_member(m, "record")?) {
        Ok(record) => refusal_of(&record, governor, present(m, "publicKey"), rule),
        Err(_) => Some(MALFORMED.into()),
    };
    Ok(json!({"ok": reason.is_none(), "reason": reason}))
}
