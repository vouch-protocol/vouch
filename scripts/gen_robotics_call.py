"""Generate core/vouch-core/src/robotics_call.rs from the facade signatures in
core/vouch-core/src/robotics_json.rs.

Usage: python3 scripts/gen_robotics_call.py core/vouch-core/src/robotics_json.rs core/vouch-core/src/robotics_call.rs
then run cargo fmt in core/vouch-core.
"""

import re
import sys

src = open(sys.argv[1]).read()
sigs = re.findall(r"\npub fn (\w+)\s*\(([^)]*)\)\s*->\s*([^{]+)\{", src)
TEXT = {"config_hash", "encode_passport", "report_digest", "fusion_inputs_digest"}
NOW = {"host_now", "_host_now", "now_iso"}
# Required JSON arguments the facade itself reads as optional ("null" = none).
OPTIONAL_JSON = {("verify_safety_evidence", "entries_json")}
# Builders with two keys or a post-quantum key are not prepared without a seed.
NO_PREPARE = {"sign_pq", "migrate_to_pq"}
# Segment facades whose `_with` variant also takes a history id
# (`historyId`), read before the clock.
HISTORY = {
    "verify_log_segment",
    "finish_log_segments",
    "finish_log_segments_head",
    "check_no_fork_segment",
}
# Facades that read a whole log or history, or a segment of one: the host's
# log limits (robotics_json::LogLimits) through their `<name>_with` variant.
LONG = [
    "check_no_fork",
    "verify_blackbox_chain",
    "verify_blackbox_head",
    "verify_chain_against_head",
    "verify_perception_log",
    "verify_safety_log",
    "verify_log_segment",
    "finish_log_segments",
    "finish_log_segments_head",
    "check_no_fork_segment",
]


def camel(n):
    n = n.lstrip("_")
    if n.endswith("_json"):
        n = n[:-5]
    p = n.split("_")
    return p[0] + "".join(x.capitalize() for x in p[1:])


out = []
names = []
seeds = []
for name, args, ret in sigs:
    ret = ret.strip()
    args = [a.strip() for a in args.replace("\n", " ").split(",") if a.strip()]
    pre, call, keys = [], [], []
    for a in args:
        an, t = [x.strip() for x in a.split(":", 1)]
        v = an.lstrip("_")
        k = camel(an)
        if an == "post_quantum_json":
            # The post-quantum rule of a check: two members of the request.
            keys.extend(["mldsaKeys", "requirePostQuantum"])
            pre.append("let post_quantum_json = rule_arg(req)?;")
            call.append("post_quantum_json.as_deref()")
            continue
        if not (t == "&str" and an in NOW):
            keys.append(k)
        if t == "&str" and an in NOW:
            call.append("&now")
        elif t == "&str" and (name, an) in OPTIONAL_JSON:
            pre.append(f'let {v} = opt_json_arg(req, "{k}")?.unwrap_or_else(|| "null".into());')
            call.append(f"&{v}")
        elif t == "&str" and an.endswith("_json"):
            pre.append(f'let {v} = json_arg(req, "{k}")?;')
            call.append(f"&{v}")
        elif t == "Option<&str>" and an.endswith("_json"):
            pre.append(f'let {v} = opt_json_arg(req, "{k}")?;')
            call.append(f"{v}.as_deref()")
        elif t == "&str":
            pre.append(f'let {v} = str_arg(req, "{k}")?;')
            call.append(f"&{v}")
        elif t == "Option<&str>":
            pre.append(f'let {v} = opt_str_arg(req, "{k}")?;')
            call.append(f"{v}.as_deref()")
        elif t == "&[u8]":
            if (an.endswith("_seed") or an == "seed") and name not in NO_PREPARE:
                seeds.append((name, k))
            pre.append(f'let {v} = bytes_arg(req, "{k}")?;')
            call.append(f"&{v}")
        elif t == "Option<&[u8]>":
            pre.append(f'let {v} = opt_bytes_arg(req, "{k}")?;')
            call.append(f"{v}.as_deref().map(|b| &b[..])")
        elif t == "u64":
            pre.append(f'let {v} = u64_arg(req, "{k}")?;')
            call.append(v)
        elif t == "i64":
            pre.append(f'let {v} = i64_arg(req, "{k}")?;')
            call.append(v)
        elif t == "Option<i64>":
            pre.append(f'let {v} = opt_i64_arg(req, "{k}")?;')
            call.append(v)
        elif t == "bool":
            pre.append(
                f'let {v} = match req.get("{k}") {{ None | Some(Value::Null) => true, '
                f"Some(Value::Bool(b)) => *b, "
                f'Some(_) => return Err(CoreError::Json("{k} must be true or false".into())) }};'
            )
            call.append(v)
        else:
            raise SystemExit(f"unhandled {name} {a}")
    if name in HISTORY:
        keys.append("historyId")
        pre.append("let history = history_arg(req)?;")
        at = call.index("&now") if "&now" in call else len(call)
        call.insert(at, "history.as_deref()")
    known = ", ".join(f'"{k}"' for k in keys)
    pre.insert(0, f"only_keys(req, &[{known}])?;")
    if name in LONG:
        invoke = f"rj::{name}_with({', '.join(call + ['limits'])})"
    else:
        invoke = f"rj::{name}({', '.join(call)})"
    if ret == "String":
        body = f"Ok(Value::String({invoke}).to_string())"
    elif ret == "Result<bool>":
        body = f"Ok(Value::Bool({invoke}?).to_string())"
    elif name in TEXT:
        body = f"Ok(Value::String({invoke}?).to_string())"
    else:
        body = invoke
    names.append(name)
    if name in LONG:
        # A log can be large: free the parsed request once the arguments
        # are taken from it, before the facade parses the log again.
        pre.append("drop(req_value);")
    lines = "\n".join("            " + p for p in pre)
    out.append(f'        "{name}" => {{\n{lines}\n            {body}\n        }}')

hdr = """//! One JSON entry point for every robotics facade.
//!
//! The robotics facades in [`crate::robotics_json`] take positional
//! arguments (seeds and keys as bytes, credentials as JSON text). Python,
//! TypeScript and Go reach all of them through [`call`]: the facade's name
//! and one JSON request whose members are the facade's arguments in
//! camelCase, with the `_json` suffix dropped. Bytes (seeds, keys, frames)
//! are standard base64 text; JSON arguments are JSON values; `now` is the
//! verifier's clock (a protocol time) and defaults to the host clock the
//! binding passes. The answer is JSON text: the facade's JSON answer as it
//! is, a boolean answer as `true` / `false`, and a text answer (a hash, a
//! passport URI) as a JSON string.
//!
//! Every credential carries two proofs by default: the Ed25519 proof and the
//! ML-DSA proof beside it. A builder's `params` give the signer's ML-DSA key
//! pair as `mldsaSecretKey` and `mldsaPublicKey` (standard base64), or
//! `postQuantum: false` for the Ed25519 proof alone. A check reads
//! `mldsaKeys` (the ML-DSA keys it knows: {DID: ML-DSA Multikey}) and
//! `requirePostQuantum` (true when absent): it asks for both proofs, the
//! ML-DSA one under the issuer's key from `mldsaKeys`.
//!
//! Generated from the facade signatures; edit `robotics_json.rs` and
//! regenerate (scripts/gen_robotics_call.py) rather than editing the table
//! by hand.

#[allow(unused_imports)]
use crate::prelude::*;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::robotics_json as rj;

/// The largest request [`call`] accepts, in bytes (the facades' own limit
/// plus room for keys and the envelope).
pub const MAX_REQUEST_BYTES: usize = rj::MAX_INPUT_BYTES + 64 * 1024;
/// The room a log or history request has beyond the log itself (keys, a
/// head credential, a segment state, the envelope).
pub const LONG_REQUEST_ROOM: usize = rj::MAX_INPUT_BYTES;
/// The request limit for the log and history facades in [`LONG_FACADES`]
/// under the default limits.
pub const MAX_LONG_REQUEST_BYTES: usize = crate::robotics::MAX_LOG_BYTES + LONG_REQUEST_ROOM;

fn field<'a>(req: &'a Value, k: &str) -> Option<&'a Value> {
    req.get(k).filter(|v| !v.is_null())
}
fn missing(k: &str) -> CoreError {
    CoreError::Json(format!("{k} is required"))
}
fn json_arg(req: &Value, k: &str) -> Result<String> {
    field(req, k).map(Value::to_string).ok_or_else(|| missing(k))
}
fn opt_json_arg(req: &Value, k: &str) -> Result<Option<String>> {
    Ok(field(req, k).map(Value::to_string))
}
fn str_arg(req: &Value, k: &str) -> Result<String> {
    opt_str_arg(req, k)?.ok_or_else(|| missing(k))
}
/// `historyId`: absent is none; null or anything but a non-empty string is
/// an error, never "no history".
fn history_arg(req: &Value) -> Result<Option<String>> {
    match req.get("historyId") {
        None => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(CoreError::Json(
            "historyId must be a non-empty string; leave it out for no history".into(),
        )),
    }
}
/// Refuse a request member the facade does not read (`now` is read by every
/// facade). A misspelt optional member, such as a pin on the robot or the
/// issuer, would otherwise be skipped and the check would run without it.
fn only_keys(req: &Value, known: &[&str]) -> Result<()> {
    let o = match req.as_object() {
        Some(o) => o,
        None => return Ok(()),
    };
    let mut unknown: Vec<&String> = o
        .keys()
        .filter(|k| k.as_str() != "now" && !known.contains(&k.as_str()))
        .collect();
    unknown.sort();
    match unknown.first() {
        None => Ok(()),
        Some(k) => Err(CoreError::Json(format!(
            "unknown request member {k:?}; this call reads {}",
            if known.is_empty() {
                "only now".to_string()
            } else {
                format!("{} and now", known.join(", "))
            }
        ))),
    }
}
/// The post-quantum rule of a check, from the request members `mldsaKeys`
/// ({DID: ML-DSA Multikey}) and `requirePostQuantum` (true when absent), as
/// the facade reads it. None when neither is given: the default rule.
fn rule_arg(req: &Value) -> Result<Option<String>> {
    let keys = field(req, "mldsaKeys");
    let require = field(req, "requirePostQuantum");
    if keys.is_none() && require.is_none() {
        return Ok(None);
    }
    let mut rule = serde_json::Map::new();
    if let Some(k) = keys {
        rule.insert("mldsaKeys".into(), k.clone());
    }
    if let Some(r) = require {
        rule.insert("requirePostQuantum".into(), r.clone());
    }
    Ok(Some(Value::Object(rule).to_string()))
}
fn opt_str_arg(req: &Value, k: &str) -> Result<Option<String>> {
    match field(req, k) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(CoreError::Json(format!("{k} must be a string"))),
    }
}
/// Bytes from standard base64 text. Absent is empty (a facade reads an
/// empty key as "no key from the caller"). The decoded copy is wiped when
/// dropped, since it may be a seed.
fn bytes_arg(req: &Value, k: &str) -> Result<Zeroizing<Vec<u8>>> {
    Ok(opt_bytes_arg(req, k)?.unwrap_or_else(|| Zeroizing::new(Vec::new())))
}
fn opt_bytes_arg(req: &Value, k: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match field(req, k) {
        None => Ok(None),
        Some(Value::String(s)) => STANDARD
            .decode(s)
            .map(|b| Some(Zeroizing::new(b)))
            .map_err(|_| CoreError::Json(format!("{k} must be standard base64"))),
        Some(_) => Err(CoreError::Json(format!("{k} must be a base64 string"))),
    }
}
fn u64_arg(req: &Value, k: &str) -> Result<u64> {
    field(req, k)
        .ok_or_else(|| missing(k))?
        .as_u64()
        .ok_or_else(|| CoreError::Json(format!("{k} must be a whole number from 0")))
}
fn i64_arg(req: &Value, k: &str) -> Result<i64> {
    opt_i64_arg(req, k)?.ok_or_else(|| missing(k))
}
fn opt_i64_arg(req: &Value, k: &str) -> Result<Option<i64>> {
    match field(req, k) {
        None => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| CoreError::Json(format!("{k} must be a whole number"))),
    }
}

/// The names [`call`] answers to.
pub const NAMES: &[&str] = &[
"""
mid = """];

/// Run the robotics facade `name` on a JSON request. `host_now` is the
/// clock used when the request has no `now`. Two more names reach
/// [`crate::robotics_prepare`]: `prepare:<builder>` (a builder for a signer
/// the core does not hold) and `finish` (attach that signer's signature).
pub fn call(name: &str, request_json: &str, host_now: &str) -> Result<String> {
    call_limited(name, request_json, host_now, rj::LogLimits::DEFAULT)
}

/// [`call`] with the host's limits for the log and history facades in
/// [`LONG_FACADES`] (from the operator's policy; see
/// [`rj::LogLimits::new`]). Every other facade keeps its own limit.
pub fn call_limited(
    name: &str,
    request_json: &str,
    host_now: &str,
    limits: rj::LogLimits,
) -> Result<String> {
    if let Some(builder) = name.strip_prefix("prepare:") {
        return crate::robotics_prepare::prepare(builder, request_json, host_now);
    }
    if name == "finish" {
        return crate::robotics_prepare::finish(request_json);
    }
    facade(name, request_json, host_now, limits)
}

fn facade(name: &str, request_json: &str, host_now: &str, limits: rj::LogLimits) -> Result<String> {
    let limit = if LONG_FACADES.contains(&name) {
        limits.max_bytes.saturating_add(LONG_REQUEST_ROOM)
    } else {
        MAX_REQUEST_BYTES
    };
    if request_json.len() > limit {
        return Err(CoreError::Json(format!(
            "json: input is larger than {limit} bytes"
        )));
    }
    crate::nesting::check_text(request_json.as_bytes())?;
    let req_value: Value = crate::authority_state::parse_json_no_duplicates(request_json)
        .map_err(|e| CoreError::Json(format!("json: {e}")))?;
    if !req_value.is_object() {
        return Err(CoreError::Json("the request must be a JSON object".into()));
    }
    let now = match field(&req_value, "now") {
        None => host_now.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return Err(CoreError::Json("now must be a string".into())),
    };
    let req = &req_value;
    let _ = (&now, &limits);
    match name {
"""
tail = """
        _ => Err(CoreError::Json(format!("no robotics entry point named {name:?}"))),
    }
}
"""
with open(sys.argv[2], "w") as f:
    longtab = (
        "\n/// The facades that read a whole log or history.\npub const LONG_FACADES: &[&str] = &[\n"
        + "".join(f'    "{n}",\n' for n in LONG)
        + "];\n"
    )
    seedtab = (
        longtab
        + "\n/// The builders and the request member that carries their seed.\npub const SEED_FIELDS: &[(&str, &str)] = &[\n"
        + "".join(f'    ("{n}", "{k}"),\n' for n, k in seeds)
        + "];\n"
    )
    f.write(hdr + "".join(f'    "{n}",\n' for n in names) + mid + "\n".join(out) + tail + seedtab)
print(len(names))
