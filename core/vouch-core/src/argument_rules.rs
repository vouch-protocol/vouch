//! The two rules a task sets on the arguments of a call, and what a call is
//! signed for.
//!
//! A task pins values with the reasoning profile's `allowlist` and
//! `value_ceiling` caveats ([`crate::capability::evaluate_caveat`]). The
//! argument names and the other shape rules have caveats of their own,
//! `argument_set` and `argument_shape`. The reference is
//! `vouch/profiles/governor/grants.py`.

#[allow(unused_imports)]
use crate::prelude::*;

use core::cmp::Ordering;
use serde_json::{json, Map, Number, Value};
use sha2::{Digest, Sha256};

use crate::attenuation::compare_numbers;
use crate::rule_request::read_json_text;

/// The resource a task grant names; each call is `<this>/sha256:<hex>`.
pub(crate) const CALL_RESOURCE: &str = "tool-call";
/// The argument name that carries a credential, so no tool may use it.
pub(crate) const RESERVED_ARGUMENT: &str = "credential";
pub(crate) const ARGUMENT_SET: &str = "argument_set";
pub(crate) const ARGUMENT_SHAPE: &str = "argument_shape";
pub(crate) const KINDS: [&str; 4] = ["string", "number", "integer", "boolean"];

const CAVEAT_MALFORMED: &str = "caveat_malformed";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    CAVEAT_MALFORMED,
    "caveat_denied",
    "caveat_unknown_type",
    "caveat_module_unavailable",
];

/// True for a whole number written as a float whose JSON digits read back as
/// another number, so two calls could share one text.
fn inexact_float(n: &Number) -> bool {
    if n.is_i64() || n.is_u64() {
        return false;
    }
    let Some(f) = n.as_f64() else {
        return true;
    };
    if f.fract() != 0.0 || f.abs() < 9_007_199_254_740_992.0 || f.abs() >= 1e21 {
        return false;
    }
    let wide = !(-9_223_372_036_854_775_808.0..18_446_744_073_709_551_616.0).contains(&f);
    wide || crate::jcs::format_number(n).parse::<i128>().ok() != Some(f as i128)
}

fn holds_inexact(value: &Value) -> bool {
    match value {
        Value::Number(n) => inexact_float(n),
        Value::Array(items) => items.iter().any(holds_inexact),
        Value::Object(members) => members.values().any(holds_inexact),
        _ => false,
    }
}

/// The arguments of a call, read strictly from their JSON text. None when the
/// text is not an object that has one exact JSON form.
pub(crate) fn read_arguments(text: &str) -> Option<Map<String, Value>> {
    let value = read_json_text(text).ok()?;
    if holds_inexact(&value) {
        return None;
    }
    match value {
        Value::Object(members) => Some(members),
        _ => None,
    }
}

/// The `intent.resource` a call signs, and what a log line shows for it.
pub(crate) fn call_resource(arguments: &Map<String, Value>) -> (String, String) {
    let digest = Sha256::digest(crate::jcs::canonicalize(&Value::Object(arguments.clone())));
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    (
        format!("{CALL_RESOURCE}/sha256:{hex}"),
        format!("args=sha256:{}", &hex[..16]),
    )
}

/// A number of zero or more, never true or false.
pub(crate) fn is_amount(value: &Value) -> bool {
    value.as_f64().is_some_and(|f| f.is_finite() && f >= 0.0)
}

fn count(value: &Value) -> Option<u64> {
    value.as_u64()
}

/// Whether the argument has the shape; None when the shape is malformed.
fn shape_ok(params: &Map<String, Value>, context: &Map<String, Value>) -> Option<bool> {
    let name = params.get("field")?.as_str()?;
    let kind = params.get("kind")?.as_str()?;
    if !KINDS.contains(&kind) {
        return None;
    }
    let Some(value) = context.get(name) else {
        return Some(false);
    };
    match kind {
        "string" => {
            let Value::String(text) = value else {
                return Some(false);
            };
            let low = match params.get("minLength") {
                None => 0,
                Some(v) => count(v)?,
            };
            let high = match params.get("maxLength") {
                None | Some(Value::Null) => None,
                Some(v) => Some(count(v)?),
            };
            let length = text.chars().count() as u64;
            Some(low <= length && high.is_none_or(|h| length <= h))
        }
        "boolean" => Some(value.is_boolean()),
        _ => {
            let Value::Number(n) = value else {
                return Some(false);
            };
            if kind == "integer" && n.as_f64().is_none_or(|f| f.fract() != 0.0) {
                return Some(false);
            }
            match params.get("minimum") {
                None | Some(Value::Null) => Some(true),
                Some(Value::Number(low)) => Some(matches!(
                    compare_numbers(n, low),
                    Some(Ordering::Greater | Ordering::Equal)
                )),
                Some(_) => None,
            }
        }
    }
}

/// None when the arguments satisfy every caveat, else the first refusal
/// (`caveat_denied:<id>` or `caveat_malformed`).
pub(crate) fn check_arguments(
    caveats: Option<&Value>,
    arguments: &Map<String, Value>,
) -> Option<String> {
    let malformed = || Some(CAVEAT_MALFORMED.to_string());
    let Some(caveats) = caveats.and_then(Value::as_array).filter(|c| !c.is_empty()) else {
        return malformed();
    };
    let context = Value::Object(arguments.clone());
    for caveat in caveats {
        let Some(params) = caveat.get("params").and_then(Value::as_object) else {
            return malformed();
        };
        let held = match caveat.get("type").and_then(Value::as_str) {
            Some(ARGUMENT_SET) => {
                let names = params.get("names").and_then(Value::as_array);
                let names = names.and_then(|names| {
                    let text: Option<Vec<&str>> = names.iter().map(Value::as_str).collect();
                    text
                });
                names.map(|names| {
                    arguments.keys().all(|k| names.contains(&k.as_str()))
                        && names.iter().all(|n| arguments.contains_key(*n))
                })
            }
            Some(ARGUMENT_SHAPE) => shape_ok(params, arguments),
            _ => match crate::capability::evaluate_caveat(caveat, &context) {
                Some(why) => return Some(why),
                None => continue,
            },
        };
        match held {
            None => return malformed(),
            Some(false) => {
                // Shown as the reference shows it: a number as its digits.
                let id = crate::rule_text::py_str(caveat.get("id"));
                return Some(format!("caveat_denied:{id}"));
            }
            Some(true) => {}
        }
    }
    None
}

const RULE_KEYS: [&str; 8] = [
    "source",
    "value",
    "oneOf",
    "type",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
];

/// The caveats for one tool's argument rules, or why the rules are not ones a
/// task may set.
pub(crate) fn argument_caveats(tool: &str, rules: &Value) -> Result<Vec<Value>, String> {
    let rules = rules
        .as_object()
        .ok_or_else(|| format!("{tool}: rules must map argument names to rules"))?;
    if rules.contains_key(RESERVED_ARGUMENT) {
        return Err(format!(
            "{tool}: the argument name '{RESERVED_ARGUMENT}' is reserved"
        ));
    }
    let mut names: Vec<&String> = rules.keys().collect();
    names.sort();
    let mut out = vec![json!({
        "id": format!("{tool}:arguments"), "type": ARGUMENT_SET, "params": {"names": names},
    })];
    for name in names {
        let here = format!("{tool}.{name}");
        let rule = rules[name.as_str()]
            .as_object()
            .filter(|r| r.keys().all(|k| RULE_KEYS.contains(&k.as_str())))
            .ok_or_else(|| format!("{here}: unknown rule keys"))?;
        match rule.get("source").and_then(Value::as_str) {
            Some(source @ ("owner" | "vouched")) => {
                let one = rule.contains_key("value") != rule.contains_key("oneOf");
                if !one || rule.len() != 2 {
                    return Err(format!(
                        "{here}: a {source} rule has exactly one of value or oneOf"
                    ));
                }
                let values = match rule.get("value") {
                    Some(v) => vec![v.clone()],
                    None => rule["oneOf"]
                        .as_array()
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| format!("{here}: oneOf must be a non-empty list"))?
                        .clone(),
                };
                out.push(json!({
                    "id": here, "type": "allowlist",
                    "params": {"field": name, "values": values},
                }));
            }
            Some("data") => {
                let kind = rule
                    .get("type")
                    .and_then(Value::as_str)
                    .filter(|k| KINDS.contains(k));
                let pinned = rule.contains_key("value") || rule.contains_key("oneOf");
                let Some(kind) = kind.filter(|_| !pinned) else {
                    return Err(format!(
                        "{here}: a data rule has a type, one of {}",
                        KINDS.join(", ")
                    ));
                };
                let mut shape = Map::new();
                shape.insert("field".into(), json!(name));
                shape.insert("kind".into(), json!(kind));
                for key in ["minLength", "maxLength"] {
                    if let Some(v) = rule.get(key) {
                        if count(v).is_none() || kind != "string" {
                            return Err(format!("{here}: {key} is a count, for strings"));
                        }
                        shape.insert(key.into(), v.clone());
                    }
                }
                for key in ["minimum", "maximum"] {
                    if let Some(v) = rule.get(key) {
                        if !v.is_number() || kind == "string" || kind == "boolean" {
                            return Err(format!("{here}: {key} is a number, for numbers"));
                        }
                    }
                }
                if let Some(v) = rule.get("minimum") {
                    shape.insert("minimum".into(), v.clone());
                }
                out.push(json!({"id": here, "type": ARGUMENT_SHAPE, "params": shape}));
                if let Some(max) = rule.get("maximum") {
                    out.push(json!({
                        "id": format!("{here}:max"), "type": "value_ceiling",
                        "params": {"field": name, "max": max},
                    }));
                }
            }
            _ => {
                return Err(format!(
                    "{here}: source must be one of owner, vouched, data"
                ))
            }
        }
    }
    Ok(out)
}
