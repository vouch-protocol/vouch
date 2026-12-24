//! Capabilities with caveats: a permission that carries its own limits.
//!
//! A capability is a chain of signed links. Someone the verifier trusts signs
//! the first link and names who gets it (`credentialSubject.to`). That one may
//! sign the next link, and so on. Each link may narrow what it hands on (its
//! `attenuation`) and add caveats. A caveat is a condition on the facts of one
//! call, such as "never more than 200" or "only from 9 to 17". A caveat binds
//! every link below it, and nobody below can drop it, because each link signs
//! the digest of the link before.
//!
//! The rules are the ones in `vouch/profiles/reasoning/caveats.py`. Nothing
//! here reads a file, the clock or the network. The host passes the time, and
//! answers when the core asks for a key or for whether an id is revoked.
//!
//! Records and facts cross the border as JSON text, read strictly here: a
//! name given twice in one object, a number that is not finite, or a whole
//! number outside 64 bits is refused. So no reader on the way can change a
//! number, and two texts that differ never read as one.

use std::collections::BTreeSet;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use core::cmp::Ordering;
use serde_json::{json, Map, Number, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::attenuation::{self, compare_numbers, json_equal, MAX_JSON_NESTING};
use crate::error::{CoreError, Result};
use crate::rule_request::object;
use crate::time::{self, WindowState};

/// The type every capability link carries.
pub const CAPABILITY_TYPE: &str = "CapabilityDelegation";
/// How long a link lasts when its issuer does not say.
pub const DEFAULT_VALID_SECONDS: i64 = 3600;

const VC_CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
const VOUCH_CONTEXT_V1: &str = "https://vouch-protocol.com/contexts/v1";

/// A link's signature does not check out, or it is not a capability link.
pub const REASON_INVALID_LINK_PROOF: &str = "invalid_link_proof";
/// A link does not name the digest of the link before it.
pub const REASON_BROKEN_CHAIN: &str = "broken_chain";
/// The first link is not signed by a trusted starting point.
pub const REASON_UNROOTED: &str = "unrooted_capability";
/// A caveat of a type this library does not know.
pub const REASON_UNKNOWN_TYPE: &str = "caveat_unknown_type";
/// A custom caveat whose code no runtime here can run.
pub const REASON_MODULE_UNAVAILABLE: &str = "caveat_module_unavailable";
/// The chain is too large, or has more caveats than the verifier allows.
pub const REASON_BUDGET_EXCEEDED: &str = "verifier_budget_exceeded";
/// A link is signed by someone the link before did not name.
pub const REASON_NOT_DELEGATEE: &str = "not_delegatee";
/// A link's validity window has passed.
pub const REASON_EXPIRED: &str = "capability_expired";
/// A link's validity window has not started.
pub const REASON_NOT_YET_VALID: &str = "capability_not_yet_valid";
/// A link is not shaped like a capability link.
pub const REASON_MALFORMED_LINK: &str = "capability_malformed";
/// A link, its issuer or the one it names is revoked.
pub const REASON_REVOKED: &str = "capability_revoked";
/// A caveat, or the facts it is checked against, are not well formed.
pub const REASON_MALFORMED_CAVEAT: &str = "caveat_malformed";
/// The verifier named no trusted starting point.
pub const REASON_UNTRUSTED_START: &str =
    "the chain's starting point is not trusted: pass trusted roots";
/// The start of the reason for facts that leave out something the chain
/// limits (`context_missing:<dimension>`).
pub const REASON_CONTEXT_MISSING: &str = "context_missing";
/// The start of the reason for facts outside what the chain grants
/// (`outside_capability:<dimension>`).
pub const REASON_OUTSIDE_CAPABILITY: &str = "outside_capability";

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

// ---------------------------------------------------------------------------
// Caveats
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Number,
    List,
}

/// The params each standard caveat needs, and what each one is.
fn params_of(caveat_type: &str) -> Option<&'static [(&'static str, Kind)]> {
    use Kind::{List, Number as Num, Text};
    Some(match caveat_type {
        "value_ceiling" => &[("field", Text), ("max", Num)],
        "running_total_ceiling" => &[("field", Text), ("total_field", Text), ("max", Num)],
        "time_window" => &[("field", Text), ("start", Num), ("end", Num)],
        "allowlist" => &[("field", Text), ("values", List)],
        "flag_true" | "incident_gate" => &[("field", Text)],
        "rate_limit" => &[("count_field", Text), ("max_count", Num)],
        _ => return None,
    })
}

/// Whether a caveat is well formed: an object, its id text when present, its
/// params an object when present. A standard type also needs each of its
/// params, of the right kind. A type the library does not know is well formed
/// here and refused when it is checked. A type written as a list or an object
/// is refused here.
pub fn caveat_well_formed(caveat: &Value) -> bool {
    crate::nesting::deep_guard!(false; caveat);
    let Some(cav) = caveat.as_object() else {
        return false;
    };
    if cav.get("id").is_some_and(|id| !id.is_string()) {
        return false;
    }
    let empty = Map::new();
    let params = match cav.get("params") {
        None => &empty,
        Some(Value::Object(p)) => p,
        Some(_) => return false,
    };
    let spec = match cav.get("type") {
        Some(Value::String(t)) => params_of(t),
        Some(Value::Array(_) | Value::Object(_)) => return false,
        _ => None,
    };
    let Some(spec) = spec else {
        return true;
    };
    spec.iter().all(|(name, kind)| {
        matches!(
            (params.get(*name), kind),
            (Some(Value::String(_)), Kind::Text)
                | (Some(Value::Number(_)), Kind::Number)
                | (Some(Value::Array(_)), Kind::List)
        )
    })
}

/// A whole number held exactly, as Python holds one read from JSON.
fn exact_int(n: &Number) -> Option<i128> {
    n.as_i64()
        .map(i128::from)
        .or_else(|| n.as_u64().map(i128::from))
}

/// A whole number against a float, with no rounding of either.
fn cmp_int_float(i: i128, f: f64) -> Ordering {
    // 2^127: every i128 is below it, and at or above -2^127.
    const LIMIT: f64 = 170_141_183_460_469_231_731_687_303_715_884_105_728.0;
    if f >= LIMIT {
        return Ordering::Less;
    }
    if f < -LIMIT {
        return Ordering::Greater;
    }
    // `as` drops the fraction; |f| < 2^127, so it is exact.
    let whole = f as i128;
    match i.cmp(&whole) {
        Ordering::Equal => {
            let fraction = f - whole as f64;
            if fraction > 0.0 {
                Ordering::Less
            } else if fraction < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }
        other => other,
    }
}

/// `a <= b`, exactly.
fn at_most(a: &Number, b: &Number) -> bool {
    matches!(
        compare_numbers(a, b),
        Some(Ordering::Less | Ordering::Equal)
    )
}

/// `a < b`, exactly.
fn below(a: &Number, b: &Number) -> bool {
    compare_numbers(a, b) == Some(Ordering::Less)
}

/// `total + amount <= max`, with the sum made the way Python makes it: two
/// whole numbers add exactly; otherwise both become floats (rounded to the
/// nearest, ties to even) and add as floats. A sum too large for a float is
/// above every limit, and one too far below zero is under every limit.
fn sum_at_most(total: &Number, amount: &Number, max: &Number) -> bool {
    if let (Some(t), Some(a)) = (exact_int(total), exact_int(amount)) {
        let sum = t + a;
        return match exact_int(max) {
            Some(m) => sum <= m,
            None => max
                .as_f64()
                .is_some_and(|m| cmp_int_float(sum, m) != Ordering::Greater),
        };
    }
    let (Some(t), Some(a)) = (total.as_f64(), amount.as_f64()) else {
        return false;
    };
    let sum = t + a;
    if sum.is_infinite() {
        return sum < 0.0;
    }
    match exact_int(max) {
        Some(m) => cmp_int_float(m, sum) != Ordering::Less,
        None => max.as_f64().is_some_and(|m| sum <= m),
    }
}

/// Whether a value counts as true in Python: a non-empty text, list or object,
/// a number other than zero, or `true`.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// Check one caveat against the facts of a call. `None` when it holds, else
/// the reason: `caveat_denied:<id>` (or `caveat_denied` with no id),
/// `caveat_malformed`, `caveat_unknown_type`, or `caveat_module_unavailable`
/// for a custom caveat (one with a `moduleHash`). A number the caveat needs
/// that the facts lack is a no. Nothing here reads a clock or anything else:
/// every input comes from `context`.
pub fn evaluate_caveat(caveat: &Value, context: &Value) -> Option<String> {
    crate::nesting::deep_guard!(Some(REASON_MALFORMED_CAVEAT.into()); caveat, context);
    let (true, Some(facts)) = (caveat_well_formed(caveat), context.as_object()) else {
        return Some(REASON_MALFORMED_CAVEAT.into());
    };
    let empty = Map::new();
    let params = caveat
        .get("params")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let param = |name: &str| params.get(name).unwrap_or(&Value::Null);
    let fact = |field: &Value| field.as_str().and_then(|f| facts.get(f));
    let number_at = |field: &Value| match fact(field) {
        Some(Value::Number(n)) => Some(n),
        _ => None,
    };
    let limit = |name: &str| match param(name) {
        Value::Number(n) => Some(n),
        _ => None,
    };
    let holds = match caveat.get("type").and_then(Value::as_str) {
        Some("value_ceiling") => match (number_at(param("field")), limit("max")) {
            (Some(v), Some(max)) => at_most(v, max),
            _ => false,
        },
        Some("running_total_ceiling") => match (
            number_at(param("total_field")),
            number_at(param("field")),
            limit("max"),
        ) {
            (Some(total), Some(amount), Some(max)) => sum_at_most(total, amount, max),
            _ => false,
        },
        Some("time_window") => match (number_at(param("field")), limit("start"), limit("end")) {
            (Some(h), Some(start), Some(end)) => at_most(start, h) && below(h, end),
            _ => false,
        },
        Some("allowlist") => match (fact(param("field")), param("values")) {
            (Some(v), Value::Array(allowed)) => allowed.iter().any(|a| json_equal(v, a)),
            _ => false,
        },
        Some("flag_true" | "incident_gate") => fact(param("field")) == Some(&Value::Bool(true)),
        Some("rate_limit") => match (number_at(param("count_field")), limit("max_count")) {
            (Some(n), Some(max)) => below(n, max),
            _ => false,
        },
        _ if truthy(caveat.get("moduleHash")) => {
            return Some(REASON_MODULE_UNAVAILABLE.into());
        }
        _ => return Some(REASON_UNKNOWN_TYPE.into()),
    };
    if holds {
        return None;
    }
    Some(match caveat.get("id").and_then(Value::as_str) {
        Some(id) => format!("caveat_denied:{id}"),
        None => "caveat_denied".into(),
    })
}

/// A link's caveats, or None when they are not well formed. A link with no
/// subject object, or a subject with no `caveats`, has none. A `caveats`
/// written as null is not well formed.
fn link_caveats(link: &Value) -> Option<&[Value]> {
    let Some(Value::Object(subject)) = link.get("credentialSubject") else {
        return Some(&[]);
    };
    let Some(caveats) = subject.get("caveats") else {
        return Some(&[]);
    };
    let list = caveats.as_array()?;
    list.iter()
        .all(caveat_well_formed)
        .then_some(list.as_slice())
}

/// Text that is the same for two caveats exactly when Python's
/// `json.dumps(caveat, sort_keys=True)` is: a whole number and a float are
/// never the same, and neither are 0.0 and -0.0.
fn same_caveat_key(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push('n'),
        Value::Bool(b) => out.push(if *b { 't' } else { 'f' }),
        Value::Number(n) => match exact_int(n) {
            Some(i) => out.push_str(&format!("i{i}")),
            None => out.push_str(&format!(
                "d{:016x}",
                n.as_f64().unwrap_or_default().to_bits()
            )),
        },
        Value::String(s) => out.push_str(&Value::String(s.clone()).to_string()),
        Value::Array(items) => {
            out.push('[');
            for item in items {
                same_caveat_key(item, out);
                out.push(',');
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut names: Vec<&String> = members.keys().collect();
            names.sort();
            out.push('{');
            for name in names {
                out.push_str(&Value::String(name.clone()).to_string());
                out.push(':');
                same_caveat_key(&members[name], out);
                out.push(',');
            }
            out.push('}');
        }
    }
}

/// Every caveat of a chain, the first link's first. A caveat that is an exact
/// repeat of one already listed is left out once. A caveat that only reuses
/// an earlier id, or has no id, stays, so it is still checked.
///
/// An error when a link is not an object, a link's caveats are not well
/// formed, or a caveat nests deeper than 128 levels.
pub fn chain_caveats(chain: &[Value]) -> Result<Vec<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); chain);
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for link in chain {
        if !link.is_object() {
            return Err(bad("a capability link is an object"));
        }
        let caveats =
            link_caveats(link).ok_or_else(|| bad("a capability link's caveats are malformed"))?;
        for caveat in caveats {
            if attenuation::json_nesting_exceeds(caveat, MAX_JSON_NESTING) {
                return Err(bad("a caveat nests too deeply"));
            }
            let mut key = String::new();
            same_caveat_key(caveat, &mut key);
            if seen.insert(key) {
                out.push(caveat.clone());
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------------

/// The digest a child link names for its parent: "u" and the base64url
/// (no padding) of SHA-256 over the parent's canonical JSON.
fn link_digest(link: &Value) -> String {
    format!(
        "u{}",
        URL_SAFE_NO_PAD.encode(Sha256::digest(crate::jcs::canonicalize(link)))
    )
}

/// Whether a link's `type` names a capability link.
fn is_capability_link(link: &Value) -> bool {
    match link.get("type") {
        Some(Value::String(t)) => t == CAPABILITY_TYPE,
        Some(Value::Array(types)) => types.iter().any(|t| t.as_str() == Some(CAPABILITY_TYPE)),
        _ => false,
    }
}

/// The one a link names in `credentialSubject.to`.
fn named_by(link: &Value) -> Option<&str> {
    link.get("credentialSubject")
        .filter(|s| s.is_object())
        .and_then(|s| s.get("to"))
        .and_then(Value::as_str)
}

/// A link in the shape the narrowing rules compare: the intent (action,
/// target, resource), the validity window, and the rate and policy. None when
/// its subject or attenuation is not an object. A member that is there keeps
/// its value, null too, so null is refused, not read as "no limit".
fn link_view(link: &Value) -> Option<Value> {
    let subject = link.get("credentialSubject")?.as_object()?;
    let empty = Map::new();
    let attenuation = match subject.get("attenuation") {
        None => &empty,
        Some(Value::Object(a)) => a,
        Some(_) => return None,
    };
    let mut intent = Map::new();
    for name in ["action", "target", "resource"] {
        if let Some(v) = attenuation.get(name) {
            intent.insert(name.into(), v.clone());
        }
    }
    let mut view = Map::new();
    view.insert("intent".into(), Value::Object(intent));
    for name in ["validFrom", "validUntil"] {
        view.insert(name.into(), link.get(name).cloned().unwrap_or(Value::Null));
    }
    for name in ["rate", "policy"] {
        if let Some(v) = attenuation.get(name) {
            view.insert(name.into(), v.clone());
        }
    }
    Some(Value::Object(view))
}

/// Whether a link's proof is one eddsa-jcs-2022 proof, made for
/// assertionMethod by a key of its issuer, whose `created` (when there) is a
/// protocol time and whose `expires` (when there and not null) has not
/// passed.
fn proof_acceptable(link: &Value, issuer: &str, now_ns: i128, skew_ns: i128) -> bool {
    let Some(proof) = link.get("proof").and_then(Value::as_object) else {
        return false;
    };
    let text = |name: &str| proof.get(name).and_then(Value::as_str);
    if text("type") != Some(crate::data_integrity::PROOF_TYPE)
        || text("cryptosuite") != Some(crate::data_integrity::CRYPTOSUITE_ID)
        || text("proofPurpose") != Some("assertionMethod")
        || text("verificationMethod").is_none()
        || text("proofValue").is_none()
    {
        return false;
    }
    // Only the two members the naming rule reads.
    let mut named = Map::new();
    for name in ["cryptosuite", "verificationMethod"] {
        if let Some(v) = text(name) {
            named.insert(name.into(), Value::String(v.into()));
        }
    }
    if !crate::verification_method::proof_method_names(&named, issuer) {
        return false;
    }
    if let Some(created) = proof.get("created") {
        let readable = created
            .as_str()
            .is_some_and(|c| time::parse_protocol_time_ns(c).is_ok());
        if !readable {
            return false;
        }
    }
    match proof.get("expires") {
        None | Some(Value::Null) => true,
        Some(Value::String(expires)) => match time::parse_protocol_time_ns(expires) {
            Ok(until) => {
                time::window_state_ns(now_ns, None, Some(until), skew_ns) == WindowState::Ok
            }
            Err(_) => false,
        },
        Some(_) => false,
    }
}

/// The Ed25519 key a did:key holds, read as Python reads it. None when the
/// DID is not a did:key of a strict Ed25519 key.
fn did_key_own(issuer: &str) -> Option<Vec<u8>> {
    let multikey = issuer.strip_prefix("did:key:")?;
    match crate::proof_json::multikey_decode(multikey) {
        Ok(("Ed25519", raw)) if crate::keys::strict_verifying_key(&raw).is_ok() => Some(raw),
        _ => None,
    }
}

/// The Ed25519 key to check a link with, from the host's answer for its
/// issuer. None refuses the link.
///
/// The answer is a Multikey, a JWK (an object or its text), or null when the
/// host has no key. Anything else, `false` included, is a lookup that
/// failed. For a did:key issuer the key is the one the DID holds: null means
/// "use it", and any other key must equal it.
fn link_key(answer: &Value, issuer: &str) -> Option<Vec<u8>> {
    let given = match answer {
        Value::Null => None,
        other => match crate::decision::key_entry_from_json(other) {
            crate::decision::KeyEntry::Ed25519(raw) => Some(raw),
            crate::decision::KeyEntry::Unusable => return None,
        },
    };
    if issuer.starts_with("did:key:") {
        let own = did_key_own(issuer)?;
        return match given {
            None => Some(own),
            Some(raw) if raw == own => Some(raw),
            Some(_) => None,
        };
    }
    given
}

// ---------------------------------------------------------------------------
// Checking a chain
// ---------------------------------------------------------------------------

/// What the host must look up before the core can answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ask {
    /// DIDs whose Ed25519 key the core needs.
    pub keys: Vec<String>,
    /// Ids (of links, issuers and the ones links name) whose revocation the
    /// core needs to know.
    pub revoked: Vec<String>,
}

/// The answer of [`verify_capability`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The chain is good and every caveat holds for these facts.
    Allowed,
    /// The chain or the facts are refused, with the reason.
    Refused(String),
    /// Ask the host, then call again with its answers.
    Ask(Ask),
}

/// What the host has answered so far.
#[derive(Debug, Clone, Copy)]
pub struct Answers<'a> {
    /// Each issuer's key: a Multikey, a JWK, null (no key), or anything else
    /// for a lookup that failed.
    pub keys: &'a Map<String, Value>,
    /// Whether each id is revoked: true or false. Any other answer is an
    /// error once the check needs it.
    pub revoked: &'a Map<String, Value>,
}

/// What a caller asks [`verify_capability`] to check.
#[derive(Debug, Clone)]
pub struct CapabilityCheck<'a> {
    /// The links, the first (signed by a trusted start) first.
    pub chain: &'a [Value],
    /// The facts of the call: its action, target, resource, and whatever the
    /// caveats read.
    pub context: &'a Map<String, Value>,
    /// The trusted starting points, as DIDs ([`crate::did_web::normalize_root`]).
    pub trusted_roots: &'a [String],
    /// The most caveats the verifier will check, when it sets a limit.
    pub max_caveats: Option<i128>,
    /// The verifier's clock, a protocol time.
    pub now: &'a str,
    /// Allowed clock drift, 0 to 120 seconds.
    pub clock_skew_seconds: i64,
}

/// The reason for facts the chain does not grant, or None. When the chain
/// limits an action, target or resource, the facts must say what it is.
fn context_scope_reason(effective: &Value, context: &Map<String, Value>) -> Option<String> {
    let empty = Map::new();
    let intent = effective
        .get("intent")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    for dim in ["action", "target", "resource"] {
        if intent.contains_key(dim) && !context.contains_key(dim) {
            return Some(format!("{REASON_CONTEXT_MISSING}:{dim}"));
        }
    }
    for dim in ["action", "target"] {
        let Some(granted) = intent.get(dim) else {
            continue;
        };
        let inside = match (context.get(dim), granted) {
            (Some(Value::String(v)), Value::String(g)) => v == g,
            (Some(Value::String(v)), Value::Array(gs)) => {
                gs.iter().all(Value::is_string) && gs.iter().any(|g| g.as_str() == Some(v))
            }
            _ => false,
        };
        if !inside {
            return Some(format!("{REASON_OUTSIDE_CAPABILITY}:{dim}"));
        }
    }
    if let Some(granted) = intent.get("resource") {
        let inside = match (context.get("resource"), granted) {
            (Some(Value::String(v)), Value::String(g)) => attenuation::resource_within(v, g),
            _ => false,
        };
        if !inside {
            return Some(format!("{REASON_OUTSIDE_CAPABILITY}:resource"));
        }
    }
    None
}

/// The answer while revocation answers are still open: ask for them, since a
/// revoked link comes before any reason found after it. With none open, the
/// reason.
fn refuse_or_ask(open: Vec<String>, reason: impl Into<String>) -> Result<Verdict> {
    if open.is_empty() {
        Ok(Verdict::Refused(reason.into()))
    } else {
        Ok(Verdict::Ask(Ask {
            keys: Vec::new(),
            revoked: open,
        }))
    }
}

/// Check a capability chain and every caveat it carries against the facts of
/// one call.
///
/// In order, as Python does it: the chain's size; then, from the links alone
/// and before any key is asked for, that a trusted start is named, that each
/// link is signed by the one the link before names, and that the first link
/// is signed by a trusted start. Then, link by link: its type and proof, its
/// signature, its shape and validity window, whether it is revoked, that it
/// names the digest of the link before, and that it grants nothing the links
/// before did not. Then the facts against what the chain grants, the caveat
/// count, and each caveat.
///
/// The host is asked only for what the next step needs: the key of a link's
/// issuer once every link before it has passed, and the revocation of a
/// link's ids once its signature has passed. So nothing is looked up for
/// someone the chain does not lead to.
///
/// An error for an empty chain, a clock or skew that cannot be read, and a
/// revocation answer that is not true or false once the check reaches it.
pub fn verify_capability(check: &CapabilityCheck, answers: Answers) -> Result<Verdict> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); check.chain);
    let chain = check.chain;
    if chain.is_empty() {
        return Err(bad("chain must have at least one link"));
    }
    let skew_ns = time::check_clock_skew(check.clock_skew_seconds)?;
    let now_ns = time::parse_protocol_time_ns(check.now)?;
    let refused = |reason: &str| Ok(Verdict::Refused(reason.into()));

    match attenuation::chain_budget_exceeded(&Value::Array(chain.to_vec()), None) {
        Ok(None) => {}
        Ok(Some(_)) => return refused(REASON_BUDGET_EXCEEDED),
        Err(_) => return refused(REASON_MALFORMED_LINK),
    }

    // From the link fields alone, before any key is asked for.
    if check.trusted_roots.is_empty() {
        return refused(REASON_UNTRUSTED_START);
    }
    for (i, link) in chain.iter().enumerate() {
        let Some(issuer) = link.get("issuer").and_then(Value::as_str) else {
            return refused(REASON_INVALID_LINK_PROOF);
        };
        if named_by(link).is_none() {
            return refused(REASON_MALFORMED_LINK);
        }
        if i > 0 && named_by(&chain[i - 1]) != Some(issuer) {
            return refused(REASON_NOT_DELEGATEE);
        }
    }
    let root = chain[0]["issuer"].as_str().unwrap_or_default();
    if !check.trusted_roots.iter().any(|r| r == root) {
        return refused(REASON_UNROOTED);
    }

    // Revocation ids the host has not answered yet.
    let mut open: Vec<String> = Vec::new();
    let mut effective = Value::Null;
    for (i, link) in chain.iter().enumerate() {
        let issuer = link["issuer"].as_str().unwrap_or_default();
        if !is_capability_link(link) || !proof_acceptable(link, issuer, now_ns, skew_ns) {
            return refuse_or_ask(open, REASON_INVALID_LINK_PROOF);
        }
        let Some(answer) = answers.keys.get(issuer) else {
            return Ok(Verdict::Ask(Ask {
                keys: vec![issuer.to_string()],
                revoked: open,
            }));
        };
        let Some(key) = link_key(answer, issuer) else {
            return refuse_or_ask(open, REASON_INVALID_LINK_PROOF);
        };
        if !matches!(crate::proof_json::verify_eddsa(link, &key), Ok(true)) {
            return refuse_or_ask(open, REASON_INVALID_LINK_PROOF);
        }

        let (Some(view), Some(_)) = (link_view(link), link_caveats(link)) else {
            return refuse_or_ask(open, REASON_MALFORMED_LINK);
        };
        let (Some(from), Some(until)) = (
            link.get("validFrom").and_then(Value::as_str),
            link.get("validUntil").and_then(Value::as_str),
        ) else {
            return refuse_or_ask(open, REASON_MALFORMED_LINK);
        };
        let state = match (
            time::parse_protocol_time_ns(from),
            time::parse_protocol_time_ns(until),
        ) {
            (Ok(f), Ok(u)) => time::window_state_ns(now_ns, Some(f), Some(u), skew_ns),
            _ => return refuse_or_ask(open, REASON_MALFORMED_LINK),
        };
        match state {
            WindowState::Ok => {}
            WindowState::Inverted => return refuse_or_ask(open, REASON_MALFORMED_LINK),
            WindowState::Expired => return refuse_or_ask(open, REASON_EXPIRED),
            WindowState::NotYetValid => return refuse_or_ask(open, REASON_NOT_YET_VALID),
        }

        // Revoked: the link's id, its issuer, and the one it names, in that
        // order. The first one not answered waits, with any unanswered after
        // it.
        let subject = &link["credentialSubject"];
        let ids = [link.get("id"), link.get("issuer"), subject.get("to")];
        let mut waiting = false;
        for id in ids.into_iter().flatten().filter_map(Value::as_str) {
            match answers.revoked.get(id) {
                None => {
                    waiting = true;
                    if !open.iter().any(|o| o == id) {
                        open.push(id.to_string());
                    }
                }
                Some(_) if waiting => {}
                Some(Value::Bool(false)) => {}
                Some(Value::Bool(true)) => return refuse_or_ask(open, REASON_REVOKED),
                Some(_) if !open.is_empty() => return refuse_or_ask(open, REASON_REVOKED),
                Some(_) => {
                    return Err(bad(
                        "the answer for whether an id is revoked must be true or false",
                    ))
                }
            }
        }

        if i == 0 {
            if let Some(dim) = attenuation::malformed_dimension(&view) {
                return refuse_or_ask(open, format!("scope_exceeds_parent:{}", dim.as_str()));
            }
            effective = view;
            continue;
        }
        let parent = &chain[i - 1];
        let named_digest = subject
            .get("parent")
            .filter(|p| p.is_object())
            .and_then(|p| p.get("digest"))
            .and_then(Value::as_str);
        if named_digest != Some(link_digest(parent).as_str()) {
            return refuse_or_ask(open, REASON_BROKEN_CHAIN);
        }
        if named_by(parent) != Some(issuer) {
            return refuse_or_ask(open, REASON_NOT_DELEGATEE);
        }
        if let Err(dim) = attenuation::non_expansion(&effective, &view) {
            return refuse_or_ask(open, format!("scope_exceeds_parent:{}", dim.as_str()));
        }
        effective = attenuation::inherit(&effective, &view);
    }
    if !open.is_empty() {
        return refuse_or_ask(open, "");
    }

    if let Some(reason) = context_scope_reason(&effective, check.context) {
        return refused(&reason);
    }
    let caveats = chain_caveats(chain)?;
    if check
        .max_caveats
        .is_some_and(|max| (caveats.len() as i128) > max)
    {
        return refused(REASON_BUDGET_EXCEEDED);
    }
    let facts = Value::Object(check.context.clone());
    for caveat in &caveats {
        if let Some(reason) = evaluate_caveat(caveat, &facts) {
            return refused(&reason);
        }
    }
    Ok(Verdict::Allowed)
}

// ---------------------------------------------------------------------------
// Making a link
// ---------------------------------------------------------------------------

/// Who signs a new link.
#[derive(Clone)]
pub struct LinkSigner<'a> {
    /// The issuer's DID.
    pub did: &'a str,
    /// The key the proof names. For a did:key, `did:key:<mb>#<mb>`; for any
    /// other DID, `<did>#key-1` ([`crate::verification_method::ed25519_method`]).
    pub verification_method: String,
    /// The 32-byte Ed25519 seed. None gives the link with no proof, for a key
    /// kept elsewhere to sign with the proof rules.
    pub seed: Option<&'a [u8]>,
}

/// What a new link says.
#[derive(Debug, Clone)]
pub struct NewLink {
    /// Who may use it, and sign the next link.
    pub to: String,
    /// What it grants: action, target, resource, rate, policy.
    pub attenuation: Map<String, Value>,
    /// Its caveats. Each must be well formed ([`caveat_well_formed`]).
    pub caveats: Vec<Value>,
    /// The link before it, when this one is handed on.
    pub parent: Option<Value>,
    /// Its id. None or empty makes a fresh `urn:uuid:` id.
    pub credential_id: Option<String>,
    /// How long it lasts, in seconds (above zero).
    pub valid_seconds: i64,
    /// When it starts, a protocol time. None starts it now.
    pub valid_from: Option<String>,
    /// The host's clock, a protocol time. The proof is dated with it.
    pub now: String,
}

const NS: i128 = 1_000_000_000;
/// The last whole second a validity window may reach: 9999-12-31T23:59:59Z.
const LAST_SECOND: i128 = 253_402_300_799;

/// A protocol time cut to the microsecond, as Python holds one.
fn micros_ns(text: &str) -> Option<i128> {
    let ns = time::parse_protocol_time_ns(text).ok()?;
    Some(ns.div_euclid(1_000) * 1_000)
}

/// An instant as `YYYY-MM-DDTHH:MM:SSZ`, the fraction dropped.
fn whole_second_text(ns: i128) -> String {
    time::epoch_seconds_to_iso(ns.div_euclid(NS) as i64)
}

/// Make a capability link, signed when the signer has a seed. A child link
/// names its parent's id and digest, and its window is cut to fit inside the
/// parent's.
///
/// An error when the window is not above zero seconds, ends after the year
/// 9999, or is empty once cut to the parent's; when a caveat is not well
/// formed; or when the parent has no validity window.
pub fn build_capability(signer: &LinkSigner, link: &NewLink) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); link.caveats, link.parent);
    if link.valid_seconds <= 0 {
        return Err(bad("validSeconds must be a whole number above zero"));
    }
    let now_ns = time::parse_protocol_time_ns(&link.now)?;
    let start_ns = match &link.valid_from {
        Some(from) => time::parse_protocol_time_ns(from)?,
        None => now_ns,
    };
    // Whole seconds, as Python cuts its clock.
    let mut start = start_ns.div_euclid(NS) * NS;
    let end_second = start / NS + i128::from(link.valid_seconds);
    if end_second > LAST_SECOND {
        return Err(bad("the capability would end after the year 9999"));
    }
    let mut until = end_second * NS;
    if !link.caveats.iter().all(caveat_well_formed) {
        return Err(bad("every caveat needs a type and well-formed params"));
    }

    let mut subject = Map::new();
    subject.insert("to".into(), Value::String(link.to.clone()));
    subject.insert(
        "attenuation".into(),
        Value::Object(link.attenuation.clone()),
    );
    if !link.caveats.is_empty() {
        subject.insert("caveats".into(), Value::Array(link.caveats.clone()));
    }
    if let Some(parent) = &link.parent {
        let Some(fields) = parent.as_object() else {
            return Err(bad("the parent capability is not an object"));
        };
        let bound = |name: &str| fields.get(name).and_then(Value::as_str).and_then(micros_ns);
        let (Some(parent_from), Some(parent_until)) = (bound("validFrom"), bound("validUntil"))
        else {
            return Err(bad("the parent capability has no validity window"));
        };
        subject.insert(
            "parent".into(),
            json!({
                "id": fields.get("id").cloned().unwrap_or(Value::Null),
                "digest": link_digest(parent),
            }),
        );
        start = start.max(parent_from);
        until = until.min(parent_until);
        if until <= start {
            return Err(bad("the parent capability has expired"));
        }
    }

    let id = match &link.credential_id {
        Some(id) if !id.is_empty() => id.clone(),
        _ => crate::issuance::new_credential_id()?,
    };
    let mut credential = Map::new();
    credential.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    credential.insert(
        "type".into(),
        json!(["VerifiableCredential", CAPABILITY_TYPE]),
    );
    credential.insert("id".into(), Value::String(id));
    credential.insert("issuer".into(), Value::String(signer.did.to_string()));
    credential.insert("validFrom".into(), Value::String(whole_second_text(start)));
    credential.insert("validUntil".into(), Value::String(whole_second_text(until)));
    credential.insert("credentialSubject".into(), Value::Object(subject));
    let mut credential = Value::Object(credential);

    if let Some(seed) = signer.seed {
        let options = crate::data_integrity::BuildProofOptions::new(
            signer.verification_method.clone(),
            whole_second_text(now_ns),
        );
        let proof = crate::data_integrity::build_proof(&credential, seed, &options)?;
        if let Value::Object(fields) = &mut credential {
            fields.insert("proof".into(), proof);
        }
    }
    Ok(credential)
}

// ---------------------------------------------------------------------------
// The JSON entries (through `vouch_reasoning_rules`)
// ---------------------------------------------------------------------------

/// Reads JSON text strictly, the way Python reads it.
///
/// Python reads the number `-0` as the whole number 0, while the parser
/// here would read it as the float -0.0. The two print and dedupe apart,
/// so a `-0` written with no fraction and no exponent is read as `0`.
fn read_text(text: &str) -> Result<Value> {
    let bytes = text.as_bytes();
    let mut fixed: Option<Vec<u8>> = None;
    let (mut in_string, mut escaped) = (false, false);
    for (at, &byte) in bytes.iter().enumerate() {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        if byte == b'"' {
            in_string = true;
        } else if byte == b'-'
            && bytes.get(at + 1) == Some(&b'0')
            && !matches!(bytes.get(at + 2), Some(b'.' | b'e' | b'E' | b'0'..=b'9'))
        {
            // A space is allowed before any value, so the length stays.
            fixed.get_or_insert_with(|| bytes.to_vec())[at] = b' ';
        }
    }
    match fixed {
        Some(fixed) => {
            let fixed = String::from_utf8(fixed).map_err(|_| bad("not UTF-8 text"))?;
            crate::authority_state::parse_json_no_duplicates(&fixed)
        }
        None => crate::authority_state::parse_json_no_duplicates(text),
    }
}

/// A member that holds JSON text, read strictly.
fn text_member(request: &Map<String, Value>, name: &str) -> Result<Value> {
    match request.get(name) {
        Some(Value::String(text)) => read_text(text).map_err(|e| bad(format!("{name}: {e}"))),
        _ => Err(bad(format!("{name} must be JSON text"))),
    }
}

/// A list of JSON texts, each read strictly. A text that cannot be read is
/// an `Err` in its place.
fn text_list(request: &Map<String, Value>, name: &str) -> Result<Vec<Result<Value>>> {
    let not_texts = || bad(format!("{name} must be a list of JSON texts"));
    let Some(Value::Array(items)) = request.get(name) else {
        return Err(not_texts());
    };
    items
        .iter()
        .map(|item| match item {
            Value::String(text) => Ok(read_text(text)),
            _ => Err(not_texts()),
        })
        .collect()
}

fn text_field<'a>(request: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    request
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| bad(format!("{name} must be a string")))
}

fn optional_text(request: &Map<String, Value>, name: &str) -> Result<Option<String>> {
    match request.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(bad(format!("{name} must be a string"))),
    }
}

/// A member that must be a protocol time.
fn protocol_time(request: &Map<String, Value>, name: &str) -> Result<String> {
    let text = text_field(request, name)?;
    time::parse_protocol_time_ns(text)?;
    Ok(text.to_string())
}

/// The trusted starting points: `rootIssuer`, and `trustedRoot` (one DID or
/// domain, or a list). `trustedRoots` is the same as `trustedRoot`; giving
/// both is refused. Each is made a DID ([`crate::did_web::normalize_root`]).
fn trusted_starts(request: &Map<String, Value>) -> Result<Vec<String>> {
    if request.contains_key("trustedRoot") && request.contains_key("trustedRoots") {
        return Err(bad("give trustedRoot or trustedRoots, not both"));
    }
    let mut names: Vec<&str> = Vec::new();
    match request.get("rootIssuer") {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) => names.push(s),
        Some(_) => return Err(bad("rootIssuer must be a DID")),
    }
    let not_roots = || bad("trustedRoot must be a DID or domain name, or a list of them");
    match request
        .get("trustedRoot")
        .or_else(|| request.get("trustedRoots"))
    {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) => names.push(s),
        Some(Value::Array(items)) => {
            for item in items {
                names.push(item.as_str().ok_or_else(not_roots)?);
            }
        }
        Some(_) => return Err(not_roots()),
    }
    names
        .into_iter()
        .map(crate::did_web::normalize_root)
        .collect()
}

fn verdict_json(verdict: Verdict) -> Value {
    match verdict {
        Verdict::Allowed => json!({"allowed": true, "reason": null}),
        Verdict::Refused(reason) => json!({"allowed": false, "reason": reason}),
        Verdict::Ask(ask) => json!({"ask": {"keys": ask.keys, "revoked": ask.revoked}}),
    }
}

/// `{"signer": {"did", "verificationMethod"?, "seed"?}, "to", "attenuation":
/// text, "caveats"?: [text], "parent"?: text, "credentialId"?,
/// "validSeconds"?, "validFrom"?, "now"}` to `{"credential": text, "signed"}`.
///
/// `seed` is the base64 Ed25519 seed; with none the link has no proof and
/// `signed` is false. `verificationMethod` defaults to the one the DID's
/// Ed25519 key goes by. `validSeconds` defaults to 3600. `now` is the host's
/// clock: the link starts then unless `validFrom` says otherwise, and the
/// proof is dated with it.
pub(crate) fn build_capability_json(request: &Value) -> Result<Value> {
    let r = object(
        request,
        &[
            "fn",
            "signer",
            "to",
            "attenuation",
            "caveats",
            "parent",
            "credentialId",
            "validSeconds",
            "validFrom",
            "now",
        ],
    )?;
    let signer = match r.get("signer") {
        Some(s @ Value::Object(_)) => object(s, &["did", "verificationMethod", "seed"])?,
        _ => return Err(bad("signer must be an object with a did")),
    };
    let did = text_field(signer, "did")?;
    let verification_method = optional_text(signer, "verificationMethod")?
        .unwrap_or_else(|| crate::verification_method::ed25519_method(did));
    let seed = match signer.get("seed") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let mut out = Zeroizing::new(Vec::with_capacity(48));
            STANDARD
                .decode_vec(text.as_bytes(), &mut out)
                .map_err(|_| bad("seed must be base64"))?;
            Some(out)
        }
        Some(_) => return Err(bad("seed must be base64 text")),
    };
    let attenuation = match text_member(r, "attenuation")? {
        Value::Object(a) => a,
        _ => return Err(bad("attenuation must be an object")),
    };
    let caveats = match r.get("caveats") {
        None | Some(Value::Null) => Vec::new(),
        Some(_) => text_list(r, "caveats")?
            .into_iter()
            .collect::<Result<Vec<_>>>()
            .map_err(|e| bad(format!("caveats: {e}")))?,
    };
    let parent = match r.get("parent") {
        None | Some(Value::Null) => None,
        Some(_) => Some(text_member(r, "parent")?),
    };
    let valid_seconds = match r.get("validSeconds") {
        None | Some(Value::Null) => DEFAULT_VALID_SECONDS,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| bad("validSeconds must be a whole number above zero"))?,
    };
    let valid_from = match r.get("validFrom") {
        None | Some(Value::Null) => None,
        Some(_) => Some(protocol_time(r, "validFrom")?),
    };
    let link = NewLink {
        to: text_field(r, "to")?.to_string(),
        attenuation,
        caveats,
        parent,
        credential_id: optional_text(r, "credentialId")?,
        valid_seconds,
        valid_from,
        now: protocol_time(r, "now")?,
    };
    let signer = LinkSigner {
        did,
        verification_method,
        seed: seed.as_deref().map(|s| &s[..]),
    };
    let credential = build_capability(&signer, &link)?;
    Ok(json!({
        "credential": credential.to_string(),
        "signed": credential.get("proof").is_some(),
    }))
}

/// `{"chain": [text], "context": text, "now", "clockSkewSeconds"?,
/// "rootIssuer"?, "trustedRoot"? (or "trustedRoots"), "maxCaveats"?,
/// "answers"?: {"keys"?: {did: key}, "revoked"?: {id: bool}}}` to
/// `{"allowed", "reason"}`, or to `{"ask": {"keys": [did], "revoked": [id]}}`
/// when the host must look something up first. The host adds what it found to
/// `answers` and calls again with the same request.
///
/// A key answer is a Multikey, a JWK, or null when the host has none (a
/// did:key then uses the key it holds). `false` says the lookup failed, and
/// refuses that link. A revocation answer is true or false.
pub(crate) fn verify_capability_json(request: &Value) -> Result<Value> {
    let r = object(
        request,
        &[
            "fn",
            "chain",
            "context",
            "now",
            "clockSkewSeconds",
            "rootIssuer",
            "trustedRoot",
            "trustedRoots",
            "maxCaveats",
            "answers",
        ],
    )?;
    let links = text_list(r, "chain")?;
    if links.is_empty() {
        return Err(bad("chain must have at least one link"));
    }
    let context = match text_member(r, "context")? {
        Value::Object(c) => c,
        _ => return Err(bad("context must be an object")),
    };
    let now = protocol_time(r, "now")?;
    let clock_skew_seconds = match r.get("clockSkewSeconds") {
        None | Some(Value::Null) => 30,
        Some(v) => time::clock_skew_from_json(v)?,
    };
    let trusted_roots = trusted_starts(r)?;
    let max_caveats = match r.get("maxCaveats") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => {
            Some(exact_int(n).ok_or_else(|| bad("maxCaveats must be a whole number"))?)
        }
        Some(_) => return Err(bad("maxCaveats must be a whole number")),
    };
    let empty = Map::new();
    let (keys, revoked) = match r.get("answers") {
        None | Some(Value::Null) => (&empty, &empty),
        Some(a @ Value::Object(_)) => {
            let a = object(a, &["keys", "revoked"])?;
            let member = |name: &str| match a.get(name) {
                None | Some(Value::Null) => Ok(&empty),
                Some(Value::Object(m)) => Ok(m),
                Some(_) => Err(bad(format!("answers.{name} must be an object"))),
            };
            (member("keys")?, member("revoked")?)
        }
        Some(_) => return Err(bad("answers must be an object")),
    };
    // A link whose text cannot be read is a malformed link, as Python
    // answers a link with no JSON form.
    let Ok(chain) = links.into_iter().collect::<Result<Vec<Value>>>() else {
        return Ok(verdict_json(Verdict::Refused(REASON_MALFORMED_LINK.into())));
    };
    let check = CapabilityCheck {
        chain: &chain,
        context: &context,
        trusted_roots: &trusted_roots,
        max_caveats,
        now: &now,
        clock_skew_seconds,
    };
    verify_capability(&check, Answers { keys, revoked }).map(verdict_json)
}

/// `{"caveat": text, "context": text}` to `{"allowed", "reason"}`.
pub(crate) fn evaluate_caveat_json(request: &Value) -> Result<Value> {
    let r = object(request, &["fn", "caveat", "context"])?;
    let caveat = text_member(r, "caveat")?;
    let context = text_member(r, "context")?;
    Ok(match evaluate_caveat(&caveat, &context) {
        None => json!({"allowed": true, "reason": null}),
        Some(reason) => json!({"allowed": false, "reason": reason}),
    })
}

/// `{"chain": [text]}` to `{"caveats": [text]}`: every caveat of the chain,
/// the first link's first.
pub(crate) fn chain_caveats_json(request: &Value) -> Result<Value> {
    let r = object(request, &["fn", "chain"])?;
    let chain = text_list(r, "chain")?
        .into_iter()
        .collect::<Result<Vec<Value>>>()?;
    let caveats = chain_caveats(&chain)?;
    Ok(json!({
        "caveats": caveats.iter().map(Value::to_string).collect::<Vec<_>>()
    }))
}
