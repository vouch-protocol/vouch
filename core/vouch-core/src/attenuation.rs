//! v1.7 capability attenuation: the non-expansion rule over the six delegation
//! dimensions, verifier cost budgets, and chain-cascade revocation
//! (Specification 9.3 to 9.6).
//!
//! Security posture: default-deny. Every check answers "is the child broader
//! than its parent on this dimension?" and any malformed input, unknown shape,
//! or ambiguous comparison rejects rather than admits. A delegation chain grants
//! authority, so a false "valid" is an authority-escalation bug; a false
//! "invalid" is only an availability issue. We bias hard toward rejection.
//!
//! The rules, in plain terms (the same in every language; the shared vectors
//! in `test-vectors/delegation-attenuation/` are the contract):
//!
//! * A dimension a link leaves out is inherited unchanged from its parent; it
//!   can never be widened by omission. A dimension a link writes down must be
//!   well formed: `null` or the wrong type is refused on every link, so nobody
//!   can erase a bound by writing `null`.
//! * A parent bound that is malformed refuses the step: the child cannot be
//!   shown to be inside it.
//! * A resource is refused when it holds a backslash, `%2F` or `%5C` (any
//!   case), an ASCII control character, or a `.` or `..` path segment (also
//!   spelled with `%2e`), because a server that normalises the URL would land
//!   outside the parent's resource.
//! * A child rate never allows a burst its parent forbids, in exact integers:
//!   `child.limit <= parent.limit` and `child.limit * ceil(parent.window /
//!   child.window) <= parent.limit` ([`rate_within`]).
//! * Every number in a budget or a rate is an integer of the right range.
//! * Under an effective `policy.maxSpend`, an action (a view whose subject
//!   names nobody, [`is_action_view`]) states `intent.amount`, a number from
//!   zero up to the cap. A grant states none and hands the cap on.
//! * A numeric policy key is a ceiling only when its name is `max` followed by
//!   an uppercase letter, a digit, `_` or nothing, and a floor only by the same
//!   rule with `min` ([`limit_direction`]). Any other numeric key, such as
//!   `minutesPerDay`, is restated unchanged.
//! * Under an effective `policy.currency`, an amount is in that currency:
//!   `intent.currency` is the same text, and a missing one is refused
//!   ([`currency_mismatch`]).
//! * Times follow the one strict grammar in [`crate::time`], compared to the
//!   nanosecond.
//! * There is no fixed depth limit; a caller may set `maxDepth`. An encoded
//!   chain larger than 1 MiB is refused before anything else is checked.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeSet;

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::time::{parse_protocol_time_ns, MAX_CLOCK_SKEW_SECONDS};

/// The largest integer every language represents exactly (2^53 - 1).
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// The deepest JSON nesting a delegation chain or policy may use.
pub const MAX_JSON_NESTING: usize = 128;

/// The largest encoded chain (JCS, UTF-8) a verifier will look at.
pub const MAX_CHAIN_BYTES: usize = 1024 * 1024;

const NS_PER_SECOND: i128 = 1_000_000_000;
/// The most digits one duration field may carry.
const MAX_DURATION_DIGITS: usize = 16;

/// The six capability dimensions a delegation link may carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dimension {
    Action,
    Target,
    Resource,
    Time,
    Rate,
    Policy,
}

impl Dimension {
    pub fn as_str(self) -> &'static str {
        match self {
            Dimension::Action => "action",
            Dimension::Target => "target",
            Dimension::Resource => "resource",
            Dimension::Time => "time",
            Dimension::Rate => "rate",
            Dimension::Policy => "policy",
        }
    }
}

/// A structured reason a delegation chain is rejected. `code()` yields the
/// on-the-wire reason string used across the SDKs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DelegationReject {
    /// A child link is broader than its parent on the named dimension.
    ScopeExceedsParent { dimension: Dimension },
    /// The verifier's local cost budget was exceeded; `limit` names which one.
    VerifierBudgetExceeded { limit: String },
    /// A link (0-indexed from the root) is revoked; the whole chain and every
    /// authority below it is rejected.
    DelegationRevoked { link_index: usize },
    /// A link's `subject` does not match the next link's `issuer`.
    SubjectIssuerMismatch { link_index: usize },
    /// A link's subject is a principal the chain already named (the root
    /// issuer or an earlier link's subject): the chain delegates back to it.
    DelegationCycle { link_index: usize },
    /// The root link's issuer is not in the verifier's trusted set.
    UntrustedPrincipal,
    /// The current instant is outside the chain's effective validity window.
    OutsideValidityWindow,
    /// The chain or a link is structurally malformed.
    Malformed { detail: String },
    /// A link states an amount under a policy that names a currency, and the
    /// link's `intent.currency` is missing or different. On the wire it is a
    /// `scope_exceeds_parent` on `policy`, with reason `currency_mismatch`.
    CurrencyMismatch { currency: String },
}

impl DelegationReject {
    pub fn code(&self) -> &'static str {
        match self {
            DelegationReject::ScopeExceedsParent { .. }
            | DelegationReject::CurrencyMismatch { .. } => "scope_exceeds_parent",
            DelegationReject::VerifierBudgetExceeded { .. } => "verifier_budget_exceeded",
            DelegationReject::DelegationRevoked { .. } => "delegation_revoked",
            DelegationReject::SubjectIssuerMismatch { .. } => "subject_issuer_mismatch",
            DelegationReject::DelegationCycle { .. } => "delegation_cycle",
            DelegationReject::UntrustedPrincipal => "untrusted_principal",
            DelegationReject::OutsideValidityWindow => "outside_validity_window",
            DelegationReject::Malformed { .. } => "malformed_delegation",
        }
    }
}

/// Verifier-local cost budget (Specification 9.4). `None` means unlimited.
/// These are the verifier's configurable choice, not a protocol requirement;
/// there is no default depth limit.
#[derive(Debug, Clone, Default)]
pub struct VerifierBudget {
    pub max_depth: Option<usize>,
    pub max_cumulative_ttl_seconds: Option<i64>,
}

type DResult = core::result::Result<(), DelegationReject>;

// --------------------------------------------------------------------------
// Small value checks
// --------------------------------------------------------------------------

/// The integer value of `v` when it is a JSON number with an integral value in
/// `[low, high]` (so 2 and 2.0 are both 2), else None. Booleans, strings, null
/// and fractions are refused.
pub fn as_int(v: &Value, low: i64, high: i64) -> Option<i64> {
    let Value::Number(n) = v else {
        return None;
    };
    let value: i64 = if let Some(i) = n.as_i64() {
        i
    } else if n.as_u64().is_some() {
        return None; // above i64::MAX, so above every range used here
    } else {
        let f = n.as_f64()?;
        if !f.is_finite() || crate::float::fract(f) != 0.0 || f.abs() > MAX_SAFE_INTEGER as f64 {
            return None;
        }
        f as i64
    };
    (low..=high).contains(&value).then_some(value)
}

/// True when `value` nests arrays or objects deeper than `limit` levels. Walks
/// with an explicit stack, so hostile input cannot exhaust the call stack. A
/// scalar has depth 0 and `[]` has depth 1.
pub fn json_nesting_exceeds(value: &Value, limit: usize) -> bool {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((item, depth)) = stack.pop() {
        let children: Box<dyn Iterator<Item = &Value>> = match item {
            Value::Array(a) => Box::new(a.iter()),
            Value::Object(o) => Box::new(o.values()),
            _ => continue,
        };
        let depth = depth + 1;
        if depth > limit {
            return true;
        }
        for child in children {
            if child.is_array() || child.is_object() {
                stack.push((child, depth));
            }
        }
    }
    false
}

/// The UTF-8 length of `value` in its JCS (RFC 8785) form, the size every
/// language measures a chain by.
pub fn encoded_size(value: &Value) -> usize {
    crate::jcs::canonicalize(value).len()
}

/// The cost limit a chain breaks, or None: `"depth"` when the caller set
/// `max_depth` and the chain has more links, `"size"` when its JCS form is
/// larger than [`MAX_CHAIN_BYTES`]. There is no default depth limit. An `Err`
/// means the chain nests deeper than [`MAX_JSON_NESTING`] (malformed).
pub fn chain_budget_exceeded(
    chain: &Value,
    max_depth: Option<usize>,
) -> core::result::Result<Option<&'static str>, String> {
    crate::nesting::deep_guard!(Err(crate::nesting::TOO_DEEP.into()); chain);
    if let (Some(max), Some(links)) = (max_depth, chain.as_array()) {
        if links.len() > max {
            return Ok(Some("depth"));
        }
    }
    if json_nesting_exceeds(chain, MAX_JSON_NESTING) {
        return Err("delegation chain nests too deeply".into());
    }
    if encoded_size(chain) > MAX_CHAIN_BYTES {
        return Ok(Some("size"));
    }
    Ok(None)
}

fn is_number(v: &Value) -> bool {
    matches!(v, Value::Number(_))
}

/// A JSON number's exact integer value, when it is held as an integer.
fn exact_integer(n: &serde_json::Number) -> Option<i128> {
    n.as_i64()
        .map(i128::from)
        .or_else(|| n.as_u64().map(i128::from))
}

/// An integer against a finite float, exactly (no rounding of either).
fn cmp_int_float(i: i128, f: f64) -> core::cmp::Ordering {
    use core::cmp::Ordering;
    // 2^127: every i128 is below it, and at or above -2^127.
    const LIMIT: f64 = 170_141_183_460_469_231_731_687_303_715_884_105_728.0;
    if f >= LIMIT {
        return Ordering::Less;
    }
    if f < -LIMIT {
        return Ordering::Greater;
    }
    // `as` truncates toward zero; |f| < 2^127, so the cast is exact.
    let t = f as i128;
    match i.cmp(&t) {
        Ordering::Equal => {
            // t as f64 is exact: below 2^53 every integer is, and at or above
            // it f is itself a whole number equal to t.
            let frac = f - t as f64;
            if frac > 0.0 {
                Ordering::Less
            } else if frac < 0.0 {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        }
        other => other,
    }
}

/// Two JSON numbers compared by their exact values: integers as integers
/// (so 2^53 + 1 is above 2^53), an integer against a float without
/// rounding, two floats as floats. None only for a value that is not a
/// finite number, which JSON cannot carry.
pub fn compare_numbers(
    x: &serde_json::Number,
    y: &serde_json::Number,
) -> Option<core::cmp::Ordering> {
    match (exact_integer(x), exact_integer(y)) {
        (Some(i), Some(j)) => Some(i.cmp(&j)),
        (Some(i), None) => {
            let f = y.as_f64().filter(|f| f.is_finite())?;
            Some(cmp_int_float(i, f))
        }
        (None, Some(j)) => {
            let f = x.as_f64().filter(|f| f.is_finite())?;
            Some(cmp_int_float(j, f).reverse())
        }
        (None, None) => x.as_f64()?.partial_cmp(&y.as_f64()?),
    }
}

/// Equality in the JSON data model: numbers by exact value (9 == 9.0), a
/// boolean is never a number, and containers compare element by element.
pub fn json_equal(a: &Value, b: &Value) -> bool {
    crate::nesting::deep_guard!(false; a, b);
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => {
            compare_numbers(x, y) == Some(core::cmp::Ordering::Equal)
        }
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(i, j)| json_equal(i, j))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| y.get(k).map(|w| json_equal(v, w)).unwrap_or(false))
        }
        _ => a == b,
    }
}

// --------------------------------------------------------------------------
// Dimension helpers
// --------------------------------------------------------------------------

fn intent(link: &Value) -> Option<&Map<String, Value>> {
    link.get("intent").and_then(|i| i.as_object())
}

/// An action/target field as a set of strings: a string or an array of
/// strings. Anything else (null included) is an error.
fn string_set(v: &Value) -> Result<BTreeSet<String>> {
    match v {
        Value::String(s) => Ok(BTreeSet::from([s.clone()])),
        Value::Array(arr) => {
            let mut set = BTreeSet::new();
            for item in arr {
                match item.as_str() {
                    Some(s) => {
                        set.insert(s.to_string());
                    }
                    None => {
                        return Err(CoreError::Json(
                            "action/target array must be strings".into(),
                        ))
                    }
                }
            }
            Ok(set)
        }
        _ => Err(CoreError::Json(
            "action/target must be a string or array of strings".into(),
        )),
    }
}

/// True when a resource could escape its parent once a server normalises it: a
/// backslash, `%2F` or `%5C` in any case, an ASCII control character, or a `.`
/// / `..` segment (with `%2e` read as `.`) in the part before the first `?` or
/// `#`.
pub fn resource_is_unsafe(resource: &str) -> bool {
    let lowered = resource.to_ascii_lowercase();
    if resource.contains('\\') || lowered.contains("%2f") || lowered.contains("%5c") {
        return true;
    }
    if resource.bytes().any(|c| c < 0x20 || c == 0x7f) {
        return true;
    }
    let path = lowered.split(['?', '#']).next().unwrap_or("");
    path.split('/').any(|segment| {
        let s = segment.replace("%2e", ".");
        s == "." || s == ".."
    })
}

/// True when `child` equals `parent` or extends it at a `/` boundary (trailing
/// slashes ignored), and `child` is not an unsafe resource
/// ([`resource_is_unsafe`]). "https://x/a2" is NOT under "https://x/a".
pub fn resource_within(child: &str, parent: &str) -> bool {
    if resource_is_unsafe(child) {
        return false;
    }
    let c = child.trim_end_matches('/');
    let p = parent.trim_end_matches('/');
    if c == p {
        return true;
    }
    c.len() > p.len() && c.starts_with(p) && c.as_bytes()[p.len()] == b'/'
}

/// Seconds in an ISO-8601 duration `P[nM][nD][T[nH][nM][nS]]`: ASCII digits
/// only, each field at most 16 digits, the total at most 2^53 - 1, and at least
/// one field. A month in the date part counts as 30 days. "P", "PT" and a
/// trailing "T" are refused.
pub fn parse_duration_seconds(s: &str) -> Result<i64> {
    let bad = || {
        CoreError::Json(format!(
            "invalid duration: {:?}",
            s.chars().take(64).collect::<String>()
        ))
    };
    let b = s.as_bytes();
    if b.first() != Some(&b'P') || s == "P" || s == "PT" || s.ends_with('T') {
        return Err(bad());
    }
    // Units allowed in order: the date part, then the time part after 'T'.
    const DATE: [(u8, i64); 2] = [(b'M', 2_592_000), (b'D', 86_400)];
    const TIME: [(u8, i64); 3] = [(b'H', 3_600), (b'M', 60), (b'S', 1)];
    let mut units: &[(u8, i64)] = &DATE;
    let mut in_time = false;
    let mut total: i64 = 0;
    let mut saw_field = false;
    let mut i = 1usize;
    while i < b.len() {
        if b[i] == b'T' {
            if in_time {
                return Err(bad());
            }
            in_time = true;
            units = &TIME;
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let digits = &s[start..i];
        if digits.is_empty() || i >= b.len() {
            return Err(bad());
        }
        if digits.len() > MAX_DURATION_DIGITS {
            return Err(CoreError::Json("duration field is too large".into()));
        }
        let unit = b[i];
        let Some(pos) = units.iter().position(|(u, _)| *u == unit) else {
            return Err(bad());
        };
        let n: i64 = digits.parse().map_err(|_| bad())?;
        total = n
            .checked_mul(units[pos].1)
            .and_then(|v| total.checked_add(v))
            .ok_or_else(|| CoreError::Json("duration is too large".into()))?;
        units = &units[pos + 1..];
        saw_field = true;
        i += 1;
    }
    if !saw_field {
        return Err(bad());
    }
    if total > MAX_SAFE_INTEGER {
        return Err(CoreError::Json("duration is too large".into()));
    }
    Ok(total)
}

/// `(limit, window_seconds)` of a rate object: an integer limit from 0 to
/// 2^53 - 1 and a positive duration window.
pub(crate) fn parse_rate(rate: &Value) -> Result<(i64, i64)> {
    let obj = rate
        .as_object()
        .ok_or_else(|| CoreError::Json("rate must be an object".into()))?;
    let limit = obj
        .get("limit")
        .and_then(|v| as_int(v, 0, MAX_SAFE_INTEGER))
        .ok_or_else(|| {
            CoreError::Json("rate.limit must be an integer from 0 to 2^53 - 1".into())
        })?;
    let window = obj
        .get("window")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::Json("rate.window must be an ISO-8601 duration".into()))?;
    let secs = parse_duration_seconds(window)?;
    if secs <= 0 {
        return Err(CoreError::Json("rate.window must be positive".into()));
    }
    Ok((limit, secs))
}

/// True when a child rate can never allow more events than its parent.
///
/// The parent allows `parent_limit` events in any `parent_window` seconds. A
/// child window as long as the parent's (or longer) can spend its whole limit
/// in one burst, so it needs `child_limit <= parent_limit`. A shorter child
/// window repeats `ceil(parent_window / child_window)` times inside one parent
/// window, so it also needs `child_limit * ceil(...) <= parent_limit`. Under
/// 10 per hour: 240 per day is refused (240 at once), 1 per minute is refused
/// (60 in an hour), 2 per 12 minutes is allowed (10 in an hour). Exact
/// integers, no rounding, no overflow. Windows must be positive and limits
/// not negative.
pub fn rate_within(
    child_limit: i64,
    child_window: i64,
    parent_limit: i64,
    parent_window: i64,
) -> bool {
    // A negative limit is never a rate (parse_rate refuses one too).
    if child_limit < 0 || parent_limit < 0 || child_window <= 0 || parent_window <= 0 {
        return false;
    }
    let (cl, cw, pl, pw) = (
        i128::from(child_limit),
        i128::from(child_window),
        i128::from(parent_limit),
        i128::from(parent_window),
    );
    let repeats = (pw + cw - 1) / cw; // ceil for positive integers
    cl <= pl && cl * repeats <= pl
}

/// Which way a numeric limit may move when it is handed on, by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitDirection {
    /// An upper bound: a child may lower it, never raise it.
    Ceiling,
    /// A lower bound: a child may raise it, never lower it.
    Floor,
    /// No known direction: a child must restate it unchanged.
    Fixed,
}

/// The direction of a numeric limit, read from its name. A name is a ceiling
/// only when it is `max` followed by an ASCII uppercase letter, an ASCII
/// digit, `_`, or nothing (`max`, `maxSpend`, `max_calls`), and a floor only by
/// the same rule with `min` (`min`, `minScore`, `min_age`). Every other name,
/// such as `minutesPerDay`, `maximumSpend` or `MAXspend`, is
/// [`LimitDirection::Fixed`]. Every check in the core that reads a direction
/// from a name uses this one function.
pub fn limit_direction(key: &str) -> LimitDirection {
    let word_ends = |rest: &str| match rest.as_bytes().first() {
        None => true,
        Some(b) => b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_',
    };
    if let Some(rest) = key.strip_prefix("max") {
        if word_ends(rest) {
            return LimitDirection::Ceiling;
        }
    }
    if let Some(rest) = key.strip_prefix("min") {
        if word_ends(rest) {
            return LimitDirection::Floor;
        }
    }
    LimitDirection::Fixed
}

/// Child policy must be equal to or stricter than the parent's. Numeric values
/// narrow by the key's name ([`limit_direction`]): a ceiling such as
/// `maxSpend` may be lowered, never raised; a floor such as `minScore` may be
/// raised, never lowered; and any other numeric key, such as `minutesPerDay`,
/// must be restated unchanged. Other values (`currency` among them) must be
/// equal in the JSON data model (`true` is not `1`). A parent key the child
/// omits means the child dropped a constraint, which is broader, and is
/// rejected.
fn policy_not_weaker(parent: &Value, child: &Value) -> bool {
    let (pobj, cobj) = match (parent.as_object(), child.as_object()) {
        (Some(p), Some(c)) => (p, c),
        _ => return false, // a policy that is not an object cannot be reasoned about
    };
    for (k, pv) in pobj {
        let Some(cv) = cobj.get(k) else {
            return false; // child dropped a parent constraint => weaker
        };
        match (is_number(pv), is_number(cv)) {
            (true, true) => {
                let (Value::Number(pn), Value::Number(cn)) = (pv, cv) else {
                    return false;
                };
                // Compared exactly: integers past 2^53 do not round together.
                let Some(order) = compare_numbers(cn, pn) else {
                    return false;
                };
                let weaker = match limit_direction(k) {
                    // A raised ceiling is broader.
                    LimitDirection::Ceiling => order == core::cmp::Ordering::Greater,
                    // A lowered floor is broader.
                    LimitDirection::Floor => order == core::cmp::Ordering::Less,
                    // Unknown direction: must be restated.
                    LimitDirection::Fixed => order != core::cmp::Ordering::Equal,
                };
                if weaker {
                    return false;
                }
            }
            (true, false) | (false, true) => return false, // type mismatch
            (false, false) => {
                if !json_equal(pv, cv) {
                    return false; // non-numeric must match exactly
                }
            }
        }
    }
    true
}

/// A link's window bound in nanoseconds: absent is None; present but null,
/// not a string, or not a protocol time is an error.
fn bound(link: &Value, key: &str) -> Result<Option<i128>> {
    match link.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(parse_protocol_time_ns(s)?)),
        Some(_) => Err(CoreError::Json(format!("{key} must be a time string"))),
    }
}

fn window(link: &Value) -> Result<(Option<i128>, Option<i128>)> {
    Ok((bound(link, "validFrom")?, bound(link, "validUntil")?))
}

/// The first dimension a link writes down in a form that cannot be compared,
/// or None. A present dimension must be well formed: action and target a
/// string or an array of strings; resource a string that is not unsafe;
/// validFrom / validUntil protocol times; rate an object with an integer limit
/// and a positive duration window; policy an object nested no deeper than 128
/// levels. `null` is malformed everywhere.
pub fn malformed_dimension(link: &Value) -> Option<Dimension> {
    crate::nesting::deep_guard!(Some(Dimension::Action); link);
    let Some(obj) = link.as_object() else {
        return Some(Dimension::Action);
    };
    let intent = match obj.get("intent") {
        None => None,
        Some(Value::Object(i)) => Some(i),
        Some(_) => return Some(Dimension::Action),
    };
    if let Some(i) = intent {
        for (key, dim) in [("action", Dimension::Action), ("target", Dimension::Target)] {
            if let Some(v) = i.get(key) {
                if string_set(v).is_err() {
                    return Some(dim);
                }
            }
        }
        if let Some(res) = i.get("resource") {
            match res.as_str() {
                Some(r) if !resource_is_unsafe(r) => {}
                _ => return Some(Dimension::Resource),
            }
        }
    }
    if window(link).is_err() {
        return Some(Dimension::Time);
    }
    if let Some(rate) = obj.get("rate") {
        if parse_rate(rate).is_err() {
            return Some(Dimension::Rate);
        }
    }
    if let Some(policy) = obj.get("policy") {
        if !policy.is_object() || json_nesting_exceeds(policy, MAX_JSON_NESTING) {
            return Some(Dimension::Policy);
        }
    }
    None
}

// --------------------------------------------------------------------------
// Non-expansion between an adjacent (parent, child) pair
// --------------------------------------------------------------------------

/// Why a child broadens its parent: the first check it fails, in the order
/// [`non_expansion`] makes them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Broader {
    /// The child is broader on this dimension.
    Scope(Dimension),
    /// The child states an amount, and not in the currency its parent's
    /// policy names (see [`currency_mismatch`]). Its dimension is policy.
    Currency(String),
}

impl Broader {
    /// The dimension the failure is on.
    pub fn dimension(&self) -> Dimension {
        match self {
            Broader::Scope(dimension) => *dimension,
            Broader::Currency(_) => Dimension::Policy,
        }
    }
}

/// Verify that `child` does not broaden `parent` on any dimension. Returns the
/// offending [`Dimension`] on failure. A malformed dimension on either side
/// ([`malformed_dimension`]) is reported as that dimension: a child cannot
/// erase a bound with `null`, and nothing can be shown to sit inside a
/// malformed parent bound.
pub fn non_expansion(parent: &Value, child: &Value) -> core::result::Result<(), Dimension> {
    crate::nesting::deep_guard!(Err(Dimension::Action); parent, child);
    first_broader(parent, child).map_err(|why| why.dimension())
}

/// [`non_expansion`] with the reason: the first check the child fails, so a
/// currency refusal is named only when the currency is what failed first.
pub fn first_broader(parent: &Value, child: &Value) -> core::result::Result<(), Broader> {
    crate::nesting::deep_guard!(Err(Broader::Scope(Dimension::Action)); parent, child);
    within_before_currency(parent, child).map_err(Broader::Scope)?;
    // currency: an amount under a policy that names a currency is in that
    // currency, stated and spelled the same (Specification 9.3).
    if let Some(currency) = currency_mismatch(parent, child) {
        return Err(Broader::Currency(currency));
    }
    within_spend(parent, child).map_err(Broader::Scope)
}

/// Every check of [`non_expansion`] before the currency one.
fn within_before_currency(parent: &Value, child: &Value) -> core::result::Result<(), Dimension> {
    crate::nesting::deep_guard!(Err(Dimension::Action); parent, child);
    if let Some(dim) = malformed_dimension(child) {
        return Err(dim);
    }
    if let Some(dim) = malformed_dimension(parent) {
        return Err(dim);
    }
    let empty = Map::new();
    let p_intent = intent(parent).unwrap_or(&empty);
    let c_intent = intent(child).unwrap_or(&empty);

    // action / target: the child's set must be a subset of the parent's.
    for (key, dim) in [("action", Dimension::Action), ("target", Dimension::Target)] {
        if let (Some(c), Some(p)) = (c_intent.get(key), p_intent.get(key)) {
            match (string_set(c), string_set(p)) {
                (Ok(cs), Ok(ps)) if cs.is_subset(&ps) => {}
                _ => return Err(dim),
            }
        }
    }

    // resource: the child's resource must be within the parent's.
    if let (Some(c), Some(p)) = (c_intent.get("resource"), p_intent.get("resource")) {
        match (c.as_str(), p.as_str()) {
            (Some(cr), Some(pr)) if resource_within(cr, pr) => {}
            _ => return Err(Dimension::Resource),
        }
    }

    // time: the child's window must be within the parent's (to the nanosecond).
    let (Ok((cf, cu)), Ok((pf, pu))) = (window(child), window(parent)) else {
        return Err(Dimension::Time);
    };
    if let (Some(f), Some(pf)) = (cf, pf) {
        if f < pf {
            return Err(Dimension::Time);
        }
    }
    if let (Some(u), Some(pu)) = (cu, pu) {
        if u > pu {
            return Err(Dimension::Time);
        }
    }

    // rate: never a burst the parent forbids, in exact integers.
    if let (Some(cr), Some(pr)) = (child.get("rate"), parent.get("rate")) {
        let (Ok((c_limit, c_secs)), Ok((p_limit, p_secs))) = (parse_rate(cr), parse_rate(pr))
        else {
            return Err(Dimension::Rate);
        };
        if !rate_within(c_limit, c_secs, p_limit, p_secs) {
            return Err(Dimension::Rate);
        }
    }

    // policy: the child's policy must be equal to or stricter than the parent's.
    let p_pol = parent.get("policy").filter(|p| !p.is_null());
    if let (Some(cp), Some(pp)) = (child.get("policy"), p_pol) {
        if !policy_not_weaker(pp, cp) {
            return Err(Dimension::Policy);
        }
    }
    Ok(())
}

/// The spend check of [`non_expansion`], after the currency one.
fn within_spend(parent: &Value, child: &Value) -> core::result::Result<(), Dimension> {
    let empty = Map::new();
    let c_intent = intent(child).unwrap_or(&empty);
    let p_pol = parent.get("policy").filter(|p| !p.is_null());

    // spend: under the parent's maxSpend, an action states its intent.amount
    // and it stays within the cap (Specification 9.3).
    if let Some(cap) = p_pol
        .and_then(|p| p.as_object())
        .and_then(|p| p.get("maxSpend"))
    {
        match c_intent.get("amount") {
            Some(amount) => {
                // A number from zero up to the cap, compared exactly. A
                // negative amount is never within a spend cap.
                let (Value::Number(a), Value::Number(c)) = (amount, cap) else {
                    return Err(Dimension::Policy);
                };
                let zero = serde_json::Number::from(0u8);
                let non_negative =
                    compare_numbers(a, &zero).is_some_and(|o| o != core::cmp::Ordering::Less);
                let within =
                    compare_numbers(a, c).is_some_and(|o| o != core::cmp::Ordering::Greater);
                if !(non_negative && within) {
                    return Err(Dimension::Policy);
                }
            }
            // An action that states no amount cannot be shown to sit inside
            // the cap. A grant states none: it hands the cap on.
            None if is_action_view(child) => return Err(Dimension::Policy),
            None => {}
        }
    }

    Ok(())
}

/// The currency a link's amount must be in, when it is not: `Some(currency)`
/// when the parent's effective policy names a `currency` and the child states
/// an `intent.amount` whose `intent.currency` is missing or is not exactly that
/// text. The amount is then refused, the same way the budgets profile refuses
/// it (`currency_mismatch`). A policy `currency` that is not text refuses every
/// amount (shown as the JSON it holds). With no policy currency, or no amount,
/// there is nothing to compare and the answer is None.
pub fn currency_mismatch(parent: &Value, child: &Value) -> Option<String> {
    crate::nesting::deep_guard!(Some(String::new()); parent, child);
    let wanted = parent
        .get("policy")
        .and_then(Value::as_object)
        .and_then(|p| p.get("currency"))
        .filter(|c| !c.is_null())?;
    let c_intent = intent(child)?;
    c_intent.get("amount")?;
    match (
        wanted.as_str(),
        c_intent.get("currency").and_then(Value::as_str),
    ) {
        (Some(w), Some(c)) if !w.is_empty() && w == c => None,
        (Some(w), _) => Some(w.to_string()),
        (None, _) => Some(wanted.to_string()),
    }
}

/// The plain help for a [`currency_mismatch`] refusal.
pub fn currency_help(currency: &str) -> String {
    format!(
        "The grant's money limits are in {currency}, so an amount under it must be in \
         {currency} too. Set intent.currency to {currency}, exactly as the grant spells it."
    )
}

/// True when `view` is an action: its `subject` is present and names nobody
/// (null, an empty string, or anything but a string), as
/// [`crate::delegation::capability_view`] writes it for a credential whose
/// intent names no delegatee. A grant's view names its delegatee. A view with
/// no `subject` key at all states no role, and only its dimensions are
/// compared.
pub fn is_action_view(view: &Value) -> bool {
    crate::nesting::deep_guard!(true; view); // too deep to read: an action, the stricter side
    match view.get("subject") {
        None => false,
        Some(Value::String(s)) => s.is_empty(),
        Some(_) => true,
    }
}

/// The child's effective capability: any dimension it omits is inherited
/// unchanged from its parent's effective capability (Specification 9.2).
/// `amount` is per action and is never inherited.
pub fn inherit(parent_effective: &Value, child: &Value) -> Value {
    crate::nesting::deep_guard!(Value::Null; parent_effective, child);
    let mut out = child.as_object().cloned().unwrap_or_default();
    let mut c_intent = child
        .get("intent")
        .and_then(|i| i.as_object())
        .cloned()
        .unwrap_or_default();
    if let Some(p_intent) = parent_effective.get("intent").and_then(|i| i.as_object()) {
        for k in ["action", "target", "resource"] {
            if !c_intent.contains_key(k) {
                if let Some(v) = p_intent.get(k) {
                    c_intent.insert(k.into(), v.clone());
                }
            }
        }
    }
    out.insert("intent".into(), Value::Object(c_intent));
    for k in ["rate", "policy", "validFrom", "validUntil"] {
        let absent = out.get(k).map(|v| v.is_null()).unwrap_or(true);
        if absent {
            if let Some(v) = parent_effective.get(k).filter(|v| !v.is_null()) {
                out.insert(k.into(), v.clone());
            }
        }
    }
    Value::Object(out)
}

/// True when a link after the first carries a `policy.job` (a job card) that
/// its parent's effective policy lacks, or a different one. A job card may
/// only be the first grant of a chain: a child may add a policy key its parent
/// lacks, so without this rule an agent could write itself a card.
/// `views` are capability views, root first.
pub fn job_misplaced(views: &[Value]) -> bool {
    crate::nesting::deep_guard!(true; views);
    let job = |v: &Value| v.get("policy").and_then(|p| p.get("job")).cloned();
    let Some(first) = views.first() else {
        return false;
    };
    let mut effective = first.clone();
    for child in &views[1..] {
        if let Some(theirs) = job(child) {
            match job(&effective) {
                Some(parent) if json_equal(&parent, &theirs) => {}
                _ => return true,
            }
        }
        effective = inherit(&effective, child);
    }
    false
}

/// Walk root to leaf comparing each step against its parent's EFFECTIVE
/// capability (inherited dimensions included). Returns the first offending
/// dimension; a malformed dimension on the root is reported too.
pub fn first_broader_step(views: &[Value]) -> core::result::Result<(), Dimension> {
    crate::nesting::deep_guard!(Err(Dimension::Action); views);
    let Some(first) = views.first() else {
        return Ok(());
    };
    if let Some(dim) = malformed_dimension(first) {
        return Err(dim);
    }
    let mut effective = first.clone();
    for child in &views[1..] {
        non_expansion(&effective, child)?;
        effective = inherit(&effective, child);
    }
    Ok(())
}

// --------------------------------------------------------------------------
// Full chain validation
// --------------------------------------------------------------------------

fn link_str<'a>(link: &'a Value, key: &str) -> Option<&'a str> {
    link.get(key).and_then(|v| v.as_str())
}

fn malformed(detail: impl Into<String>) -> DelegationReject {
    DelegationReject::Malformed {
        detail: detail.into(),
    }
}

/// Validate a delegation chain ordered root -> leaf under the v1.7 rules.
///
/// * `trusted_root`: `None` skips the root-trust check (the caller anchors
///   trust elsewhere); a list names the trusted roots (a bare domain stands
///   for its did:web), and an empty list trusts nobody.
/// * `revoked_link_indices` are links the caller has resolved as revoked
///   (credential- or DID-level); any hit rejects the whole chain (cascade).
/// * `budget` caps the verifier's work; `None` fields are unlimited. There is
///   no default depth limit; an encoded chain over 1 MiB is always refused.
/// * `clock_skew_seconds` must be 0 to 120.
///
/// Returns `Ok(())` when the chain is valid, or the first [`DelegationReject`].
pub fn validate_chain(
    chain: &[Value],
    trusted_root: Option<&[String]>,
    revoked_link_indices: &[usize],
    budget: &VerifierBudget,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> DResult {
    crate::nesting::deep_guard!(Err(malformed(crate::nesting::TOO_DEEP)); chain);
    if !(0..=MAX_CLOCK_SKEW_SECONDS).contains(&clock_skew_seconds) {
        return Err(malformed(format!(
            "clockSkewSeconds must be an integer from 0 to {MAX_CLOCK_SKEW_SECONDS}"
        )));
    }
    let skew = i128::from(clock_skew_seconds) * NS_PER_SECOND;
    let now = parse_protocol_time_ns(now_iso).map_err(|e| malformed(format!("nowIso: {e}")))?;
    if chain.is_empty() {
        return Err(malformed("empty delegation chain"));
    }

    // Verifier budget, before anything else is looked at.
    let chain_value = Value::Array(chain.to_vec());
    match chain_budget_exceeded(&chain_value, budget.max_depth) {
        Ok(None) => {}
        Ok(Some(limit)) => {
            return Err(DelegationReject::VerifierBudgetExceeded {
                limit: limit.into(),
            })
        }
        Err(detail) => return Err(malformed(detail)),
    }

    // Every link must be an object with issuer and subject strings, and an
    // intent object when it has one.
    for (i, link) in chain.iter().enumerate() {
        let shape_ok = link.is_object()
            && link_str(link, "issuer").is_some()
            && link_str(link, "subject").is_some()
            && link.get("intent").map(|v| v.is_object()).unwrap_or(true);
        if !shape_ok {
            return Err(malformed(format!("link {i} malformed")));
        }
    }

    // Root trust.
    if let Some(roots) = trusted_root {
        let root_issuer = link_str(&chain[0], "issuer").unwrap_or("");
        if !roots
            .iter()
            .any(|r| crate::delegation::root_matches(r, root_issuer))
        {
            return Err(DelegationReject::UntrustedPrincipal);
        }
    }

    // Cascade revocation: a revoked link invalidates the whole chain.
    if let Some(&idx) = revoked_link_indices.iter().min() {
        if idx < chain.len() {
            return Err(DelegationReject::DelegationRevoked { link_index: idx });
        }
    }

    // Linkage and non-expansion for each step against its parent's effective
    // capability (dimensions a link omits are inherited).
    if let Some(dimension) = malformed_dimension(&chain[0]) {
        return Err(DelegationReject::ScopeExceedsParent { dimension });
    }
    let mut effective = chain[0].clone();
    let mut windows = vec![window(&chain[0]).map_err(|e| malformed(e.to_string()))?];
    for i in 1..chain.len() {
        let parent = &chain[i - 1];
        let child = &chain[i];
        if link_str(parent, "subject") != link_str(child, "issuer") {
            return Err(DelegationReject::SubjectIssuerMismatch { link_index: i });
        }
        match first_broader(&effective, child) {
            Ok(()) => {}
            Err(Broader::Currency(currency)) => {
                return Err(DelegationReject::CurrencyMismatch { currency })
            }
            Err(Broader::Scope(dimension)) => {
                return Err(DelegationReject::ScopeExceedsParent { dimension })
            }
        }
        effective = inherit(&effective, child);
        windows.push(window(&effective).map_err(|e| malformed(e.to_string()))?);
    }

    // Every principal appears once: the root issuer and each link's subject
    // are all different DIDs, so the chain never delegates back to someone
    // already in it.
    let id = |s: Option<&str>| crate::grant_chain::principal_id(s.unwrap_or(""));
    let mut seen: Vec<String> = vec![id(link_str(&chain[0], "issuer"))];
    for (i, link) in chain.iter().enumerate() {
        let subject = id(link_str(link, "subject"));
        if seen.contains(&subject) {
            return Err(DelegationReject::DelegationCycle { link_index: i });
        }
        seen.push(subject);
    }

    // Effective validity window: the latest start and the earliest end.
    let eff_start = windows.iter().filter_map(|w| w.0).max();
    let eff_end = windows.iter().filter_map(|w| w.1).min();
    if let (Some(f), Some(u)) = (eff_start, eff_end) {
        if f > u {
            return Err(DelegationReject::OutsideValidityWindow);
        }
    }
    if let Some(f) = eff_start {
        if now < f - skew {
            return Err(DelegationReject::OutsideValidityWindow);
        }
    }
    if let Some(u) = eff_end {
        if now > u + skew {
            return Err(DelegationReject::OutsideValidityWindow);
        }
    }

    // Cumulative TTL over each link's effective (inherited) window. A link with
    // an open end has no finite TTL, so a TTL budget refuses it.
    if let Some(max) = budget.max_cumulative_ttl_seconds {
        let exceeded = || DelegationReject::VerifierBudgetExceeded {
            limit: "cumulative_ttl".into(),
        };
        let mut total: i128 = 0;
        for (vf, vu) in &windows {
            let (Some(f), Some(u)) = (vf, vu) else {
                return Err(exceeded());
            };
            total += (u - f).max(0);
        }
        if total > i128::from(max) * NS_PER_SECOND {
            return Err(exceeded());
        }
    }

    Ok(())
}

// --------------------------------------------------------------------------
// JSON boundary for the SDK bindings (uniffi / wasm)
// --------------------------------------------------------------------------

/// Validate a delegation chain from a single JSON request, returning a JSON
/// verdict. Infallible: malformed input yields a `malformed_delegation` verdict
/// rather than an error, so every caller gets a uniform verdict shape.
///
/// Request:  `{ "chain": [..links..], "trustedRoot"?: [str], "revokedIndices"?:
/// [int], "budget"?: {"maxDepth"?: int, "maxCumulativeTtlSeconds"?: int},
/// "nowIso": "..", "clockSkewSeconds"?: int (0..120, default 30) }`. An option
/// that is present must be well formed (`null` included): integers are whole
/// numbers (2 and 2.0 are both 2) in range, `trustedRoot` is a list of
/// strings. There is no default depth limit.
///
/// Response: `{"valid": true}` or `{"valid": false, "code": "..", ..detail..}`.
pub fn validate_chain_json(request_json: &str) -> String {
    if let Err(e) = crate::nesting::check_text(request_json.as_bytes()) {
        return verdict_malformed(&format!("request {e}"));
    }
    let req: Value = match crate::authority_state::parse_json_no_duplicates(request_json) {
        Ok(v) => v,
        Err(e) => return verdict_malformed(&format!("request json: {e}")),
    };
    let Some(req) = req.as_object() else {
        return verdict_malformed("request must be a JSON object");
    };
    let chain: Vec<Value> = match req.get("chain").and_then(|v| v.as_array()) {
        Some(c) => c.clone(),
        None => return verdict_malformed("missing chain array"),
    };
    // A member this check does not read is refused, so an option under a
    // wrong name (such as the old `trustedRoots`) never turns a check off.
    const KNOWN: [&str; 6] = [
        "chain",
        "trustedRoot",
        "revokedIndices",
        "budget",
        "nowIso",
        "clockSkewSeconds",
    ];
    if let Some(key) = req.keys().find(|k| !KNOWN.contains(&k.as_str())) {
        return verdict_malformed(&format!("the request holds an unknown member {key:?}"));
    }
    for key in [
        "trustedRoot",
        "revokedIndices",
        "budget",
        "nowIso",
        "clockSkewSeconds",
    ] {
        if matches!(req.get(key), Some(Value::Null)) {
            return verdict_malformed(&format!("{key} must not be null"));
        }
    }
    let trusted_root: Option<Vec<String>> = match req.get("trustedRoot") {
        None => None,
        Some(Value::Array(a)) => {
            let mut roots = Vec::with_capacity(a.len());
            for r in a {
                match r.as_str() {
                    Some(s) => roots.push(s.to_string()),
                    None => return verdict_malformed("trustedRoot must be a list of strings"),
                }
            }
            Some(roots)
        }
        Some(_) => return verdict_malformed("trustedRoot must be a list of strings"),
    };
    let revoked: Vec<usize> = match req.get("revokedIndices") {
        None => Vec::new(),
        Some(Value::Array(a)) => {
            let mut out = Vec::with_capacity(a.len());
            for v in a {
                match as_int(v, 0, MAX_SAFE_INTEGER) {
                    Some(n) => out.push(n as usize),
                    None => {
                        return verdict_malformed(
                            "revokedIndices must be integers from 0 to 2^53 - 1",
                        )
                    }
                }
            }
            out
        }
        Some(_) => return verdict_malformed("revokedIndices must be a list of integers"),
    };
    let mut budget = VerifierBudget::default();
    match req.get("budget") {
        None => {}
        Some(Value::Object(b)) => {
            for key in ["maxDepth", "maxCumulativeTtlSeconds"] {
                if let Some(v) = b.get(key) {
                    let Some(n) = as_int(v, 0, MAX_SAFE_INTEGER) else {
                        return verdict_malformed(&format!(
                            "budget.{key} must be an integer from 0 to 2^53 - 1"
                        ));
                    };
                    if key == "maxDepth" {
                        budget.max_depth = Some(n as usize);
                    } else {
                        budget.max_cumulative_ttl_seconds = Some(n);
                    }
                }
            }
        }
        Some(_) => return verdict_malformed("budget must be an object"),
    }
    let skew = match req.get("clockSkewSeconds") {
        None => 30,
        Some(v) => match as_int(v, 0, MAX_CLOCK_SKEW_SECONDS) {
            Some(n) => n,
            None => {
                return verdict_malformed(&format!(
                    "clockSkewSeconds must be an integer from 0 to {MAX_CLOCK_SKEW_SECONDS}"
                ))
            }
        },
    };
    let now = match req.get("nowIso") {
        None => "",
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return verdict_malformed("nowIso must be a time string"),
    };

    match validate_chain(
        &chain,
        trusted_root.as_deref(),
        &revoked,
        &budget,
        now,
        skew,
    ) {
        Ok(()) => json!({ "valid": true }).to_string(),
        Err(r) => reject_to_json(&r).to_string(),
    }
}

fn verdict_malformed(detail: &str) -> String {
    json!({ "valid": false, "code": "malformed_delegation", "detail": detail }).to_string()
}

fn reject_to_json(r: &DelegationReject) -> Value {
    let mut v = json!({ "valid": false, "code": r.code() });
    let o = v.as_object_mut().unwrap();
    match r {
        DelegationReject::ScopeExceedsParent { dimension } => {
            o.insert("dimension".into(), json!(dimension.as_str()));
        }
        DelegationReject::CurrencyMismatch { currency } => {
            o.insert("dimension".into(), json!(Dimension::Policy.as_str()));
            o.insert("reason".into(), json!("currency_mismatch"));
            o.insert("help".into(), json!(currency_help(currency)));
        }
        DelegationReject::VerifierBudgetExceeded { limit } => {
            o.insert("limit".into(), json!(limit));
        }
        DelegationReject::DelegationRevoked { link_index }
        | DelegationReject::SubjectIssuerMismatch { link_index }
        | DelegationReject::DelegationCycle { link_index } => {
            o.insert("linkIndex".into(), json!(link_index));
        }
        DelegationReject::Malformed { detail } => {
            o.insert("detail".into(), json!(detail));
        }
        DelegationReject::UntrustedPrincipal | DelegationReject::OutsideValidityWindow => {}
    }
    v
}

/// A grant's effective capability: its own capability view, inheriting from
/// the grants in its own embedded delegation chain (root first).
pub fn effective_capability(credential: &Value, include_time: bool) -> Value {
    crate::nesting::deep_guard!(Value::Null; credential);
    let mut effective: Option<Value> = None;
    if let Some(links) = credential
        .get("credentialSubject")
        .and_then(|s| s.get("delegationChain"))
        .and_then(Value::as_array)
    {
        for link in links {
            let Some(grant) = link.get("parentCredential").filter(|g| g.is_object()) else {
                continue;
            };
            let view = crate::delegation::capability_view(grant, include_time);
            effective = Some(match effective {
                None => view,
                Some(e) => inherit(&e, &view),
            });
        }
    }
    let own = crate::delegation::capability_view(credential, include_time);
    match effective {
        None => own,
        Some(e) => inherit(&e, &own),
    }
}

/// The capability rules a binding's own walks use, as one JSON entry point:
/// `{"fn": name, ...arguments}` to `{"ok": value}`. The names and arguments:
///
/// - `capabilityView` (`credential`, `includeTime`) -> the view;
/// - `nonExpansion` (`parent`, `child`) -> the broader dimension, or null;
/// - `inherit` (`parentEffective`, `child`) -> the child's effective view;
/// - `encodedSize` (`value`) -> the UTF-8 length of its JCS form;
/// - `chainBudgetExceeded` (`chain`, `maxDepth`) -> "depth", "size" or null
///   (`{"error"}` for a chain that nests too deeply);
/// - `resourceIsUnsafe` (`resource`), `resourceWithin` (`child`, `parent`)
///   -> true or false;
/// - `parseDurationSeconds` (`value`) -> seconds (`{"error"}` when invalid);
/// - `rateWithin` (`childLimit`, `childWindow`, `parentLimit`,
///   `parentWindow`) -> true or false;
/// - `malformedDimension` (`link`), `firstBroaderStep` (`views`) -> the
///   dimension, or null;
/// - `effectiveCapability` (`credential`, `includeTime`) -> the view.
pub fn rules_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let arg = |name: &str| request.get(name).unwrap_or(&Value::Null);
    let name = request.get("fn").and_then(Value::as_str).unwrap_or("");
    let ok = match name {
        "capabilityView" => crate::delegation::capability_view(
            arg("credential"),
            arg("includeTime").as_bool().unwrap_or(true),
        ),
        "nonExpansion" => match non_expansion(arg("parent"), arg("child")) {
            Ok(()) => Value::Null,
            Err(dim) => json!(dim.as_str()),
        },
        "inherit" => inherit(arg("parentEffective"), arg("child")),
        "encodedSize" => json!(encoded_size(arg("value"))),
        "chainBudgetExceeded" => {
            let max_depth = arg("maxDepth")
                .as_u64()
                .and_then(|d| usize::try_from(d).ok());
            match chain_budget_exceeded(arg("chain"), max_depth) {
                Ok(limit) => json!(limit),
                Err(e) => return Ok(json!({ "error": e })),
            }
        }
        "resourceIsUnsafe" => json!(resource_is_unsafe(arg("resource").as_str().unwrap_or(""))),
        "resourceWithin" => json!(resource_within(
            arg("child").as_str().unwrap_or(""),
            arg("parent").as_str().unwrap_or("")
        )),
        "parseDurationSeconds" => match arg("value").as_str() {
            None => return Ok(json!({ "error": "a duration is a string" })),
            Some(s) => match parse_duration_seconds(s) {
                Ok(n) => json!(n),
                Err(e) => {
                    let msg = e.to_string();
                    let msg = msg.strip_prefix("json error: ").unwrap_or(&msg).to_string();
                    return Ok(json!({ "error": msg }));
                }
            },
        },
        "rateWithin" => {
            let n = |k: &str| arg(k).as_i64().unwrap_or(0);
            json!(rate_within(
                n("childLimit"),
                n("childWindow"),
                n("parentLimit"),
                n("parentWindow")
            ))
        }
        "malformedDimension" => json!(malformed_dimension(arg("link")).map(|d| d.as_str())),
        "firstBroaderStep" => {
            let views = arg("views").as_array().cloned().unwrap_or_default();
            match first_broader_step(&views) {
                Ok(()) => Value::Null,
                Err(dim) => json!(dim.as_str()),
            }
        }
        "effectiveCapability" => effective_capability(
            arg("credential"),
            arg("includeTime").as_bool().unwrap_or(true),
        ),
        other => {
            return Err(CoreError::Json(format!(
                "unknown capability rule {:?}",
                other.chars().take(40).collect::<String>()
            )))
        }
    };
    Ok(json!({ "ok": ok }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rules_json_answers_every_rule_a_binding_calls() {
        let ok = |req: Value| rules_json(&req).unwrap()["ok"].clone();
        assert_eq!(
            ok(json!({"fn": "resourceWithin", "child": "https://x/a/b", "parent": "https://x/a"})),
            json!(true)
        );
        assert_eq!(
            ok(
                json!({"fn": "resourceWithin", "child": "https://x/a/../b", "parent": "https://x/a"})
            ),
            json!(false)
        );
        assert_eq!(
            ok(json!({"fn": "resourceIsUnsafe", "resource": "https://x/a%2fb"})),
            json!(true)
        );
        assert_eq!(
            ok(json!({"fn": "parseDurationSeconds", "value": "PT1H"})),
            json!(3600)
        );
        assert!(
            rules_json(&json!({"fn": "parseDurationSeconds", "value": "PT"})).unwrap()["error"]
                .is_string()
        );
        assert!(
            rules_json(&json!({"fn": "parseDurationSeconds", "value": 5})).unwrap()["error"]
                .is_string()
        );
        assert_eq!(
            ok(
                json!({"fn": "rateWithin", "childLimit": 2, "childWindow": 720, "parentLimit": 10, "parentWindow": 3600})
            ),
            json!(true)
        );
        assert_eq!(
            ok(
                json!({"fn": "rateWithin", "childLimit": -1, "childWindow": 1, "parentLimit": 1, "parentWindow": 1})
            ),
            json!(false)
        );
        assert_eq!(
            ok(json!({"fn": "chainBudgetExceeded", "chain": [1, 2, 3], "maxDepth": 2})),
            json!("depth")
        );
        assert_eq!(
            ok(json!({"fn": "chainBudgetExceeded", "chain": [1]})),
            Value::Null
        );
        assert_eq!(
            ok(json!({"fn": "malformedDimension", "link": {"intent": {"action": null}}})),
            json!("action")
        );
        let views = json!([{"intent": {"action": "read"}}, {"intent": {"action": "write"}}]);
        assert_eq!(
            ok(json!({"fn": "firstBroaderStep", "views": views})),
            json!("action")
        );
        let grant =
            json!({"credentialSubject": {"intent": {"action": "read", "resource": "https://x/a"}}});
        let cred = json!({"credentialSubject": {"intent": {"resource": "https://x/a/b"},
            "delegationChain": [{"parentCredential": grant}]}});
        let eff =
            ok(json!({"fn": "effectiveCapability", "credential": cred, "includeTime": false}));
        assert_eq!(eff["intent"]["action"], json!("read"));
        assert_eq!(eff["intent"]["resource"], json!("https://x/a/b"));
        assert!(rules_json(&json!({"fn": "nope"})).is_err());
    }

    fn link(issuer: &str, subject: &str, intent: Value) -> Value {
        json!({
            "issuer": issuer,
            "subject": subject,
            "intent": intent,
            "validFrom": "2026-04-26T09:00:00Z",
            "validUntil": "2026-04-26T12:00:00Z"
        })
    }

    fn now() -> &'static str {
        "2026-04-26T10:00:00Z"
    }

    #[test]
    fn restate_unchanged_is_valid() {
        let i = json!({"action":"read","target":"t","resource":"https://x/a"});
        let chain = vec![
            link("did:web:root", "did:web:a", i.clone()),
            link("did:web:a", "did:web:b", i.clone()),
        ];
        assert!(validate_chain(&chain, None, &[], &VerifierBudget::default(), now(), 30).is_ok());
    }

    #[test]
    fn resource_narrowing_is_valid() {
        let chain = vec![
            link(
                "did:web:root",
                "did:web:a",
                json!({"resource":"https://x/a"}),
            ),
            link(
                "did:web:a",
                "did:web:b",
                json!({"resource":"https://x/a/b"}),
            ),
        ];
        assert!(validate_chain(&chain, None, &[], &VerifierBudget::default(), now(), 30).is_ok());
    }

    #[test]
    fn resource_widening_rejected_naming_dimension() {
        let chain = vec![
            link(
                "did:web:root",
                "did:web:a",
                json!({"resource":"https://x/a/b"}),
            ),
            link("did:web:a", "did:web:b", json!({"resource":"https://x/a"})),
        ];
        let err =
            validate_chain(&chain, None, &[], &VerifierBudget::default(), now(), 30).unwrap_err();
        assert_eq!(err.code(), "scope_exceeds_parent");
        assert_eq!(
            err,
            DelegationReject::ScopeExceedsParent {
                dimension: Dimension::Resource
            }
        );
    }

    #[test]
    fn sibling_prefix_is_not_sub_resource() {
        assert!(!resource_within("https://x/a2", "https://x/a"));
        assert!(resource_within("https://x/a/b", "https://x/a"));
        assert!(resource_within("https://x/a", "https://x/a/"));
    }

    #[test]
    fn action_superset_rejected() {
        let chain = vec![
            link("did:web:root", "did:web:a", json!({"action":"read"})),
            link("did:web:a", "did:web:b", json!({"action":["read","write"]})),
        ];
        let err =
            validate_chain(&chain, None, &[], &VerifierBudget::default(), now(), 30).unwrap_err();
        assert_eq!(
            err,
            DelegationReject::ScopeExceedsParent {
                dimension: Dimension::Action
            }
        );
    }

    #[test]
    fn action_subset_ok() {
        let chain = vec![
            link(
                "did:web:root",
                "did:web:a",
                json!({"action":["read","write"]}),
            ),
            link("did:web:a", "did:web:b", json!({"action":"read"})),
        ];
        assert!(validate_chain(&chain, None, &[], &VerifierBudget::default(), now(), 30).is_ok());
    }

    #[test]
    fn rate_widening_rejected() {
        let mut a = link("did:web:root", "did:web:a", json!({"action":"read"}));
        a["rate"] = json!({"limit":100,"window":"PT1H"});
        let mut b = link("did:web:a", "did:web:b", json!({"action":"read"}));
        b["rate"] = json!({"limit":100,"window":"PT30M"}); // twice the events/sec
        let chain = vec![a, b];
        let err =
            validate_chain(&chain, None, &[], &VerifierBudget::default(), now(), 30).unwrap_err();
        assert_eq!(
            err,
            DelegationReject::ScopeExceedsParent {
                dimension: Dimension::Rate
            }
        );
    }

    #[test]
    fn rate_narrowing_ok() {
        let mut a = link("did:web:root", "did:web:a", json!({"action":"read"}));
        a["rate"] = json!({"limit":100,"window":"PT1H"});
        let mut b = link("did:web:a", "did:web:b", json!({"action":"read"}));
        b["rate"] = json!({"limit":50,"window":"PT1H"});
        let chain = vec![a, b];
        assert!(validate_chain(&chain, None, &[], &VerifierBudget::default(), now(), 30).is_ok());
    }

    #[test]
    fn policy_weakening_rejected() {
        let mut a = link("did:web:root", "did:web:a", json!({"action":"read"}));
        a["policy"] = json!({"minHeartbeatAgeSeconds":300});
        let mut b = link("did:web:a", "did:web:b", json!({"action":"read"}));
        b["policy"] = json!({"minHeartbeatAgeSeconds":100}); // weaker
        let chain = vec![a, b];
        let err =
            validate_chain(&chain, None, &[], &VerifierBudget::default(), now(), 30).unwrap_err();
        assert_eq!(
            err,
            DelegationReject::ScopeExceedsParent {
                dimension: Dimension::Policy
            }
        );
    }

    #[test]
    fn policy_dropping_constraint_rejected() {
        let mut a = link("did:web:root", "did:web:a", json!({"action":"read"}));
        a["policy"] = json!({"minHeartbeatAgeSeconds":300});
        let mut b = link("did:web:a", "did:web:b", json!({"action":"read"}));
        b["policy"] = json!({"unrelated":true}); // dropped the parent's constraint
        let chain = vec![a, b];
        assert!(validate_chain(&chain, None, &[], &VerifierBudget::default(), now(), 30).is_err());
    }

    #[test]
    fn time_widening_rejected() {
        let chain = vec![
            json!({"issuer":"did:web:root","subject":"did:web:a","intent":{"action":"read"},
                   "validFrom":"2026-04-26T10:00:00Z","validUntil":"2026-04-26T11:00:00Z"}),
            json!({"issuer":"did:web:a","subject":"did:web:b","intent":{"action":"read"},
                   "validFrom":"2026-04-26T09:00:00Z","validUntil":"2026-04-26T12:00:00Z"}),
        ];
        let err = validate_chain(
            &chain,
            None,
            &[],
            &VerifierBudget::default(),
            "2026-04-26T10:30:00Z",
            30,
        )
        .unwrap_err();
        assert_eq!(
            err,
            DelegationReject::ScopeExceedsParent {
                dimension: Dimension::Time
            }
        );
    }

    #[test]
    fn subject_issuer_mismatch_rejected() {
        let i = json!({"action":"read"});
        let chain = vec![
            link("did:web:root", "did:web:a", i.clone()),
            link("did:web:WRONG", "did:web:b", i.clone()),
        ];
        let err =
            validate_chain(&chain, None, &[], &VerifierBudget::default(), now(), 30).unwrap_err();
        assert_eq!(
            err,
            DelegationReject::SubjectIssuerMismatch { link_index: 1 }
        );
    }

    #[test]
    fn untrusted_root_rejected() {
        let i = json!({"action":"read"});
        let chain = vec![link("did:web:root", "did:web:a", i)];
        let err = validate_chain(
            &chain,
            Some(&["did:web:other".to_string()]),
            &[],
            &VerifierBudget::default(),
            now(),
            30,
        )
        .unwrap_err();
        assert_eq!(err, DelegationReject::UntrustedPrincipal);
    }

    #[test]
    fn cascade_revocation_rejects_whole_chain() {
        let i = json!({"action":"read"});
        let chain = vec![
            link("did:web:root", "did:web:a", i.clone()),
            link("did:web:a", "did:web:b", i.clone()),
            link("did:web:b", "did:web:c", i.clone()),
        ];
        // middle link revoked
        let err =
            validate_chain(&chain, None, &[1], &VerifierBudget::default(), now(), 30).unwrap_err();
        assert_eq!(err, DelegationReject::DelegationRevoked { link_index: 1 });
    }

    #[test]
    fn budget_depth_exceeded() {
        let i = json!({"action":"read"});
        let chain = vec![
            link("did:web:root", "did:web:a", i.clone()),
            link("did:web:a", "did:web:b", i.clone()),
            link("did:web:b", "did:web:c", i.clone()),
        ];
        let budget = VerifierBudget {
            max_depth: Some(2),
            max_cumulative_ttl_seconds: None,
        };
        let err = validate_chain(&chain, None, &[], &budget, now(), 30).unwrap_err();
        assert_eq!(
            err,
            DelegationReject::VerifierBudgetExceeded {
                limit: "depth".into()
            }
        );
    }

    #[test]
    fn deep_but_attenuating_chain_is_valid_without_depth_cap() {
        // Ten hops, each restating the same authority: valid now that the fixed
        // depth limit is gone (this is the whole point of v1.7).
        let mut chain = Vec::new();
        let i = json!({"action":"read","resource":"https://x/a"});
        for n in 0..10 {
            let issuer = if n == 0 {
                "did:web:root".to_string()
            } else {
                format!("did:web:h{}", n - 1)
            };
            let subject = format!("did:web:h{n}");
            chain.push(link(&issuer, &subject, i.clone()));
        }
        assert!(validate_chain(&chain, None, &[], &VerifierBudget::default(), now(), 30).is_ok());
    }

    #[test]
    fn now_outside_effective_window_rejected() {
        let chain = vec![link("did:web:root", "did:web:a", json!({"action":"read"}))];
        let err = validate_chain(
            &chain,
            None,
            &[],
            &VerifierBudget::default(),
            "2026-04-26T20:00:00Z",
            30,
        )
        .unwrap_err();
        assert_eq!(err, DelegationReject::OutsideValidityWindow);
    }

    #[test]
    fn absent_child_dimension_inherits_and_passes() {
        let chain = vec![
            link(
                "did:web:root",
                "did:web:a",
                json!({"action":"read","resource":"https://x/a"}),
            ),
            link(
                "did:web:a",
                "did:web:b",
                json!({"resource":"https://x/a/b"}),
            ), // action omitted => inherit
        ];
        assert!(validate_chain(&chain, None, &[], &VerifierBudget::default(), now(), 30).is_ok());
    }

    #[test]
    fn duration_parser() {
        assert_eq!(parse_duration_seconds("PT1H").unwrap(), 3600);
        assert_eq!(parse_duration_seconds("PT30M").unwrap(), 1800);
        assert_eq!(parse_duration_seconds("PT1H30M15S").unwrap(), 5415);
        assert_eq!(parse_duration_seconds("P1D").unwrap(), 86400);
        assert!(parse_duration_seconds("1H").is_err());
        assert!(parse_duration_seconds("PT").is_err());
    }

    #[test]
    fn duration_parser_is_strict_and_never_overflows() {
        assert_eq!(parse_duration_seconds("P1M").unwrap(), 2_592_000);
        assert_eq!(parse_duration_seconds("P1DT1S").unwrap(), 86_401);
        for bad in [
            "P",
            "PT",
            "P1DT",
            "P1H",
            "PT1D",
            "P1D1M",
            "PT1S1M",
            "P\u{0661}D",
            "PT-1S",
            "PT1.5S",
            "p1D",
            "P1DTT1S",
        ] {
            assert!(parse_duration_seconds(bad).is_err(), "{bad}");
        }
        // Huge fields refuse cleanly (no panic, no wrap).
        assert!(parse_duration_seconds("P9999999999999999D").is_err());
        assert!(parse_duration_seconds("P99999999999999999D").is_err());
        assert!(parse_duration_seconds(&format!("PT{}S", "9".repeat(40))).is_err());
    }

    #[test]
    fn unsafe_resources_never_sit_inside_a_parent() {
        for r in [
            "https://x/a/../b",
            "https://x/a/./b",
            "https://x/a/%2e%2E/b",
            "https://x/a/.%2e",
            "https://x/a\\..\\b",
            "https://x/a/..%2Fb",
            "https://x/a/%5c",
            "https://x/a/\u{0007}",
        ] {
            assert!(resource_is_unsafe(r), "{r}");
            assert!(!resource_within(r, "https://x/a"), "{r}");
        }
        // Dots after '?' or '#' are data, not path segments.
        assert!(resource_within("https://x/a/b?next=../c", "https://x/a"));
    }

    #[test]
    fn integers_are_whole_numbers_in_range() {
        assert_eq!(as_int(&json!(2), 0, 10), Some(2));
        assert_eq!(as_int(&json!(2.0), 0, 10), Some(2));
        for v in [
            json!(2.5),
            json!(-1),
            json!(11),
            json!(true),
            json!("2"),
            Value::Null,
        ] {
            assert_eq!(as_int(&v, 0, 10), None, "{v}");
        }
        assert_eq!(as_int(&json!(u64::MAX), 0, MAX_SAFE_INTEGER), None);
        // A revoked index written as 1.0 still revokes link 1.
        let verdict: Value = serde_json::from_str(&validate_chain_json(
            &json!({"chain": [
                {"issuer":"did:web:r","subject":"did:web:a","intent":{"action":"read"}},
                {"issuer":"did:web:a","subject":"did:web:b","intent":{"action":"read"}}],
                "revokedIndices": [1.0], "nowIso": "2026-04-26T10:00:00Z"})
            .to_string(),
        ))
        .unwrap();
        assert_eq!(verdict["code"], json!("delegation_revoked"));
        let verdict: Value = serde_json::from_str(&validate_chain_json(
            &json!({"chain": [{"issuer":"did:web:r","subject":"did:web:a"}],
                    "budget": {"maxDepth": -1}, "nowIso": "2026-04-26T10:00:00Z"})
            .to_string(),
        ))
        .unwrap();
        assert_eq!(verdict["code"], json!("malformed_delegation"));
    }
    #[test]
    fn a_chain_that_returns_to_a_principal_is_refused() {
        let run = |chain: Value| -> Value {
            serde_json::from_str(&validate_chain_json(
                &json!({"chain": chain, "nowIso": "2026-04-26T10:00:00Z"}).to_string(),
            ))
            .unwrap()
        };
        let link =
            |i: &str, s: &str| json!({"issuer": i, "subject": s, "intent": {"action": "read"}});
        let back = run(json!([
            link("did:web:root", "did:web:a"),
            link("did:web:a", "did:web:b"),
            link("did:web:b", "did:web:a")
        ]));
        assert_eq!(back["code"], json!("delegation_cycle"), "{back}");
        assert_eq!(back["linkIndex"], json!(2));
        let to_root = run(json!([
            link("did:web:root", "did:web:a"),
            link("did:web:a", "did:web:root")
        ]));
        assert_eq!(to_root["code"], json!("delegation_cycle"));
        let to_self = run(json!([link("did:web:root", "did:web:root")]));
        assert_eq!(to_self["code"], json!("delegation_cycle"));
        let straight = run(json!([
            link("did:web:root", "did:web:a"),
            link("did:web:a", "did:web:b")
        ]));
        assert_eq!(straight, json!({"valid": true}));
    }

    /// The verdict for a two-link chain: the root grant has `parent` as its
    /// policy and the child link has `child_intent` and `child_policy`.
    fn two_links(parent: Value, child_intent: Value, child_policy: Option<Value>) -> Value {
        let mut a = json!({"issuer": "did:web:root", "subject": "did:web:a",
                           "intent": {"action": "pay"}, "policy": parent});
        let mut b = json!({"issuer": "did:web:a", "subject": "did:web:b", "intent": child_intent});
        if let Some(p) = child_policy {
            b["policy"] = p;
        }
        a["validUntil"] = json!("2026-04-26T12:00:00Z");
        serde_json::from_str(&validate_chain_json(
            &json!({"chain": [a, b], "nowIso": "2026-04-26T10:00:00Z"}).to_string(),
        ))
        .unwrap()
    }

    #[test]
    fn only_max_and_min_words_set_a_direction() {
        use LimitDirection::*;
        for (key, want) in [
            ("max", Ceiling),
            ("maxSpend", Ceiling),
            ("max_calls", Ceiling),
            ("max2", Ceiling),
            ("min", Floor),
            ("minScore", Floor),
            ("min_age", Floor),
            ("minutesPerDay", Fixed),
            ("mintLimit", Fixed),
            ("minorUnitsCap", Fixed),
            ("maximumSpend", Fixed),
            ("maxed", Fixed),
            ("MAXspend", Fixed),
            ("Max", Fixed),
            ("retries", Fixed),
            ("", Fixed),
            ("max\u{00c9}", Fixed),
        ] {
            assert_eq!(limit_direction(key), want, "{key}");
        }
    }

    #[test]
    fn a_limit_that_only_looks_like_a_floor_or_ceiling_is_held_fixed() {
        let read = json!({"action": "pay"});
        for (key, from, to) in [
            ("minutesPerDay", 60, 600),
            ("mintLimit", 1, 1000),
            ("minorUnitsCap", 100, 1_000_000),
            ("maximumSpend", 50, 10),
            ("MAXspend", 50, 10),
        ] {
            let v = two_links(json!({key: from}), read.clone(), Some(json!({key: to})));
            assert_eq!(v["dimension"], json!("policy"), "{key}: {v}");
            let same = two_links(json!({key: from}), read.clone(), Some(json!({key: from})));
            assert_eq!(same, json!({"valid": true}), "{key}");
        }
        for (key, from, to, ok) in [
            ("maxSpend", 50, 100, false),
            ("maxSpend", 50, 10, true),
            ("max_calls", 5, 6, false),
            ("max", 5, 6, false),
            ("max", 5, 4, true),
            ("minScore", 80, 50, false),
            ("minScore", 80, 90, true),
            ("min", 3, 2, false),
            ("min", 3, 4, true),
        ] {
            let v = two_links(json!({key: from}), read.clone(), Some(json!({key: to})));
            assert_eq!(v["valid"], json!(ok), "{key} {from} -> {to}: {v}");
        }
    }

    #[test]
    fn money_limits_hold_the_policy_currency() {
        let cap = json!({"maxSpend": 5000, "currency": "INR"});
        let pay = |extra: Value| {
            let mut intent = json!({"action": "pay", "amount": 5000});
            for (k, v) in extra.as_object().unwrap() {
                intent[k] = v.clone();
            }
            intent
        };
        let ok = two_links(cap.clone(), pay(json!({"currency": "INR"})), None);
        assert_eq!(ok, json!({"valid": true}));
        for (name, intent) in [
            ("switched", pay(json!({"currency": "USD"}))),
            ("missing", pay(json!({}))),
            ("lower case", pay(json!({"currency": "inr"}))),
            ("not text", pay(json!({"currency": 356}))),
            ("null", pay(json!({"currency": null}))),
        ] {
            let v = two_links(cap.clone(), intent, None);
            assert_eq!(v["code"], json!("scope_exceeds_parent"), "{name}: {v}");
            assert_eq!(v["dimension"], json!("policy"), "{name}: {v}");
            assert_eq!(v["reason"], json!("currency_mismatch"), "{name}: {v}");
            assert!(v["help"].as_str().unwrap().contains("INR"), "{name}: {v}");
        }
        // A child grant may not change or drop the parent's currency.
        let grant = json!({"action": "pay"});
        for policy in [
            json!({"maxSpend": 5000, "currency": "USD"}),
            json!({"maxSpend": 5000}),
            json!({"maxSpend": 100, "currency": null}),
        ] {
            let v = two_links(cap.clone(), grant.clone(), Some(policy.clone()));
            assert_eq!(v["dimension"], json!("policy"), "{policy}: {v}");
            assert!(v.get("reason").is_none(), "{policy}: {v}");
        }
        let narrower = json!({"maxSpend": 100, "currency": "INR"});
        assert_eq!(
            two_links(cap.clone(), grant, Some(narrower)),
            json!({"valid": true})
        );
        // A cap that names no currency still takes any currency, as before.
        let plain = two_links(
            json!({"maxSpend": 5000}),
            pay(json!({"currency": "USD"})),
            None,
        );
        assert_eq!(plain, json!({"valid": true}));
        // The amount over the cap is still a plain policy refusal.
        let over = two_links(
            cap,
            json!({"action": "pay", "amount": 5001, "currency": "INR"}),
            None,
        );
        assert_eq!(over["dimension"], json!("policy"));
        assert!(over.get("reason").is_none(), "{over}");
    }

    #[test]
    fn a_request_naming_a_member_twice_is_refused() {
        let text = r#"{"chain": [{"issuer":"did:web:r","subject":"did:web:a",
            "intent":{"action":"delete","action":"read"}}], "nowIso": "2026-04-26T10:00:00Z"}"#;
        let verdict: Value = serde_json::from_str(&validate_chain_json(text)).unwrap();
        assert_eq!(verdict["code"], json!("malformed_delegation"), "{verdict}");
    }
}
