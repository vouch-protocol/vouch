//! Job cards: one owner-signed grant that says what an agent, and every helper
//! it makes, is free to do, may do only so many times, and must ask about
//! first.
//!
//! A card is an ordinary root grant whose intent carries `policy.job`:
//!
//! ```json
//! {"format": 1, "title": "Fix the login bug", "countedAt": {"store": "st_..."},
//!  "lines": [{"id": "f1", "action": "read_file", "where": {"path": {"within": "app/"}}},
//!            {"id": "l1", "action": "crm_lookup", "different": "customer_id", "max": 20},
//!            {"id": "a1", "action": "deploy", "ask": true}]}
//! ```
//!
//! The rules here are pure: nothing reads a file, the clock or the network,
//! and nothing draws a random number except [`new_ids`]. The counter that
//! keeps the family's numbers is in `job_store` (native builds), and its
//! decision is [`take_step`], so a memory store in any language decides the
//! same way.
//!
//! What each part does:
//!
//! - [`Card::read`] reads `policy.job` strictly: an unknown member, a line
//!   that is both free and limited, a count past 100,000 or an unsafe path
//!   is refused.
//! - [`issue`] turns a card body into the intent the owner signs, with the
//!   actions sorted, so the same body always gives the same bytes.
//! - [`call_resource`] is the resource a call under a card signs:
//!   `job:<card id>/sha256:<hex of the JCS arguments>`. So the arguments sit
//!   under the agent's signature, and a guard cannot change them.
//! - [`placement_problem`]: a `job` part may sit only on the first grant of a
//!   chain. A later grant that adds one, or carries another, is refused by the
//!   signer and by the verifier (`job_card_misplaced`).
//! - [`check`] is the guard's job step: which lines a call matches, and what
//!   the counter must take for it. [`answer`] turns the counter's reply into
//!   the guard's decision and its words.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeSet;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::attenuation::resource_within;
use crate::error::{CoreError, Result};
use crate::jcs;
use crate::rule_request::{object, rule_name, unknown_rule, with_secrets};

/// The one format this build reads.
pub const FORMAT: u64 = 1;
/// The most lines one card may hold.
pub const MAX_LINES: usize = 200;
/// The largest `max` a line may set for calls or different values.
pub const MAX_COUNT: u64 = 100_000;
/// The largest `max` of a total: amounts such as cents add up far past
/// [`MAX_COUNT`], so a total may go up to the largest whole number every
/// language reads exactly.
pub const MAX_TOTAL: u64 = crate::attenuation::MAX_SAFE_INTEGER as u64;
/// The longest title, in characters.
pub const MAX_TITLE: usize = 200;
/// The shortest and longest a card may last, in seconds.
pub const MIN_SECONDS: i64 = 60;
pub const MAX_SECONDS: i64 = 86_400;
/// What every job resource starts with.
pub const RESOURCE_PREFIX: &str = "job:";
/// The argument name a guard adapter uses for the credential. It is never
/// part of a call's arguments.
pub const CREDENTIAL_ARG: &str = "credential";
/// The most devices that count on their own under one card.
pub const MAX_ALONE: usize = 64;
/// The most guards a card names in `watchedBy`.
pub const MAX_WATCHERS: usize = 16;
/// The most steps in a card's `offline` list.
pub const MAX_OFFLINE_STEPS: usize = 8;
/// How long a job pass lasts, in seconds. A pass that lasts longer is refused.
pub const JOB_PASS_SECONDS: i64 = 30;
/// How far a job pass's time may be from the guard's clock, in seconds. The
/// guard's own clock skew setting does not widen it.
pub const JOB_SKEW_SECONDS: i64 = 5;
/// The most `where` rules on one line, and values in one `oneOf`.
const MAX_WHERES: usize = 16;
const MAX_ONE_OF: usize = 64;
/// The longest action or argument name, and the longest `within` path.
const MAX_NAME: usize = 128;
const MAX_PATH: usize = 1024;
/// The largest JCS form of one pinned value.
const MAX_VALUE_BYTES: usize = 4096;

// The fixed words of a job refusal, the same in every language. Each is a
// refusal code, and the guard's `reason` is the text beside it.
pub const CODE_OUTSIDE: &str = "job_outside";
pub const CODE_FULL: &str = "job_full";
pub const CODE_ASK: &str = "job_ask";
pub const CODE_ARGUMENTS: &str = "job_arguments_mismatch";
pub const CODE_NO_CARD: &str = "job_no_card";
pub const CODE_MISPLACED: &str = "job_card_misplaced";
pub const CODE_WRONG_STORE: &str = "job_wrong_store";
pub const CODE_UNAVAILABLE: &str = "job_store_unavailable";
pub const CODE_STOPPED: &str = "job_stopped";
pub const CODE_ALREADY_USED: &str = "job_already_used";
pub const CODE_PASS_MISSING: &str = "job_pass_missing";
pub const CODE_PASS_WRONG_VITALS: &str = "job_pass_wrong_vitals";
pub const CODE_PASS_STALE: &str = "job_pass_stale";
pub const CODE_PROOF_MISSING: &str = "job_session_proof_missing";
pub const CODE_PROOF_INVALID: &str = "job_session_proof_invalid";
pub const CODE_PAUSED: &str = "job_paused";
pub const CODE_FROZEN: &str = "job_frozen";

/// Every code, sorted.
pub const CODES: &[&str] = &[
    CODE_ALREADY_USED,
    CODE_ARGUMENTS,
    CODE_ASK,
    CODE_MISPLACED,
    CODE_FROZEN,
    CODE_FULL,
    CODE_NO_CARD,
    CODE_OUTSIDE,
    CODE_PASS_MISSING,
    CODE_PASS_STALE,
    CODE_PASS_WRONG_VITALS,
    CODE_PAUSED,
    CODE_PROOF_INVALID,
    CODE_PROOF_MISSING,
    CODE_STOPPED,
    CODE_UNAVAILABLE,
    CODE_WRONG_STORE,
];

/// The guard's `reason` for each code.
pub fn reason_for(code: &str) -> &'static str {
    match code {
        CODE_OUTSIDE => "outside the job card",
        CODE_FULL => "job limit reached",
        CODE_ASK => "needs the owner's approval",
        CODE_ARGUMENTS => "arguments do not match the credential",
        CODE_NO_CARD => "no job card",
        CODE_MISPLACED => "job card in the wrong place",
        CODE_WRONG_STORE => "job counted elsewhere",
        CODE_UNAVAILABLE => "job counter unavailable",
        CODE_STOPPED => "job stopped",
        CODE_ALREADY_USED => "call already counted",
        CODE_PASS_MISSING => "no job pass",
        CODE_PASS_WRONG_VITALS => "job pass from the wrong vitals",
        CODE_PASS_STALE => "job pass out of date",
        CODE_PROOF_MISSING => "no session proof",
        CODE_PROOF_INVALID => "session proof does not hold",
        CODE_PAUSED => "agent paused",
        CODE_FROZEN => "agent frozen",
        _ => "outside the job card",
    }
}

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

// ---------------------------------------------------------------------------
// The card
// ---------------------------------------------------------------------------

/// What a `where` rule asks of one argument.
#[derive(Clone, Debug, PartialEq)]
pub enum Rule {
    /// A path that equals this one or sits under it at a `/`.
    Within(String),
    /// Exactly this JSON value (compared as JCS bytes).
    Value(Value),
    /// One of these JSON values.
    OneOf(Vec<Value>),
}

/// Which group a line is in, and what it counts.
#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    /// Allowed, and not counted.
    Free,
    /// At most `max` calls for the whole family.
    Calls { max: u64 },
    /// At most `max` different values of one argument.
    Different { argument: String, max: u64 },
    /// The argument's amounts add up to at most `max`.
    Total { argument: String, max: u64 },
    /// Each call needs the owner's yes.
    Ask,
}

impl Kind {
    fn prefix(&self) -> char {
        match self {
            Kind::Free => 'f',
            Kind::Ask => 'a',
            _ => 'l',
        }
    }

    /// The word the counter uses for what it keeps.
    pub fn take_kind(&self) -> &'static str {
        match self {
            Kind::Free => "free",
            Kind::Calls { .. } => "calls",
            Kind::Different { .. } => "different",
            Kind::Total { .. } => "total",
            Kind::Ask => "ask",
        }
    }

    pub fn limit(&self) -> Option<u64> {
        match self {
            Kind::Calls { max } | Kind::Different { max, .. } | Kind::Total { max, .. } => {
                Some(*max)
            }
            _ => None,
        }
    }
}

/// One line of a card.
#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    pub id: String,
    pub action: String,
    /// The argument rules, in the card's order (sorted by name).
    pub wheres: Vec<(String, Rule)>,
    pub kind: Kind,
    /// The parts of a limited line's limit given out to devices that count on
    /// their own (store id, its share), sorted by store id. The card's own
    /// store counts what is left.
    pub shares: Vec<(String, u64)>,
}

/// A card's `policy.job`, read.
#[derive(Clone, Debug, PartialEq)]
pub struct Card {
    pub title: String,
    pub lines: Vec<Line>,
    /// The id of the store that counts this card: the hub, which every
    /// device that is online counts at.
    pub store: String,
    /// The stores that count on their own, each only its share of a line and
    /// never at the hub (sorted, at most [`MAX_ALONE`]).
    pub alone: Vec<String>,
    /// The vitals service that counts this card and gives its job passes,
    /// when the card is counted at one (`countedAt.vitals`). `store` is then
    /// that same DID.
    pub vitals: Option<String>,
    /// The post-quantum keys of that service (`countedAt.vitalsKeys`), in the
    /// form of a grant's `delegateeKeys`. Only beside a did:key in `vitals`.
    pub vitals_keys: Option<Value>,
    /// The guards whose reports the vitals hears (sorted, at most
    /// [`MAX_WATCHERS`]). Only on a card counted at a vitals.
    pub watched_by: Vec<String>,
    /// What still runs while the vitals cannot be reached: from `after`
    /// seconds on, only these lines. Only on a card counted at a vitals.
    pub offline: Vec<Offline>,
    /// The owner's ML-DSA public key, as a Multikey, when the owner signs
    /// with one. The card then carries two proofs, Ed25519 and ML-DSA, and
    /// so must every yes and stop for it.
    pub mldsa: Option<String>,
}

/// Where a card names its owner's ML-DSA key (`policy.job`).
pub const CARD_MLDSA_MEMBER: &str = "mldsaPublicKey";

/// Where a card names the post-quantum keys of its vitals service
/// (`policy.job.countedAt`).
pub const VITALS_KEYS_MEMBER: &str = "vitalsKeys";

/// Why a card is refused that names another key for its vitals service than
/// the one this server was given for it.
pub const REASON_VITALS_KEY_MISMATCH: &str = "job_vitals_key_mismatch";

/// `countedAt.vitalsKeys` beside `countedAt.vitals`.
fn read_vitals_keys(value: Option<&Value>, vitals: Option<&str>) -> Result<Option<Value>> {
    let Some(value) = value else {
        return Ok(None);
    };
    match vitals.and_then(|did| crate::delegatee_keys::keys_for(did, value)) {
        Some(_) => Ok(Some(value.clone())),
        None => Err(bad(
            "\"countedAt.vitalsKeys\" holds the \"mldsa\" key, the \"slhdsa128\" key, or both, of a \
             vitals service that is a did:key, as Multikey text (u...)",
        )),
    }
}

/// The vitals service a card body names: its DID, or its line
/// ([`crate::delegatee_keys::read_line`]) with the keys the card then names.
pub(crate) fn read_vitals(value: &Value) -> Result<(String, Option<Value>)> {
    let line = value
        .as_str()
        .and_then(|text| crate::delegatee_keys::read_agent(text).ok());
    match line {
        Some((did, keys)) if vitals_did_ok(&did) => Ok((did, keys)),
        _ => Err(bad(
            "\"vitals\" must be the vitals service's DID (a did:key with an Ed25519 key, or a \
             did:web), or its line: the did:key, =, and its post-quantum keys",
        )),
    }
}

/// The post-quantum keys with which a vitals service signs under a card, and
/// who named them.
#[derive(Clone, Debug, PartialEq)]
pub struct VitalsKeys {
    /// The service (`countedAt.vitals`).
    pub vitals: String,
    /// Its keys. `by` is the card's owner when one of them comes from the card
    /// alone, and empty when this server was given all of them. None: nobody
    /// named any.
    pub keys: Option<crate::delegatee_keys::DelegateeKeys>,
}

/// The post-quantum keys of the vitals service that `card` is counted at.
///
/// `card` is a job card that has verified, with every key this server holds
/// for its owner. `owner_mldsa` is the owner's ML-DSA key that this server had
/// before it read the card (a pin, or a published document), and `given` the
/// keys it has for the service itself.
///
/// * A key this server was given for the service stands first. When the card
///   names another, the answer is `Err(`[`REASON_VITALS_KEY_MISMATCH`]`)`.
/// * A key on the card counts only when the owner signed the card with an
///   ML-DSA key this server already had. The key a card names for its own
///   owner is no such key.
/// * Nothing else names a key for the service: no pass, no answer of the
///   service, no grant below the card.
///
/// `Ok(None)` when the card is not counted at a vitals service.
pub fn vitals_keys(
    card: &Value,
    owner_mldsa: Option<&[u8]>,
    given: &crate::delegatee_keys::DelegateeKeys,
) -> Result<core::result::Result<Option<VitalsKeys>, &'static str>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); card);
    let read = Card::read(job_of(card).ok_or_else(|| bad("this is not a job card"))?)?;
    let Some(vitals) = read.vitals else {
        return Ok(Ok(None));
    };
    let suites = crate::hybrid::proof_suites(card);
    let signed = suites.iter().any(|s| s.mldsa_level().is_some());
    let known = match (&read.mldsa, owner_mldsa) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(own), Some(key)) => {
            crate::decision::mldsa_key_from_json(&json!(own)).as_deref() == Some(key)
        }
    };
    let named = match &read.vitals_keys {
        Some(members) if signed && known && !is_under_another(card) => {
            crate::delegatee_keys::keys_for(&vitals, members)
        }
        _ => None,
    };
    let mut keys = given.clone();
    if let Some(named) = named {
        if crate::delegatee_keys::differ(given.mldsa.as_ref(), &named.mldsa)
            || crate::delegatee_keys::differ(given.slhdsa128.as_ref(), &named.slhdsa128)
        {
            return Ok(Err(REASON_VITALS_KEY_MISMATCH));
        }
        let adds = (keys.mldsa.is_none() && named.mldsa.is_some())
            || (keys.slhdsa128.is_none() && named.slhdsa128.is_some());
        if adds {
            keys.by = issuer_of(card).unwrap_or_default();
        }
        keys.mldsa = keys.mldsa.or(named.mldsa);
        keys.slhdsa128 = keys.slhdsa128.or(named.slhdsa128);
    }
    let some = keys.mldsa.is_some() || keys.slhdsa128.is_some();
    Ok(Ok(Some(VitalsKeys {
        vitals,
        keys: some.then_some(keys),
    })))
}

/// `job.vitalsKeys`: `{card, ownerMldsaPublicKey?, given?}` to `{vitals,
/// keys, namedBy}` or `{problem}`: [`vitals_keys`] for a host that checks a
/// card itself. `given` is `{mldsa?, slhdsa128?}`, as Multikey text. `keys` is
/// in that form too, or null, and `namedBy` is the card's owner when one of
/// them comes from the card alone. `vitals` is null for a card counted elsewhere.
fn vitals_keys_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "card", "ownerMldsaPublicKey", "given"])?;
    let owner = match m.get("ownerMldsaPublicKey") {
        None | Some(Value::Null) => None,
        Some(key) => Some(
            crate::decision::mldsa_key_from_json(key)
                .ok_or_else(|| bad("\"ownerMldsaPublicKey\" must be an ML-DSA Multikey"))?,
        ),
    };
    let given = match m.get("given") {
        None | Some(Value::Null) => Default::default(),
        Some(keys) => crate::delegatee_keys::given_keys(keys).ok_or_else(|| {
            bad("\"given\" holds \"mldsa\", \"slhdsa128\", or both, as Multikey text")
        })?,
    };
    let card = m.get("card").unwrap_or(&Value::Null);
    Ok(match vitals_keys(card, owner.as_deref(), &given)? {
        Err(problem) => json!({ "problem": problem }),
        Ok(None) => json!({"vitals": null, "keys": null, "namedBy": null}),
        Ok(Some(found)) => {
            let by = found.keys.as_ref().map(|k| k.by.as_str());
            json!({
                "vitals": found.vitals,
                "keys": found.keys.as_ref().map(crate::delegatee_keys::members_of).transpose()?,
                "namedBy": by.filter(|by| !by.is_empty()),
            })
        }
    })
}

/// `job.heldVitalsKeys`: `{card}` to `{vitals, keys}`, the vitals service a
/// job card names (`countedAt.vitals`) and the keys it names beside it
/// (`countedAt.vitalsKeys`, or null). This is for the agent that holds the
/// card and sends heartbeats to that service: it takes its own card's word
/// for the service's keys, as it takes the service's DID from it. A server
/// that checks a card it was given uses `job.vitalsKeys`, which counts a key
/// on the card only under the owner's known ML-DSA key.
fn held_vitals_keys_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "card"])?;
    let card = m.get("card").unwrap_or(&Value::Null);
    let read = Card::read(job_of(card).ok_or_else(|| bad("this is not a job card"))?)?;
    Ok(json!({"vitals": read.vitals, "keys": read.vitals_keys}))
}

/// The owner's ML-DSA key as a card names it: an ML-DSA Multikey, the form
/// a trust pin takes.
fn read_mldsa(value: Option<&Value>) -> Result<Option<String>> {
    match value {
        None => Ok(None),
        Some(v) => match crate::decision::mldsa_key_from_json(v) {
            Some(_) => Ok(v.as_str().map(String::from)),
            None => Err(bad(format!(
                "\"{CARD_MLDSA_MEMBER}\" must be the owner's ML-DSA public key, as a Multikey"
            ))),
        },
    }
}

/// One step of a card's `offline` list.
#[derive(Clone, Debug, PartialEq)]
pub struct Offline {
    /// Seconds since the last good job pass.
    pub after: u64,
    /// The line ids that may still run, in the card's order.
    pub lines: Vec<String>,
}

/// True for the DID a card may name as its vitals: a `did:key` with an
/// Ed25519 key, or a `did:web`.
pub fn vitals_did_ok(did: &str) -> bool {
    if did.len() > MAX_NAME || has_control(did) || did.contains(char::is_whitespace) {
        return false;
    }
    if did.starts_with("did:key:") {
        return crate::authority_state::did_key_ed25519(did).is_some();
    }
    did.strip_prefix("did:web:")
        .is_some_and(|rest| !rest.is_empty())
}

/// `watchedBy`: 1 to [`MAX_WATCHERS`] guard DIDs, sorted, once each.
pub(crate) fn read_watchers(value: Option<&Value>) -> Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let wrong = || {
        bad(format!(
            "\"watchedBy\" must list 1 to {MAX_WATCHERS} guard DIDs, sorted, each once"
        ))
    };
    let items = value
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= MAX_WATCHERS)
        .ok_or_else(wrong)?;
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        match item.as_str() {
            Some(did) if did.starts_with("did:") && name_ok(did) && !did.contains(' ') => {
                if out.last().is_some_and(|last| last.as_str() >= did) {
                    return Err(wrong());
                }
                out.push(did.into());
            }
            _ => return Err(wrong()),
        }
    }
    Ok(out)
}

/// `offline`: 1 to [`MAX_OFFLINE_STEPS`] steps `{after, lines}`, `after` a
/// whole number of seconds that goes up from step to step, and `lines` the
/// card's line ids, each once.
pub(crate) fn read_offline(value: Option<&Value>, lines: &[Line]) -> Result<Vec<Offline>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let items = value
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= MAX_OFFLINE_STEPS)
        .ok_or_else(|| {
            bad(format!(
                "\"offline\" must hold 1 to {MAX_OFFLINE_STEPS} steps"
            ))
        })?;
    let mut out: Vec<Offline> = Vec::with_capacity(items.len());
    for item in items {
        let step = object(item, &["after", "lines"]).map_err(|_| {
            bad("an \"offline\" step is {\"after\": seconds, \"lines\": [line ids]}")
        })?;
        let after = step
            .get("after")
            .and_then(|a| whole(a, 0, MAX_SECONDS as u64))
            .ok_or_else(|| {
                bad(format!(
                    "\"offline\" \"after\" must be a whole number of seconds from 0 to {MAX_SECONDS}"
                ))
            })?;
        if out.last().is_some_and(|last| last.after >= after) {
            return Err(bad("the \"offline\" steps must go up in \"after\""));
        }
        let ids = step
            .get("lines")
            .and_then(Value::as_array)
            .ok_or_else(|| bad("an \"offline\" step lists the card's line ids in \"lines\""))?;
        let mut kept: Vec<String> = Vec::with_capacity(ids.len());
        for id in ids {
            match id.as_str() {
                Some(id) if lines.iter().any(|l| l.id == id) => {
                    if kept.iter().any(|k| k == id) {
                        return Err(bad(format!("an \"offline\" step lists {id} twice")));
                    }
                    kept.push(id.into());
                }
                Some(id) => {
                    return Err(bad(format!(
                        "an \"offline\" step names {id}, which is not a line on the card"
                    )))
                }
                None => return Err(bad("an \"offline\" step lists line ids")),
            }
        }
        out.push(Offline { after, lines: kept });
    }
    Ok(out)
}

fn has_control(text: &str) -> bool {
    text.chars().any(|c| c.is_control())
}

fn name_ok(text: &str) -> bool {
    !text.is_empty() && text.chars().count() <= MAX_NAME && !has_control(text)
}

/// A whole number from `low` to `high`, never a float or a bool.
fn whole(value: &Value, low: u64, high: u64) -> Option<u64> {
    value.as_u64().filter(|n| (low..=high).contains(n))
}

/// 16 random bytes in base58btc, the form of a card id.
pub(crate) fn id16_ok(text: &str) -> bool {
    bs58::decode(text)
        .into_vec()
        .is_ok_and(|bytes| bytes.len() == 16 && bs58::encode(&bytes).into_string() == text)
}

/// True for a card id: 16 bytes in base58btc.
pub fn card_id_ok(text: &str) -> bool {
    id16_ok(text)
}

/// True for a store id: `st_` and 16 bytes in base58btc.
pub fn store_id_ok(text: &str) -> bool {
    text.strip_prefix("st_").is_some_and(id16_ok)
}

/// True for the id a counter may count under: a store id, or the DID of the
/// vitals service a card is counted at (`countedAt.vitals`), which is that
/// card's store.
pub fn counter_id_ok(text: &str) -> bool {
    store_id_ok(text) || vitals_did_ok(text)
}

/// True for a path a `within` rule cannot hold, or a call cannot use under
/// one. A file tool reads every character of a path as it is, so unlike a URL
/// nothing ends at `?` or `#`: those, `%`, a backslash and control characters
/// are refused anywhere, and so is a `.` or `..` segment anywhere in the text.
///
/// When in doubt it refuses. Outside ASCII only letters, digits and the
/// combining accents (U+0300 to U+036F) may appear: a two-dot leader, a
/// fullwidth full stop or a fraction slash can read as `.`, `..` or `/` to a
/// file system or a tool that normalizes names, so a path holding one is
/// refused before the `..` check rather than trusted after it.
pub fn path_unsafe(path: &str) -> bool {
    path.is_empty()
        || path.chars().any(|c| {
            matches!(c, '?' | '#' | '%' | '\\')
                || c.is_control()
                || (!c.is_ascii() && !c.is_alphanumeric() && !('\u{300}'..='\u{36f}').contains(&c))
        })
        || path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
}

fn read_rule(name: &str, value: &Value) -> Result<Rule> {
    let wrong = || {
        bad(format!(
            "the rule for argument \"{name}\" must be {{\"within\": path}}, {{\"value\": v}} \
             or {{\"oneOf\": [v, ...]}}"
        ))
    };
    let members = value.as_object().ok_or_else(wrong)?;
    if members.len() != 1 {
        return Err(wrong());
    }
    let (kind, inner) = members.iter().next().ok_or_else(wrong)?;
    let small = |v: &Value| jcs::canonicalize(v).len() <= MAX_VALUE_BYTES;
    match kind.as_str() {
        "within" => {
            let path = inner.as_str().ok_or_else(wrong)?;
            if path.chars().count() > MAX_PATH || path_unsafe(path) {
                return Err(bad(format!(
                    "the path for argument \"{name}\" must be a plain path with no \".\" or \
                     \"..\" part, and no ?, #, %, backslash, control character or \
                     non-ASCII sign"
                )));
            }
            Ok(Rule::Within(path.into()))
        }
        "value" if small(inner) => Ok(Rule::Value(inner.clone())),
        "oneOf" => {
            let values = inner.as_array().ok_or_else(wrong)?;
            if values.is_empty() || values.len() > MAX_ONE_OF || !values.iter().all(small) {
                return Err(bad(format!(
                    "\"oneOf\" for argument \"{name}\" must hold 1 to {MAX_ONE_OF} values"
                )));
            }
            Ok(Rule::OneOf(values.clone()))
        }
        _ => Err(wrong()),
    }
}

fn read_wheres(value: Option<&Value>) -> Result<Vec<(String, Rule)>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let members = value
        .as_object()
        .filter(|m| !m.is_empty() && m.len() <= MAX_WHERES)
        .ok_or_else(|| {
            bad(format!(
                "\"where\" must be an object of 1 to {MAX_WHERES} argument rules"
            ))
        })?;
    let mut wheres = Vec::with_capacity(members.len());
    for (name, rule) in members {
        if !name_ok(name) || name == CREDENTIAL_ARG {
            return Err(bad(format!(
                "\"{name}\" cannot be an argument name on a job card"
            )));
        }
        wheres.push((name.clone(), read_rule(name, rule)?));
    }
    wheres.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(wheres)
}

fn argument_name(value: &Value, what: &str) -> Result<String> {
    match value.as_str() {
        Some(name) if name_ok(name) && name != CREDENTIAL_ARG => Ok(name.into()),
        _ => Err(bad(format!("\"{what}\" must name an argument"))),
    }
}

fn read_kind(members: &Map<String, Value>) -> Result<Kind> {
    let max = members.get("max");
    let different = members.get("different");
    let total = members.get("total");
    let count_to = |v: &Value, high: u64| {
        whole(v, 1, high)
            .ok_or_else(|| bad(format!("\"max\" must be a whole number from 1 to {high}")))
    };
    let count = |v: &Value| count_to(v, MAX_COUNT);
    if let Some(ask) = members.get("ask") {
        if ask != &Value::Bool(true) {
            return Err(bad("\"ask\" must be true, or left out"));
        }
        if max.is_some() || different.is_some() || total.is_some() {
            return Err(bad(
                "an ask-first line has no \"max\", \"different\" or \"total\"",
            ));
        }
        return Ok(Kind::Ask);
    }
    if let Some(total) = total {
        if max.is_some() || different.is_some() {
            return Err(bad(
                "a line with \"total\" has no \"max\" or \"different\" of its own",
            ));
        }
        let parts = object(total, &["argument", "max"])
            .map_err(|_| bad("\"total\" must be {\"argument\": name, \"max\": n}"))?;
        let argument = argument_name(
            parts.get("argument").unwrap_or(&Value::Null),
            "total.argument",
        )?;
        let max = count_to(parts.get("max").unwrap_or(&Value::Null), MAX_TOTAL)?;
        return Ok(Kind::Total { argument, max });
    }
    match (max, different) {
        (Some(max), None) => Ok(Kind::Calls { max: count(max)? }),
        (Some(max), Some(different)) => Ok(Kind::Different {
            argument: argument_name(different, "different")?,
            max: count(max)?,
        }),
        (None, Some(_)) => Err(bad("a line with \"different\" needs a \"max\"")),
        (None, None) => Ok(Kind::Free),
    }
}

const LINE_KEYS: &[&str] = &[
    "id",
    "action",
    "where",
    "different",
    "max",
    "total",
    "ask",
    "shares",
];

/// A limited line's `shares`: `{store id: n}`, each a store that counts on its
/// own, adding up to no more than the line's limit.
fn read_shares(value: Option<&Value>, kind: &Kind) -> Result<Vec<(String, u64)>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Some(limit) = kind.limit() else {
        return Err(bad("only a limited line gives out \"shares\""));
    };
    let members = value
        .as_object()
        .filter(|m| !m.is_empty() && m.len() <= MAX_ALONE)
        .ok_or_else(|| {
            bad(format!(
                "\"shares\" must be {{store id: n}} for 1 to {MAX_ALONE} stores"
            ))
        })?;
    let mut out = Vec::with_capacity(members.len());
    let mut sum: u64 = 0;
    for (store, n) in members {
        if !store_id_ok(store) {
            return Err(bad(
                "a share names a store id: \"st_\" and 16 bytes in base58",
            ));
        }
        let n = whole(n, 0, limit)
            .ok_or_else(|| bad(format!("a share is a whole number from 0 to {limit}")))?;
        sum = sum.saturating_add(n);
        out.push((store.clone(), n));
    }
    if sum > limit {
        return Err(bad(format!(
            "the shares add up to {sum}, more than the line's limit of {limit}"
        )));
    }
    out.sort();
    Ok(out)
}

impl Line {
    /// One line. `id` is the line's id when the card names none (a body
    /// being issued); a card names every one.
    fn read(value: &Value, id: Option<String>) -> Result<Line> {
        let members = object(value, LINE_KEYS)
            .map_err(|_| bad(format!("a job line holds only: {}", LINE_KEYS.join(", "))))?;
        let action = match members.get("action").and_then(Value::as_str) {
            Some(action) if name_ok(action) => action.to_string(),
            _ => return Err(bad("every job line names its \"action\"")),
        };
        let kind = read_kind(members)?;
        let wheres = read_wheres(members.get("where"))?;
        let shares = read_shares(members.get("shares"), &kind)?;
        let id = match (members.get("id"), id) {
            (Some(Value::String(id)), None) => id.clone(),
            (None, Some(id)) => id,
            (Some(_), Some(_)) => return Err(bad("a card body names no line ids")),
            _ => return Err(bad("every line on a card has an \"id\"")),
        };
        let mut chars = id.chars();
        let digits: String = chars.clone().skip(1).collect();
        let well_formed = chars.next() == Some(kind.prefix())
            && !digits.is_empty()
            && digits.len() <= 4
            && !digits.starts_with('0')
            && digits.bytes().all(|b| b.is_ascii_digit());
        if !well_formed {
            return Err(bad(format!(
                "line id \"{id}\" must be \"{}\" and a number, for this kind of line",
                kind.prefix()
            )));
        }
        Ok(Line {
            id,
            action,
            wheres,
            kind,
            shares,
        })
    }

    /// The line as the card writes it.
    pub fn to_json(&self) -> Value {
        let mut out = Map::new();
        out.insert("id".into(), json!(self.id));
        out.insert("action".into(), json!(self.action));
        if !self.wheres.is_empty() {
            let mut wheres = Map::new();
            for (name, rule) in &self.wheres {
                let rule = match rule {
                    Rule::Within(path) => json!({ "within": path }),
                    Rule::Value(v) => json!({ "value": v }),
                    Rule::OneOf(values) => json!({ "oneOf": values }),
                };
                wheres.insert(name.clone(), rule);
            }
            out.insert("where".into(), Value::Object(wheres));
        }
        match &self.kind {
            Kind::Free => {}
            Kind::Calls { max } => {
                out.insert("max".into(), json!(max));
            }
            Kind::Different { argument, max } => {
                out.insert("different".into(), json!(argument));
                out.insert("max".into(), json!(max));
            }
            Kind::Total { argument, max } => {
                out.insert("total".into(), json!({ "argument": argument, "max": max }));
            }
            Kind::Ask => {
                out.insert("ask".into(), json!(true));
            }
        }
        if !self.shares.is_empty() {
            let shares: Map<String, Value> = self
                .shares
                .iter()
                .map(|(store, n)| (store.clone(), json!(n)))
                .collect();
            out.insert("shares".into(), Value::Object(shares));
        }
        Value::Object(out)
    }

    /// What this line may count at `store`: the store's share when it counts
    /// on its own (none given is 0), else what the shares leave for the hub.
    pub fn limit_at(&self, alone: Option<&str>) -> Option<u64> {
        let limit = self.kind.limit()?;
        Some(match alone {
            Some(store) => self
                .shares
                .iter()
                .find(|(s, _)| s == store)
                .map_or(0, |(_, n)| *n),
            None => limit - self.shares.iter().map(|(_, n)| n).sum::<u64>(),
        })
    }
}

/// The stores a card's `countedAt.alone` names: a sorted list of store ids,
/// none of them the hub.
fn read_alone(value: Option<&Value>, hub: &str) -> Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let items = value
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= MAX_ALONE)
        .ok_or_else(|| {
            bad(format!(
                "\"countedAt.alone\" must list 1 to {MAX_ALONE} store ids"
            ))
        })?;
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        match item.as_str() {
            Some(store) if store_id_ok(store) && store != hub => out.push(store.into()),
            Some(store) if store == hub => {
                return Err(bad(
                    "the card's own store counts for every device online, so it cannot also \
                     count on its own",
                ))
            }
            _ => return Err(bad("\"countedAt.alone\" lists store ids")),
        }
    }
    let mut sorted = out.clone();
    sorted.sort();
    sorted.dedup();
    if sorted != out {
        return Err(bad("\"countedAt.alone\" lists each store once, sorted"));
    }
    Ok(out)
}

/// Each device counts in one way: a store with a share counts on its own and
/// is listed in `alone`, and the hub never has a share.
fn shares_fit(lines: &[Line], hub: &str, alone: &[String]) -> Result<()> {
    for line in lines {
        for (store, _) in &line.shares {
            if store == hub {
                return Err(bad(
                    "the card's own store gets what the shares leave, never a share of its own",
                ));
            }
            if !alone.contains(store) {
                return Err(bad(format!(
                    "line {} gives a share to {store}, which the card does not list as \
                     counting on its own",
                    line.id
                )));
            }
        }
    }
    Ok(())
}

fn read_title(value: Option<&Value>) -> Result<String> {
    match value.and_then(Value::as_str) {
        Some(title)
            if !title.trim().is_empty()
                && title.chars().count() <= MAX_TITLE
                && !has_control(title) =>
        {
            Ok(title.into())
        }
        _ => Err(bad(format!(
            "\"title\" must be text of 1 to {MAX_TITLE} characters on one line"
        ))),
    }
}

fn read_lines(value: Option<&Value>, numbered: bool) -> Result<Vec<Line>> {
    let lines = value
        .and_then(Value::as_array)
        .filter(|l| !l.is_empty() && l.len() <= MAX_LINES)
        .ok_or_else(|| bad(format!("\"lines\" must hold 1 to {MAX_LINES} lines")))?;
    let mut out = Vec::with_capacity(lines.len());
    let mut counts = [0usize; 3];
    for line in lines {
        let id = if numbered {
            None
        } else {
            // A body: number the lines in order, per group.
            let kind = read_kind(
                line.as_object()
                    .ok_or_else(|| bad("a line must be an object"))?,
            )?;
            let slot = match kind.prefix() {
                'f' => 0,
                'l' => 1,
                _ => 2,
            };
            counts[slot] += 1;
            Some(format!("{}{}", kind.prefix(), counts[slot]))
        };
        out.push(Line::read(line, id)?);
    }
    let mut seen = BTreeSet::new();
    if !out.iter().all(|l| seen.insert(l.id.clone())) {
        return Err(bad("two lines on the card have the same id"));
    }
    Ok(out)
}

impl Card {
    /// Read a card's `policy.job` strictly.
    pub fn read(value: &Value) -> Result<Card> {
        crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); value);
        let members = object(
            value,
            &[
                "format",
                "title",
                "lines",
                "countedAt",
                "watchedBy",
                "offline",
                CARD_MLDSA_MEMBER,
            ],
        )
        .map_err(|_| {
            bad("a job card holds only: format, title, lines, countedAt, watchedBy, offline, mldsaPublicKey")
        })?;
        if members.get("format").and_then(Value::as_u64) != Some(FORMAT) {
            return Err(bad(
                "this job card's \"format\" is not 1, the one this build reads",
            ));
        }
        let title = read_title(members.get("title"))?;
        let lines = read_lines(members.get("lines"), true)?;
        let counted = members
            .get("countedAt")
            .ok_or_else(|| bad("a job card names where it is counted (\"countedAt\")"))?;
        let at = object(counted, &["store", "vitals", VITALS_KEYS_MEMBER, "alone"]).map_err(|_| {
            bad("\"countedAt\" must be {\"store\": id, \"alone\"?: [ids]} or {\"vitals\": DID, \"vitalsKeys\"?: {...}, \"alone\"?: [ids]}")
        })?;
        let (store, vitals) = match (at.get("store"), at.get("vitals")) {
            (Some(store), None) => match store.as_str() {
                Some(store) if store_id_ok(store) => (store.to_string(), None),
                _ => {
                    return Err(bad(
                        "\"countedAt.store\" must be \"st_\" and 16 bytes in base58",
                    ))
                }
            },
            (None, Some(vitals)) => match vitals.as_str() {
                Some(did) if vitals_did_ok(did) => (did.to_string(), Some(did.to_string())),
                _ => {
                    return Err(bad(
                        "\"countedAt.vitals\" must be the vitals service's DID: a did:key with an Ed25519 key, or a did:web",
                    ))
                }
            },
            _ => {
                return Err(bad(
                    "\"countedAt\" names one counter: \"store\" or \"vitals\"",
                ))
            }
        };
        let vitals_keys = read_vitals_keys(at.get(VITALS_KEYS_MEMBER), vitals.as_deref())?;
        let alone = read_alone(at.get("alone"), &store)?;
        shares_fit(&lines, &store, &alone)?;
        let watched_by = read_watchers(members.get("watchedBy"))?;
        let offline = read_offline(members.get("offline"), &lines)?;
        if vitals.is_none() && (!watched_by.is_empty() || !offline.is_empty()) {
            return Err(bad(
                "\"watchedBy\" and \"offline\" are for a card counted at a vitals service (\"countedAt.vitals\")",
            ));
        }
        Ok(Card {
            title,
            lines,
            store,
            alone,
            vitals,
            vitals_keys,
            watched_by,
            offline,
            mldsa: read_mldsa(members.get(CARD_MLDSA_MEMBER))?,
        })
    }

    /// The card as `policy.job` writes it.
    pub fn to_json(&self) -> Value {
        let mut out = json!({
            "format": FORMAT,
            "title": self.title,
            "lines": self.lines.iter().map(Line::to_json).collect::<Vec<_>>(),
            "countedAt": self.counted_at(),
        });
        if !self.watched_by.is_empty() {
            out["watchedBy"] = json!(self.watched_by);
        }
        if !self.offline.is_empty() {
            out["offline"] = Value::Array(
                self.offline
                    .iter()
                    .map(|s| json!({"after": s.after, "lines": s.lines}))
                    .collect(),
            );
        }
        if let Some(key) = &self.mldsa {
            out[CARD_MLDSA_MEMBER] = json!(key);
        }
        out
    }

    /// `countedAt`: the hub (a store or a vitals service), and the stores
    /// that count on their own.
    fn counted_at(&self) -> Value {
        let mut at = match &self.vitals {
            Some(did) => json!({"vitals": did}),
            None => json!({"store": self.store}),
        };
        if let Some(keys) = &self.vitals_keys {
            at[VITALS_KEYS_MEMBER] = keys.clone();
        }
        if !self.alone.is_empty() {
            at["alone"] = json!(self.alone);
        }
        at
    }

    /// Every action on the card, sorted, once each.
    pub fn actions(&self) -> Vec<String> {
        let set: BTreeSet<&str> = self.lines.iter().map(|l| l.action.as_str()).collect();
        set.into_iter().map(String::from).collect()
    }

    /// The line with this id.
    pub fn line(&self, id: &str) -> Option<&Line> {
        self.lines.iter().find(|l| l.id == id)
    }
}

/// `policy.job` of a grant, when it has one.
pub fn job_of(grant: &Value) -> Option<&Value> {
    crate::nesting::deep_guard!(None; grant);
    grant
        .get("credentialSubject")
        .and_then(|s| s.get("intent"))
        .and_then(|i| i.get("policy"))
        .and_then(|p| p.get("job"))
}

// ---------------------------------------------------------------------------
// Issuing a card
// ---------------------------------------------------------------------------

/// A card body, as the suggester or the YAML gives it: `{title, endsIn,
/// lines}` with no line ids. Its lines and how long it lasts.
pub fn read_body(body: &Value) -> Result<(String, i64, Vec<Line>)> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); body);
    let members = object(
        body,
        &[
            "title",
            "endsIn",
            "lines",
            "alone",
            "vitals",
            "watchedBy",
            "offline",
        ],
    )
    .map_err(|_| {
        bad("a card body holds only: title, endsIn, lines, alone, vitals, watchedBy, offline")
    })?;
    let title = read_title(members.get("title"))?;
    let ends_in = members
        .get("endsIn")
        .and_then(Value::as_i64)
        .filter(|s| (MIN_SECONDS..=MAX_SECONDS).contains(s))
        .ok_or_else(|| {
            bad(format!(
                "\"endsIn\" must be a whole number of seconds from {MIN_SECONDS} to {MAX_SECONDS}"
            ))
        })?;
    let lines = read_lines(members.get("lines"), false)?;
    Ok((title, ends_in, lines))
}

/// The intent the owner signs for a card body, and its window. `agent_did` is
/// the agent's DID, or its line ([`crate::delegatee_keys::read_line`]): the
/// card then names the agent's post-quantum keys. The body's `vitals` takes a
/// DID or a line in the same way. Nothing here reads the clock
/// or draws a number: the same inputs give the same bytes.
pub fn issue(
    body: &Value,
    card_id: &str,
    store_id: &str,
    now_iso: &str,
    owner_did: &str,
    agent_did: &str,
    target: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); body);
    issue_signed_by(
        body, card_id, store_id, now_iso, owner_did, agent_did, target, None,
    )
}

/// [`issue`] for an owner who signs with an ML-DSA key too: the card names
/// that key (`mldsa`, a Multikey), so the owner signs it with both proofs,
/// and every yes and stop for it carries both as well.
#[allow(clippy::too_many_arguments)]
pub fn issue_signed_by(
    body: &Value,
    card_id: &str,
    store_id: &str,
    now_iso: &str,
    owner_did: &str,
    agent_did: &str,
    target: &str,
    mldsa: Option<&str>,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); body);
    let (title, ends_in, lines) = read_body(body)?;
    // The devices that count on their own: those the body lists, and every
    // store a line gives a share to.
    let mut alone: Vec<String> = match body.get("alone") {
        None => Vec::new(),
        Some(list) => list
            .as_array()
            .ok_or_else(|| bad("\"alone\" lists store ids"))?
            .iter()
            .map(|s| {
                s.as_str()
                    .map(String::from)
                    .ok_or_else(|| bad("\"alone\" lists store ids"))
            })
            .collect::<Result<_>>()?,
    };
    alone.extend(
        lines
            .iter()
            .flat_map(|l| l.shares.iter().map(|(s, _)| s.clone())),
    );
    alone.sort();
    alone.dedup();
    if !card_id_ok(card_id) {
        return Err(bad("\"cardId\" must be 16 bytes in base58"));
    }
    if !store_id_ok(store_id) {
        return Err(bad("\"storeId\" must be \"st_\" and 16 bytes in base58"));
    }
    let (agent_did, agent_keys) = crate::delegatee_keys::read_agent(agent_did)?;
    if !name_ok(owner_did) || !name_ok(&agent_did) || owner_did.len() > 4096 {
        return Err(bad("\"ownerDid\" and \"agentDid\" must be DIDs"));
    }
    if owner_did == agent_did {
        return Err(bad(
            "the owner and the agent are one identity. A job card is signed by the owner \
             for another identity: give the agent its own",
        ));
    }
    if target.is_empty() || has_control(target) || target.chars().count() > MAX_PATH {
        return Err(bad("\"target\" must be the guard's target, as text"));
    }
    let from = crate::time::iso_to_epoch_seconds(now_iso)?;
    // A card counted at a vitals service names it, and the vitals is the
    // counter: the owner's own store id is not on the card.
    let (vitals, vitals_keys) = match body.get("vitals") {
        None => (None, None),
        Some(named) => {
            let (did, keys) = read_vitals(named)?;
            (Some(did), keys)
        }
    };
    let watched_by = match body.get("watchedBy") {
        None => Vec::new(),
        Some(list) => {
            let mut dids: Vec<Value> = list
                .as_array()
                .ok_or_else(|| bad("\"watchedBy\" lists guard DIDs"))?
                .clone();
            dids.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            dids.dedup();
            read_watchers(Some(&Value::Array(dids)))?
        }
    };
    let offline = read_offline(body.get("offline"), &lines)?;
    let card = Card {
        title,
        lines,
        store: vitals.clone().unwrap_or_else(|| store_id.into()),
        alone,
        vitals,
        vitals_keys,
        watched_by,
        offline,
        mldsa: read_mldsa(mldsa.map(|k| json!(k)).as_ref())?,
    };
    let job = card.to_json();
    // What is issued reads back as the same card.
    Card::read(&job)?;
    let mut intent = json!({
        "action": card.actions(),
        "target": target,
        "resource": format!("{RESOURCE_PREFIX}{card_id}"),
        "delegatee": agent_did,
        "policy": {"job": job},
    });
    if let Some(keys) = agent_keys {
        intent[crate::delegatee_keys::DELEGATEE_KEYS] = keys;
    }
    Ok(json!({
        "intent": intent,
        "validFrom": crate::time::epoch_seconds_to_iso(from),
        "validUntil": crate::time::epoch_seconds_to_iso(from + ends_in),
        "validSeconds": ends_in,
    }))
}

/// A fresh card id and store id (16 random bytes each, base58btc).
#[cfg(feature = "std")]
pub fn new_ids() -> Result<Value> {
    let mut bytes = [0u8; 32];
    crate::random::fill(&mut bytes).map_err(|_| bad("no random numbers on this computer"))?;
    Ok(json!({
        "cardId": bs58::encode(&bytes[..16]).into_string(),
        "storeId": format!("st_{}", bs58::encode(&bytes[16..]).into_string()),
    }))
}

// ---------------------------------------------------------------------------
// The call resource and the digests
// ---------------------------------------------------------------------------

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// A number the JCS bytes of every language agree on: a whole number that
/// fits 64 bits, or a float. A float that is a whole number past 2^53 is
/// refused, because a whole number that big was rounded on the way here.
fn numbers_ok(value: &Value) -> bool {
    match value {
        Value::Number(n) => {
            n.is_i64()
                || n.is_u64()
                || n.as_f64().is_some_and(|f| {
                    crate::float::fract(f) != 0.0 || f.abs() < 9_007_199_254_740_992.0
                })
        }
        Value::Array(items) => items.iter().all(numbers_ok),
        Value::Object(members) => members.values().all(numbers_ok),
        _ => true,
    }
}

fn arguments_object(arguments: &Value) -> Result<&Map<String, Value>> {
    let members = arguments
        .as_object()
        .ok_or_else(|| bad("a call's arguments must be an object"))?;
    if members.contains_key(CREDENTIAL_ARG) {
        return Err(bad(format!(
            "the argument name \"{CREDENTIAL_ARG}\" is reserved"
        )));
    }
    if !numbers_ok(arguments) {
        return Err(bad(
            "the arguments hold a whole number outside 64 bits. Write such a number as text",
        ));
    }
    if let Some((a, b)) = alike_names(members) {
        return Err(bad(format!(
            "the arguments '{a}' and '{b}' differ only in letter case, and a tool may read either one"
        )));
    }
    Ok(members)
}

/// Two argument names that are the same when letter case is ignored. Some
/// languages (Go's encoding/json, for one) fill one field from any spelling,
/// so a tool could run with the one nobody checked.
fn alike_names(members: &Map<String, Value>) -> Option<(&str, &str)> {
    // In JCS order (UTF-16 code units), so the two names come out the same
    // whatever order the caller wrote them in.
    let mut names: Vec<&str> = members.keys().map(String::as_str).collect();
    names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    let mut seen: crate::collections::HashMap<String, &str> = Default::default();
    for name in names {
        let folded = name.to_uppercase().to_lowercase();
        if let Some(first) = seen.insert(folded, name) {
            return Some((first, name));
        }
    }
    None
}

/// The hex of SHA-256 over the JCS of a call's arguments.
pub fn arguments_hex(arguments: &Value) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); arguments);
    arguments_object(arguments)?;
    Ok(sha256_hex(&jcs::canonicalize(arguments)))
}

/// The resource a call under a card signs: `job:<card id>/sha256:<hex>`.
pub fn call_resource(card_id: &str, arguments: &Value) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); arguments);
    if !card_id_ok(card_id) {
        return Err(bad("\"cardId\" must be 16 bytes in base58"));
    }
    Ok(format!(
        "{RESOURCE_PREFIX}{card_id}/sha256:{}",
        arguments_hex(arguments)?
    ))
}

/// The card id in a job call resource (`job:<card id>/sha256:<hex>`), or in a
/// card's own resource (`job:<card id>`), when it is one.
pub fn card_id_in(resource: &str) -> Option<&str> {
    let rest = resource.strip_prefix(RESOURCE_PREFIX)?;
    let id = rest.split_once('/').map_or(rest, |(id, _)| id);
    card_id_ok(id).then_some(id)
}

/// What one signed call under a card holds: the action, its arguments and
/// the credential, and nothing else.
pub const SIGNED_CALL_MEMBERS: &[&str] = &["action", "arguments", "credential"];

/// The detail of a signed call that is not `{action, arguments, credential}`.
pub const DETAIL_SIGNED_CALL: &str =
    "a signed call holds a tool name, its arguments and a credential, and nothing else";

/// The intent a call under a job card signs, for an agent that holds `chain`
/// (the card first, then each grant down to its own; or the card alone):
/// `{intent: {action, target, resource}, cardId}`.
///
/// The card id comes from the card itself, the target from the grant the
/// agent holds (a `target` given must be that one), and the resource is
/// [`call_resource`] of the arguments. An action that is not on the card, or
/// not in the agent's own grant, is refused here, before anything is signed,
/// in words that name what is allowed. Nothing here reads a key or checks a
/// signature: the guard does that.
pub fn call_intent(
    chain: &[Value],
    action: &str,
    arguments: &Value,
    target: Option<&str>,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); chain, arguments);
    let (Some(root), Some(held)) = (chain.first(), chain.last()) else {
        return Err(bad(
            "this agent holds no job card. Sign calls under the card the owner gave it, or \
             make it with helper() from an agent that holds one",
        ));
    };
    let intent_of = |grant: &Value| {
        grant
            .get("credentialSubject")
            .and_then(|s| s.get("intent"))
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    };
    let Some(job) = job_of(root) else {
        return Err(bad(
            "the first grant this agent holds is not a job card, so it cannot sign a call \
             under one",
        ));
    };
    let card = Card::read(job)?;
    let card_id = intent_of(root)
        .get("resource")
        .and_then(Value::as_str)
        .filter(|r| !r.contains('/'))
        .and_then(card_id_in)
        .map(String::from)
        .ok_or_else(|| bad("the job card's resource is not job:<card id>"))?;
    if action.is_empty() || has_control(action) {
        return Err(bad("the action must be a tool name"));
    }
    let on_card = card.actions();
    if !on_card.iter().any(|a| a == action) {
        return Err(bad(format!(
            "'{action}' is not on this job card. It has: {}",
            on_card.join(", ")
        )));
    }
    let own = intent_of(held);
    let granted: Vec<&str> = match own.get("action") {
        Some(Value::String(a)) => vec![a.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !granted.contains(&action) {
        return Err(bad(format!(
            "this agent's grant does not give it '{action}'. It gives: {}",
            granted.join(", ")
        )));
    }
    let targets: Vec<&str> = match own.get("target") {
        Some(Value::String(t)) => vec![t.as_str()],
        Some(Value::Array(t)) => t.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    let target = match (target, targets.as_slice()) {
        (Some(t), _) if targets.contains(&t) => t,
        (Some(t), _) => {
            return Err(bad(format!(
                "this agent's grant is for {}, not '{t}'. Leave target out to use it",
                quoted_list(&targets)
            )))
        }
        (None, [only]) => only,
        (None, _) => {
            return Err(bad(format!(
                "this agent's grant names {}: give target= to say which",
                quoted_list(&targets)
            )))
        }
    };
    let resource = call_resource(&card_id, arguments)?;
    Ok(json!({
        "intent": {"action": action, "target": target, "resource": resource},
        "cardId": card_id,
    }))
}

/// The card id when `parent` (a grant, or a chain with the root first) is a
/// job card or a grant under one: its resource is `job:<card id>`.
#[cfg(feature = "std")]
pub fn held_card_id(parent: &Value) -> Option<&str> {
    crate::nesting::deep_guard!(None; parent);
    let held = match parent {
        Value::Array(chain) => chain.last()?,
        grant => grant,
    };
    let intent = held.get("credentialSubject")?.get("intent")?;
    let id = intent
        .get("resource")?
        .as_str()?
        .strip_prefix(RESOURCE_PREFIX)?;
    (!id.is_empty() && !id.contains('/')).then_some(id)
}

/// Whether a call is one for the job card a lead keeps after it was given the
/// card once: any other call it signs as it would without a card. `call` names
/// the `resource` it is signed for, which is then on the card, or a tool's
/// `action`, which the card names, with its `target` when the caller gave one.
#[cfg(feature = "std")]
pub fn for_kept_card(card: &Value, call: &Value) -> bool {
    crate::nesting::deep_guard!(false; card, call);
    let Some(id) = held_card_id(card) else {
        return false;
    };
    if let Some(resource) = call["resource"].as_str() {
        let named = resource.strip_prefix(RESOURCE_PREFIX);
        return named.and_then(|r| r.split('/').next()) == Some(id);
    }
    let held = match card {
        Value::Array(chain) => chain.last().unwrap_or(&Value::Null),
        grant => grant,
    };
    let granted = &held["credentialSubject"]["intent"];
    let action = &call["action"];
    let named = match &granted["action"] {
        Value::Array(actions) => actions.contains(action),
        one => action.is_string() && one == action,
    };
    let target = call["target"].as_str().filter(|t| !t.is_empty());
    named && target.map_or(true, |t| granted["target"] == t)
}

#[cfg(feature = "std")]
fn for_kept_card_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "card", "action", "target", "resource"])?;
    let card = m.get("card").unwrap_or(&Value::Null);
    Ok(json!({ "forCard": for_kept_card(card, request) }))
}

/// What a call signed under `parent` acts on when that is a job card or a
/// grant under one: [`call_resource`] of its arguments, whatever a template or
/// a server says. None for any other grant. Every wrapper that signs a call
/// asks here, through `functionCall` and `toolCall`.
///
/// When the card itself is at hand, the guard's job step runs first, so a call
/// the card does not allow is refused before it is signed. The agent's own
/// grant is checked as the call is signed. `takes` is what is known of the
/// arguments the tool takes: see [`Takes`].
#[cfg(feature = "std")]
pub fn card_resource(
    parent: &Value,
    action: &str,
    target: &Value,
    arguments: &Value,
    takes: Takes,
) -> Result<Option<String>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); parent, target, arguments);
    let Some(card_id) = held_card_id(parent) else {
        return Ok(None);
    };
    let resource = call_resource(card_id, arguments)?;
    let chain = match parent {
        Value::Array(chain) => chain.as_slice(),
        grant => core::slice::from_ref(grant),
    };
    if chain.first().and_then(job_of).is_none() {
        // The card is not at hand, only a grant under it.
        let given = arguments_object(arguments)?;
        return match not_taken(&[], action, given, takes) {
            Some(why) => Err(bad(format!("{}: {why}", reason_for(CODE_OUTSIDE)))),
            None => Ok(Some(resource)),
        };
    }
    let links: Vec<Value> = chain
        .iter()
        .map(|grant| json!({ "parentCredential": grant }))
        .collect();
    let intent = json!({"action": action, "target": target, "resource": resource});
    let made = json!({
        "issuer": "did:example:signer",
        "credentialSubject": {"intent": intent, "delegationChain": links},
    });
    let mut call = intent;
    call["arguments"] = arguments.clone();
    call["takes"] = json!(takes.listed);
    call["takesAny"] = json!(takes.any);
    let checked = check(&made, Some(chain), &call, None).map_err(|e| {
        let reason = reason_for(CODE_OUTSIDE);
        bad(format!("{reason}: the job card could not be checked: {e}"))
    })?;
    let refused = &checked["refusal"];
    match (refused["reason"].as_str(), refused["detail"].as_str()) {
        (Some(reason), detail) => Err(bad(format!("{reason}: {}", detail.unwrap_or_default()))),
        _ => Ok(Some(resource)),
    }
}

fn quoted_list(items: &[&str]) -> String {
    match items {
        [] => "no target".into(),
        items => items
            .iter()
            .map(|t| format!("'{t}'"))
            .collect::<Vec<_>>()
            .join(", "),
    }
}

/// A signed call, as a guard reads it: the credential, and the call it is
/// for, `{credential, call: {action, resource, arguments}}`. The resource is
/// worked out here from the card id the credential names and the arguments
/// sent, never taken from the caller, so arguments other than the ones signed
/// give a resource the credential does not name, and the guard refuses it.
///
/// A signed call that cannot be read is `{refusal: {reason, detail}}` in a
/// guard's own fixed words: no credential, a credential that is not an
/// object, members other than action, arguments and credential, or a
/// credential that is not for a call under a job card with these arguments.
#[cfg(feature = "std")]
pub fn read_call(signed: &Value) -> Value {
    crate::nesting::deep_guard!(
        json!({"refusal": {"reason": crate::guard::REASON_NOT_READABLE,
                           "detail": crate::guard::DETAIL_TOO_DEEP}});
        signed
    );
    use crate::guard::{
        DETAIL_NOT_CANONICAL, DETAIL_NOT_OBJECT, DETAIL_RESOURCE, REASON_MISMATCH,
        REASON_NOT_READABLE, REASON_NO_CREDENTIAL,
    };
    let refuse = |reason: &str, detail: Option<&str>| json!({"refusal": {"reason": reason, "detail": detail}});
    let Some(members) = signed.as_object() else {
        return refuse(REASON_MISMATCH, Some(DETAIL_SIGNED_CALL));
    };
    if members
        .keys()
        .any(|k| !SIGNED_CALL_MEMBERS.contains(&k.as_str()))
    {
        return refuse(REASON_MISMATCH, Some(DETAIL_SIGNED_CALL));
    }
    let credential = match members.get("credential") {
        None | Some(Value::Null) => return refuse(REASON_NO_CREDENTIAL, None),
        Some(c) if c.is_object() => c,
        Some(_) => return refuse(REASON_NOT_READABLE, Some(DETAIL_NOT_OBJECT)),
    };
    let action = members
        .get("action")
        .and_then(Value::as_str)
        .filter(|a| !a.is_empty());
    let arguments = members.get("arguments").filter(|a| a.is_object());
    let (Some(action), Some(arguments)) = (action, arguments) else {
        return refuse(REASON_MISMATCH, Some(DETAIL_SIGNED_CALL));
    };
    let claimed = credential
        .get("credentialSubject")
        .and_then(|s| s.get("intent"))
        .and_then(|i| i.get("resource"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Some(card_id) = card_id_in(claimed).filter(|_| claimed.contains('/')) else {
        return refuse(REASON_MISMATCH, Some(DETAIL_RESOURCE));
    };
    let Ok(resource) = call_resource(card_id, arguments) else {
        return refuse(REASON_MISMATCH, Some(DETAIL_NOT_CANONICAL));
    };
    json!({
        "credential": credential,
        "call": {"action": action, "resource": resource, "arguments": arguments},
    })
}

/// What an owner's approval names: SHA-256 (hex) of the JCS of `{action,
/// target, resource}`. It leaves the credential out, so the agent may sign the
/// same call again after a yes.
pub fn call_digest(action: &str, target: &str, resource: &str) -> String {
    sha256_hex(&jcs::canonicalize(
        &json!({"action": action, "target": target, "resource": resource}),
    ))
}

/// What a counter files an owner's request under: SHA-256 (hex) of the JCS of
/// `[call digest, caller]`. Two agents asking for the same call ask apart, so
/// one agent never uses the yes another was given.
pub fn request_key(call_digest: &str, caller: &str) -> String {
    sha256_hex(&jcs::canonicalize(&json!([call_digest, caller])))
}

/// The counter's key for one line: `job:<card digest>:<line id>`.
pub fn count_key(card_digest: &str, line_id: &str) -> String {
    format!("job:{card_digest}:{line_id}")
}

/// The hex the store names a key's folder with.
pub fn key_hex(key: &str) -> String {
    sha256_hex(key.as_bytes())
}

/// The digest of one value of a `different` argument: SHA-256 (hex) of the JCS
/// of `[card digest, line id, value]`. "C1" and "c1" are two values.
pub fn value_digest(card_digest: &str, line_id: &str, value: &Value) -> String {
    crate::nesting::deep_guard!(String::new(); value);
    sha256_hex(&jcs::canonicalize(&json!([card_digest, line_id, value])))
}

/// What the counter remembers a credential by: SHA-256 (hex) of the JCS of the
/// credential without its proof, so a proof set shown with a proof taken out
/// is still the same call.
pub fn credential_key(credential: &Value) -> String {
    crate::nesting::deep_guard!(String::new(); credential);
    let mut body = credential.clone();
    if let Some(members) = body.as_object_mut() {
        members.remove("proof");
    }
    sha256_hex(&jcs::canonicalize(&body))
}

/// The digest of a card grant, as the chain names it (`u...`).
pub fn card_digest(card: &Value) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); card);
    crate::grant_chain::grant_digest(card).map_err(|e| bad(e.0))
}

// ---------------------------------------------------------------------------
// Where a card may sit
// ---------------------------------------------------------------------------

/// `job_card_misplaced` when a link after the first carries a `job` that its
/// parent's effective policy lacks, or a different one. `views` are capability
/// views, root first (the last may be the call).
pub fn placement_problem(views: &[Value]) -> Option<&'static str> {
    crate::nesting::deep_guard!(Some(CODE_MISPLACED); views);
    crate::attenuation::job_misplaced(views).then_some(CODE_MISPLACED)
}

/// True for a grant made from another one. It is never a card.
fn is_under_another(grant: &Value) -> bool {
    let subject = &grant["credentialSubject"];
    subject.get("parentGrantDigest").is_some()
        || subject
            .get("delegationChain")
            .and_then(Value::as_array)
            .is_some_and(|links| !links.is_empty())
}

/// The owner's ML-DSA key (raw bytes) a root grant names, when it is a
/// job card that names one. A grant under another grant is never a card, so
/// a helper's grant that carries the card along names no key of its own.
pub fn root_card_mldsa(grant: &Value) -> Option<Vec<u8>> {
    crate::nesting::deep_guard!(None; grant);
    if is_under_another(grant) {
        return None;
    }
    let key = Card::read(job_of(grant)?).ok()?.mldsa?;
    crate::decision::mldsa_key_from_json(&json!(key))
}

/// The grants of a credential's embedded chain, root first.
pub fn chain_grants(credential: &Value) -> Vec<&Value> {
    crate::nesting::deep_guard!(Vec::new(); credential);
    credential
        .get("credentialSubject")
        .and_then(|s| s.get("delegationChain"))
        .and_then(Value::as_array)
        .map(|links| {
            links
                .iter()
                .filter_map(|l| l.get("parentCredential").filter(|g| g.is_object()))
                .collect()
        })
        .unwrap_or_default()
}

/// True when a call is under a job card: its resource is a job resource, or
/// the first grant of its chain carries a card.
///
/// A credential too deep to read is taken as one under a card (leaning to
/// refusal), which [`check`] then refuses.
pub fn under_card(credential: &Value, resource: &str) -> bool {
    crate::nesting::deep_guard!(true; credential);
    resource.starts_with(RESOURCE_PREFIX)
        || chain_grants(credential)
            .first()
            .is_some_and(|root| job_of(root).is_some())
}

fn issuer_of(credential: &Value) -> Option<String> {
    crate::decision::issuer_did(credential).map(String::from)
}

// ---------------------------------------------------------------------------
// The guard's job step
// ---------------------------------------------------------------------------

/// Why a call does not match one line.
enum Miss {
    /// The line is for another action.
    Action,
    /// The call leaves out an argument the line rules on (a `where`,
    /// `different` or `total` argument), and nothing else failed. The tool
    /// may still run with its own value for it, so a looser line for the same
    /// action must not take over.
    Missing(String),
    /// Some other part failed.
    Other(String),
}

/// Why a call does not match one line: the part that failed, or None.
fn line_miss(line: &Line, action: &str, arguments: &Map<String, Value>) -> Option<Miss> {
    if line.action != action {
        return Some(Miss::Action);
    }
    let mut missing: Option<String> = None;
    let mut note = |name: &str| {
        missing.get_or_insert_with(|| {
            format!("the call has no '{name}', which the job card rules on")
        });
    };
    for (name, rule) in &line.wheres {
        let Some(value) = arguments.get(name) else {
            note(name);
            continue;
        };
        let same = |v: &Value| jcs::canonicalize(v) == jcs::canonicalize(value);
        match rule {
            Rule::Within(path) => {
                let inside = value
                    .as_str()
                    .is_some_and(|v| !path_unsafe(v) && resource_within(v, path));
                if !inside {
                    return Some(Miss::Other(format!(
                        "'{name}' is outside '{path}' on the job card"
                    )));
                }
            }
            Rule::Value(v) if !same(v) => {
                return Some(Miss::Other(format!(
                    "'{name}' is not the value on the job card"
                )));
            }
            Rule::OneOf(values) if !values.iter().any(same) => {
                return Some(Miss::Other(format!(
                    "'{name}' is not one of the values on the job card"
                )));
            }
            _ => {}
        }
    }
    match &line.kind {
        Kind::Different { argument, .. } if !arguments.contains_key(argument) => note(argument),
        Kind::Total { argument, .. } => match arguments.get(argument) {
            None => note(argument),
            Some(v) => match v.as_u64() {
                Some(n) if n <= crate::attenuation::MAX_SAFE_INTEGER as u64 => {}
                _ => {
                    return Some(Miss::Other(format!(
                        "'{argument}' must be a whole number from 0 up, because the job card adds it up"
                    )))
                }
            },
        },
        _ => {}
    }
    missing.map(Miss::Missing)
}

/// The plural noun for what a line counts: `customer_id` gives "customers".
pub fn counted_noun(line: &Line) -> String {
    match &line.kind {
        Kind::Different { argument, .. } => {
            let mut stem = argument.as_str();
            for suffix in ["_ids", "_id", "Ids", "Id", "_ID", "-id", "_name", "_key"] {
                if let Some(s) = stem.strip_suffix(suffix).filter(|s| !s.is_empty()) {
                    stem = s;
                    break;
                }
            }
            let words = stem.replace(['_', '-'], " ").to_lowercase();
            if words.ends_with('s') || words.ends_with('x') || words.ends_with("ch") {
                format!("{words}es")
            } else if words.ends_with('y') && !words.ends_with("ey") && !words.ends_with("ay") {
                format!("{}ies", &words[..words.len() - 1])
            } else {
                format!("{words}s")
            }
        }
        Kind::Total { argument, .. } => argument.replace(['_', '-'], " "),
        _ => format!("calls to {}", line.action),
    }
}

fn refusal(code: &str, detail: impl Into<String>) -> Value {
    json!({
        "kind": "refused",
        "refusal": {"code": code, "reason": reason_for(code), "detail": detail.into()},
    })
}

/// What is known of the arguments a tool takes. Nothing by default, and then a
/// call is not held to them.
#[derive(Clone, Copy, Debug, Default)]
pub struct Takes<'a> {
    /// The names the tool lists.
    pub listed: Option<&'a [String]>,
    /// The tool takes arguments it does not list too, or does not say.
    pub any: bool,
}

/// The refusal of a call that sends an argument its tool may not read, or
/// None. A tool that takes any argument does not say what it does with one it
/// does not list, so when the card's lines for the action go by an argument, a
/// call that sends one is refused. For a tool that names no argument at all, a
/// call may send the arguments those lines name. Mirrors `_not_taken` in
/// vouch/guard/_engine.py.
fn not_taken(
    lines: &[Line],
    action: &str,
    sent: &Map<String, Value>,
    takes: Takes,
) -> Option<&'static str> {
    let listed = match takes.listed {
        None if !takes.any => return None,
        names => names.unwrap_or_default(),
    };
    if sent.keys().all(|name| listed.contains(name)) {
        return None;
    }
    if !takes.any {
        return Some("the call has an argument this tool does not take");
    }
    let mut named: Vec<&String> = Vec::new();
    for line in lines.iter().filter(|line| line.action == action) {
        named.extend(line.wheres.iter().map(|(name, _)| name));
        if let Kind::Different { argument, .. } | Kind::Total { argument, .. } = &line.kind {
            named.push(argument);
        }
    }
    let on_the_line = || sent.keys().all(|name| named.contains(&name));
    let fits = named.is_empty() || (listed.is_empty() && on_the_line());
    (!fits)
        .then_some("this tool takes any argument, and the call has one that the tool does not list")
}

/// The guard's job step. `credential` is the verified call credential;
/// `chain` (optional) its grants, root first, when the host holds them apart
/// from the credential. `call` is `{action, target, resource, arguments,
/// takes?, takesAny?}`; the last two are what is known of the arguments the
/// tool takes ([`Takes`]).
/// `storeId` is the store this guard counts in, or null on the signer's side.
///
/// Answers `{kind: "not_a_job" | "free" | "limited" | "ask" | "refused"}`;
/// "refused" carries `refusal: {code, reason, detail}`, and "limited" and
/// "ask" carry `takes` for the counter, sorted by `keyHex` (the order its
/// locks are taken in).
pub fn check(
    credential: &Value,
    chain: Option<&[Value]>,
    call: &Value,
    store_id: Option<&str>,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential, chain, call);
    let call = object(
        call,
        &[
            "action",
            "target",
            "resource",
            "arguments",
            "takes",
            "takesAny",
        ],
    )?;
    let listed: Option<Vec<String>> = match call.get("takes").filter(|v| !v.is_null()) {
        None => None,
        Some(names) => Some(
            names
                .as_array()
                .and_then(|names| names.iter().map(|n| n.as_str().map(String::from)).collect())
                .ok_or_else(|| bad("\"call.takes\" must be a list of argument names"))?,
        ),
    };
    let tool = Takes {
        listed: listed.as_deref(),
        any: match call.get("takesAny") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(any)) => *any,
            Some(_) => return Err(bad("\"call.takesAny\" must be true or false")),
        },
    };
    let action = call
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"call.action\" must be text"))?;
    let target = call
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"call.target\" must be text"))?;
    let resource = call
        .get("resource")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"call.resource\" must be text"))?;
    let empty = Value::Object(Map::new());
    let arguments = call.get("arguments").unwrap_or(&empty);

    let embedded = chain_grants(credential);
    let grants: Vec<&Value> = match chain {
        Some(given) => given.iter().collect(),
        None => embedded,
    };
    let is_job_call = resource.starts_with(RESOURCE_PREFIX);
    let Some(root) = grants.first() else {
        return Ok(match is_job_call {
            true => refusal(
                CODE_NO_CARD,
                "this call names a job, and no job card is in its chain",
            ),
            false => json!({"kind": "not_a_job"}),
        });
    };
    // A card sits on the first grant only; checked again here.
    let mut views: Vec<Value> = grants
        .iter()
        .map(|g| crate::delegation::capability_view(g, false))
        .collect();
    views.push(crate::delegation::capability_view(credential, false));
    if placement_problem(&views).is_some() {
        return Ok(refusal(
            CODE_MISPLACED,
            "a job card may only be the first grant of a chain",
        ));
    }
    let Some(job) = job_of(root) else {
        return Ok(match is_job_call {
            true => refusal(
                CODE_NO_CARD,
                "this call names a job, and no job card is in its chain",
            ),
            false => json!({"kind": "not_a_job"}),
        });
    };
    let card = match Card::read(job) {
        Ok(card) => card,
        Err(e) => {
            return Ok(refusal(
                CODE_NO_CARD,
                format!("the job card cannot be read: {e}"),
            ))
        }
    };
    let card_resource = root
        .get("credentialSubject")
        .and_then(|s| s.get("intent"))
        .and_then(|i| i.get("resource"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let card_id = card_resource
        .strip_prefix(RESOURCE_PREFIX)
        .unwrap_or_default();
    if !card_id_ok(card_id) {
        return Ok(refusal(
            CODE_NO_CARD,
            "the job card's resource is not job:<card id>",
        ));
    }
    // A card that names the owner's ML-DSA key carries both proofs, in
    // the order the owner signs them, and both verify here: its yeses and its
    // stop are checked under that key. One with the Ed25519 proof alone was
    // checked with the chain.
    let owner = issuer_of(root).unwrap_or_default();
    match crate::job_approval::owner_proofs(root, &owner, card.mldsa.as_deref(), "the job card") {
        Ok(_) => {}
        Err(CoreError::Json(why)) => return Ok(refusal(CODE_NO_CARD, why)),
        Err(e) => return Ok(refusal(CODE_NO_CARD, e.to_string())),
    }
    // The call signs its own arguments.
    let members = match arguments_object(arguments) {
        Ok(members) => members,
        Err(CoreError::Json(why)) => return Ok(refusal(CODE_ARGUMENTS, why)),
        Err(e) => return Ok(refusal(CODE_ARGUMENTS, e.to_string())),
    };
    let expected = call_resource(card_id, arguments)?;
    if resource != expected {
        return Ok(refusal(
            CODE_ARGUMENTS,
            "the call's arguments are not the ones its credential signed",
        ));
    }

    // Which lines match. Leans to refusal.
    let mut asks = Vec::new();
    let mut limited = Vec::new();
    let mut free = false;
    let mut first_miss: Option<String> = None;
    for line in &card.lines {
        match line_miss(line, action, members) {
            None => match line.kind {
                Kind::Free => free = true,
                Kind::Ask => asks.push(line),
                _ => limited.push(line),
            },
            // A line for this action that misses only because the call
            // leaves out an argument it rules on: the tool would still run,
            // with a value nobody checked, so no looser line takes over.
            Some(Miss::Missing(why)) => return Ok(refusal(CODE_OUTSIDE, why)),
            // Name the part that failed on a line for this action.
            Some(Miss::Other(why)) => {
                first_miss.get_or_insert(why);
            }
            Some(Miss::Action) => {}
        }
    }
    let digest = card_digest(root)?;
    let caller = issuer_of(credential).unwrap_or_default();
    // Who called under the card, each with the agent that made it: the
    // delegatee of every grant, then the caller when no grant names it.
    let mut family: Vec<Value> = grants
        .iter()
        .filter_map(|g| {
            let who = g
                .get("credentialSubject")
                .and_then(|s| s.get("intent"))
                .and_then(|i| i.get("delegatee"))
                .and_then(Value::as_str)?;
            Some(json!({"did": who, "parent": issuer_of(g)}))
        })
        .collect();
    if !caller.is_empty() && !family.iter().any(|m| m["did"] == caller.as_str()) {
        let parent = family
            .last()
            .map(|m| m["did"].clone())
            .unwrap_or(Value::Null);
        family.push(json!({"did": caller, "parent": parent}));
    }
    // A device that counts on its own counts only its shares, at its own
    // store; every other device counts at the hub.
    let alone: Option<&str> = store_id.filter(|s| card.alone.iter().any(|a| a == s));
    let card_until = root.get("validUntil").cloned().unwrap_or(Value::Null);
    let base = |kind: &str| {
        let mut out = json!({
            "kind": kind,
            "cardDigest": digest,
            "cardId": card_id,
            "cardIssuer": owner,
            "cardStore": card.store,
            "callDigest": call_digest(action, target, resource),
            "requestKey": request_key(&call_digest(action, target, resource), &caller),
            "credentialKey": credential_key(credential),
            "caller": caller,
            "family": family,
            "action": action,
            "target": target,
            "title": card.title,
        });
        if let Some(store) = alone {
            out["countStore"] = json!(store);
            out["cardUntil"] = card_until.clone();
        }
        if let Some(vitals) = &card.vitals {
            out["cardVitals"] = json!(vitals);
        }
        // A yes for this card carries both proofs, the second under this key.
        if let Some(key) = &card.mldsa {
            out["cardMldsaPublicKey"] = json!(key);
        }
        out
    };
    // Last, for a call the card's lines let through.
    let unread = || not_taken(&card.lines, action, members, tool);
    let lines: Vec<&Line> = if !asks.is_empty() { asks } else { limited };
    if lines.is_empty() {
        if free {
            return Ok(unread().map_or_else(|| base("free"), |why| refusal(CODE_OUTSIDE, why)));
        }
        let why =
            first_miss.unwrap_or_else(|| format!("the action '{action}' is not on the job card"));
        return Ok(refusal(CODE_OUTSIDE, why));
    }
    // Counted lines are counted in the one store the card names.
    if let Some(store) = store_id {
        if store != card.store && alone.is_none() {
            return Ok(refusal(
                CODE_WRONG_STORE,
                "this guard counts in another store than the one the job card names",
            ));
        }
    }
    if let Some(why) = unread() {
        return Ok(refusal(CODE_OUTSIDE, why));
    }
    let mut takes: Vec<Value> = lines
        .iter()
        .map(|line| {
            let key = count_key(&digest, &line.id);
            let mut take = json!({
                "key": key,
                "keyHex": key_hex(&key),
                "kind": line.kind.take_kind(),
                "lineId": line.id,
                "noun": counted_noun(line),
            });
            if let Some(limit) = line.limit_at(alone) {
                take["limit"] = json!(limit);
            }
            match &line.kind {
                Kind::Different { argument, .. } => {
                    let value = members.get(argument).unwrap_or(&Value::Null);
                    take["valueDigest"] = json!(value_digest(&digest, &line.id, value));
                }
                Kind::Total { argument, .. } => {
                    take["amount"] = members.get(argument).cloned().unwrap_or(json!(0));
                }
                _ => {}
            }
            take
        })
        .collect();
    takes.sort_by(|a, b| a["keyHex"].as_str().cmp(&b["keyHex"].as_str()));
    let kind = if lines[0].kind == Kind::Ask {
        "ask"
    } else {
        "limited"
    };
    let mut out = base(kind);
    out["takes"] = Value::Array(takes);
    Ok(out)
}

// ---------------------------------------------------------------------------
// The counter's decision
// ---------------------------------------------------------------------------

fn stored_u64(stored: &Value, key: &str, name: &str) -> Result<u64> {
    match stored.get(key).and_then(|s| s.get(name)) {
        None | Some(Value::Null) => Ok(0),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| bad(format!("\"stored.{key}.{name}\" must be a whole number"))),
    }
}

/// One take, decided. The pure part of every store, so every store decides
/// the same way. The request (`job.takeStep`):
///
/// - `check`: what [`check`] said about the call ("limited" or "ask");
/// - `arguments`: the call's arguments;
/// - `stored`: what the store holds for each key hex (`{n, total, valueSeen}`);
/// - `credentialSeen`, `stopped`: flags;
/// - `request`: the open request the store keeps under the check's
///   `requestKey`, or null;
/// - `approval`: the approval the store keeps for that request, or null;
/// - `now`: the time, to check the approval at.
///
/// Answers `{answer: "allowed" | "full" | "need_approval" | "already_used" |
/// "stopped", writes: [{keyHex, n, total, value?}], useApproval?, full?:
/// {lineId, used, limit, noun, kind, amount?}, request?: n, newRequest?}`.
///
/// The store writes `writes`, marks the credential used and marks
/// `useApproval` used (once, whoever comes first) only when the answer is
/// "allowed". `request` is the number of the open request this call waits on.
/// `newRequest` is a request to file: the store gives it a number and a random
/// `requestId`, and keeps it under the check's `requestKey` in place of any
/// request there.
///
/// An approval counts only when it checks out now ([`crate::job_approval`]):
/// signed by the card's owner, for this card, this request, this exact call
/// and this caller, and not run out. Anything else in the store's approval
/// slot is not a yes, and the call is asked about again as a new request.
pub fn take_step(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let members = object(
        request,
        &[
            "fn",
            "check",
            "arguments",
            "stored",
            "credentialSeen",
            "stopped",
            "request",
            "approval",
            "now",
        ],
    )?;
    let check = members
        .get("check")
        .filter(|c| c.is_object())
        .ok_or_else(|| bad("\"check\" must be what job.check said"))?;
    let takes = check
        .get("takes")
        .and_then(Value::as_array)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| bad("\"check.takes\" must be a list of one take or more"))?;
    let empty = Value::Object(Map::new());
    let stored = members.get("stored").unwrap_or(&empty);
    let flag = |name: &str| members.get(name).and_then(Value::as_bool).unwrap_or(false);
    let now = members
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"now\" must be a protocol time"))?;
    crate::time::parse_protocol_time_ns(now)?;
    let arguments = members
        .get("arguments")
        .filter(|a| a.is_object())
        .ok_or_else(|| bad("\"arguments\" must be the call's arguments, as an object"))?;
    if flag("stopped") {
        return Ok(json!({"answer": "stopped", "writes": []}));
    }
    if flag("credentialSeen") {
        return Ok(json!({"answer": "already_used", "writes": []}));
    }
    let mut writes = Vec::new();
    let mut full: Option<Value> = None;
    let mut needs_yes = false;
    for take in takes {
        let key = take
            .get("keyHex")
            .and_then(Value::as_str)
            .filter(|k| k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| bad("every take has a \"keyHex\""))?;
        let kind = take.get("kind").and_then(Value::as_str).unwrap_or_default();
        let limit = take.get("limit").and_then(Value::as_u64);
        let n = stored_u64(stored, key, "n")?;
        let total = stored_u64(stored, key, "total")?;
        let line = take.get("lineId").cloned().unwrap_or(Value::Null);
        let noun = take.get("noun").cloned().unwrap_or(Value::Null);
        let mut report_full = |used: u64, limit: u64, extra: Option<u64>| {
            if full.is_none() {
                let mut f = json!({"lineId": line, "used": used, "limit": limit, "noun": noun,
                                   "kind": kind});
                if let Some(a) = extra {
                    f["amount"] = json!(a);
                }
                full = Some(f);
            }
        };
        match kind {
            "ask" => {
                needs_yes = true;
                writes.push(json!({"keyHex": key, "n": n + 1, "total": total}));
            }
            "calls" => {
                let limit = limit.ok_or_else(|| bad("a calls take has a \"limit\""))?;
                if n >= limit {
                    report_full(n, limit, None);
                }
                writes.push(json!({"keyHex": key, "n": n + 1, "total": total}));
            }
            "different" => {
                let limit = limit.ok_or_else(|| bad("a different take has a \"limit\""))?;
                let value = take
                    .get("valueDigest")
                    .and_then(Value::as_str)
                    .ok_or_else(|| bad("a different take has a \"valueDigest\""))?;
                let seen = stored
                    .get(key)
                    .and_then(|s| s.get("valueSeen"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if seen {
                    continue; // a value already counted takes no slot
                }
                if n >= limit {
                    report_full(n, limit, None);
                }
                writes.push(json!({"keyHex": key, "n": n + 1, "total": total, "value": value}));
            }
            "total" => {
                let limit = limit.ok_or_else(|| bad("a total take has a \"limit\""))?;
                let amount = take
                    .get("amount")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| bad("a total take has a whole \"amount\""))?;
                let sum = total
                    .checked_add(amount)
                    .ok_or_else(|| bad("the total is too large"))?;
                if sum > limit {
                    report_full(total, limit, Some(amount));
                }
                writes.push(json!({"keyHex": key, "n": n + 1, "total": sum}));
            }
            _ => return Err(bad("a take's \"kind\" is calls, different, total or ask")),
        }
    }
    if !needs_yes && full.is_none() {
        return Ok(json!({"answer": "allowed", "writes": writes}));
    }
    // Blocked: an approval of this very call by this caller lets it go once.
    let field = |name: &str| check.get(name).and_then(Value::as_str).unwrap_or_default();
    let open = members
        .get("request")
        .filter(|r| r.is_object())
        .filter(|r| {
            r.get("callDigest").and_then(Value::as_str) == Some(field("callDigest"))
                && r.get("caller").and_then(Value::as_str) == Some(field("caller"))
                && r.get("cardDigest").and_then(Value::as_str) == Some(field("cardDigest"))
                && r.get("requestId")
                    .and_then(Value::as_str)
                    .is_some_and(|id| !id.is_empty())
                && r.get("n").and_then(Value::as_u64).is_some()
        });
    let approval = members.get("approval").filter(|a| !a.is_null());
    let mut out = json!({
        "answer": if needs_yes { "need_approval" } else { "full" },
        "writes": [],
    });
    if let Some(f) = full.clone() {
        out["full"] = f;
    }
    if let Some(open) = open {
        let request_id = open["requestId"].as_str().unwrap_or_default();
        let Some(approval) = approval else {
            out["request"] = open["n"].clone();
            return Ok(out);
        };
        let wanted = crate::job_approval::Wanted {
            owner: field("cardIssuer"),
            card_digest: field("cardDigest"),
            request_id,
            call_digest: field("callDigest"),
            caller: field("caller"),
            store: check.get("countStore").and_then(Value::as_str),
            card_until: check.get("cardUntil").and_then(Value::as_str),
            mldsa: check.get("cardMldsaPublicKey").and_then(Value::as_str),
        };
        if crate::job_approval::verify_parts(approval, &wanted, now).is_ok() {
            return Ok(json!({"answer": "allowed", "writes": writes, "useApproval": request_id}));
        }
        // Not a yes, or no longer one: ask again, as a new request.
    }
    let line = full
        .as_ref()
        .and_then(|f| f.get("lineId").cloned())
        .unwrap_or_else(|| takes[0].get("lineId").cloned().unwrap_or(Value::Null));
    out["newRequest"] = json!({
        "kind": if needs_yes { "ask" } else { "full" },
        "lineId": line,
        "callDigest": field("callDigest"),
        "cardDigest": field("cardDigest"),
        "cardId": field("cardId"),
        "action": field("action"),
        "target": field("target"),
        "arguments": arguments,
        "caller": field("caller"),
        "title": field("title"),
    });
    // A device on its own files a request only it may spend the yes to, and
    // names its id from the request itself (see [`request_id`]).
    if let Some(store) = check.get("countStore").and_then(Value::as_str) {
        out["newRequest"]["store"] = json!(store);
        out["newRequest"]["cardUntil"] = check.get("cardUntil").cloned().unwrap_or(Value::Null);
    }
    Ok(out)
}

/// The id of request `n` filed at a device that counts on its own: the first
/// 16 bytes of SHA-256 over the JCS of `[card digest, store id, request key,
/// n]`, in base58btc, with the counter's `boot` text added at the end when it
/// is not empty. It needs no random number and no network, and a yes to it
/// names this one store.
///
/// A counter that forgets its state on a restart counts `n` from 1 again, so
/// each start gives its own `boot`: a yes signed before the restart then
/// names another request id, and is no yes.
pub fn request_id(card_digest: &str, store: &str, request_key: &str, n: u64, boot: &str) -> String {
    let parts = match boot {
        "" => json!([card_digest, store, request_key, n]),
        boot => json!([card_digest, store, request_key, n, boot]),
    };
    let bytes = jcs::canonicalize_to_string(&parts);
    let digest = Sha256::digest(bytes.as_bytes());
    bs58::encode(&digest[..16]).into_string()
}

/// The guard's decision from the check and what the counter said:
/// `{allowed: true}` or `{allowed: false, code, reason, detail}`. The words of
/// a refusal live only here.
///
/// `taken` is `{answer, full?, request?}`: the take's answer, and the number
/// of the request the store filed for the owner, when it filed one. An answer
/// the store could not give is `{"answer": "unavailable", "why"?}`. Its `why`
/// comes back as `note`, for the owner's log. The caller is not told it.
pub fn answer(check: &Value, taken: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); check, taken);
    if let Some(refusal) = check.get("refusal").filter(|r| r.is_object()) {
        let mut out = refusal.clone();
        out["allowed"] = json!(false);
        return Ok(out);
    }
    let kind = check
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if matches!(kind, "not_a_job" | "free") && taken.is_null() {
        return Ok(json!({"allowed": true}));
    }
    let refuse = |code: &str, detail: String| json!({"allowed": false, "code": code, "reason": reason_for(code), "detail": detail});
    let request = taken.get("request").and_then(Value::as_u64);
    let waiting = |text: String| match request {
        Some(n) => format!("{text} Request {n} is waiting for the owner."),
        None => text,
    };
    let said = taken
        .get("answer")
        .and_then(Value::as_str)
        .unwrap_or("unavailable");
    Ok(match said {
        "allowed" if matches!(kind, "limited" | "ask" | "free" | "not_a_job") => {
            json!({"allowed": true})
        }
        "stopped" => refuse(CODE_STOPPED, "Stopped: the owner stopped this job.".into()),
        "paused" => refuse(
            CODE_PAUSED,
            match taken.get("reach").and_then(Value::as_str) {
                Some("self") => {
                    "Paused: this agent kept trying what its job card does not allow, so it is \
                     paused, with any helper it made after that. The rest of the job keeps \
                     working. Only the owner's signed word lets it go on."
                }
                Some("family") => {
                    "Paused: agents of this job kept trying what the job card does not allow, \
                     so the whole job is paused. Only the owner's signed word lets it go on."
                }
                _ => {
                    "Paused: this agent, or an agent above it, is paused under this job, with \
                     every helper below it. The rest of the job keeps working. Only the owner's \
                     signed word lets it go on."
                }
            }
            .into(),
        ),
        "frozen" => refuse(
            CODE_FROZEN,
            "Frozen: a second copy of this agent's key opened a session of its own, so the \
             vitals service gives this agent no job pass and counts none of its calls. Only \
             the owner can lift it, with vouch job unfreeze."
                .into(),
        ),
        "wrong_store" => refuse(
            CODE_WRONG_STORE,
            "This guard counts in another store than the one the job card names.".into(),
        ),
        "already_used" => refuse(
            CODE_ALREADY_USED,
            "This signed call was counted once already. Sign the call again to make a new one."
                .into(),
        ),
        "need_approval" => {
            let action = check
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("this");
            refuse(
                CODE_ASK,
                waiting(format!(
                    "Waiting: '{action}' needs the owner's yes first. Ask the owner."
                )),
            )
        }
        "full" => {
            let full = taken.get("full").cloned().unwrap_or(Value::Null);
            let used = full.get("used").and_then(Value::as_u64).unwrap_or(0);
            let limit = full.get("limit").and_then(Value::as_u64).unwrap_or(0);
            let noun = full.get("noun").and_then(Value::as_str).unwrap_or("calls");
            let text = match full.get("amount").and_then(Value::as_u64) {
                Some(amount) => format!(
                    "Stopped: {used} of {limit} {noun} used, and this call needs {amount} more. \
                     Ask the owner for more."
                ),
                None => format!("Stopped: {used} of {limit} {noun} used. Ask the owner for more."),
            };
            refuse(CODE_FULL, waiting(text))
        }
        _ => {
            let mut out = refuse(
                CODE_UNAVAILABLE,
                "The job counter gave no answer, so the call was refused. If the counter got \
                 the call, it may have used one slot of the job."
                    .into(),
            );
            if let Some(why) = taken.get("why").and_then(Value::as_str) {
                out["note"] = one_plain_line(why).into();
            }
            out
        }
    })
}

/// The start of `text` for a log line. It may hold what another server said,
/// so nothing in it can start a line of its own or change how the log shows.
fn one_plain_line(text: &str) -> String {
    let plain = |c: char| {
        if c == ' ' || c.is_ascii_graphic() {
            c
        } else {
            '?'
        }
    };
    text.chars().take(200).map(plain).collect()
}

// ---------------------------------------------------------------------------
// The JSON entry
// ---------------------------------------------------------------------------

pub(crate) type JobRule = fn(&Value) -> Result<Value>;

fn rules_table() -> Vec<(&'static str, JobRule)> {
    #[allow(unused_mut)]
    let mut table: Vec<(&'static str, JobRule)> = vec![
        ("job.reasons", reasons_json),
        ("job.sessionProofBuild", crate::session_proof::build_json),
        ("job.sessionProofVerify", crate::session_proof::verify_json),
        ("job.passContext", pass_context_json),
        (
            "job.passRequestBuild",
            crate::job_pass_issue::request_build_json,
        ),
        (
            "job.passRequestVerify",
            crate::job_pass_issue::request_verify_json,
        ),
        (
            "job.passRequestToSign",
            crate::job_pass_issue::request_to_sign_json,
        ),
        (
            "job.passRequestAttach",
            crate::job_pass_issue::request_attach_json,
        ),
        ("job.vitalsKeys", vitals_keys_json),
        ("job.heldVitalsKeys", held_vitals_keys_json),
        ("job.validate", validate_json),
        ("job.issue", issue_json),
        ("job.newIds", new_ids_json),
        ("job.callResource", call_resource_json),
        ("job.callIntent", call_intent_json),
        ("job.callDigest", call_digest_json),
        ("job.check", check_json),
        ("job.answer", answer_json),
        ("job.lines", lines_json),
        ("job.takeStep", take_step),
        ("job.guard", crate::job_guard::guard_json),
        ("job.requestId", request_id_json),
        ("approval.build", crate::job_approval::build_json),
        ("approval.verify", crate::job_approval::verify_json),
        ("job.stopBuild", crate::job_approval::stop_build_json),
        ("job.stopVerify", crate::job_approval::stop_verify_json),
        ("job.cardVerify", crate::job_approval::card_verify_json),
    ];
    // The words and the suggester are for the owner's computer; a chip that
    // counts calls needs only the rules above.
    // A vitals service signs job passes; a chip only checks them.
    #[cfg(feature = "std")]
    table.push(("job.passBuild", crate::job_pass_issue::pass_build_json));
    #[cfg(feature = "std")]
    table.push(("job.forKeptCard", for_kept_card_json));
    #[cfg(feature = "std")]
    table.extend_from_slice(&[
        ("job.suggest", crate::job_suggest::suggest as JobRule),
        ("job.review", crate::job_suggest::review),
        ("job.toText", crate::job_text::to_text_json),
        ("job.fromText", crate::job_text::from_text_json),
        ("job.show", crate::job_text::show),
        ("job.family", crate::job_text::family),
        ("job.familyOf", crate::job_text::family_of),
        ("job.lookAlike", crate::job_text::look_alike_json),
        ("job.readCall", read_call_json),
        ("job.requests", crate::job_text::requests_json),
        // A job counter folder on Windows, for a package that cannot ask
        // Windows itself (the core in WebAssembly, under Node).
        (
            "job.windowsFolderRule",
            crate::windows_acl::jobs_folder_json,
        ),
        (
            "job.windowsFolderCheck",
            crate::windows_acl::jobs_folder_json,
        ),
    ]);
    // Counting at a vitals service, for guards on many servers.
    #[cfg(feature = "std")]
    table.extend_from_slice(crate::job_count::RULES);
    // Pausing one agent of the family, at the vitals service.
    #[cfg(feature = "std")]
    table.extend_from_slice(crate::job_pause::RULES);
    // Reports of tries, from a named guard or the agent itself.
    #[cfg(feature = "std")]
    table.extend_from_slice(crate::job_report::RULES);
    #[cfg(feature = "std")]
    table.push((
        "job.passBuild",
        crate::job_pass_issue::pass_build_json as JobRule,
    ));
    #[cfg(feature = "std")]
    table.extend_from_slice(crate::job_pass_agent::RULES);
    #[cfg(feature = "revoked-file")]
    table.extend_from_slice(crate::job_store::RULES);
    table
}

/// Every job rule as one JSON request, with the rule's name in `fn`.
pub fn rules_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let name = rule_name(request)?;
    let table = rules_table();
    match table.iter().find(|(known, _)| *known == name) {
        Some((_, rule)) => rule(request),
        None => unknown_rule(&table.iter().map(|(n, _)| *n).collect::<Vec<_>>()),
    }
}

/// [`rules_json`] on a request text that may hold a secret (an approval being
/// signed). The text is read strictly and wiped.
pub fn rules_json_text(request: String) -> Result<Value> {
    with_secrets(request, rules_json)
}

fn reasons_json(request: &Value) -> Result<Value> {
    object(request, &["fn"])?;
    let reasons: Vec<Value> = CODES
        .iter()
        .map(|c| json!({"code": c, "reason": reason_for(c)}))
        .collect();
    Ok(json!({ "reasons": reasons }))
}

/// What the guard's session step needs of a call under a card counted at a
/// vitals service: `{vitals, cardDigest, cardUntil}`. None for any other call,
/// and for a card that cannot be read (the job step refuses that one).
pub fn pass_context(credential: &Value) -> Option<Value> {
    crate::nesting::deep_guard!(None; credential);
    // A call, or a grant made from the card: the first grant of its chain.
    // The card itself: the card.
    let root = chain_grants(credential)
        .first()
        .copied()
        .unwrap_or(credential);
    let card = Card::read(job_of(root)?).ok()?;
    let vitals = card.vitals?;
    Some(json!({
        "vitals": vitals,
        "cardDigest": card_digest(root).ok()?,
        "cardUntil": root.get("validUntil").cloned().unwrap_or(Value::Null),
    }))
}

/// The post-quantum keys of the vitals service that counts this verified
/// call's card, as [`vitals_keys`] says, with the DID of the card's owner.
/// `owner_mldsa` gives the ML-DSA key (raw) this server already has for a DID.
pub(crate) fn call_vitals_keys(
    credential: &Value,
    owner_mldsa: impl Fn(&str) -> Option<Vec<u8>>,
    given: &crate::delegatee_keys::DelegateeKeys,
) -> Result<core::result::Result<Option<VitalsKeys>, &'static str>> {
    let root = chain_grants(credential)
        .first()
        .copied()
        .unwrap_or(credential);
    let owner = issuer_of(root).and_then(|did| owner_mldsa(&did));
    vitals_keys(root, owner.as_deref(), given)
}

/// `job.passContext`: `{credential}` to `{job}`, what [`pass_context`] says
/// (null when the call needs no job pass).
fn pass_context_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "credential"])?;
    let credential = m
        .get("credential")
        .filter(|c| c.is_object())
        .ok_or_else(|| bad("\"credential\" must be the verified credential, as an object"))?;
    Ok(json!({"job": pass_context(credential)}))
}

fn validate_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "card"])?;
    let card = Card::read(members.get("card").unwrap_or(&Value::Null))?;
    Ok(json!({"card": card.to_json(), "actions": card.actions()}))
}

fn text<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    members
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| bad(format!("\"{name}\" must be text")))
}

fn issue_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "body",
            "cardId",
            "storeId",
            "nowIso",
            "ownerDid",
            "agentDid",
            "target",
            CARD_MLDSA_MEMBER,
        ],
    )?;
    let mldsa = match m.get(CARD_MLDSA_MEMBER) {
        None | Some(Value::Null) => None,
        Some(Value::String(key)) => Some(key.as_str()),
        Some(_) => {
            return Err(bad(format!(
                "\"{CARD_MLDSA_MEMBER}\" must be the owner's ML-DSA public key, as a Multikey"
            )))
        }
    };
    issue_signed_by(
        m.get("body").unwrap_or(&Value::Null),
        text(m, "cardId")?,
        text(m, "storeId")?,
        text(m, "nowIso")?,
        text(m, "ownerDid")?,
        text(m, "agentDid")?,
        text(m, "target")?,
        mldsa,
    )
}

fn new_ids_json(request: &Value) -> Result<Value> {
    object(request, &["fn"])?;
    #[cfg(feature = "std")]
    return new_ids();
    #[cfg(not(feature = "std"))]
    Err(bad(
        "this build has no random numbers: the owner's computer makes the card and store ids",
    ))
}

/// `{cardDigest, store, requestKey, n, boot?}` to `{requestId}`.
fn request_id_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &["fn", "cardDigest", "store", "requestKey", "n", "boot"],
    )?;
    let store = text(m, "store")?;
    if !store_id_ok(store) {
        return Err(bad("\"store\" must be \"st_\" and 16 bytes in base58"));
    }
    let n = m
        .get("n")
        .and_then(Value::as_u64)
        .filter(|n| *n >= 1)
        .ok_or_else(|| bad("\"n\" must be a request number, from 1"))?;
    let boot = match m.get("boot") {
        None | Some(Value::Null) => "",
        Some(Value::String(b)) => b.as_str(),
        Some(_) => return Err(bad("\"boot\" must be text")),
    };
    Ok(
        json!({"requestId": request_id(text(m, "cardDigest")?, store, text(m, "requestKey")?, n, boot)}),
    )
}

fn call_resource_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "cardId", "arguments"])?;
    let resource = call_resource(
        text(m, "cardId")?,
        m.get("arguments").unwrap_or(&Value::Null),
    )?;
    Ok(json!({ "resource": resource }))
}

fn call_intent_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "chain", "action", "arguments", "target"])?;
    let chain: Vec<Value> =
        match m.get("chain") {
            Some(Value::Array(grants)) if grants.iter().all(Value::is_object) => grants.clone(),
            Some(grant) if grant.is_object() => vec![grant.clone()],
            _ => return Err(bad(
                "\"chain\" must be the job card, or the card and the grants under it, root first",
            )),
        };
    let target = match m.get("target") {
        None | Some(Value::Null) => None,
        Some(Value::String(t)) => Some(t.as_str()),
        Some(_) => return Err(bad("\"target\" must be text")),
    };
    let empty = Value::Object(Map::new());
    call_intent(
        &chain,
        text(m, "action")?,
        m.get("arguments").unwrap_or(&empty),
        target,
    )
}

#[cfg(feature = "std")]
fn read_call_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "request"])?;
    let signed = m.get("request").cloned().unwrap_or(Value::Null);
    Ok(read_call(&signed))
}

fn call_digest_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "action", "target", "resource"])?;
    Ok(json!({
        "callDigest": call_digest(text(m, "action")?, text(m, "target")?, text(m, "resource")?)
    }))
}

fn check_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "credential", "chain", "call", "storeId"])?;
    let credential = m
        .get("credential")
        .filter(|c| c.is_object())
        .ok_or_else(|| bad("\"credential\" must be the verified credential, as an object"))?;
    let chain = match m.get("chain") {
        None | Some(Value::Null) => None,
        Some(Value::Array(grants)) => Some(grants.as_slice()),
        Some(_) => return Err(bad("\"chain\" must be a list of grants, root first")),
    };
    let store = match m.get("storeId") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(bad("\"storeId\" must be text, or null")),
    };
    check(
        credential,
        chain,
        m.get("call").unwrap_or(&Value::Null),
        store,
    )
}

/// `job.lines`: each line of a signed card with the key its counter keeps,
/// so a view can name what each count is for.
fn lines_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "card"])?;
    let grant = m.get("card").unwrap_or(&Value::Null);
    let card = Card::read(job_of(grant).ok_or_else(|| bad("\"card\" must be a signed job card"))?)?;
    let digest = card_digest(grant)?;
    let lines: Vec<Value> = card
        .lines
        .iter()
        .map(|l| {
            let mut out = l.to_json();
            out["keyHex"] = json!(key_hex(&count_key(&digest, &l.id)));
            out["counts"] = json!(counted_noun(l));
            out
        })
        .collect();
    Ok(json!({"cardDigest": digest, "lines": lines}))
}

fn answer_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "check", "taken"])?;
    answer(
        m.get("check").unwrap_or(&Value::Null),
        m.get("taken").unwrap_or(&Value::Null),
    )
}

#[cfg(all(test, feature = "std"))]
#[path = "job_tests.rs"]
pub(crate) mod tests;

#[cfg(all(test, feature = "std"))]
#[path = "job_calls_tests.rs"]
mod calls_tests;
