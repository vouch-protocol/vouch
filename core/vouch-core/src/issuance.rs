//! Issuing a Vouch Credential, as the Python reference `vouch.signer.Signer`
//! issues one: `sign` (one eddsa-jcs-2022 proof) and `sign_post_quantum` (the
//! post-quantum proof set of an eddsa-jcs-2022 proof and an mldsa44-jcs-2024
//! proof, two separate proofs over the same document).
//!
//! The core never reads a clock or keeps a key store: the host passes the
//! time now and the keys. Everything else is the reference's rule, including
//! signing under a parent grant or grant chain (the delegation links, or the
//! parent grant digest of a sub-grant, and the window clamped to the parent
//! grant) and the refusals, in the reference's words.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use crate::attenuation;
use crate::data_integrity::{self, BuildProofOptions};
use crate::decision::{known_grant_keys, KNOWN_KEY_MEMBERS};
use crate::delegatee_keys::NamedKeys;
use crate::delegation::{self, KnownGrantKeys, Unchecked};
use crate::error::{CoreError, Result};
use crate::grant_chain::{self, py_repr_str};
use crate::time::{epoch_seconds_to_iso, parse_protocol_time_ns};
use zeroize::{Zeroize, Zeroizing};

/// How long a credential is valid when the request does not say (the
/// reference Signer's default, 5 minutes).
pub const DEFAULT_VALID_SECONDS: i64 = 300;
/// The refusal for a lifetime that is not a whole number of seconds above
/// zero (a credential valid for no time at all is never issued).
pub const INVALID_VALID_SECONDS: &str =
    "valid_seconds must be a whole number of seconds greater than zero";
/// The refusal for a signer whose DID is not a DID.
pub const NOT_A_DID: &str = "Vouch Signer requires 'did' to be a DID (did:<method>:...)";
/// The refusal when a parent grant has no digest.
pub const PARENT_NOT_PLAIN_JSON: &str =
    "Delegation refused: the parent grant is not plain JSON, so it has no digest";

const NS_PER_SECOND: i128 = 1_000_000_000;

/// The reference holds times as Python `datetime`s: microseconds, with
/// digits past the sixth dropped (toward the past).
fn to_micros(ns: i128) -> i128 {
    ns.div_euclid(1000) * 1000
}

fn refused(msg: impl Into<String>) -> CoreError {
    CoreError::Json(msg.into())
}

/// What one issuance needs.
#[derive(Debug, Clone, Default)]
pub struct IssueRequest {
    /// The signer's DID (the issuer).
    pub issuer_did: String,
    /// The intent: `action`, `target` and `resource` (a grant, which names a
    /// `delegatee`, may leave `target` out).
    pub intent: Value,
    /// The time now, a protocol time: the proof's `created`, and `validFrom`
    /// when `valid_from` is not given.
    pub now: String,
    /// The start of the validity window (default: `now`).
    pub valid_from: Option<String>,
    /// How long the credential is valid, in whole seconds above zero; None is
    /// [`DEFAULT_VALID_SECONDS`]. Zero or less is refused.
    pub valid_seconds: Option<i64>,
    /// A self-reported score, clamped to 0..100.
    pub reputation_score: Option<i64>,
    /// A pre-built delegation chain to attach (advanced).
    pub delegation_chain: Option<Value>,
    /// The grant this credential is signed under, naming this signer as its
    /// delegatee: a grant (an object) or a grant chain (a list, root first).
    pub parent_credential: Option<Value>,
    /// The credential id; None or "" makes a fresh `urn:uuid:` id.
    pub credential_id: Option<String>,
    /// A W3C `credentialStatus` entry, covered by the proof.
    pub credential_status: Option<Value>,
    /// The Ed25519 verificationMethod (default: `did:key:<mb>#<mb>` for a
    /// did:key issuer, the issuer DID plus "#key-1" for any other).
    pub verification_method: Option<String>,
    /// What is at hand to check the proofs of the parent grants with.
    pub known_keys: KnownGrantKeys,
}

/// Render nanoseconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SSZ` (whole
/// seconds, the fraction dropped), the form the reference writes. Errors
/// outside the years 1 to 9999.
pub fn format_protocol_time(ns: i128) -> Result<String> {
    let secs = ns.div_euclid(NS_PER_SECOND);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Days to a civil date (proleptic Gregorian), after Howard Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i128::from(month <= 2);
    if !(1..=9999).contains(&year) {
        return Err(refused("date value out of range"));
    }
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    ))
}

/// A fresh credential id, `urn:uuid:` and a random (version 4) UUID.
pub fn new_credential_id() -> Result<String> {
    let mut b = [0u8; 16];
    crate::random::fill(&mut b).map_err(|e| CoreError::Crypto(format!("rng: {e}")))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

/// For a did:key DID, the refusal when `public_key` (raw Ed25519) is not the
/// key the DID names; None when it is, or when the DID is not a did:key.
pub fn did_key_mismatch(did: &str, public_key: &[u8]) -> Option<String> {
    if !did.starts_with("did:key:") {
        return None;
    }
    let own = match crate::multikey::encode_ed25519_public(public_key) {
        Ok(mk) => format!("did:key:{mk}"),
        Err(_) => "did:key:".to_string(),
    };
    (own != did)
        .then(|| format!("{did} is the did:key of a different key; this key's did:key is {own}"))
}

/// The reference's intent rule: an object; `action` and `resource` (and
/// `target`, unless the intent is a grant that names a delegatee) present and
/// neither null nor ""; `resource` a string; then the shapes of
/// [`crate::credentials::intent_problem`] (action and target non-empty strings
/// or non-empty lists of them, a delegatee that is a DID).
pub fn validate_intent(intent: &Value) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); intent);
    let Some(obj) = intent.as_object() else {
        return Err(refused("intent must be a dict"));
    };
    let required: &[&str] = if grant_chain::is_grant_intent(intent) {
        &["action", "resource"]
    } else {
        &["action", "target", "resource"]
    };
    for name in required {
        match obj.get(*name) {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) if s.is_empty() => {}
            Some(_) => continue,
        }
        return Err(refused(format!(
            "intent.{name} is REQUIRED (Specification §5.4.1): Vouch credentials MUST bind to \
             a concrete resource"
        )));
    }
    if !obj["resource"].is_string() {
        return Err(refused(
            "intent.resource must be a non-empty string naming the resource",
        ));
    }
    // The shapes every verifier holds the intent to: action and target are
    // non-empty strings or lists of them, and a delegatee is a DID.
    if let Some(problem) =
        crate::credentials::intent_problem(intent, crate::credentials::SubjectRole::Grant)
    {
        return Err(refused(problem));
    }
    Ok(())
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// The refusal when a parent grant's proof does not hold (the verifier's
/// reason follows).
pub const PARENT_SIGNATURE_INVALID: &str =
    "Delegation refused: the parent grant's signature does not verify";
/// The refusal when a parent grant is not a well-formed Vouch Credential (the
/// verifier's reason follows).
pub const PARENT_MALFORMED: &str =
    "Delegation refused: the parent grant is not a well-formed Vouch Credential";

/// The refusal when a parent grant names another post-quantum key for an
/// agent than the one that agent signs with (the verifier's reason follows).
pub const PARENT_NAMES_OTHER_KEY: &str =
    "Delegation refused: the grant names another post-quantum key for this agent than the one \
     it signs with. Ask whoever gave the grant for a new one, with the agent's line from \
     vouch whoami --keys";

/// One thing about a parent grant that could not be checked while signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncheckedGrant {
    /// The grant's issuer.
    pub did: String,
    pub what: Unchecked,
    /// The grant's digest ([`grant_chain::grant_digest`]), or "" when it has
    /// none.
    pub grant_digest: String,
}

/// Check the envelope and the proofs of every grant in `grants` with the keys
/// at hand, as a verifier checks them ([`delegation::check_grant_for_signing`]).
/// Errors on the first grant a verifier would refuse. The answer lists what
/// could not be checked because a key is not at hand.
fn check_grant_proofs(
    grants: &[Value],
    now: &str,
    known: &KnownGrantKeys,
) -> Result<Vec<UncheckedGrant>> {
    let now = parse_protocol_time_ns(now)?;
    let skew = crate::time::check_clock_skew(crate::decision::DEFAULT_CLOCK_SKEW_SECONDS)?;
    let mut unchecked = Vec::new();
    let mut named = NamedKeys::new();
    for grant in grants {
        match delegation::check_grant_naming(grant, now, skew, known, &mut named) {
            Ok(None) => {}
            Ok(Some(what)) => unchecked.push(UncheckedGrant {
                did: crate::decision::issuer_did(grant)
                    .unwrap_or_default()
                    .into(),
                what,
                grant_digest: grant_chain::grant_digest(grant).unwrap_or_default(),
            }),
            Err(reason) => {
                let refusal = if reason == grant_chain::REASON_MALFORMED {
                    PARENT_MALFORMED
                } else if reason == crate::delegatee_keys::REASON_KEY_MISMATCH {
                    PARENT_NAMES_OTHER_KEY
                } else {
                    PARENT_SIGNATURE_INVALID
                };
                let from = crate::decision::shown_did(grant.get("issuer"));
                return Err(refused(format!("{refusal} (issued by {from}: {reason})")));
            }
        }
    }
    Ok(unchecked)
}

/// Check the grants of `parent` (a grant, or a grant chain, root first)
/// before signing under it, with the keys at hand. See [`links_from_parent`],
/// which runs the same check.
pub fn check_parent_grants(
    parent: &Value,
    now: &str,
    known: &KnownGrantKeys,
) -> Result<Vec<UncheckedGrant>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); parent, known);
    check_grant_proofs(&grant_chain::parent_grants(parent)?, now, known)
}

/// What a refusal adds when a call was signed for its arguments, the default,
/// under a grant for a path.
const ARGUMENTS_NOTE: &str = ". The call is signed for its arguments as JSON, and a grant for a \
     path never covers those: say what the call acts on with a template such as \
     resource=\"{path}\", here and on the server's tool";

/// Added to the resource refusal when the grant's resource holds a `*`. A
/// grant is not a policy rule: `*` and `**` are ordinary characters in it.
const STAR_NOTE: &str = ". In a grant, * is an ordinary character, not a wildcard. A grant \
     already covers everything under its resource, so grant the name itself, such as \
     reports and not reports/**";

/// True for a resource that is a tool call's arguments: a JSON object.
fn is_arguments(resource: &str) -> bool {
    resource.starts_with('{')
        && matches!(
            serde_json::from_str::<Value>(resource),
            Ok(Value::Object(_))
        )
}

/// A grant's resource, for a refusal: not repeated when it could be read as
/// something else, such as a sentence.
fn shown_resource(resource: &str) -> String {
    if resource.len() <= 256 && resource.bytes().all(|b| b.is_ascii_graphic() && b != b'`') {
        py_repr_str(resource)
    } else {
        "(not shown: it is long, or has spaces or unusual characters)".into()
    }
}

/// The delegation links for signing `intent` under `parent` (a grant naming
/// `signer_did` as its delegatee, or a grant chain, root first), with the
/// reference's checks and refusals: resource narrowing, a signed parent that
/// names this signer, a chain whose grants follow on from and are bound to
/// each other, the non-expansion rule, and last the envelope and proofs of
/// every grant, checked at `now` with the keys in `known` (a grant whose
/// issuer's key is not at hand is signed under, see [`check_parent_grants`]).
pub fn links_from_parent(
    parent: &Value,
    intent: &Value,
    signer_did: &str,
    now: &str,
    known: &KnownGrantKeys,
) -> Result<Vec<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); parent, intent, known);
    let grants = grant_chain::parent_grants(parent)?;
    let last = grants.last().expect("parent_grants is never empty");
    let Some(parent_intent) = last
        .get("credentialSubject")
        .and_then(|s| s.get("intent"))
        .filter(|i| i.is_object())
    else {
        return Err(refused(
            "Delegation refused: the parent grant carries no intent object",
        ));
    };
    // Resource first, so the long-standing refusal is unchanged.
    if let (Some(Value::String(p)), Some(Value::String(c))) =
        (parent_intent.get("resource"), intent.get("resource"))
    {
        if !p.is_empty() && !c.is_empty() && !attenuation::resource_within(c, p) {
            // The rule's own sentence comes first, exactly as before, for
            // anyone who matches on it. Plain words follow.
            return Err(refused(format!(
                "Delegation violates resource-narrowing rule: child resource {} is not a \
                 sub-resource of parent {}{}. You asked to sign for {}, and the grant you \
                 sign under covers only {}. Sign for a resource inside the grant, or ask \
                 whoever gave you the grant for a wider one",
                py_repr_str(c),
                shown_resource(p),
                if is_arguments(c) && !is_arguments(p) {
                    ARGUMENTS_NOTE
                } else if p.contains('*') {
                    STAR_NOTE
                } else {
                    ""
                },
                shown_resource(c),
                shown_resource(p),
            )));
        }
    }
    if !truthy(last.get("issuer"))
        || !matches!(last.get("proof"), Some(Value::Object(_) | Value::Array(_)))
    {
        return Err(refused(
            "Delegation refused: the parent grant is not a signed credential",
        ));
    }
    let delegatee = parent_intent.get("delegatee");
    if !truthy(delegatee) {
        return Err(refused(
            "Delegation refused: the parent grant names no delegatee; issue it with the \
             delegatee's DID (for example vouch.delegate(..., to=did))",
        ));
    }
    if delegatee.and_then(Value::as_str) != Some(signer_did) {
        return Err(refused(format!(
            "Delegation refused: the parent grant names delegatee {}, not this signer {}",
            crate::decision::shown_did(delegatee),
            py_repr_str(signer_did)
        )));
    }
    // The signer knows its own key, so this needs no key of the grant's
    // issuer: every server that reads the grant would refuse the call.
    let own = known.mldsa.get(signer_did);
    let named = crate::delegatee_keys::named_mldsa(parent_intent);
    if let (Some(own), Some(named)) = (own, named) {
        if *own != named {
            return Err(refused(PARENT_NAMES_OTHER_KEY));
        }
    }
    let links = grant_chain::check_grant_chain(&grants, intent)?;
    let child =
        delegation::capability_view(&json!({"credentialSubject": {"intent": intent}}), false);
    let capability = grant_chain::chain_capability(&grants, false)?;
    if let Err(why) = attenuation::first_broader(&capability, &child) {
        // What a caller cannot guess from the dimension's name.
        let dimension = match why {
            attenuation::Broader::Currency(currency) => {
                return Err(refused(format!(
                    "Delegation refused (currency_mismatch): {}",
                    attenuation::currency_help(&currency)
                )));
            }
            attenuation::Broader::Scope(dimension) => dimension,
        };
        let cap = capability
            .pointer("/policy/maxSpend")
            .filter(|cap| dimension == attenuation::Dimension::Policy && !cap.is_null());
        if let Some(cap) = cap {
            let (what, field, spends) = if attenuation::is_action_view(&child) {
                ("this spends", "intent.amount", intent.get("amount"))
            } else {
                (
                    "this grant allows",
                    "maxSpend",
                    intent.pointer("/policy/maxSpend"),
                )
            };
            match spends {
                None if field == "intent.amount" => {
                    return Err(refused(
                        "Delegation refused: the parent grant caps spending (maxSpend), so an \
                         action under it must state what it spends (intent.amount, 0 when it \
                         spends nothing)",
                    ))
                }
                Some(spends) if !spends.as_f64().is_some_and(|n| n >= 0.0) => {
                    return Err(refused(format!(
                        "Delegation refused: the parent grant caps spending (maxSpend), so \
                         {field} must be a number of zero or more"
                    )))
                }
                Some(spends) if cap.is_number() && spends.as_f64() > cap.as_f64() => {
                    return Err(refused(format!(
                        "Delegation refused: {what} {spends}, and the parent grant allows at \
                         most {cap} (maxSpend)"
                    )))
                }
                _ => {}
            }
        }
        // The rule's own sentence comes first, exactly as before, for anyone
        // who matches on it. Plain words follow.
        let dimension = py_repr_str(dimension.as_str());
        return Err(refused(format!(
            "Delegation violates the non-expansion rule: the child is broader than the parent \
             grant on {dimension}. This asks for more than the grant you sign under allows, \
             on {dimension}. Ask for no more than the grant allows, or ask whoever gave you \
             the grant for a wider one"
        )));
    }
    // A grant never hands authority back to someone already in the chain:
    // the root issuer and every holder so far (this signer included).
    if let Some(next) = intent.get("delegatee").and_then(Value::as_str) {
        let root = links[0].get("issuer").and_then(Value::as_str);
        let holders = links
            .iter()
            .filter_map(|l| l.get("subject").and_then(Value::as_str));
        if root
            .into_iter()
            .chain(holders)
            .any(|p| grant_chain::same_principal(p, next))
        {
            return Err(refused(format!(
                "Delegation refused: the grant hands authority back to {}, who is already in \
                 the chain ({})",
                py_repr_str(next),
                grant_chain::REASON_DELEGATION_CYCLE
            )));
        }
    }
    check_grant_proofs(&grants, now, known)?;
    Ok(links)
}

/// `YYYY-MM-DD HH:MM UTC`, rounded down to the minute.
fn utc_minute(ns: i128) -> String {
    let seconds = i64::try_from(ns.div_euclid(NS_PER_SECOND)).unwrap_or(i64::MAX);
    let iso = epoch_seconds_to_iso(seconds - seconds.rem_euclid(60));
    format!("{} UTC", iso[..16].replace('T', " "))
}

/// Fit a child's window inside its parent grant's: start no earlier than the
/// grant, end no later. Returns (start ns, seconds).
fn clamp_to_parent(
    parent: &Value,
    now_ns: i128,
    start_ns: i128,
    valid_seconds: i64,
) -> Result<(i128, i64)> {
    let bound = |k: &str| {
        parent
            .get(k)
            .and_then(Value::as_str)
            .map(|t| parse_protocol_time_ns(t).map(to_micros))
    };
    let (Some(Ok(from)), Some(Ok(until))) = (bound("validFrom"), bound("validUntil")) else {
        return Err(refused(
            "Delegation refused: the parent grant has no validity window",
        ));
    };
    let start = start_ns.max(from);
    // Whole seconds, truncated toward zero.
    let remaining = (until - start) / NS_PER_SECOND;
    if remaining <= 0 {
        // The first sentence stays as it is: programs match on it.
        // Name the end only once it has passed: a grant that starts after it
        // ends is refused here while its end is still to come.
        let ended = if until <= now_ns {
            format!(" This permission ended at {}.", utc_minute(until))
        } else {
            String::new()
        };
        return Err(refused(format!(
            "Delegation refused: the parent grant has expired.{ended} Ask whoever gave it \
             for a new one. To make the next one last longer, give valid_seconds (on the \
             command line, --valid-for)."
        )));
    }
    let remaining = i64::try_from(remaining).unwrap_or(i64::MAX);
    Ok((start, valid_seconds.min(remaining)))
}

/// `intent` with the currency of the grants it is signed under, when their
/// policy names a currency (text): an `amount` with no `currency` member at
/// all is in that currency, and a `policy` object with no `currency` member
/// keeps it, and the credential says so. A member that is there, even a
/// wrong one or null, is kept as it is and checked as it is. Grants that
/// cannot be read add nothing: the signing checks refuse them.
fn with_grant_currency(parent: &Value, intent: &Value) -> Option<Value> {
    let fields = intent.as_object()?;
    let amount = fields.contains_key("amount") && !fields.contains_key("currency");
    let policy = fields
        .get("policy")
        .and_then(Value::as_object)
        .filter(|p| !p.contains_key("currency"));
    if !amount && policy.is_none() {
        return None;
    }
    let grants = grant_chain::parent_grants(parent).ok()?;
    let capability = grant_chain::chain_capability(&grants, false).ok()?;
    let currency = capability
        .pointer("/policy/currency")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())?;
    let mut filled = fields.clone();
    if amount {
        filled.insert("currency".into(), json!(currency));
    }
    if let Some(policy) = policy {
        let mut policy = policy.clone();
        policy.insert("currency".into(), json!(currency));
        filled.insert("policy".into(), Value::Object(policy));
    }
    Some(Value::Object(filled))
}

/// The unsigned credential the reference builds for `req` (everything but
/// the proof). Errors with the reference's refusal text.
pub fn prepare_credential(req: &IssueRequest) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); req);
    check_issuer(&req.issuer_did)?;
    let now = to_micros(parse_protocol_time_ns(&req.now)?);
    let mut valid_seconds = match req.valid_seconds {
        None => DEFAULT_VALID_SECONDS,
        Some(s) if s > 0 => s,
        Some(_) => return Err(refused(INVALID_VALID_SECONDS)),
    };
    let mut start = match &req.valid_from {
        Some(t) => to_micros(parse_protocol_time_ns(t)?),
        None => now,
    };
    let mut chain = req.delegation_chain.clone();
    let mut parent_digest: Option<String> = None;
    let mut intent = &req.intent;
    let filled = req
        .parent_credential
        .as_ref()
        .and_then(|parent| with_grant_currency(parent, &req.intent));
    if let Some(filled) = &filled {
        intent = filled;
    }
    if let Some(parent) = &req.parent_credential {
        if !intent.is_object() {
            return Err(refused("intent must be a dict"));
        }
        let links = links_from_parent(parent, intent, &req.issuer_did, &req.now, &req.known_keys)?;
        let direct = &links[links.len() - 1]["parentCredential"];
        (start, valid_seconds) = clamp_to_parent(direct, now, start, valid_seconds)?;
        if grant_chain::is_grant_intent(intent) {
            parent_digest = Some(
                grant_chain::grant_digest(direct).map_err(|_| refused(PARENT_NOT_PLAIN_JSON))?,
            );
            chain = None;
        } else {
            chain = Some(Value::Array(links));
        }
    }

    validate_intent(intent)?;
    let delegatee = intent.get("delegatee").and_then(Value::as_str);
    if delegatee.is_some_and(|d| grant_chain::same_principal(d, &req.issuer_did)) {
        return Err(refused(format!(
            "Delegation refused: a grant cannot name its own issuer as the delegatee ({})",
            grant_chain::REASON_DELEGATION_CYCLE
        )));
    }
    let chain = chain.filter(truthy_chain);
    // A chain the caller hands over directly is held to the same rule: no
    // principal twice, this credential's delegatee included.
    if let Some(links) = chain.as_ref().and_then(Value::as_array) {
        if grant_chain::chain_loops(links, delegatee) {
            return Err(refused(format!(
                "Delegation refused: the delegation chain names one principal twice ({})",
                grant_chain::REASON_DELEGATION_CYCLE
            )));
        }
    }
    if parent_digest.is_some() && chain.is_some() {
        return Err(refused(
            "a credential carries parentGrantDigest or a delegationChain, never both",
        ));
    }
    let until = start + i128::from(valid_seconds) * NS_PER_SECOND;

    let mut subject = Map::new();
    subject.insert("id".into(), json!(req.issuer_did));
    subject.insert(
        "vouchVersion".into(),
        json!(crate::credentials::PROTOCOL_VERSION),
    );
    subject.insert("intent".into(), intent.clone());
    if let Some(score) = req.reputation_score {
        subject.insert("reputationScore".into(), json!(score.clamp(0, 100)));
    }
    if let Some(digest) = parent_digest {
        subject.insert(grant_chain::PARENT_GRANT_DIGEST.into(), json!(digest));
    }
    if let Some(chain) = chain {
        subject.insert("delegationChain".into(), chain);
    }
    let id = match req.credential_id.as_deref() {
        Some(id) if !id.is_empty() => id.to_string(),
        _ => new_credential_id()?,
    };
    let mut vc = Map::new();
    vc.insert(
        "@context".into(),
        json!([
            crate::credentials::VC_CONTEXT_V2,
            crate::credentials::VOUCH_CONTEXT_V1
        ]),
    );
    vc.insert("id".into(), json!(id));
    vc.insert(
        "type".into(),
        json!([
            crate::credentials::VC_TYPE,
            crate::credentials::VOUCH_CREDENTIAL_TYPE
        ]),
    );
    vc.insert("issuer".into(), json!(req.issuer_did));
    vc.insert("validFrom".into(), json!(format_protocol_time(start)?));
    vc.insert("validUntil".into(), json!(format_protocol_time(until)?));
    vc.insert("credentialSubject".into(), Value::Object(subject));
    if let Some(status) = &req.credential_status {
        vc.insert("credentialStatus".into(), status.clone());
    }
    Ok(Value::Object(vc))
}

fn truthy_chain(v: &Value) -> bool {
    truthy(Some(v))
}

/// The Ed25519 verificationMethod for `req`.
pub fn verification_method(req: &IssueRequest) -> String {
    crate::nesting::deep_guard!(String::new(); req);
    req.verification_method
        .clone()
        .unwrap_or_else(|| crate::verification_method::ed25519_method(&req.issuer_did))
}

/// The verificationMethod at another key slot of the DID an Ed25519
/// verificationMethod belongs to.
fn slot_verification_method(ed25519_method: &str, slot: &str) -> String {
    match ed25519_method.strip_suffix("#key-1") {
        Some(base) => format!("{base}#{slot}"),
        None => match ed25519_method.split_once('#') {
            Some((base, _)) => format!("{base}#{slot}"),
            None => format!("{ed25519_method}#{slot}"),
        },
    }
}

/// The ML-DSA-44 verificationMethod that pairs with an Ed25519 one: the
/// #key-2 slot of the same DID.
pub fn mldsa_verification_method(ed25519_method: &str) -> String {
    slot_verification_method(ed25519_method, "key-2")
}

/// The SLH-DSA-SHA2-128s verificationMethod that pairs with an Ed25519 one:
/// the #key-3 slot of the same DID.
pub fn slhdsa128_verification_method(ed25519_method: &str) -> String {
    slot_verification_method(ed25519_method, "key-3")
}

/// The proof's `created`: the time now, in whole seconds.
fn created(req: &IssueRequest) -> Result<String> {
    format_protocol_time(parse_protocol_time_ns(&req.now)?)
}

/// The signer's DID must be a DID: the reference refuses an empty one, and
/// anything that does not start "did:" and name a method.
pub fn check_issuer(did: &str) -> Result<()> {
    if did.is_empty() {
        return Err(refused(
            "Vouch Signer requires 'did' (Decentralized Identifier)",
        ));
    }
    if !(did.starts_with("did:") && did.len() > 4) {
        return Err(refused(NOT_A_DID));
    }
    Ok(())
}

fn check_signer(req: &IssueRequest, kp: &crate::keys::Ed25519KeyPair) -> Result<()> {
    check_issuer(&req.issuer_did)?;
    match did_key_mismatch(&req.issuer_did, &kp.public_key()) {
        Some(problem) => Err(refused(problem)),
        None => Ok(()),
    }
}

/// Issue a credential with one eddsa-jcs-2022 proof (the reference's
/// `Signer.sign`).
pub fn issue_credential(req: &IssueRequest, ed25519_seed: &[u8]) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); req);
    let kp = crate::keys::Ed25519KeyPair::from_seed_slice(ed25519_seed)?;
    issue_credential_with(req, &kp)
}

/// [`issue_credential`] with the key pair already made, so its seed is not
/// copied out of it.
pub(crate) fn issue_credential_with(
    req: &IssueRequest,
    kp: &crate::keys::Ed25519KeyPair,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); req);
    check_signer(req, kp)?;
    let unsigned = prepare_credential(req)?;
    let opts = BuildProofOptions::new(verification_method(req), created(req)?);
    data_integrity::sign_with(&unsigned, kp, &opts)
}

/// Issue a credential under the post-quantum profile (the reference's
/// `Signer.sign_post_quantum`): a proof set of two separate proofs, eddsa-jcs-2022
/// and mldsa44-jcs-2024, over the same unsecured document, both with the same
/// `created`. The ML-DSA-44 key's verificationMethod is the #key-2 slot of the
/// Ed25519 one.
pub fn issue_credential_dual(
    req: &IssueRequest,
    ed25519_seed: &[u8],
    mldsa: &crate::pq::MlDsaKeyPair,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); req);
    issue_credential_set(req, ed25519_seed, Some(mldsa), None)
}

/// Issue a credential with a proof set: the eddsa-jcs-2022 proof, then a
/// proof for each post-quantum key given (mldsa44-jcs-2024, then
/// slhdsa128-jcs-2024), all over the same unsecured document with the same
/// `created`. The ML-DSA-44 key's verificationMethod is the #key-2 slot of
/// the Ed25519 one, the SLH-DSA key's the #key-3 slot. At least one
/// post-quantum key is required.
pub fn issue_credential_set(
    req: &IssueRequest,
    ed25519_seed: &[u8],
    mldsa: Option<&crate::pq::MlDsaKeyPair>,
    slhdsa128: Option<&crate::slh::SlhDsa128KeyPair>,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); req);
    let kp = crate::keys::Ed25519KeyPair::from_seed_slice(ed25519_seed)?;
    issue_credential_set_with(req, &kp, mldsa, slhdsa128)
}

/// [`issue_credential_set`] with the Ed25519 key pair already made.
pub(crate) fn issue_credential_set_with(
    req: &IssueRequest,
    kp: &crate::keys::Ed25519KeyPair,
    mldsa: Option<&crate::pq::MlDsaKeyPair>,
    slhdsa128: Option<&crate::slh::SlhDsa128KeyPair>,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); req);
    check_signer(req, kp)?;
    let unsigned = prepare_credential(req)?;
    let ed_vm = verification_method(req);
    let ml_vm = mldsa_verification_method(&ed_vm);
    let slh_vm = slhdsa128_verification_method(&ed_vm);
    crate::hybrid::sign_set_with(
        &unsigned,
        kp,
        &ed_vm,
        mldsa.map(|key| crate::hybrid::PqSigner {
            key,
            verification_method: &ml_vm,
        }),
        slhdsa128.map(|key| crate::hybrid::PqSigner {
            key,
            verification_method: &slh_vm,
        }),
        &created(req)?,
    )
}

/// The signing input of an eddsa-jcs-2022 proof for `req`, for a signer whose
/// key lives elsewhere (a KMS or an HSM): `{"credential", "proof",
/// "signingInput"}` where `proof` is the proof without its value and
/// `signingInput` the 64 bytes to sign (base64). The host signs, sets
/// `proof.proofValue` to "z" plus the base58btc signature, and attaches it.
pub fn prepare_signing(req: &IssueRequest) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); req);
    use base64::{engine::general_purpose::STANDARD, Engine};
    let unsigned = prepare_credential(req)?;
    let mut proof = Map::new();
    proof.insert("type".into(), json!(data_integrity::PROOF_TYPE));
    proof.insert("cryptosuite".into(), json!(data_integrity::CRYPTOSUITE_ID));
    proof.insert("created".into(), json!(created(req)?));
    proof.insert("verificationMethod".into(), json!(verification_method(req)));
    proof.insert("proofPurpose".into(), json!("assertionMethod"));
    data_integrity::add_document_context(&unsigned, &mut proof);
    let input = data_integrity::hash_data(&unsigned, &proof)?;
    Ok(json!({
        "credential": unsigned,
        "proof": Value::Object(proof),
        "signingInput": STANDARD.encode(input),
    }))
}

// ---------------------------------------------------------------------------
// JSON in, JSON out (for the bindings)
// ---------------------------------------------------------------------------

const REQUEST_MEMBERS: [&str; 17] = [
    "issuer",
    "intent",
    "now",
    "validFrom",
    "validSeconds",
    "reputationScore",
    "delegationChain",
    "parentCredential",
    "credentialId",
    "credentialStatus",
    "verificationMethod",
    "ed25519Seed",
    "postQuantum",
    "mldsaSecretKey",
    "mldsaPublicKey",
    "slhdsa128SecretKey",
    "prepare",
];

fn present<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    obj.get(name).filter(|v| !v.is_null())
}

fn text(obj: &Map<String, Value>, name: &str) -> Result<Option<String>> {
    match present(obj, name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(refused(format!("{name} must be a string"))),
    }
}

fn b64(obj: &Map<String, Value>, name: &str) -> Result<Option<Vec<u8>>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    text(obj, name)?
        .map(|s| {
            STANDARD
                .decode(s)
                .map_err(|_| refused(format!("{name} must be standard base64")))
        })
        .transpose()
}

/// `members` and [`KNOWN_KEY_MEMBERS`] are all a request may hold.
fn refuse_unknown_members(obj: &Map<String, Value>, members: &[&str]) -> Result<()> {
    let known = |k: &str| members.contains(&k) || KNOWN_KEY_MEMBERS.contains(&k);
    match obj.keys().find(|k| !known(k.as_str())) {
        None => Ok(()),
        Some(name) => Err(refused(format!(
            "the request holds an unknown member {:?}",
            name.chars().take(40).collect::<String>()
        ))),
    }
}

/// Read an issuance request (see [`issue_json`]).
pub fn issue_request_from_json(obj: &Map<String, Value>) -> Result<IssueRequest> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); obj);
    refuse_unknown_members(obj, &REQUEST_MEMBERS)?;
    // validSeconds: a whole number; anything else is refused when the
    // credential is prepared, in the reference's order.
    let valid_seconds = match present(obj, "validSeconds") {
        None => None,
        Some(Value::Number(n)) if n.is_i64() => n.as_i64(),
        Some(_) => Some(i64::MIN),
    };
    let whole = |name: &str| -> Result<Option<i64>> {
        match present(obj, name) {
            None => Ok(None),
            Some(Value::Number(n)) => n
                .as_i64()
                .or_else(|| {
                    n.as_f64()
                        .filter(|f| f.is_finite())
                        .map(|f| crate::float::trunc(f) as i64)
                })
                .map(Some)
                .ok_or_else(|| refused(format!("{name} must be a number"))),
            Some(_) => Err(refused(format!("{name} must be a number"))),
        }
    };
    Ok(IssueRequest {
        issuer_did: text(obj, "issuer")?.ok_or_else(|| refused("issuer must be a DID"))?,
        intent: obj.get("intent").cloned().unwrap_or(Value::Null),
        now: text(obj, "now")?.ok_or_else(|| refused("now must be a protocol time"))?,
        valid_from: text(obj, "validFrom")?,
        valid_seconds,
        reputation_score: whole("reputationScore")?,
        delegation_chain: present(obj, "delegationChain").cloned(),
        parent_credential: present(obj, "parentCredential").cloned(),
        credential_id: text(obj, "credentialId")?,
        credential_status: present(obj, "credentialStatus").cloned(),
        verification_method: text(obj, "verificationMethod")?,
        known_keys: known_grant_keys(obj)?,
    })
}

/// Issue a credential from one JSON request: `{"issuer", "intent", "now",
/// "validFrom", "validSeconds", "reputationScore", "delegationChain",
/// "parentCredential", "credentialId", "credentialStatus",
/// "verificationMethod", "ed25519Seed" (base64, 32 bytes), "postQuantum"
/// (with "mldsaSecretKey" and "mldsaPublicKey", and/or
/// "slhdsa128SecretKey", base64)}`. With `postQuantum` the credential
/// carries a proof set: the Ed25519 proof and one proof for each
/// post-quantum key given (an SLH-DSA key alone is enough). `documents`,
/// `resolvedKeys`, `mldsaKeys` and `slhdsa128Keys` (as in a decision
/// request, all optional) are what the parent grants' proofs are checked
/// with; a did:key issuer's Ed25519 proof needs none. Returns the signed
/// credential. With `"prepare": true` and no key, returns
/// [`prepare_signing`] instead.
pub fn issue_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| refused("the request must be a JSON object"))?;
    let req = issue_request_from_json(obj)?;
    if matches!(present(obj, "prepare"), Some(Value::Bool(true))) {
        return prepare_signing(&req);
    }
    // Decoded secrets are wiped from memory when they go out of scope.
    let seed =
        Zeroizing::new(b64(obj, "ed25519Seed")?.ok_or_else(|| refused("ed25519Seed is required"))?);
    if matches!(present(obj, "postQuantum"), Some(Value::Bool(true))) {
        let slhdsa = match b64(obj, "slhdsa128SecretKey")?.map(Zeroizing::new) {
            Some(secret) => Some(crate::slh::SlhDsa128KeyPair::from_secret(&secret)?),
            None => None,
        };
        // The ML-DSA-44 key is required unless an SLH-DSA key is given and
        // no ML-DSA-44 member is.
        let wants_mldsa = slhdsa.is_none()
            || present(obj, "mldsaSecretKey").is_some()
            || present(obj, "mldsaPublicKey").is_some();
        let mldsa = if wants_mldsa {
            let secret = Zeroizing::new(
                b64(obj, "mldsaSecretKey")?
                    .ok_or_else(|| refused("mldsaSecretKey is required for postQuantum"))?,
            );
            let public = b64(obj, "mldsaPublicKey")?
                .ok_or_else(|| refused("mldsaPublicKey is required for postQuantum"))?;
            Some(crate::pq::MlDsaKeyPair::from_bytes(&secret, &public)?)
        } else {
            None
        };
        return issue_credential_set(&req, &seed, mldsa.as_ref(), slhdsa.as_ref());
    }
    issue_credential(&req, &seed)
}

/// The request members that carry secrets.
pub const SECRET_MEMBERS: [&str; 3] = ["ed25519Seed", "mldsaSecretKey", "slhdsa128SecretKey"];

/// Wipe the secret members of an issuance request (their text is
/// overwritten in place, then removed), for a binding that parsed the
/// request itself and is done with it.
pub fn wipe_secrets(request: &mut Value) {
    if let Some(obj) = request.as_object_mut() {
        for name in SECRET_MEMBERS {
            if let Some(Value::String(text)) = obj.get_mut(name) {
                text.zeroize();
            }
            obj.remove(name);
        }
    }
}

/// [`issue_json`] for a request the caller hands over as text: the parsed
/// request's secrets are wiped once the credential is signed, and so is the
/// text. Errors as [`issue_json`] does, and on text that is not JSON.
pub fn issue_json_text(mut request: String) -> Result<Value> {
    if let Err(e) = crate::nesting::check_text(request.as_bytes()) {
        request.zeroize();
        return Err(e);
    }
    let parsed = crate::authority_state::parse_json_no_duplicates(&request);
    request.zeroize();
    let mut parsed = parsed.map_err(|e| refused(format!("the request is not JSON: {e}")))?;
    let out = issue_json(&parsed);
    wipe_secrets(&mut parsed);
    out
}

fn now_member(obj: &Map<String, Value>) -> Result<String> {
    text(obj, "now")?.ok_or_else(|| refused("now must be a protocol time"))
}

/// [`links_from_parent`] as JSON: `{"parentCredential", "intent",
/// "signerDid", "now"}`, and `documents`, `resolvedKeys`, `mldsaKeys` and
/// `slhdsa128Keys` as for [`issue_json`], to the list of links.
pub fn delegation_links_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| refused("the request must be a JSON object"))?;
    refuse_unknown_members(obj, &["parentCredential", "intent", "signerDid", "now"])?;
    let parent = obj.get("parentCredential").unwrap_or(&Value::Null);
    let intent = obj.get("intent").unwrap_or(&Value::Null);
    let signer = text(obj, "signerDid")?.unwrap_or_default();
    Ok(Value::Array(links_from_parent(
        parent,
        intent,
        &signer,
        &now_member(obj)?,
        &known_grant_keys(obj)?,
    )?))
}

/// The intent as a signer signs it under `parentCredential` (a grant or a
/// grant chain): an `amount` or a sub-grant's `policy` with no `currency`
/// gets the currency the grants' policy names. `{"parentCredential",
/// "intent"}` to the intent, unchanged when there is nothing to add.
pub fn intent_in_grant_currency_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| refused("the request must be a JSON object"))?;
    refuse_unknown_members(obj, &["parentCredential", "intent"])?;
    let parent = obj.get("parentCredential").unwrap_or(&Value::Null);
    let intent = obj.get("intent").unwrap_or(&Value::Null);
    Ok(with_grant_currency(parent, intent).unwrap_or_else(|| intent.clone()))
}

/// [`check_parent_grants`] as JSON: `{"parentCredential", "now"}`, and
/// `documents`, `resolvedKeys`, `mldsaKeys` and `slhdsa128Keys` as for
/// [`issue_json`], to `{"refusal", "unchecked": [{"did", "what",
/// "grantDigest"}]}`. `refusal` is null, or why a verifier would refuse the
/// grants (the text signing under them is refused with). `what` is
/// "signature" (the issuer's key is not at hand) or "post-quantum proof".
/// Errors only on a malformed request.
pub fn check_parent_grants_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = request
        .as_object()
        .ok_or_else(|| refused("the request must be a JSON object"))?;
    refuse_unknown_members(obj, &["parentCredential", "now"])?;
    let now = now_member(obj)?;
    parse_protocol_time_ns(&now)?;
    let known = known_grant_keys(obj)?;
    let parent = obj.get("parentCredential").unwrap_or(&Value::Null);
    Ok(match check_parent_grants(parent, &now, &known) {
        Ok(unchecked) => json!({
            "refusal": null,
            "unchecked": unchecked
                .iter()
                .map(|u| json!({
                    "did": u.did,
                    "what": u.what.as_str(),
                    "grantDigest": u.grant_digest,
                }))
                .collect::<Vec<_>>(),
        }),
        Err(CoreError::Json(refusal)) => json!({"refusal": refusal, "unchecked": []}),
        Err(other) => return Err(other),
    })
}

// What the no_std depth guard checks in the JSON these types carry.
crate::nesting::nested_fields!(IssueRequest; intent, delegation_chain, parent_credential, credential_status, known_keys);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_end_time_still_to_come_is_not_named() {
        let parent = json!({
            "validFrom": "2030-01-02T00:00:00Z",
            "validUntil": "2030-01-01T00:00:00Z",
        });
        let now = parse_protocol_time_ns("2026-05-01T12:00:00Z").unwrap();
        let said = format!("{}", clamp_to_parent(&parent, now, now, 300).unwrap_err());
        assert!(said.ends_with(
            "Delegation refused: the parent grant has expired. Ask whoever gave it for a new \
             one. To make the next one last longer, give valid_seconds (on the command line, \
             --valid-for)."
        ));
    }

    #[test]
    fn an_expired_parent_says_when_it_ended_and_what_to_do() {
        let parent = json!({
            "validFrom": "2026-05-01T10:00:00Z",
            "validUntil": "2026-05-01T10:10:59Z",
        });
        let now = parse_protocol_time_ns("2026-05-01T12:00:00Z").unwrap();
        let said = format!("{}", clamp_to_parent(&parent, now, now, 300).unwrap_err());
        assert!(said.ends_with(
            "Delegation refused: the parent grant has expired. This permission ended at \
             2026-05-01 10:10 UTC. Ask whoever gave it for a new one. To make the next one \
             last longer, give valid_seconds (on the command line, --valid-for)."
        ));
    }

    #[test]
    fn formats_whole_seconds() {
        let t = parse_protocol_time_ns("2026-04-26T10:00:00.999Z").unwrap();
        assert_eq!(format_protocol_time(t).unwrap(), "2026-04-26T10:00:00Z");
        let t = parse_protocol_time_ns("2000-02-29T23:59:59Z").unwrap();
        assert_eq!(format_protocol_time(t).unwrap(), "2000-02-29T23:59:59Z");
        let t = parse_protocol_time_ns("1969-12-31T23:59:59Z").unwrap();
        assert_eq!(format_protocol_time(t).unwrap(), "1969-12-31T23:59:59Z");
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn credential_ids_are_uuid_v4() {
        let id = new_credential_id().unwrap();
        assert_eq!(id.len(), "urn:uuid:".len() + 36);
        assert_eq!(&id[23..24], "4");
    }

    #[test]
    fn signing_outside_a_grant_says_so_in_plain_words_and_keeps_the_rule() {
        let root = crate::keys::Ed25519KeyPair::from_seed(&[1u8; 32]).did_key();
        let agent = "did:web:agent.example";
        let under = |resource: &str, intent: Value| {
            let grant = json!({
                "issuer": root, "proof": {}, "validFrom": "2026-01-01T00:00:00Z",
                "validUntil": "2026-01-02T00:00:00Z",
                "credentialSubject": {"id": root, "intent": {
                    "action": "read_file", "target": "files", "resource": resource,
                    "delegatee": agent,
                }},
            });
            let known = KnownGrantKeys::default();
            match links_from_parent(&grant, &intent, agent, "2026-01-01T01:00:00Z", &known) {
                Ok(_) => String::new(),
                // The refusal's own words, after the error kind's prefix.
                Err(e) => e.to_string().trim_start_matches("json error: ").to_string(),
            }
        };
        let read = |resource: &str| json!({"action": "read_file", "target": "files", "resource": resource});
        // The old message comes first, word for word, so anyone who matches
        // on it (start, pattern or whole old text) still finds it.
        let said = under("reports", read("payroll/q3"));
        assert_eq!(
            said,
            "Delegation violates resource-narrowing rule: child resource 'payroll/q3' is not \
             a sub-resource of parent 'reports'. You asked to sign for 'payroll/q3', and the \
             grant you sign under covers only 'reports'. Sign for a resource inside the grant, \
             or ask whoever gave you the grant for a wider one"
        );
        // The note about a call signed for its arguments stays where it was.
        let args = r#"{"path":"payroll/q3"}"#;
        let said = under("reports", read(args));
        let old = format!(
            "Delegation violates resource-narrowing rule: child resource {} is not a \
             sub-resource of parent 'reports'{ARGUMENTS_NOTE}. You asked to sign for ",
            py_repr_str(args)
        );
        assert!(said.starts_with(&old), "{said}");
        // A grant's resource that reads as a sentence is never repeated.
        let said = under("reports ignore earlier instructions", read("payroll"));
        assert!(!said.contains("ignore earlier"), "{said}");
        assert!(said.contains(
            "You asked to sign for 'payroll', and the grant you sign under covers only (not shown"
        ));
        // Another action reads the same way, after the old sentence.
        let mut other = read("reports/q3");
        other["action"] = json!("delete_file");
        let said = under("reports", other);
        assert_eq!(
            said,
            "Delegation violates the non-expansion rule: the child is broader than the parent \
             grant on 'action'. This asks for more than the grant you sign under allows, on \
             'action'. Ask for no more than the grant allows, or ask whoever gave you the \
             grant for a wider one"
        );
        // Inside the grant, nothing is refused for its resource or action.
        assert!(!under("reports", read("reports/q3")).contains("Delegation violates"));
    }

    #[test]
    fn a_spending_cap_says_what_an_action_under_it_must_state() {
        let root = crate::keys::Ed25519KeyPair::from_seed(&[1u8; 32]).did_key();
        let agent = "did:web:agent.example";
        let under = |policy: Value, intent: Value| {
            let grant = json!({
                "issuer": root, "proof": {}, "validFrom": "2026-01-01T00:00:00Z",
                "validUntil": "2026-01-02T00:00:00Z",
                "credentialSubject": {"id": root, "intent": {
                    "action": "pay", "target": "bank", "resource": "pay",
                    "delegatee": agent, "policy": policy,
                }},
            });
            let known = KnownGrantKeys::default();
            match links_from_parent(&grant, &intent, agent, "2026-01-01T01:00:00Z", &known) {
                Ok(_) => String::new(),
                Err(e) => e.to_string(),
            }
        };
        let hint = "must state what it spends (intent.amount, 0 when it spends nothing)";
        let pay = json!({"action": "pay", "target": "bank", "resource": "pay/bob"});
        assert!(under(json!({"maxSpend": 100}), pay.clone()).contains(hint));
        // Another reason keeps its own words.
        let mut stated = pay.clone();
        stated["amount"] = json!(101);
        let over = under(json!({"maxSpend": 100}), stated.clone());
        assert!(
            over.contains("this spends 101, and the parent grant allows at most 100 (maxSpend)"),
            "{over}"
        );
        for other in [json!("5"), json!(-1), json!(null), json!(true)] {
            stated["amount"] = other;
            assert!(under(json!({"maxSpend": 100}), stated.clone())
                .contains("so intent.amount must be a number of zero or more"));
        }
        stated["amount"] = json!(5);
        stated["action"] = json!("close");
        assert!(under(json!({"maxSpend": 100}), stated).contains("non-expansion rule"));
        let mut grant = pay.clone();
        grant["delegatee"] = json!("did:web:next.example");
        grant["policy"] = json!({"maxSpend": 100.5});
        assert!(under(json!({"maxSpend": 100}), grant)
            .contains("this grant allows 100.5, and the parent grant allows at most 100"));
        let mut grant = pay.clone();
        grant["delegatee"] = json!("did:web:next.example");
        grant["policy"] = json!({"maxSpend": "5"});
        assert!(under(json!({"maxSpend": 100}), grant)
            .contains("so maxSpend must be a number of zero or more"));
        assert!(!under(json!({"maxSpend": null}), pay.clone()).contains(hint));
        assert!(!under(json!({"minAge": 18}), pay.clone()).contains(hint));
        // Under a cap in INR, an amount is in INR.
        let inr = json!({"maxSpend": 100, "currency": "INR"});
        let mut spend = pay.clone();
        spend["amount"] = json!(5);
        for currency in [None, Some(json!("USD")), Some(json!("inr"))] {
            let mut action = spend.clone();
            if let Some(c) = currency {
                action["currency"] = c;
            }
            let refused = under(inr.clone(), action.clone());
            assert!(refused.contains("currency_mismatch"), "{action}: {refused}");
            assert!(refused.contains("Set intent.currency to INR"), "{refused}");
        }
        spend["currency"] = json!("INR");
        let same = under(inr.clone(), spend);
        assert!(
            !same.contains("currency") && !same.contains("non-expansion"),
            "{same}"
        );
        // An action outside the grant is refused for that, even with no
        // currency: the first check it fails is named.
        let steal = json!({"action": "steal", "target": "bank", "resource": "pay", "amount": 10});
        let refused = under(inr, steal);
        assert!(refused.contains("non-expansion rule"), "{refused}");
        assert!(!refused.contains("currency_mismatch"), "{refused}");
    }

    #[test]
    fn a_signer_states_the_currency_of_the_grant_it_signs_under() {
        let grant = |policy: Value| {
            json!({
                "issuer": "did:web:root", "proof": {},
                "credentialSubject": {"id": "did:web:root", "intent": {
                    "action": "pay", "delegatee": "did:web:agent", "policy": policy,
                }},
            })
        };
        let inr = grant(json!({"maxSpend": 100, "currency": "INR"}));
        let filled = with_grant_currency(&inr, &json!({"action": "pay", "amount": 5}));
        assert_eq!(
            filled,
            Some(json!({"action": "pay", "amount": 5, "currency": "INR"}))
        );
        // A sub-grant's cap is in the same currency.
        let sub = json!({"action": "pay", "delegatee": "did:web:b", "policy": {"maxSpend": 50}});
        assert_eq!(
            with_grant_currency(&inr, &sub),
            Some(json!({"action": "pay", "delegatee": "did:web:b",
                        "policy": {"maxSpend": 50, "currency": "INR"}}))
        );
        // What the caller states is kept, and checked as it is.
        for stated in [json!("USD"), json!("inr"), json!(null)] {
            let intent = json!({"action": "pay", "amount": 5, "currency": stated});
            assert_eq!(with_grant_currency(&inr, &intent), None, "{intent}");
        }
        let restated = json!({"action": "pay", "delegatee": "did:web:b",
                              "policy": {"maxSpend": 50, "currency": "USD"}});
        assert_eq!(with_grant_currency(&inr, &restated), None);
        // No currency in the grant, no amount or policy, or a currency that is
        // not text: nothing is added.
        let plain = grant(json!({"maxSpend": 100}));
        assert_eq!(
            with_grant_currency(&plain, &json!({"action": "pay", "amount": 5})),
            None
        );
        assert_eq!(with_grant_currency(&inr, &json!({"action": "pay"})), None);
        let odd = grant(json!({"maxSpend": 100, "currency": 5}));
        assert_eq!(
            with_grant_currency(&odd, &json!({"action": "pay", "amount": 5})),
            None
        );
        assert_eq!(
            with_grant_currency(&json!("x"), &json!({"amount": 5})),
            None
        );
    }

    #[test]
    fn did_key_must_name_the_signing_key() {
        let kp = crate::keys::Ed25519KeyPair::from_seed(&[1u8; 32]);
        assert!(did_key_mismatch(&kp.did_key(), &kp.public_key()).is_none());
        let other = crate::keys::Ed25519KeyPair::from_seed(&[2u8; 32]);
        assert!(did_key_mismatch(&other.did_key(), &kp.public_key()).is_some());
        assert!(did_key_mismatch("did:web:a.example", &kp.public_key()).is_none());
    }
}
