//! The guard: may this call run?
//!
//! It reads no file, clock or network. The host asks with `step` until the
//! answer is `done`, and hands over what `fetch` asked for on the way. The
//! order of the checks is kept here, so no language can get it wrong.
//!
//! The steps, in order. The first failure wins.
//!
//! 1. Read the credential (size, nesting, a JSON object).
//! 2. Is the claimed issuer accepted? Nothing is fetched before this.
//! 3. Is the claimed intent exactly this call, and no grant?
//! 4. How long is it valid, and does it need a delegation chain?
//! 5. The rules, on the claimed values. When they refuse, the credential is
//!    still verified: a genuine one hears the rules' reason, any other hears
//!    that it did not verify.
//! 6. Verify it: the proofs, the chain from a trusted root down, this
//!    server's revoked list, the status lists.
//! 7. Steps 3 to 5 again, on the verified values.
//! 8. How fresh the tier wants the caller's standing: session, authority,
//!    intent seal, grant epochs. Then the caller's workspace.
//! 9. Hand the replay key over, last, with one finished answer for each thing
//!    the store may say.
//! 10. Allow.
//!
//! Every round starts again from step 1 with everything handed over so far. So
//! the last round decides alone, and nothing is carried over on the host's
//! word. An answer that was not asked for, or one left out, is a refusal.

use serde_json::{json, Map, Value};

use crate::agent_card::{AgentCard, CARD_ACTION, CARD_RESOURCE};
use crate::authority_state::{did_key_ed25519, parse_json_no_duplicates};
use crate::call_text::{call_resource_json, tool_call_json, OWN_CREDENTIAL, TEMPLATE_ERROR};
use crate::decision;
use crate::did_web::{parse_did_web, py_space};
use crate::did_webvh::{self, LogClock, VerifyOptions};
use crate::error::{CoreError, Result};
use crate::grant_chain::{
    is_replica_grant, py_repr, py_repr_float, py_repr_str, REASON_REPLICA_CHAIN_TOO_LONG,
};
use crate::help::{code_for, help_for};
use crate::live_pass::{self, key_from_json};
use crate::nesting::text_too_deep;
use crate::policy::{self, grant_too_long, ChainCheck, Policy, TierPolicy};
use crate::py_printable::is_printable;
use crate::reasoning::{
    recheck_intent_freshness_with, FreshnessRequirement, TIER_CRITICAL, TIER_HIGH,
};
use crate::revoked_list::RevokedList;
use crate::rule_request::{object, rule_name, unknown_rule};
use crate::rules::{self, RuleDecision};
use crate::spiffe_binding::{self, Workspace};
use crate::status_list;
use crate::time::{parse_protocol_time_ns, MAX_CLOCK_SKEW_SECONDS};

pub use crate::live_pass::{REASON_AUTHORITY, REASON_LOW_TRUST, REASON_NO_SESSION};

/// The most rounds of `step` one call may take. One more is a refusal. The
/// length of the chain sets the number: one round for each document or log,
/// one for all status lists, one for all facts, and the last.
pub const MAX_ROUNDS: usize = 64;

const RULES: &[&str] = &[
    "start",
    "reasons",
    "toolCall",
    "step",
    "openaiCall",
    "hasuraCall",
    "hasuraSession",
    "span",
    "registryAddress",
    "registryRead",
    "httpRoute",
    "httpCall",
    "httpAnswer",
    "callResource",
    "peerId",
    "readCard",
    "cardRefusal",
    "signCard",
    "signedCard",
];

/// Every guard rule as one JSON request: `{"fn": "start" | "reasons" |
/// "toolCall" | "step" | ..., ...}`. Those after `step` are the guard's extras:
/// see [`crate::other_calls`], [`crate::span`], [`crate::did_registry`] and
/// [`crate::agent_card`].
/// `httpCall` and `httpAnswer` read an HTTP request a server received, and
/// `httpRoute` says whether a route could work.
pub fn rules_json(request: &Value) -> Result<Value> {
    match rule_name(request)? {
        "start" => start_json(request),
        "reasons" => reasons_json(request),
        "toolCall" => tool_call_json(request),
        "step" => step_json(request),
        "openaiCall" => crate::other_calls::openai_call_json(request),
        "hasuraCall" => crate::other_calls::hasura_call_json(request),
        "hasuraSession" => crate::other_calls::hasura_session_json(request),
        "span" => crate::span::span_json(request),
        "registryAddress" => crate::did_registry::registry_address_json(request),
        "registryRead" => crate::did_registry::registry_read_json(request),
        "httpRoute" => crate::http_call::http_route_json(request),
        "httpCall" => crate::http_call::http_call_json(request),
        "httpAnswer" => crate::http_call::http_answer_for_json(request),
        "callResource" => call_resource_json(request),
        "peerId" => crate::peer_cert::peer_id_json(request),
        "certificateUse" => crate::peer_cert::certificate_use_json(request),
        "readCard" => crate::agent_card::read_card_json(request),
        "cardRefusal" => crate::agent_card::card_refusal_json(request),
        "signCard" => crate::agent_card::sign_card_json(request),
        "signedCard" => crate::agent_card::signed_card_json(request),
        _ => unknown_rule(RULES),
    }
}

// ---------------------------------------------------------------------------
// The words of a refusal, the same in every language
// ---------------------------------------------------------------------------

pub const REASON_NO_CREDENTIAL: &str = "no credential";
pub const REASON_NOT_READABLE: &str = "credential not readable";
pub const REASON_BODY_TOO_LARGE: &str = "request body too large";
pub const REASON_UNTRUSTED_ISSUER: &str = "untrusted issuer";
pub const REASON_DID_NOT_VERIFY: &str = "credential did not verify";
pub const REASON_MISMATCH: &str = "credential does not match request";
pub const REASON_ALREADY_USED: &str = "credential already used";
pub const REASON_REVOKED: &str = "credential revoked";
pub const REASON_SUSPENDED: &str = "credential suspended";
pub const REASON_STATUS_UNAVAILABLE: &str = "revocation status unavailable";
pub const REASON_GRANT_REVOKED: &str = "grant revoked";
pub const REASON_GRANT_SUSPENDED: &str = "grant suspended";
pub const REASON_GRANT_STATUS_UNAVAILABLE: &str = "grant status unavailable";
pub const REASON_NOT_PROTECTED: &str = "tool is not protected";
pub const REASON_BUSY: &str = "too many credential checks in progress";
pub const REASON_BUSY_ISSUER: &str = "too many credential checks in progress for this issuer";
pub const REASON_INTENT: &str = "intent not fresh";
/// The verifier's reason when a DID document was handed over but is not one
/// JSON object the core can read.
pub const REASON_DOCUMENT_NOT_READ: &str = "the DID document could not be read";

/// A call under a job card at a guard that cannot count one.
pub const DETAIL_NO_JOB_COUNTER: &str =
    "this guard cannot count job cards yet, so it refuses every call under one";

// Details under "credential not readable".
pub const DETAIL_NOT_JSON: &str = "not valid JSON";
pub const DETAIL_TOO_DEEP: &str = "nested too deeply";
pub const DETAIL_NOT_OBJECT: &str = "credential must be a JSON object";
pub const DETAIL_TOO_LARGE: &str = "credential too large";
// Details under "credential did not verify".
pub const DETAIL_NO_ISSUER: &str = "no issuer";
pub const DETAIL_FAILED: &str = "signature, issuer binding, or validity window failed";
pub const DETAIL_CHAIN_REQUIRED: &str = "delegation chain required";
pub const DETAIL_CHAIN_UNTRUSTED: &str = "delegation chain is not trusted";
pub const DETAIL_SCOPE: &str = "scope exceeds the delegating grant";
pub const DETAIL_GRANT_EXPIRED: &str = "a delegating grant has expired";
pub const DETAIL_GRANT_NOT_YET_VALID: &str = "a delegating grant is not valid yet";
/// A copy of an agent (a replica) handed on what it may not: anything at all
/// without a job card, another replica grant under one.
pub const DETAIL_REPLICA: &str =
    "a copy of an agent cannot hand this on: ask the agent it was copied from";
pub const DETAIL_GRANT_WINDOW: &str = "validity window reaches outside the delegating grant's";
pub const DETAIL_LIFETIME: &str = "validity window is longer than this server accepts";
pub const DETAIL_GRANT_LIFETIME: &str =
    "a grant in the chain lasts longer than this server accepts";
pub const DETAIL_STORE_UNAVAILABLE: &str = "replay store unavailable";
// Details under "credential does not match request".
pub const DETAIL_GRANT: &str = "a delegation grant is not a call credential";
pub const DETAIL_NOT_CANONICAL: &str = "arguments cannot be canonicalized";
pub const DETAIL_TEMPLATE: &str = "an argument does not fit the resource template";
/// A resource function gave a name with a `*` in it, which a rule would read
/// as a pattern for many names.
pub const DETAIL_STAR_FROM_FUNCTION: &str = "the resource holds '*', which a rule reads as a \
                                             pattern for many names: a resource function gives \
                                             one name";
/// The kind of a resource error for a whole number outside the 64-bit range.
const WHOLE_NUMBER_KIND: &str = "WholeNumber";
pub const DETAIL_RESOURCE: &str = "intent.resource does not match these arguments";
pub const DETAIL_AMOUNT: &str = "intent.amount does not match the amount this call spends";
pub const DETAIL_CALL_AMOUNT: &str =
    "the call's amount is not a finite number the guard can compare";
pub const DETAIL_NO_TARGET: &str = "the policy has no target, the name callers sign for";
// Detail under "tool is not protected".
pub const DETAIL_OWN_CREDENTIAL: &str =
    "the tool has a `credential` argument of its own, and the guard reads the caller's \
     credential there: remove the tool's argument or give it another name";
// Details for a refusal by this server's own revoked list.
pub const DETAIL_REVOKED_AGENT: &str = "this server revoked the agent, or one above it";
pub const DETAIL_REVOKED_GRANT: &str = "this server revoked it";
pub const DETAIL_REVOKED_LIST: &str = "this server's revoked list cannot be used";
// Detail under "authority not fresh".
pub const DETAIL_GRANT_EPOCH: &str =
    "a delegating grant is not under its delegate's current authority epoch";
// Detail under "untrusted issuer".
pub const DETAIL_NO_WORKSPACE_CHECK: &str =
    "this server does not check which workspace a call comes from";

/// Added to the detail of a call that answers a question the tool asked, and
/// comes with no credential of its own.
pub const DETAIL_NEW_ROUND: &str = "each round of a call needs a new credential";

/// Follows the issuer's DID when the policy trusts roots and the caller has no
/// grant.
const NO_GRANT: &str = ", with no grant from a trusted root";

/// Every reason a guard can give, the rules' reasons included.
pub const REASONS: &[&str] = &[
    REASON_NO_CREDENTIAL,
    REASON_NOT_READABLE,
    REASON_BODY_TOO_LARGE,
    REASON_UNTRUSTED_ISSUER,
    REASON_DID_NOT_VERIFY,
    REASON_MISMATCH,
    REASON_ALREADY_USED,
    REASON_REVOKED,
    REASON_SUSPENDED,
    REASON_STATUS_UNAVAILABLE,
    REASON_GRANT_REVOKED,
    REASON_GRANT_SUSPENDED,
    REASON_GRANT_STATUS_UNAVAILABLE,
    REASON_NOT_PROTECTED,
    REASON_BUSY,
    REASON_BUSY_ISSUER,
    REASON_NO_SESSION,
    REASON_LOW_TRUST,
    REASON_AUTHORITY,
    REASON_INTENT,
    // A guard gives it after the decision, when the policy requires an audit
    // entry and it could not be written (crate::guard_audit).
    crate::guard_audit::REASON_AUDIT_NOT_WRITTEN,
    rules::REASON_UNKNOWN_DID,
    rules::REASON_NO_MATCHING_RULE,
    rules::REASON_RESOURCE_OUTSIDE_SCOPE,
    rules::REASON_INVALID_RESOURCE,
    rules::REASON_MALFORMED_RULES,
];

/// Every fixed detail. A detail that quotes a short value is not here.
pub const DETAILS: &[&str] = &[
    DETAIL_NOT_JSON,
    DETAIL_TOO_DEEP,
    DETAIL_NOT_OBJECT,
    DETAIL_TOO_LARGE,
    DETAIL_NO_ISSUER,
    DETAIL_FAILED,
    DETAIL_CHAIN_REQUIRED,
    DETAIL_CHAIN_UNTRUSTED,
    DETAIL_SCOPE,
    DETAIL_GRANT_EXPIRED,
    DETAIL_GRANT_NOT_YET_VALID,
    DETAIL_GRANT_WINDOW,
    DETAIL_LIFETIME,
    crate::live_pass::DETAIL_PASS_MISSING,
    crate::live_pass::DETAIL_PASS_EXPIRED,
    crate::live_pass::DETAIL_PASS_NOT_YET,
    crate::live_pass::DETAIL_PASS_OTHER,
    crate::live_pass::DETAIL_PASS_FAILED,
    DETAIL_GRANT_LIFETIME,
    DETAIL_STORE_UNAVAILABLE,
    DETAIL_GRANT,
    DETAIL_NOT_CANONICAL,
    DETAIL_TEMPLATE,
    DETAIL_STAR_FROM_FUNCTION,
    DETAIL_REPLICA,
    crate::job::DETAIL_SIGNED_CALL,
    DETAIL_RESOURCE,
    DETAIL_NO_TARGET,
    DETAIL_OWN_CREDENTIAL,
    DETAIL_AMOUNT,
    DETAIL_CALL_AMOUNT,
    DETAIL_REVOKED_AGENT,
    DETAIL_REVOKED_GRANT,
    DETAIL_REVOKED_LIST,
    DETAIL_GRANT_EPOCH,
    DETAIL_NO_WORKSPACE_CHECK,
];

/// `{"fn": "reasons"}` to `{"reasons": [...], "details": [...]}`.
fn reasons_json(request: &Value) -> Result<Value> {
    object(request, &["fn"])?;
    Ok(json!({ "reasons": REASONS, "details": DETAILS }))
}

/// Why a call is refused. The note is for the server's log, never the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Refusal {
    reason: &'static str,
    detail: Option<String>,
    note: Option<String>,
    /// The exact code, when the check that refused knows more than the
    /// reason and detail say. For this server and its log only.
    code: Option<&'static str>,
    /// The note names a rule of this server's own policy, so a log line shows
    /// it as written.
    owner_note: bool,
}

impl Refusal {
    fn new(reason: &'static str) -> Self {
        Refusal {
            reason,
            detail: None,
            note: None,
            code: None,
            owner_note: false,
        }
    }

    fn code(mut self, code: Option<&'static str>) -> Self {
        self.code = code;
        self
    }

    /// "credential did not verify", with no more said than that.
    fn failed(note: Option<&str>) -> Self {
        Refusal::new(REASON_DID_NOT_VERIFY)
            .detail(DETAIL_FAILED)
            .note(note)
    }

    fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Adds a note, unless there is one.
    fn note(mut self, note: Option<impl Into<String>>) -> Self {
        self.note = self.note.or(note.map(Into::into));
        self
    }
}

/// Why a round ends before the call is allowed.
enum Stop {
    Refuse(Refusal),
    /// What the host fetches before the next round.
    Fetch(Map<String, Value>),
    /// What the host asks its job store before the next round.
    Take(Value),
}

impl From<Refusal> for Stop {
    fn from(why: Refusal) -> Self {
        Stop::Refuse(why)
    }
}

impl From<Halt> for Stop {
    fn from(halt: Halt) -> Self {
        match halt {
            Halt::Fetch(wanted) => Stop::Fetch(wanted),
            Halt::Host(note) => Refusal::failed(Some(note)).into(),
            Halt::Refused(why) => {
                // The verifier's exact code stays with the decision, for this
                // server and its log. A running copy that passed its grant on
                // has the code of that problem.
                let code = code_for(&why.reason, None).or_else(|| {
                    (why.note.as_deref() == Some(REASON_REPLICA_CHAIN_TOO_LONG))
                        .then(|| code_for(REASON_REPLICA_CHAIN_TOO_LONG, None))
                        .flatten()
                });
                if why.note.as_deref() == Some(REASON_REPLICA_CHAIN_TOO_LONG) {
                    return replica_refusal().into();
                }
                verify_refusal(&why.reason).note(why.note).code(code).into()
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The start
// ---------------------------------------------------------------------------

/// `{"fn": "start", "policy": text, "revokedList": text | null, "can":
/// [...]}` to `{"errors": []}`. Run once, when a guard is made: with an error,
/// there is no guard. `can` is what the host will say in `step`, and may be
/// left out when it can fetch no authority facts.
fn start_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &["fn", "policy", "revokedList", "can", "workspace"],
    )?;
    let can = match members.get("can") {
        None => Vec::new(),
        Some(v) => kinds(v)?,
    };
    let revoked = text_or_null(members, "revokedList")?;
    let mut unasked = None;
    let errors = match policy::load(needed_text(members, "policy")?, "policy") {
        Err(errors) if errors.is_empty() => vec!["the policy did not load".to_string()],
        Err(errors) => errors,
        Ok(policy) => {
            unasked = no_live_pass_line(&policy);
            policy_problem(&policy, &can)
                .or_else(|| {
                    RevokedList::from_text(revoked?)
                        .err()
                        .map(|e| format!("the revoked list cannot be used: {e}"))
                })
                .into_iter()
                .collect()
        }
    };
    let mut errors = errors;
    if let Some(workspace) = members.get("workspace").filter(|v| !v.is_null()) {
        match Workspace::read(workspace) {
            Ok(workspace) => errors.extend(workspace.problems()),
            Err(problem) => errors.push(problem.to_string()),
        }
    }
    match unasked {
        Some(text) if errors.is_empty() => {
            Ok(json!({ "errors": errors, "say": { "level": "warning", "text": text } }))
        }
        _ => Ok(json!({ "errors": errors })),
    }
}

/// The line a starting guard says when the policy names a vitals service and
/// some tiers still take calls with no live pass, or None.
fn no_live_pass_line(p: &Policy) -> Option<String> {
    if p.heartbeat.trusted_vitals.is_empty() {
        return None;
    }
    let open: Vec<&str> = tiers(p)
        .into_iter()
        .filter(|(_, t)| !t.requires_session(true))
        .map(|(name, _)| name)
        .collect();
    (!open.is_empty()).then(|| {
        format!(
            "Vouch Protocol: heartbeat.vitals is set, but these tiers take calls with no live \
             pass, because the policy says \"requireSession\": false: {}",
            open.join(", ")
        )
    })
}

/// Why no guard can be made from this policy as it is written, or None.
fn policy_problem(p: &Policy, can: &[&str]) -> Option<String> {
    let trust = &p.trust;
    let nobody = trust.issuers.is_empty() && trust.keys.is_empty() && trust.roots.is_empty();
    if nobody && !trust.allow_any_issuer {
        return Some(
            "the guard needs to know who may call it, and the policy trusts nobody yet: run \
             vouch trust yourcompany.com (or set trust.issuers, trust.keys or trust.roots, or \
             trust.allowAnyIssuer for an open endpoint)"
                .into(),
        );
    }
    if p.rules.is_empty() {
        return Some("the guard has no rules, so it would refuse every call".into());
    }
    if p.checks.chain == ChainCheck::Required && trust.roots.is_empty() {
        return Some(
            "a chain is required but trust.roots is empty, so nothing says where a chain may start"
                .into(),
        );
    }
    if trust.accept_delegates == Some(true) && trust.roots.is_empty() {
        return Some("accepting delegates needs trust.roots".into());
    }
    if !(1..=12 * 3600).contains(&p.credential.max_lifetime) {
        return Some(
            "credential.maxLifetime must be between 1s and 12h, so every accepted credential \
             stays single use"
                .into(),
        );
    }
    if !can.contains(&"authority") {
        if let Some((name, _)) = tiers(p).into_iter().find(|(_, t)| needs_authority(t)) {
            return Some(format!(
                "freshness tier \"{name}\" checks authority state but this component has no \
                 authority source"
            ));
        }
    }
    let vitals_services = &p.heartbeat.trusted_vitals;
    if vitals_services.is_empty() {
        if let Some((name, _)) = tiers(p)
            .into_iter()
            .find(|(_, t)| t.require_session == Some(true))
        {
            return Some(format!(
                "freshness tier \"{name}\" requires a session but heartbeat.vitals is \
                 empty"
            ));
        }
    }
    for did in vitals_services {
        let shown: String = did.chars().take(80).collect();
        let pin = trust.key(did);
        if pin.is_some() || did_key_ed25519(did).is_some() {
            if p.credential.require_post_quantum && pin.is_none_or(|k| k.mldsa.is_none()) {
                return Some(format!(
                    "heartbeat.vitals: {shown} has no ML-DSA key, so this guard cannot check the \
                     second signature of its live passes. Add \"mldsa\": \"u...\" to its entry in \
                     trust.keys (the service prints the key with vouch whoami --mldsa-key), or \
                     set credential.requirePostQuantum to false"
                ));
            }
            continue;
        }
        return Some(if did.starts_with("did:key:") {
            format!("heartbeat.vitals: {shown} is not a usable did:key")
        } else {
            format!("heartbeat.vitals: {shown} has no key; pin it in trust.keys")
        });
    }
    None
}

/// The keys the policy pins for a vitals service, as the session check takes
/// them. Null when it pins none.
fn vitals_pin(p: &Policy, did: &str) -> Value {
    p.trust.key(did).map_or(
        Value::Null,
        |pin| json!({"ed25519": pin.ed25519, "mldsa": pin.mldsa}),
    )
}

/// What the caller is told when a card names another key for its vitals
/// service than the policy pins.
const OTHER_VITALS_KEY: &str =
    "the job card names another key for its vitals service than this server has";

/// The keys for the vitals service `did` that counts the card of this verified
/// call: the policy's pin, and the ML-DSA key the card names when its owner is
/// pinned with the ML-DSA key it signed with. Null when neither says one. A
/// card that names another key than the pin is refused.
fn job_vitals_pin(
    p: &Policy,
    did: &str,
    credential: &Value,
) -> core::result::Result<Value, Refusal> {
    let raw = |key: &String| crate::decision::mldsa_key_from_json(&json!(key));
    let mldsa_of = |did: &str| p.trust.key(did)?.mldsa.as_ref().and_then(raw);
    let given = crate::delegatee_keys::DelegateeKeys {
        mldsa: mldsa_of(did),
        ..Default::default()
    };
    let mut pin = vitals_pin(p, did);
    let refused = |note: String| {
        Refusal::new(crate::job::reason_for(crate::job::CODE_PASS_WRONG_VITALS))
            .detail(OTHER_VITALS_KEY)
            .note(Some(&note))
            .code(Some(crate::job::CODE_PASS_WRONG_VITALS))
    };
    match crate::job::call_vitals_keys(credential, mldsa_of, &given) {
        Ok(Ok(Some(found))) => {
            if let (Some(key), None) = (found.keys.and_then(|k| k.mldsa), &given.mldsa) {
                let key = crate::multikey::encode_mldsa_public(&key)
                    .map_err(|e| refused(e.to_string()))?;
                if !pin.is_object() {
                    pin = json!({ "ed25519": did_key_ed25519(did) });
                }
                pin["mldsa"] = json!(key);
            }
            Ok(pin)
        }
        Ok(Ok(None)) => Ok(pin),
        Ok(Err(problem)) => Err(refused(format!(
            "{problem}: the card names another ML-DSA key for {did} than trust.keys does"
        ))),
        Err(e) => Err(refused(e.to_string())),
    }
}

fn tiers(p: &Policy) -> [(&'static str, &TierPolicy); 3] {
    let f = &p.freshness;
    [
        ("routine", &f.routine),
        ("sensitive", &f.sensitive),
        ("critical", &f.critical),
    ]
}

/// Whether the tier's written authority settings turn a check on.
fn needs_authority(tier: &TierPolicy) -> bool {
    tier.authority
        .is_some_and(|a| a.enforce_epoch || a.require_live_cosign)
}

// ---------------------------------------------------------------------------
// The request
// ---------------------------------------------------------------------------

/// What a host may be asked to fetch.
const KINDS: [&str; 8] = [
    "documents",
    "logs",
    "statusLists",
    "authority",
    "lastPulse",
    "epochs",
    "registry",
    "amount",
];

/// What a host may answer besides: a status list it had kept, fetched again.
const FRESH: &str = "freshStatusLists";

fn bad(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

/// A member that must be there, and may be null.
fn needed<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a Value> {
    members.get(name).ok_or_else(|| {
        bad(format!(
            "\"{name}\" is missing: write null when there is none"
        ))
    })
}

fn text_or_null<'a>(members: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>> {
    match needed(members, name)? {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(text)),
        _ => Err(bad(format!("\"{name}\" must be text, or null"))),
    }
}

fn needed_text<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    text_or_null(members, name)?.ok_or_else(|| bad(format!("\"{name}\" must be text")))
}

/// `can`: the kinds of thing the host can fetch.
fn kinds(value: &Value) -> Result<Vec<&'static str>> {
    let wrong = || bad(format!("\"can\" must be a list of: {}", KINDS.join(", ")));
    value
        .as_array()
        .ok_or_else(wrong)?
        .iter()
        .map(|name| {
            let known = KINDS.iter().find(|k| name.as_str() == Some(k));
            known.copied().ok_or_else(wrong)
        })
        .collect()
}

/// One call, as the host describes it.
struct Call<'a> {
    action: &'a str,
    /// None when it could not be made: see `resource_error`.
    resource: Option<&'a str>,
    /// A second text for the same call that counts too: its arguments as they
    /// were sent, before defaults were filled in.
    resource_as_sent: Option<&'a str>,
    resource_error: Option<&'a str>,
    target: Option<&'a str>,
    tier: Option<&'a str>,
    /// What the call spends. A value that is not a number is kept, and refuses
    /// the call.
    amount: Option<&'a Value>,
    /// Use the credential up. False only for a published document that is
    /// shown again and again, such as an agent card.
    consume: bool,
    live_pass: Option<&'a Value>,
    peer_spiffe_id: Option<&'a str>,
    log_resource: Option<&'a str>,
    /// The digest of the call's arguments (`args=sha256:...` or `args=-`),
    /// from an adapter that has one. Both log lines show it.
    log_args: Option<&'a str>,
    /// The call answers a question the tool asked.
    later_round: bool,
    /// A `VouchSpiffeBinding` that came with the call.
    spiffe_binding: Option<&'a Value>,
    /// The session proof that came beside the call: the call credential
    /// signed again by the session key its job pass names.
    session_proof: Option<&'a Value>,
    /// The server looked which workload is calling, whatever it found.
    peer_read: bool,
    /// The callers the adapter names one by one, outside the policy (such as
    /// the DIDs of a role mapping).
    callers_by_name: Vec<String>,
    /// The names of the arguments the tool takes, when the server knows them:
    /// a call under a job card is held to them.
    takes: Option<&'a Value>,
    /// The tool takes arguments that `takes` does not list too, or nobody
    /// knows which it takes.
    takes_any: bool,
}

impl<'a> Call<'a> {
    fn read(value: &'a Value) -> Result<Self> {
        let members = object(
            value,
            &[
                "action",
                "resource",
                "resourceAsSent",
                "resourceError",
                "target",
                "tier",
                "amount",
                "consume",
                "livePass",
                "peerSpiffeId",
                "logResource",
                "logArgs",
                "laterRound",
                "spiffeBinding",
                "sessionProof",
                "peerRead",
                "callersByName",
                "takes",
                "takesAny",
            ],
        )?;
        let text = |name: &str| match members.contains_key(name) {
            true => text_or_null(members, name),
            false => Ok(None),
        };
        let flag = |name: &str, otherwise: bool| match members.get(name) {
            None => Ok(otherwise),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(bad(format!("\"{name}\" must be true or false"))),
        };
        Ok(Call {
            action: needed_text(members, "action")?,
            resource: text_or_null(members, "resource")?,
            resource_as_sent: text("resourceAsSent")?,
            resource_error: text("resourceError")?,
            target: text("target")?,
            tier: text("tier")?.filter(|t| !t.is_empty()),
            amount: members.get("amount"),
            consume: flag("consume", true)?,
            live_pass: members.get("livePass").filter(|v| !v.is_null()),
            peer_spiffe_id: text("peerSpiffeId")?,
            log_resource: text("logResource")?,
            log_args: text("logArgs")?,
            later_round: flag("laterRound", false)?,
            spiffe_binding: members.get("spiffeBinding").filter(|v| !v.is_null()),
            session_proof: members.get("sessionProof").filter(|v| !v.is_null()),
            peer_read: flag("peerRead", false)?,
            callers_by_name: match members.get("callersByName") {
                None => Vec::new(),
                Some(Value::Array(dids)) => dids
                    .iter()
                    .map(|did| did.as_str().map(String::from))
                    .collect::<Option<_>>()
                    .ok_or_else(|| bad("\"callersByName\" must be a list of DIDs"))?,
                Some(_) => return Err(bad("\"callersByName\" must be a list of DIDs")),
            },
            takes: members.get("takes").filter(|v| !v.is_null()),
            takes_any: flag("takesAny", false)?,
        })
    }
}

/// What the host fetched, and what it was asked for. Every round asks again
/// from the start, so an answer counts only when this check asked for it, and
/// a `fetch` names only what has no answer yet.
pub(crate) struct Answers<'a> {
    given: Vec<(&'static str, &'a Map<String, Value>)>,
    asked: Vec<(&'static str, String)>,
    rounds: usize,
}

impl<'a> Answers<'a> {
    pub(crate) fn read(value: &'a Value) -> Result<Self> {
        let mut given = Vec::new();
        let kinds = [&KINDS[..], &[FRESH]].concat();
        for (kind, answers) in object(value, &kinds)? {
            let kind = kinds.iter().find(|k| *k == kind).copied();
            let answers = answers.as_object();
            given.push(
                kind.zip(answers)
                    .ok_or_else(|| bad("each kind of answer must be an object"))?,
            );
        }
        Ok(Answers {
            given,
            asked: Vec::new(),
            rounds: 1,
        })
    }

    fn get(&self, kind: &str, name: &str) -> Option<&'a Value> {
        self.given.iter().find(|(k, _)| *k == kind)?.1.get(name)
    }

    /// Asks for one round's worth of things. Goes on when they are all here,
    /// and stops the check when they are not.
    fn ask(&mut self, wanted: Vec<(&'static str, String)>) -> core::result::Result<(), Halt> {
        let mut new: Vec<(&'static str, String)> = Vec::new();
        for item in wanted {
            if !self.asked.contains(&item) && !new.contains(&item) {
                new.push(item);
            }
        }
        if new.is_empty() {
            return Ok(());
        }
        if self.rounds == MAX_ROUNDS {
            return Err(Halt::Host("the check needs too many rounds of fetching"));
        }
        self.rounds += 1;
        self.asked.extend(new.iter().cloned());
        let here = new.iter().filter(|(k, n)| self.get(k, n).is_some()).count();
        if here == new.len() {
            return Ok(());
        }
        if here > 0 {
            return Err(Halt::Host("the host left out an answer"));
        }
        self.only_what_was_asked()?;
        let mut fetch: Map<String, Value> = Map::new();
        for (kind, name) in new {
            let names = fetch.entry(kind).or_insert_with(|| json!([]));
            if let Value::Array(names) = names {
                names.push(json!(name));
            }
        }
        Err(Halt::Fetch(fetch))
    }

    /// Refuses when the host handed over something this check did not ask for.
    pub(crate) fn only_what_was_asked(&self) -> core::result::Result<(), Halt> {
        let asked =
            |kind: &str, name: &str| self.asked.iter().any(|(k, n)| *k == kind && n == name);
        let all_asked = self
            .given
            .iter()
            .all(|(kind, answers)| answers.keys().all(|name| asked(kind, name)));
        match all_asked {
            true => Ok(()),
            false => Err(Halt::Host("the host gave an answer that was not asked for")),
        }
    }
}

// ---------------------------------------------------------------------------
// Verify one credential, and ask the host on the way
// ---------------------------------------------------------------------------

/// The host of one check: what it can fetch, and what it fetched.
pub(crate) struct Host<'a> {
    pub(crate) now_ns: i128,
    pub(crate) can: Vec<&'static str>,
    pub(crate) answers: Answers<'a>,
    /// False: no DID document or log is read.
    pub(crate) did_resolution: bool,
    /// The only hosts to fetch from. Empty means any.
    pub(crate) hosts: &'a [String],
    /// The newest version of every did:webvh log that verified, by DID, for
    /// the host to remember.
    pub(crate) seen: Map<String, Value>,
}

/// Why a check goes no further in this round.
pub(crate) enum Halt {
    /// The host fetches these and comes again.
    Fetch(Map<String, Value>),
    /// The host did not keep to the rounds. The text is for the log.
    Host(&'static str),
    Refused(NotVerified),
}

/// A credential that does not verify.
pub(crate) struct NotVerified {
    /// The verifier's reason, as [`decision::decide`] gives it.
    pub(crate) reason: String,
    /// More about it, for the log.
    pub(crate) note: Option<String>,
}

impl From<NotVerified> for Halt {
    fn from(why: NotVerified) -> Self {
        Halt::Refused(why)
    }
}

/// Verify one credential. The order is always this one:
///
/// 1. every check that needs nothing fetched;
/// 2. the delegation chain from the trusted root down, asking for one DID
///    document or did:webvh log at a time. A DID is looked up only when every
///    grant above it has verified, so a stranger never chooses a host;
/// 3. the signatures, and the server's own `revoked` list;
/// 4. the status lists, all in one round, none older than `max_age` seconds.
///
/// `request` is a decision request ([`decision::decide_json_with_clock`]) with
/// the credential as an object, and without documents or status lists. The
/// answer is the verifier's, for a credential that is valid, with a
/// `replay.expiresAt` that fits every verifier: `validUntil` plus the largest
/// clock skew there is. Nothing is marked used.
pub(crate) fn verify_credential(
    mut request: Value,
    revoked: Option<&str>,
    max_age: Option<u64>,
    host: &mut Host,
) -> core::result::Result<Value, Halt> {
    let clock = LogClock::At(host.now_ns);
    let credential = request["credential"].clone();
    let links = chain_of(&credential);
    // Named only when the chain really breaks the replica rule, not for any
    // failure of a chain that has a replica in it.
    let replica = {
        let flags: Vec<bool> = links
            .iter()
            .map(|l| l.get("parentCredential").is_some_and(is_replica_grant))
            .collect();
        let under_card = links
            .first()
            .and_then(|l| l.get("parentCredential"))
            .is_some_and(|root| crate::job::job_of(root).is_some());
        crate::grant_chain::replica_rule_broken(&flags, under_card).is_some()
    };
    let ask = |rule: fn(&Value, LogClock) -> Result<Value>, request: &Value| {
        let answer = rule(request, clock).map_err(|error| NotVerified {
            reason: error.to_string(),
            note: None,
        })?;
        // The two names a refusal has in the verifier's answers.
        let reason = answer.get("refusal").or_else(|| answer.get("reason"));
        let refused = reason.is_some_and(|r| !r.is_null());
        if !refused && answer.get("valid") != Some(&Value::Bool(false)) {
            return Ok(answer);
        }
        let text = |name: &str| answer.get(name).and_then(Value::as_str).map(String::from);
        Err(NotVerified {
            reason: reason.and_then(Value::as_str).unwrap_or_default().into(),
            note: replica
                .then(|| REASON_REPLICA_CHAIN_TOO_LONG.to_string())
                .or_else(|| text("revokedEntry").map(|entry| format!("revoked_list:{entry}")))
                .or_else(|| text("cause")),
        })
    };

    // One store may serve verifiers with other clock skews. So it remembers a
    // credential until none of them accepts it any more, whatever the skew here.
    let now = request["now"].as_str().unwrap_or_default().to_string();
    let remembered = |mut answer: Value| {
        let (skew, window) = (
            MAX_CLOCK_SKEW_SECONDS,
            decision::DEFAULT_MAX_REPLAY_WINDOW_SECONDS,
        );
        let replay = decision::replay_identity(&credential, &now, skew, window);
        let replay = replay.map_err(|error| NotVerified {
            reason: error.to_string(),
            note: None,
        })?;
        answer["replay"]["expiresAt"] = json!(replay.expires_at);
        Ok(answer)
    };

    // What needs nothing fetched comes first, and says what to fetch.
    let documents = with(&request, "phase", json!("documents"));
    let plan = ask(decision::fetch_plan_json_with_clock, &documents)?;
    let wanted = plan["dids"].as_array().cloned().unwrap_or_default();

    request["documents"] = json!({});
    let signers = links.iter().filter_map(|link| link["issuer"].as_str());
    let signers = signers.chain(decision::issuer_did(&credential));
    for (i, did) in signers.enumerate() {
        let kind = match did_webvh::is_did_webvh(did) {
            true => "logs",
            false => "documents",
        };
        let known = request["documents"].get(did).is_some();
        if known || !wanted.contains(&json!(did)) || !host.may_read(kind, did) {
            continue;
        }
        if i > 0 && host.answers.get(kind, did).is_none() {
            // An answer that is here was asked for in an earlier round. The
            // whole chain is checked again below, with every key.
            let above = with(&request, "throughLink", json!(i));
            ask(decision::delegation_chain_json_with_clock, &above)?;
        }
        host.answers.ask(vec![(kind, did.to_string())])?;
        let document = match kind {
            "logs" => host.log_state(did),
            _ => read_document(host.answers.get(kind, did))?,
        };
        if let Some(document) = document {
            request["documents"][did] = document;
        }
    }

    let mut first = with(&request, "checkStatus", json!(false));
    if let Some(list) = revoked {
        first["revokedList"] = json!(list);
    }
    let verified = ask(decision::decide_json_with_clock, &first)?;
    if request["checkStatus"] == Value::Bool(false) {
        return remembered(verified);
    }
    let lists = with(&request, "phase", json!("statusLists"));
    let plan = ask(decision::fetch_plan_json_with_clock, &lists)?;
    let urls = plan["statusLists"].as_array().into_iter().flatten();
    let urls: Vec<String> = urls.filter_map(|u| u.as_str().map(String::from)).collect();
    if urls.is_empty() {
        return remembered(verified);
    }
    let mut fresh = Vec::new();
    loop {
        let lists = host.status_lists(&urls, &fresh, max_age)?;
        request["statusLists"] = lists.usable;
        let why = match ask(decision::decide_json_with_clock, &request) {
            Ok(verified) => return remembered(verified),
            Err(why) => why,
        };
        // The credential's own lists come first, then the ones of its grants.
        let of_a_grant = why.reason.strip_prefix("delegation_");
        if of_a_grant.unwrap_or(&why.reason) != status_list::STATUS_UNAVAILABLE {
            return Err(why.into());
        }
        // A copy the host had kept may be the reason. Each is asked for again
        // once: the ones known to be bad, or else the ones that were read.
        let mut again = lists.kept_and_bad;
        if again.is_empty() && lists.unused.is_none() {
            let grants = links.iter().filter_map(|link| link.get("parentCredential"));
            let read: Vec<&Value> = match of_a_grant {
                None => vec![&credential],
                Some(_) => grants.collect(),
            };
            again = lists.kept;
            again.retain(|url| read.iter().any(|c| names_list(c, url)));
        }
        if again.is_empty() {
            let does_not_fit = "the status list does not fit this credential: it has expired, its \
                                signature is wrong, or it is another list";
            let unused = lists.unused.unwrap_or(does_not_fit);
            let note = why.note.or_else(|| Some(unused.into()));
            return Err(NotVerified { note, ..why }.into());
        }
        let wanted = again.iter().map(|url| (FRESH, url.clone()));
        host.answers.ask(wanted.collect())?;
        fresh.extend(again);
    }
}

/// The status lists of one check.
struct StatusLists {
    /// The ones that may be used, by URL.
    usable: Value,
    /// Usable ones that the host had kept from before.
    kept: Vec<String>,
    /// Kept ones that may not be used.
    kept_and_bad: Vec<String>,
    /// Why the first one that may not be used was left out, for the log.
    unused: Option<&'static str>,
}

impl Host<'_> {
    /// Whether a DID's document or log may be asked for.
    fn may_read(&self, kind: &str, did: &str) -> bool {
        let listed = |host: String| self.hosts.is_empty() || host_listed(&host, self.hosts);
        self.did_resolution && self.can.contains(&kind) && web_host(did).is_some_and(listed)
    }

    /// The document a did:webvh log gives for its DID, once the whole log has
    /// verified and still holds the newest version this host has seen. What
    /// verified is remembered, also from a log that ends the DID.
    ///
    /// None only when no log came. A log that came and was refused gives a
    /// document the decision refuses ([`decision::refused_log_document`]):
    /// whoever serves a broken log must not pass for one that is offline.
    ///
    /// The answer must say what was seen, null for nothing: a host that leaves
    /// it out has no way to notice an old log.
    fn log_state(&mut self, did: &str) -> Option<Value> {
        let answer = self.answers.get("logs", did).filter(|a| !a.is_null())?;
        let refused = Some(json!({}));
        let (Some(text), Some(seen), Some(2)) = (
            answer.get("text").and_then(Value::as_str),
            answer.get("seen"),
            answer.as_object().map(Map::len),
        ) else {
            return refused;
        };
        let options = match seen {
            Value::Null => Some(VerifyOptions::new()),
            seen => seen
                .as_str()
                .and_then(|seen| VerifyOptions::new().with_seen_version_id(seen).ok()),
        };
        let Some(options) = options else {
            return refused;
        };
        let state = did_webvh::verify_log(did, text.as_bytes(), self.now_ns, &options);
        let (document, version) = match state {
            Ok(state) => (state.document, Some(state.latest_version_id)),
            Err(problem) => (
                decision::refused_log_document(&problem),
                problem.latest_version_id,
            ),
        };
        if let Some(version) = version {
            self.seen.insert(did.into(), json!(version));
        }
        Some(document)
    }

    /// The status lists at `urls`, after asking for them. The ones in `fresh`
    /// were asked for again.
    fn status_lists(
        &mut self,
        urls: &[String],
        fresh: &[String],
        max_age: Option<u64>,
    ) -> core::result::Result<StatusLists, Halt> {
        if self.can.contains(&"statusLists") {
            let wanted = urls.iter();
            let wanted = wanted.filter(|url| url_problem(url, self.hosts).is_none());
            let wanted = wanted.map(|url| ("statusLists", url.clone())).collect();
            self.answers.ask(wanted)?;
        }
        let mut unused = None;
        let mut usable = json!({});
        let (mut kept, mut kept_and_bad) = (Vec::new(), Vec::new());
        for url in urls {
            let again = fresh.contains(url);
            let kind = if again { FRESH } else { "statusLists" };
            let answer = self.answers.get(kind, url);
            // A list asked for again must be one fetched just now.
            let (list, was_kept) = match again {
                true => (answer.and_then(plain_list), false),
                false => answer.map_or((None, false), kept_list),
            };
            let problem = url_problem(url, self.hosts).or_else(|| match &list {
                None => Some("the status list could not be fetched"),
                Some(list) => max_age.and_then(|max| self.age_problem(list, max)),
            });
            if was_kept && !again {
                match problem {
                    None => kept.push(url.clone()),
                    Some(_) => kept_and_bad.push(url.clone()),
                }
            }
            match (problem, list) {
                (None, Some(list)) => usable[url] = list,
                _ => unused = unused.or(problem),
            }
        }
        Ok(StatusLists {
            usable,
            kept,
            kept_and_bad,
            unused,
        })
    }

    fn age_problem(&self, list: &Value, max_age: u64) -> Option<&'static str> {
        let issued = list.get("validFrom").and_then(Value::as_str);
        match issued.and_then(|t| parse_protocol_time_ns(t).ok()) {
            None => Some("the status list has no validFrom, so its age is not known"),
            Some(issued) => (self.now_ns - issued > seconds(max_age))
                .then_some("the status list is older than this tier accepts"),
        }
    }
}

// ---------------------------------------------------------------------------
// One round
// ---------------------------------------------------------------------------

/// One round of a decision. The answer's `next` is `fetch`, `mark` or `done`.
/// The last two bring `seen`, the newest version of each did:webvh log that
/// verified: the host remembers them, and says so with the log next time.
///
/// The request is `{"fn": "step", "policy": text, "credential": the text as
/// received | null, "call": {...}, "now", "revokedList": text | null, "can":
/// [...], "answers": {...}}`, and maybe `"escrowKey"`, the key an intent
/// seal's receipt is checked with. All but the last must be there.
///
/// The last round decides alone, on what it is given. So the host takes one
/// copy of everything before the first round, hands that copy over in every
/// round, and then runs that call and no other. Only the time may move on, and
/// never back.
///
/// The call may run only when a decision says `"allowed": true`. With `mark`,
/// the host asks its replay store about `replay` once and takes the one answer
/// that fits. An error is a refusal.
fn step_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "policy",
            "credential",
            "call",
            "now",
            "revokedList",
            "can",
            "answers",
            "escrowKey",
            "workspace",
            "card",
            "singleUse",
            "job",
        ],
    )?;
    let now = needed_text(members, "now")?;
    let now_ns = parse_protocol_time_ns(now)?.div_euclid(1000) * 1000;
    let policy = policy::load(needed_text(members, "policy")?, "policy")
        .map_err(|_| bad("the policy did not load"))?;
    // An agent card brings its own credential, and says which call it is.
    let card = match members.get("card").filter(|v| !v.is_null()) {
        None => None,
        Some(Value::String(text)) => Some(AgentCard::read(text)),
        Some(_) => return Err(bad("\"card\" must be the text of the card")),
    };
    let single_use = match members.get("singleUse") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(bad("\"singleUse\" must be true or false")),
    };
    let unread = card.as_ref().and_then(|c| c.as_ref().err());
    let card = card.as_ref().and_then(|c| c.as_ref().ok());
    let (card_credential, card_call) = match card {
        Some(card) => (
            card.credential().map_or(Value::Null, Value::String),
            card.call(single_use),
        ),
        None => (
            Value::Null,
            json!({"action": CARD_ACTION, "resource": CARD_RESOURCE}),
        ),
    };
    let has_card = card.is_some() || unread.is_some();
    let (credential, call) = match has_card {
        true => (&card_credential, &card_call),
        false => (needed(members, "credential")?, needed(members, "call")?),
    };
    let workspace = match members.get("workspace").filter(|v| !v.is_null()) {
        None => None,
        Some(v) => Some(Workspace::read(v).map_err(bad)?),
    };
    let job = match members.get("job").filter(|v| !v.is_null()) {
        None => None,
        Some(v) => Some(JobRound::read(v)?),
    };
    let mut check = Check {
        policy: &policy,
        call: Call::read(call)?,
        now: decision::format_time_micros(now_ns)?,
        host: Host {
            now_ns,
            can: kinds(needed(members, "can")?)?,
            answers: Answers::read(needed(members, "answers")?)?,
            did_resolution: policy.network.did_resolution,
            hosts: &policy.network.fetch_hosts,
            seen: Map::new(),
        },
        revoked: text_or_null(members, "revokedList")?,
        escrow_key: members.get("escrowKey").filter(|v| !v.is_null()),
        known: Known::default(),
        workspace,
        card,
        bound_until: None,
        job,
        job_marks: false,
        job_call_ed25519_alone: false,
    };
    if let Some(problem) = unread {
        let (reason, detail, _) = problem.refusal();
        let why = Refusal::new(reason).detail(detail.unwrap_or_default());
        let decision = check.refused(why).to_json();
        return Ok(json!({ "next": "done", "decision": decision, "seen": {} }));
    }
    let mut reply = match check.decide(credential) {
        Err(Stop::Fetch(wanted)) => json!({ "next": "fetch", "fetch": wanted }),
        Err(Stop::Take(take)) => json!({ "next": "take", "take": take }),
        Err(Stop::Refuse(why)) => {
            json!({ "next": "done", "decision": check.refused(why).to_json() })
        }
        Ok((allowed, None)) => json!({ "next": "done", "decision": allowed.to_json() }),
        Ok((allowed, Some(replay))) => {
            let used = check.refused(Refusal::new(REASON_ALREADY_USED));
            let failed = Refusal::new(REASON_DID_NOT_VERIFY).detail(DETAIL_STORE_UNAVAILABLE);
            // A call under a job card is counted after the mark: the host
            // marks, then steps again with `job.marked`, and the next round
            // runs every check again on its clock before the take.
            let first = match check.job_marks {
                true => Value::Null,
                false => allowed.to_json(),
            };
            let mut reply = json!({
                "next": "mark",
                "replay": replay,
                "ifFirst": first,
                "ifUsed": used.to_json(),
                "ifFailed": check.refused(failed).to_json(),
            });
            if check.job_marks {
                reply["then"] = json!("step");
            }
            // A binding may end while the replay store is asked. The host
            // then gives this answer instead.
            if let Some(until) = check.bound_until {
                let ended = Refusal::new(REASON_UNTRUSTED_ISSUER)
                    .detail(spiffe_binding::DETAIL_BINDING_INVALID);
                reply["bindingUntil"] = json!(until as f64 / 1e9);
                reply["ifBindingEnded"] = check.refused(ended).to_json();
            }
            reply
        }
    };
    if reply["next"] != "fetch" {
        reply["seen"] = Value::Object(check.host.seen);
    }
    Ok(reply)
}

/// The guard's answer for one call.
struct Decision {
    allowed: bool,
    reason: Option<&'static str>,
    detail: Option<String>,
    note: Option<String>,
    rule_id: Option<String>,
    known: Known,
    /// The exact code of a refusal, or None.
    code: Option<&'static str>,
    /// The line for the server's log.
    log: String,
}

/// What the check has learnt so far. It goes into every decision.
#[derive(Clone, Default)]
struct Known {
    /// The issuer's DID, when it is safe to print.
    issuer: Option<String>,
    /// The tier, once the freshness checks use it.
    tier: Option<String>,
    /// The verified credential in short, once it has verified.
    passport: Option<Value>,
}

impl Decision {
    fn to_json(&self) -> Value {
        let help = self
            .reason
            .and_then(|reason| help_for(reason, self.detail.as_deref()));
        json!({
            "allowed": self.allowed,
            "reason": self.reason,
            "detail": self.detail,
            "help": help,
            "code": self.code,
            "note": self.note,
            "issuer": self.known.issuer,
            "ruleId": self.rule_id,
            "tier": self.known.tier,
            "passport": self.known.passport,
            "log": self.log,
        })
    }
}

/// One check of one call, from step 1, with everything handed over so far.
struct Check<'a> {
    policy: &'a Policy,
    call: Call<'a>,
    now: String,
    host: Host<'a>,
    /// This server's revoked list. Empty text is a list that cannot be read.
    revoked: Option<&'a str>,
    escrow_key: Option<&'a Value>,
    known: Known,
    /// The SPIFFE bindings, when this guard checks which workload calls.
    workspace: Option<Workspace<'a>>,
    /// The agent card whose credential this is.
    card: Option<&'a AgentCard>,
    /// The last moment the binding that counted still counts.
    bound_until: Option<i128>,
    /// What the host did so far for a call under a job card, when it counts
    /// job calls. None: it cannot, and every call under a card is refused.
    job: Option<JobRound<'a>>,
    /// The mark this round asks for is the job's: the host steps again after.
    job_marks: bool,
    /// The call is under a job card and carries the Ed25519 proof alone (a
    /// helper's call, under the guard's opt-out). The log line says so.
    job_call_ed25519_alone: bool,
}

/// The start of the log note for a credential that did not verify because
/// this policy pins no ML-DSA key for a did:key it trusts.
pub const NOTE_NO_MLDSA_PIN: &str =
    "post-quantum checks are on, and the policy pins no ML-DSA key for";

/// The start of the log note for an agent whose grant does not say which
/// ML-DSA key is its own.
pub const NOTE_GRANT_NAMES_NO_KEY: &str = "a grant does not name the ML-DSA key of";

/// The start of the log note for a call or a grant with one signature, where
/// the policy asks for both.
pub const NOTE_ONE_SIGNATURE: &str = "this policy asks for two signatures, Ed25519 and ML-DSA, and";

/// That note when the call or a grant of its chain carries the Ed25519 proof
/// alone.
fn one_signature_note(credential: &Value) -> Option<String> {
    let alone = |document: &Value| {
        let suites = crate::proof_json::proof_suites(document);
        !suites.is_empty() && suites.iter().all(|suite| *suite == "eddsa-jcs-2022")
    };
    let what = if alone(credential) {
        "the call"
    } else if crate::job::chain_grants(credential).into_iter().any(alone) {
        "a grant in its chain"
    } else {
        return None;
    };
    Some(format!(
        "{NOTE_ONE_SIGNATURE} {what} has Ed25519 alone. Make the grant and sign the call with \
         Vouch Protocol 5.1.0 or later, which signs with both. To take one signature instead, set \
         credential.requirePostQuantum to false in this policy"
    ))
}

/// True when the credential carries an ML-DSA proof.
fn carries_mldsa(credential: &Value) -> bool {
    crate::proof_json::proof_suites(credential)
        .iter()
        .any(|suite| suite.starts_with("mldsa"))
}

/// True for a did:key of an Ed25519 key: plain letters and digits, so safe in
/// a log line.
fn is_ed25519_did(did: &str) -> bool {
    did.strip_prefix("did:key:z6Mk").is_some_and(|rest| {
        rest.len() == 44
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() && !b"0OIl".contains(&b))
    })
}

/// The log note for `did`, a did:key with no ML-DSA key pinned, and how to
/// pin it.
fn no_pin_note(did: &str) -> String {
    let ed25519 = &did["did:key:".len()..];
    format!(
        "{NOTE_NO_MLDSA_PIN} {did}: a did:key names only its Ed25519 key. Pin its ML-DSA key in \
         trust.keys: \"{did}\": {{\"ed25519\": \"{ed25519}\", \"mldsa\": \"<what vouch whoami \
         --mldsa-key prints on the signer's computer>\"}}"
    )
}

/// The log note for the agent `did`, and the two ways out.
fn grant_names_no_key_note(did: &str) -> String {
    format!(
        "{NOTE_GRANT_NAMES_NO_KEY} {did}. Have the agent write its line with `vouch whoami --keys \
         > agent.txt`, and make its grant or job card again for that line (`vouch delegate --to \
         agent.txt`). Or pin its key here: `vouch trust --mldsa-key agent.txt`. A helper made \
         with 5.1.0 or later needs neither"
    )
}

/// The note of an allowed call under a job card that carries the Ed25519
/// proof alone. The policy accepts that (`requirePostQuantum: false`), and
/// the log says so in plain words.
pub const NOTE_JOB_CALL_ED25519_ALONE: &str =
    "the call under the job card is signed with Ed25519 alone";

/// `job` of a step: the host's job store and what it did so far.
/// `{storeId, arguments, marked?, taken?}`.
struct JobRound<'a> {
    store_id: Option<&'a str>,
    arguments: &'a Value,
    marked: bool,
    taken: Option<&'a Value>,
}

impl<'a> JobRound<'a> {
    fn read(value: &'a Value) -> Result<Self> {
        let m = object(value, &["storeId", "arguments", "marked", "taken"])?;
        let store_id = match m.get("storeId") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => return Err(bad("\"job.storeId\" must be text, or null")),
        };
        let arguments = m
            .get("arguments")
            .filter(|a| a.is_object())
            .ok_or_else(|| bad("\"job.arguments\" must be the call's arguments, as an object"))?;
        let marked = match m.get("marked") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(bad("\"job.marked\" must be true or false")),
        };
        Ok(JobRound {
            store_id,
            arguments,
            marked,
            taken: m.get("taken").filter(|t| !t.is_null()),
        })
    }
}

/// A credential that verified.
struct Verified {
    credential: Value,
    passport: Value,
    /// The Ed25519 key it was checked with, as Multikey text.
    issuer_key: Value,
    /// The ML-DSA key it was checked with too (raw), when it carried that
    /// proof.
    issuer_mldsa_key: Option<Vec<u8>>,
    /// `{"key", "expiresAt"}` for the replay store, which keeps the key until
    /// then.
    replay: Value,
}

impl<'a> Check<'a> {
    /// The steps, in order. The decision to allow, with what the replay store
    /// must be asked first.
    fn decide(&mut self, raw: &Value) -> core::result::Result<(Decision, Option<Value>), Stop> {
        let p = self.policy;
        if let Some(problem) = policy_problem(p, &self.host.can) {
            return Err(Refusal::failed(Some(&problem)).into());
        }

        if self.call.resource_error == Some(OWN_CREDENTIAL) {
            return Err(Refusal::new(REASON_NOT_PROTECTED)
                .detail(DETAIL_OWN_CREDENTIAL)
                .into());
        }

        // 1. Read the credential.
        let text = match raw {
            Value::Null => return Err(Refusal::new(REASON_NO_CREDENTIAL).into()),
            Value::String(s) if s.is_empty() => {
                return Err(Refusal::new(REASON_NO_CREDENTIAL).into())
            }
            Value::String(s) => s,
            _ => return Err(not_readable(DETAIL_NOT_OBJECT).into()),
        };
        // This reading is only for the claims. Whether the text verifies is
        // decided on a strict one, in step 6.
        let credential = read_claims(text, p.credential.max_bytes)?;

        // 2. The claimed issuer, before anything is fetched.
        let claimed = match credential.get("issuer") {
            Some(Value::Object(issuer)) => issuer.get("id"),
            other => other,
        };
        let Some(claimed) = claimed.and_then(Value::as_str).filter(|d| !d.is_empty()) else {
            return Err(Refusal::new(REASON_DID_NOT_VERIFY)
                .detail(DETAIL_NO_ISSUER)
                .into());
        };
        self.known.issuer = printable_did(claimed);
        if !self.accepts(claimed, has_chain(&credential)) {
            let grant = if p.trust.roots.is_empty() {
                ""
            } else {
                NO_GRANT
            };
            // The code is the verifier's for a credential that needs a chain,
            // only when this guard takes delegates and this one came with none.
            let needs_chain = !p.trust.roots.is_empty()
                && p.trust.delegates_accepted()
                && !has_chain(&credential);
            return Err(Refusal {
                detail: self.known.issuer.as_ref().map(|d| format!("{d}{grant}")),
                ..Refusal::new(REASON_UNTRUSTED_ISSUER)
            }
            .code(needs_chain.then_some(decision::REASON_CHAIN_REQUIRED))
            .into());
        }

        // 3. The claimed intent is this call.
        let claimed_intent = &credential["credentialSubject"]["intent"];
        let resource = self.resource(claimed_intent)?;
        let target = self.call.target.or(p.target.as_deref());
        self.is_this_call(claimed_intent, target, resource)?;

        // 4. How long it lasts and whether it needs a chain, as claimed.
        self.lifetime(&credential, false)?;
        self.chain_rule(claimed, has_chain(&credential))?;
        if !p.network.fetch_hosts.is_empty() {
            let dids = chain_of(&credential)
                .iter()
                .flat_map(|link| [link.get("issuer"), link.get("subject")])
                .filter_map(|did| did.and_then(Value::as_str));
            for host in core::iter::once(claimed)
                .chain(dids)
                .filter_map(|d| self.host_of(d))
            {
                if !host_listed(&host, &p.network.fetch_hosts) {
                    return Err(Refusal::failed(Some("host not in fetchHosts")).into());
                }
            }
        }

        // 5. The rules, on the claimed values. What an `except` says of the
        // DIDs in the chain waits for step 7, once the chain has verified.
        let asked_target = target.unwrap_or_default();
        let rule = p
            .rules
            .check(claimed, self.call.action, asked_target, resource, Some(&[]));
        // A stricter tier of an agent above the caller holds already here: it
        // says how old a status list may be.
        let above: Vec<String> = chain_of(&credential)
            .iter()
            .flat_map(|link| [link.get("issuer"), link.get("subject")])
            .filter_map(|did| did.and_then(Value::as_str).map(String::from))
            .collect();
        let tier = self.tier_for(&rule, asked_target, resource, &above);

        // 6. Verify, without using the credential up.
        let verified = match self.verify(text, claimed, &tier) {
            Err(Stop::Refuse(why)) if !rule.allow => {
                let early = format!("{RULES_FIRST}{}", rule.reason);
                return Err(why.note(Some(early)).into());
            }
            other => other?,
        };
        let passport = &verified.passport;
        self.known.passport = Some(passport.clone());
        if !rule.allow {
            return Err(rules_refusal(&rule).into());
        }

        // 7. The verified values again.
        self.is_this_call(&passport["intent"], target, resource)?;
        self.lifetime(passport, true)?;
        let links = passport["delegationChain"].as_array();
        let links = links.map(Vec::as_slice).unwrap_or_default();
        let issuer = passport["issuer"].as_str().unwrap_or_default();
        self.chain_rule(issuer, !links.is_empty())?;
        self.grant_lifetime(links)?;
        let intents: Vec<Value> = links.iter().map(|l| l["intent"].clone()).collect();
        if crate::grant_chain::replica_rule_broken_intents(&intents).is_some() {
            return Err(replica_refusal().into());
        }
        let chain: Vec<String> = links
            .iter()
            .flat_map(|link| [&link["issuer"], &link["subject"]])
            .filter_map(|did| did.as_str().map(String::from))
            .collect();
        let rule = p.rules.check(
            issuer,
            self.call.action,
            asked_target,
            resource,
            Some(&chain),
        );
        if !rule.allow {
            return Err(rules_refusal(&rule).into());
        }

        // 8. How fresh the tier wants the caller's standing.
        let tier = self.tier_for(&rule, asked_target, resource, &chain);
        self.known.tier = Some(tier.clone());
        self.freshness(&tier, issuer, links, &verified)?;
        self.registry(issuer, links)?;
        self.workspace_check(text, issuer, &verified)?;
        self.card_check(passport)?;
        self.spent_amount(&passport["intent"])?;
        self.host.answers.only_what_was_asked()?;

        // The job step: the card's lines, after the guard's own rules (they
        // stay the ceiling). A host that cannot count job calls refuses every
        // call under a card, never allowing one uncounted.
        let mut counted = false;
        if crate::job::under_card(&verified.credential, resource) {
            let Some(job) = self.job.as_ref() else {
                let code = crate::job::CODE_UNAVAILABLE;
                return Err(Refusal::new(crate::job::reason_for(code))
                    .detail(DETAIL_NO_JOB_COUNTER)
                    .code(Some(code))
                    .into());
            };
            let call = json!({
                "action": self.call.action,
                "target": asked_target,
                "resource": resource,
                "arguments": job.arguments,
                "takes": self.call.takes,
                "takesAny": self.call.takes_any,
            });
            // `credential.requirePostQuantumJobCards`: the owners pinned with
            // an ML-DSA key, each with that key.
            let pins: Option<Map<String, Value>> =
                (self.policy.credential.require_post_quantum_job_cards).then(|| {
                    let trust = &self.policy.trust;
                    trust
                        .keys
                        .iter()
                        .filter_map(|(did, k)| Some((did.clone(), json!(k.mldsa.as_ref()?))))
                        .collect()
                });
            let checked = crate::job_guard::checked(
                &verified.credential,
                None,
                &call,
                job.store_id,
                pins.as_ref(),
            )
            .map_err(|e| Refusal::failed(Some(&e.to_string())))?;
            let consume = self.call.consume;
            let done = crate::job_guard::Done {
                marked: job.marked,
                // Each round after the mark runs every check again on the
                // host's clock: those are the late checks.
                late: job.marked || !consume,
                taken: job.taken,
            };
            let step = crate::job_guard::next(&checked, consume, done)
                .map_err(|e| Refusal::failed(Some(&e.to_string())))?;
            if !matches!(step, crate::job_guard::Next::NotAJob) {
                self.job_call_ed25519_alone =
                    !crate::proof_json::proof_suites(&verified.credential)
                        .iter()
                        .any(|suite| suite.starts_with("mldsa"));
            }
            match step {
                crate::job_guard::Next::NotAJob => {}
                crate::job_guard::Next::Mark => self.job_marks = true,
                crate::job_guard::Next::Late => {
                    return Err(Refusal::failed(Some("the job steps came out of order")).into())
                }
                crate::job_guard::Next::Take { store } => {
                    return Err(Stop::Take(json!({
                        "store": store,
                        "storeId": checked
                            .get("countStore")
                            .or_else(|| checked.get("cardStore"))
                            .cloned()
                            .unwrap_or(Value::Null),
                        "check": checked,
                    })));
                }
                crate::job_guard::Next::Done(decided) => {
                    if !crate::job_guard::allows(&decided) {
                        return Err(job_refusal(&decided).into());
                    }
                    // Counted, after its mark: nothing is marked again.
                    counted = true;
                }
            }
        }

        // 9. and 10. Allow, once the store says that this is the first use.
        let allowed = Decision {
            allowed: true,
            reason: None,
            detail: None,
            note: self
                .job_call_ed25519_alone
                .then(|| NOTE_JOB_CALL_ED25519_ALONE.to_string()),
            rule_id: rule.rule_id,
            known: self.known.clone(),
            code: None,
            log: self.allowed_line(),
        };
        Ok((
            allowed,
            (self.call.consume && !counted).then_some(verified.replay),
        ))
    }

    // -- the last checks, each only when the guard is told to make it ------

    /// Is the agent, or anybody who gave or got a grant of its chain, on a
    /// DID revocation registry? All are asked in one round. The first answer
    /// that is not a clear no decides.
    fn registry(&mut self, issuer: &str, links: &[Value]) -> core::result::Result<(), Stop> {
        if !self.host.can.contains(&"registry") {
            return Ok(());
        }
        let mut dids = vec![issuer.to_string()];
        let chain = links.iter().flat_map(|l| [&l["issuer"], &l["subject"]]);
        for did in chain.filter_map(Value::as_str) {
            if !did.is_empty() && !dids.iter().any(|d| d == did) {
                dids.push(did.to_string());
            }
        }
        let wanted = dids.iter().map(|did| ("registry", did.clone()));
        self.host.answers.ask(wanted.collect())?;
        for did in &dids {
            match self.host.answers.get("registry", did) {
                Some(Value::Bool(false)) => {}
                Some(Value::Bool(true)) => {
                    return Err(Refusal::new(REASON_REVOKED)
                        .note(Some("issuer_revoked"))
                        .into())
                }
                _ => {
                    return Err(Refusal::new(REASON_STATUS_UNAVAILABLE)
                        .note(Some("revocation_unavailable"))
                        .into())
                }
            }
        }
        Ok(())
    }

    /// Is the caller the workload its signer bound itself to?
    fn workspace_check(
        &mut self,
        text: &str,
        issuer: &str,
        verified: &Verified,
    ) -> core::result::Result<(), Refusal> {
        let refuse = |detail: &str| Refusal::new(REASON_UNTRUSTED_ISSUER).detail(detail);
        let Some(workspace) = &self.workspace else {
            // The server read the caller's workspace, and nothing here checks
            // it.
            return match self.call.peer_spiffe_id.is_some() || self.call.peer_read {
                true => Err(refuse(DETAIL_NO_WORKSPACE_CHECK)),
                false => Ok(()),
            };
        };
        let p = self.policy;
        let claimed = read_claims(text, p.credential.max_bytes)?;
        // Any suite other than Ed25519 is a post-quantum one. Then a binding
        // counts with both proofs, the ML-DSA one under the key the call was
        // checked with.
        let post_quantum = p.credential.require_post_quantum
            || p.credential
                .require_suites
                .iter()
                .map(String::as_str)
                .chain(crate::proof_json::proof_suites(&claimed))
                .any(|suite| suite != crate::data_integrity::CRYPTOSUITE_ID)
            || p.trust
                .key(issuer)
                .is_some_and(|k| k.mldsa.is_some() || k.slhdsa128.is_some());
        let until = workspace
            .check(
                issuer,
                self.call.peer_spiffe_id,
                self.call.spiffe_binding,
                post_quantum,
                verified.issuer_key.as_str(),
                verified.issuer_mldsa_key.as_deref(),
                self.host.now_ns,
            )
            .map_err(refuse)?;
        self.bound_until = Some(until);
        Ok(())
    }

    /// Is the verified credential good for the agent card it came on?
    fn card_check(&mut self, passport: &Value) -> core::result::Result<(), Refusal> {
        let problem = self
            .card
            .and_then(|c| c.problem(passport, &self.policy.trust));
        let Some(problem) = problem else {
            return Ok(());
        };
        let (reason, detail, note) = problem.refusal();
        // A signer that may not speak for the card shows no passport.
        if reason == REASON_UNTRUSTED_ISSUER {
            self.known.passport = None;
        }
        let mut why = Refusal::new(reason).note(note);
        why.detail = detail
            .map(String::from)
            .or_else(|| self.known.issuer.clone());
        Err(why)
    }

    /// An amount that only the tool can say, asked for once all else passed.
    fn spent_amount(&mut self, intent: &Value) -> core::result::Result<(), Stop> {
        if !self.host.can.contains(&"amount") {
            return Ok(());
        }
        self.host
            .answers
            .ask(vec![("amount", "call".to_string())])?;
        let said = self.host.answers.get("amount", "call");
        let Some(spends) = said.and_then(comparable_amount) else {
            return Err(Refusal::new(REASON_MISMATCH)
                .detail(DETAIL_CALL_AMOUNT)
                .into());
        };
        if intent.get("amount").and_then(comparable_amount) != Some(spends) {
            return Err(Refusal::new(REASON_MISMATCH).detail(DETAIL_AMOUNT).into());
        }
        Ok(())
    }

    fn refused(&self, mut why: Refusal) -> Decision {
        let spent = [REASON_NO_CREDENTIAL, REASON_ALREADY_USED].contains(&why.reason);
        if self.call.later_round && spent {
            // Neither of the two has a detail of its own.
            why = why.detail(DETAIL_NEW_ROUND);
        }
        // The exact code, else the one the reason and detail have.
        let sent = code_for(why.reason, why.detail.as_deref());
        let code = why.code.or(sent);
        let log = self.refused_line(&why, code, sent);
        Decision {
            allowed: false,
            reason: Some(why.reason),
            detail: why.detail,
            note: why.note,
            rule_id: None,
            known: self.known.clone(),
            code,
            log,
        }
    }

    /// The log line of an allowed call: what the credential was verified
    /// for. A newline in one of these would forge a line, so such a text is
    /// not shown.
    fn allowed_line(&self) -> String {
        let (call, args) = (&self.call, self.call.log_args);
        let shown = match (call.log_resource, args) {
            (Some(text), _) => Some(text.to_string()),
            (None, None) => Some(short_resource(call.resource).unwrap_or("-").to_string()),
            (None, Some(_)) => None,
        };
        let mut parts: Vec<String> = shown
            .map(|text| loggable(&shortened(&text, 300), 300))
            .into_iter()
            .collect();
        parts.extend(args.map(|args| loggable(args, 160)));
        if self.job_call_ed25519_alone {
            // Said plainly: this policy takes a call with one signature.
            parts.push(format!("[{NOTE_JOB_CALL_ED25519_ALONE}]"));
        }
        let named_by = self
            .known
            .passport
            .as_ref()
            .and_then(|p| p["keyNamedBy"].as_str());
        if let Some(by) = named_by {
            // This server has the caller's post-quantum key from a grant.
            parts.push(format!("[key named by {}]", loggable(by, 160)));
        }
        let issuer = self.known.issuer.as_deref();
        format!(
            "ALLOW  {}  {}  {}",
            issuer.map_or("-".into(), |d| loggable(d, 160)),
            loggable(call.action, 160),
            parts.join(" "),
        )
    }

    /// The log line of a refused call. The claimed issuer, the action and
    /// the resource are the caller's own words, so each is a short digest,
    /// unless the issuer is one this policy names. The detail and the note
    /// are shown only in fixed words.
    fn refused_line(&self, why: &Refusal, code: Option<&str>, sent: Option<&str>) -> String {
        let issuer = self.known.issuer.as_deref();
        let issuer = match issuer.filter(|d| self.names(d)) {
            Some(named) => loggable(named, 160),
            None => log_digest(issuer),
        };
        let mut detail = loggable(why.reason, 160);
        if let Some(shown) = refused_detail(why.reason, why.detail.as_deref()) {
            detail.push_str(&format!(" ({shown})"));
        }
        if let Some(note) = &why.note {
            let shown = match why.owner_note {
                true => note.clone(),
                false => refused_note(note),
            };
            detail.push_str(&format!(" [{}]", loggable(&shown, 400)));
        }
        if let Some(code) = code.filter(|code| Some(*code) != sent) {
            // The reason and detail do not say this much on their own.
            detail.push_str(&format!(" code={code}"));
        }
        format!(
            "DENY   {issuer}  {}  {}  {detail}",
            log_digest(Some(self.call.action)),
            self.refused_resource(),
        )
    }

    /// A refused line's resource: the digest of what the call acts on, and
    /// the arguments' digest after it when the adapter gave one.
    fn refused_resource(&self) -> String {
        let shown = self.call.log_resource;
        let Some(args) = self.call.log_args else {
            return log_digest(shown.or(self.call.resource));
        };
        // An adapter's digest is shown as it is; anything else is digested.
        let args = match is_args_digest(args) {
            true => args.to_string(),
            false => log_digest(Some(args)),
        };
        match shown {
            None => args,
            Some(shown) => format!("{} {args}", log_digest(Some(shown))),
        }
    }

    /// Whether this policy names the DID: an issuer, a key or a root. Then it
    /// is the owner's own text, and a log line shows it as written.
    fn names(&self, did: &str) -> bool {
        let trust = &self.policy.trust;
        let listed = |dids: &[String]| dids.iter().any(|d| d == did);
        listed(&trust.issuers) || trust.key(did).is_some() || listed(&trust.roots)
    }

    fn accepts(&self, issuer: &str, chained: bool) -> bool {
        let trust = &self.policy.trust;
        let listed = |dids: &[String]| dids.iter().any(|d| d == issuer);
        listed(&trust.issuers)
            || trust.key(issuer).is_some()
            || (trust.delegates_accepted() && chained)
            || listed(&trust.roots)
            || trust.allow_any_issuer
    }

    /// The tier of a call: its own, else the strictest the rules ask of the
    /// caller and of the agents in its chain, else the policy's.
    fn tier_for(
        &self,
        rule: &RuleDecision,
        target: &str,
        resource: &str,
        chain: &[String],
    ) -> String {
        if let Some(own) = self.call.tier {
            return own.into();
        }
        self.policy.rules.strictest_tier(
            rule.tier.as_deref(),
            self.call.action,
            target,
            resource,
            chain,
            &self.policy.freshness.default_tier,
        )
    }

    /// The text the credential must be signed for.
    fn resource(&self, claimed_intent: &Value) -> core::result::Result<&'a str, Refusal> {
        let resource = match (self.call.resource_error, self.call.resource) {
            (None, Some(resource)) => resource,
            (error, _) => {
                let (kind, why) = match error.unwrap_or("None").split_once(": ") {
                    Some((kind, why)) => (kind, why),
                    None => (error.unwrap_or("None"), ""),
                };
                let detail = match (kind, why) {
                    (TEMPLATE_ERROR, why) if why == DETAIL_STAR_FROM_FUNCTION => {
                        DETAIL_STAR_FROM_FUNCTION.to_string()
                    }
                    (TEMPLATE_ERROR, "") => DETAIL_TEMPLATE.to_string(),
                    (TEMPLATE_ERROR, why) => format!("{DETAIL_TEMPLATE}: {why}"),
                    // What to fix, in fixed text.
                    (WHOLE_NUMBER_KIND, why) if !why.is_empty() => {
                        format!("{DETAIL_NOT_CANONICAL}: {why}")
                    }
                    _ => DETAIL_NOT_CANONICAL.to_string(),
                };
                return Err(Refusal::new(REASON_MISMATCH)
                    .detail(detail)
                    .note(Some(kind)));
            }
        };
        // Signed for the arguments as they were sent: from here on, that is
        // the one text everything is checked against.
        let claimed = claimed_intent.get("resource").and_then(Value::as_str);
        Ok(match self.call.resource_as_sent {
            Some(sent) if claimed == Some(sent) => sent,
            _ => resource,
        })
    }

    /// Refuses when `intent` is not exactly this call.
    fn is_this_call(
        &self,
        intent: &Value,
        target: Option<&str>,
        resource: &str,
    ) -> core::result::Result<(), Refusal> {
        let mismatch = |detail: String| Err(Refusal::new(REASON_MISMATCH).detail(detail));
        let is = |name: &str, want: &str| intent.get(name).and_then(Value::as_str) == Some(want);
        if intent.get("delegatee").is_some() {
            // A grant hands authority to another agent, which signs its own
            // credential for each call.
            return mismatch(DETAIL_GRANT.into());
        }
        if !is("action", self.call.action) {
            return mismatch(format!(
                "intent.action is {}, called {}",
                short_repr(intent.get("action")),
                py_repr_str(self.call.action)
            ));
        }
        let Some(target) = target else {
            return mismatch(DETAIL_NO_TARGET.into());
        };
        if !is("target", target) {
            return mismatch(format!(
                "intent.target is {}, this server is {}",
                short_repr(intent.get("target")),
                py_repr_str(target)
            ));
        }
        if !is("resource", resource) {
            return mismatch(DETAIL_RESOURCE.into());
        }
        let Some(amount) = self.call.amount else {
            return Ok(());
        };
        let Some(spends) = comparable_amount(amount) else {
            return mismatch(DETAIL_CALL_AMOUNT.into());
        };
        match intent.get("amount").and_then(comparable_amount) {
            Some(stated) if stated == spends => Ok(()),
            _ => mismatch(DETAIL_AMOUNT.into()),
        }
    }

    /// Refuses a window longer than the policy accepts. A window that cannot
    /// be read is refused when `strict`, and left to the verifier before that.
    fn lifetime(&self, dates: &Value, strict: bool) -> core::result::Result<(), Refusal> {
        let time = |name: &str| parse_protocol_time_ns(dates.get(name)?.as_str()?).ok();
        let Some((from, until)) = time("validFrom").zip(time("validUntil")) else {
            return match strict {
                true => Err(Refusal::failed(None)),
                false => Ok(()),
            };
        };
        let limits = &self.policy.credential;
        let limit = match self.call.consume {
            true => limits.max_lifetime,
            false => limits.max_presentation_lifetime,
        };
        if until - from > seconds(limit) {
            return Err(Refusal::new(REASON_DID_NOT_VERIFY).detail(DETAIL_LIFETIME));
        }
        Ok(())
    }

    /// `credential.maxGrantLifetime`, on the verified grants: their windows
    /// come from the signed grants, so a forged one has already failed.
    fn grant_lifetime(&self, links: &[Value]) -> core::result::Result<(), Refusal> {
        let windows: Vec<(Option<&str>, Option<&str>)> = links
            .iter()
            .map(|link| (link["validFrom"].as_str(), link["validUntil"].as_str()))
            .collect();
        match grant_too_long(&windows, self.policy.credential.max_grant_lifetime) {
            Some(_) => Err(Refusal::new(REASON_DID_NOT_VERIFY).detail(DETAIL_GRANT_LIFETIME)),
            None => Ok(()),
        }
    }

    /// Refuses a credential without a chain where the policy wants one.
    fn chain_rule(&self, issuer: &str, chained: bool) -> core::result::Result<(), Refusal> {
        let roots = &self.policy.trust.roots;
        let stranger = !roots.is_empty() && !roots.iter().any(|r| r == issuer);
        if !chained && (self.policy.checks.chain == ChainCheck::Required || stranger) {
            return Err(Refusal::new(REASON_DID_NOT_VERIFY).detail(DETAIL_CHAIN_REQUIRED));
        }
        Ok(())
    }

    /// The host a DID's document or log is fetched from, lower case and with
    /// its port. None for a DID that is not fetched, and for a pinned one.
    fn host_of(&self, did: &str) -> Option<String> {
        if self.policy.trust.key(did).is_some() {
            return None;
        }
        web_host(did)
    }

    // -- step 6 ---------------------------------------------------------------

    /// Verify the credential. Nothing is marked used.
    fn verify(
        &mut self,
        text: &str,
        claimed: &str,
        tier: &str,
    ) -> core::result::Result<Verified, Stop> {
        // The one strict reading: a member named twice is refused.
        let credential = parse_json_no_duplicates(text).map_err(|_| Refusal::failed(None))?;
        let request = self.verify_request(&credential, claimed);
        let post_quantum = request["requirePostQuantum"] == Value::Bool(true);
        let max_age = self.policy.freshness.tier(tier).status_max_age;
        let mut answer =
            match verify_credential(request, self.revoked, Some(max_age), &mut self.host) {
                Ok(answer) => answer,
                Err(halt) => {
                    let (reason, cause) = match &halt {
                        Halt::Refused(why) => (why.reason.clone(), why.note.clone()),
                        _ => (String::new(), None),
                    };
                    let cause = cause.as_deref();
                    let mut stop = Stop::from(halt);
                    if let Stop::Refuse(why) = &mut stop {
                        let failed = why.reason == REASON_DID_NOT_VERIFY
                            && why.detail.as_deref() == Some(DETAIL_FAILED);
                        let no_key = reason == decision::REASON_NO_MLDSA_KEY
                            || cause == Some(crate::hybrid::CAUSE_KEY_NOT_KNOWN);
                        let no_proof =
                            matches!(cause, None | Some(crate::hybrid::CAUSE_PROOF_MISSING));
                        let note = failed
                            .then(|| self.unpinned_note(&credential, claimed, post_quantum))
                            .flatten()
                            .or_else(|| {
                                (failed && reason == decision::MISSING_MLDSA_KEY)
                                    .then(|| self.named_signer_note(&credential, claimed))
                                    .flatten()
                            })
                            .or_else(|| {
                                (failed && post_quantum && no_proof)
                                    .then(|| one_signature_note(&credential))
                                    .flatten()
                            })
                            .or_else(|| {
                                (failed && no_key)
                                    .then(|| self.signer_no_grant_names(&credential, claimed))
                                    .flatten()
                                    .map(|did| grant_names_no_key_note(&did))
                            });
                        if note.is_some() {
                            why.note = note;
                            why.owner_note = true;
                        }
                    }
                    return Err(stop);
                }
            };
        let passport = answer["passport"].take();
        let replay = &answer["replay"];
        let valid = answer["valid"] == Value::Bool(true) && replay["key"].is_string();
        if !valid || passport["issuer"].as_str() != Some(claimed) {
            return Err(Refusal::failed(None).into());
        }
        Ok(Verified {
            passport,
            issuer_key: answer["issuerKey"].clone(),
            issuer_mldsa_key: answer["issuerMldsaKey"]
                .as_str()
                .and_then(|k| crate::multikey::decode(k).ok())
                .map(|k| k.raw_key),
            replay: json!({ "key": replay["key"], "expiresAt": replay["expiresAt"] }),
            credential,
        })
    }

    /// For the server's log, when a credential did not verify: the did:key
    /// this policy trusts (the caller, or the owner of the card its chain
    /// starts with) that has no ML-DSA key pinned, while the check needed
    /// one, and how to pin it. The caller is told no more than before.
    fn unpinned_note(
        &self,
        credential: &Value,
        claimed: &str,
        post_quantum: bool,
    ) -> Option<String> {
        if !(post_quantum || carries_mldsa(credential)) {
            return None;
        }
        let root = crate::job::chain_grants(credential).first().copied();
        let owner = root.and_then(crate::decision::issuer_did);
        let trust = &self.policy.trust;
        let by_name = self.callers_by_name();
        [Some(claimed), owner]
            .into_iter()
            .flatten()
            .filter(|did| did.starts_with("did:key:z6Mk"))
            .filter(|did| self.names(did) || by_name.iter().any(|named| named == did))
            .find(|did| trust.key(did).and_then(|pin| pin.mldsa.as_ref()).is_none())
            .map(no_pin_note)
    }

    /// For the server's log: the signer this server names itself, below the
    /// first agent of the chain, that has no ML-DSA key pinned here.
    fn named_signer_note(&self, credential: &Value, claimed: &str) -> Option<String> {
        let by_name = self.callers_by_name();
        let grants = crate::job::chain_grants(credential);
        let below = grants.iter().skip(2).rev();
        let below = below.filter_map(|grant| decision::issuer_did(grant));
        std::iter::once(claimed)
            .chain(below)
            .filter(|did| did.starts_with("did:key:z6Mk") && by_name.iter().any(|n| n == did))
            .find(|did| {
                let pin = self.policy.trust.key(did);
                pin.and_then(|pin| pin.mldsa.as_ref()).is_none()
            })
            .map(no_pin_note)
    }

    /// The first signer below the root whose ML-DSA proof has no key to check
    /// it with: this policy pins none, and the grant it signs under names none.
    fn signer_no_grant_names(&self, credential: &Value, claimed: &str) -> Option<String> {
        let mut documents = crate::job::chain_grants(credential);
        documents.push(credential);
        let last = documents.len() - 1;
        (1..documents.len()).find_map(|i| {
            let did = match i == last {
                true => claimed,
                false => decision::issuer_did(documents[i])?,
            };
            let pin = self.policy.trust.key(did);
            let pinned = pin.is_some_and(|pin| pin.mldsa.is_some());
            let intent = &documents[i - 1]["credentialSubject"]["intent"];
            let named = !intent[crate::delegatee_keys::DELEGATEE_KEYS]["mldsa"].is_null();
            (is_ed25519_did(did) && !pinned && !named && carries_mldsa(documents[i]))
                .then(|| did.to_string())
        })
    }

    /// The callers this policy, the adapter and the SPIFFE bindings name one
    /// by one.
    fn callers_by_name(&self) -> Vec<String> {
        let bound = self.workspace.as_ref().map(Workspace::dids);
        let mut also = bound.unwrap_or_default();
        also.extend(self.call.callers_by_name.iter().cloned());
        self.policy.callers_by_name(&also)
    }

    /// What the verifier needs from the policy.
    fn verify_request(&self, credential: &Value, claimed: &str) -> Value {
        let p = self.policy;
        let mut request = json!({
            "credential": credential,
            "now": self.now,
            "clockSkewSeconds": p.credential.clock_skew,
            "requirePostQuantum": p.credential.require_post_quantum,
            "checkStatus": p.checks.revocation,
            "trustedRoot": p.trust.chain_roots(),
            "callersByName": self.callers_by_name(),
            // Who needs a chain at all is decided by `chain_rule`.
            "chainRequiredOutsideRoots": false,
            "resolvedKeys": {},
            "mldsaKeys": {},
            "slhdsa128Keys": {},
        });
        if !p.credential.require_suites.is_empty() {
            request["requireSuites"] = json!(p.credential.require_suites);
        }
        for (did, pin) in &p.trust.keys {
            request["resolvedKeys"][did] = json!(pin.ed25519);
            for (key, all, own) in [
                (&pin.mldsa, "mldsaKeys", "mldsaPublicKey"),
                (&pin.slhdsa128, "slhdsa128Keys", "slhdsa128PublicKey"),
            ] {
                if let Some(key) = key {
                    request[all][did] = json!(key);
                    if did == claimed {
                        request[own] = json!(key);
                    }
                }
            }
        }
        request
    }

    // -- step 8 ---------------------------------------------------------------

    /// The tier's checks: a live session and its trust, the authority behind
    /// the caller, the intent seal, and on every tier the grants' epochs.
    fn freshness(
        &mut self,
        tier: &str,
        issuer: &str,
        links: &[Value],
        verified: &Verified,
    ) -> core::result::Result<(), Stop> {
        let p = self.policy;
        let settings = p.freshness.tier(tier);
        self.session(settings, issuer, verified)?;

        // Everything else a host may be asked for goes into one round, as soon
        // as one of the checks below needs an answer.
        let authority = self.host.can.contains(&"authority");
        let checks_epochs = |t: &TierPolicy| t.authority.is_some_and(|a| a.enforce_epoch);
        // A source of authority facts knows the epochs too.
        let epochs = match self.host.can.contains(&"epochs") {
            true => Some("epochs"),
            false if authority && tiers(p).iter().any(|(_, t)| checks_epochs(t)) => {
                Some("authority")
            }
            false => None,
        };
        let mut wanted: Vec<(&'static str, String)> = Vec::new();
        if authority {
            wanted.push(("authority", issuer.into()));
        }
        if settings.intent_seal_max_age.is_some() && self.host.can.contains(&"lastPulse") {
            wanted.push(("lastPulse", issuer.into()));
        }
        if let Some(kind) = epochs {
            let recorded = links.iter().rev();
            let recorded = recorded.filter(|l| recorded_epoch(l).flatten().is_some());
            let dids = recorded.filter_map(|l| l["subject"].as_str().filter(|d| !d.is_empty()));
            wanted.extend(dids.map(|did| (kind, did.to_string())));
        }
        if authority {
            self.host.answers.ask(wanted.clone())?;
            self.authority(tier, settings, issuer, links, verified)?;
        }
        if let Some(max_age) = settings.intent_seal_max_age {
            if self.host.can.contains(&"lastPulse") {
                self.host.answers.ask(wanted.clone())?;
            }
            let Some(last_pulse) = self.last_pulse(issuer) else {
                // As in the reference, nothing more is said then.
                self.known.issuer = None;
                self.known.passport = None;
                return Err(Refusal::failed(Some("the last pulse could not be read")).into());
            };
            self.seal(tier, max_age, last_pulse, &verified.credential)?;
        }
        if let Some(kind) = epochs {
            self.host.answers.ask(wanted)?;
            let epoch_of = |did: &str| {
                let answer = self.host.answers.get(kind, did)?.as_object()?;
                match (kind, answer.len(), answer.get("epoch")) {
                    ("authority", _, _) => Some(self.last_seen_epoch(answer)),
                    (_, 1, Some(epoch)) => Some(epoch.clone()),
                    (_, 1, None) => Some(self.highest_epoch(answer.get("by")?)),
                    _ => None,
                }
            };
            if let Some(note) = grant_epoch_problem(links, epoch_of) {
                return Err(Refusal::new(REASON_AUTHORITY)
                    .detail(DETAIL_GRANT_EPOCH)
                    .note(Some(note))
                    .into());
            }
        }
        Ok(())
    }

    /// The highest epoch in `{authority: epoch}`, leaving out what an
    /// authority on this server's own revoked list said. Null when none is
    /// left, or when one is no epoch.
    fn highest_epoch(&self, by: &Value) -> Value {
        let list = self.revoked.map(RevokedList::from_text);
        let counts = |authority: &str| match &list {
            None => true,
            Some(list) => list.as_ref().is_ok_and(|l| !l.names(authority)),
        };
        let said = by.as_object().into_iter().flatten();
        let epochs: Option<Vec<u64>> = said
            .filter(|(authority, _)| counts(authority))
            .map(|(_, epoch)| epoch_value(epoch))
            .collect();
        json!(epochs.and_then(|epochs| epochs.into_iter().max()))
    }

    /// `lastSeenEpoch` in the authority facts: a number, or who said which.
    fn last_seen_epoch(&self, facts: &Map<String, Value>) -> Value {
        match facts.get("lastSeenEpoch") {
            None => Value::Null,
            Some(Value::Object(said)) if said.len() == 1 && said.contains_key("by") => {
                self.highest_epoch(&said["by"])
            }
            // Anything else that is no number is refused where it is read.
            Some(other) => other.clone(),
        }
    }

    /// What `rule` answers: `{"refusal": null | {"reason", "note", "detail"?}}`.
    /// An error is a refusal with the reason `otherwise`.
    fn refusal_of(
        &self,
        rule: fn(&Value) -> Result<Value>,
        mut request: Value,
        otherwise: &'static str,
        note: &str,
    ) -> core::result::Result<(), Refusal> {
        request["now"] = json!(self.now);
        request["clockSkewSeconds"] = json!(self.policy.credential.clock_skew);
        request["revokedList"] = json!(self.revoked);
        let answer = match rule(&request) {
            Ok(answer) => answer,
            Err(_) => {
                let refused = Refusal::new(otherwise).note(Some(note));
                return Err(match crate::live_pass::live_pass_detail(otherwise, note) {
                    Some(detail) => refused.detail(detail),
                    None => refused,
                });
            }
        };
        match answer.get("refusal") {
            Some(Value::Null) => Ok(()),
            refusal => {
                let text = |name| refusal.and_then(|r| r.get(name)).and_then(Value::as_str);
                // A job pass refusal carries the job code, with its own words.
                if let Some(code) = text("code") {
                    let code = crate::job::CODES
                        .iter()
                        .copied()
                        .find(|c| *c == code)
                        .unwrap_or(crate::job::CODE_PASS_MISSING);
                    return Err(Refusal::new(crate::job::reason_for(code))
                        .detail(text("detail").unwrap_or_default())
                        .note(text("note"))
                        .code(Some(code)));
                }
                let reason = [REASON_NO_SESSION, REASON_LOW_TRUST, REASON_AUTHORITY]
                    .into_iter()
                    .find(|r| text("reason") == Some(r));
                let refusal = Refusal::new(reason.unwrap_or(otherwise)).note(text("note"));
                // Only the fixed words the core gives (live_pass_detail).
                match text("detail").and_then(|d| {
                    live_pass::live_pass_detail(
                        reason.unwrap_or(otherwise),
                        text("note").unwrap_or_default(),
                    )
                    .filter(|fixed| *fixed == d)
                }) {
                    Some(detail) => Err(refusal.detail(detail)),
                    None => Err(refusal),
                }
            }
        }
    }

    fn session(
        &self,
        tier: &TierPolicy,
        issuer: &str,
        verified: &Verified,
    ) -> core::result::Result<(), Refusal> {
        let p = self.policy;
        let mut vitals_services = Map::new();
        for did in &p.heartbeat.trusted_vitals {
            // A did:key carries its own Ed25519 key.
            vitals_services.insert(did.clone(), vitals_pin(p, did));
        }
        let mut request = json!({
            "requireSession": tier.requires_session(!p.heartbeat.trusted_vitals.is_empty()),
            "trustThreshold": tier.trust_threshold,
            "livePass": self.call.live_pass,
            "issuer": issuer,
            "issuerKey": verified.issuer_key,
            "vitals": vitals_services,
            "quorum": p.heartbeat.quorum,
            "requirePostQuantum": p.credential.require_post_quantum,
        });
        // A call under a card counted at a vitals service needs that card's
        // job pass and a proof by the session key the pass names.
        if let Some(job) = crate::job::pass_context(&verified.credential) {
            if let Some(did) = job["vitals"].as_str() {
                let pin = job_vitals_pin(p, did, &verified.credential)?;
                if !pin.is_null() {
                    request["vitals"][did] = pin;
                }
            }
            request["job"] = job;
            request["sessionProof"] = json!(self.call.session_proof);
            request["call"] = verified.credential.clone();
        }
        self.refusal_of(
            live_pass::session_refusal_json,
            request,
            REASON_NO_SESSION,
            "live_pass_malformed:ValueError",
        )
    }

    fn authority(
        &self,
        tier: &str,
        settings: &TierPolicy,
        issuer: &str,
        links: &[Value],
        verified: &Verified,
    ) -> core::result::Result<(), Refusal> {
        let facts = self.host.answers.get("authority", issuer);
        let Some(facts) = facts
            .filter(|f| facts_readable(f))
            .and_then(Value::as_object)
        else {
            return Err(
                Refusal::new(REASON_AUTHORITY).note(Some("the authority source gave no answer"))
            );
        };
        let mut facts = facts.clone();
        facts.insert("lastSeenEpoch".into(), self.last_seen_epoch(&facts));
        let rule = settings.authority_rule();
        let request = json!({
            "tier": tier,
            "enforceEpoch": rule.enforce_epoch,
            "requireLiveCosign": rule.require_live_cosign,
            "livePass": self.call.live_pass,
            "issuer": issuer,
            "issuerKey": verified.issuer_key,
            "chain": links,
            "facts": facts,
        });
        self.refusal_of(
            live_pass::authority_refusal_json,
            request,
            REASON_AUTHORITY,
            "the authority facts cannot be read",
        )
    }

    /// The time of the caller's last heartbeat pulse, or None when the host
    /// could not say. With no pulse known, every seal is after it, so only the
    /// receipt and the tier's own limit decide.
    fn last_pulse(&self, issuer: &str) -> Option<&'a str> {
        const NONE_KNOWN: &str = "1970-01-01T00:00:00Z";
        if !self.host.can.contains(&"lastPulse") {
            return Some(NONE_KNOWN);
        }
        let answer = self.host.answers.get("lastPulse", issuer)?.as_object()?;
        match answer.get("at")? {
            Value::Null => Some(NONE_KNOWN),
            at => at.as_str(),
        }
    }

    /// The intent seal, on a tier whose policy sets `intentSealMaxAge`: the
    /// credential's escrow receipt must verify under the escrow key, and be
    /// recent enough.
    fn seal(
        &self,
        tier: &str,
        max_age: u64,
        last_pulse: &str,
        credential: &Value,
    ) -> core::result::Result<(), Refusal> {
        let not_fresh = |note: &str| {
            let note = shortened(note, 120);
            Err(Refusal::new(REASON_INTENT).note(Some(note)))
        };
        let number = match tier {
            "routine" => 0,
            "sensitive" => TIER_HIGH,
            _ => TIER_CRITICAL,
        };
        let required = FreshnessRequirement {
            require_fresh_seal: true,
            max_age_seconds: i64::try_from(max_age).unwrap_or(0),
            max_age: None,
        };
        // No key verifies nothing: then every receipt is refused.
        let key = self.escrow_key.and_then(key_from_json).map(|(key, _)| key);
        // The receipt follows the policy's post-quantum rule. The escrow's
        // ML-DSA key is the one a pin of its Ed25519 key names.
        let escrow_mldsa = key.as_deref().and_then(|k| self.pinned_mldsa(k));
        let rule = crate::hybrid::RecordRule {
            require_post_quantum: self.policy.credential.require_post_quantum,
            mldsa_public: escrow_mldsa.as_deref(),
        };
        let checked = recheck_intent_freshness_with(
            credential,
            number,
            last_pulse,
            required,
            &self.now,
            i64::try_from(self.policy.credential.clock_skew).unwrap_or(-1),
            Some(key.as_deref().unwrap_or_default()),
            false,
            rule,
        );
        match checked {
            Err(_) => not_fresh("intent_recheck_error"),
            Ok(Some(why)) => not_fresh(&why),
            Ok(None) => match self.escrow_revoked(key.as_deref().unwrap_or_default(), credential) {
                true => not_fresh("escrow_revoked"),
                false => Ok(()),
            },
        }
    }

    /// The ML-DSA key (raw) a pin of this Ed25519 key names, if one does.
    fn pinned_mldsa(&self, key: &[u8]) -> Option<Vec<u8>> {
        let own = crate::multikey::encode_ed25519_public(key).ok()?;
        self.policy
            .trust
            .keys
            .iter()
            .filter(|(_, pin)| pin.ed25519 == own)
            .find_map(|(_, pin)| pin.mldsa.as_ref())
            .and_then(|ml| crate::decision::mldsa_key_from_json(&Value::String(ml.clone())))
    }

    /// Whether this server revoked the escrow, by any name it knows it by: the
    /// did:key of its key, a DID the policy pins that key for, or the DID the
    /// receipt names. A list or a key that cannot be read counts as a yes.
    fn escrow_revoked(&self, key: &[u8], credential: &Value) -> bool {
        let Some(text) = self.revoked else {
            return false;
        };
        let Ok((list, own)) = RevokedList::from_text(text).and_then(|l| {
            Ok((
                l,
                crate::multikey::encode_ed25519_public(key).map_err(|e| e.to_string())?,
            ))
        }) else {
            return true;
        };
        let pins = &self.policy.trust.keys;
        let pinned = pins.iter().filter(|(_, pin)| pin.ed25519 == own);
        let receipt = &credential["credentialSubject"]["justification"]["escrowReceipt"];
        list.names(&format!("did:key:{own}"))
            || pinned.into_iter().any(|(did, _)| list.names(did))
            || list.refuses(receipt).is_some()
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The deepest a credential may nest, the same in every language.
const MAX_CREDENTIAL_NESTING: usize = 64;

/// The refusal for the core's job answer, in its own words.
fn job_refusal(decided: &Value) -> Refusal {
    let code = decided
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let code = crate::job::CODES
        .iter()
        .copied()
        .find(|c| *c == code)
        .unwrap_or(crate::job::CODE_OUTSIDE);
    let detail = decided
        .get("detail")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut refusal = Refusal::new(crate::job::reason_for(code))
        .detail(detail)
        .code(Some(code));
    if let Some(note) = decided.get("note").and_then(Value::as_str) {
        refusal.note = Some(note.into());
    }
    refusal
}

fn not_readable(detail: &str) -> Refusal {
    Refusal::new(REASON_NOT_READABLE).detail(detail)
}

/// A fetched JSON object, or the text of one. None for anything else.
fn object_or_text(fetched: &Value) -> Option<Value> {
    match fetched {
        Value::String(text) => parse_json_no_duplicates(text).ok(),
        other => Some(other.clone()),
    }
    .filter(Value::is_object)
}

/// The DID document in an answer. Null means the fetch failed, so there is
/// no document. Anything else must be one JSON object, or the text of one,
/// under the core's strict reading. An answer that is there but cannot be
/// read refuses: taking it as not fetched would drop a post-quantum key the
/// document may publish.
fn read_document(answer: Option<&Value>) -> core::result::Result<Option<Value>, NotVerified> {
    match answer {
        None | Some(Value::Null) => Ok(None),
        Some(given) => object_or_text(given).map(Some).ok_or_else(|| NotVerified {
            reason: REASON_DOCUMENT_NOT_READ.into(),
            note: None,
        }),
    }
}

/// Whether the credential says that its status is in the list at `url`.
fn names_list(credential: &Value, url: &str) -> bool {
    let named = |entry: &Value| entry["statusListCredential"] == url;
    match &credential["credentialStatus"] {
        Value::Array(entries) => entries.iter().any(named),
        entry => named(entry),
    }
}

/// A status list that was fetched just now: an object, or the text of one,
/// that holds no "kept" member. None for anything else, which counts as a
/// failed fetch.
pub(crate) fn plain_list(answer: &Value) -> Option<Value> {
    object_or_text(answer).filter(|list| !list.as_object().is_some_and(|m| m.contains_key("kept")))
}

/// The status list in an answer, and whether the host had it from before:
/// `{"kept": true, "list": the list}`. Any other answer that says "kept" is
/// read as a failed fetch: the host wrote something it should not have.
fn kept_list(answer: &Value) -> (Option<Value>, bool) {
    let Some(members) = answer.as_object().filter(|m| m.contains_key("kept")) else {
        return (plain_list(answer), false);
    };
    let wrapped = members.len() == 2 && members.get("kept") == Some(&Value::Bool(true));
    match wrapped {
        true => (members.get("list").and_then(plain_list), true),
        false => (None, false),
    }
}

/// The credential's own words, before anything is verified.
fn read_claims(text: &str, max_bytes: u64) -> core::result::Result<Value, Refusal> {
    if text.len() as u64 > max_bytes {
        return Err(not_readable(DETAIL_TOO_LARGE));
    }
    if text_too_deep(text.as_bytes(), MAX_CREDENTIAL_NESTING) {
        return Err(not_readable(DETAIL_TOO_DEEP));
    }
    let value: Value = serde_json::from_str(text)
        .or_else(|_| serde_json::from_str(&without_half_letters(text)))
        .map_err(|_| not_readable(DETAIL_NOT_JSON))?;
    match value.is_object() {
        true => Ok(value),
        false => Err(not_readable(DETAIL_NOT_OBJECT)),
    }
}

/// `text` with every escaped half of a letter, such as `\ud800`, written as
/// U+FFFF, which is no letter and is never shown. The reference reads such
/// JSON, so its claims are answered first. It never verifies.
fn without_half_letters(text: &str) -> String {
    let unit = |at: usize| {
        let hex = text.get(at..at + 6)?.strip_prefix("\\u")?;
        u32::from_str_radix(hex, 16).ok()
    };
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    while let Some(at) = text[done..].find('\\').map(|i| done + i) {
        out.push_str(&text[done..at]);
        let long = match (unit(at), unit(at + 6)) {
            (Some(0xd800..=0xdbff), Some(0xdc00..=0xdfff)) => 12,
            (Some(0xd800..=0xdfff), _) => {
                out.push_str("\\uffff");
                done = at + 6;
                continue;
            }
            // Any other escape: the backslash and what follows it.
            _ => 1 + text[at + 1..].chars().next().map_or(0, char::len_utf8),
        };
        done = at + long;
        out.push_str(&text[at..done]);
    }
    out.push_str(&text[done..]);
    out
}

/// The links of a credential's delegation chain, none when it has no chain.
fn chain_of(credential: &Value) -> &[Value] {
    let chain = credential
        .get("credentialSubject")
        .and_then(|s| s.get("delegationChain"));
    chain.and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn has_chain(credential: &Value) -> bool {
    !chain_of(credential).is_empty()
}

/// `request` with one more member.
fn with(request: &Value, name: &str, value: Value) -> Value {
    let mut out = request.clone();
    out[name] = value;
    out
}

fn seconds(n: u64) -> i128 {
    i128::from(n) * 1_000_000_000
}

fn rules_refusal(rule: &RuleDecision) -> Refusal {
    // The caller is not told which entry left the resource out, nor why.
    let note = rule.fence.as_ref().map(|id| match &rule.plain_problem {
        Some(why) => format!(
            "the resource is not in a strict form, which the except in rule {id} needs: {why}"
        ),
        None => format!("an except in rule {id}"),
    });
    Refusal {
        owner_note: note.is_some(),
        ..Refusal::new(rule.reason).note(note)
    }
}

/// The fixed words for a failed verification. Nothing fetched is repeated.
/// A copy of an agent tried to hand on what it may not (the replica rule).
///
/// What a refused chain may say, decided per reason: the caller sent the
/// chain, and every grant in it is a public, signed document, so a fact about
/// its shape or its time is safe to name. The verifier names these: a grant
/// that has expired or not begun (`delegation_expired`, ...), a chain that
/// does not start with someone this server trusts (`untrusted_principal`),
/// asking for more than a grant gives (`scope_exceeds_parent`), and here, a
/// copy that handed on. A bad signature, a wrong key or a broken issuer
/// binding stays the one sentence [`DETAIL_FAILED`], so a caller never learns
/// which key or which grant this server tried, or whom it does trust.
fn replica_refusal() -> Refusal {
    Refusal::new(REASON_DID_NOT_VERIFY)
        .detail(DETAIL_REPLICA)
        .note(Some(REASON_REPLICA_CHAIN_TOO_LONG))
        .code(code_for(REASON_REPLICA_CHAIN_TOO_LONG, None))
}

fn verify_refusal(reason: &str) -> Refusal {
    let here = |reason, detail: &str| Refusal::new(reason).detail(detail);
    let did_not = |detail: &str| here(REASON_DID_NOT_VERIFY, detail);
    match reason {
        status_list::STATUS_REVOKED => Refusal::new(REASON_REVOKED),
        status_list::STATUS_SUSPENDED => Refusal::new(REASON_SUSPENDED),
        status_list::STATUS_UNAVAILABLE => Refusal::new(REASON_STATUS_UNAVAILABLE),
        "delegation_revoked" => Refusal::new(REASON_GRANT_REVOKED),
        "delegation_suspended" => Refusal::new(REASON_GRANT_SUSPENDED),
        "delegation_status_unavailable" => Refusal::new(REASON_GRANT_STATUS_UNAVAILABLE),
        crate::revoked_list::REASON_AGENT => here(REASON_REVOKED, DETAIL_REVOKED_AGENT),
        crate::revoked_list::REASON_GRANT => here(REASON_GRANT_REVOKED, DETAIL_REVOKED_GRANT),
        crate::revoked_list::REASON_UNAVAILABLE => {
            here(REASON_STATUS_UNAVAILABLE, DETAIL_REVOKED_LIST)
        }
        "delegation_expired" => did_not(DETAIL_GRANT_EXPIRED),
        "delegation_not_yet_valid" => did_not(DETAIL_GRANT_NOT_YET_VALID),
        "scope_exceeds_parent:time" => did_not(DETAIL_GRANT_WINDOW),
        "untrusted_principal" => did_not(DETAIL_CHAIN_UNTRUSTED),
        decision::REASON_CHAIN_REQUIRED => did_not(DETAIL_CHAIN_REQUIRED),
        r if r.starts_with("scope_exceeds_parent:") => did_not(DETAIL_SCOPE),
        r if r.starts_with("the chain's starting point") => did_not(DETAIL_CHAIN_UNTRUSTED),
        _ => did_not(DETAIL_FAILED),
    }
}

/// The largest integer every language holds exactly (2^53 - 1).
const MAX_SAFE_AMOUNT: f64 = 9_007_199_254_740_991.0;

/// An amount every guard compares the same way: a number of at most 2^53 - 1
/// in size, where a double holds every integer exactly.
fn comparable_amount(value: &Value) -> Option<f64> {
    let Value::Number(n) = value else {
        return None;
    };
    n.as_f64()
        .filter(|f| f.is_finite() && f.abs() <= MAX_SAFE_AMOUNT)
}

/// Where a grant records its delegate's authority epoch.
const GRANT_EPOCH_KEY: &str = "delegateeEpoch";

/// A value as an epoch: a whole number from 0 to 2^53 - 1. `3.0` reads as 3.
fn epoch_value(value: &Value) -> Option<u64> {
    let f = comparable_amount(value)?;
    (f >= 0.0 && f.fract() == 0.0).then_some(f as u64)
}

/// The epoch a verified link records: None when it records none, and
/// `Some(None)` when what it records is no epoch.
fn recorded_epoch(link: &Value) -> Option<Option<u64>> {
    link["intent"].get(GRANT_EPOCH_KEY).map(epoch_value)
}

/// None when every grant's recorded epoch is the one its delegate holds now,
/// else a note that says which one is not. `epoch_of` is what the host knows
/// for a DID (null when it knows none), or None when it could not say. The
/// last grant is checked first and must record an epoch.
fn grant_epoch_problem(
    links: &[Value],
    epoch_of: impl Fn(&str) -> Option<Value>,
) -> Option<String> {
    for (i, link) in links.iter().enumerate().rev() {
        let last = i + 1 == links.len();
        let note = |code: &str, more: &[String]| {
            let place = (!last).then(|| format!("link={i}"));
            let parts: Vec<String> = place.into_iter().chain(more.iter().cloned()).collect();
            Some(match parts.is_empty() {
                true => code.to_string(),
                false => format!("{code}:{}", parts.join(",")),
            })
        };
        let recorded = match recorded_epoch(link) {
            None if last => return note("grant_epoch_missing", &[]),
            None => continue,
            Some(None) => return note("grant_epoch_malformed", &[]),
            Some(Some(epoch)) => epoch,
        };
        let Some(did) = link["subject"].as_str().filter(|d| !d.is_empty()) else {
            return note("authority_epoch_unknown", &[]);
        };
        let Some(known) = epoch_of(did) else {
            return note("epoch_source_failed", &[]);
        };
        let Some(current) = epoch_value(&known) else {
            return note("authority_epoch_unknown", &[]);
        };
        let both = [format!("grant={recorded}"), format!("current={current}")];
        match recorded.cmp(&current) {
            core::cmp::Ordering::Less => return note("grant_epoch_stale", &both),
            core::cmp::Ordering::Greater => return note("grant_epoch_ahead", &both),
            core::cmp::Ordering::Equal => {}
        }
    }
    None
}

/// Whether the host's authority facts are an object of the known members, each
/// of the right kind. One that is not would be passed over in silence.
fn facts_readable(facts: &Value) -> bool {
    let readable = |(name, v): (&String, &Value)| match name.as_str() {
        "currentStatus" => v.is_null() || v.is_string(),
        "liveCosignOk" => v.is_null() || v.is_boolean(),
        "requirePostQuantum" => crate::record_proof::SecondProof::from_json(Some(v)).is_ok(),
        "equivocationKeys" => v.is_null() || v.is_object(),
        "lastSeenEpoch" | "state" | "trustedAuthorities" | "livePassEpoch" | "equivocations" => {
            true
        }
        _ => false,
    };
    facts.as_object().is_some_and(|m| m.iter().all(readable))
}

/// The host of a did:web or did:webvh DID, lower case and with its port.
fn web_host(did: &str) -> Option<String> {
    let (host, port) = if did_webvh::is_did_webvh(did) {
        let parsed = did_webvh::parse(did).ok()?;
        (parsed.host, parsed.port)
    } else {
        let parsed = parse_did_web(did).ok()?;
        (parsed.host, parsed.port)
    };
    let host = host.to_lowercase();
    Some(match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

/// Whether `host` is one of `hosts`. A name with no port and the same name on
/// port 443 are one host. A subdomain or any other port is a different one.
fn host_listed(host: &str, hosts: &[String]) -> bool {
    let plain = |h: &str| {
        let h = h.to_lowercase();
        h.strip_suffix(":443").map(String::from).unwrap_or(h)
    };
    hosts.iter().any(|h| plain(h) == plain(host))
}

/// Why a status list is not fetched from `url`, or None: it must be https with
/// no user name or password, on one of `hosts` when there are any, and an
/// address `fetchUrl` would fetch (no local name, no address that is not
/// public, a plain host name, a visible path). A host is never asked for a
/// URL that `fetchUrl` refuses: such a list counts as one that could not be
/// fetched.
fn url_problem(url: &str, hosts: &[String]) -> Option<&'static str> {
    let host = match crate::fetch_rules::list_authority(url) {
        Ok(host) => host,
        Err(why) => return Some(why),
    };
    // fetchHosts is judged the way the reference's `check_list_url` reads
    // the port (any digits, so 0443 is 443), and before the rules of what
    // is fetched, as the reference does.
    if !hosts.is_empty() {
        let (name, port) = host.split_once(':').unwrap_or((host, ""));
        let named = match port.parse::<u16>() {
            _ if port.is_empty() => Some(name.to_string()),
            Ok(n) if port.bytes().all(|b| b.is_ascii_digit()) => Some(format!("{name}:{n}")),
            _ => None,
        };
        if !named.is_some_and(|h| host_listed(&h, hosts)) {
            return Some("the status list host is not in network.fetchHosts");
        }
    }
    match crate::fetch_rules::list_target(url) {
        Ok(_) => None,
        Err(_) => Some("the status list URL is not one that is fetched"),
    }
}

/// `text`, or its start and "..." when it has more than `limit` characters.
fn shortened(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.into();
    }
    let start: String = text.chars().take(limit - 3).collect();
    format!("{start}...")
}

/// `text` when it is printable and has at most `limit` characters, else a
/// stand-in, so a log line stays one line.
fn loggable(text: &str, limit: usize) -> String {
    match text.chars().count() <= limit && text.chars().all(is_printable) {
        true => text.into(),
        false => "<unprintable>".into(),
    }
}

/// What an allowed log line shows a call acts on: the resource when it is
/// printable text of at most 128 characters.
fn short_resource(resource: Option<&str>) -> Option<&str> {
    resource.filter(|r| r.chars().count() <= 128 && r.chars().all(is_printable))
}

/// Text a caller chose, as a refused log line shows it: `sha256:` and the
/// first 16 hex digits of the SHA-256 of its UTF-8 bytes, or `-` when there
/// is none. The same text always gives the same digest, so repeated tries can
/// be matched up, and the text itself never reaches the log.
pub(crate) fn log_digest(text: Option<&str>) -> String {
    use sha2::{Digest, Sha256};
    match text.filter(|t| !t.is_empty()) {
        None => "-".into(),
        Some(text) => {
            let digest = Sha256::digest(text.as_bytes());
            let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
            format!("sha256:{hex}")
        }
    }
}

/// `args=sha256:` and 16 hex digits, or `args=-`: an adapter's digest.
fn is_args_digest(text: &str) -> bool {
    match text.strip_prefix("args=") {
        Some("-") => true,
        Some(rest) => rest.strip_prefix("sha256:").is_some_and(|hex| {
            hex.len() == 16
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }),
        None => false,
    }
}

/// The details an adapter adds to the guard's own: the agent card's.
const ADDED_DETAILS: &[&str] = &[
    crate::agent_card::DETAIL_CARD_CHANGED,
    crate::agent_card::DETAIL_CARD_ADDRESS,
    crate::agent_card::DETAIL_CARD_FOREIGN,
    crate::agent_card::DETAIL_CARD_PLACE,
    crate::agent_card::DETAIL_CARD_SIGNATURES,
    // Also in DETAILS; listed here too so a log note in these words is kept.
    DETAIL_REPLICA,
    crate::live_pass::DETAIL_PASS_MISSING,
    crate::live_pass::DETAIL_PASS_EXPIRED,
    crate::live_pass::DETAIL_PASS_NOT_YET,
    crate::live_pass::DETAIL_PASS_OTHER,
    crate::live_pass::DETAIL_PASS_FAILED,
    crate::job::DETAIL_SIGNED_CALL,
];

/// The SPIFFE details, which are fixed words too.
const SPIFFE_DETAILS: &[&str] = &[
    spiffe_binding::DETAIL_NO_PEER,
    spiffe_binding::DETAIL_PEER_MALFORMED,
    spiffe_binding::DETAIL_TRUST_DOMAIN,
    spiffe_binding::DETAIL_NO_BINDING,
    spiffe_binding::DETAIL_BINDING_INVALID,
    spiffe_binding::DETAIL_MISMATCH,
];

/// A refused line's detail in fixed words, or None. A detail built from the
/// call or the credential (the claimed issuer, the claimed action or target)
/// is never shown as written. Why the arguments do not fit a resource
/// template is shown: it names only the owner's template and its fields.
fn refused_detail(reason: &str, detail: Option<&str>) -> Option<String> {
    let detail = detail.filter(|d| !d.is_empty())?;
    if detail.starts_with(&format!("{DETAIL_TEMPLATE}: ")) {
        return Some(loggable(&shortened(detail, 160), 160));
    }
    let fixed = [DETAILS, ADDED_DETAILS, SPIFFE_DETAILS, &[DETAIL_NEW_ROUND]];
    if fixed.iter().any(|list| list.contains(&detail)) {
        return Some(detail.into());
    }
    if reason == REASON_MISMATCH {
        for name in ["intent.action", "intent.target"] {
            if detail.starts_with(&format!("{name} is ")) {
                return Some(format!("{name} differs"));
            }
        }
    }
    if reason == REASON_UNTRUSTED_ISSUER && detail.ends_with(NO_GRANT) {
        return Some(NO_GRANT[2..].into());
    }
    None
}

/// The notes a refused line shows as written.
const FIXED_NOTES: &[&str] = &[
    "a post-quantum proof is missing",
    "a proof whose key is not known",
    crate::decision::REASON_DEACTIVATED,
    "a status list URL is https with no user name or password",
    "build the guard with spiffe=SpiffeBindings(...)",
    "host not in fetchHosts",
    "nothing fetches status lists here: give the guard a status_fetch function",
    "the authority source gave no answer",
    "the last seen epoch is not a whole number",
    "the status list could not be fetched",
    "the status list does not fit this credential: it has expired, its signature is wrong, or \
     it is another list",
    "the status list has no validFrom, so its age is not known",
    "the status list host is not in network.fetchHosts",
    "the status list is older than this tier accepts",
    // Whether the signature of a credential refused for its validity window
    // holds: fixed words, as the Python guard logs them.
    crate::decision::CAUSE_SIGNATURE_HOLDS,
    crate::decision::CAUSE_SIGNATURE_DOES_NOT_HOLD,
];

/// What a note starts with when the rules refused before the credential was
/// verified.
const RULES_FIRST: &str = "rules before verification: ";

/// The reasons the rules give. A note may name one of these.
const RULE_REASONS: &[&str] = &[
    rules::REASON_UNKNOWN_DID,
    rules::REASON_NO_MATCHING_RULE,
    rules::REASON_RESOURCE_OUTSIDE_SCOPE,
    rules::REASON_INVALID_RESOURCE,
    rules::REASON_MALFORMED_RULES,
];

/// A code: a small letter, then up to 63 small letters, digits and `_`.
fn is_code(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && text.len() <= 64
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// The name of an error type: a capital, then letters and digits, ending in
/// `Error`, `Exception` or `Warning`, 48 characters before that at most.
fn is_type_name(text: &str) -> bool {
    let stem = ["Error", "Exception", "Warning"]
        .iter()
        .find_map(|end| text.strip_suffix(end));
    stem.is_some_and(|stem| {
        let mut chars = stem.chars();
        chars.next().is_some_and(|c| c.is_ascii_uppercase())
            && stem.len() <= 48
            && chars.all(|c| c.is_ascii_alphanumeric())
    })
}

/// A count: `name=digits`, such as `guard=3`.
fn is_count(text: &str) -> bool {
    text.split_once('=').is_some_and(|(name, n)| {
        (1..=16).contains(&name.len())
            && name.bytes().all(|b| b.is_ascii_lowercase())
            && (1..=20).contains(&n.len())
            && n.bytes().all(|b| b.is_ascii_digit() || b == b'?')
    })
}

/// A refused line's note in fixed words. A note is a code, an error's type
/// name, a count, or one of the fixed sentences; any other part of it (which
/// could hold an address, a DID or other text from the call) is a digest.
fn refused_note(note: &str) -> String {
    let fixed = FIXED_NOTES.contains(&note) || ADDED_DETAILS.contains(&note);
    if fixed || is_code(note) || is_type_name(note) {
        return note.into();
    }
    if note
        .strip_prefix(RULES_FIRST)
        .is_some_and(|rest| RULE_REASONS.contains(&rest))
    {
        return note.into();
    }
    if let Some((head, tail)) = note.split_once(':').filter(|(head, _)| is_code(head)) {
        let parts: Vec<&str> = tail.split(',').collect();
        if !parts.iter().all(|p| is_type_name(p) || is_count(p)) {
            return format!("{head}:{}", log_digest(Some(tail)));
        }
        if head == "grant_epoch_ahead" {
            // The grant's number is whatever its signer wrote: only the
            // guard's own number is shown.
            let kept: Vec<&str> = parts
                .into_iter()
                .filter(|p| !p.starts_with("grant="))
                .collect();
            return match kept.is_empty() {
                true => head.into(),
                false => format!("{head}:{}", kept.join(",")),
            };
        }
        return note.into();
    }
    log_digest(Some(note))
}

/// A DID for a refusal, a log line or an outcome, or None when it is not a
/// plain one.
pub(crate) fn printable_did(did: &str) -> Option<String> {
    let plain = did.chars().all(|c| is_printable(c) && !py_space(c));
    (did.chars().count() <= 256 && plain).then(|| did.into())
}

/// A short form of an unverified value for a refusal's detail, escaped as the
/// reference shows it: a list or an object as JSON.
fn short_repr(value: Option<&Value>) -> String {
    let text = match value {
        Some(v @ (Value::Array(_) | Value::Object(_))) => json_text(v),
        other => py_repr(other),
    };
    shortened(&text, 80)
}

/// JSON with no spaces, a fraction written as the reference writes it.
fn json_text(value: &Value) -> String {
    match value {
        Value::Number(n) if n.is_f64() => py_repr_float(n.as_f64().unwrap_or_default()),
        Value::Array(items) => {
            let items: Vec<String> = items.iter().map(json_text).collect();
            format!("[{}]", items.join(","))
        }
        Value::Object(members) => {
            let members = members.iter();
            let members: Vec<String> = members
                .map(|(k, v)| format!("{}:{}", json!(k), json_text(v)))
                .collect();
            format!("{{{}}}", members.join(","))
        }
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_yes_is_written_in_one_place() {
        let source = include_str!("guard.rs");
        let code = source.split("#[cfg(test)]").next().unwrap();
        let count = |text: &str| code.matches(text).count();
        // A decision is made in two places. One of them allows.
        assert_eq!(count("allowed: true,"), 1);
        assert_eq!(count("allowed: false,"), 1);
        // The struct, its methods, the two above, and what `refused` returns.
        assert_eq!(count(" Decision {"), 5);
        // The struct's field and the two above: none is filled in another way.
        assert_eq!(count(" allowed: "), 3);
        assert_eq!(count(".allowed ="), 0);
        // The answer says what the decision says.
        assert_eq!(count("\"allowed\": self.allowed"), 1);
        assert_eq!(count("\"allowed\""), 1 + count("`\"allowed\": true`"));
    }

    #[test]
    fn a_check_ends_after_the_most_rounds() {
        let given: Map<String, Value> = (0..MAX_ROUNDS)
            .map(|i| (format!("did:web:{i}.example"), Value::Null))
            .collect();
        let request = json!({ "documents": given });
        let mut answers = Answers::read(&request).ok().unwrap();
        let mut ask = |i: usize| answers.ask(vec![("documents", format!("did:web:{i}.example"))]);
        for i in 0..MAX_ROUNDS - 1 {
            assert!(ask(i).is_ok(), "{i}");
        }
        // Something it has asked for before takes no round.
        assert!(ask(0).is_ok());
        let Err(Halt::Host(note)) = ask(MAX_ROUNDS - 1) else {
            panic!("one round too many");
        };
        assert_eq!(note, "the check needs too many rounds of fetching");
        let Stop::Refuse(why) = Halt::Host(note).into() else {
            panic!("no refusal");
        };
        assert_eq!(why.reason, REASON_DID_NOT_VERIFY);
    }

    #[test]
    fn grant_epochs_answer_as_the_shared_vector_says() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/grant-epoch/vector.json"
        );
        let text = std::fs::read_to_string(path).expect("read the vector");
        let all: Value = serde_json::from_str(&text).unwrap();
        let cases = all["cases"].as_array().unwrap();
        assert!(cases.len() > 30);
        for case in cases {
            let links = case["links"].as_array().unwrap();
            let fails = case["source_fails"] == true;
            let epoch_of = |did: &str| {
                let known = case["epochs"].get(did).cloned();
                (!fails).then(|| known.unwrap_or(Value::Null))
            };
            let got = json!(grant_epoch_problem(links, epoch_of));
            // Only the host knows the name of what went wrong in its source.
            let want = case.get("expected").or_else(|| case.get("expected_code"));
            assert_eq!(Some(&got), want, "{}", case["name"]);
        }
    }

    #[test]
    fn hosts_are_compared_whole() {
        let hosts = ["company.example".to_string(), "b.example:8443".to_string()];
        for (host, listed) in [
            ("company.example", true),
            ("Company.Example", true),
            ("company.example:443", true),
            ("company.example:8443", false),
            ("a.company.example", false),
            ("company.example.evil", false),
            ("b.example:8443", true),
            ("b.example", false),
            ("", false),
        ] {
            assert_eq!(host_listed(host, &hosts), listed, "{host}");
        }
        for (url, fine) in [
            ("https://company.example/list", true),
            // fetchUrl takes "https://" only as written, and a port only
            // as plain digits with no zero in front.
            ("HTTPS://COMPANY.example/list", false),
            ("https://company.example:443", true),
            ("https://company.example:0443/", false),
            ("https://company.example:/", false),
            ("https://company.example?x", true),
            ("https://company.example:8443/", false),
            ("https://company.example:44x/", false),
            ("https://company.example:+443/", false),
            ("https://company.example:99999/", false),
            ("http://company.example/", false),
            ("https:/company.example/", false),
            ("https:///company.example/", false),
            ("https://a@company.example/", false),
            ("https://company.example\\@evil.example/", false),
            ("https://company.example .evil/", false),
            ("https://evil.example/company.example", false),
            ("https://evil.example#company.example", false),
            ("ht\u{e9}ps://company.example/", false),
            ("", false),
        ] {
            assert_eq!(url_problem(url, &hosts).is_none(), fine, "{url}");
        }
        assert!(url_problem("https://anywhere.example/", &[]).is_none());
        assert!(url_problem("http://anywhere.example/", &[]).is_some());
        // What fetchUrl refuses is never named to the host.
        for inside in [
            "https://169.254.169.254/latest",
            "https://127.0.0.1/status/1",
            "https://[::1]/status/1",
            "https://[::ffff:10.0.0.1]/status/1",
            "https://localhost/status/1",
            "https://status.localhost/status/1",
            "https://10.0.0.5/status/1",
            "https://example.com/a\u{e9}",
        ] {
            assert!(url_problem(inside, &[]).is_some(), "{inside}");
        }
    }

    #[test]
    fn values_are_shown_as_the_reference_shows_them() {
        for (value, shown) in [
            (json!(null), "None"),
            (json!(1.0), "1.0"),
            (json!(-0.0), "-0.0"),
            (json!(1e-7), "1e-07"),
            (json!(9007199254740993u64), "9007199254740993"),
            (json!("a\tb"), "'a\\tb'"),
            (json!([1.0, 1e16, "é\n"]), "[1.0,1e+16,\"é\\n\"]"),
            (json!({"b": {"a": null}}), "{\"b\":{\"a\":null}}"),
        ] {
            assert_eq!(short_repr(Some(&value)), shown);
        }
        assert_eq!(short_repr(None), "None");
        let long = short_repr(Some(&json!("é".repeat(200))));
        assert_eq!(long.chars().count(), 80);
        assert!(long.ends_with("é..."));
    }

    #[test]
    fn half_letters_are_read_and_never_shown() {
        for (text, read) in [
            (r#""a\ud800b""#, "a\u{ffff}b"),
            (r#""\udc00\ud800""#, "\u{ffff}\u{ffff}"),
            (r#""\ud83d\ude00\ud83d""#, "\u{1f600}\u{ffff}"),
            (r#""\\ud800é\"\ud800""#, "\\ud800é\"\u{ffff}"),
        ] {
            let mended: Value = serde_json::from_str(&without_half_letters(text)).unwrap();
            assert_eq!(mended, read);
        }
        for text in [
            "",
            "\\",
            "\\é",
            "\\u",
            "\\ud80",
            "\\ud800\\",
            "\\u+d80",
            "é\\ud800",
        ] {
            let _ = without_half_letters(text);
        }
        assert_eq!(printable_did("did:web:\u{ffff}.example"), None);
    }

    #[test]
    fn a_log_line_stays_one_line() {
        for bad in ["a\nALLOW", "a\u{2028}b", "a\u{1b}[2K", &"x".repeat(161)] {
            assert_eq!(loggable(bad, 160), "<unprintable>");
        }
        assert_eq!(loggable(&shortened(&"x".repeat(400), 160), 160).len(), 160);
    }

    #[test]
    fn facts_of_an_unknown_kind_are_no_answer() {
        assert!(facts_readable(&json!({})));
        assert!(facts_readable(
            &json!({"lastSeenEpoch": 3, "currentStatus": null})
        ));
        for facts in [
            json!(null),
            json!([]),
            json!("active"),
            json!({"status": "revoked"}),
            json!({"currentStatus": 7}),
            json!({"liveCosignOk": "yes"}),
            json!({"equivocationKeys": []}),
        ] {
            assert!(!facts_readable(&facts), "{facts}");
        }
    }

    /// The key a job card names for its vitals service counts for a guard that
    /// pins the card's owner, and for no other; a pin that differs is refused.
    #[test]
    fn a_card_names_the_key_of_its_vitals_service() {
        let text =
            std::fs::read_to_string("../../test-vectors/delegatee-keys/vector.json").unwrap();
        let vector: Value = serde_json::from_str(&text).unwrap();
        let mut seen = 0;
        for case in vector["vitalsKeys"].as_array().unwrap() {
            let (request, expect) = (&case["request"], &case["expect"]);
            let card = &request["card"];
            let Some(owner) = card["issuer"].as_str() else {
                continue;
            };
            let Some(service) = expect["vitals"]
                .as_str()
                .or_else(|| {
                    expect.get("problem")?;
                    card["credentialSubject"]["intent"]["policy"]["job"]["countedAt"]["vitals"]
                        .as_str()
                })
                .filter(|did| did_key_ed25519(did).is_some())
            else {
                continue;
            };
            if expect.get("error").is_some() || did_key_ed25519(owner).is_none() {
                continue;
            }
            let mut keys = Map::new();
            for (did, mldsa) in [
                (owner, &request["ownerMldsaPublicKey"]),
                (service, &request["given"]["mldsa"]),
            ] {
                if mldsa.is_string() {
                    let ed25519 = did.trim_start_matches("did:key:");
                    keys.insert(did.into(), json!({"ed25519": ed25519, "mldsa": mldsa}));
                }
            }
            let text = json!({"version": 1, "target": "acme", "rules": [],
                "trust": {"keys": keys, "roots": [owner]}})
            .to_string();
            let p = policy::load(&text, "policy").unwrap();
            let name = &case["name"];
            match job_vitals_pin(&p, service, card) {
                Ok(pin) => assert_eq!(
                    pin["mldsa"], expect["keys"]["mldsa"],
                    "{name}: the key used"
                ),
                Err(refusal) => {
                    assert!(expect.get("problem").is_some(), "{name}");
                    assert_eq!(
                        refusal.code,
                        Some(crate::job::CODE_PASS_WRONG_VITALS),
                        "{name}"
                    );
                }
            }
            seen += 1;
        }
        assert!(seen >= 10, "{seen}");
    }

    /// The answer of "start" for a policy with these tiers and vitals services.
    fn started(vitals: &[&str], tiers: Value) -> (Value, Policy) {
        let text = json!({
            "version": 1,
            "trust": {"issuers": ["did:web:agent.example"]},
            "target": "bank",
            "rules": [{"did": "*", "allow": [{"action": "pay", "resource": "accounts/7"}]}],
            "heartbeat": {"vitals": vitals},
            "freshness": {"tiers": tiers},
            // No ML-DSA key is pinned for the service here.
            "credential": {"requirePostQuantum": false},
        })
        .to_string();
        let answer =
            start_json(&json!({"fn": "start", "policy": text, "revokedList": null, "can": []}))
                .unwrap();
        (answer, policy::load(&text, "policy").unwrap())
    }

    const VITALS: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    #[test]
    fn a_vitals_service_asks_for_a_live_pass_on_every_tier() {
        for written in [
            json!({}),
            json!({"routine": {}, "critical": {"trustThreshold": 0.1}}),
        ] {
            let (answer, p) = started(&[VITALS], written);
            assert_eq!(answer, json!({"errors": []}));
            assert!(tiers(&p).iter().all(|(_, t)| t.requires_session(true)));
        }
    }

    #[test]
    fn a_tier_written_false_needs_none_and_the_start_says_so() {
        let off = json!({"requireSession": false});
        let (answer, p) = started(&[VITALS], json!({"routine": off, "sensitive": off}));
        let needs: Vec<bool> = tiers(&p)
            .iter()
            .map(|(_, t)| t.requires_session(true))
            .collect();
        assert_eq!(needs, [false, false, true]);
        assert_eq!(answer["errors"], json!([]));
        assert_eq!(answer["say"]["level"], "warning");
        let line = answer["say"]["text"].as_str().unwrap();
        assert!(line.ends_with("\"requireSession\": false: routine, sensitive"));
        assert!(!line.contains('\n'));
    }

    #[test]
    fn no_vitals_service_changes_nothing() {
        let (answer, p) = started(&[], json!({}));
        assert_eq!(answer, json!({"errors": []}));
        assert!(tiers(&p).iter().all(|(_, t)| !t.requires_session(false)));
        let text = json!({
            "version": 1,
            "trust": {"issuers": ["did:web:agent.example"]},
            "target": "bank",
            "rules": [{"did": "*", "allow": [{"action": "pay", "resource": "accounts/7"}]}],
            "freshness": {"tiers": {"routine": {"requireSession": true}}},
        })
        .to_string();
        let refused =
            start_json(&json!({"fn": "start", "policy": text, "revokedList": null})).unwrap();
        assert_eq!(
            refused["errors"],
            json!(["freshness tier \"routine\" requires a session but heartbeat.vitals is empty"])
        );
        assert!(refused.get("say").is_none());
    }

    #[test]
    fn a_file_with_no_vitals_service_and_one_added_in_code_asks_for_a_live_pass() {
        let (_, mut p) = started(&[], json!({"routine": {"trustThreshold": 0.1}}));
        // Nothing written in the file: nothing said, so the guard decides.
        assert!(tiers(&p).iter().all(|(_, t)| t.require_session.is_none()));
        p.heartbeat.trusted_vitals = vec![VITALS.into()];
        assert!(tiers(&p)
            .iter()
            .all(|(_, t)| t.requires_session(!p.heartbeat.trusted_vitals.is_empty())));
        assert_eq!(no_live_pass_line(&p), None);
        // The text a guard is started from asks for a pass on every tier.
        let back = policy::load(&p.to_json().to_string(), "policy").unwrap();
        assert!(tiers(&back)
            .iter()
            .all(|(_, t)| t.require_session == Some(true)));
    }

    #[test]
    fn a_policy_built_in_code_with_a_vitals_service_asks_for_a_live_pass() {
        let mut p = Policy::default();
        p.trust.issuers = vec!["did:web:agent.example".into()];
        p.target = Some("bank".into());
        p.heartbeat.trusted_vitals = vec![VITALS.into()];
        assert!(tiers(&p)
            .iter()
            .all(|(_, t)| t.require_session.is_none() && t.requires_session(true)));
        assert_eq!(no_live_pass_line(&p), None);
        // The text a guard is started from says so, and loads back the same.
        let text = p.to_json();
        for name in ["routine", "sensitive", "critical"] {
            assert_eq!(
                text["freshness"]["tiers"][name]["requireSession"], true,
                "{name}"
            );
        }
        let back = policy::load(&text.to_string(), "policy").unwrap();
        assert!(tiers(&back)
            .iter()
            .all(|(_, t)| t.require_session == Some(true)));
        // Only an explicit false turns it off, and the start says so.
        p.freshness.routine.require_session = Some(false);
        let line = no_live_pass_line(&p).unwrap();
        assert!(
            line.ends_with("\"requireSession\": false: routine"),
            "{line}"
        );
        // With no vitals service, a tier that does not say needs no pass.
        p.heartbeat.trusted_vitals.clear();
        assert!(!p.freshness.sensitive.requires_session(false));
        assert_eq!(
            p.to_json()["freshness"]["tiers"]["sensitive"]["requireSession"],
            false
        );
    }
}
