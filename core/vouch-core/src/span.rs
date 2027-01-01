//! What one operation may say on a trace.
//!
//! A trace is read by many people and kept for a long time. So the rules for
//! what goes on a span live here, and every language gives its tracer only
//! what this module hands back.
//!
//! - Each text is plain printable text of at most 160 characters. Anything
//!   else becomes a stand-in such as `<action>`.
//! - A refused call says why in fixed words. Who sent it stays off the span,
//!   unless the operator named that DID. The caller chose the name of the
//!   tool, and may have written a DID or anything else there, so a refused
//!   action is `<action>`.
//! - The resource, the arguments, the keys and the proofs are never read.
//!
//! The names are those in `docs/observability/opentelemetry.md`. The Python
//! reference is `vouch.telemetry`.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::borrow::Cow;

use serde_json::{json, Map, Value};

use crate::did_web::py_space;
use crate::error::{CoreError, Result};
use crate::hybrid::Suite;
use crate::rule_request::object;

const OPERATION: &str = "vouch.operation";
const DID: &str = "vouch.did";
const ACTION: &str = "vouch.intent.action";
const CREDENTIAL_ID: &str = "vouch.credential.id";
const PROOF: &str = "vouch.proof";
const DECISION: &str = "vouch.decision";
const REASON: &str = "vouch.refusal.reason";
const DETAIL: &str = "vouch.refusal.detail";
const REFUSED_ISSUER: &str = "vouch.refusal.issuer";
const DELEGATEE: &str = "vouch.delegation.delegatee";
const TRANSPORT: &str = "vouch.guard.transport";
const RULE_ID: &str = "vouch.guard.rule_id";
const TIER: &str = "vouch.guard.tier";
const SESSION_ID: &str = "vouch.heartbeat.session_id";

/// The longest text on a span, in characters.
const MAX_TEXT: usize = 160;

/// What a reason that may not be shown becomes.
const REFUSED: &str = "refused";
const ACTION_STAND_IN: &str = "<action>";
const DID_STAND_IN: &str = "<did>";
const CREDENTIAL_STAND_IN: &str = "<credential>";

/// Every reason a guard gives. Another one is shown as `refused`.
const GUARD_REASONS: &[&str] = &[
    "no credential",
    "credential not readable",
    "request body too large",
    "untrusted issuer",
    "credential did not verify",
    "credential does not match request",
    "credential already used",
    "credential revoked",
    "credential suspended",
    "revocation status unavailable",
    "grant revoked",
    "grant suspended",
    "grant status unavailable",
    "tool is not protected",
    "too many credential checks in progress",
    "too many credential checks in progress for this issuer",
    "no live session",
    "trust below threshold",
    "authority not fresh",
    "intent not fresh",
    "unknown did",
    "no matching rule",
    "resource outside scope",
    "invalid resource",
    "malformed rules",
];

/// This detail may go on to name the argument. Only these words are shown.
const DETAIL_TEMPLATE: &str = "an argument does not fit the resource template";

/// The guard's details that are fixed words. Another one is left off: the
/// detail of `untrusted issuer` is the DID that was claimed.
const GUARD_DETAILS: &[&str] = &[
    "not valid JSON",
    "nested too deeply",
    "credential must be a JSON object",
    "credential too large",
    "no issuer",
    "signature, issuer binding, or validity window failed",
    "delegation chain required",
    "delegation chain is not trusted",
    "scope exceeds the delegating grant",
    "a delegating grant has expired",
    "a delegating grant is not valid yet",
    "validity window reaches outside the delegating grant's",
    "validity window is longer than this server accepts",
    "a grant in the chain lasts longer than this server accepts",
    crate::live_pass::DETAIL_PASS_MISSING,
    crate::live_pass::DETAIL_PASS_EXPIRED,
    crate::live_pass::DETAIL_PASS_NOT_YET,
    crate::live_pass::DETAIL_PASS_OTHER,
    crate::live_pass::DETAIL_PASS_FAILED,
    "replay store unavailable",
    "a delegation grant is not a call credential",
    "arguments cannot be canonicalized",
    DETAIL_TEMPLATE,
    "the resource holds '*', which a rule reads as a pattern for many names: a resource \
     function gives one name",
    crate::guard::DETAIL_REPLICA,
    crate::job::DETAIL_SIGNED_CALL,
    "intent.resource does not match these arguments",
    "the policy has no target, the name callers sign for",
    "the tool has a `credential` argument of its own, and the guard reads the caller's \
     credential there: remove the tool's argument or give it another name",
    "intent.amount does not match the amount this call spends",
    "the call's amount is not a finite number the guard can compare",
    "this server revoked the agent, or one above it",
    "this server revoked it",
    "this server's revoked list cannot be used",
    "a delegating grant is not under its delegate's current authority epoch",
    "this server does not check which workspace a call comes from",
    "no SPIFFE ID from the mTLS peer",
    "the mTLS peer SPIFFE ID is malformed",
    "the mTLS peer trust domain is not accepted",
    "no SPIFFE binding for this issuer",
    "the SPIFFE binding did not verify",
    "the mTLS peer SPIFFE ID does not match the binding",
    crate::agent_card::DETAIL_CARD_CHANGED,
    crate::agent_card::DETAIL_CARD_ADDRESS,
    crate::agent_card::DETAIL_CARD_FOREIGN,
    crate::agent_card::DETAIL_CARD_PLACE,
    crate::agent_card::DETAIL_CARD_SIGNATURES,
];

/// `{"fn": "span", "kind": ...}` to `{"name", "attributes": {...}, "events":
/// [{"name", "attributes"}]}`. Every attribute is text.
///
/// The other members depend on `kind`:
///
/// - `guard`: `decision` (the answer of `step`), `call` (as given to `step`),
///   `transport`, and `recordRefusedIssuers`, a list of DIDs. A refused call
///   that claims to be from one of them says so on the span. An entry that is
///   not a DID of plain text is an error for every call, so ask for one span
///   when tracing is turned on.
/// - `verify`: `decision` (`valid`, `reason`, `passport`) and `credential`.
/// - `live_pass.verify`: `decision` (`ok`, `reason`) and `livePass`.
/// - `sign` or `delegate`: `did` (the signer), `intent`, and `credential`
///   once there is one. The intent says which of the two it is: with a
///   delegatee it is `delegate`.
///
/// `credential` and `livePass` are JSON objects or their text. They are read
/// only when the check passed.
///
/// An error means there is no span. It must never change a decision.
pub fn span_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    match request.get("kind").and_then(Value::as_str) {
        Some("guard") => guard_span(request),
        Some("verify") => verify_span(request),
        Some("live_pass.verify") => live_pass_span(request),
        Some("sign" | "delegate") => sign_span(request),
        _ => refuse("kind must be one of: sign, delegate, verify, guard, live_pass.verify"),
    }
}

fn guard_span(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "kind",
            "decision",
            "call",
            "transport",
            "recordRefusedIssuers",
        ],
    )?;
    let partners = partner_dids(members.get("recordRefusedIssuers"))?;
    let decision = members.get("decision").unwrap_or(&Value::Null);
    let allowed = verdict(decision, "allowed")?;
    let call = members.get("call").unwrap_or(&Value::Null);

    if crate::decision::has_old_issuer(decision.get("passport")) {
        return refuse(crate::decision::RENAMED_ISSUER);
    }

    let mut span = Span::new("guard");
    let mut action = plain(call.get("action"), ACTION_STAND_IN);
    if !allowed && action.is_some() {
        // The caller chose it, and may have written a DID or anything else.
        action = Some(ACTION_STAND_IN.into());
    }
    span.set(ACTION, action);
    span.set(TRANSPORT, label(members.get("transport"), "<transport>"));
    span.set(TIER, label(call.get("tier"), "<tier>"));
    if !allowed {
        let reason = text_of(decision, "reason")
            .filter(|reason| GUARD_REASONS.contains(reason))
            .unwrap_or(REFUSED);
        span.decided(Some((reason.into(), guard_detail(decision))));
        let named = text_of(decision, "issuer").filter(|issuer| partners.contains(issuer));
        span.set(REFUSED_ISSUER, named.map(String::from));
        return Ok(span.finish());
    }
    span.decided(None);
    span.set(RULE_ID, label(decision.get("ruleId"), "<rule>"));
    span.passport(decision.get("passport"));
    Ok(span.finish())
}

fn verify_span(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "kind", "decision", "credential"])?;
    let decision = members.get("decision").unwrap_or(&Value::Null);
    if crate::decision::has_old_issuer(decision.get("passport")) {
        return refuse(crate::decision::RENAMED_ISSUER);
    }
    let mut span = Span::new("verify");
    if !verdict(decision, "valid")? {
        span.decided(Some((reason_of(decision), None)));
        return Ok(span.finish());
    }
    span.decided(None);
    if let Some(passport) = decision.get("passport").filter(|p| p.is_object()) {
        let intent = passport.get("intent");
        span.passport(Some(passport));
        span.set(
            ACTION,
            plain(intent.and_then(|i| i.get("action")), ACTION_STAND_IN),
        );
        let credential = document(members, "credential");
        // An ML-DSA proof that the decision says was not checked is left out.
        let issuer = passport.get("issuer").filter(|i| i.is_string());
        let unchecked = decision
            .get(crate::decision::MLDSA_NOT_CHECKED)
            .and_then(Value::as_array)
            .is_some_and(|dids| issuer.is_some_and(|issuer| dids.contains(issuer)));
        let alone = credential
            .as_deref()
            .filter(|_| unchecked)
            .and_then(crate::decision::with_ed25519_proof_only);
        span.set(
            PROOF,
            alone
                .as_ref()
                .or(credential.as_deref())
                .and_then(proof_suites),
        );
    }
    Ok(span.finish())
}

fn live_pass_span(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "kind", "decision", "livePass"])?;
    let decision = members.get("decision").unwrap_or(&Value::Null);
    let mut span = Span::new("live_pass.verify");
    if !verdict(decision, "ok")? {
        span.decided(Some((reason_of(decision), None)));
        return Ok(span.finish());
    }
    span.decided(None);
    if let Some(live_pass) = document(members, "livePass") {
        let subject = live_pass.get("credentialSubject");
        let member = |name: &str| subject.and_then(|s| s.get(name)).filter(|v| v.is_string());
        span.set(DID, plain(member("id"), DID_STAND_IN));
        span.set(SESSION_ID, plain(member("sessionId"), "<session>"));
    }
    Ok(span.finish())
}

fn sign_span(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "kind", "did", "intent", "credential"])?;
    let Some(did @ Value::String(_)) = members.get("did") else {
        return refuse("did must be the DID of the signer");
    };
    let intent = members.get("intent").unwrap_or(&Value::Null);
    let said = |name: &str| intent.get(name).filter(|v| v.is_string());
    let delegatee = said("delegatee");
    let mut span = Span::new(if delegatee.is_some() {
        "delegate"
    } else {
        "sign"
    });
    span.set(DID, label(Some(did), DID_STAND_IN));
    span.set(ACTION, plain(said("action"), ACTION_STAND_IN));
    span.set(DELEGATEE, plain(delegatee, DID_STAND_IN));
    if let Some(credential) = document(members, "credential") {
        span.set(
            CREDENTIAL_ID,
            plain(credential.get("id"), CREDENTIAL_STAND_IN),
        );
        span.set(PROOF, proof_suites(&credential));
    }
    Ok(span.finish())
}

/// A span being filled in.
struct Span {
    kind: &'static str,
    attributes: Map<String, Value>,
    events: Vec<Value>,
}

impl Span {
    fn new(kind: &'static str) -> Self {
        let mut attributes = Map::new();
        attributes.insert(OPERATION.into(), kind.into());
        Self {
            kind,
            attributes,
            events: Vec::new(),
        }
    }

    fn set(&mut self, name: &str, value: Option<String>) {
        if let Some(value) = value {
            self.attributes.insert(name.into(), value.into());
        }
    }

    /// The decision, as attributes and as one event. `refusal` is the reason
    /// and the detail, both already safe to show.
    fn decided(&mut self, refusal: Option<(String, Option<String>)>) {
        let mut said = Map::new();
        let verdict = if refusal.is_some() { "refuse" } else { "allow" };
        said.insert(DECISION.into(), verdict.into());
        if let Some((reason, detail)) = refusal {
            said.insert(REASON.into(), reason.into());
            if let Some(detail) = detail {
                said.insert(DETAIL.into(), detail.into());
            }
        }
        self.attributes.extend(said.clone());
        self.events
            .push(json!({ "name": DECISION, "attributes": said }));
    }

    /// Who signed a credential that was accepted, and its id.
    fn passport(&mut self, passport: Option<&Value>) {
        let member = |name: &str| passport.and_then(|p| p.get(name));
        self.set(DID, label(member("issuer"), DID_STAND_IN));
        self.set(
            CREDENTIAL_ID,
            plain(member("credentialId"), CREDENTIAL_STAND_IN),
        );
    }

    fn finish(self) -> Value {
        json!({
            "name": format!("vouch.{}", self.kind),
            "attributes": self.attributes,
            "events": self.events,
        })
    }
}

fn refuse<T>(text: impl Into<String>) -> Result<T> {
    Err(CoreError::Json(text.into()))
}

/// Whether the check passed. Only true and false are an answer.
fn verdict(decision: &Value, name: &str) -> Result<bool> {
    match decision.get(name) {
        Some(Value::Bool(passed)) => Ok(*passed),
        _ => refuse(format!("decision.{name} must be true or false")),
    }
}

fn text_of<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Value::as_str)
}

/// The JSON in the member `name`, which may be given as its text. None when
/// there is none that can be read.
fn document<'a>(members: &'a Map<String, Value>, name: &str) -> Option<Cow<'a, Value>> {
    match members.get(name)? {
        Value::String(text) => crate::authority_state::parse_json_no_duplicates(text)
            .ok()
            .map(Cow::Owned),
        given => Some(Cow::Borrowed(given)),
    }
}

/// The DIDs whose refusals the operator wants to see.
fn partner_dids(value: Option<&Value>) -> Result<Vec<&str>> {
    let entries = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(entries)) => entries,
        Some(_) => return refuse("recordRefusedIssuers must be a list of DIDs"),
    };
    let is_did = |did: &&str| did.starts_with("did:") && is_showable(did);
    entries
        .iter()
        .enumerate()
        .map(|(i, entry)| match entry.as_str().filter(is_did) {
            Some(did) => Ok(did),
            None => refuse(format!(
                "recordRefusedIssuers: entry {} is not a DID of plain text",
                i + 1
            )),
        })
        .collect()
}

/// Plain printable text of 1 to 160 characters.
fn is_showable(text: &str) -> bool {
    (1..=MAX_TEXT).contains(&text.len()) && text.bytes().all(|b| (b' '..=b'~').contains(&b))
}

/// Text that somebody else chose, or `stand_in` when it may not be shown.
fn plain(value: Option<&Value>, stand_in: &str) -> Option<String> {
    let value = value.filter(|v| !v.is_null())?;
    let shown = value.as_str().filter(|text| is_showable(text));
    Some(shown.unwrap_or(stand_in).into())
}

/// [`plain`], with nothing for an empty text.
fn label(value: Option<&Value>, stand_in: &str) -> Option<String> {
    plain(value.filter(|v| v.as_str() != Some("")), stand_in)
}

fn reason_of(decision: &Value) -> String {
    text_of(decision, "reason").map_or_else(|| REFUSED.into(), fixed_reason)
}

fn guard_detail(decision: &Value) -> Option<String> {
    let detail = text_of(decision, "detail")?;
    let names_the_argument = detail
        .strip_prefix(DETAIL_TEMPLATE)
        .is_some_and(|rest| rest.starts_with(": "));
    let detail = if names_the_argument {
        DETAIL_TEMPLATE
    } else {
        detail
    };
    GUARD_DETAILS.contains(&detail).then(|| detail.into())
}

/// A verifier's reason as it may go on a span.
///
/// Every DID in it becomes `<did>`. Text in brackets is left out, and so is
/// what follows the colon of a reason code: `live_pass_unverified:no key` is
/// `live_pass_unverified`. A reason that is still not plain printable text of
/// at most 160 characters becomes `refused`.
pub fn fixed_reason(reason: &str) -> String {
    let text = without_dids(reason);
    let text = text.split(" (").next().unwrap_or_default();
    let is_code = |head: &str| {
        !head.is_empty()
            && head
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let text = match text.split_once(':') {
        Some((code, _)) if is_code(code) => code,
        _ => text,
    };
    let text = text.trim_matches(py_space);
    if is_showable(text) {
        text.into()
    } else {
        REFUSED.into()
    }
}

/// The text with each DID replaced. A DID runs up to the next white space. A
/// quote or a bracket that closes it stays.
fn without_dids(text: &str) -> String {
    const CLOSERS: &[char] = &['`', '\'', '"', '(', ')'];
    const STOPS: &[char] = &['.', ',', ';', ':'];
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("did:") {
        out.push_str(before);
        let id = &after[..after.find(py_space).unwrap_or(after.len())];
        let bare = id.trim_end_matches(|c| CLOSERS.contains(&c) || STOPS.contains(&c));
        let end = id[bare.len()..]
            .find(CLOSERS)
            .map_or(id.len(), |closer| bare.len() + closer);
        out.push_str(if end == 0 { "did:" } else { DID_STAND_IN });
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

/// The proof's cryptosuite, or those of a proof set joined with `+`. Only
/// the suites this library knows, each once.
fn proof_suites(credential: &Value) -> Option<String> {
    let proof = credential.get("proof")?;
    let proofs = proof
        .as_array()
        .map_or(core::slice::from_ref(proof), Vec::as_slice);
    let mut suites: Vec<&str> = Vec::new();
    for suite in proofs.iter().filter_map(|p| text_of(p, "cryptosuite")) {
        if Suite::of(suite).is_some() && !suites.contains(&suite) {
            suites.push(suite);
        }
    }
    (!suites.is_empty()).then(|| suites.join("+"))
}
