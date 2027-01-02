//! Counting a job card at a vitals service, for guards on many servers.
//!
//! A job card's limits hold for the whole family of agents, so every guard
//! must count in one place. When the guards run on different servers, that
//! place is the vitals service the card counts at. A guard sends it the
//! signed call (`POST /count`); the vitals service checks the call again
//! itself, takes the counts in its own store with `job.takeStep`, and signs
//! its answer.
//!
//! Three rules, one for each side and one for the answer:
//!
//! - `job.countRequest`: what a guard sends. The signed call, its arguments,
//!   the live pass and session proof that came with it, and a fresh nonce.
//! - `job.countAnswer`: the vitals service's signed answer to one request,
//!   good for 30 seconds. It names its `kind` (`count`, `look` for the last
//!   look before a tool runs, the owner's `stop`, `approve`, `requests`,
//!   `pause`, `resume` and `family` (the view of a job's family), the
//!   owner's `freeze` read (whether an agent's job passes are frozen) and
//!   `unfreeze`, and a guard's `report`), the store that answered, and `asked`: the digest of that
//!   kind and the very body that came. Then what it said: for a count, what
//!   its store said (`{answer, full?, request?}`).
//! - `job.countVerify`: the asker's check of the answer. It must be signed by
//!   the vitals service that was asked, of the kind asked for, for the very
//!   body that was sent, from the store expected, and fresh. Anything else is
//!   no answer: a guard refuses the call as `job_store_unavailable`, so
//!   nothing is ever counted on a guess, and the owner is told that the stop
//!   or the yes is not confirmed.
//!
//! The kind and the digest make an answer good for one request only. A body
//! moved to another route, or changed on the way, names another digest; an
//! answer of one kind is no answer of another; and a copied answer names
//! another nonce or body.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::credentials::{VC_CONTEXT_V2, VOUCH_CONTEXT_V1};
use crate::error::{CoreError, Result};
use crate::record_proof::{problem_words, record_problem, ProofRule, SecondProof};
use crate::rule_request::object;
use crate::time::{epoch_seconds_to_iso, iso_to_epoch_seconds, parse_protocol_time_ns};

/// The type of a vitals service's signed count answer.
pub const ANSWER_TYPE: &str = "VouchCountAnswer";
/// How long a count answer is good for, from its `validFrom`.
pub const ANSWER_SECONDS: i64 = 30;
/// How far the guard's clock may be from the vitals service's.
pub const ANSWER_SKEW_SECONDS: i64 = 5;
/// The most seconds a guard may say it waited for an answer (`waited` in
/// `job.countVerify`): two tries at the longest wait a guard may set, 30
/// seconds, with room to spare.
pub const MOST_WAITED_SECONDS: i64 = 120;
/// The store answers a count answer may carry (what `job.takeStep` and the
/// stores say).
const ANSWERS: &[&str] = &[
    "allowed",
    "stopped",
    "wrong_store",
    "already_used",
    "need_approval",
    "full",
    "paused",
    "frozen",
    "unavailable",
];
/// What a last look may say.
const LOOK_ANSWERS: &[&str] = &["allowed", "stopped", "paused", "unavailable"];
/// The most notes a requests answer may carry for the owner.
pub const MAX_NOTES: usize = 200;
/// The kinds of answer a vitals service signs. Each answer names its kind,
/// and is good only as an answer of that kind.
pub const KINDS: &[&str] = &[
    "count", "look", "stop", "approve", "requests", "pause", "resume", "report", "family",
    "freeze", "unfreeze",
];

type CountRule = fn(&Value) -> Result<Value>;

pub(crate) const RULES: &[(&str, CountRule)] = &[
    ("job.countRequest", request_json),
    ("job.countAnswer", answer_json),
    ("job.countVerify", verify_json),
];

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

/// The digest of a signed call: `sha256:` and the hex of the SHA-256 of its
/// JCS, proofs included. A count answer names the call by it.
pub fn call_digest(credential: &Value) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    if !credential.is_object() {
        return Err(bad("\"credential\" must be the signed call, as an object"));
    }
    let digest = Sha256::digest(crate::jcs::canonicalize(credential));
    let mut out = String::with_capacity(71);
    out.push_str("sha256:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn nonce_ok(nonce: &str) -> bool {
    (16..=64).contains(&nonce.len()) && nonce.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn text<'a>(m: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    m.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad(format!("\"{name}\" must be text")))
}

fn nonce_of(m: &Map<String, Value>) -> Result<&str> {
    let nonce = text(m, "nonce")?;
    if !nonce_ok(nonce) {
        return Err(bad("\"nonce\" must be 16 to 64 letters and digits"));
    }
    Ok(nonce)
}

/// A fresh nonce: 16 random bytes in base58.
fn new_nonce() -> Result<String> {
    let mut bytes = [0u8; 16];
    crate::random::fill(&mut bytes).map_err(|_| bad("no random numbers on this computer"))?;
    Ok(bs58::encode(bytes).into_string())
}

/// `job.countRequest`: `{credential, arguments, livePass?, sessionProof?,
/// guard?, nonce?}` to `{request, nonce}`, the body a guard sends to
/// `POST /count`. Without `nonce`, a fresh one is made.
fn request_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = object(
        request,
        &[
            "fn",
            "credential",
            "arguments",
            "livePass",
            "sessionProof",
            "guard",
            "nonce",
        ],
    )?;
    let credential = m
        .get("credential")
        .filter(|c| c.get("proof").is_some())
        .ok_or_else(|| bad("\"credential\" must be the signed call, as an object"))?;
    let arguments = m
        .get("arguments")
        .filter(|a| a.is_object())
        .ok_or_else(|| bad("\"arguments\" must be the call's arguments, as an object"))?;
    let nonce = match m.get("nonce") {
        None | Some(Value::Null) => new_nonce()?,
        Some(_) => nonce_of(m)?.to_string(),
    };
    let mut out = json!({
        "credential": credential,
        "arguments": arguments,
        "nonce": nonce,
    });
    match m.get("livePass") {
        None | Some(Value::Null) => {}
        Some(v) if v.is_object() => out["livePass"] = v.clone(),
        Some(_) => return Err(bad("\"livePass\" must be an object")),
    }
    match m.get("sessionProof") {
        None | Some(Value::Null) => {}
        Some(v) if crate::session_proof::is_proof(v) => out["sessionProof"] = v.clone(),
        Some(_) => return Err(bad("\"sessionProof\" must be a proof or a list of two")),
    }
    match m.get("guard") {
        None | Some(Value::Null) => {}
        Some(Value::String(did)) if did.starts_with("did:") => out["guard"] = json!(did),
        Some(_) => return Err(bad("\"guard\" must be the guard's DID")),
    }
    Ok(json!({"request": out, "nonce": nonce}))
}

/// What a store said, as a count or look answer carries it: `answer`, and
/// `full` and `request` when there.
fn taken_of(taken: &Value, answers: &[&str]) -> Result<Value> {
    let answer = taken
        .get("answer")
        .and_then(Value::as_str)
        .filter(|a| answers.contains(a))
        .ok_or_else(|| bad("\"said.answer\" is not one this answer may give"))?;
    let mut out = json!({ "answer": answer });
    match taken.get("full") {
        None | Some(Value::Null) => {}
        Some(full) if full.is_object() => out["full"] = full.clone(),
        Some(_) => return Err(bad("\"said.full\" must be an object")),
    }
    match taken.get("request") {
        None | Some(Value::Null) => {}
        Some(n) if n.as_u64().is_some_and(|n| n >= 1) => out["request"] = n.clone(),
        Some(_) => return Err(bad("\"said.request\" must be a request number")),
    }
    // How far the pause that refused the call reaches, for its words.
    match taken.get("reach") {
        None | Some(Value::Null) => {}
        Some(Value::String(r))
            if answer == "paused" && crate::job_pause::REACHES.contains(&r.as_str()) =>
        {
            out["reach"] = json!(r)
        }
        Some(_) => {
            return Err(bad(
                "\"said.reach\" must be below, self or family, on a paused answer",
            ))
        }
    }
    Ok(out)
}

/// What an answer of `kind` may say, and only that.
fn said_of(kind: &str, said: &Value) -> Result<Value> {
    match kind {
        "count" => taken_of(said, ANSWERS),
        "look" => taken_of(said, LOOK_ANSWERS),
        "stop" => match said.get("answer").and_then(Value::as_str) {
            Some("stopped") => Ok(json!({"answer": "stopped"})),
            _ => Err(bad("a stop answer says only \"stopped\"")),
        },
        "approve" => {
            let n = said
                .get("n")
                .filter(|n| n.as_u64().is_some_and(|n| n >= 1))
                .ok_or_else(|| bad("an approve answer names the request number it kept"))?;
            match said.get("answer").and_then(Value::as_str) {
                Some("approved") => Ok(json!({"answer": "approved", "n": n})),
                _ => Err(bad("an approve answer says only \"approved\"")),
            }
        }
        "pause" | "resume" => {
            let pause = said
                .get("pause")
                .and_then(Value::as_str)
                .filter(|p| crate::job_pause::pause_id_ok(p))
                .ok_or_else(|| bad("a pause or resume answer names the pause id"))?;
            let word = if kind == "pause" { "paused" } else { "resumed" };
            match said.get("answer").and_then(Value::as_str) {
                Some(a) if a == word => Ok(json!({"answer": word, "pause": pause})),
                _ => Err(bad(format!("a {kind} answer says only \"{word}\""))),
            }
        }
        "report" => {
            let counted = said
                .get("counted")
                .filter(|n| n.as_u64().is_some())
                .ok_or_else(|| bad("a report answer says how many tries it counted"))?;
            let mut out = json!({"answer": "read", "counted": counted});
            if said.get("answer").and_then(Value::as_str) != Some("read") {
                return Err(bad("a report answer says only \"read\""));
            }
            match said.get("pause") {
                None | Some(Value::Null) => {}
                Some(Value::String(p)) if crate::job_pause::pause_id_ok(p) => {
                    out["pause"] = json!(p)
                }
                Some(_) => return Err(bad("\"said.pause\" must be a pause id")),
            }
            Ok(out)
        }
        "requests" => {
            let requests = said
                .get("requests")
                .filter(|r| r.is_array())
                .ok_or_else(|| bad("a requests answer holds the requests, as a list"))?;
            let mut out = json!({ "requests": requests });
            match said.get("open") {
                None | Some(Value::Null) => {}
                Some(n) if n.as_u64().is_some() => out["open"] = n.clone(),
                Some(_) => return Err(bad("\"said.open\" must be a whole number")),
            }
            // What the owner should know about the job, in plain words: who
            // is paused, why, and the command to let it go on.
            match said.get("notes") {
                None | Some(Value::Null) => {}
                Some(Value::Array(notes))
                    if notes.len() <= MAX_NOTES
                        && notes.iter().all(|n| {
                            n.get("kind").and_then(Value::as_str).is_some()
                                && n.get("words").and_then(Value::as_str).is_some()
                        }) =>
                {
                    out["notes"] = json!(notes)
                }
                Some(_) => {
                    return Err(bad(
                        "\"said.notes\" must be a list of {kind, words}, at most 200",
                    ))
                }
            }
            Ok(out)
        }
        "family" => family_said(said),
        "freeze" => freeze_said(said),
        "unfreeze" => {
            let lifted = said
                .get("lifted")
                .filter(|l| l.is_boolean())
                .ok_or_else(|| bad("an unfreeze answer says whether it lifted a freeze"))?;
            match said.get("answer").and_then(Value::as_str) {
                Some("unfrozen") => Ok(json!({"answer": "unfrozen", "lifted": lifted})),
                _ => Err(bad("an unfreeze answer says only \"unfrozen\"")),
            }
        }
        _ => Err(bad(format!("\"kind\" must be one of {}", KINDS.join(", ")))),
    }
}

/// A freeze answer, to the owner's read of one agent: `{did, frozen}`, and
/// what froze it when the vitals service holds that (`proofKind` and
/// `proofDigest`, the digest the owner's unfreeze word names).
fn freeze_said(said: &Value) -> Result<Value> {
    let did = said
        .get("did")
        .and_then(Value::as_str)
        .filter(|d| d.starts_with("did:"))
        .ok_or_else(|| bad("a freeze answer names the agent's DID"))?;
    let frozen = said
        .get("frozen")
        .and_then(Value::as_bool)
        .ok_or_else(|| bad("a freeze answer says whether the agent is frozen"))?;
    let mut out = json!({"did": did, "frozen": frozen});
    for name in ["proofKind", "proofDigest"] {
        match said.get(name) {
            None | Some(Value::Null) => {}
            Some(Value::String(v)) if !v.is_empty() => out[name] = json!(v),
            Some(_) => return Err(bad(format!("\"said.{name}\" must be text"))),
        }
    }
    Ok(out)
}

/// A family answer, to the owner's read of a job's family: exactly one of
/// `family` (the family now, an object), `event` (one change of a live
/// stream: `{seq, name, data}`) or `code` (a one-time code for the live page).
fn family_said(said: &Value) -> Result<Value> {
    let m = said
        .as_object()
        .ok_or_else(|| bad("a family answer must be an object"))?;
    let given: Vec<&str> = ["family", "event", "code"]
        .into_iter()
        .filter(|k| !matches!(m.get(*k), None | Some(Value::Null)))
        .collect();
    match given.as_slice() {
        ["family"] if m["family"].is_object() => Ok(json!({"family": m["family"]})),
        ["event"] => {
            let e = m["event"]
                .as_object()
                .ok_or_else(|| bad("\"said.event\" must be an object"))?;
            let seq = e.get("seq").filter(|n| n.as_u64().is_some());
            let name = e
                .get("name")
                .filter(|n| n.as_str().is_some_and(|n| !n.is_empty()));
            let data = e.get("data").filter(|d| d.is_object());
            match (seq, name, data) {
                (Some(seq), Some(name), Some(data)) if e.len() == 3 => {
                    Ok(json!({"event": {"seq": seq, "name": name, "data": data}}))
                }
                _ => Err(bad("\"said.event\" must be {seq, name, data}")),
            }
        }
        ["code"] if m["code"].as_str().is_some_and(|c| !c.is_empty()) => {
            Ok(json!({"code": m["code"]}))
        }
        _ => Err(bad(
            "a family answer holds one of \"family\" (an object), \"event\" or \"code\"",
        )),
    }
}

/// The members `said_of` may give back for `kind`.
fn said_names(kind: &str) -> &'static [&'static str] {
    match kind {
        "count" | "look" => &["answer", "full", "request", "reach"],
        "stop" => &["answer"],
        "approve" => &["answer", "n"],
        "pause" | "resume" => &["answer", "pause"],
        "report" => &["answer", "counted", "pause"],
        "requests" => &["requests", "open", "notes"],
        "family" => &["family", "event", "code"],
        "freeze" => &["did", "frozen", "proofKind", "proofDigest"],
        "unfreeze" => &["answer", "lifted"],
        _ => &[],
    }
}

fn kind_of(m: &Map<String, Value>) -> Result<&str> {
    let kind = text(m, "kind")?;
    if !KINDS.contains(&kind) {
        return Err(bad(format!("\"kind\" must be one of {}", KINDS.join(", "))));
    }
    Ok(kind)
}

/// The digest an answer is bound to: `sha256:` and the hex of the SHA-256 of
/// the JCS of `{kind, request}`, the very body the asker sent and the kind of
/// answer it asked for. A body moved to another route, or changed on the way,
/// names another digest.
pub fn asked_digest(kind: &str, request: &Value) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    if !request.is_object() {
        return Err(bad(
            "\"request\" must be the body that was sent, as an object",
        ));
    }
    let digest = Sha256::digest(crate::jcs::canonicalize(
        &json!({"kind": kind, "request": request}),
    ));
    let mut out = String::with_capacity(71);
    out.push_str("sha256:");
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

/// For a count or a look: the request's nonce, and the call digest when the
/// request carries a signed call (a count always does). A freeze read is
/// `{did, nonce}`: the nonce makes its answer good for that one read, so an
/// old "not frozen" cannot be sent again.
fn call_parts(kind: &str, request: &Value) -> Result<(Option<String>, Option<String>)> {
    if kind == "freeze" {
        let m = request
            .as_object()
            .filter(|m| m.len() == 2 && m.get("did").and_then(Value::as_str).is_some())
            .ok_or_else(|| bad("a freeze read is {did, nonce}"))?;
        return Ok((Some(nonce_of(m)?.to_string()), None));
    }
    if kind != "count" && kind != "look" {
        return Ok((None, None));
    }
    let m = request
        .as_object()
        .ok_or_else(|| bad("\"request\" must be the body that was sent, as an object"))?;
    let nonce = nonce_of(m)?.to_string();
    let call = match m.get("credential") {
        None | Some(Value::Null) if kind == "look" => None,
        other => Some(call_digest(other.unwrap_or(&Value::Null))?),
    };
    Ok((Some(nonce), call))
}

fn seed_of(seed: &Value) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    seed.as_str()
        .filter(|s| s.len() == 64)
        .and_then(|s| {
            (0..32)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>()
        })
        .map(zeroize::Zeroizing::new)
        .ok_or_else(|| bad("\"seed\" must be 64 hex digits"))
}

fn vitals_key(vitals: &str) -> Result<Vec<u8>> {
    crate::heartbeat_request::did_key_public_key(vitals).ok_or_else(|| {
        bad("the vitals service must be a did:key here, so its key can be read from its DID")
    })
}

/// `job.countAnswer`: `{vitals, seed, kind, request, store, said, now}` to
/// `{answer}`, the vitals service's signed answer to one request. `kind` is
/// what was asked (`count`, `look`, `stop`, `approve` or `requests`),
/// `request` the very body that came, `store` the vitals service's store id
/// and `said` its answer. `seed` is the vitals service's Ed25519 seed (64 hex
/// digits) and `mldsaSecretKey` with `mldsaPublicKey` its ML-DSA key pair:
/// the answer carries both signatures, or the first alone with `postQuantum`
/// false. It is checked under those keys before it leaves.
fn answer_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = object(
        request,
        &[
            "fn",
            "vitals",
            "seed",
            "mldsaSecretKey",
            "mldsaPublicKey",
            "postQuantum",
            "kind",
            "request",
            "store",
            "said",
            "now",
        ],
    )?;
    let vitals = text(m, "vitals")?;
    vitals_key(vitals)?;
    let kind = kind_of(m)?;
    let asked = m.get("request").unwrap_or(&Value::Null);
    let digest = asked_digest(kind, asked)?;
    let (nonce, call) = call_parts(kind, asked)?;
    let store = text(m, "store")?;
    let said = said_of(kind, m.get("said").unwrap_or(&Value::Null))?;
    let now = text(m, "now")?;
    parse_protocol_time_ns(now)?;
    let from = iso_to_epoch_seconds(now)?;
    let mut subject = json!({"kind": kind, "asked": digest, "store": store});
    if let Some(nonce) = nonce {
        subject["nonce"] = json!(nonce);
    }
    if let Some(call) = call {
        subject["call"] = json!(call);
    }
    for (k, v) in said.as_object().into_iter().flatten() {
        subject[k] = v.clone();
    }
    let doc = json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", ANSWER_TYPE],
        "issuer": vitals,
        "validFrom": epoch_seconds_to_iso(from),
        "validUntil": epoch_seconds_to_iso(from + ANSWER_SECONDS),
        "credentialSubject": subject,
    });
    let seed = seed_of(m.get("seed").unwrap_or(&Value::Null))?;
    let mldsa = crate::hybrid::record_signer(request, true)?;
    let signed = crate::hybrid::sign_record(
        &doc,
        &seed,
        &crate::verification_method::ed25519_method(vitals),
        mldsa.as_ref(),
        doc["validFrom"].as_str().unwrap_or(now),
    )?;
    let public = mldsa.map(|key| key.public_key());
    let rule = ProofRule::as_signed(public.as_deref());
    // The seed must be the vitals service's: the answer checks before it leaves.
    verify(&signed, vitals, rule, kind, asked, store, now, 0)
        .map_err(|_| bad("\"seed\" is not the key of this vitals service"))?;
    Ok(json!({ "answer": signed }))
}

/// Check one answer: signed by `vitals`, of the `kind` asked for, for the
/// very body `request` that was sent, from the store `store`, and good when
/// it came: `waited` seconds after `now`, the time the guard asked. A slow
/// answer that came within the guard's wait is signed later than `now`, and
/// is still fresh. `rule` says which signatures count: both by default, the
/// second under the vitals service's ML-DSA key, which the caller holds from
/// a place it trusts. Returns what the vitals service said.
#[allow(clippy::too_many_arguments)]
pub fn verify(
    answer: &Value,
    vitals: &str,
    rule: ProofRule<'_>,
    kind: &str,
    request: &Value,
    store: &str,
    now: &str,
    waited: i64,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); answer);
    if !KINDS.contains(&kind) {
        return Err(bad(format!("\"kind\" must be one of {}", KINDS.join(", "))));
    }
    let key: [u8; 32] = vitals_key(vitals)?
        .try_into()
        .map_err(|_| bad("the vitals service's key is not an Ed25519 key"))?;
    let doc = answer
        .as_object()
        .ok_or_else(|| bad("the answer is not an object"))?;
    let typed = doc
        .get("type")
        .and_then(Value::as_array)
        .is_some_and(|t| t.iter().any(|v| v.as_str() == Some(ANSWER_TYPE)));
    if !typed {
        return Err(bad("this is not a vitals answer"));
    }
    if doc.get("issuer").and_then(Value::as_str) != Some(vitals) {
        return Err(bad(
            "the answer is not from the vitals service that was asked",
        ));
    }
    if let Some(problem) = record_problem(answer, Some(vitals), Some(&key), rule) {
        let words = problem_words(problem, "the answer", "the vitals service");
        return Err(bad(words));
    }
    let from = doc
        .get("validFrom")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("the answer has no validFrom"))
        .and_then(iso_to_epoch_seconds)?;
    let until = doc
        .get("validUntil")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("the answer has no validUntil"))
        .and_then(iso_to_epoch_seconds)?;
    parse_protocol_time_ns(now)?;
    if !(0..=MOST_WAITED_SECONDS).contains(&waited) {
        return Err(bad(format!(
            "\"waited\" must be whole seconds from 0 to {MOST_WAITED_SECONDS}"
        )));
    }
    let at = iso_to_epoch_seconds(now)? + waited;
    if until < from || until - from > ANSWER_SECONDS {
        return Err(bad("the answer lasts longer than a vitals answer may"));
    }
    if at + ANSWER_SKEW_SECONDS < from || at > until + ANSWER_SKEW_SECONDS {
        return Err(bad("the answer is not fresh"));
    }
    let subject = doc
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("the answer says nothing"))?;
    if subject.get("kind").and_then(Value::as_str) != Some(kind) {
        return Err(bad(format!("this is not an answer to a {kind} request")));
    }
    if subject.get("asked").and_then(Value::as_str) != Some(asked_digest(kind, request)?.as_str()) {
        return Err(bad("the answer is for another request"));
    }
    if subject.get("store").and_then(Value::as_str) != Some(store) {
        return Err(bad("the answer is from another store"));
    }
    let (nonce, call) = call_parts(kind, request)?;
    if subject.get("nonce").and_then(Value::as_str) != nonce.as_deref() {
        return Err(bad("the answer is for another request"));
    }
    if subject.get("call").and_then(Value::as_str) != call.as_deref() {
        return Err(bad("the answer is for another call"));
    }
    let own = ["kind", "asked", "store", "nonce", "call"];
    let names = said_names(kind);
    if let Some(name) = subject
        .keys()
        .find(|k| !own.contains(&k.as_str()) && !names.contains(&k.as_str()))
    {
        return Err(bad(format!(
            "the answer holds \"{name}\", which no {kind} answer has"
        )));
    }
    let said: Map<String, Value> = subject
        .iter()
        .filter(|(k, _)| names.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let said = said_of(kind, &Value::Object(said))?;
    if kind == "freeze" && said.get("did") != request.get("did") {
        return Err(bad("the answer is about another agent"));
    }
    Ok(said)
}

/// `job.countVerify`: `{answer, vitals, mldsaPublicKey, kind, request, store,
/// now, waited?, requirePostQuantum?}`
/// to `{said}`, what the vitals service said, or an error when the answer is
/// not this vitals service's answer of this kind to this very request.
/// `waited` is how many whole seconds the guard waited for the answer, after
/// `now` (0 when left out). `mldsaPublicKey` is the vitals service's ML-DSA
/// key (a Multikey) and checks the second signature; `requirePostQuantum`
/// false checks the first alone.
fn verify_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = object(
        request,
        &[
            "fn",
            "answer",
            "vitals",
            "mldsaPublicKey",
            "requirePostQuantum",
            "kind",
            "request",
            "store",
            "now",
            "waited",
        ],
    )?;
    let waited = match m.get("waited") {
        None => 0,
        Some(v) => v
            .as_i64()
            .filter(|w| (0..=MOST_WAITED_SECONDS).contains(w))
            .ok_or_else(|| {
                bad(format!(
                    "\"waited\" must be whole seconds from 0 to {MOST_WAITED_SECONDS}"
                ))
            })?,
    };
    let public = crate::hybrid::mldsa_public_of(request, "mldsaPublicKey")?;
    let second = SecondProof::from_json(m.get("requirePostQuantum"))?;
    let said = verify(
        m.get("answer").unwrap_or(&Value::Null),
        text(m, "vitals")?,
        second.with_key(public.as_deref()),
        kind_of(m)?,
        m.get("request").unwrap_or(&Value::Null),
        text(m, "store")?,
        text(m, "now")?,
        waited,
    )?;
    Ok(json!({ "said": said }))
}

#[cfg(all(test, feature = "std"))]
#[path = "job_count_tests.rs"]
mod tests;
