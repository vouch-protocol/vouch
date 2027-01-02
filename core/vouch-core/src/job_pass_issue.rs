//! How an agent gets a job pass from the vitals service its card counts at.
//!
//! The agent makes a session key in memory when it starts, and never saves
//! it. To work under a card counted at a vitals service, it asks that service
//! for a job pass with a short request signed by its own DID key:
//!
//! ```json
//! {"type": "VouchJobPassRequest", "agent": "did:key:z6Mk...",
//!  "sessionId": "urn:uuid:...", "sessionKey": "z6Mk...",
//!  "sessionMldsaKey": "u...",
//!  "card": "<the card's digest>", "created": "2026-12-28T10:00:00Z",
//!  "proof": [{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022", ...},
//!            {"type": "DataIntegrityProof", "cryptosuite": "mldsa44-jcs-2024", ...}]}
//! ```
//!
//! The second proof is by the agent's ML-DSA key, which the vitals service
//! has from the agent's enrolment, a pin or its DID document. Without
//! `sessionMldsaKey` the request has the Ed25519 proof alone, as in 5.0.0.
//!
//! The vitals service checks the request (`job.passRequestVerify`), then the
//! rest on its side: the session is live there, the agent is not revoked,
//! the job is not stopped or held, and no other live session of that agent
//! names another session key. Then it builds the pass (`job.passBuild`):
//! one issuer, itself, at most [`JOB_PASS_SECONDS`] long, naming the session
//! key and the card. It signs the pass with its own key, as it signs every
//! live pass.
//!
//! A request sent again gets a pass for the same session key, which only the
//! running agent can use. So a copied request gives nothing.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Map, Value};

use crate::data_integrity::{hash_data, CRYPTOSUITE_ID, PROOF_TYPE};
use crate::error::{CoreError, Result};
use crate::job::{JOB_PASS_SECONDS, JOB_SKEW_SECONDS};
use crate::keys::Ed25519KeyPair;
#[cfg(feature = "std")]
use crate::live_pass_build::{build_live_pass, JobPassParts, LivePassParts};
use crate::pq::MlDsaKeyPair;
use crate::record_proof::SecondProof;
use crate::session_proof::{session_key_bytes, session_mldsa_key_bytes};

/// The `type` of a job pass request.
pub const REQUEST_TYPE: &str = "VouchJobPassRequest";

/// The members of a job pass request, sorted.
const MEMBERS: [&str; 7] = [
    "agent",
    "card",
    "created",
    "proof",
    "sessionId",
    "sessionKey",
    "type",
];

/// The members of its proof, sorted.
const PROOF_MEMBERS: [&str; 6] = [
    "created",
    "cryptosuite",
    "proofPurpose",
    "proofValue",
    "type",
    "verificationMethod",
];

/// The longest session id and card digest read.
const MAX_TEXT: usize = 256;

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

/// The Ed25519 key of a did:key agent, and its verification method.
fn did_key_method(did: &str) -> Option<(Vec<u8>, String)> {
    let key = did.strip_prefix("did:key:")?;
    let raw = session_key_bytes(key)?;
    Some((raw, format!("{did}#{key}")))
}

fn short_text(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty() && t.len() <= MAX_TEXT && t.chars().all(|c| !c.is_control()))
}

fn body(asked: &AskedPass, created: &str) -> Value {
    let mut out = json!({
        "type": REQUEST_TYPE,
        "agent": asked.agent,
        "sessionId": asked.session_id,
        "sessionKey": asked.session_key,
        "card": asked.card,
        "created": created,
    });
    if let Some(key) = asked.session_mldsa_key {
        out["sessionMldsaKey"] = json!(key);
    }
    out
}

/// What an agent asks a job pass for.
#[derive(Debug, Clone, Copy)]
pub struct AskedPass<'a> {
    pub agent: &'a str,
    pub session_id: &'a str,
    /// The session key: an Ed25519 Multikey.
    pub session_key: &'a str,
    /// The session's ML-DSA key: a "u" Multikey.
    pub session_mldsa_key: Option<&'a str>,
    /// The digest of the card.
    pub card: &'a str,
}

/// The unsigned request, the agent's key and its method, once every part
/// reads.
fn unsigned(asked: &AskedPass, created: &str) -> Result<(Value, Vec<u8>, String)> {
    let Some((key, method)) = did_key_method(asked.agent) else {
        return Err(bad(
            "a job pass request comes from a did:key agent with an Ed25519 key",
        ));
    };
    if short_text(Some(&json!(asked.session_id))).is_none()
        || short_text(Some(&json!(asked.card))).is_none()
    {
        return Err(bad(
            "\"sessionId\" and \"card\" must be text of at most 256 characters",
        ));
    }
    if session_key_bytes(asked.session_key).is_none() {
        return Err(bad("\"sessionKey\" must be an Ed25519 Multikey"));
    }
    if asked
        .session_mldsa_key
        .is_some_and(|k| session_mldsa_key_bytes(k).is_none())
    {
        return Err(bad("\"sessionMldsaKey\" must be an ML-DSA Multikey"));
    }
    crate::time::parse_protocol_time_ns(created)
        .map_err(|_| bad("\"created\" must be a protocol time"))?;
    Ok((body(asked, created), key, method))
}

/// A job pass request has two signatures, and this has no place for the
/// ML-DSA keys: call [`request_build_with`].
pub fn request_build(
    _agent: &str,
    _agent_seed: &[u8],
    _session_id: &str,
    _session_key: &str,
    _card: &str,
    _created: &str,
) -> Result<Value> {
    Err(crate::hybrid::needs_both_keys("request_build"))
}

/// A job pass request signed by the agent's did:key, whose Ed25519 seed is
/// `agent_seed`, and by its ML-DSA key. With None for that key it has the
/// Ed25519 signature alone.
pub fn request_build_with(
    asked: &AskedPass,
    agent_seed: &[u8],
    mldsa: Option<&MlDsaKeyPair>,
    created: &str,
) -> Result<Value> {
    let (document, key, method) = unsigned(asked, created)?;
    let kp = Ed25519KeyPair::from_seed_slice(agent_seed)?;
    if kp.public_key().as_slice() != key.as_slice() {
        return Err(bad("the agent's seed is not the key of its DID"));
    }
    let Some(mldsa) = mldsa else {
        let opts = crate::data_integrity::BuildProofOptions::new(method, created);
        let mut signed = document.clone();
        signed["proof"] = crate::data_integrity::build_proof(&document, agent_seed, &opts)?;
        return Ok(signed);
    };
    if asked.session_mldsa_key.is_none() {
        return Err(bad(
            "a request with two signatures names the session's ML-DSA key: give sessionMldsaKey",
        ));
    }
    let second = crate::hybrid::PqSigner {
        key: mldsa,
        verification_method: &format!("{}#key-2", asked.agent),
    };
    let proofs = crate::hybrid::build_proof_set(
        &document,
        agent_seed,
        &method,
        Some(second),
        None,
        created,
    )?;
    let mut signed = document;
    signed["proof"] = proofs;
    Ok(signed)
}

/// A job pass request has two signatures, and this gives the bytes of one:
/// call [`request_build_with`], or [`ed25519_request_to_sign`] for a request
/// with the Ed25519 signature alone.
pub fn request_to_sign(
    _agent: &str,
    _session_id: &str,
    _session_key: &str,
    _card: &str,
    _created: &str,
) -> Result<(Value, [u8; 64])> {
    Err(bad(
        "a job pass request has two signatures: call request_build_with, or \
         ed25519_request_to_sign for one with the Ed25519 signature alone",
    ))
}

/// The request without its proof value, and the 64 bytes the agent signs for
/// it with its own Ed25519 key, for a signer that holds the key itself. The
/// request carries that one signature.
pub fn ed25519_request_to_sign(
    agent: &str,
    session_id: &str,
    session_key: &str,
    card: &str,
    created: &str,
) -> Result<(Value, [u8; 64])> {
    let asked = AskedPass {
        agent,
        session_id,
        session_key,
        session_mldsa_key: None,
        card,
    };
    ed25519_part_to_sign(&asked, created)
}

/// The request for `asked` with its Ed25519 proof but no value, and the 64
/// bytes the agent's own Ed25519 key signs for it. A request that names the
/// session's ML-DSA key gets its second proof from [`add_mldsa_proof`].
pub(crate) fn ed25519_part_to_sign(asked: &AskedPass, created: &str) -> Result<(Value, [u8; 64])> {
    let (document, _, method) = unsigned(asked, created)?;
    let mut proof = Map::new();
    proof.insert("type".into(), json!(PROOF_TYPE));
    proof.insert("cryptosuite".into(), json!(CRYPTOSUITE_ID));
    proof.insert("created".into(), json!(created));
    proof.insert("verificationMethod".into(), json!(method));
    proof.insert("proofPurpose".into(), json!("assertionMethod"));
    let input = hash_data(&document, &proof)?;
    let mut unsigned = document;
    unsigned["proof"] = Value::Object(proof);
    Ok((unsigned, input))
}

/// `signed`, a request with its Ed25519 proof, with the agent's ML-DSA proof
/// beside it: the proof set of a request with two signatures. The second
/// proof covers the same request, made at the same time, under
/// `<agent>#key-2`.
pub(crate) fn add_mldsa_proof(signed: &Value, mldsa: &MlDsaKeyPair) -> Result<Value> {
    let first = signed.get("proof").cloned().unwrap_or(Value::Null);
    let (Some(agent), Some(created)) = (
        signed.get("agent").and_then(Value::as_str),
        first.get("created").and_then(Value::as_str),
    ) else {
        return Err(bad("the request has no agent or no Ed25519 proof"));
    };
    let mut base = signed.clone();
    if let Some(members) = base.as_object_mut() {
        members.remove("proof");
    }
    let second = crate::hybrid::mldsa_member(&base, mldsa, &format!("{agent}#key-2"), created)?;
    base["proof"] = json!([first, second]);
    Ok(base)
}

/// What a request that holds asks for.
#[derive(Debug, PartialEq)]
pub struct PassRequest {
    pub agent: String,
    pub session_id: String,
    pub session_key: String,
    pub session_mldsa_key: Option<String>,
    pub card: String,
}

fn sorted_names(members: &Map<String, Value>) -> Vec<&str> {
    let mut names: Vec<&str> = members.keys().map(String::as_str).collect();
    names.sort_unstable();
    names
}

/// The reason word of a request with one signature.
fn one_signature() -> String {
    format!(
        "{}: the job pass request has one signature and needs two. Update the agent, or set \
         require_post_quantum=False on the vitals service",
        crate::record_proof::POST_QUANTUM_REQUIRED
    )
}

/// The refusal of a request whose agent's ML-DSA key is not known.
fn no_mldsa_key(agent: &str) -> String {
    format!(
        "{}: the vitals service has no ML-DSA key for {}. Enrol the agent with it (the agent \
         prints it with vouch whoami --mldsa-key), or set require_post_quantum=False on the \
         vitals service",
        crate::record_proof::MLDSA_KEY_MISSING,
        crate::record_proof::shown(agent)
    )
}

/// [`request_read_with`] for a caller that has no ML-DSA key: both
/// signatures are asked for, so it never holds.
pub fn request_read(
    request: &Value,
    agent_key: Option<&[u8]>,
    now_s: i64,
) -> core::result::Result<PassRequest, String> {
    crate::nesting::deep_guard!(Err(crate::nesting::TOO_DEEP.into()); request);
    request_read_with(request, agent_key, None, SecondProof::Required, now_s)
}

/// The request, when it is the agent's own and fresh at `now_s` (Unix
/// seconds): made at most [`JOB_PASS_SECONDS`] before and at most
/// [`JOB_SKEW_SECONDS`] after. `agent_key` is the agent's Ed25519 key when it
/// is not a did:key, and `agent_mldsa_key` its ML-DSA key (raw), which the
/// vitals service knows from its own records. Else the reason it is refused.
pub fn request_read_with(
    request: &Value,
    agent_key: Option<&[u8]>,
    agent_mldsa_key: Option<&[u8]>,
    second: SecondProof,
    now_s: i64,
) -> core::result::Result<PassRequest, String> {
    crate::nesting::deep_guard!(Err(crate::nesting::TOO_DEEP.into()); request);
    let Some(m) = request.as_object() else {
        return Err("the job pass request is not an object".into());
    };
    let mut names = sorted_names(m);
    names.retain(|n| *n != "sessionMldsaKey");
    if names != MEMBERS {
        return Err(format!(
            "a job pass request holds exactly: {} (and sessionMldsaKey)",
            MEMBERS.join(", ")
        ));
    }
    if m.get("type").and_then(Value::as_str) != Some(REQUEST_TYPE) {
        return Err(format!("the request's type is not {REQUEST_TYPE}"));
    }
    let text = |name: &str| short_text(m.get(name));
    let (Some(agent), Some(session_id), Some(session_key), Some(card), Some(created)) = (
        text("agent"),
        text("sessionId"),
        text("sessionKey"),
        text("card"),
        text("created"),
    ) else {
        return Err("the request's members must be short text".into());
    };
    if !agent.starts_with("did:") || agent.contains(' ') {
        return Err("the request's agent is not a DID".into());
    }
    if session_key_bytes(session_key).is_none() {
        return Err("the request's session key is not an Ed25519 Multikey".into());
    }
    let session_mldsa_key = match m.get("sessionMldsaKey") {
        None => None,
        Some(key) => Some(
            key.as_str()
                .filter(|k| session_mldsa_key_bytes(k).is_some())
                .ok_or("the request's sessionMldsaKey is not an ML-DSA Multikey")?,
        ),
    };
    let made = crate::time::parse_protocol_time_ns(created)
        .map_err(|_| "the request's time is not a protocol time".to_string())?;
    let made = (made / 1_000_000_000) as i64;
    if made > now_s + JOB_SKEW_SECONDS {
        return Err("the job pass request was made in the future".into());
    }
    if now_s - made > JOB_PASS_SECONDS {
        return Err("the job pass request is too old".into());
    }
    let proofs = crate::record_proof::proofs_in(&m["proof"]);
    if proofs.is_empty() {
        return Err("the job pass request is not signed".into());
    }
    let pair = m["proof"].is_array();
    let set = crate::hybrid::set_members(proofs);
    if pair && set.is_none_or(|s| s.mldsa.is_none() || s.slhdsa128.is_some()) {
        return Err("the request's proofs are not one Ed25519 and one ML-DSA proof".into());
    }
    if second == SecondProof::Required && !pair {
        return Err(one_signature());
    }
    let Some(proof) = set.map_or(proofs.first(), |s| Some(s.eddsa)) else {
        return Err("the job pass request is not signed".into());
    };
    let whole = proofs.iter().all(|p| {
        p.as_object()
            .is_some_and(|p| sorted_names(p) == PROOF_MEMBERS)
    });
    if !whole {
        return Err(format!(
            "each of its proofs holds exactly: {}",
            PROOF_MEMBERS.join(", ")
        ));
    }
    if proofs
        .iter()
        .any(|p| p.get("created").and_then(Value::as_str) != Some(created))
    {
        return Err("the request's proofs are not of its time".into());
    }
    let ptext = |name: &str| proof.get(name).and_then(Value::as_str);
    if ptext("type") != Some(PROOF_TYPE)
        || ptext("cryptosuite") != Some(CRYPTOSUITE_ID)
        || ptext("proofPurpose") != Some("assertionMethod")
    {
        return Err(
            "the request's proof is not an eddsa-jcs-2022 assertion proof of its time".into(),
        );
    }
    let (key, method) = match (did_key_method(agent), agent_key) {
        (Some((key, method)), None) => (key, Some(method)),
        (Some((key, method)), Some(given)) if given == key.as_slice() => (key, Some(method)),
        (Some(_), Some(_)) => return Err("the agent's key is not the key of its did:key".into()),
        (None, Some(given)) if given.len() == 32 => (given.to_vec(), None),
        (None, _) => return Err("the vitals service has no key for this agent".into()),
    };
    let named = ptext("verificationMethod").unwrap_or_default();
    let names_agent = match &method {
        Some(method) => named == method,
        None => named.split_once('#').is_some_and(|(did, _)| did == agent),
    };
    if !names_agent {
        return Err("the request is signed by another key than the agent's".into());
    }
    let mut signed = request.clone();
    let holds = if second == SecondProof::Skipped {
        signed["proof"] = proof.clone();
        crate::proof_json::verify_eddsa(&signed, &key)
    } else {
        let Some(mldsa) = agent_mldsa_key else {
            return Err(no_mldsa_key(agent));
        };
        if session_mldsa_key.is_none() {
            return Err(
                "the request has two signatures and names no sessionMldsaKey for its session"
                    .into(),
            );
        }
        crate::hybrid::verify_dual_signed_by(&signed, agent, &key, mldsa)
    };
    match holds {
        Ok(true) => Ok(PassRequest {
            agent: agent.into(),
            session_id: session_id.into(),
            session_key: session_key.into(),
            session_mldsa_key: session_mldsa_key.map(String::from),
            card: card.into(),
        }),
        _ => Err("the request's signature does not hold".into()),
    }
}

fn seed_of(value: Option<&Value>, name: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    value
        .and_then(Value::as_str)
        .filter(|s| s.len() == 64 && s.is_ascii())
        .and_then(|s| {
            (0..32)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>()
        })
        .map(zeroize::Zeroizing::new)
        .ok_or_else(|| bad(format!("\"{name}\" must be 64 hex digits")))
}

fn need_text<'a>(m: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    m.get(name)
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| bad(format!("\"{name}\" must be text")))
}

fn now_seconds(m: &Map<String, Value>) -> Result<i64> {
    let ns = crate::time::parse_protocol_time_ns(need_text(m, "now")?)
        .map_err(|_| bad("\"now\" must be a protocol time"))?;
    Ok((ns / 1_000_000_000) as i64)
}

/// `job.passRequestBuild`: `{agent, agentSeed, sessionId, sessionKey,
/// sessionMldsaKey?, card, created, mldsaSecretKey?, mldsaPublicKey?,
/// postQuantum?}` to `{request}`. The ML-DSA key pair is the agent's own, in
/// standard base64; `postQuantum` false signs with the Ed25519 seed alone.
pub(crate) fn request_build_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = crate::rule_request::object(
        request,
        &[
            "fn",
            "agent",
            "agentSeed",
            "sessionId",
            "sessionKey",
            "sessionMldsaKey",
            "card",
            "created",
            "mldsaSecretKey",
            "mldsaPublicKey",
            "postQuantum",
        ],
    )?;
    let seed = seed_of(m.get("agentSeed"), "agentSeed")?;
    let mldsa = crate::hybrid::record_signer(request, true)?;
    let asked = AskedPass {
        agent: need_text(m, "agent")?,
        session_id: need_text(m, "sessionId")?,
        session_key: need_text(m, "sessionKey")?,
        session_mldsa_key: session_mldsa_text(m)?,
        card: need_text(m, "card")?,
    };
    let created = need_text(m, "created")?;
    Ok(json!({"request": request_build_with(&asked, &seed, mldsa.as_ref(), created)?}))
}

/// The `sessionMldsaKey` of a request, when it has one.
fn session_mldsa_text(m: &Map<String, Value>) -> Result<Option<&str>> {
    match m.get("sessionMldsaKey") {
        None | Some(Value::Null) => Ok(None),
        Some(_) => need_text(m, "sessionMldsaKey").map(Some),
    }
}

/// `job.passRequestToSign`: `{agent, sessionId, sessionKey, card, created,
/// postQuantum: false}`
/// to `{request, toSign}`: the request with no proof value yet, and the 64
/// bytes (hex) the agent's own key signs. `job.passRequestAttach` then puts
/// the signature in.
pub(crate) fn request_to_sign_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = crate::rule_request::object(
        request,
        &[
            "fn",
            "agent",
            "sessionId",
            "sessionKey",
            "card",
            "created",
            "postQuantum",
        ],
    )?;
    if m.get("postQuantum") != Some(&Value::Bool(false)) {
        return Err(bad(
            "job.passRequestToSign makes a request with the Ed25519 signature alone: use \
             job.passRequestBuild with the ML-DSA key, or say postQuantum false",
        ));
    }
    let (unsigned, input) = ed25519_request_to_sign(
        need_text(m, "agent")?,
        need_text(m, "sessionId")?,
        need_text(m, "sessionKey")?,
        need_text(m, "card")?,
        need_text(m, "created")?,
    )?;
    let hex: String = input.iter().map(|b| format!("{b:02x}")).collect();
    Ok(json!({"request": unsigned, "toSign": hex}))
}

/// `job.passRequestAttach`: `{request, signature}` (128 hex digits, the
/// agent's Ed25519 signature of `toSign`) to `{request}`. The signature must
/// hold under the agent's did:key.
pub(crate) fn request_attach_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = crate::rule_request::object(request, &["fn", "request", "signature"])?;
    let signature: Vec<u8> = m
        .get("signature")
        .and_then(Value::as_str)
        .filter(|s| s.len() == 128 && s.is_ascii())
        .and_then(|s| {
            (0..64)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>()
        })
        .ok_or_else(|| bad("\"signature\" must be 128 hex digits"))?;
    let mut signed = m.get("request").cloned().unwrap_or(Value::Null);
    let Some(proof) = signed.get_mut("proof").and_then(Value::as_object_mut) else {
        return Err(bad("\"request\" must be what job.passRequestToSign gave"));
    };
    proof.insert(
        "proofValue".into(),
        json!(format!("z{}", bs58::encode(&signature).into_string())),
    );
    let created = signed
        .get("created")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let made = crate::time::parse_protocol_time_ns(created)
        .map_err(|_| bad("the request's time is not a protocol time"))?;
    request_read_with(
        &signed,
        None,
        None,
        SecondProof::Skipped,
        (made / 1_000_000_000) as i64,
    )
    .map_err(bad)?;
    Ok(json!({ "request": signed }))
}

/// `job.passRequestVerify`: `{request, now, agentKey?, agentMldsaKey?,
/// requirePostQuantum?}` (the agent's keys as Multikeys: the Ed25519 one for
/// an agent that is not a did:key, and the ML-DSA one the service has on
/// record) to `{ok: true, agent, sessionId, sessionKey, sessionMldsaKey?,
/// card}` or `{ok: false, problem}`.
pub(crate) fn request_verify_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = crate::rule_request::object(
        request,
        &[
            "fn",
            "request",
            "now",
            "agentKey",
            "agentMldsaKey",
            "requirePostQuantum",
        ],
    )?;
    let agent_mldsa = crate::hybrid::mldsa_public_of(request, "agentMldsaKey")?;
    let second = SecondProof::from_json(m.get("requirePostQuantum"))?;
    let now_s = now_seconds(m)?;
    let agent_key = match m.get("agentKey").filter(|v| !v.is_null()) {
        None => None,
        Some(k) => Some(
            k.as_str()
                .and_then(session_key_bytes)
                .ok_or_else(|| bad("\"agentKey\" must be an Ed25519 Multikey"))?,
        ),
    };
    let asked = m.get("request").unwrap_or(&Value::Null);
    let read = request_read_with(
        asked,
        agent_key.as_deref(),
        agent_mldsa.as_deref(),
        second,
        now_s,
    );
    Ok(match read {
        Ok(r) => {
            let mut answer = json!({
                "ok": true,
                "agent": r.agent,
                "sessionId": r.session_id,
                "sessionKey": r.session_key,
                "card": r.card,
            });
            if let Some(key) = r.session_mldsa_key {
                answer["sessionMldsaKey"] = json!(key);
            }
            answer
        }
        Err(problem) => json!({"ok": false, "problem": problem}),
    })
}

/// `job.passBuild`: `{vitals, subject, sessionId, sessionKey,
/// sessionMldsaKey?, card, now, validSeconds, scope, decayLambda, initialTrust, maxTtl}` to `{livePass}`,
/// the job pass before the vitals service signs it. It has one issuer, the
/// vitals service, and lasts at most [`JOB_PASS_SECONDS`]: a longer
/// `validSeconds` is cut to that.
#[cfg(feature = "std")]
pub(crate) fn pass_build_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = crate::rule_request::object(
        request,
        &[
            "fn",
            "vitals",
            "subject",
            "sessionId",
            "sessionKey",
            "sessionMldsaKey",
            "card",
            "now",
            "validSeconds",
            "scope",
            "decayLambda",
            "initialTrust",
            "maxTtl",
        ],
    )?;
    let vitals = need_text(m, "vitals")?;
    if !crate::job::vitals_did_ok(vitals) {
        return Err(bad("\"vitals\" must be the vitals service's DID"));
    }
    let number = |name: &str| {
        m.get(name)
            .and_then(Value::as_f64)
            .filter(|n| n.is_finite())
            .ok_or_else(|| bad(format!("\"{name}\" must be a number")))
    };
    let valid = m
        .get("validSeconds")
        .and_then(Value::as_u64)
        .filter(|s| *s > 0)
        .ok_or_else(|| bad("\"validSeconds\" must be a whole number above 0"))?
        .min(JOB_PASS_SECONDS as u64);
    let scope: Vec<String> = match m.get("scope") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|s| {
                s.as_str()
                    .map(String::from)
                    .ok_or_else(|| bad("\"scope\" lists text"))
            })
            .collect::<Result<_>>()?,
        _ => return Err(bad("\"scope\" lists text")),
    };
    let max_ttl = m
        .get("maxTtl")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("\"maxTtl\" must be a whole number"))?;
    let issuers = vec![vitals.to_string()];
    let now_ns = i128::from(now_seconds(m)?) * 1_000_000_000;
    let session_key = need_text(m, "sessionKey")?;
    if session_key_bytes(session_key).is_none() {
        return Err(bad("\"sessionKey\" must be an Ed25519 Multikey"));
    }
    let parts = LivePassParts {
        subject_did: need_text(m, "subject")?,
        vitals_dids: &issuers,
        decay_lambda: number("decayLambda")?,
        initial_trust: number("initialTrust")?,
        max_ttl_seconds: max_ttl,
        scope: &scope,
        valid_seconds: valid,
        authority_epoch: None,
        issued_at_ns: now_ns,
        live_pass_id: None,
        authority: None,
        session_id: Some(need_text(m, "sessionId")?),
        job: Some(JobPassParts {
            session_key,
            session_mldsa_key: session_mldsa_text(m)?,
            card_digest: need_text(m, "card")?,
        }),
    };
    Ok(json!({"livePass": build_live_pass(&parts)?}))
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::multikey;
    use crate::pq::MlDsaLevel;

    const SEED: [u8; 32] = [7; 32];
    const SESSION: [u8; 32] = [11; 32];
    const NOW: i64 = 1_830_160_800;

    fn agent() -> String {
        let kp = Ed25519KeyPair::from_seed_slice(&SEED).unwrap();
        let key = multikey::encode_ed25519_public(&kp.public_key()).unwrap();
        format!("did:key:{key}")
    }

    fn session_key() -> String {
        crate::session_proof::session_key_of(&SESSION).unwrap()
    }

    fn at(seconds: i64) -> String {
        crate::time::epoch_seconds_to_iso(seconds)
    }

    fn mldsa(level: MlDsaLevel) -> MlDsaKeyPair {
        MlDsaKeyPair::generate(level).unwrap()
    }

    fn asked<'a>(agent: &'a str, key: &'a str, second: Option<&'a str>) -> AskedPass<'a> {
        AskedPass {
            agent,
            session_id: "urn:uuid:s",
            session_key: key,
            session_mldsa_key: second,
            card: "uCard",
        }
    }

    /// A request with the Ed25519 signature alone.
    fn request(created: i64) -> Value {
        let (agent, key) = (agent(), session_key());
        request_build_with(&asked(&agent, &key, None), &SEED, None, &at(created)).unwrap()
    }

    /// [`request_read_with`] on the Ed25519 signature alone.
    fn request_read(
        request: &Value,
        key: Option<&[u8]>,
        now_s: i64,
    ) -> core::result::Result<PassRequest, String> {
        request_read_with(request, key, None, SecondProof::Skipped, now_s)
    }

    /// A request with both signatures, the agent's ML-DSA key and the
    /// session's as text.
    fn pair() -> (Value, MlDsaKeyPair, String) {
        let (agent, key) = (agent(), session_key());
        let own = mldsa(MlDsaLevel::L44);
        let session = mldsa(MlDsaLevel::L44);
        let named = multikey::encode_mldsa_public(&session.public_key()).unwrap();
        let signed = request_build_with(
            &asked(&agent, &key, Some(&named)),
            &SEED,
            Some(&own),
            &at(NOW),
        )
        .unwrap();
        (signed, own, named)
    }

    #[test]
    fn both_signatures_are_asked_for() {
        let (signed, own, named) = pair();
        let public = own.public_key();
        let both = SecondProof::Required;
        let read = request_read_with(&signed, None, Some(&public), both, NOW).unwrap();
        assert_eq!(read.session_mldsa_key.as_deref(), Some(named.as_str()));
        // Its key is not known, or is another agent's.
        let why = request_read_with(&signed, None, None, both, NOW).unwrap_err();
        assert!(why.starts_with("mldsa_key_missing: "), "{why}");
        let other = mldsa(MlDsaLevel::L44).public_key();
        assert!(request_read_with(&signed, None, Some(&other), both, NOW).is_err());
        // One signature: a request of 5.0.0, or a pair with one taken off.
        let why = request_read_with(&request(NOW), None, Some(&public), both, NOW).unwrap_err();
        assert!(why.starts_with("post_quantum_required: "), "{why}");
        let mut stripped = signed.clone();
        stripped["proof"] = signed["proof"][0].clone();
        assert!(request_read_with(&stripped, None, Some(&public), both, NOW).is_err());
        // Another ML-DSA session key put in after signing, or none.
        let mut swapped = signed.clone();
        swapped["sessionMldsaKey"] = json!(multikey::encode_mldsa_public(&other).unwrap());
        assert!(request_read_with(&swapped, None, Some(&public), both, NOW).is_err());
        swapped.as_object_mut().unwrap().remove("sessionMldsaKey");
        assert!(request_read_with(&swapped, None, Some(&public), both, NOW).is_err());
        // Read on the first signature alone when that is asked.
        assert!(request_read(&signed, None, NOW).is_ok());
    }

    #[test]
    fn the_functions_of_5_0_0_never_make_one_signature() {
        assert!(request_build(&agent(), &SEED, "s", &session_key(), "uCard", &at(NOW)).is_err());
        assert!(request_to_sign(&agent(), "s", &session_key(), "uCard", &at(NOW)).is_err());
        let asked = json!({"fn": "x", "agent": agent(), "sessionId": "s",
            "sessionKey": session_key(), "card": "uCard", "created": at(NOW)});
        assert!(request_to_sign_json(&asked).is_err());
    }

    #[test]
    fn the_agents_own_request_reads_back() {
        let read = request_read(&request(NOW), None, NOW).unwrap();
        assert_eq!(read.agent, agent());
        assert_eq!(read.session_key, session_key());
        assert_eq!(read.card, "uCard");
        // 30 seconds old and 5 ahead still hold.
        assert!(request_read(&request(NOW - 30), None, NOW).is_ok());
        assert!(request_read(&request(NOW + 5), None, NOW).is_ok());
    }

    #[test]
    fn an_old_changed_or_foreign_request_is_refused() {
        assert!(request_read(&request(NOW - 31), None, NOW).is_err());
        assert!(request_read(&request(NOW + 6), None, NOW).is_err());
        // Another session key put in after signing.
        let mut swapped = request(NOW);
        swapped["sessionKey"] = json!(crate::session_proof::session_key_of(&[12; 32]).unwrap());
        assert!(request_read(&swapped, None, NOW).is_err());
        // Another card.
        let mut other = request(NOW);
        other["card"] = json!("uOther");
        assert!(request_read(&other, None, NOW).is_err());
        // Signed by a stranger for this agent's DID.
        let (agent, key) = (agent(), session_key());
        let stranger = request_build_with(&asked(&agent, &key, None), &[9; 32], None, &at(NOW));
        assert!(stranger.is_err());
        let mut forged = request(NOW);
        let theirs = Ed25519KeyPair::from_seed_slice(&[9; 32]).unwrap();
        let mut options = forged["proof"].as_object().unwrap().clone();
        options.remove("proofValue");
        let mut unsigned = forged.clone();
        unsigned.as_object_mut().unwrap().remove("proof");
        let input = hash_data(&unsigned, &options).unwrap();
        forged["proof"]["proofValue"] = json!(format!(
            "z{}",
            bs58::encode(theirs.sign(&input)).into_string()
        ));
        assert!(request_read(&forged, None, NOW).is_err());
        // A member more.
        let mut more = request(NOW);
        more["validSeconds"] = json!(3600);
        assert!(request_read(&more, None, NOW).is_err());
    }

    #[test]
    fn a_request_signed_by_a_signer_holds_like_one_built_from_the_seed() {
        let (unsigned, input) =
            ed25519_request_to_sign(&agent(), "urn:uuid:s", &session_key(), "uCard", &at(NOW))
                .unwrap();
        let kp = Ed25519KeyPair::from_seed_slice(&SEED).unwrap();
        let hex: String = kp.sign(&input).iter().map(|b| format!("{b:02x}")).collect();
        let signed = request_attach_json(&json!({"request": unsigned, "signature": hex})).unwrap();
        assert_eq!(signed["request"], request(NOW));
        let other = Ed25519KeyPair::from_seed_slice(&[9; 32]).unwrap();
        let wrong: String = other
            .sign(&input)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(request_attach_json(&json!({"request": unsigned, "signature": wrong})).is_err());
    }

    #[test]
    fn a_job_pass_names_the_session_key_and_lasts_thirty_seconds_at_most() {
        let vitals = agent();
        let built = pass_build_json(&json!({
            "vitals": vitals, "subject": "did:key:z6MkSubject", "sessionId": "urn:uuid:s",
            "sessionKey": session_key(), "card": "uCard", "now": at(NOW), "validSeconds": 3600,
            "scope": ["agent_actions"], "decayLambda": 0.0, "initialTrust": 1.0, "maxTtl": 3600
        }))
        .unwrap();
        let pass = &built["livePass"];
        assert_eq!(pass["issuer"], json!([vitals]));
        assert_eq!(
            pass["credentialSubject"]["sessionKey"],
            json!(session_key())
        );
        assert_eq!(pass["credentialSubject"]["job"], json!("uCard"));
        assert_eq!(pass["validUntil"], json!(at(NOW + 30)));
    }
}
