//! The agent's side of a job pass, for the hosts in every language: the key of
//! its heartbeat session, the request for a pass, and what it keeps of the
//! answer.
//!
//! A host holds one session key as the core gives it, `{"sessionId",
//! "sessionSeed", "sessionKey", "restart"}`, in memory only. A session whose
//! heartbeats carry two signatures has an ML-DSA session key too:
//! `"sessionMldsaKey"` (its Multikey) and `"sessionMldsaSecretKey"` and
//! `"sessionMldsaPublicKey"` (base64, as `job.sessionProofBuild` takes them).
//!
//! 1. Before a heartbeat is built, `job.sessionKeyFor` gives the session its
//!    key and the `jobKey` event for the heartbeat rules.
//! 2. Before a call under the card, `job.passAsk` gives the pass held, or a
//!    request to sign. `job.passSend` puts the signature in, with the agent's
//!    ML-DSA key for the second one, and the host posts the body to
//!    `/job-pass`. `job.passTake` reads the answer.
//! 3. `job.sessionProofBuild` signs the call with `sessionSeed`, and with the
//!    session's ML-DSA key when it has one.

use serde_json::{json, Value};

use base64::Engine as _;

use crate::error::{CoreError, Result};
use crate::job::JobRule;
use crate::rule_request::object;

/// The rules of this module.
pub(crate) const RULES: &[(&str, JobRule)] = &[
    ("job.sessionKeyFor", session_key_for),
    ("job.passAsk", pass_ask),
    ("job.passSend", pass_send),
    ("job.passTake", pass_take),
];

/// A job pass with this many seconds left or fewer is asked for again.
const RENEW_SECONDS: i64 = 10;

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

fn text<'a>(value: Option<&'a Value>, name: &str) -> Result<&'a str> {
    value
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| bad(format!("\"{name}\" must be text")))
}

/// The vitals service and the digest of the card, when one counts it.
fn context(card: Option<&Value>) -> Option<(String, String)> {
    let context = crate::job::pass_context(card?)?;
    Some((
        context["vitals"].as_str()?.into(),
        context["cardDigest"].as_str()?.into(),
    ))
}

/// `{"agent": the session's state, "card", "last"?: the last key}` to `{"key",
/// "event"}`, both null when the session needs no new key: the card is not
/// counted at a vitals service, or the session has its key or began without
/// one. `last` is the key of this session or of the one before it: a session
/// that follows it shows its restart secret.
fn session_key_for(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = object(request, &["fn", "agent", "card", "last"])?;
    let (state, _) = crate::heartbeat_vitals::state_in(m.get("agent"), "agent")?;
    let session = crate::heartbeat_agent::AgentSession::from_json(&state)?;
    let last = m.get("last").unwrap_or(&Value::Null);
    let id = session.session_id.as_str();
    if context(m.get("card")).is_none()
        || session.interval_index != 0
        || last["sessionId"].as_str() == Some(id)
    {
        return Ok(json!({"key": null, "event": null}));
    }
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::getrandom(seed.as_mut_slice()).map_err(|e| bad(e.to_string()))?;
    let session_key = crate::session_proof::session_key_of(seed.as_slice())?;
    let restart = crate::canary::new_secret()?;
    let mut event = json!({
        "type": "jobKey",
        "sessionKey": session_key,
        "restartCommitment": crate::canary::commitment(&restart)?,
    });
    if let Some(before) = session.predecessor["session"].as_str() {
        if last["sessionId"].as_str() == Some(before) {
            event["predecessorReveal"] = json!(text(last.get("restart"), "restart")?);
        }
    }
    let seed: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    let mut key = json!({
        "sessionId": id, "sessionSeed": seed, "sessionKey": session_key, "restart": *restart,
    });
    // A session whose heartbeats carry two signatures names two session keys.
    if session.mldsa_public_key.is_some() {
        use base64::engine::general_purpose::STANDARD;
        let pair = crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44)?;
        let named = crate::multikey::encode_mldsa_public(&pair.public_key())?;
        event["sessionMldsaKey"] = json!(named);
        key["sessionMldsaKey"] = json!(named);
        key["sessionMldsaSecretKey"] = json!(STANDARD.encode(pair.secret_key().as_slice()));
        key["sessionMldsaPublicKey"] = json!(STANDARD.encode(pair.public_key()));
    }
    Ok(json!({"key": key, "event": event}))
}

/// The pass, when it is for this agent, its session key and this card, from the
/// vitals service the card names.
fn pass_for<'a>(
    pass: &'a Value,
    agent: &str,
    session_key: &str,
    card: &(String, String),
) -> Option<&'a Value> {
    let subject = &pass["credentialSubject"];
    (subject["id"] == agent
        && subject["sessionKey"] == session_key
        && subject["job"] == card.1.as_str()
        && pass["issuer"] == json!([card.0]))
    .then_some(pass)
}

/// `{"agent": its DID, "sessionId": its session now, "key", "card", "held"?:
/// the pass it holds, "vitals": the service its heartbeats go to, "now"}` to
/// `{"jobPass"}`, the pass held while it has more than [`RENEW_SECONDS`] left,
/// or to `{"request", "signingInput"}`, the request for a new one and the bytes
/// (base64) the agent's Ed25519 key signs for it. `{"jobPass": null}` when the
/// agent can have none: no session key, or another vitals service.
fn pass_ask(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let names = [
        "fn",
        "agent",
        "sessionId",
        "key",
        "card",
        "held",
        "vitals",
        "now",
    ];
    let m = object(request, &names)?;
    let agent = text(m.get("agent"), "agent")?;
    let now = text(m.get("now"), "now")?;
    let now_ns = crate::time::parse_protocol_time_ns(now)
        .map_err(|_| bad("\"now\" must be a protocol time"))?;
    let none = Ok(json!({"jobPass": null}));
    let key = m.get("key").unwrap_or(&Value::Null);
    let Some(session_key) = key["sessionKey"].as_str() else {
        return none;
    };
    // The key the session's first heartbeat named, for this very session.
    if key["sessionId"].as_str() != m.get("sessionId").and_then(Value::as_str) {
        return none;
    }
    let Some(card) = context(m.get("card")) else {
        return none;
    };
    if m.get("vitals").and_then(Value::as_str) != Some(card.0.as_str()) {
        return none;
    }
    let held = m.get("held").unwrap_or(&Value::Null);
    let left = held["validUntil"]
        .as_str()
        .and_then(|until| crate::time::parse_protocol_time_ns(until).ok())
        .map_or(0, |until| until - now_ns);
    if left > i128::from(RENEW_SECONDS) * 1_000_000_000 {
        if let Some(pass) = pass_for(held, agent, session_key, &card) {
            return Ok(json!({ "jobPass": pass }));
        }
    }
    let asked = crate::job_pass_issue::AskedPass {
        agent,
        session_id: text(key.get("sessionId"), "sessionId")?,
        session_key,
        session_mldsa_key: key["sessionMldsaKey"].as_str(),
        card: &card.1,
    };
    let (unsigned, input) = crate::job_pass_issue::ed25519_part_to_sign(&asked, now)?;
    let input = base64::engine::general_purpose::STANDARD.encode(input);
    Ok(json!({"request": unsigned, "signingInput": input}))
}

/// `{"request": what `job.passAsk` gave, "signature": the agent's signature of
/// its `signingInput`, in base64, "card", "mldsaSecretKey"?, "mldsaPublicKey"?}`
/// to `{"body"}`, what is posted to `/job-pass`. A request that names the
/// session's ML-DSA key has two signatures: the agent's ML-DSA key (base64)
/// makes the second.
fn pass_send(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = object(
        request,
        &[
            "fn",
            "request",
            "signature",
            "card",
            "mldsaSecretKey",
            "mldsaPublicKey",
        ],
    )?;
    let both = m
        .get("request")
        .is_some_and(|r| r["sessionMldsaKey"].is_string());
    let mldsa = crate::hybrid::record_signer(request, both)?;
    let signature = base64::engine::general_purpose::STANDARD
        .decode(text(m.get("signature"), "signature")?)
        .map_err(|_| bad("\"signature\" must be base64"))?;
    let signature: String = signature.iter().map(|b| format!("{b:02x}")).collect();
    let signed = crate::job_pass_issue::request_attach_json(&json!({
        "fn": "job.passRequestAttach", "request": m.get("request"), "signature": signature,
    }))?;
    let signed = match &mldsa {
        Some(pair) => crate::job_pass_issue::add_mldsa_proof(&signed["request"], pair)?,
        None => signed["request"].clone(),
    };
    Ok(json!({"body": {"request": signed, "jobCard": m.get("card")}}))
}

/// `{"answer": what `/job-pass` answered, "agent", "key", "card"}` to
/// `{"jobPass"}`: the pass, or null when it is not for this agent, its session
/// key and this card.
fn pass_take(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = object(request, &["fn", "answer", "agent", "key", "card"])?;
    let agent = text(m.get("agent"), "agent")?;
    let session_key = m.get("key").unwrap_or(&Value::Null)["sessionKey"].as_str();
    let pass = &m.get("answer").unwrap_or(&Value::Null)["jobPass"];
    let kept = session_key
        .zip(context(m.get("card")))
        .and_then(|(key, card)| pass_for(pass, agent, key, &card));
    Ok(json!({ "jobPass": kept }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VITALS: &str = "did:web:vitals.example";
    const AGENT: &str = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
    const NOW: &str = "2026-12-31T10:00:00Z";

    fn card(title: &str) -> Value {
        json!({"credentialSubject": {"intent": {"action": "read", "target": "shop",
            "resource": "job:FQFLEF129tmc3TJ3eN5BdW",
            "policy": {"job": {"format": 1, "title": title, "lines": [{"id": "f1", "action": "read"}],
                "countedAt": {"vitals": VITALS}}}}}})
    }

    /// A pass for `agent`, its session key and `card`, until `until`.
    fn pass(agent: &str, key: &Value, card: &Value, until: &str) -> Value {
        json!({"issuer": [VITALS], "validUntil": until, "credentialSubject": {
            "id": agent, "sessionKey": key["sessionKey"], "job": context(Some(card)).unwrap().1,
        }})
    }

    fn key() -> Value {
        json!({"sessionId": "s1", "sessionKey": "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"})
    }

    fn ask(more: Value) -> Value {
        let mut request = json!({"fn": "job.passAsk", "agent": AGENT,
            "sessionId": "s1", "key": key(), "card": card("one"), "vitals": VITALS, "now": NOW});
        for (name, value) in more.as_object().unwrap() {
            request[name] = value.clone();
        }
        pass_ask(&request).unwrap()
    }

    #[test]
    fn a_pass_is_kept_until_ten_seconds_before_its_end() {
        let agent = AGENT;
        let long = pass(agent, &key(), &card("one"), "2026-12-31T10:00:11Z");
        assert_eq!(ask(json!({ "held": long }))["jobPass"], long);
        let short = pass(agent, &key(), &card("one"), "2026-12-31T10:00:10Z");
        assert!(ask(json!({ "held": short }))["signingInput"].is_string());
        // Another card's pass is not this card's.
        let other = pass(agent, &key(), &card("two"), "2026-12-31T10:01:00Z");
        assert!(ask(json!({ "held": other }))["signingInput"].is_string());
    }

    #[test]
    fn no_pass_is_asked_for_without_the_key_of_this_session_or_at_another_service() {
        for more in [
            json!({"key": null}),
            json!({"sessionId": "s2"}),
            json!({"vitals": "did:web:other.example"}),
            json!({"card": {}}),
        ] {
            assert_eq!(ask(more.clone()), json!({"jobPass": null}), "{more}");
        }
    }

    #[test]
    fn a_pass_for_another_agent_key_card_or_service_is_not_kept() {
        let agent = AGENT;
        let good = pass(agent, &key(), &card("one"), "2026-12-31T10:01:00Z");
        let take = |pass: &Value| {
            let request = json!({"fn": "job.passTake", "answer": {"jobPass": pass}, "agent": agent,
                "key": key(), "card": card("one")});
            pass_take(&request).unwrap()["jobPass"].clone()
        };
        assert_eq!(take(&good), good);
        let mut service = good.clone();
        service["issuer"] = json!(["did:web:other.example"]);
        let mut session = good.clone();
        session["credentialSubject"]["sessionKey"] = json!("z6Mkother");
        for bad in [
            pass("did:web:other.example", &key(), &card("one"), NOW),
            pass(agent, &key(), &card("two"), NOW),
            service,
            session,
            Value::Null,
        ] {
            assert_eq!(take(&bad), Value::Null, "{bad}");
        }
    }

    /// A session with an ML-DSA session key asks with two signatures: the
    /// agent's Ed25519 one, which the host makes, and its ML-DSA one, which
    /// the core makes with the key the host gives. Without that key nothing
    /// is sent.
    #[test]
    fn a_request_that_names_the_sessions_mldsa_key_has_two_signatures() {
        use base64::engine::general_purpose::STANDARD;
        let ed = crate::keys::Ed25519KeyPair::from_seed_slice(&[7u8; 32]).unwrap();
        let agent = crate::keys::ed25519_to_did_key(&ed.public_key()).unwrap();
        let pair = crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let session = crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let mut key = key();
        key["sessionMldsaKey"] =
            json!(crate::multikey::encode_mldsa_public(&session.public_key()).unwrap());
        let asked = ask(json!({"agent": agent, "key": key}));
        assert_eq!(asked["request"]["sessionMldsaKey"], key["sessionMldsaKey"]);
        let input = STANDARD
            .decode(asked["signingInput"].as_str().unwrap())
            .unwrap();
        let signature = STANDARD.encode(ed.sign(&input));
        let send = |more: Value| {
            let mut request = json!({"fn": "job.passSend", "request": asked["request"],
                "signature": signature, "card": card("one")});
            for (name, value) in more.as_object().unwrap() {
                request[name] = value.clone();
            }
            pass_send(&request)
        };
        assert!(send(json!({})).is_err());
        let sent = send(json!({
            "mldsaSecretKey": STANDARD.encode(pair.secret_key().as_slice()),
            "mldsaPublicKey": STANDARD.encode(pair.public_key()),
        }))
        .unwrap();
        let signed = &sent["body"]["request"];
        assert_eq!(signed["proof"].as_array().map(Vec::len), Some(2));
        let verify = |mldsa: &crate::pq::MlDsaKeyPair| {
            crate::job_pass_issue::request_verify_json(&json!({
                "fn": "job.passRequestVerify", "request": signed, "now": NOW,
                "agentMldsaKey": crate::multikey::encode_mldsa_public(&mldsa.public_key()).unwrap(),
            }))
            .unwrap()
        };
        assert_eq!(verify(&pair)["ok"], true, "{}", verify(&pair));
        // Adversarial: checked against another ML-DSA key, it does not hold.
        assert_eq!(verify(&session)["ok"], false);
    }
}
