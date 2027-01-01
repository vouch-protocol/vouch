//! Signing with an identity: the options, the bytes a key held elsewhere
//! signs, and the grant an operator hands over. The rules themselves are in
//! `issuance.rs`.
//!
//! What to sign is `S`:
//!
//! ```text
//! {"action", "target", "resource", "amount"?, "delegatee"?, "delegateeKeys"?,
//!  "maxSpend"?, "validSeconds"?, "defaultValidSeconds"?,
//!  "reputationScore"?, "credentialStatus"?, "parentCredential"?, "documents"?, "replicaOf"?,
//!  "cardDigest"?}
//! ```
//!
//! With a `delegatee` it is a grant, else an action. `delegatee` is a DID or an
//! agent's line, and `delegateeKeys` holds the keys when it is a DID. A grant with `replicaOf`
//! (the signer's own DID) is a replica grant: the delegatee is a running copy
//! of the signer, and cannot hand the grant on. `cardDigest` is for the
//! credential of an agent card ([`crate::agent_card::intent_to_sign`]). A grant made under
//! another grant comes back as the whole chain, root first, so the agent it is
//! for can sign with it at once.

use serde_json::{json, Map, Value};

use crate::authority_state::parse_json_no_duplicates;
use crate::data_integrity::{self, hash_data};
use crate::decision::known_grant_keys;
use crate::delegatee_keys::{shape_problem, split_delegatee, DELEGATEE_KEYS};
use crate::delegation::KnownGrantKeys;
use crate::error::Result;
use crate::grant_chain::{self, py_repr};
use crate::identity::{
    bad, bytes_member, decode_b64, fields, given, post_quantum_suites, text, Keys, SLHDSA128_SUITE,
};
use crate::issuance::{
    did_key_mismatch, issue_credential_set_with, issue_credential_with, prepare_signing,
    IssueRequest, DEFAULT_VALID_SECONDS, INVALID_VALID_SECONDS,
};
use crate::keys::{self, strict_verifying_key, ED25519_PUBLIC_LEN, ED25519_SIGNATURE_LEN};
use crate::time::{parse_protocol_time_ns, MAX_CLOCK_SKEW_SECONDS};

/// The members of `S`.
const SIGN_MEMBERS: [&str; 15] = [
    "action",
    "target",
    "resource",
    "amount",
    "delegatee",
    DELEGATEE_KEYS,
    "maxSpend",
    "validSeconds",
    "defaultValidSeconds",
    "reputationScore",
    "credentialStatus",
    "parentCredential",
    "documents",
    "replicaOf",
    "cardDigest",
];

/// The largest amount: 2^53 - 1, the largest whole number every language
/// reads exactly.
const MAX_AMOUNT: f64 = crate::attenuation::MAX_SAFE_INTEGER as f64;

/// What a signer that gave back a signature of the wrong size is told.
const NO_SIGNATURE: &str = "the signing backend returned no valid Ed25519 signature";
/// What a signer that signed with another key is told.
const NOT_SIGNED: &str = "the signer gave back a credential it did not sign";

/// What to sign, read from `S`.
struct Sign {
    intent: Value,
    /// It names a delegatee, so it is a grant.
    grant: bool,
    valid_seconds: i64,
    reputation_score: Option<i64>,
    credential_status: Option<Value>,
    /// The grant, or the grant chain, it is signed under.
    parent: Option<Value>,
    /// What the parent grants are checked with.
    known_keys: KnownGrantKeys,
    /// For a replica grant, the DID it says the replica copies.
    replica_of: Option<String>,
    /// The amount, when it is not one a cap could hold. It is refused after
    /// the grant rules have run, so a grant that caps spending says why in
    /// its own words.
    bad_amount: Option<String>,
}

impl Sign {
    /// A replica grant is made by the identity it names as the one copied,
    /// for a delegatee with a DID of its own.
    fn check_replica(&self, did: &str) -> Result<()> {
        let Some(of) = &self.replica_of else {
            return Ok(());
        };
        if of != did {
            return Err(bad("replicaOf must be the DID of the identity that signs"));
        }
        if self.intent.get("delegatee").and_then(Value::as_str) == Some(did) {
            return Err(bad("a replica needs a DID of its own"));
        }
        Ok(())
    }

    /// The policy of a grant that says more than a spending cap. The cap
    /// is the one `S` gave, read by the same rules as any grant's.
    fn add_policy(&mut self, policy: &Map<String, Value>) -> Result<()> {
        if !self.grant {
            return Err(bad("a policy is for a grant: it needs delegatee"));
        }
        let mut whole = policy.clone();
        whole.remove("maxSpend");
        if let Some(Value::Object(cap)) = self.intent.get("policy") {
            whole.extend(cap.clone());
        }
        self.intent["policy"] = Value::Object(whole);
        Ok(())
    }

    /// Refuses an amount no cap could hold, once the grant rules let the
    /// credential through.
    fn check_amount(&self) -> Result<()> {
        match &self.bad_amount {
            Some(why) => Err(bad(why.as_str())),
            None => Ok(()),
        }
    }
}

/// A lifetime: a whole number of seconds above zero.
fn lifetime(value: Option<&Value>) -> Result<Option<i64>> {
    match value {
        None => Ok(None),
        Some(Value::Number(n)) => match n.as_i64() {
            Some(s) if s > 0 => Ok(Some(s)),
            _ => Err(bad(INVALID_VALID_SECONDS)),
        },
        Some(_) => Err(bad(INVALID_VALID_SECONDS)),
    }
}

/// An amount, as the reference checks one: a number of zero or more (not
/// true or false), and at most 2^53 - 1. `what` names it in the refusal.
fn amount(value: &Value, what: &str) -> core::result::Result<Value, String> {
    let number = match value {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite() && *f >= 0.0),
        _ => None,
    };
    let shown = py_repr(Some(value));
    match number {
        None => Err(format!(
            "{what} must be a finite number of zero or more, not {shown}"
        )),
        Some(n) if n > MAX_AMOUNT || value.as_u64().is_some_and(|u| u > MAX_AMOUNT as u64) => Err(
            format!("{what} must be at most 9007199254740991, not {shown}"),
        ),
        Some(_) => Ok(value.clone()),
    }
}

/// A grant or a grant chain: an object or a list.
fn parent_credential(value: &Value) -> Result<Value> {
    match value {
        Value::Object(_) | Value::Array(_) => Ok(value.clone()),
        _ => Err(bad(
            "parent_credential must be a grant (a dict) or a grant chain (a list of grants, root first)",
        )),
    }
}

/// Read `S`, in the reference's order: the lifetimes, the grant's cap, then
/// the parent, then the rest.
fn read_sign(value: &Value) -> Result<Sign> {
    let what = "sign";
    let m = fields(value, what, &SIGN_MEMBERS)?;
    let default = lifetime(given(m, "defaultValidSeconds"))?.unwrap_or(DEFAULT_VALID_SECONDS);
    let grant = given(m, "delegatee").is_some();
    let max_spend = match m.get("maxSpend") {
        None => None,
        Some(_) if !grant => {
            return Err(bad(
                "a grant needs delegatee, the DID of the agent it is for",
            ))
        }
        Some(v) => Some(amount(v, "max_spend").map_err(bad)?),
    };
    let valid_seconds = lifetime(given(m, "validSeconds"))?.unwrap_or(default);
    let parent = given(m, "parentCredential")
        .map(parent_credential)
        .transpose()?;

    let mut intent = Map::new();
    for name in ["action", "target", "resource"] {
        match m.get(name) {
            // An action leaves out what it does not name. A grant keeps a
            // null, as the reference's delegate writes it.
            Some(Value::Null) if !grant => {}
            Some(v) => {
                intent.insert(name.into(), v.clone());
            }
            None => {}
        }
    }
    if let Some(to) = given(m, "delegatee") {
        // An agent's line (its DID, = and its post-quantum keys) names both.
        intent.insert("delegatee".into(), to.clone());
        // Or its DID is here and its keys are beside it, as job.issue writes a
        // card's intent.
        if let Some(keys) = given(m, DELEGATEE_KEYS) {
            intent.insert(DELEGATEE_KEYS.into(), keys.clone());
            if let Some(problem) = shape_problem(&Value::Object(intent.clone())) {
                return Err(bad(problem));
            }
        }
        split_delegatee(&mut intent)?;
    } else if given(m, DELEGATEE_KEYS).is_some() {
        return Err(bad(
            "delegateeKeys needs delegatee, the did:key of the agent the keys are of",
        ));
    }
    // A delegation names what it hands on: a * in it would match nothing.
    if grant && !m.contains_key(grant_chain::REPLICA_OF) {
        if let Some(problem) = intent
            .get("resource")
            .and_then(Value::as_str)
            .and_then(grant_chain::grant_resource_problem)
        {
            return Err(bad(problem));
        }
    }
    // Like the reference, a replicaOf that is there marks a replica grant,
    // even a null one: it never falls back to a grant that can be passed on.
    let replica_of = match m.get(grant_chain::REPLICA_OF) {
        None => None,
        Some(_) if !grant => {
            return Err(bad(
                "a replica grant needs delegatee, the DID of the replica",
            ))
        }
        Some(Value::String(of)) => {
            intent.insert(grant_chain::REPLICA_OF.into(), Value::String(of.clone()));
            Some(of.clone())
        }
        Some(_) => return Err(bad("replicaOf must be the DID of the identity that signs")),
    };
    if let Some(digest) = given(m, "cardDigest") {
        if grant || !digest.is_string() {
            return Err(bad(
                "cardDigest is the digest of an agent card, and not for a grant",
            ));
        }
        intent.insert("cardDigest".into(), digest.clone());
    }
    let mut bad_amount = None;
    match m.get("amount") {
        None => {}
        Some(_) if grant => {
            return Err(bad(
                "amount is what an action spends. A grant caps it with maxSpend",
            ))
        }
        Some(v) => {
            bad_amount = amount(v, "amount").err();
            intent.insert("amount".into(), v.clone());
        }
    }
    if let Some(cap) = max_spend {
        intent.insert("policy".into(), json!({ "maxSpend": cap }));
    }

    let reputation_score = match given(m, "reputationScore") {
        None => None,
        Some(Value::Number(n)) => Some(n.as_i64().unwrap_or_else(|| {
            // A fraction is cut toward zero, as the reference's int() cuts it.
            crate::float::trunc(n.as_f64().unwrap_or_default()) as i64
        })),
        Some(_) => return Err(bad("reputationScore must be a number")),
    };
    let credential_status = match given(m, "credentialStatus") {
        None => None,
        Some(v @ (Value::Object(_) | Value::Array(_))) => Some(v.clone()),
        Some(_) => return Err(bad("credentialStatus must be an object, or a list of them")),
    };
    let mut known = Map::new();
    if let Some(documents) = given(m, "documents") {
        known.insert("documents".into(), documents.clone());
    }
    Ok(Sign {
        intent: Value::Object(intent),
        grant,
        valid_seconds,
        reputation_score,
        credential_status,
        parent,
        known_keys: known_grant_keys(&known)?,
        bad_amount,
        replica_of,
    })
}

fn issue_request(did: &str, now: &str, s: &Sign) -> IssueRequest {
    IssueRequest {
        issuer_did: did.into(),
        intent: s.intent.clone(),
        now: now.into(),
        valid_seconds: Some(s.valid_seconds),
        reputation_score: s.reputation_score,
        parent_credential: s.parent.clone(),
        credential_status: s.credential_status.clone(),
        known_keys: s.known_keys.clone(),
        ..Default::default()
    }
}

/// What to hand on: the credential, or for a grant made under another grant
/// the whole chain, root first.
fn handed_on(s: &Sign, credential: Value) -> Result<Value> {
    Ok(match (&s.parent, s.grant) {
        (Some(parent), true) => Value::Array(grant_chain::grant_chain(parent, &credential)?),
        _ => credential,
    })
}

fn now_member(m: &Map<String, Value>) -> Result<&str> {
    text(m, "the request", "now")?.ok_or_else(|| bad("now must be a protocol time"))
}

/// What a signer that made a credential that is not valid now is told.
const NOT_NOW: &str = "the signer gave back a credential that is not valid now";

/// A new credential must be valid at `now`: it has not ended, and it starts
/// no later than the largest clock skew from now. One made under a grant
/// that starts later is not.
fn valid_now(credential: &Value, now: &str) -> Result<()> {
    let time = |name: &str| {
        credential[name]
            .as_str()
            .and_then(|t| parse_protocol_time_ns(t).ok())
            .ok_or_else(|| bad(NOT_NOW))
    };
    let (starts, ends) = (time("validFrom")?, time("validUntil")?);
    let now = parse_protocol_time_ns(now)?;
    let skew = i128::from(MAX_CLOCK_SKEW_SECONDS) * 1_000_000_000;
    match starts <= ends && ends >= now && starts <= now + skew {
        true => Ok(()),
        false => Err(bad(NOT_NOW)),
    }
}

fn sign_member(m: &Map<String, Value>) -> Result<Sign> {
    read_sign(m.get("sign").unwrap_or(&Value::Null))
}

/// `{"keys", "now", "sign": S, "postQuantum"}` to `{"credential"}`.
///
/// `postQuantum` is false (one Ed25519 proof), true (a proof set with every
/// post-quantum key the identity holds) or a list of the suites to add, each
/// held. A key is never made up here.
pub(crate) fn sign_json(request: &Value) -> Result<Value> {
    sign_json_with(request, None)
}

/// [`sign_json`] for a grant whose policy says more than `S` can (a job
/// card's): the same rules and the same wipe, and the grant carries
/// `policy` as it is. A `maxSpend` in `S` is the cap in it.
#[cfg(feature = "sdk")]
pub(crate) fn sign_json_with_policy(request: &Value, policy: &Map<String, Value>) -> Result<Value> {
    sign_json_with(request, Some(policy))
}

fn sign_json_with(request: &Value, policy: Option<&Map<String, Value>>) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = fields(
        request,
        "the request",
        &["fn", "keys", "now", "sign", "postQuantum"],
    )?;
    let keys = Keys::read(m.get("keys").unwrap_or(&Value::Null))?;
    let now = now_member(m)?;
    let mut s = sign_member(m)?;
    if let Some(policy) = policy {
        s.add_policy(policy)?;
    }
    s.check_replica(&keys.did)?;
    // Post-quantum by default: with no postQuantum the identity signs with
    // its ML-DSA key (and its SLH-DSA key, when it holds one) as well.
    let suites = match given(m, "postQuantum") {
        Some(Value::Bool(false)) => Vec::new(),
        None => post_quantum_suites(&Value::Bool(true), &keys)?,
        Some(v) => post_quantum_suites(v, &keys)?,
    };
    let mut req = issue_request(&keys.did, now, &s);
    if let (Some(_), Some(own)) = (&req.parent_credential, &keys.mldsa) {
        // A grant that names another key for this signer is no use to it: said
        // here, before any server has to refuse the call.
        let mldsa = &mut req.known_keys.mldsa;
        mldsa.insert(keys.did.clone(), own.public_key());
    }
    // Signed with the key pair the identity holds: its seed is never copied
    // out of it here.
    let credential = {
        let ml = keys
            .mldsa
            .as_ref()
            .filter(|_| suites.iter().any(|s| *s != SLHDSA128_SUITE));
        let slh = keys
            .slhdsa128
            .as_ref()
            .filter(|_| suites.contains(&SLHDSA128_SUITE));
        // Signing copies the secret keys onto the stack: those copies are
        // wiped as this block ends, signed or not, before the answer is
        // built.
        let _wipe = crate::identity::StackWipe {
            mldsa: ml.is_some(),
        };
        if suites.is_empty() {
            issue_credential_with(&req, &keys.ed25519)?
        } else {
            issue_credential_set_with(&req, &keys.ed25519, ml, slh)?
        }
    };
    valid_now(&credential, now)?;
    s.check_amount()?;
    Ok(json!({ "credential": handed_on(&s, credential)? }))
}

/// The members of what `prepare` hands the host, and the host hands back.
const PREPARED_MEMBERS: [&str; 2] = ["credential", "proof"];

/// `{"did", "publicKey", "now", "sign": S}` to `{"prepared", "signingInput"}`,
/// for a key held elsewhere. `prepared` is the credential without its proof,
/// and the proof without its value. The host signs the 64 bytes of
/// `signingInput` with its key service, then hands `prepared` back to
/// `attach` as it is. A key held elsewhere makes the Ed25519 proof only, and
/// what comes back is the credential alone.
pub(crate) fn prepare_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let what = "the request";
    let m = fields(request, what, &["fn", "did", "publicKey", "now", "sign"])?;
    let did = text(m, what, "did")?.ok_or_else(|| bad("did is missing"))?;
    crate::identity::check_identity_did(did)?;
    let public = bytes_member(m, what, "publicKey", ED25519_PUBLIC_LEN)?
        .ok_or_else(|| bad("publicKey is missing"))?;
    strict_verifying_key(&public).map_err(|_| bad("publicKey is not a usable Ed25519 key"))?;
    if let Some(problem) = did_key_mismatch(did, &public) {
        return Err(bad(problem));
    }
    let now = now_member(m)?;
    let s = sign_member(m)?;
    s.check_replica(did)?;
    let mut prepared = prepare_signing(&issue_request(did, now, &s))?;
    valid_now(&prepared["credential"], now)?;
    s.check_amount()?;
    Ok(json!({
        "prepared": {
            "credential": prepared["credential"].take(),
            "proof": prepared["proof"].take(),
        },
        "signingInput": prepared["signingInput"].take(),
    }))
}

/// `{"prepared", "publicKey", "signature"}` to `{"credential"}`, only when the
/// signature is this key's signature over what `prepare` made.
pub(crate) fn attach_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let what = "the request";
    let m = fields(
        request,
        what,
        &[
            "fn",
            "prepared",
            "publicKey",
            "signature",
            "mldsaSecretKey",
            "mldsaPublicKey",
            "postQuantum",
        ],
    )?;
    // The host signed the Ed25519 proof. With the identity's ML-DSA keys the
    // core adds the ML-DSA proof beside it, so the record carries both.
    // postQuantum true with no keys is refused; with neither the record gets
    // the Ed25519 proof alone, as before.
    let asks_post_quantum = request.get("postQuantum") == Some(&Value::Bool(true));
    let has_keys = request.get("mldsaSecretKey").is_some_and(|v| !v.is_null())
        || request.get("mldsaPublicKey").is_some_and(|v| !v.is_null());
    let mldsa = if asks_post_quantum || has_keys {
        crate::hybrid::record_signer(request, true)?
    } else {
        None
    };
    let not_prepared = || bad("prepared is not what prepare gave back");
    let state = m.get("prepared").ok_or_else(not_prepared)?;
    let state = fields(state, "prepared", &PREPARED_MEMBERS).map_err(|_| not_prepared())?;
    let mut credential = state
        .get("credential")
        .filter(|c| c.is_object())
        .cloned()
        .ok_or_else(not_prepared)?;
    let mut proof = state
        .get("proof")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(not_prepared)?;
    let unsigned = proof.get("type").and_then(Value::as_str) == Some(data_integrity::PROOF_TYPE)
        && proof.get("cryptosuite").and_then(Value::as_str) == Some(data_integrity::CRYPTOSUITE_ID)
        && !proof.contains_key("proofValue");
    if !unsigned {
        return Err(not_prepared());
    }

    let public = bytes_member(m, what, "publicKey", ED25519_PUBLIC_LEN)?
        .ok_or_else(|| bad("publicKey is missing"))?;
    strict_verifying_key(&public).map_err(|_| bad("publicKey is not a usable Ed25519 key"))?;
    // The issuer, as text. Anything else is no one this key signs for, and
    // is refused below, as the reference refuses it.
    let issuer = credential["issuer"].as_str().map(String::from);
    if let Some(problem) = issuer.as_deref().and_then(|i| did_key_mismatch(i, &public)) {
        return Err(bad(problem));
    }

    let signature = match text(m, what, "signature")? {
        Some(s) => decode_b64(s, "signature").map_err(|_| bad(NO_SIGNATURE))?,
        None => return Err(bad(NO_SIGNATURE)),
    };
    if signature.len() != ED25519_SIGNATURE_LEN {
        return Err(bad(NO_SIGNATURE));
    }
    // The proof must name a key of the issuer, as every verifier asks.
    let names_issuer = issuer
        .as_deref()
        .is_some_and(|i| crate::verification_method::proof_method_names(&proof, i));
    if !names_issuer {
        return Err(bad(NOT_SIGNED));
    }
    let input = hash_data(&credential, &proof)?;
    if !keys::verify(&public, &input, &signature).unwrap_or(false) {
        return Err(bad(NOT_SIGNED));
    }
    let value = format!("z{}", bs58::encode(&signature[..]).into_string());
    let created = proof
        .get("created")
        .and_then(Value::as_str)
        .map(String::from);
    let ed_method = proof
        .get("verificationMethod")
        .and_then(Value::as_str)
        .map(String::from);
    proof.insert("proofValue".into(), Value::String(value));
    credential["proof"] = match &mldsa {
        None => Value::Object(proof),
        Some(key) => {
            let (Some(created), Some(ed_method)) = (created, ed_method) else {
                return Err(not_prepared());
            };
            let ml_method = crate::issuance::mldsa_verification_method(&ed_method);
            let member = crate::hybrid::mldsa_member(&credential, key, &ml_method, &created)?;
            Value::Array(vec![Value::Object(proof), member])
        }
    };
    Ok(json!({ "credential": credential }))
}

/// The environment variable an operator names a grant with.
const GRANT_ENV: &str = "VOUCH_GRANT";

/// A grant or a grant chain is a small JSON document; a larger file is not
/// one.
const MAX_GRANT_FILE_BYTES: usize = 1024 * 1024 + 64 * 1024;

/// A DID safe to print, without quotes, as the reference shows one: plain
/// characters only and not too long. Any other is not repeated.
pub(crate) fn plain_did(did: &str) -> String {
    match crate::decision::showable_did(did) {
        true => did.into(),
        false => crate::decision::DID_NOT_SHOWN.into(),
    }
}

/// Why a file is not a grant or a grant chain, or the grant.
fn read_grant(raw: &[u8]) -> core::result::Result<Value, &'static str> {
    if raw.len() > MAX_GRANT_FILE_BYTES {
        return Err("the file is too large to be a grant or a grant chain");
    }
    let text = core::str::from_utf8(raw).map_err(|_| "it is not UTF-8 text")?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let grant = parse_json_no_duplicates(text).map_err(|_| "it is not JSON")?;
    let shaped = match &grant {
        Value::Object(o) => !o.is_empty(),
        Value::Array(a) => !a.is_empty() && a.iter().all(Value::is_object),
        _ => false,
    };
    match shaped {
        true => Ok(grant),
        false => Err("it is not a grant (a JSON object) or a grant chain (a JSON list)"),
    }
}

/// `{"textB64", "did"}` to `{"parentCredential"}` or `{"refusal"}`.
///
/// The host reads the file `VOUCH_GRANT` names and hands over its bytes, and
/// the DID that signs. The grant comes back as it is, to put in `S`. No
/// refusal names the file: the host logs the file's name, once.
pub(crate) fn operator_grant_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let what = "the request";
    let m = fields(request, what, &["fn", "textB64", "did"])?;
    let did = text(m, what, "did")?.ok_or_else(|| bad("did is missing"))?;
    let encoded = text(m, what, "textB64")?.ok_or_else(|| bad("textB64 is missing"))?;
    let cannot = |why: &str| {
        Ok(json!({
            "refusal": format!("the grant {GRANT_ENV} names cannot be used: {why}")
        }))
    };
    // Four characters of base64 hold three bytes: anything longer than this
    // holds more than a grant file may.
    if encoded.len() > (MAX_GRANT_FILE_BYTES / 3 + 1) * 4 {
        return cannot("the file is too large to be a grant or a grant chain");
    }
    let raw = decode_b64(encoded, "textB64")?;
    let grant = match read_grant(&raw) {
        Ok(read) => read,
        Err(why) => return cannot(why),
    };
    let last = match &grant {
        Value::Array(grants) => grants.last().unwrap_or(&Value::Null),
        one => one,
    };
    let named = last
        .get("credentialSubject")
        .and_then(|s| s.get("intent"))
        .and_then(|i| i.get("delegatee"))
        .and_then(Value::as_str);
    if let Some(named) = named {
        if named.to_lowercase() != did.to_lowercase() {
            return Ok(json!({
                "refusal": format!(
                    "the grant {GRANT_ENV} names is for {}, and this signs as {}",
                    plain_did(named),
                    plain_did(did)
                )
            }));
        }
    }
    Ok(json!({ "parentCredential": grant }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_grant_takes_the_keys_of_its_agent_beside_its_did() {
        let did = "did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX";
        let pair = crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let key = crate::multikey::encode_mldsa_public(&pair.public_key()).unwrap();
        let grant = |to: &str, keys: Value| {
            read_sign(&json!({"action": "a", "target": "t", "resource": "r",
                              "delegatee": to, "delegateeKeys": keys}))
            .map(|sign| sign.intent)
        };
        let named = json!({ "mldsa": key });
        let line = read_sign(&json!({"action": "a", "target": "t", "resource": "r",
                                     "delegatee": format!("{did}={key}")}));
        assert_eq!(
            grant(did, named.clone()).unwrap(),
            line.ok().unwrap().intent
        );
        assert!(grant(did, json!({})).is_err());
        assert!(grant(did, json!({"mldsa": key, "more": "x"})).is_err());
        assert!(grant("did:web:a.example", named.clone()).is_err());
        assert!(grant(&format!("{did}={key}"), named.clone()).is_err());
        let action = json!({"action": "a", "target": "t", "resource": "r", "delegateeKeys": named});
        assert!(read_sign(&action).is_err());
    }

    #[test]
    fn amounts_are_checked_as_the_reference_checks_them() {
        assert!(amount(&json!(0), "amount").is_ok());
        assert!(amount(&json!(9_007_199_254_740_991u64), "amount").is_ok());
        assert!(amount(&json!(1.5), "amount").is_ok());
        for (bad_value, said) in [
            (
                json!(-1),
                "amount must be a finite number of zero or more, not -1",
            ),
            (
                json!("5"),
                "amount must be a finite number of zero or more, not '5'",
            ),
            (
                json!(true),
                "amount must be a finite number of zero or more, not True",
            ),
            (
                json!(null),
                "amount must be a finite number of zero or more, not None",
            ),
            (
                json!(9_007_199_254_740_992u64),
                "amount must be at most 9007199254740991, not 9007199254740992",
            ),
            (
                json!(1e300),
                "amount must be at most 9007199254740991, not 1e+300",
            ),
        ] {
            assert_eq!(amount(&bad_value, "amount").unwrap_err(), said);
        }
    }

    #[test]
    fn a_did_is_shown_only_when_it_is_plain() {
        assert_eq!(plain_did("did:web:a.example"), "did:web:a.example");
        for odd in [
            "did:web:a b",
            "did:Web:a",
            "did:web:",
            "not a did",
            "did:web:\u{1b}[2J",
        ] {
            assert_eq!(plain_did(odd), "a DID with unusual characters (not shown)");
        }
    }

    #[test]
    fn a_grant_file_is_read_strictly() {
        assert_eq!(read_grant(b"\xff").unwrap_err(), "it is not UTF-8 text");
        assert_eq!(
            read_grant(b"{\"a\":1,\"a\":2}").unwrap_err(),
            "it is not JSON"
        );
        assert_eq!(read_grant(b"NaN").unwrap_err(), "it is not JSON");
        for not_grant in [&b"{}"[..], b"[]", b"[1]", b"\"x\"", b"5"] {
            assert!(read_grant(not_grant)
                .unwrap_err()
                .starts_with("it is not a grant"));
        }
        let grant = read_grant("\u{feff}{\"a\":1}".as_bytes()).unwrap();
        assert_eq!(grant, json!({"a": 1}));
        let big = vec![b' '; MAX_GRANT_FILE_BYTES + 1];
        assert!(read_grant(&big).unwrap_err().contains("too large"));
    }

    const NOW: &str = "2026-05-01T12:00:00Z";

    fn identity(domain: &str) -> Value {
        crate::identity::rules_json(&json!({
            "fn": "create", "domain": domain, "postQuantumSuites": ["mldsa44-jcs-2024"],
        }))
        .unwrap()["keys"]
            .take()
    }

    fn signed(keys: &Value, now: &str, sign: Value) -> Value {
        json!({"fn": "sign", "keys": keys, "now": now, "sign": sign, "postQuantum": true})
    }

    fn wipes() -> usize {
        crate::identity::WIPES.with(core::cell::Cell::get)
    }

    /// A grant with a policy that says more than a spending cap (a job
    /// card's) is signed by the same rule as every other grant, and wiped
    /// the same way.
    #[cfg(feature = "sdk")]
    #[test]
    fn a_grant_with_a_policy_goes_by_the_sign_rule() {
        let owner = identity("owner.example");
        let lead = identity("lead.example");
        let card = json!({"job": {"title": "Look up customers"}});
        let policy = card.as_object().unwrap();
        let grant = json!({"action": ["crm_lookup"], "target": "shop",
                           "resource": "job:abc", "delegatee": "did:web:lead.example",
                           "maxSpend": 20});

        let before = wipes();
        let made = sign_json_with_policy(&signed(&owner, NOW, grant.clone()), policy).unwrap();
        assert_eq!(wipes() - before, 2, "the keys read, then the signing");
        let credential = &made["credential"];
        assert_eq!(
            credential["credentialSubject"]["intent"]["policy"],
            json!({"job": {"title": "Look up customers"}, "maxSpend": 20})
        );
        assert_eq!(credential["proof"].as_array().map(Vec::len), Some(2));

        let refused = |keys: &Value, now: &str, sign: Value| {
            sign_json_with_policy(&signed(keys, now, sign), policy)
                .unwrap_err()
                .to_string()
        };
        let with = |name: &str, value: Value| {
            let mut sign = grant.clone();
            sign[name] = value;
            sign
        };
        // The replica rule.
        assert!(refused(
            &owner,
            NOW,
            with("replicaOf", json!("did:web:other.example"))
        )
        .contains("replicaOf must be the DID of the identity that signs"));
        // The amount rules.
        assert!(refused(&owner, NOW, with("maxSpend", json!(-1)))
            .contains("max_spend must be a finite number of zero or more, not -1"));
        assert!(refused(&owner, NOW, with("amount", json!(5)))
            .contains("amount is what an action spends"));
        let mut action = grant.clone();
        action.as_object_mut().unwrap().remove("delegatee");
        action.as_object_mut().unwrap().remove("maxSpend");
        assert!(refused(&owner, NOW, action).contains("a policy is for a grant"));
        // Valid now: under a grant that starts later, the card would start
        // later too.
        let later = "2026-06-01T12:00:00Z";
        let parent = sign_json(&signed(
            &owner,
            later,
            json!({"action": ["crm_lookup"], "target": "shop", "resource": "job:abc",
                   "delegatee": "did:web:lead.example"}),
        ))
        .unwrap()["credential"]
            .take();
        let mut under = with("parentCredential", parent);
        under["delegatee"] = json!("did:web:helper.example");
        // A job card is the first grant of a chain, so it is never under one.
        assert!(refused(&lead, NOW, under.clone()).contains("job_card_misplaced"));
        // Any other policy under it is checked for being valid now.
        let other = json!({"note": "x"});
        let said = sign_json_with_policy(&signed(&lead, NOW, under), other.as_object().unwrap())
            .unwrap_err()
            .to_string();
        assert!(said.contains(NOT_NOW), "{said}");

        // Signing that fails still wipes the stack it used.
        let before = wipes();
        let broken = refused(&owner, NOW, with("parentCredential", json!({"a": 1})));
        assert!(!broken.is_empty());
        assert_eq!(wipes() - before, 2, "a refused signing is wiped too");
    }
}
