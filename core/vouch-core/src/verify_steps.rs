//! Verifying a credential in steps. The host fetches what it is asked for
//! and asks again, as it does for the guard.
//!
//! The order is kept here, so no language can get it wrong:
//!
//! 1. Read the credential, and run every check that needs nothing fetched.
//! 2. Is the issuer one this identity accepts? This identity, an issuer named
//!    in `trusted`, a trusted root, or anyone whose delegation chain starts
//!    at a trusted root. Nothing is fetched for anyone else.
//! 3. Verify: the chain from the trusted root down, one DID document or log
//!    at a time, then the signatures, then the status lists, all in one
//!    round (the guard's [`verify_credential`]).
//! 4. Hand the replay key over, last, with one finished answer for each
//!    thing the store may say.
//!
//! Every round starts again from step 1 with everything handed over so far,
//! so the last round decides alone.

use alloc::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::authority_state::parse_json_no_duplicates;
use base64::Engine as _;

use crate::decision::{self, key_entry_from_json, trusted_roots_from_json, KeyEntry};
use crate::did_web::{normalize_root, py_space};
use crate::did_webvh::LogClock;
use crate::error::Result;
use crate::guard::{verify_credential, Answers, Halt, Host};
use crate::help::help_for;
use crate::identity::{bad, bytes_member, fields, given, PublicKeys};
use crate::keys::{strict_verifying_key, ED25519_PUBLIC_LEN};
use crate::multikey;
use crate::nesting::text_too_deep;
use crate::pq::MLDSA44_PUBLIC_LEN;
use crate::py_printable::is_printable;
use crate::slh::SLHDSA128_PUBLIC_LEN;
use crate::time::{clock_skew_from_json, parse_protocol_time_ns};

const MEMBERS: [&str; 15] = [
    "fn",
    "credential",
    "now",
    "own",
    "trusted",
    "trustedRoot",
    "trustedRoots",
    "checkStatus",
    "requirePostQuantum",
    "requireSuites",
    "expectedResource",
    "clockSkewSeconds",
    "fetchHosts",
    "can",
    "answers",
];

/// What a host may be asked to fetch for a credential.
const KINDS: [&str; 3] = ["documents", "logs", "statusLists"];

/// The deepest a credential may nest, as for the guard.
const MAX_CREDENTIAL_NESTING: usize = 64;

pub const REASON_NOT_AN_OBJECT: &str = "the credential is not a JSON object";
pub const REASON_UNTRUSTED_ISSUER: &str = "the issuer is not one of the trusted keys";
pub const REASON_DID_NOT_VERIFY: &str = "the credential did not verify";
pub const REASON_STORE_FAILED: &str = "the replay store could not answer";
pub const REASON_NO_MLDSA44_KEY: &str = "no ML-DSA-44 key to check the post-quantum proof with";

/// The suites of an ML-DSA-44 proof, the current one and the older name.
const MLDSA44_SUITES: [&str; 2] = ["mldsa44-jcs-2024", "mldsa44-jcs-2026"];
const SLHDSA128_SUITE: &str = "slhdsa128-jcs-2024";

/// The keys of an issuer this identity was told to accept.
struct Trusted {
    ed25519: Vec<u8>,
    mldsa44: Option<Vec<u8>>,
    slhdsa128: Option<Vec<u8>>,
}

/// `trusted`: `{did: {"ed25519", "mldsa44"?, "slhdsa128"?}}`, the keys in
/// standard base64. Each name is a DID, taken as it is written, as the
/// reference takes it. A bare domain is not a DID here.
fn read_trusted(value: &Value) -> Result<BTreeMap<String, Trusted>> {
    let entries = value
        .as_object()
        .ok_or_else(|| bad("trusted must be an object: {did: keys}"))?;
    let mut out = BTreeMap::new();
    for (name, keys) in entries {
        let not_a_did = || bad("trusted names something that is not a DID");
        if !name.starts_with("did:") {
            return Err(not_a_did());
        }
        let did = normalize_root(name).map_err(|_| not_a_did())?;
        let what = "trusted";
        let m = fields(keys, what, &["ed25519", "mldsa44", "slhdsa128"])?;
        let ed25519 = bytes_member(m, what, "ed25519", ED25519_PUBLIC_LEN)?
            .ok_or_else(|| bad("trusted needs the ed25519 key of each DID"))?;
        // A did:key given another key than its own is taken as given: its
        // credentials then have no key to be checked with, and are refused.
        strict_verifying_key(&ed25519)
            .map_err(|_| bad("trusted holds a key that is not a usable Ed25519 key"))?;
        let entry = Trusted {
            ed25519: ed25519.to_vec(),
            mldsa44: bytes_member(m, what, "mldsa44", MLDSA44_PUBLIC_LEN)?.map(|k| k.to_vec()),
            slhdsa128: bytes_member(m, what, "slhdsa128", SLHDSA128_PUBLIC_LEN)?
                .map(|k| k.to_vec()),
        };
        if out.insert(did, entry).is_some() {
            return Err(bad("trusted names one DID twice"));
        }
    }
    Ok(out)
}

/// `trustedRoot` as the verifier reads it. A `{did: key}` map gives each key
/// in standard base64; the verifier is handed its Multikey.
fn root_keys_as_multikeys(value: &Value) -> Result<Value> {
    let Value::Object(entries) = value else {
        return Ok(value.clone());
    };
    let wrong = || bad("trustedRoot gives each key as an Ed25519 public key in standard base64");
    let mut out = Map::new();
    for (did, key) in entries {
        let raw = key.as_str().ok_or_else(wrong)?;
        let raw = crate::identity::decode_b64(raw, "trustedRoot").map_err(|_| wrong())?;
        if raw.len() != ED25519_PUBLIC_LEN || strict_verifying_key(&raw).is_err() {
            return Err(wrong());
        }
        out.insert(did.clone(), json!(multikey::encode_ed25519_public(&raw)?));
    }
    Ok(Value::Object(out))
}

/// A member that must be there.
fn needed<'a>(m: &'a Map<String, Value>, name: &str) -> Result<&'a Value> {
    m.get(name)
        .ok_or_else(|| bad(format!("\"{name}\" is missing")))
}

/// The suites of the proofs `credential` carries.
fn suites_of(credential: &Value) -> Vec<&str> {
    let proofs = match credential.get("proof") {
        Some(Value::Array(proofs)) => proofs.iter().collect(),
        Some(proof) => vec![proof],
        None => Vec::new(),
    };
    proofs
        .into_iter()
        .filter_map(|p| p.get("cryptosuite").and_then(Value::as_str))
        .collect()
}

/// The links of a credential's delegation chain, none when it has none.
fn chain_of(credential: &Value) -> &[Value] {
    credential
        .get("credentialSubject")
        .and_then(|s| s.get("delegationChain"))
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// A DID for the outcome, or None when it is not a plain one.
fn printable_did(did: &str) -> Option<String> {
    let plain = did.chars().all(|c| is_printable(c) && !py_space(c));
    (did.chars().count() <= 256 && plain).then(|| did.into())
}

/// A refusal: no issuer and no passport, as nothing was verified. `keep`
/// still names the status lists fetched that pass every check of a list.
fn refused(reason: &str, keep: Vec<String>) -> Value {
    json!({
        "valid": false,
        "reason": reason,
        "help": help_for(reason, None),
        "code": null,
        "issuer": null,
        "passport": null,
        "keep": keep,
    })
}

/// A valid credential, its issuer and what the verifier found.
fn valid(issuer: Option<String>, passport: Value, keep: Vec<String>) -> Value {
    json!({
        "valid": true,
        "reason": null,
        "help": null,
        "code": null,
        "issuer": issuer,
        "passport": passport,
        "keep": keep,
    })
}

/// What a status list is judged with, to say whether the host may keep it.
struct ListCheck<'a> {
    /// The credential's issuer and the issuers of its grants: a list must be
    /// signed by one of them.
    signers: Vec<String>,
    /// The Ed25519 keys named for a DID: this identity's, the trusted ones,
    /// the trusted roots'.
    pinned: BTreeMap<String, Vec<u8>>,
    /// The DID documents the host handed over.
    documents: Option<&'a Map<String, Value>>,
    now: String,
    skew: Value,
    settings: &'a Map<String, Value>,
}

/// An object, or the JSON text of one.
fn object_of(value: &Value) -> Option<Value> {
    match value {
        Value::Object(_) => Some(value.clone()),
        Value::String(text) => parse_json_no_duplicates(text).ok().filter(Value::is_object),
        _ => None,
    }
}

/// The issuer's DID of a credential or list: text, or an object's `id`.
fn issuer_of(value: &Value) -> Option<&str> {
    match value.get("issuer") {
        Some(Value::String(s)) => Some(s),
        Some(Value::Object(o)) => o.get("id").and_then(Value::as_str),
        _ => None,
    }
}

impl ListCheck<'_> {
    /// The verification method `id` in `did`'s document, when the host
    /// handed the document over and it is that DID's.
    fn method(&self, did: &str, id: &str) -> Option<Value> {
        let document = object_of(self.documents?.get(did)?)?;
        if document.get("id").and_then(Value::as_str) != Some(did) {
            return None;
        }
        let methods = document.get("verificationMethod")?.as_array()?;
        methods
            .iter()
            .find(|m| {
                let mid = m.get("id").and_then(Value::as_str).unwrap_or_default();
                mid == id || (mid.starts_with('#') && format!("{did}{mid}") == id)
            })
            .cloned()
    }

    /// Whether `did`'s document lists a key of `kind` for assertions.
    fn publishes(&self, did: &str, kind: fn(&Value) -> Option<Vec<u8>>) -> bool {
        let Some(document) = self.documents.and_then(|d| d.get(did)).and_then(object_of) else {
            return false;
        };
        if document.get("id").and_then(Value::as_str) != Some(did) {
            return false;
        }
        let asserted = document.get("assertionMethod").and_then(Value::as_array);
        asserted
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|id| {
                self.method(did, id)
                    .and_then(|m| m.get("publicKeyMultibase").and_then(kind))
                    .is_some()
            })
    }

    /// Whether `list` passes every check of a list, as the reference judges
    /// a list it may keep.
    fn passes(&self, list: &Value) -> bool {
        let Some(issuer) = issuer_of(list).filter(|i| self.signers.iter().any(|s| s == i)) else {
            return false;
        };
        let proofs: Vec<&Value> = match list.get("proof") {
            Some(p @ Value::Object(_)) => vec![p],
            Some(Value::Array(a)) => a.iter().collect(),
            _ => Vec::new(),
        };
        let (mut ed_vm, mut ml_vm, mut slh_vm) = (None, None, None);
        for proof in proofs {
            let vm = proof.get("verificationMethod").and_then(Value::as_str);
            let Some(vm) = vm.filter(|vm| vm.split('#').next() == Some(issuer)) else {
                continue;
            };
            match proof.get("cryptosuite").and_then(Value::as_str) {
                Some(s) if MLDSA44_SUITES.contains(&s) => ml_vm = ml_vm.or(Some(vm)),
                Some(SLHDSA128_SUITE) => slh_vm = slh_vm.or(Some(vm)),
                Some("eddsa-jcs-2022") => ed_vm = ed_vm.or(Some(vm)),
                _ => {}
            }
        }
        let b64 = |raw: &[u8]| json!(base64::engine::general_purpose::STANDARD.encode(raw));
        let multibase = |vm: &str, read: fn(&Value) -> Option<Vec<u8>>| {
            self.method(issuer, vm)
                .and_then(|m| m.get("publicKeyMultibase").and_then(read))
        };
        let mut request = json!({
            "op": "validate",
            "list": list,
            "issuer": issuer,
            "now": self.now,
            "clockSkewSeconds": self.skew,
        });
        if let Some(vm) = ed_vm {
            let from_document = || match self.method(issuer, vm) {
                Some(m) => match key_entry_from_json(
                    m.get("publicKeyMultibase")
                        .or(m.get("publicKeyJwk"))
                        .unwrap_or(&Value::Null),
                ) {
                    KeyEntry::Ed25519(k) => Some(k),
                    _ => None,
                },
                None => None,
            };
            let key = self
                .pinned
                .get(issuer)
                .cloned()
                .or_else(|| crate::keys::did_key_to_ed25519(issuer).ok())
                .or_else(from_document);
            match key {
                Some(k) => request["ed25519Key"] = b64(&k),
                None => return false,
            }
        }
        for (vm, name, read) in [
            (
                ml_vm,
                "mldsa44Key",
                decision::mldsa44_key_from_json as fn(&Value) -> Option<Vec<u8>>,
            ),
            (slh_vm, "slhdsa128Key", decision::slhdsa128_key_from_json),
        ] {
            if let Some(vm) = vm {
                match multibase(vm, read) {
                    Some(k) => request[name] = b64(&k),
                    None => return false,
                }
            }
        }
        let mut suites: Vec<Value> = self
            .settings
            .get("requireSuites")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if self.publishes(issuer, decision::slhdsa128_key_from_json)
            && !suites.contains(&json!(SLHDSA128_SUITE))
        {
            suites.push(json!(SLHDSA128_SUITE));
        }
        let pq = self.settings.get("requirePostQuantum") == Some(&Value::Bool(true))
            || self.publishes(issuer, decision::mldsa44_key_from_json);
        if pq {
            request["requirePostQuantum"] = json!(true);
        }
        if !suites.is_empty() {
            request["requireSuites"] = Value::Array(suites);
        }
        crate::status_list::rules_json(&request).is_ok_and(|r| r["ok"] == Value::Bool(true))
    }

    /// The status lists fetched in this check that pass every check of a
    /// list, in the order they were handed over: a host may keep those for a
    /// while. Not the ones it had kept already.
    fn to_keep(&self, answers: &Value) -> Vec<String> {
        let mut keep: Vec<String> = Vec::new();
        for kind in ["statusLists", "freshStatusLists"] {
            let fetched = answers.get(kind).and_then(Value::as_object);
            for (url, answer) in fetched.into_iter().flatten() {
                let list = match answer {
                    Value::Object(o) if o.contains_key("kept") => match o.get("kept") {
                        Some(Value::Bool(false)) => o.get("list").and_then(object_of),
                        _ => None,
                    },
                    other => object_of(other),
                };
                if list.is_some_and(|l| self.passes(&l)) && !keep.contains(url) {
                    keep.push(url.clone());
                }
            }
        }
        keep
    }
}

/// One round. The answer's `next` is `fetch`, `mark` or `done`.
///
/// The request is `{"fn": "verifyStep", "credential": the text as received,
/// "now", "own": K without secrets | null, "trusted": {did: {"ed25519",
/// "mldsa44"?, "slhdsa128"?}}, "trustedRoot"?: a DID, a list, or {did: key},
/// "checkStatus", "requirePostQuantum"?, "requireSuites"?,
/// "expectedResource"?, "clockSkewSeconds"?, "fetchHosts"?, "can": [...],
/// "answers": {...}}`. With no `trustedRoot`, this identity and the issuers
/// in `trusted` are the roots.
///
/// - `fetch`: the host fetches what is named (a failed fetch is null, never
///   left out) and asks again with everything handed over so far.
/// - `mark`: the host asks its replay store about `replay` once, and takes
///   `ifFirst`, `ifUsed` or `ifFailed`. An error is `ifFailed`.
/// - `done`: the `outcome`.
///
/// `mark` and `done` carry `seen`, the newest version of each did:webvh log
/// that verified, for the host to remember. A valid outcome carries `keep`,
/// the status lists the host may keep for a while.
pub(crate) fn verify_step_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = fields(request, "the request", &MEMBERS)?;
    let now = needed(m, "now")?
        .as_str()
        .ok_or_else(|| bad("now must be a protocol time"))?;
    let now_ns = parse_protocol_time_ns(now)?.div_euclid(1000) * 1000;

    // This identity, and the issuers it was told to accept.
    let own = match needed(m, "own")? {
        Value::Null => None,
        v => Some(PublicKeys::read(v, "own")?),
    };
    if let Some(own) = &own {
        normalize_root(&own.did).map_err(|_| bad("own.did is not a DID"))?;
    }
    let trusted = read_trusted(needed(m, "trusted")?)?;
    if own.as_ref().is_some_and(|o| trusted.contains_key(&o.did)) {
        return Err(bad("trusted names this identity's own DID"));
    }

    // The trusted roots: the ones named, else this identity and the trusted.
    let named_roots = match (m.get("trustedRoot"), m.get("trustedRoots")) {
        (Some(_), Some(_)) => return Err(bad("give trustedRoot or trustedRoots, not both")),
        (Some(Value::Null), _) | (_, Some(Value::Null)) => {
            return Err(bad(
                "trustedRoot must not be null: leave it out for the default",
            ))
        }
        (Some(v), None) | (None, Some(v)) => Some(root_keys_as_multikeys(v)?),
        (None, None) => None,
    };
    let roots = match &named_roots {
        Some(v) => trusted_roots_from_json(v)?.unwrap_or_default(),
        None => decision::TrustedRoots {
            dids: own
                .iter()
                .map(|o| o.did.clone())
                .chain(trusted.keys().cloned())
                .collect(),
            keys: BTreeMap::new(),
        },
    };
    for (did, key) in &roots.keys {
        let pinned = match (&own, trusted.get(did)) {
            (Some(o), _) if &o.did == did => Some(&o.ed25519),
            (_, Some(t)) => Some(&t.ed25519),
            _ => None,
        };
        if pinned.is_some_and(|k| key != &KeyEntry::Ed25519(k.clone())) {
            return Err(bad(
                "trustedRoot gives another key for a DID that own or trusted names",
            ));
        }
    }

    let check_status = match needed(m, "checkStatus")? {
        Value::Bool(b) => *b,
        _ => return Err(bad("checkStatus must be true or false")),
    };
    let mut settings = Map::new();
    match given(m, "requirePostQuantum") {
        None => {}
        Some(v @ Value::Bool(_)) => {
            settings.insert("requirePostQuantum".into(), v.clone());
        }
        Some(_) => return Err(bad("requirePostQuantum must be true or false")),
    }
    if let Some(v) = given(m, "requireSuites") {
        crate::hybrid::required_suites_from_json(v)?;
        settings.insert("requireSuites".into(), v.clone());
    }
    match given(m, "expectedResource") {
        None => {}
        Some(v @ Value::String(_)) => {
            settings.insert("expectedResource".into(), v.clone());
        }
        Some(_) => return Err(bad("expectedResource must be text")),
    }
    if let Some(v) = m.get("clockSkewSeconds") {
        clock_skew_from_json(v)?;
        settings.insert("clockSkewSeconds".into(), v.clone());
    }
    let fetch_hosts: Vec<String> = match given(m, "fetchHosts") {
        None => Vec::new(),
        Some(Value::Array(hosts)) => hosts
            .iter()
            .map(|h| match h.as_str() {
                Some(h) if !h.is_empty() && !h.contains(|c: char| c == '/' || py_space(c)) => {
                    Ok(h.to_string())
                }
                _ => Err(bad("fetchHosts must be a list of host names")),
            })
            .collect::<Result<_>>()?,
        Some(_) => return Err(bad("fetchHosts must be a list of host names")),
    };
    let wrong_can = || bad(format!("\"can\" must be a list of: {}", KINDS.join(", ")));
    let can: Vec<&'static str> = needed(m, "can")?
        .as_array()
        .ok_or_else(wrong_can)?
        .iter()
        .map(|k| {
            KINDS
                .iter()
                .find(|n| k.as_str() == Some(n))
                .copied()
                .ok_or_else(wrong_can)
        })
        .collect::<Result<_>>()?;
    let answers_value = needed(m, "answers")?;
    // Read once here so a bad shape is an error before anything else.
    Answers::read(answers_value)?;

    // 1. Read the credential.
    let credential = match needed(m, "credential")? {
        Value::String(text) if !text_too_deep(text.as_bytes(), MAX_CREDENTIAL_NESTING) => {
            parse_json_no_duplicates(text).unwrap_or(Value::Null)
        }
        Value::String(_) | Value::Null => Value::Null,
        _ => return Err(bad("credential must be the credential's text")),
    };
    if !credential.is_object() {
        return Ok(done(refused(REASON_NOT_AN_OBJECT, Vec::new()), Map::new()));
    }
    let claimed = decision::issuer_did(&credential).map(String::from);
    let chained = !chain_of(&credential).is_empty();
    // This identity's own credential is checked with the keys it holds. A
    // DID document that names another DID is then no use, so it counts as
    // one that could not be fetched, as for any other issuer.
    let own_issued = own
        .as_ref()
        .is_some_and(|o| claimed.as_deref() == Some(o.did.as_str()));
    let corrected = match &claimed {
        Some(did) if own_issued => without_document_of_another(answers_value, did),
        _ => None,
    };
    let answers_value = corrected.as_ref().unwrap_or(answers_value);
    let answers = Answers::read(answers_value)?;
    // Who may sign a status list this check reads: the issuer, and the
    // issuers of its grants.
    let signers: Vec<String> = claimed
        .iter()
        .cloned()
        .chain(
            chain_of(&credential)
                .iter()
                .filter_map(|l| issuer_of(l).map(String::from)),
        )
        .collect();
    // The suites of the proofs this identity made in the credential: its own
    // post-quantum keys go only to those, so that what it signed with the
    // Ed25519 key alone verifies. For its own credential that is the
    // credential's proofs. For another issuer's, it is the proofs of the
    // grants in the chain that this identity issued.
    let carried: Vec<String> = match &own {
        None => Vec::new(),
        Some(own) if claimed.as_deref() == Some(own.did.as_str()) => suites_of(&credential)
            .into_iter()
            .map(String::from)
            .collect(),
        Some(own) => chain_of(&credential)
            .iter()
            .map(|l| &l["parentCredential"])
            .filter(|c| decision::issuer_did(c) == Some(own.did.as_str()))
            .flat_map(suites_of)
            .map(String::from)
            .collect(),
    };

    // What the verifier is told.
    let multikey_of = |raw: &[u8]| multikey::encode_ed25519_public(raw);
    let mut trusted_keys = Map::new();
    let (mut ml_keys, mut slh_keys) = (Map::new(), Map::new());
    for (did, t) in &trusted {
        trusted_keys.insert(did.clone(), json!(multikey_of(&t.ed25519)?));
        if let Some(k) = &t.mldsa44 {
            ml_keys.insert(did.clone(), json!(multikey::encode_mldsa44_public(k)?));
        }
        if let Some(k) = &t.slhdsa128 {
            slh_keys.insert(did.clone(), json!(multikey::encode_slhdsa128_public(k)?));
        }
    }
    let mut verify = json!({
        "credential": credential,
        "now": decision::format_time_micros(now_ns)?,
        "checkStatus": check_status,
    });
    // With roots named, a credential without a chain is taken only from a
    // root, as in the reference.
    match named_roots {
        Some(v) => verify["trustedRoots"] = v,
        None if !roots.dids.is_empty() => verify["trustedRoots"] = json!(roots.dids),
        None => {}
    }
    if let Some(own) = &own {
        trusted_keys.insert(own.did.clone(), json!(multikey_of(&own.ed25519)?));
        let ml = own
            .mldsa44
            .as_ref()
            .filter(|_| carried.iter().any(|s| MLDSA44_SUITES.contains(&s.as_str())));
        let slh = own
            .slhdsa128
            .as_ref()
            .filter(|_| carried.iter().any(|s| s == SLHDSA128_SUITE));
        if claimed.as_deref() == Some(own.did.as_str()) {
            // Its own credential is checked with the keys it holds, as the
            // reference's identity checks it.
            verify["publicKey"] = json!(multikey_of(&own.ed25519)?);
            if let Some(k) = ml {
                verify["mldsa44PublicKey"] = json!(multikey::encode_mldsa44_public(k)?);
            }
            if let Some(k) = slh {
                verify["slhdsa128PublicKey"] = json!(multikey::encode_slhdsa128_public(k)?);
            }
        } else {
            if let Some(k) = ml {
                ml_keys.insert(own.did.clone(), json!(multikey::encode_mldsa44_public(k)?));
            }
            if let Some(k) = slh {
                slh_keys.insert(
                    own.did.clone(),
                    json!(multikey::encode_slhdsa128_public(k)?),
                );
            }
        }
    }
    verify["trustedKeys"] = Value::Object(trusted_keys);
    verify["mldsa44Keys"] = Value::Object(ml_keys);
    verify["slhdsa128Keys"] = Value::Object(slh_keys);
    for (name, value) in &settings {
        verify[name.as_str()] = value.clone();
    }

    let clock = LogClock::At(now_ns);

    // 2. Nothing is fetched for an issuer this identity does not accept. It
    // hears what the reference says to a stranger: the checks of the
    // credential's own shape first, then that the issuer is not trusted.
    let accepted = |did: &str| {
        own.as_ref().is_some_and(|o| o.did == did)
            || trusted.contains_key(did)
            || roots.dids.iter().any(|r| r == did)
    };
    if !claimed.as_deref().is_some_and(accepted) && !chained {
        let mut stranger = json!({
            "credential": verify["credential"].clone(),
            "now": verify["now"].clone(),
            "checkStatus": check_status,
            "phase": "documents",
            "trustedKeys": {},
            "requireTrustedIssuer": true,
        });
        for (name, value) in &settings {
            stranger[name.as_str()] = value.clone();
        }
        let plan = decision::fetch_plan_json_with_clock(&stranger, clock)?;
        let reason = plan["refusal"].as_str().unwrap_or(REASON_UNTRUSTED_ISSUER);
        return Ok(done(refused(reason, Vec::new()), Map::new()));
    }

    // Every check that needs nothing fetched.
    // A chain is required later, in step 3: the issuer is judged first.
    let mut plan_request = verify.clone();
    plan_request["phase"] = json!("documents");
    plan_request["chainRequiredOutsideRoots"] = json!(false);
    let plan = decision::fetch_plan_json_with_clock(&plan_request, clock)?;
    if let Some(reason) = plan["refusal"].as_str() {
        let reason = start_reason(reason).unwrap_or(reason);
        return Ok(done(refused(reason, Vec::new()), Map::new()));
    }

    // What the status lists fetched are judged with, for `keep`.
    let mut pinned: BTreeMap<String, Vec<u8>> = trusted
        .iter()
        .map(|(did, t)| (did.clone(), t.ed25519.clone()))
        .collect();
    for (did, key) in &roots.keys {
        if let KeyEntry::Ed25519(k) = key {
            pinned.entry(did.clone()).or_insert_with(|| k.clone());
        }
    }
    if let Some(own) = &own {
        pinned.insert(own.did.clone(), own.ed25519.to_vec());
    }
    let lists = ListCheck {
        signers,
        pinned,
        documents: answers_value.get("documents").and_then(Value::as_object),
        now: decision::format_time_micros(now_ns)?,
        skew: settings
            .get("clockSkewSeconds")
            .cloned()
            .unwrap_or(json!(30)),
        settings: &settings,
    };

    // 3. Verify, asking the host on the way.
    let mut host = Host {
        now_ns,
        can,
        answers,
        did_resolution: true,
        hosts: &fetch_hosts,
        seen: Map::new(),
    };
    // Every answer must have been asked for, on the way to a yes and to a
    // no alike: `keep` is then made only of lists the core asked for.
    let found = match verify_credential(verify, None, None, &mut host) {
        Err(Halt::Refused(why)) => host
            .answers
            .only_what_was_asked()
            .and(Err(Halt::Refused(why))),
        found => found.and_then(|answer| host.answers.only_what_was_asked().map(|_| answer)),
    };
    let mut answer = match found {
        Ok(answer) => answer,
        Err(Halt::Fetch(wanted)) => return Ok(json!({ "next": "fetch", "fetch": wanted })),
        Err(Halt::Host(_)) => {
            return Ok(done(refused(REASON_DID_NOT_VERIFY, Vec::new()), host.seen))
        }
        Err(Halt::Refused(why)) => {
            let keep = lists.to_keep(answers_value);
            return Ok(done(refused(&refusal_text(&why.reason), keep), host.seen));
        }
    };
    let passport = answer["passport"].take();
    let replay = answer["replay"].take();
    let verified = answer["valid"] == Value::Bool(true)
        && passport["iss"].as_str().is_some()
        && passport["iss"].as_str() == claimed.as_deref()
        && replay["key"].as_str().is_some_and(|k| !k.is_empty())
        && replay["expiresAt"].as_f64().is_some_and(f64::is_finite);
    if !verified {
        return Ok(done(refused(REASON_DID_NOT_VERIFY, Vec::new()), host.seen));
    }
    let keep = lists.to_keep(answers_value);
    let shown = claimed.as_deref().and_then(printable_did);

    // 4. A credential meant to be shown many times is not remembered.
    if replay["singleUse"] == Value::Bool(false) {
        return Ok(done(valid(shown, passport, keep), host.seen));
    }
    Ok(json!({
        "next": "mark",
        "replay": { "key": replay["key"], "expiresAt": replay["expiresAt"] },
        "ifFirst": valid(shown, passport, keep.clone()),
        "ifUsed": refused(decision::REASON_REPLAYED, keep.clone()),
        "ifFailed": refused(REASON_STORE_FAILED, keep.clone()),
        "seen": host.seen,
    }))
}

/// `answers` with the DID document of `did` put as null, when the host
/// answered with a document whose `id` is not `did`. None when nothing
/// changes.
fn without_document_of_another(answers: &Value, did: &str) -> Option<Value> {
    let given = answers.get("documents")?.get(did)?;
    let names_did = match given {
        Value::Null => return None,
        Value::String(text) => parse_json_no_duplicates(text)
            .ok()
            .is_some_and(|doc| doc.get("id").and_then(Value::as_str) == Some(did)),
        doc => doc.get("id").and_then(Value::as_str) == Some(did),
    };
    if names_did {
        return None;
    }
    let mut corrected = answers.clone();
    corrected["documents"][did] = Value::Null;
    Some(corrected)
}

fn done(outcome: Value, seen: Map<String, Value>) -> Value {
    json!({ "next": "done", "outcome": outcome, "seen": seen })
}

/// The reason the verifier gave, in the reference's words. A post-quantum
/// proof this identity holds no key for is said plainly. An error of the
/// core is never shown as a reason: it did not verify.
fn refusal_text(reason: &str) -> String {
    if let Some(start) = start_reason(reason) {
        return start.into();
    }
    if reason.starts_with(ERROR_TEXT) && reason.contains(decision::MISSING_MLDSA44_KEY) {
        return REASON_NO_MLDSA44_KEY.into();
    }
    let error = [
        ERROR_TEXT,
        "crypto error: ",
        "invalid ",
        "unknown multicodec",
    ];
    match reason {
        "" => REASON_DID_NOT_VERIFY.into(),
        r if error.iter().any(|e| r.starts_with(e)) => REASON_DID_NOT_VERIFY.into(),
        r => r.into(),
    }
}

/// The refusal for a chain from a starting point nobody named, when the
/// identity was given no trusted root.
pub const REASON_START_NOT_NAMED: &str =
    "the chain's starting point is not trusted: name it in trustedRoot";
/// The refusal for a chain from a starting point that is not one of the
/// trusted roots given.
pub const REASON_START_NOT_IN_ROOTS: &str =
    "the chain's starting point is not trusted: it is not one of the DIDs in trustedRoot";

/// Whether `reason` is one of the verifier's refusals for a chain from an
/// unknown starting point, with or without its DID put in.
fn is_start_reason(reason: &str, template: &str) -> bool {
    let (head, tail) = template
        .split_once(decision::ROOT_PLACEHOLDER)
        .unwrap_or((template, ""));
    reason.len() >= head.len() + tail.len() && reason.starts_with(head) && reason.ends_with(tail)
}

/// The refusal an identity gives for a chain from an unknown starting point,
/// or None for any other reason. It names the trustedRoot option, the one
/// thing that counts here: an identity reads no policy file, so a command
/// that writes one would not help. The DID is left out, as whoever sent the
/// credential chose it.
fn start_reason(reason: &str) -> Option<&'static str> {
    if is_start_reason(reason, decision::REASON_START_NOT_LISTED) {
        Some(REASON_START_NOT_IN_ROOTS)
    } else if is_start_reason(reason, decision::REASON_UNTRUSTED_START)
        || reason == crate::delegation::REASON_TRUSTED_ROOTS_REQUIRED
    {
        Some(REASON_START_NOT_NAMED)
    } else {
        None
    }
}

/// How an error of the core starts when it is written out.
const ERROR_TEXT: &str = "json error: ";
