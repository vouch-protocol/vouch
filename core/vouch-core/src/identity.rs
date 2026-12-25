//! An agent's identity: its keys, its saved file, signing, verifying, and
//! what to sign for a call.
//!
//! Nothing here reads a file, the clock or the network. A request and an
//! answer may hold keys, so every copy made here is wiped.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::authority_state::parse_json_no_duplicates;
use crate::decision::{key_entry_from_json, KeyEntry};
use crate::did_web::parse_did_web;
use crate::error::{CoreError, Result};
use crate::issuance::{check_issuer, did_key_mismatch};
use crate::keys::{strict_verifying_key, Ed25519KeyPair, ED25519_PUBLIC_LEN};
use crate::multikey;
use crate::pq::{MlDsa44KeyPair, MLDSA44_PUBLIC_LEN};
use crate::rule_request::{rule_name, unknown_rule, with_secrets};
use crate::slh::{SlhDsa128KeyPair, SLHDSA128_PUBLIC_LEN};
use crate::{fetch_rules, http_answer, identity_file, mcp_listing, sign_request, verify_steps};

const RULES: &[&str] = &[
    "create",
    "load",
    "addKey",
    "publicKey",
    "fileName",
    "openFile",
    "sealFile",
    "readKeyFile",
    "writeKeyFile",
    "sign",
    "prepare",
    "attach",
    "operatorGrant",
    "verifyStep",
    "readListing",
    "toolCall",
    "functionCall",
    "fetchUrl",
    "addresses",
    "httpAnswer",
    "fetched",
    "sidecarRequest",
];

/// Every rule of this area as one JSON request, with the rule's name in `fn`.
pub fn rules_json(request: &Value) -> Result<Value> {
    match rule_name(request)? {
        "create" => create_json(request),
        "load" => load_json(request),
        "addKey" => add_key_json(request),
        "publicKey" => public_key_json(request),
        "fileName" => identity_file::file_name_json(request),
        "openFile" => identity_file::open_file_json(request),
        "sealFile" => identity_file::seal_file_json(request),
        "readKeyFile" => identity_file::read_key_file_json(request),
        "writeKeyFile" => identity_file::write_key_file_json(request),
        "sign" => sign_request::sign_json(request),
        "prepare" => sign_request::prepare_json(request),
        "attach" => sign_request::attach_json(request),
        "operatorGrant" => sign_request::operator_grant_json(request),
        "verifyStep" => verify_steps::verify_step_json(request),
        "readListing" => mcp_listing::read_listing_json(request),
        "toolCall" => mcp_listing::tool_call_json(request),
        "functionCall" => mcp_listing::function_call_json(request),
        "fetchUrl" => fetch_rules::fetch_url_json(request),
        "addresses" => fetch_rules::addresses_json(request),
        "httpAnswer" => http_answer::http_answer_json(request),
        "fetched" => fetch_rules::fetched_json(request),
        "sidecarRequest" => fetch_rules::sidecar_request_json(request),
        _ => unknown_rule(RULES),
    }
}

/// [`rules_json`] on a request text that may hold a secret. The text and the
/// parsed request are wiped.
pub fn rules_json_text(request: String) -> Result<Value> {
    with_secrets(request, rules_json)
}

// ---------------------------------------------------------------------------
// Reading the members of a request
// ---------------------------------------------------------------------------

pub(crate) fn bad(text: impl Into<String>) -> CoreError {
    CoreError::Json(text.into())
}

/// `value` as an object that holds only the `allowed` members. `what` names
/// it in the error.
pub(crate) fn fields<'a>(
    value: &'a Value,
    what: &str,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>> {
    let members = value
        .as_object()
        .ok_or_else(|| bad(format!("{what} must be an object")))?;
    match members.keys().find(|k| !allowed.contains(&k.as_str())) {
        None => Ok(members),
        Some(_) => Err(bad(format!(
            "{what} holds a member it does not know. It takes: {}",
            allowed.join(", ")
        ))),
    }
}

/// A member that is there and is not null.
pub(crate) fn given<'a>(members: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    members.get(name).filter(|v| !v.is_null())
}

/// A text member, or None when it is not there or null.
pub(crate) fn text<'a>(
    members: &'a Map<String, Value>,
    what: &str,
    name: &str,
) -> Result<Option<&'a str>> {
    match given(members, name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(bad(format!("{what}.{name} must be text"))),
    }
}

/// Standard base64 with its padding, read strictly. The value is never
/// repeated in the error: it may be a key.
pub(crate) fn decode_b64(text: &str, what: &str) -> Result<Zeroizing<Vec<u8>>> {
    STANDARD
        .decode(text)
        .map(Zeroizing::new)
        .map_err(|_| bad(format!("{what} must be standard base64")))
}

/// A member that holds `len` bytes in standard base64, or None when it is not
/// there or null.
pub(crate) fn bytes_member(
    members: &Map<String, Value>,
    what: &str,
    name: &str,
    len: usize,
) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(text) = text(members, what, name)? else {
        return Ok(None);
    };
    let bytes = decode_b64(text, &format!("{what}.{name}"))?;
    if bytes.len() != len {
        return Err(bad(format!("{what}.{name} must be {len} bytes")));
    }
    Ok(Some(bytes))
}

/// Standard base64 with padding.
pub(crate) fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

// ---------------------------------------------------------------------------
// One identity's keys
// ---------------------------------------------------------------------------

/// The post-quantum suites an identity may hold a key for.
pub(crate) const MLDSA44_SUITE: &str = "mldsa44-jcs-2024";
pub(crate) const SLHDSA128_SUITE: &str = "slhdsa128-jcs-2024";

const SUITES_TEXT: &str =
    "names the post-quantum proofs: mldsa44-jcs-2024, slhdsa128-jcs-2024 or both";

/// The members of `K` without its secrets: what a verifier may know.
const PUBLIC_KEY_MEMBERS: [&str; 4] = [
    "did",
    "ed25519PublicKey",
    "mldsa44PublicKey",
    "slhdsa128PublicKey",
];

/// One identity's keys. Each key type wipes its secret when it is dropped.
pub(crate) struct Keys {
    pub(crate) did: String,
    pub(crate) ed25519: Ed25519KeyPair,
    pub(crate) mldsa44: Option<MlDsa44KeyPair>,
    pub(crate) slhdsa128: Option<SlhDsa128KeyPair>,
    /// Rows of key types this release does not know, kept as they came so
    /// that nothing is lost when the file is written again.
    other: Option<Value>,
}

/// The DID of an identity: a DID by the reference's rule.
fn checked_did(members: &Map<String, Value>, what: &str) -> Result<String> {
    let did = text(members, what, "did")?.ok_or_else(|| bad(format!("{what}.did is missing")))?;
    check_issuer(did)?;
    Ok(did.to_string())
}

/// `{name: value}`, with `value` moved in. `json!` would copy it, and the
/// first copy of a key would then be freed without being wiped.
pub(crate) fn answer_with(name: &str, value: Value) -> Value {
    let mut answer = Map::new();
    answer.insert(name.into(), value);
    Value::Object(answer)
}

/// The refusal for an identity's DID that no verifier takes.
pub(crate) const NOT_A_DID_TO_SIGN_WITH: &str = "the identity's DID is not one a verifier \
     takes: a DID holds no space, '#' or '?', its method is lower-case letters and digits, and \
     a did:web DID names a plain host name";

/// A DID an identity may sign as: a DID by the reference's rule, one that
/// `verifyStep` takes, and one a credential's subject may be. So nothing is
/// signed that no verifier accepts.
pub(crate) fn check_identity_did(did: &str) -> Result<()> {
    check_issuer(did)?;
    if !crate::credentials::is_did_text(did) || crate::did_web::normalize_root(did).is_err() {
        return Err(bad(NOT_A_DID_TO_SIGN_WITH));
    }
    Ok(())
}

impl Keys {
    /// Read `K` with the one reader every function uses
    /// (`identity_file::keys_from_json`), and hold its keys ready to sign.
    pub(crate) fn read(value: &Value) -> Result<Self> {
        let k = identity_file::keys_from_json(value)?;
        // What signs must be checkable: a file may name any DID, an
        // identity that signs only one a verifier takes.
        check_identity_did(&k.did)?;
        let ed25519 = Ed25519KeyPair::from_seed_slice(&k.seed[..])?;
        let mldsa44 = match &k.mldsa44 {
            Some((public, secret)) => Some(
                MlDsa44KeyPair::from_bytes(secret, public)
                    .map_err(|_| bad("keys.mldsa44SecretKey is not an ML-DSA-44 secret key"))?,
            ),
            None => None,
        };
        let slhdsa128 = match &k.slhdsa128 {
            Some((_, secret)) => Some(
                SlhDsa128KeyPair::from_secret(secret)
                    .map_err(|_| bad("keys.slhdsa128SecretKey is not an SLH-DSA secret key"))?,
            ),
            None => None,
        };
        let other = (!k.other.is_empty()).then(|| Value::Array(k.other.clone()));
        Ok(Keys {
            did: k.did.clone(),
            ed25519,
            mldsa44,
            slhdsa128,
            other,
        })
    }

    /// `K`, every member filled in. Each text is made once and moved into
    /// the answer, so the one copy is the one the caller wipes.
    pub(crate) fn to_json(&self) -> Value {
        let text = |raw: &[u8]| Value::String(b64(raw));
        let mut k = Map::new();
        k.insert("did".into(), Value::String(self.did.clone()));
        k.insert(
            "ed25519Seed".into(),
            text(&Zeroizing::new(self.ed25519.seed())[..]),
        );
        k.insert("ed25519PublicKey".into(), text(&self.ed25519.public_key()));
        if let Some(pair) = &self.mldsa44 {
            let secret = Zeroizing::new(pair.secret_key());
            k.insert("mldsa44SecretKey".into(), text(&secret[..]));
            k.insert("mldsa44PublicKey".into(), text(&pair.public_key()));
        }
        if let Some(pair) = &self.slhdsa128 {
            let secret = Zeroizing::new(pair.secret_key());
            k.insert("slhdsa128SecretKey".into(), text(&secret[..]));
            k.insert("slhdsa128PublicKey".into(), text(&pair.public_key()));
        }
        if let Some(other) = &self.other {
            k.insert("other".into(), other.clone());
        }
        Value::Object(k)
    }

    /// Whether this identity holds a key for `suite`.
    pub(crate) fn holds(&self, suite: &str) -> bool {
        match suite {
            MLDSA44_SUITE => self.mldsa44.is_some(),
            SLHDSA128_SUITE => self.slhdsa128.is_some(),
            _ => false,
        }
    }
}

/// The public keys of an identity: `K` without its secrets, as a verifier
/// knows it.
pub(crate) struct PublicKeys {
    pub(crate) did: String,
    pub(crate) ed25519: Vec<u8>,
    pub(crate) mldsa44: Option<Vec<u8>>,
    pub(crate) slhdsa128: Option<Vec<u8>>,
}

impl PublicKeys {
    /// Read `K` without its secrets. A secret member is refused, so no key is
    /// handed around where none is needed.
    pub(crate) fn read(value: &Value, what: &str) -> Result<Self> {
        let m = fields(value, what, &PUBLIC_KEY_MEMBERS)?;
        let did = checked_did(m, what)?;
        let ed25519 = bytes_member(m, what, "ed25519PublicKey", ED25519_PUBLIC_LEN)?
            .ok_or_else(|| bad(format!("{what}.ed25519PublicKey is missing")))?;
        strict_verifying_key(&ed25519).map_err(|_| {
            bad(format!(
                "{what}.ed25519PublicKey is not a usable Ed25519 key"
            ))
        })?;
        if did_key_mismatch(&did, &ed25519).is_some() {
            return Err(bad(format!(
                "{what}: the did:key does not belong to this key"
            )));
        }
        Ok(PublicKeys {
            did,
            ed25519: ed25519.to_vec(),
            mldsa44: bytes_member(m, what, "mldsa44PublicKey", MLDSA44_PUBLIC_LEN)?
                .map(|k| k.to_vec()),
            slhdsa128: bytes_member(m, what, "slhdsa128PublicKey", SLHDSA128_PUBLIC_LEN)?
                .map(|k| k.to_vec()),
        })
    }
}

/// A list of post-quantum suite names, each once.
fn suite_list(value: &Value, what: &str) -> Result<Vec<&'static str>> {
    let wrong = || bad(format!("{what} {SUITES_TEXT}"));
    let mut out: Vec<&'static str> = Vec::new();
    for name in value.as_array().ok_or_else(wrong)? {
        let suite = match name.as_str() {
            Some(MLDSA44_SUITE) => MLDSA44_SUITE,
            Some(SLHDSA128_SUITE) => SLHDSA128_SUITE,
            _ => return Err(wrong()),
        };
        if out.contains(&suite) {
            return Err(wrong());
        }
        out.push(suite);
    }
    Ok(out)
}

/// The suites a post-quantum signature uses: `true` for the ML-DSA-44 key,
/// and the SLH-DSA key too when the identity holds one, or a list of suite
/// names, each held. Never a key made up on the spot, which no verifier could
/// know.
/// How to give an identity a post-quantum key, in every language: the
/// identity's own call, then save it so the next run has the same key.
const ADD_KEY: &str = "Add one with the identity's addPostQuantumKey (AddPostQuantumKey in \
     Go and .NET, add_post_quantum_key in Python, Rust and C++), then save the identity so the \
     next run has the same key";

pub(crate) fn post_quantum_suites(value: &Value, keys: &Keys) -> Result<Vec<&'static str>> {
    // A DID with unusual characters is not repeated. The way to add a key
    // is the identity's own call, which works for an identity in memory, in
    // a key file or in a keyring alike.
    let shown = sign_request::shown_did(&keys.did);
    let none_held = || {
        bad(format!(
            "{shown} holds no post-quantum key, so it cannot sign with one. {ADD_KEY}"
        ))
    };
    let suites = match value {
        Value::Bool(true) if !keys.holds(MLDSA44_SUITE) => return Err(none_held()),
        Value::Bool(true) => {
            return Ok([MLDSA44_SUITE, SLHDSA128_SUITE]
                .into_iter()
                .filter(|s| keys.holds(s))
                .collect())
        }
        Value::Array(names) if names.is_empty() => {
            return Err(bad(format!("suites {SUITES_TEXT}")))
        }
        Value::Array(_) => suite_list(value, "suites")?,
        _ => {
            return Err(bad(
                "postQuantum must be true, false, or a list of post-quantum suites",
            ))
        }
    };
    if suites.contains(&SLHDSA128_SUITE) && !keys.holds(SLHDSA128_SUITE) {
        return Err(bad(format!(
            "{shown} holds no SLH-DSA-SHA2-128s key, so it cannot sign with one. \
             {ADD_KEY}, with the suite {SLHDSA128_SUITE}"
        )));
    }
    if suites.contains(&MLDSA44_SUITE) && !keys.holds(MLDSA44_SUITE) {
        return Err(none_held());
    }
    Ok(suites)
}

// ---------------------------------------------------------------------------
// create, load, addKey, publicKey
// ---------------------------------------------------------------------------

/// The did:web DID of a domain, as the reference makes it: `did:web:` and the
/// domain. A domain that does not make a did:web DID is refused.
fn did_for_domain(domain: &str) -> Result<String> {
    if domain.starts_with("did:") {
        return Err(bad(
            "give the domain alone, such as agent.example.com, not a DID",
        ));
    }
    let did = format!("did:web:{domain}");
    parse_did_web(&did)
        .map_err(|_| bad("the domain is not a domain name, such as agent.example.com"))?;
    Ok(did)
}

/// `{"domain", "postQuantumSuites"}` to `{"keys"}`: a new identity. With a
/// domain it is `did:web:<domain>`, else a did:key. It gets a post-quantum key
/// for each suite named.
fn create_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = fields(
        request,
        "the request",
        &["fn", "domain", "postQuantumSuites"],
    )?;
    let suites = match given(m, "postQuantumSuites") {
        None => Vec::new(),
        Some(v) => suite_list(v, "postQuantumSuites")?,
    };
    let ed25519 = Ed25519KeyPair::generate()?;
    let did = match text(m, "the request", "domain")? {
        None | Some("") => ed25519.did_key(),
        Some(domain) => did_for_domain(domain)?,
    };
    let keys = Keys {
        did,
        ed25519,
        mldsa44: match suites.contains(&MLDSA44_SUITE) {
            true => Some(MlDsa44KeyPair::generate()?),
            false => None,
        },
        slhdsa128: match suites.contains(&SLHDSA128_SUITE) {
            true => Some(SlhDsa128KeyPair::generate()?),
            false => None,
        },
        other: None,
    };
    Ok(answer_with("keys", keys.to_json()))
}

/// `{"keys"}` to `{"keys"}`. Every public half is worked out again and
/// compared, and a did:key must be the key's own.
fn load_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = fields(request, "the request", &["fn", "keys"])?;
    let keys = Keys::read(m.get("keys").unwrap_or(&Value::Null))?;
    Ok(answer_with("keys", keys.to_json()))
}

/// `{"keys", "suite"}` to `{"keys"}` with a new key for the suite. It never
/// replaces a key: an identity that holds one for the suite is refused. An
/// SLH-DSA key comes after the ML-DSA-44 key, as a saved identity file
/// lists them in that order.
fn add_key_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let m = fields(request, "the request", &["fn", "keys", "suite"])?;
    let mut keys = Keys::read(m.get("keys").unwrap_or(&Value::Null))?;
    let (suite, name) = match text(m, "the request", "suite")? {
        Some(MLDSA44_SUITE) => (MLDSA44_SUITE, "ML-DSA-44"),
        Some(SLHDSA128_SUITE) => (SLHDSA128_SUITE, "SLH-DSA-SHA2-128s"),
        _ => {
            return Err(bad(format!(
                "suite is {MLDSA44_SUITE} or {SLHDSA128_SUITE}"
            )))
        }
    };
    let shown = sign_request::shown_did(&keys.did);
    if keys.holds(suite) {
        return Err(bad(format!(
            "{shown} already holds an {name} key. A key is never replaced, because what \
             was signed with it must still verify"
        )));
    }
    if suite == SLHDSA128_SUITE && !keys.holds(MLDSA44_SUITE) {
        return Err(bad(format!(
            "{shown} holds no ML-DSA-44 key yet. Add that one first"
        )));
    }
    match suite {
        MLDSA44_SUITE => keys.mldsa44 = Some(MlDsa44KeyPair::generate()?),
        _ => keys.slhdsa128 = Some(SlhDsa128KeyPair::generate()?),
    }
    Ok(answer_with("keys", keys.to_json()))
}

/// The DER form of an Ed25519 public key (SubjectPublicKeyInfo) before its
/// 32 bytes: a sequence, the Ed25519 algorithm, a bit string of 33 bytes.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The 32 bytes of an Ed25519 public key in DER (SubjectPublicKeyInfo),
/// which is what a cloud key service hands out. Nothing else is read.
fn from_der(der: &[u8]) -> Result<Vec<u8>> {
    match der.strip_prefix(&ED25519_SPKI_PREFIX[..]) {
        Some(raw) if raw.len() == ED25519_PUBLIC_LEN => Ok(raw.to_vec()),
        _ => Err(bad("this is not an Ed25519 public key in DER")),
    }
}

/// The DER inside a PEM text labelled `PUBLIC KEY`.
fn from_pem(text: &str) -> Result<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
    const END: &str = "-----END PUBLIC KEY-----";
    let body = text
        .trim()
        .strip_prefix(BEGIN)
        .and_then(|rest| rest.strip_suffix(END))
        .ok_or_else(|| match text.contains("PRIVATE KEY") {
            true => bad("this is a private key: give the public key only"),
            false => bad("this PEM text is not a public key"),
        })?;
    let joined: String = body.split(['\r', '\n']).map(str::trim).collect();
    if joined.contains(|c: char| c.is_whitespace() || c == '-') {
        return Err(bad("this PEM text is not a public key"));
    }
    from_der(&decode_b64(&joined, "the PEM text")?)
}

/// The 32 bytes of an Ed25519 public key in a JWK. A JWK that holds the
/// private key too is refused.
fn from_jwk(text: &str) -> Result<Vec<u8>> {
    let jwk = parse_json_no_duplicates(text).map_err(|_| bad("this JWK is not JSON"))?;
    if jwk.get("d").is_some() {
        return Err(bad(
            "this JWK holds a private key: give the public key only",
        ));
    }
    match key_entry_from_json(&jwk) {
        KeyEntry::Ed25519(raw) => Ok(raw),
        KeyEntry::Unusable => Err(bad("this JWK is not an Ed25519 public key")),
    }
}

/// `{"text": a Multikey, a JWK or PEM}` or `{"derB64"}` to `{"publicKey"}`,
/// the 32 bytes of the Ed25519 key in standard base64.
fn public_key_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let what = "the request";
    let m = fields(request, what, &["fn", "text", "derB64"])?;
    let raw = match (text(m, what, "text")?, text(m, what, "derB64")?) {
        (Some(_), Some(_)) => return Err(bad("give text or derB64, not both")),
        (None, None) => return Err(bad("give text or derB64")),
        (None, Some(der)) => from_der(&decode_b64(der, "derB64")?)?,
        (Some(t), None) => {
            let t = t.trim();
            if t.starts_with('z') && !t.contains(char::is_whitespace) {
                let key = multikey::decode(t).map_err(|_| bad("this Multikey cannot be read"))?;
                if key.algorithm != "Ed25519" {
                    return Err(bad(format!(
                        "this Multikey is an {} key, not an Ed25519 key",
                        key.algorithm
                    )));
                }
                key.raw_key
            } else if t.starts_with('{') {
                from_jwk(t)?
            } else if t.starts_with("-----BEGIN") {
                from_pem(t)?
            } else {
                return Err(bad("give the key as a Multikey (z...), a JWK, or PEM text"));
            }
        }
    };
    strict_verifying_key(&raw).map_err(|_| bad("this is not a usable Ed25519 public key"))?;
    Ok(json!({ "publicKey": b64(&raw) }))
}
