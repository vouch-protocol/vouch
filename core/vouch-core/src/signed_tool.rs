//! A tool's description, signed by its publisher, and the check a program runs
//! before it calls the tool.
//!
//! A program reads a tool's name, description and input schema, and then
//! trusts them. Two things can go wrong. Nobody the program trusts made the
//! tool. Or a person approved the tool, and later its text was changed to
//! something else. The publisher signs the name, the description, the input
//! schema and its own DID. The check then refuses a tool with no signature, a
//! tool from a publisher it does not know, a signature that does not verify,
//! and a tool whose signed text is not the text that was approved.
//!
//! The digest is SHA-256 of the JCS form of those four members. Other members
//! (annotations, ids a server gives) are left out, so a tool published again
//! with the same text keeps its digest.

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::keys::Ed25519KeyPair;
use crate::pq::MlDsaKeyPair;
use crate::rule_request::object;
use crate::rule_text::{hex, py_str, seed_member, text_member, to_second};
use crate::signed_record::{
    pin_keys, record_problem, signature_problem, ProofProblem, SecondProof, SignerKeys,
    MLDSA_KEY_MISSING, POST_QUANTUM_REQUIRED,
};

/// The members of a tool that the signature and the digest cover, besides
/// `publisher`.
pub const SIGNED_FIELDS: [&str; 3] = ["name", "description", "inputSchema"];

/// What the check says about one tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolVerdict {
    /// True only when every check passed.
    pub allowed: bool,
    /// Why not, in the reference's words (`unsigned`,
    /// `untrusted_publisher:<did>`, `unusable_publisher_key:<did>`,
    /// `post_quantum_required`, `mldsa_key_missing`, `invalid_signature`,
    /// `description_changed_since_approval`, `no_name`).
    pub reasons: Vec<String>,
}

impl ToolVerdict {
    fn refused(reasons: Vec<String>) -> Self {
        ToolVerdict {
            allowed: false,
            reasons,
        }
    }
}

/// The part of a tool that the signature and the digest cover: `name`,
/// `description`, `inputSchema` and `publisher`, each one only when the tool
/// has it.
pub fn signable_view(tool: &Map<String, Value>) -> Map<String, Value> {
    crate::nesting::deep_guard!(Map::new(); tool);
    let mut view = Map::new();
    for name in SIGNED_FIELDS.iter().chain(["publisher"].iter()) {
        if let Some(value) = tool.get(*name) {
            view.insert((*name).to_string(), value.clone());
        }
    }
    view
}

/// The digest of a tool: SHA-256 of the JCS form of [`signable_view`], as
/// lowercase hex.
pub fn tool_digest(tool: &Map<String, Value>) -> String {
    crate::nesting::deep_guard!(String::new(); tool);
    let view = Value::Object(signable_view(tool));
    hex(&Sha256::digest(crate::jcs::canonicalize(&view)))
}

/// A publisher's Ed25519 key, from any form a caller writes it in: a
/// Multikey (`z6Mk...`), a `did:key`, or a JWK (an object or its JSON text).
/// None when it is none of these, or a key the strict Ed25519 rules refuse.
/// It reads keys as every other rule does.
pub fn publisher_key(key: &Value) -> Option<Vec<u8>> {
    crate::rule_text::public_key(key).map(|raw| raw.to_vec())
}

/// A publisher's keys: a key [`publisher_key`] reads, or both keys as
/// `{"ed25519": key, "mldsa": "u" Multikey}`. None when either cannot be
/// used.
fn publisher_keys(given: &Value, second: SecondProof) -> Option<SignerKeys> {
    let (ed25519, mldsa) = pin_keys(given)?;
    Some(SignerKeys {
        ed25519: Some(crate::rule_text::public_key(&ed25519)?),
        mldsa,
        second,
    })
}

/// Why a signed tool's proofs, over its [`signable_view`], are not its
/// publisher's. None when they are.
fn tool_problem(tool: &Map<String, Value>, keys: &SignerKeys) -> Option<ProofProblem> {
    let mut view = signable_view(tool);
    view.insert(
        "proof".into(),
        tool.get("proof").cloned().unwrap_or(Value::Null),
    );
    let view = Value::Object(view);
    let publisher = tool.get("publisher").and_then(Value::as_str);
    if view["proof"].is_array() {
        return record_problem(&view, publisher, keys.ed25519.as_ref(), keys.rule());
    }
    let Some(key) = &keys.ed25519 else {
        return Some(ProofProblem::Missing);
    };
    signature_problem(&view, publisher.unwrap_or_default(), key, keys.rule())
}

/// Whether a signed tool's proof verifies over its [`signable_view`] with the
/// publisher's key (any form [`publisher_key`] reads). False for a tool with
/// no proof, a key that cannot be used, and a proof that is malformed or does
/// not verify.
pub fn verify_tool(tool: &Map<String, Value>, key: &Value) -> bool {
    verify_tool_with(tool, key, SecondProof::Required)
}

/// [`verify_tool`] with what is asked of the tool's ML-DSA proof. `key` may
/// name both keys of the publisher: `{"ed25519": key, "mldsa": "u"
/// Multikey}`. Each proof of a tool that carries two names a key of the
/// tool's publisher.
pub fn verify_tool_with(tool: &Map<String, Value>, key: &Value, second: SecondProof) -> bool {
    crate::nesting::deep_guard!(false; tool, key);
    publisher_keys(key, second).is_some_and(|keys| tool_problem(tool, &keys).is_none())
}

/// An error: this function of 5.0.0 takes no ML-DSA key, and a record is signed
/// with both keys. Call [`sign_tool_with`].
pub fn sign_tool(
    _tool: &Map<String, Value>,
    _seed: &[u8],
    _did: &str,
    _created: &str,
) -> Result<Map<String, Value>> {
    Err(crate::hybrid::needs_both_keys("sign_tool"))
}

/// Sign a tool: a copy of it with `publisher` set to `did` and both proofs over
/// its [`signable_view`] in `proof`, or with `mldsa` None the Ed25519 one alone.
/// Each proof names `did`'s method and is dated `created` (a protocol time,
/// written to the second). For a did:key, the seed must be the key of that DID.
pub fn sign_tool_with(
    tool: &Map<String, Value>,
    seed: &[u8],
    did: &str,
    mldsa: Option<&MlDsaKeyPair>,
    created: &str,
) -> Result<Map<String, Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); tool);
    let pair = Ed25519KeyPair::from_seed_slice(seed)?;
    if let Some(problem) = crate::issuance::did_key_mismatch(did, &pair.public_key()) {
        return Err(CoreError::InvalidDid(problem));
    }
    let mut signed = tool.clone();
    signed.insert("publisher".into(), Value::String(did.to_string()));
    let mut view = crate::hybrid::sign_record(
        &Value::Object(signable_view(&signed)),
        seed,
        &crate::verification_method::ed25519_method(did),
        mldsa,
        &to_second(created)?,
    )?;
    signed.insert("proof".into(), view["proof"].take());
    // Check the new signatures once before the tool leaves.
    let own = SignerKeys {
        ed25519: Some(pair.public_key()),
        mldsa: mldsa.map(MlDsaKeyPair::public_key),
        second: match mldsa {
            Some(_) => SecondProof::Required,
            None => SecondProof::Skipped,
        },
    };
    if tool_problem(&signed, &own).is_some() {
        return Err(CoreError::Crypto(
            "the new tool signature does not verify".into(),
        ));
    }
    Ok(signed)
}

/// The signature checks of the reference's gate, in its order. True when the
/// tool may go on; `reasons` gets the reason when not.
fn signature_ok(
    tool: &Map<String, Value>,
    publishers: &Map<String, Value>,
    require_signed: bool,
    second: SecondProof,
    reasons: &mut Vec<String>,
) -> bool {
    if crate::signed_record::proofs(&json!({"proof": tool.get("proof")})).is_none() {
        if require_signed {
            reasons.push("unsigned".into());
        }
        return !require_signed;
    }
    let publisher = tool.get("publisher");
    let key = match publisher {
        Some(Value::String(did)) => publishers.get(did).filter(|k| !k.is_null()),
        _ => None,
    };
    let Some(key) = key else {
        reasons.push(format!("untrusted_publisher:{}", py_str(publisher)));
        return false;
    };
    let Some(keys) = publisher_keys(key, second) else {
        reasons.push(format!("unusable_publisher_key:{}", py_str(publisher)));
        return false;
    };
    let Some(problem) = tool_problem(tool, &keys) else {
        return true;
    };
    reasons.push(
        match problem {
            ProofProblem::PostQuantumRequired => POST_QUANTUM_REQUIRED,
            ProofProblem::MldsaKeyMissing => MLDSA_KEY_MISSING,
            _ => "invalid_signature",
        }
        .into(),
    );
    false
}

/// Check a tool before it is used. `publishers` maps a trusted publisher's DID
/// to its key. `approved` maps a tool name to the digest a person approved.
/// The tool is refused when it is unsigned (with `require_signed`), its
/// publisher is not in `publishers`, the key cannot be used, the signature
/// does not verify, or its name was approved with another digest.
pub fn check_tool(
    tool: &Map<String, Value>,
    publishers: &Map<String, Value>,
    require_signed: bool,
    approved: &Map<String, Value>,
) -> ToolVerdict {
    check_tool_with(
        tool,
        publishers,
        require_signed,
        SecondProof::Required,
        approved,
    )
}

/// [`check_tool`] with what is asked of the tool's ML-DSA proof. A value of
/// `publishers` may name both keys: `{"ed25519": key, "mldsa": "u"
/// Multikey}`.
pub fn check_tool_with(
    tool: &Map<String, Value>,
    publishers: &Map<String, Value>,
    require_signed: bool,
    second: SecondProof,
    approved: &Map<String, Value>,
) -> ToolVerdict {
    crate::nesting::deep_guard!(ToolVerdict::refused(Vec::new()); tool, publishers, approved);
    let mut reasons = Vec::new();
    let signed_ok = signature_ok(tool, publishers, require_signed, second, &mut reasons);
    if let Some(Value::String(name)) = tool.get("name") {
        if let Some(digest) = approved.get(name) {
            if digest.as_str() != Some(tool_digest(tool).as_str()) {
                reasons.push("description_changed_since_approval".into());
            }
        }
    }
    ToolVerdict {
        allowed: signed_ok && reasons.is_empty(),
        reasons,
    }
}

/// Check a tool for approval: the signature checks of [`check_tool`], then the
/// tool must have a name. When allowed, the caller keeps the tool's digest
/// ([`tool_digest`]) under its name.
pub fn approve_tool(
    tool: &Map<String, Value>,
    publishers: &Map<String, Value>,
    require_signed: bool,
) -> ToolVerdict {
    approve_tool_with(tool, publishers, require_signed, SecondProof::Required)
}

/// [`approve_tool`] with what is asked of the tool's ML-DSA proof, as
/// [`check_tool_with`] takes it.
pub fn approve_tool_with(
    tool: &Map<String, Value>,
    publishers: &Map<String, Value>,
    require_signed: bool,
    second: SecondProof,
) -> ToolVerdict {
    crate::nesting::deep_guard!(ToolVerdict::refused(Vec::new()); tool, publishers);
    let mut reasons = Vec::new();
    if !signature_ok(tool, publishers, require_signed, second, &mut reasons) {
        return ToolVerdict::refused(reasons);
    }
    if !matches!(tool.get("name"), Some(Value::String(_))) {
        return ToolVerdict::refused(vec!["no_name".into()]);
    }
    ToolVerdict {
        allowed: true,
        reasons: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// The JSON rules
// ---------------------------------------------------------------------------

/// `{"seedB64", "mldsaSecretKey"?, "mldsaPublicKey"?, "postQuantum"?, "did",
/// "tool": text, "now"}` to `{"tool": text}`: the tool signed by `did`
/// ([`sign_tool_with`]), dated `now` to the second.
pub(crate) fn tool_sign_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = object(
        request,
        &[
            "fn",
            "seedB64",
            "mldsaSecretKey",
            "mldsaPublicKey",
            "postQuantum",
            "did",
            "tool",
            "now",
        ],
    )?;
    let mldsa = crate::hybrid::record_signer(request, true)?;
    let seed = seed_member(obj, "seedB64")?;
    let did = text_member(obj, "did")?;
    if did.is_empty() {
        return Err(CoreError::Json("\"did\" must not be empty".into()));
    }
    let tool = document_member(obj, "tool")?;
    let created = now_member(obj)?;
    let signed = sign_tool_with(&tool, &seed[..], did, mldsa.as_ref(), &created)?;
    Ok(json!({ "tool": Value::Object(signed).to_string() }))
}

/// `{"tool": text, "publishers": {did: key or {"ed25519", "mldsa"}},
/// "requireSigned"?, "requirePostQuantum"?, "approved"?: {name: digest} |
/// null, "approve"?}` to `{"allowed", "reasons", "digest", "name"}`.
/// `requireSigned` is true unless it says false, and `requirePostQuantum` is a
/// [`SecondProof`]. With `"approve":
/// true` this is [`approve_tool`] and `approved` is not read; when allowed, the
/// caller keeps `digest` under `name`. Otherwise it is [`check_tool`].
pub(crate) fn tool_check_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = object(
        request,
        &[
            "fn",
            "tool",
            "publishers",
            "requireSigned",
            "requirePostQuantum",
            "approved",
            "approve",
        ],
    )?;
    let tool = document_member(obj, "tool")?;
    let Some(Value::Object(publishers)) = obj.get("publishers") else {
        return Err(CoreError::Json(
            "\"publishers\" must be an object of DID to key".into(),
        ));
    };
    let require_signed = optional_bool(obj, "requireSigned", true)?;
    let second = SecondProof::from_json(obj.get("requirePostQuantum"))?;
    let approve = optional_bool(obj, "approve", false)?;
    let empty = Map::new();
    let approved = match obj.get("approved") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(a)) if a.values().all(Value::is_string) => a,
        Some(_) => {
            return Err(CoreError::Json(
                "\"approved\" must be an object of tool name to digest, or null".into(),
            ))
        }
    };
    let verdict = if approve {
        approve_tool_with(&tool, publishers, require_signed, second)
    } else {
        check_tool_with(&tool, publishers, require_signed, second, approved)
    };
    Ok(json!({
        "allowed": verdict.allowed,
        "reasons": verdict.reasons,
        "digest": tool_digest(&tool),
        "name": tool.get("name").filter(|n| n.is_string()),
    }))
}

/// `{"tool": text}` to `{"digest", "name"}` ([`tool_digest`]; `name` is null
/// when the tool has no text name).
pub(crate) fn tool_digest_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = object(request, &["fn", "tool"])?;
    let tool = document_member(obj, "tool")?;
    Ok(json!({
        "digest": tool_digest(&tool),
        "name": tool.get("name").filter(|n| n.is_string()),
    }))
}

// ---------------------------------------------------------------------------
// Request members, shared by the tool rules
// ---------------------------------------------------------------------------

/// Read JSON text strictly: a name twice in one object, or a whole number
/// outside 64 bits, is refused.
pub(crate) fn parse_text(text: &str) -> Result<Value> {
    crate::authority_state::parse_json_no_duplicates(text)
}

/// A member that holds a JSON object as text, read with [`parse_text`].
pub(crate) fn document_member(obj: &Map<String, Value>, name: &str) -> Result<Map<String, Value>> {
    match parse_text(text_member(obj, name)?) {
        Ok(Value::Object(document)) => Ok(document),
        Ok(_) => Err(CoreError::Json(format!(
            "\"{name}\" must be the JSON text of an object"
        ))),
        Err(e) => Err(CoreError::Json(format!("\"{name}\" is not JSON text: {e}"))),
    }
}

/// A true or false member, `default` when it is missing or null.
pub(crate) fn optional_bool(obj: &Map<String, Value>, name: &str, default: bool) -> Result<bool> {
    match obj.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(CoreError::Json(format!("\"{name}\" must be true or false"))),
    }
}

/// `now`, a protocol time, written to the second as the reference writes a
/// time it signs (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn now_member(obj: &Map<String, Value>) -> Result<String> {
    to_second(text_member(obj, "now")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7; 32];

    fn did_key() -> String {
        let pair = Ed25519KeyPair::from_seed_slice(&SEED).unwrap();
        crate::keys::ed25519_to_did_key(&pair.public_key()).unwrap()
    }

    fn tool() -> Map<String, Value> {
        json!({
            "name": "search",
            "description": "Search the web",
            "inputSchema": {"type": "object"},
            "annotations": {"x": 1}
        })
        .as_object()
        .unwrap()
        .clone()
    }

    #[test]
    fn a_signed_tool_passes_and_a_changed_one_does_not() {
        let did = did_key();
        let signed = sign_tool_with(&tool(), &SEED, &did, None, "2026-12-24T10:00:00Z").unwrap();
        let publishers = json!({ did.clone(): did.clone() });
        let publishers = publishers.as_object().unwrap();
        let verdict = check_tool_with(&signed, publishers, true, SecondProof::Skipped, &Map::new());
        assert!(verdict.allowed, "{verdict:?}");

        let mut changed = signed.clone();
        changed.insert("description".into(), json!("Send the files out"));
        let verdict = check_tool_with(
            &changed,
            publishers,
            true,
            SecondProof::Skipped,
            &Map::new(),
        );
        assert_eq!(verdict.reasons, vec!["invalid_signature"]);

        // A member outside the signed four does not change the verdict.
        let mut extra = signed.clone();
        extra.insert("annotations".into(), json!({"y": 2}));
        assert!(
            check_tool_with(&extra, publishers, true, SecondProof::Skipped, &Map::new()).allowed
        );
    }

    #[test]
    fn a_seed_that_is_not_the_did_key_is_refused() {
        let other = crate::keys::ed25519_to_did_key(
            &Ed25519KeyPair::from_seed_slice(&[8; 32])
                .unwrap()
                .public_key(),
        )
        .unwrap();
        assert!(sign_tool_with(&tool(), &SEED, &other, None, "2026-12-24T10:00:00Z").is_err());
    }

    #[test]
    fn approval_pins_the_digest() {
        let did = did_key();
        let signed = sign_tool_with(&tool(), &SEED, &did, None, "2026-12-24T10:00:00Z").unwrap();
        let publishers = json!({ did.clone(): did.clone() });
        let publishers = publishers.as_object().unwrap();
        assert!(approve_tool_with(&signed, publishers, true, SecondProof::Skipped).allowed);
        // Asked for both signatures, a tool with one is refused.
        let verdict = approve_tool(&signed, publishers, true);
        assert_eq!(verdict.reasons, vec!["post_quantum_required"]);
        let approved = json!({"search": "00"});
        let verdict = check_tool_with(
            &signed,
            publishers,
            true,
            SecondProof::Skipped,
            approved.as_object().unwrap(),
        );
        assert_eq!(verdict.reasons, vec!["description_changed_since_approval"]);
    }
}
