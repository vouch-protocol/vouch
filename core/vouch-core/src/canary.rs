//! The canary: a secret made for each heartbeat, promised in one and shown
//! in the next.
//!
//! An agent makes a fresh secret of 32 random bytes for each heartbeat and
//! sends only its commitment (the SHA-256 of the bytes). The next heartbeat
//! shows the secret itself (its reveal). A validator checks that the reveal
//! opens the commitment it saw last. So a heartbeat that never came cannot be
//! covered up later, and a second sender who has only the agent's key breaks
//! the chain at once (Specification 11.7).
//!
//! On the wire both values are "u" and 43 base64url characters: 32 bytes in
//! multibase base64url with no padding, in their one canonical spelling.
//!
//! This follows `vouch/heartbeat/canary.py` (the reference).

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::rule_request::object;

/// How many random bytes a canary secret holds.
pub const SECRET_BYTES: usize = 32;
/// How long a canary value is on the wire: "u" and 43 characters.
pub const VALUE_LENGTH: usize = 44;
const BODY_LENGTH: usize = VALUE_LENGTH - 1;
const OPS: &str = "\"op\" must be one of: check, verifyReveal, observe";

fn refuse(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

fn is_letter(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

/// The 32 bytes a canary value carries, or None when it is not one. Only the
/// canonical spelling is read: the unused bits of the last character must be
/// zero. The bytes are wiped when they are dropped.
fn decode(text: &str) -> Option<Zeroizing<[u8; SECRET_BYTES]>> {
    let body = text.strip_prefix('u')?;
    if body.len() != BODY_LENGTH || !body.bytes().all(is_letter) {
        return None;
    }
    let mut raw = Zeroizing::new([0u8; SECRET_BYTES]);
    match URL_SAFE_NO_PAD.decode_slice(body, &mut raw[..]) {
        Ok(SECRET_BYTES) => Some(raw),
        _ => None,
    }
}

/// 32 bytes as a canary value. The text is written into a buffer of its
/// final size, so no copy of it is left behind.
fn encode(raw: &[u8; SECRET_BYTES]) -> Zeroizing<String> {
    let mut letters = Zeroizing::new([0u8; BODY_LENGTH]);
    let written = URL_SAFE_NO_PAD
        .encode_slice(raw, &mut letters[..])
        .unwrap_or(0);
    let mut out = Zeroizing::new(String::with_capacity(VALUE_LENGTH));
    out.push('u');
    out.push_str(core::str::from_utf8(&letters[..written]).unwrap_or_default());
    out
}

/// Python's name for the type of a JSON value, as the reference's messages
/// write it.
fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Number(n) if n.is_f64() => "float",
        Value::Number(_) => "int",
        Value::String(_) => "str",
        Value::Array(_) => "list",
        Value::Object(_) => "dict",
    }
}

/// Why `value` is not a canary value, in the reference's words, or None when
/// it is one. `name` says which value it is.
pub fn value_problem(value: &Value, name: &str) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); value);
    let Some(text) = value.as_str() else {
        return Some(format!(
            "{name} must be a string, not {}",
            type_name(value)
        ));
    };
    let body = text.strip_prefix('u').unwrap_or("");
    if body.len() != BODY_LENGTH || !body.bytes().all(is_letter) {
        return Some(format!(
            "{name} must be 'u' and 43 base64url characters (32 bytes, multibase)"
        ));
    }
    if decode(text).is_none() {
        return Some(format!("{name} is not in its canonical base64url form"));
    }
    None
}

/// A new secret: 32 random bytes, written as a canary value. The text is
/// wiped when it is dropped.
pub fn new_secret() -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new([0u8; SECRET_BYTES]);
    crate::random::fill(&mut raw[..])
        .map_err(|e| CoreError::Crypto(format!("no random bytes for a canary secret: {e}")))?;
    Ok(encode(&raw))
}

/// The commitment to a secret, for the heartbeat before the one that shows
/// it: the SHA-256 of its 32 bytes, as a canary value. The secret must be a
/// canary value, and the error never quotes it.
pub fn commitment(secret: &str) -> Result<String> {
    let raw = decode(secret).ok_or_else(|| {
        refuse("a canary secret must be 'u' and 43 base64url characters (32 bytes, multibase)")
    })?;
    let digest: [u8; SECRET_BYTES] = Sha256::digest(&raw[..]).into();
    Ok(encode(&digest).to_string())
}

/// Two texts compared in a time that depends on their length only.
fn same_text(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Whether `revealed` opens `prior_commitment`, the commitment the heartbeat
/// before carried. A reveal that is not a canary value is an error, and so is
/// an empty commitment. (The reference also hashes a reveal of another
/// length; it then answers no as well.)
pub fn verify_reveal(revealed: &str, prior_commitment: &str) -> Result<bool> {
    if revealed.is_empty() {
        return Err(refuse("revealed value is required"));
    }
    if prior_commitment.is_empty() {
        return Err(refuse("prior_commitment is required"));
    }
    if let Some(problem) = value_problem(&Value::String(revealed.to_string()), "reveal") {
        return Err(refuse(problem));
    }
    let expected = commitment(revealed)?;
    Ok(same_text(&expected, prior_commitment))
}

/// What a validator keeps of one canary chain: the commitment it saw last,
/// whether the next heartbeat must reveal it, and whether the chain broke.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifierState {
    pub last_commitment: Option<String>,
    pub expecting_reveal: bool,
    pub broken: bool,
}

impl VerifierState {
    /// The state as JSON: `{lastCommitment, expectingReveal, broken}`.
    pub fn to_json(&self) -> Value {
        json!({
            "lastCommitment": self.last_commitment,
            "expectingReveal": self.expecting_reveal,
            "broken": self.broken,
        })
    }

    /// The state from the form [`Self::to_json`] writes. Null is a new chain.
    pub fn from_json(value: &Value) -> Result<Self> {
        crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); value);
        if value.is_null() {
            return Ok(Self::default());
        }
        let members = object(value, &["lastCommitment", "expectingReveal", "broken"])?;
        let flag = |name: &str| match members.get(name) {
            None => Ok(false),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(refuse(format!("verifier.{name} must be true or false"))),
        };
        let last_commitment = match members.get("lastCommitment") {
            None | Some(Value::Null) => None,
            Some(v) => {
                if let Some(problem) = value_problem(v, "verifier.lastCommitment") {
                    return Err(refuse(problem));
                }
                v.as_str().map(str::to_string)
            }
        };
        Ok(Self {
            last_commitment,
            expecting_reveal: flag("expectingReveal")?,
            broken: flag("broken")?,
        })
    }
}

/// One heartbeat seen by a validator: true while the chain holds, with the
/// state to keep. The first heartbeat of a chain may leave out its reveal.
/// Every later one must reveal the secret behind the last commitment. A
/// missing or wrong reveal breaks the chain, and a broken chain stays broken:
/// a right reveal after it does not mend it.
///
/// A value that is not a canary value is an error, found before anything
/// else, as in the reference. The state the caller holds is then kept.
pub fn observe(
    state: &VerifierState,
    commitment: &Value,
    reveal: Option<&Value>,
) -> Result<(bool, VerifierState)> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); commitment, reveal);
    // Python's truth: null, false, 0, "", [] and {} are "no commitment".
    if !crate::grant_chain::truthy(Some(commitment)) {
        return Err(refuse("commitment is required"));
    }
    if let Some(problem) = value_problem(commitment, "commitment") {
        return Err(refuse(problem));
    }
    if let Some(problem) = reveal.and_then(|r| value_problem(r, "reveal")) {
        return Err(refuse(problem));
    }
    let commitment = commitment.as_str().unwrap_or_default();
    let mut next = state.clone();
    if state.broken {
        return Ok((false, next));
    }
    if !state.expecting_reveal {
        next.last_commitment = Some(commitment.to_string());
        next.expecting_reveal = true;
        return Ok((true, next));
    }
    let Some(last) = state.last_commitment.as_deref() else {
        return Err(refuse(
            "verifier state corrupted: expecting reveal but no prior commitment",
        ));
    };
    let opened = reveal
        .and_then(Value::as_str)
        .is_some_and(|r| verify_reveal(r, last).unwrap_or(false));
    if !opened {
        next.broken = true;
        return Ok((false, next));
    }
    next.last_commitment = Some(commitment.to_string());
    Ok((true, next))
}

fn text_member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    members
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| refuse(format!("{name} must be a string")))
}

/// A canary's commitment, and whether a shown secret fits it. A secret that
/// is still secret never comes through here. `{"op": ...}` in:
///
/// * `check` `{value}` -> `{ok, problem}`: whether `value` is a canary value,
///   and why not (null when it is one).
/// * `verifyReveal` `{reveal, commitment}` -> `{matches}`. A reveal that is
///   not a canary value is an error.
/// * `observe` `{verifier?, commitment, reveal?}` -> `{intact, verifier}`:
///   one heartbeat seen by a validator ([`observe`]). `verifier` is the state
///   the last call gave back, or null for a new chain.
pub(crate) fn canary_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let op = request
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| refuse(OPS))?;
    match op {
        "check" => {
            let members = object(request, &["fn", "op", "value"])?;
            let problem = value_problem(members.get("value").unwrap_or(&Value::Null), "value");
            Ok(json!({"ok": problem.is_none(), "problem": problem}))
        }
        "verifyReveal" => {
            let members = object(request, &["fn", "op", "reveal", "commitment"])?;
            let matches = verify_reveal(
                text_member(members, "reveal")?,
                text_member(members, "commitment")?,
            )?;
            Ok(json!({ "matches": matches }))
        }
        "observe" => {
            let members = object(request, &["fn", "op", "verifier", "commitment", "reveal"])?;
            let state = VerifierState::from_json(members.get("verifier").unwrap_or(&Value::Null))?;
            let reveal = members.get("reveal").filter(|r| !r.is_null());
            let (intact, next) = observe(
                &state,
                members.get("commitment").unwrap_or(&Value::Null),
                reveal,
            )?;
            Ok(json!({"intact": intact, "verifier": next.to_json()}))
        }
        _ => Err(refuse(OPS)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "uoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaE";
    const ITS_COMMITMENT: &str = "uUv5glHQ7_U-b5DIdmK3H4jwatiKwuoMOJx0e4cv9eFA";

    #[test]
    fn a_commitment_is_the_hash_of_the_bytes() {
        assert_eq!(commitment(SECRET).unwrap(), ITS_COMMITMENT);
        assert!(verify_reveal(SECRET, ITS_COMMITMENT).unwrap());
        assert!(!verify_reveal(SECRET, &format!("u{}", "A".repeat(43))).unwrap());
        assert!(!verify_reveal(SECRET, "x").unwrap());
        assert!(verify_reveal(SECRET, "").is_err());
        assert!(verify_reveal("", ITS_COMMITMENT).is_err());
        assert!(verify_reveal("uAAAA", ITS_COMMITMENT).is_err());
    }

    #[test]
    fn a_new_secret_is_a_canary_value_and_never_repeats() {
        let a = new_secret().unwrap();
        let b = new_secret().unwrap();
        assert_ne!(*a, *b);
        assert!(value_problem(&Value::String(a.to_string()), "x").is_none());
        let promise = commitment(&a).unwrap();
        assert!(verify_reveal(&a, &promise).unwrap());
        assert!(!promise.contains(&a[1..9]));
    }

    #[test]
    fn only_canary_values_are_secrets_and_errors_never_quote_them() {
        for wrong in [
            "",
            "u",
            "not a canary secret",
            // The unused bits of the last character must be zero.
            "uoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaF",
            // Standard base64 letters are not base64url.
            "u+aGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaE",
            "zoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaE",
            "uoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaE=",
            " uoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaGhoaE",
        ] {
            let e = commitment(wrong).unwrap_err().to_string();
            assert!(wrong.len() < 8 || !e.contains(&wrong[1..8]), "{e}");
        }
    }

    #[test]
    fn the_messages_are_the_reference_messages() {
        let p = |v: Value| value_problem(&v, "canaryCommitment");
        assert_eq!(
            p(json!(5)).unwrap(),
            "canaryCommitment must be a string, not int"
        );
        assert_eq!(
            p(json!(1.5)).unwrap(),
            "canaryCommitment must be a string, not float"
        );
        assert_eq!(
            p(json!(null)).unwrap(),
            "canaryCommitment must be a string, not NoneType"
        );
        assert_eq!(
            p(json!("u")).unwrap(),
            "canaryCommitment must be 'u' and 43 base64url characters (32 bytes, multibase)"
        );
        assert_eq!(
            p(json!(format!("u{}B", "A".repeat(42)))).unwrap(),
            "canaryCommitment is not in its canonical base64url form"
        );
        assert!(p(json!(ITS_COMMITMENT)).is_none());
    }

    #[test]
    fn a_broken_chain_stays_broken() {
        let c0 = json!(ITS_COMMITMENT);
        let (ok, s) = observe(&VerifierState::default(), &c0, None).unwrap();
        assert!(ok && s.expecting_reveal);
        let next = new_secret().unwrap();
        let c1 = json!(commitment(&next).unwrap());
        let (ok, s1) = observe(&s, &c1, Some(&json!(SECRET))).unwrap();
        assert!(ok && !s1.broken);
        assert_eq!(s1.last_commitment.as_deref(), c1.as_str());
        // No reveal: broken.
        let (ok, s2) = observe(&s1, &c0, None).unwrap();
        assert!(!ok && s2.broken);
        // The right reveal afterwards does not mend it.
        let (ok, s3) = observe(&s2, &c0, Some(&json!(next.to_string()))).unwrap();
        assert!(!ok && s3 == s2);
        // A wrong reveal breaks it too.
        let (ok, s4) = observe(&s1, &c0, Some(&json!(SECRET))).unwrap();
        assert!(!ok && s4.broken);
        // A malformed value is an error.
        for empty in [json!(""), json!(null), json!(0), json!([]), json!({})] {
            assert_eq!(
                observe(&s1, &empty, None).unwrap_err().to_string(),
                "json error: commitment is required"
            );
        }
        assert!(observe(&s1, &c0, Some(&json!("u"))).is_err());
        assert!(observe(&s1, &json!(7), None).is_err());
        let corrupt = VerifierState {
            last_commitment: None,
            expecting_reveal: true,
            broken: false,
        };
        assert!(observe(&corrupt, &c0, Some(&json!(SECRET))).is_err());
    }

    #[test]
    fn the_rule_reads_only_its_members() {
        let r = |v: Value| canary_json(&v);
        assert_eq!(
            r(json!({"fn": "canary", "op": "check", "value": SECRET})).unwrap(),
            json!({"ok": true, "problem": null})
        );
        assert!(r(json!({"fn": "canary", "op": "check", "value": 1, "x": 2})).is_err());
        assert!(r(json!({"fn": "canary", "op": "nope"})).is_err());
        assert!(r(json!({"fn": "canary"})).is_err());
        assert!(r(json!({"fn": "canary", "op": "verifyReveal", "reveal": SECRET})).is_err());
        let answer =
            r(json!({"fn": "canary", "op": "observe", "commitment": ITS_COMMITMENT})).unwrap();
        assert_eq!(answer["intact"], json!(true));
        let again = r(json!({"fn": "canary", "op": "observe", "verifier": answer["verifier"],
            "commitment": ITS_COMMITMENT, "reveal": SECRET}))
        .unwrap();
        assert_eq!(again["intact"], json!(true));
        for bad in [
            json!({"broken": 1}),
            json!({"lastCommitment": "x"}),
            json!({"other": true}),
            json!([]),
        ] {
            assert!(r(json!({"fn": "canary", "op": "observe", "verifier": bad,
                "commitment": ITS_COMMITMENT}))
            .is_err());
        }
    }
}
