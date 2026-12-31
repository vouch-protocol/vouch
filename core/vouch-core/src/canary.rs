//! The canary: a secret made for each heartbeat, promised in one and shown
//! in the next.
//!
//! An agent makes a fresh secret of 32 random bytes for each heartbeat and
//! sends only its commitment (the SHA-256 of the bytes). The next heartbeat
//! shows the secret itself (its reveal). A vitals service checks that the reveal
//! opens the commitment it saw last. So a heartbeat that never came cannot be
//! covered up later, and a second sender who has only the agent's key breaks
//! the chain at once (Specification 11.7).
//!
//! On the wire both values are "u" and 43 base64url characters: 32 bytes in
//! multibase base64url with no padding, in their one canonical spelling.
//!
//! This follows `vouch/heartbeat/canary.py` (the reference).

use base64::{
    alphabet,
    engine::{
        general_purpose::{GeneralPurpose, GeneralPurposeConfig, URL_SAFE_NO_PAD},
        DecodePaddingMode,
    },
    Engine,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::behavioral::refuse;
use crate::error::{CoreError, Result};
use crate::merkle::{decode_hash, same_hash};
use crate::rule_request::object;
use crate::time_json::py_type_name;

/// How many random bytes a canary secret holds.
pub const SECRET_BYTES: usize = 32;
/// How long a canary value is on the wire: "u" and 43 characters.
pub const VALUE_LENGTH: usize = 44;
const BODY_LENGTH: usize = VALUE_LENGTH - 1;
const OPS: &str = "\"op\" must be one of: check, verifyReveal, observe";

/// Base64url that also takes a last character whose unused bits are not
/// zero. It is used only to pick the words of a refusal.
const LOOSE: GeneralPurpose = GeneralPurpose::new(
    &alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

/// The 32 bytes a canary secret carries, or None when it is not a canary
/// value. Only the canonical spelling is read: base64url letters, no
/// padding, and the unused bits of the last character zero. It takes the
/// same texts as `lineage::is_canary_value`, and the bytes are wiped when
/// they are dropped. Values that are not secret go through
/// `lineage::is_canary_value` and `merkle::decode_hash` instead.
fn decode(text: &str) -> Option<Zeroizing<[u8; SECRET_BYTES]>> {
    let body = text.strip_prefix('u')?;
    if body.len() != BODY_LENGTH {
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

/// Why `value` is not a canary value, in the reference's words, or None when
/// it is one. `name` says which value it is. Whether it is one is decided by
/// `lineage::is_canary_value`, the rule the heartbeat's shape check uses, so
/// the shape check and the chain check always agree.
pub fn value_problem(value: &Value, name: &str) -> Option<String> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP.into()); value);
    let Some(text) = value.as_str() else {
        return Some(format!(
            "{name} must be a string, not {}",
            py_type_name(value)
        ));
    };
    if crate::lineage::is_canary_value(value) {
        return None;
    }
    let body = text.strip_prefix('u').unwrap_or("");
    if body.len() == BODY_LENGTH && LOOSE.decode(body).is_ok() {
        return Some(format!("{name} is not in its canonical base64url form"));
    }
    Some(format!(
        "{name} must be 'u' and 43 base64url characters (32 bytes, multibase)"
    ))
}

/// A new secret: 32 random bytes, written as a canary value. The text is
/// wiped when it is dropped.
pub fn new_secret() -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new([0u8; SECRET_BYTES]);
    crate::random::fill(&mut raw[..])
        .map_err(|e| CoreError::Crypto(format!("no random bytes for a canary secret: {e}")))?;
    Ok(encode(&raw))
}

/// The SHA-256 of a secret's 32 bytes. The secret must be a canary value,
/// and the error never quotes it.
fn hash_of_secret(secret: &str) -> Result<[u8; SECRET_BYTES]> {
    let raw = decode(secret).ok_or_else(|| {
        refuse("a canary secret must be 'u' and 43 base64url characters (32 bytes, multibase)")
    })?;
    Ok(Sha256::digest(&raw[..]).into())
}

/// The commitment to a secret, for the heartbeat before the one that shows
/// it: the SHA-256 of its 32 bytes, as a canary value. The secret must be a
/// canary value, and the error never quotes it.
pub fn commitment(secret: &str) -> Result<String> {
    Ok(encode(&hash_of_secret(secret)?).to_string())
}

/// Whether `revealed` opens `prior_commitment`, the commitment the heartbeat
/// before carried. A reveal that is not a canary value is an error, and so is
/// an empty commitment.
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
    let expected = hash_of_secret(revealed)?;
    Ok(decode_hash(prior_commitment).is_some_and(|prior| same_hash(&expected, &prior)))
}

/// One step of an agent's canary chain: the commitment to send, and the
/// secret promised last time, shown now (None on the first heartbeat).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryHeartbeat {
    pub commitment: String,
    pub reveal: Option<String>,
}

/// The agent's side of the chain: each step makes a fresh secret, sends its
/// commitment and shows the secret promised the step before. The secret it
/// holds is wiped when it is dropped.
#[derive(Debug, Default)]
pub struct CanaryChain {
    pending: Option<Zeroizing<String>>,
}

impl CanaryChain {
    /// A new chain: its first heartbeat shows no secret.
    pub fn new() -> Self {
        Self::default()
    }

    /// Move the chain one heartbeat on.
    pub fn next_heartbeat(&mut self) -> Result<CanaryHeartbeat> {
        let (step, fresh) = self.peek()?;
        self.keep(fresh);
        Ok(step)
    }

    /// The next step without moving the chain: the step, and the fresh
    /// secret to [`Self::keep`] once the heartbeat was signed. Until then
    /// a heartbeat that failed to sign leaves the chain as it was.
    pub fn peek(&self) -> Result<(CanaryHeartbeat, Zeroizing<String>)> {
        self.peek_with(new_secret()?)
    }

    /// [`Self::peek`] with the fresh secret given (32 random bytes as a
    /// canary value), for a host that makes its own randomness.
    pub fn peek_with(
        &self,
        fresh: Zeroizing<String>,
    ) -> Result<(CanaryHeartbeat, Zeroizing<String>)> {
        let step = CanaryHeartbeat {
            commitment: commitment(&fresh)?,
            reveal: self.pending.as_ref().map(|s| s.to_string()),
        };
        Ok((step, fresh))
    }

    /// Keep `fresh` as the secret the next heartbeat shows.
    pub fn keep(&mut self, fresh: Zeroizing<String>) {
        self.pending = Some(fresh);
    }

    /// True when the next heartbeat shows a secret.
    pub fn has_pending_reveal(&self) -> bool {
        self.pending.is_some()
    }
}

/// What a vitals service keeps of one canary chain: the commitment it saw last,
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

    /// The state from the form [`Self::to_json`] writes. Null is a new
    /// chain. Any other value must hold all three members, as `to_json`
    /// writes them: a record that lost one is refused, never read as a new
    /// chain. Only the three states [`observe`] writes are read: a new chain
    /// (no commitment, false, false), and a chain that waits for a reveal
    /// (a commitment, true, and broken or not). Any other mix is refused.
    pub fn from_json(value: &Value) -> Result<Self> {
        crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); value);
        if value.is_null() {
            return Ok(Self::default());
        }
        const MEMBERS: [&str; 3] = ["lastCommitment", "expectingReveal", "broken"];
        let members = object(value, &MEMBERS)?;
        if let Some(missing) = MEMBERS.iter().find(|m| !members.contains_key(**m)) {
            return Err(refuse(format!("verifier.{missing} is required")));
        }
        let flag = |name: &str| match members.get(name) {
            Some(Value::Bool(b)) => Ok(*b),
            _ => Err(refuse(format!("verifier.{name} must be true or false"))),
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
        let expecting_reveal = flag("expectingReveal")?;
        let broken = flag("broken")?;
        if expecting_reveal && last_commitment.is_none() {
            return Err(refuse(
                "verifier.lastCommitment is required while a reveal is expected",
            ));
        }
        if !expecting_reveal && (last_commitment.is_some() || broken) {
            return Err(refuse(
                "verifier.expectingReveal must be true once a commitment is kept",
            ));
        }
        Ok(Self {
            last_commitment,
            expecting_reveal,
            broken,
        })
    }
}

/// One heartbeat seen by a vitals service: true while the chain holds, with the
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
///   one heartbeat seen by a vitals service ([`observe`]). `verifier` is the state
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
    fn a_whole_state_reads_back() {
        for state in [
            VerifierState::default(),
            VerifierState {
                last_commitment: Some(ITS_COMMITMENT.into()),
                expecting_reveal: true,
                broken: false,
            },
            VerifierState {
                last_commitment: Some(ITS_COMMITMENT.into()),
                expecting_reveal: true,
                broken: true,
            },
        ] {
            assert_eq!(VerifierState::from_json(&state.to_json()).unwrap(), state);
        }
        assert_eq!(
            VerifierState::from_json(&Value::Null).unwrap(),
            VerifierState::default()
        );
    }

    #[test]
    fn a_secret_is_read_by_the_same_rule_as_every_canary_value() {
        let body = &SECRET[1..];
        let mut texts: Vec<String> = vec![
            SECRET.into(),
            ITS_COMMITMENT.into(),
            String::new(),
            "u".into(),
            format!("u{}", "A".repeat(43)),
            format!("u{}B", "A".repeat(42)),
            format!("u{}=", "A".repeat(42)),
            format!("u{}", "A".repeat(44)),
            format!("z{body}"),
            format!("u{body}="),
            format!(" {SECRET}"),
            format!("u{}", "é".repeat(21)),
        ];
        for bad in [b'+', b'/', b'=', b' ', b'.'] {
            let mut t = SECRET.as_bytes().to_vec();
            t[5] = bad;
            texts.push(String::from_utf8(t).unwrap());
        }
        for text in texts {
            let value = Value::String(text.clone());
            let shape = crate::lineage::is_canary_value(&value);
            assert_eq!(decode(&text).is_some(), shape, "{text}");
            assert_eq!(value_problem(&value, "v").is_none(), shape, "{text}");
            assert_eq!(decode_hash(&text).is_some(), shape, "{text}");
        }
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
        let again = r(
            json!({"fn": "canary", "op": "observe", "verifier": answer["verifier"],
            "commitment": ITS_COMMITMENT, "reveal": SECRET}),
        )
        .unwrap();
        assert_eq!(again["intact"], json!(true));
        let whole = |last: Value, expecting: Value, broken: Value| json!({"lastCommitment": last, "expectingReveal": expecting, "broken": broken});
        for bad in [
            json!({"broken": 1}),
            json!({"lastCommitment": "x"}),
            json!({"other": true}),
            json!([]),
            json!({}),
            // A record that lost a member is never a new chain.
            json!({"lastCommitment": ITS_COMMITMENT}),
            json!({"lastCommitment": ITS_COMMITMENT, "expectingReveal": true}),
            json!({"lastCommitment": ITS_COMMITMENT, "broken": true}),
            json!({"expectingReveal": false, "broken": false}),
            whole(json!(ITS_COMMITMENT), json!(true), json!(1)),
            whole(json!(ITS_COMMITMENT), json!(null), json!(false)),
            // Waiting for a reveal with no commitment to open.
            whole(json!(null), json!(true), json!(false)),
            // A kept commitment that waits for nothing, and a broken chain
            // that waits for nothing: observe writes neither.
            whole(json!(ITS_COMMITMENT), json!(false), json!(false)),
            whole(json!(ITS_COMMITMENT), json!(false), json!(true)),
            whole(json!(null), json!(false), json!(true)),
        ] {
            assert!(r(json!({"fn": "canary", "op": "observe", "verifier": bad,
                "commitment": ITS_COMMITMENT}))
            .is_err());
        }
    }
}
