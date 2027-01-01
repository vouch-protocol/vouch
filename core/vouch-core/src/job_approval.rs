//! The owner's yes to one request: an approval of one exact call under one
//! job card, signed by the card's owner. It is the one approval type every
//! Vouch Protocol approval uses ([`crate::approval`]), checked by the one
//! approval verifier.
//!
//! ```json
//! {"type": ["VerifiableCredential", "VouchApproval"],
//!  "issuer": "<the card's issuer>", "validFrom": ..., "validUntil": ...,
//!  "credentialSubject": {"id": "<the agent that asked>", "job": "<card digest>",
//!                        "request": "<random request id>",
//!                        "approves": "call:<call digest>", "decision": "approve"},
//!  "proof": {eddsa-jcs-2022}}
//! ```
//!
//! When the card names the owner's ML-DSA key (`mldsaPublicKey`), the
//! card, every yes and every stop carry two proofs: `"proof": [eddsa-jcs-2022,
//! mldsa44-jcs-2024]`, in that order, two separate proofs over the same
//! document, never one composite proof. An owner with an ML-DSA-65 key makes
//! the second one an `mldsa65-jcs-2024` proof. Both must verify, the ML-DSA
//! one under the key the card names ([`owner_proofs`]). Everything that names a
//! card names it by its digest, which covers both proofs.
//!
//! It lasts at most 15 minutes ([`crate::approval::MAX_APPROVAL_SECONDS`], the
//! robotics approval's own limit). It is used once: the counter keeps it, and
//! the first take of that call marks it used.

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{json, Value};

use crate::approval::{self, APPROVAL_TYPE, APPROVE, MAX_APPROVAL_SECONDS, STOP};
use crate::credentials::{VC_CONTEXT_V2, VOUCH_CONTEXT_V1};
use crate::data_integrity::{self, BuildProofOptions};
use crate::error::{CoreError, Result};
use crate::robotics_verify::Keys;
use crate::rule_request::object;
use crate::time::{epoch_seconds_to_iso, iso_to_epoch_seconds, parse_protocol_time_ns};

fn bad(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

/// The owner's ML-DSA key a card names, as a Multikey, when it names one.
fn card_mldsa(card: &Value) -> Result<Option<String>> {
    match crate::job::job_of(card) {
        None => Ok(None),
        Some(job) => Ok(crate::job::Card::read(job)?.mldsa),
    }
}

/// What a verifier knows of a card owner's ML-DSA key apart from the card:
/// a pinned key, and whether it requires one.
///
/// A key the card names for itself is signed by the Ed25519 proof alone, so
/// someone who can forge Ed25519 can name their own ML-DSA key and sign
/// with both. Only a pin protects against that, and `require_post_quantum`
/// refuses a card, yes or stop whose owner has none.
#[derive(Clone, Copy, Debug, Default)]
pub struct OwnerTrust<'a> {
    /// The owner's ML-DSA key as a Multikey, from a source the verifier
    /// trusts. The card must name this very key.
    pub mldsa: Option<&'a str>,
    /// Refuse when no key is pinned, rather than use the card's own.
    pub require_post_quantum: bool,
}

impl<'a> OwnerTrust<'a> {
    /// `ownerMldsaPublicKey` and `requirePostQuantum` of a JSON request.
    pub(crate) fn of(m: &'a serde_json::Map<String, Value>) -> Result<Self> {
        let mldsa = match m.get("ownerMldsaPublicKey") {
            None | Some(Value::Null) => None,
            Some(Value::String(key)) => Some(key.as_str()),
            Some(_) => return Err(bad("\"ownerMldsaPublicKey\" must be a Multikey")),
        };
        let require_post_quantum = match m.get("requirePostQuantum") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(bad("\"requirePostQuantum\" must be true or false")),
        };
        Ok(Self {
            mldsa,
            require_post_quantum,
        })
    }
}

/// The ML-DSA key the second proof of a card, yes or stop is checked
/// with: the pin, which the card must name; or, with no pin, the card's own
/// key, unless `require_post_quantum` refuses it.
pub(crate) fn trusted_mldsa(card: &Value, trust: OwnerTrust<'_>) -> Result<Option<String>> {
    let named = card_mldsa(card)?;
    let raw = |key: &str| crate::decision::mldsa_key_from_json(&json!(key));
    match trust.mldsa {
        Some(pin) => {
            let pinned = raw(pin).ok_or_else(|| bad("the pinned ML-DSA key cannot be read"))?;
            match named.as_deref().map(raw) {
                Some(Some(key)) if key == pinned => Ok(Some(pin.to_string())),
                Some(_) => Err(bad(
                    "the job card names an ML-DSA key other than the one pinned for its owner",
                )),
                None => Err(bad(
                    "the job card names no ML-DSA key, and one is pinned for its owner",
                )),
            }
        }
        None if trust.require_post_quantum => Err(bad(
            "post-quantum proofs are required, and no ML-DSA key is pinned for the job \
             card's owner: a key the card names for itself is only as strong as its Ed25519 \
             proof",
        )),
        None => Ok(named),
    }
}

/// The proofs of `doc`, a card or a yes or stop for it, signed by the card's
/// owner `owner`, against what the card says (`mldsa`, the owner's
/// ML-DSA key as a Multikey, when the card names one).
///
/// - The card names no ML-DSA key: the document carries one Ed25519 proof
///   (an object), which the caller checks. Ok(None).
/// - The card names one: the document carries exactly two proofs, the Ed25519
///   proof then the ML-DSA proof (of the named key's own level), and both verify:
///   the first under the owner's did:key, the second under the named key.
///   Ok(Some(doc with its Ed25519 proof alone)), for the checks that read one
///   proof.
///
/// Anything else is refused: a proof stripped, a second proof where the card
/// names no key to check it with, proofs in another order (the card digest
/// would change while the card stays the same), or a third proof.
pub(crate) fn owner_proofs(
    doc: &Value,
    owner: &str,
    mldsa: Option<&str>,
    what: &str,
) -> Result<Option<Value>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); doc);
    use crate::hybrid::Suite;
    let proof = doc.get("proof");
    let Some(key) = mldsa else {
        return match proof {
            Some(Value::Array(_)) => Err(bad(format!(
                "{what} carries a post-quantum proof, and its job card names no ML-DSA key \
                 of the owner to check it with"
            ))),
            _ => Ok(None),
        };
    };
    let mldsa = crate::decision::mldsa_key_from_json(&json!(key))
        .ok_or_else(|| bad("the job card's ML-DSA key cannot be read"))?;
    // The second proof is of the named key's own level (ML-DSA-44 or
    // ML-DSA-65), under that level's own name.
    let level = crate::pq::MlDsaLevel::of_public_len(mldsa.len())
        .ok_or_else(|| bad("the job card's ML-DSA key cannot be read"))?;
    let items = match proof {
        Some(Value::Array(items)) => items,
        _ => {
            return Err(bad(format!(
                "{what} has no ML-DSA proof, and its job card says the owner signs with both \
                 Ed25519 and {}",
                level.name()
            )))
        }
    };
    let in_order = items.len() == 2
        && Suite::of_proof(&items[0]) == Some(Suite::Eddsa)
        && items[1].get("cryptosuite").and_then(Value::as_str)
            == Some(Suite::of_mldsa_level(level).id());
    if !in_order {
        return Err(bad(format!(
            "{what} must carry two proofs: the Ed25519 proof, then the ML-DSA proof"
        )));
    }
    let ed25519 = crate::authority_state::did_key_ed25519(owner).ok_or_else(|| {
        bad("the job card's owner is not a did:key, and its key cannot be read here")
    })?;
    if !matches!(crate::hybrid::verify_dual(doc, &ed25519, &mldsa), Ok(true)) {
        return Err(bad(format!(
            "{what}'s two proofs do not both verify under the owner's keys"
        )));
    }
    let mut alone = doc.clone();
    alone["proof"] = items[0].clone();
    Ok(Some(alone))
}

pub(crate) fn card_issuer(card: &Value) -> Result<String> {
    crate::decision::issuer_did(card)
        .map(String::from)
        .ok_or_else(|| bad("the job card names no issuer"))
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| bad(format!("the request has no \"{name}\"")))
}

/// The call digest of a filed request, worked out again from the action,
/// target and arguments it shows. A request whose shown values are not the
/// call it names is refused, so the owner never says yes to one call while
/// reading another.
fn shown_call_digest(request: &Value) -> Result<String> {
    let resource = crate::job::call_resource(
        text(request, "cardId")?,
        request.get("arguments").unwrap_or(&Value::Null),
    )?;
    let digest = crate::job::call_digest(
        text(request, "action")?,
        text(request, "target")?,
        &resource,
    );
    if digest != text(request, "callDigest")? {
        return Err(bad(
            "this request shows other values than the call it names, so it cannot be approved",
        ));
    }
    Ok(digest)
}

/// What one approval must say: the owner, the card digest, the request id, the
/// call digest and the agent that asked.
pub struct Wanted<'a> {
    pub owner: &'a str,
    pub card_digest: &'a str,
    pub request_id: &'a str,
    pub call_digest: &'a str,
    pub caller: &'a str,
    /// The one store that may spend the yes, for a request filed at a device
    /// that counts on its own. Such a yes may last until the card ends.
    pub store: Option<&'a str>,
    /// The card's `validUntil`, for a yes with a `store`.
    pub card_until: Option<&'a str>,
    /// The owner's ML-DSA key the card names (a Multikey), when it names
    /// one: the yes then carries both proofs.
    pub mldsa: Option<&'a str>,
}

fn wanted_subject(wanted: &Wanted<'_>) -> Value {
    let mut subject = json!({
        "id": wanted.caller,
        "job": wanted.card_digest,
        "request": wanted.request_id,
        "approves": format!("call:{}", wanted.call_digest),
        "decision": APPROVE,
    });
    if let Some(store) = wanted.store {
        subject["store"] = json!(store);
    }
    subject
}

/// The card's `validUntil`, in seconds.
fn card_until(card: &Value) -> Result<i64> {
    iso_to_epoch_seconds(
        card.get("validUntil")
            .and_then(Value::as_str)
            .ok_or_else(|| bad("the job card has no validUntil"))?,
    )
}

/// The store a request was filed at, when it was filed at a device that
/// counts on its own. It must be one the card lists as counting on its own
/// (`countedAt.alone`): a yes for any other store could never be spent.
fn request_store<'a>(request: &'a Value, card: &Value) -> Result<Option<&'a str>> {
    match request.get("store") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if crate::job::store_id_ok(s) => {
            let listed = crate::job::job_of(card)
                .map(crate::job::Card::read)
                .transpose()?
                .is_some_and(|c| c.alone.iter().any(|a| a == s));
            if !listed {
                return Err(bad(
                    "this request names a store the job card does not list as counting on its own",
                ));
            }
            Ok(Some(s))
        }
        Some(_) => Err(bad("the request's \"store\" is not a store id")),
    }
}

/// The approval of a filed request, unsigned: what the owner signs.
///
/// A request filed at a device that counts on its own (it names its `store`)
/// gets a yes that names that store and may last until the card ends, so it
/// can travel to the device as a file. Any other yes lasts at most 15 minutes.
pub fn unsigned(card: &Value, request: &Value, now_iso: &str, seconds: i64) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); card, request);
    let store = request_store(request, card)?;
    let from = iso_to_epoch_seconds(now_iso)?;
    let longest = match store {
        Some(_) => card_until(card)? - from,
        None => MAX_APPROVAL_SECONDS,
    };
    if longest < 1 {
        return Err(bad("the job card has ended, so nothing can be approved"));
    }
    if !(1..=longest).contains(&seconds) {
        return Err(bad(match store {
            Some(_) => {
                format!("this approval lasts from 1 second to the card's end ({longest} seconds)")
            }
            None => format!("an approval lasts from 1 to {MAX_APPROVAL_SECONDS} seconds"),
        }));
    }
    let digest = crate::job::card_digest(card)?;
    if text(request, "cardDigest")? != digest {
        return Err(bad("this request is for another job card"));
    }
    let call = shown_call_digest(request)?;
    let owner = card_issuer(card)?;
    Ok(json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", APPROVAL_TYPE],
        "issuer": owner,
        "validFrom": epoch_seconds_to_iso(from),
        "validUntil": epoch_seconds_to_iso(from + seconds),
        "credentialSubject": wanted_subject(&Wanted {
            owner: &owner,
            card_digest: &digest,
            request_id: text(request, "requestId")?,
            call_digest: &call,
            caller: text(request, "caller")?,
            store,
            card_until: None,
            mldsa: None,
        }),
    }))
}

/// Check an approval against the card and the request it answers, at `now`.
/// Every failure is an error that says what is wrong.
pub fn verify(approval: &Value, card: &Value, request: &Value, now_iso: &str) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); approval, card, request);
    verify_with(approval, card, request, now_iso, OwnerTrust::default())
}

/// [`verify`], with what the verifier knows of the owner's ML-DSA key.
pub fn verify_with(
    approval: &Value,
    card: &Value,
    request: &Value,
    now_iso: &str,
    trust: OwnerTrust<'_>,
) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); approval, card, request);
    let owner = card_issuer(card)?;
    let digest = crate::job::card_digest(card)?;
    if text(request, "cardDigest")? != digest {
        return Err(bad("this request is for another job card"));
    }
    let call = shown_call_digest(request)?;
    let until = card
        .get("validUntil")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("the job card has no validUntil"))?;
    let mldsa = trusted_mldsa(card, trust)?;
    verify_parts(
        approval,
        &Wanted {
            owner: &owner,
            card_digest: &digest,
            request_id: text(request, "requestId")?,
            call_digest: &call,
            caller: text(request, "caller")?,
            store: request_store(request, card)?,
            card_until: Some(until),
            mldsa: mldsa.as_deref(),
        },
        now_iso,
    )
}

/// Check an approval against what it must say, at `now`: signed by the owner's
/// key, for exactly this card, request, call and agent, and valid now. The
/// counter runs this each time an approval is used, so a file that only looks
/// like an approval, one for another agent or one that ran out is never a yes.
pub fn verify_parts(approval: &Value, wanted: &Wanted<'_>, now_iso: &str) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); approval);
    let owner = wanted.owner.to_string();
    if owner.is_empty() {
        return Err(bad("the job card names no issuer"));
    }
    let issuer = crate::decision::issuer_did(approval).unwrap_or_default();
    if issuer != owner {
        return Err(bad(
            "this approval is not signed by the job card's owner, so it does not count",
        ));
    }
    if !owner.starts_with("did:key:") {
        return Err(bad(
            "the job card's owner is not a did:key, and its key cannot be read here",
        ));
    }
    let now = parse_protocol_time_ns(now_iso)?;
    let owners: crate::collections::HashSet<String> = [owner.clone()].into_iter().collect();
    // A yes for a device on its own may last as long as a card; it still
    // ends when the card does.
    let longest = match wanted.store {
        Some(_) => crate::job::MAX_SECONDS,
        None => MAX_APPROVAL_SECONDS,
    };
    // Both proofs when the card names the owner's ML-DSA key; the one
    // approval check then reads the Ed25519 proof.
    let alone = owner_proofs(approval, &owner, wanted.mldsa, "this approval")?;
    let approval = alone.as_ref().unwrap_or(approval);
    let checked = approval::verify(approval, Keys::Pinned(&owner), Some(&owners), longest, now)
        .map_err(|why| bad(approval_words(&why, longest)))?;
    if wanted.store.is_some() {
        let until = wanted
            .card_until
            .map(parse_protocol_time_ns)
            .transpose()?
            .ok_or_else(|| {
                bad("a yes for a device on its own is checked against the card's end")
            })?;
        if checked.until_ns > until {
            return Err(bad("this approval lasts past the end of its job card"));
        }
    }
    let expected = wanted_subject(wanted)
        .as_object()
        .cloned()
        .unwrap_or_default();
    if !approval::says_exactly(&checked, &expected) {
        return Err(bad("this approval is for another call, card or request"));
    }
    Ok(())
}

/// The one approval check's reason, in the words an owner reads.
pub(crate) fn approval_words(why: &str, longest: i64) -> String {
    if why.starts_with("not a ") {
        return "this is not an approval".into();
    }
    if why.contains("window") {
        return "this approval is not valid now".into();
    }
    if why.contains("at most") || why.contains("end after") {
        return format!("an approval may last at most {longest} seconds");
    }
    if why.contains("proof does not verify") || why.contains("malformed proof") {
        return "the approval's signature does not verify".into();
    }
    if why.contains("no proof") {
        return "the approval is not signed".into();
    }
    if why.contains("proof") || why.contains("verificationMethod") {
        return "the approval's proof names another key than the owner's".into();
    }
    format!("this approval does not check out: {why}")
}

/// `{card, request, now, seconds?, seed?, mldsaSecretKey?}`: the approval
/// of a filed request. With `seed` (the owner's Ed25519 seed, 64 hex digits)
/// it comes back signed; without, unsigned, for the host's own signer. When
/// the card names the owner's ML-DSA key, a signed yes carries both proofs,
/// and `mldsaSecretKey` (base64) must be that key's secret key. A card that
/// names none gets the Ed25519 proof alone, whatever is given.
pub(crate) fn build_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "card",
            "request",
            "now",
            "seconds",
            "seed",
            "mldsaSecretKey",
        ],
    )?;
    let now = m
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"now\" must be a protocol time"))?;
    let card = m.get("card").unwrap_or(&Value::Null);
    let filed = m.get("request").unwrap_or(&Value::Null);
    let seconds = match m.get("seconds") {
        // A yes that travels to a device on its own lasts until the card ends.
        None | Some(Value::Null) if request_store(filed, card)?.is_some() => {
            card_until(card)? - iso_to_epoch_seconds(now)?
        }
        None | Some(Value::Null) => crate::robotics::DEFAULT_APPROVAL_SECONDS,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| bad("\"seconds\" must be a whole number"))?,
    };
    let doc = unsigned(card, filed, now, seconds)?;
    let Some(seed) = m.get("seed").filter(|s| !s.is_null()) else {
        return Ok(json!({ "approval": doc }));
    };
    let signed = owner_signed(&doc, card, seed, m.get("mldsaSecretKey"), now)?;
    // The seed must be the owner's: the approval checks before it leaves.
    verify(&signed, card, filed, now)?;
    Ok(json!({ "approval": signed }))
}

/// `doc` signed with the owner's seed (64 hex digits), by the card's owner:
/// with the Ed25519 proof alone, or, when the card names the owner's
/// ML-DSA key, with the Ed25519 proof and then the ML-DSA proof made
/// with `mldsa_secret` (base64), which must be that key's.
pub(crate) fn owner_signed(
    doc: &Value,
    card: &Value,
    seed: &Value,
    mldsa_secret: Option<&Value>,
    now: &str,
) -> Result<Value> {
    let seed = seed
        .as_str()
        .filter(|s| s.len() == 64)
        .and_then(|s| {
            (0..32)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>()
        })
        .map(zeroize::Zeroizing::new)
        .ok_or_else(|| bad("\"seed\" must be 64 hex digits"))?;
    let owner = card_issuer(card)?;
    let method = crate::verification_method::ed25519_method(&owner);
    let created = doc["validFrom"].as_str().unwrap_or(now);
    match card_mldsa(card)? {
        None => data_integrity::sign(doc, &seed, &BuildProofOptions::new(method, created)),
        Some(key) => sign_both(doc, &seed, &key, mldsa_secret, &method, created),
    }
}

/// `doc` with two proofs: the Ed25519 proof, then the ML-DSA proof made
/// with `secret` (base64), which must be the secret key of `key` (the
/// Multikey the card names).
#[cfg(feature = "std")]
fn sign_both(
    doc: &Value,
    seed: &[u8],
    key: &str,
    secret: Option<&Value>,
    method: &str,
    created: &str,
) -> Result<Value> {
    use base64::Engine as _;
    let secret = secret
        .and_then(Value::as_str)
        .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
        .map(zeroize::Zeroizing::new)
        .ok_or_else(|| {
            bad(
                "the job card names the owner's ML-DSA key, so this is signed with both \
                 keys: give \"mldsaSecretKey\" too (base64)",
            )
        })?;
    let public = crate::mldsa_check::mldsa_public_from_secret(&secret);
    let named = crate::decision::mldsa_key_from_json(&json!(key));
    let (Some(public), Some(named)) = (public, named) else {
        return Err(bad("\"mldsaSecretKey\" is not an ML-DSA secret key"));
    };
    if public != named {
        return Err(bad(
            "this ML-DSA key is not the one the job card names for its owner",
        ));
    }
    let pair = crate::pq::MlDsaKeyPair::from_bytes(&secret, &public)?;
    crate::hybrid::sign_dual(
        doc,
        seed,
        &pair,
        method,
        &crate::issuance::mldsa_verification_method(method),
        created,
    )
}

/// This build signs no ML-DSA proof: the owner's computer does.
#[cfg(not(feature = "std"))]
fn sign_both(
    _doc: &Value,
    _seed: &[u8],
    _key: &str,
    _secret: Option<&Value>,
    _method: &str,
    _created: &str,
) -> Result<Value> {
    Err(bad(
        "this build signs no ML-DSA proof: sign yeses and stops on the owner's computer",
    ))
}

// ---------------------------------------------------------------------------
// The stop file
// ---------------------------------------------------------------------------

/// What a stop says: the card's owner stops the job a card started, for the
/// agent it was for and every helper under it.
fn stop_subject(card: &Value, digest: &str) -> Result<Value> {
    let agent = card
        .get("credentialSubject")
        .and_then(|s| s.get("intent"))
        .and_then(|i| i.get("delegatee"))
        .and_then(Value::as_str)
        .ok_or_else(|| bad("the job card names no agent"))?;
    Ok(json!({
        "id": agent,
        "job": digest,
        "approves": format!("job:{digest}"),
        "decision": STOP,
    }))
}

/// The stop of a card, unsigned: a `VouchApproval` with decision `stop`, from
/// the card's owner, for the card's whole window. It starts when the card
/// starts, so a device whose clock runs behind still honours it, and it ends
/// when the card ends, after which the card stops everything anyway.
pub fn stop_unsigned(card: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); card);
    let digest = crate::job::card_digest(card)?;
    let owner = card_issuer(card)?;
    let from = card
        .get("validFrom")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("the job card has no validFrom"))?;
    let until = card
        .get("validUntil")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("the job card has no validUntil"))?;
    Ok(json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
        "type": ["VerifiableCredential", APPROVAL_TYPE],
        "issuer": owner,
        "validFrom": from,
        "validUntil": until,
        "credentialSubject": stop_subject(card, &digest)?,
    }))
}

/// Check a stop against its card at `now`: signed by the card's owner, for
/// exactly this card, and inside the card's window. One Ed25519 check, and an
/// ML-DSA check too when the card names the owner's ML-DSA key, so a
/// microcontroller runs it too.
pub fn verify_stop(stop: &Value, card: &Value, now_iso: &str) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); stop, card);
    verify_stop_with(stop, card, now_iso, OwnerTrust::default())
}

/// [`verify_stop`], with what the verifier knows of the owner's ML-DSA
/// key.
pub fn verify_stop_with(
    stop: &Value,
    card: &Value,
    now_iso: &str,
    trust: OwnerTrust<'_>,
) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); stop, card);
    let owner = card_issuer(card)?;
    if crate::decision::issuer_did(stop).unwrap_or_default() != owner {
        return Err(bad(
            "this stop is not signed by the job card's owner, so it does not count",
        ));
    }
    if !owner.starts_with("did:key:") {
        return Err(bad(
            "the job card's owner is not a did:key, and its key cannot be read here",
        ));
    }
    let digest = crate::job::card_digest(card)?;
    let owners: crate::collections::HashSet<String> = [owner.clone()].into_iter().collect();
    let now = parse_protocol_time_ns(now_iso)?;
    let mldsa = trusted_mldsa(card, trust)?;
    let alone = owner_proofs(stop, &owner, mldsa.as_deref(), "this stop")?;
    let stop = alone.as_ref().unwrap_or(stop);
    let checked = approval::verify(
        stop,
        Keys::Pinned(&owner),
        Some(&owners),
        crate::job::MAX_SECONDS,
        now,
    )
    .map_err(|why| bad(approval_words(&why, crate::job::MAX_SECONDS)))?;
    let expected = stop_subject(card, &digest)?
        .as_object()
        .cloned()
        .unwrap_or_default();
    if !approval::says_exactly(&checked, &expected) {
        return Err(bad("this stop is for another job card"));
    }
    Ok(())
}

/// `{card, seed?, mldsaSecretKey?}`: the card's stop. With `seed` (the
/// owner's Ed25519 seed) it comes back signed; without, unsigned, for the
/// host's own signer. A card that names the owner's ML-DSA key gets a
/// stop with both proofs, as for [`build_json`].
pub(crate) fn stop_build_json(request: &Value) -> Result<Value> {
    let m = object(request, &["fn", "card", "seed", "mldsaSecretKey"])?;
    let card = m.get("card").unwrap_or(&Value::Null);
    let doc = stop_unsigned(card)?;
    let Some(seed) = m.get("seed").filter(|s| !s.is_null()) else {
        return Ok(json!({ "stop": doc }));
    };
    let from = doc["validFrom"].as_str().unwrap_or_default().to_string();
    let signed = owner_signed(&doc, card, seed, m.get("mldsaSecretKey"), &from)?;
    // The seed must be the owner's: the stop checks before it leaves.
    verify_stop(&signed, card, &from)?;
    Ok(json!({ "stop": signed }))
}

/// Check a stop at the store `store_id`: [`verify_stop`], and the card is one
/// counted there (its hub, or a device that counts on its own).
///
/// A stop that checks out ends that one card at the store, never the whole
/// store: anyone may sign a card that names a store and then a stop for it,
/// and such a stop must end nothing but their own card.
pub fn verify_stop_at(stop: &Value, card: &Value, store_id: &str, now_iso: &str) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); stop, card);
    verify_stop_at_with(stop, card, store_id, now_iso, OwnerTrust::default())
}

/// [`verify_stop_at`], with what the verifier knows of the owner's ML-DSA
/// key.
pub fn verify_stop_at_with(
    stop: &Value,
    card: &Value,
    store_id: &str,
    now_iso: &str,
    trust: OwnerTrust<'_>,
) -> Result<()> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); stop, card);
    verify_stop_with(stop, card, now_iso, trust)?;
    let counted = crate::job::job_of(card)
        .map(crate::job::Card::read)
        .transpose()?
        .ok_or_else(|| bad("this is not a job card"))?;
    if counted.store != store_id && !counted.alone.iter().any(|a| a == store_id) {
        return Err(bad("this stop is for a job card that is not counted here"));
    }
    Ok(())
}

/// `{stop, card, now, storeId?}` to `{ok: true, cardDigest}`, or an error
/// that says what is wrong. With `storeId`, the card must also be counted at
/// that store. A store stops the card of `cardDigest`, and no other.
pub(crate) fn stop_verify_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "stop",
            "card",
            "now",
            "storeId",
            "ownerMldsaPublicKey",
            "requirePostQuantum",
        ],
    )?;
    let trust = OwnerTrust::of(m)?;
    let now = m
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"now\" must be a protocol time"))?;
    let stop = m.get("stop").unwrap_or(&Value::Null);
    let card = m.get("card").unwrap_or(&Value::Null);
    match m.get("storeId") {
        None | Some(Value::Null) => verify_stop_with(stop, card, now, trust)?,
        Some(Value::String(store)) => verify_stop_at_with(stop, card, store, now, trust)?,
        Some(_) => return Err(bad("\"storeId\" must be text")),
    }
    Ok(json!({"ok": true, "cardDigest": crate::job::card_digest(card)?}))
}

/// `{approval, card, request, now}` to `{ok: true}`, or an error that says
/// what is wrong.
pub(crate) fn verify_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &[
            "fn",
            "approval",
            "card",
            "request",
            "now",
            "ownerMldsaPublicKey",
            "requirePostQuantum",
        ],
    )?;
    let trust = OwnerTrust::of(m)?;
    let now = m
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| bad("\"now\" must be a protocol time"))?;
    verify_with(
        m.get("approval").unwrap_or(&Value::Null),
        m.get("card").unwrap_or(&Value::Null),
        m.get("request").unwrap_or(&Value::Null),
        now,
        trust,
    )?;
    Ok(json!({"ok": true}))
}

/// Check that a job card's owner signed it: `owner_proofs` (both proofs when
/// the card names the owner's ML-DSA key, under the key `trust` allows),
/// then the Ed25519 proof under the owner's did:key, made with that DID's
/// own key.
pub fn verify_card_with(card: &Value, trust: OwnerTrust<'_>) -> Result<String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); card);
    if crate::job::job_of(card).is_none() {
        return Err(bad("this is not a job card"));
    }
    let owner = card_issuer(card)?;
    let key = owner
        .starts_with("did:key:")
        .then(|| crate::authority_state::did_key_ed25519(&owner))
        .flatten()
        .filter(|key| crate::proof_json::ed25519_public_key_problem(key).is_none());
    let Some(key) = key else {
        return Err(bad(
            "the job card's owner is not a did:key, and its key cannot be read here",
        ));
    };
    let mldsa = trusted_mldsa(card, trust)?;
    let alone = owner_proofs(card, &owner, mldsa.as_deref(), "the job card")?;
    let ed = alone.as_ref().unwrap_or(card);
    let method = crate::data_integrity::proof_verification_method(ed)?;
    let own = method.split_once('#').is_some_and(|(did, _)| did == owner);
    if !own || !crate::data_integrity::verify_proof(ed, &key)? {
        return Err(bad(
            "the job card's Ed25519 proof does not verify under its owner's key",
        ));
    }
    Ok(owner)
}

/// `{card}` to `{ok: true, owner, cardDigest}` when the card's owner signed
/// it ([`verify_card_with`]), or an error that says what is wrong.
pub(crate) fn card_verify_json(request: &Value) -> Result<Value> {
    let m = object(
        request,
        &["fn", "card", "ownerMldsaPublicKey", "requirePostQuantum"],
    )?;
    let card = m.get("card").unwrap_or(&Value::Null);
    let owner = verify_card_with(card, OwnerTrust::of(m)?)?;
    Ok(json!({"ok": true, "owner": owner, "cardDigest": crate::job::card_digest(card)?}))
}

#[cfg(all(test, feature = "std"))]
#[path = "job_pq_tests.rs"]
mod pq_tests;
