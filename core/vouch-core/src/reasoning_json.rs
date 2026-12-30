//! The reasoned-action and intent-recheck rules as one JSON entry, for every
//! binding (the C ABI's `vouch_reasoning_rules`, WASM, PyO3): `{"fn", ...}`
//! in, JSON out. See [`rules_at`] for the functions.

#[allow(unused_imports)]
use crate::prelude::*;

fn unb64(s: &str) -> Result<Vec<u8>, String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.decode(s).map_err(|e| format!("base64: {e}"))
}

/// A secret in base64, decoded into a buffer that is wiped when dropped.
fn unb64_secret(s: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(s.len() / 4 * 3 + 3));
    STANDARD
        .decode_vec(s, &mut out)
        .map_err(|e| format!("base64: {e}"))?;
    Ok(out)
}

fn req_str(request: &serde_json::Value, name: &str) -> Result<String, String> {
    request
        .get(name)
        .and_then(serde_json::Value::as_str)
        .map(String::from)
        .ok_or_else(|| format!("{name} must be a string"))
}

fn opt_str(request: &serde_json::Value, name: &str) -> Result<Option<String>, String> {
    match request.get(name) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("{name} must be a string")),
    }
}

fn req_value<'a>(
    request: &'a serde_json::Value,
    name: &str,
) -> Result<&'a serde_json::Value, String> {
    request
        .get(name)
        .filter(|v| !v.is_null())
        .ok_or_else(|| format!("{name} is required"))
}

/// A whole number, given as a JSON integer (never a float, string or bool).
fn req_int(request: &serde_json::Value, name: &str) -> Result<i64, String> {
    request
        .get(name)
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| format!("{name} must be a whole number"))
}

fn opt_int(request: &serde_json::Value, name: &str) -> Result<Option<i64>, String> {
    match request.get(name) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .map(Some)
            .ok_or_else(|| format!("{name} must be a whole number")),
    }
}

/// A flag: a real boolean, never a truthy value; `default` when absent.
fn opt_bool(request: &serde_json::Value, name: &str, default: bool) -> Result<bool, String> {
    match request.get(name) {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("{name} must be true or false")),
    }
}

fn opt_b64(request: &serde_json::Value, name: &str) -> Result<Option<Vec<u8>>, String> {
    opt_str(request, name)?.map(|s| unb64(&s)).transpose()
}

fn req_array(request: &serde_json::Value, name: &str) -> Result<Vec<serde_json::Value>, String> {
    match request.get(name) {
        Some(serde_json::Value::Array(a)) => Ok(a.clone()),
        _ => Err(format!("{name} must be a JSON array")),
    }
}

fn skew_in(request: &serde_json::Value) -> Result<i64, String> {
    let skew = opt_int(request, "clockSkewSeconds")?.unwrap_or(30);
    if !(0..=120).contains(&skew) {
        return Err("clockSkewSeconds must be a whole number of seconds from 0 to 120".into());
    }
    Ok(skew)
}

/// The reasoned-action rules, `{"fn": ...}` in:
///
/// - "artifactDigest" {artifact} to {digest};
/// - "evidenceAnchor" {claim, reference, evidence?, evidenceHash?,
///   anchorType} to the anchor;
/// - "buildJustification" {intent, anchors, commitmentLevel?} to the
///   justification;
/// - "justificationDigest" {justification} to {digest};
/// - "buildEscrowReceipt" {escrowSeed (base64), escrowDid,
///   escrowVerificationMethod, agentDid, committedDigest, depositedAt,
///   credentialId, mldsaSecretKey?, mldsaPublicKey?, postQuantum?} to the
///   signed receipt;
/// - "verifyEscrowReceipt" {receipt, escrowPublicKey (base64),
///   escrowMldsaPublicKey?, requirePostQuantum?} to {valid, subject};
/// - every builder with a seed signs post-quantum by default: it needs the
///   signer's "mldsaSecretKey" and "mldsaPublicKey" (standard base64) and
///   adds the ML-DSA proof beside the Ed25519 one; "postQuantum": false
///   signs with the Ed25519 key alone;
/// - every check needs the ML-DSA proofs by default: "mldsaPublicKey" and
///   "escrowMldsaPublicKey" are the agent's and the escrow's ML-DSA keys
///   (Multikey, "u" base64url), and a record whose ML-DSA key is given
///   always needs its proof; "requirePostQuantum": false accepts a record
///   with the Ed25519 proof alone from a signer whose ML-DSA key is not given;
/// - every signing builder stamps its proof `created` with the time of
///   signing (the host clock), unless the request gives "created";
/// - "signReasonedAction" {seed (base64), issuerDid, verificationMethod,
///   intent, justification, validFrom, credentialId, includeReasoning?,
///   sealedAt?, escrowReceipt?, mldsaSecretKey?, mldsaPublicKey?,
///   postQuantum?} to the credential (the justification's
///   "intent" must be this intent, else an error whose message names
///   "justification_intent_mismatch");
/// - "checkReasonedAction" {credential, publicKey (base64), escrowPublicKey?,
///   requireEscrow, now?, clockSkewSeconds?, credentialUnreadable?,
///   mldsaPublicKey?, escrowMldsaPublicKey?, requirePostQuantum?} to
///   {reason} ("credentialUnreadable": the host's credential had no JSON
///   form; it is answered without a signature check);
/// - "pulseWindow" {lastPulse, intervalSeconds, execTime} to {inWindow,
///   inGap, secondsIntoWindow};
/// - "defaultRequirement" {tier} to {requireFreshSeal, maxAgeSeconds}: a fresh
///   seal for the high and critical tiers, no max age (maxAgeSeconds is
///   i64::MAX, no limit) unless the deployment sets one;
/// - "referenceRequirement" {tier} to the same shape: the reference max ages
///   (300 seconds high, 60 seconds critical), for a deployment that opts in;
/// - "verifyIntentFreshness" {credential, tier, lastPulse} to {reason};
/// - "recheckIntentFreshness" {credential, tier, lastPulse, now,
///   clockSkewSeconds, escrowPublicKey?, receiptUnreadable?,
///   escrowMldsaPublicKey?, requirePostQuantum?} to {reason}
///   ("receiptUnreadable": the escrow receipt had no JSON form and never
///   verifies);
/// - "sealTimestamp" {credential} to {sealedAt};
/// - "checkSealFreshness" {sealedAt, execTime, lastPulse, tier?,
///   requirement?} to {reason};
/// - the freshness ops take an optional "requirement" {requireFreshSeal,
///   maxAgeSeconds} instead of the tier's default; "artifactDigest" takes
///   "artifactBytes" (base64) for raw bytes; the builders answer the unsigned
///   credential when no seed is given (the host signs it with the proof
///   rules, `created` as documented on each builder);
/// - "resealIntent" {seed, issuerDid, verificationMethod, intent, anchors,
///   commitmentLevel?, now, credentialId, includeReasoning?,
///   mldsaSecretKey?, mldsaPublicKey?, postQuantum?} to the credential;
/// - with `std`: the justification, deliberation and capability rules. Their
///   one list is `REASONING_RULES` in `accountability_json.rs`.
#[cfg(feature = "std")]
pub fn rules(request: &serde_json::Value) -> Result<serde_json::Value, String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep().to_string()); request);
    rules_at(request, &system_now())
}

/// The host clock as a protocol time (whole seconds, UTC). Native builds only:
/// a WebAssembly host passes its own clock to [`rules_at`], and so does
/// firmware on the `no_std` build, which has no system clock.
#[cfg(feature = "std")]
fn system_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    crate::time::epoch_seconds_to_iso(secs)
}

/// The proof `created` of a signing builder: the request's "created", else
/// the time of signing (`host_now`), as the reference stamps it.
fn created_of(request: &serde_json::Value, host_now: &str) -> Result<String, String> {
    Ok(opt_str(request, "created")?.unwrap_or_else(|| host_now.to_string()))
}

/// [`rules`] with the host's clock (`host_now`, a protocol time): a signing
/// builder stamps its proof `created` with it unless the request names one.
pub fn rules_at(request: &serde_json::Value, host_now: &str) -> Result<serde_json::Value, String> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep().to_string()); request);
    // The rules below need a large stack frame. Keep it out of this one, so a
    // too-deep request is refused on a small stack (a microcontroller task).
    rules_checked(request, host_now)
}

#[inline(never)]
fn rules_checked(request: &serde_json::Value, host_now: &str) -> Result<serde_json::Value, String> {
    use crate::reasoning as r;
    use serde_json::json;
    let e = |err: crate::error::CoreError| err.to_string();
    let function = req_str(request, "fn")?;
    match function.as_str() {
        "artifactDigest" => match opt_str(request, "artifactBytes")? {
            // Raw bytes are hashed as they are; a JSON artifact by its JCS form.
            Some(bytes) => Ok(json!({"digest": r::artifact_digest_bytes(&unb64(&bytes)?)})),
            None => Ok(
                json!({"digest": r::artifact_digest(req_value(request, "artifact")?).map_err(e)?}),
            ),
        },
        "evidenceAnchor" => r::evidence_anchor(
            &req_str(request, "claim")?,
            &req_str(request, "reference")?,
            request.get("evidence").filter(|v| !v.is_null()),
            opt_str(request, "evidenceHash")?.as_deref(),
            &req_str(request, "anchorType")?,
        )
        .map_err(e),
        "buildJustification" => r::build_justification(
            req_value(request, "intent")?,
            &req_array(request, "anchors")?,
            opt_int(request, "commitmentLevel")?,
        )
        .map_err(e),
        "justificationDigest" => Ok(json!({
            "digest": r::justification_digest(req_value(request, "justification")?).map_err(e)?
        })),
        "buildEscrowReceipt" => {
            let seed = optional_seed(request, "escrowSeed")?;
            let mldsa = crate::hybrid::record_signer(request, seed.is_some()).map_err(e)?;
            r::build_escrow_receipt_with(
                seed.as_deref().map(|s| &s[..]),
                &req_str(request, "escrowDid")?,
                &req_str(request, "escrowVerificationMethod")?,
                &req_str(request, "agentDid")?,
                &req_str(request, "committedDigest")?,
                &req_str(request, "depositedAt")?,
                &req_str(request, "credentialId")?,
                Some(&created_of(request, host_now)?),
                mldsa.as_ref(),
            )
            .map_err(e)
        }
        "verifyEscrowReceipt" => {
            let mldsa =
                crate::hybrid::mldsa_public_of(request, "escrowMldsaPublicKey").map_err(e)?;
            let rule = crate::hybrid::RecordRule {
                require_post_quantum: crate::hybrid::require_post_quantum_of(request).map_err(e)?,
                mldsa_public: mldsa.as_deref(),
            };
            let (valid, subject) = r::verify_escrow_receipt_with(
                req_value(request, "receipt")?,
                &unb64(&req_str(request, "escrowPublicKey")?)?,
                rule,
            );
            Ok(json!({"valid": valid, "subject": subject}))
        }
        "signReasonedAction" => {
            let seed = optional_seed(request, "seed")?;
            let mldsa = crate::hybrid::record_signer(request, seed.is_some()).map_err(e)?;
            let opts = r::SignReasonedActionOptions {
                include_reasoning: opt_bool(request, "includeReasoning", true)?,
                escrow_receipt: request
                    .get("escrowReceipt")
                    .filter(|v| !v.is_null())
                    .cloned(),
                sealed_at: opt_str(request, "sealedAt")?,
                created: Some(created_of(request, host_now)?),
            };
            r::sign_reasoned_action_with(
                seed.as_deref().map(|s| &s[..]),
                &req_str(request, "issuerDid")?,
                &req_str(request, "verificationMethod")?,
                req_value(request, "intent")?,
                req_value(request, "justification")?,
                &req_str(request, "validFrom")?,
                &req_str(request, "credentialId")?,
                &opts,
                mldsa.as_ref(),
            )
            .map_err(e)
        }
        "checkReasonedAction" => {
            let credential = req_value(request, "credential")?;
            let key = unb64(&req_str(request, "publicKey")?)?;
            let escrow = opt_b64(request, "escrowPublicKey")?;
            let require = match request.get("requireEscrow") {
                Some(serde_json::Value::Bool(b)) => *b,
                _ => return Err("requireEscrow must be true or false".into()),
            };
            if flag(request, "credentialUnreadable")? {
                // Check the clock arguments as the check would, then answer
                // without checking a signature over the changed copy.
                if let Some(now) = opt_str(request, "now")? {
                    crate::time::check_clock_skew(skew_in(request)?).map_err(e)?;
                    crate::time::parse_protocol_time_ns(&now).map_err(e)?;
                }
                return Ok(json!({"reason": r::check_unreadable_reasoned_action(credential)}));
            }
            let mldsa = crate::hybrid::mldsa_public_of(request, "mldsaPublicKey").map_err(e)?;
            let escrow_mldsa =
                crate::hybrid::mldsa_public_of(request, "escrowMldsaPublicKey").map_err(e)?;
            let rule = r::ReasonedActionRule {
                require_post_quantum: crate::hybrid::require_post_quantum_of(request).map_err(e)?,
                mldsa_public: mldsa.as_deref(),
                escrow_mldsa_public: escrow_mldsa.as_deref(),
            };
            let now = opt_str(request, "now")?;
            let clock = match &now {
                Some(now) => Some((now.as_str(), skew_in(request)?)),
                None => None,
            };
            let reason = r::check_reasoned_action_with(
                credential,
                &key,
                escrow.as_deref(),
                require,
                clock,
                rule,
            )
            .map_err(e)?;
            Ok(json!({"reason": reason}))
        }
        "pulseWindow" => {
            let w = r::pulse_window(
                &req_str(request, "lastPulse")?,
                req_int(request, "intervalSeconds")?,
                &req_str(request, "execTime")?,
            )
            .map_err(e)?;
            Ok(
                json!({"inWindow": w.in_window, "inGap": w.in_gap, "secondsIntoWindow": w.seconds_into_window}),
            )
        }
        "defaultRequirement" => {
            let req = r::default_requirement(req_int(request, "tier")?);
            Ok(
                json!({"requireFreshSeal": req.require_fresh_seal, "maxAgeSeconds": req.max_age_seconds}),
            )
        }
        "referenceRequirement" => {
            let req = r::reference_requirement(req_int(request, "tier")?);
            Ok(
                json!({"requireFreshSeal": req.require_fresh_seal, "maxAgeSeconds": req.max_age_seconds}),
            )
        }
        "verifyIntentFreshness" => {
            let tier = req_int(request, "tier")?;
            Ok(json!({"reason": r::verify_intent_freshness(
                req_value(request, "credential")?,
                tier,
                &req_str(request, "lastPulse")?,
                requirement(request, tier)?,
            )
            .map_err(e)?}))
        }
        "recheckIntentFreshness" => {
            let tier = req_int(request, "tier")?;
            let escrow = opt_b64(request, "escrowPublicKey")?;
            let escrow_mldsa =
                crate::hybrid::mldsa_public_of(request, "escrowMldsaPublicKey").map_err(e)?;
            let escrow_rule = crate::hybrid::RecordRule {
                require_post_quantum: crate::hybrid::require_post_quantum_of(request).map_err(e)?,
                mldsa_public: escrow_mldsa.as_deref(),
            };
            Ok(json!({"reason": r::recheck_intent_freshness_with(
                req_value(request, "credential")?,
                tier,
                &req_str(request, "lastPulse")?,
                requirement(request, tier)?,
                &req_str(request, "now")?,
                skew_in(request)?,
                escrow.as_deref(),
                flag(request, "receiptUnreadable")?,
                escrow_rule,
            )
            .map_err(e)?}))
        }
        "resealIntent" => {
            let seed = optional_seed(request, "seed")?;
            let mldsa = crate::hybrid::record_signer(request, seed.is_some()).map_err(e)?;
            r::reseal_intent_with(
                seed.as_deref().map(|s| &s[..]),
                &req_str(request, "issuerDid")?,
                &req_str(request, "verificationMethod")?,
                req_value(request, "intent")?,
                &req_array(request, "anchors")?,
                opt_int(request, "commitmentLevel")?,
                &req_str(request, "now")?,
                &req_str(request, "credentialId")?,
                opt_bool(request, "includeReasoning", true)?,
                Some(&created_of(request, host_now)?),
                mldsa.as_ref(),
            )
            .map_err(e)
        }
        "sealTimestamp" => Ok(json!({
            "sealedAt": r::seal_timestamp(req_value(request, "credential")?)
        })),
        "checkSealFreshness" => {
            let tier = match request.get("tier") {
                None | Some(serde_json::Value::Null) => 0,
                Some(_) => req_int(request, "tier")?,
            };
            Ok(json!({"reason": r::check_seal_freshness(
                &req_str(request, "sealedAt")?,
                &req_str(request, "execTime")?,
                &req_str(request, "lastPulse")?,
                requirement(request, tier)?,
            )
            .map_err(e)?}))
        }
        #[cfg(feature = "std")]
        other => crate::accountability_json::reasoning_rule(request)
            .unwrap_or_else(|| Err(unknown_function(other))),
        #[cfg(not(feature = "std"))]
        other => Err(unknown_function(other)),
    }
}

/// The refusal for a name that is no reasoning function. The name came from
/// outside, so only its first 40 characters are shown.
fn unknown_function(name: &str) -> String {
    let shown: String = name.chars().take(40).collect();
    let more = if shown.len() < name.len() { "..." } else { "" };
    format!("unknown reasoning function {shown:?}{more}")
}

/// A true-or-false member, false when absent.
fn flag(request: &serde_json::Value, name: &str) -> Result<bool, String> {
    match request.get(name) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("{name} must be true or false")),
    }
}

/// A seed when the request carries one (the core signs), else None (the
/// builder answers the unsigned credential for the host to sign).
fn optional_seed(
    request: &serde_json::Value,
    name: &str,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, String> {
    match request.get(name) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(_) => unb64_secret(&req_str(request, name)?).map(Some),
    }
}

/// The caller's requirement `{requireFreshSeal, maxAgeSeconds}`, read as the
/// reference reads its FreshnessRequirement: `requireFreshSeal` by its truth
/// (false, 0, "" and null are false), `maxAgeSeconds` any number or boolean
/// (null is no age limit), compared at nanoseconds and quoted as written.
/// Without one, the tier's default.
fn requirement(
    request: &serde_json::Value,
    tier: i64,
) -> Result<crate::reasoning::FreshnessRequirement, String> {
    use serde_json::Value;
    let Some(given) = request.get("requirement").filter(|v| !v.is_null()) else {
        return Ok(crate::reasoning::default_requirement(tier));
    };
    let require_fresh_seal = match given.get("requireFreshSeal") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|f| f != 0.0),
        Some(Value::String(t)) => !t.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    };
    const NS: i128 = 1_000_000_000;
    let max_age = match given.get("maxAgeSeconds") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(crate::reasoning::MaxAge {
            limit_ns: if *b { NS } else { 0 },
            text: if *b { "True" } else { "False" }.to_string(),
        }),
        Some(Value::Number(n)) => Some(if let Some(i) = n.as_i64() {
            crate::reasoning::MaxAge {
                limit_ns: i128::from(i) * NS,
                text: i.to_string(),
            }
        } else if let Some(u) = n.as_u64() {
            crate::reasoning::MaxAge {
                limit_ns: i128::from(u) * NS,
                text: u.to_string(),
            }
        } else {
            let f = n.as_f64().unwrap_or(f64::NAN);
            // The reference multiplies in floating point; for a whole number
            // of nanoseconds, "more than f" is "more than floor(f)".
            let limit = crate::float::floor(f * 1e9);
            crate::reasoning::MaxAge {
                limit_ns: if limit >= 1.7e38 {
                    i128::MAX
                } else if limit <= -1.7e38 {
                    i128::MIN
                } else {
                    limit as i128
                },
                text: crate::grant_chain::py_repr_float(f),
            }
        }),
        Some(_) => return Err("requirement.maxAgeSeconds must be a number".into()),
    };
    Ok(crate::reasoning::FreshnessRequirement {
        require_fresh_seal,
        max_age_seconds: i64::MAX,
        max_age,
    })
}

/// [`rules`] on a request text that may hold a seed: the text is wiped once
/// it is parsed.
#[cfg(feature = "std")]
pub fn rules_json_text(request: String) -> crate::error::Result<serde_json::Value> {
    rules_json_text_at(request, &system_now())
}

/// [`rules_json_text`] with the host's clock (see [`rules_at`]).
pub fn rules_json_text_at(
    request: String,
    host_now: &str,
) -> crate::error::Result<serde_json::Value> {
    let request = zeroize::Zeroizing::new(request);
    // Read as deep as the reference canonicalizes: a receipt or credential
    // nested a few hundred levels is checked like any other.
    let mut value = crate::jcs::parse_deep(&request)?;
    // The accountability rules read their requests strictly: a name given
    // twice, or a whole number outside 64 bits, is refused.
    #[cfg(feature = "std")]
    if crate::accountability_json::reads_strictly(&value) {
        crate::jcs::wipe_strings(&mut value);
        value = crate::rule_request::read_json_text(&request)?;
    }
    // A refusal that is already a core error's text keeps one kind prefix.
    let out = rules_at(&value, host_now).map_err(|text| {
        crate::error::CoreError::Json(
            text.strip_prefix("json error: ")
                .map(str::to_string)
                .unwrap_or(text),
        )
    });
    // The request may hold a seed: wipe its strings too.
    crate::jcs::wipe_strings(&mut value);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::json;

    const SIGNED_AT: &str = "2026-07-01T12:00:05Z";

    fn seed() -> String {
        STANDARD.encode([5u8; 32])
    }

    fn created(answer: &serde_json::Value) -> &str {
        answer["proof"]["created"].as_str().unwrap()
    }

    /// Every signing builder stamps its proof with the time of signing, as the
    /// reference does, not with the credential's own times.
    #[test]
    fn signing_builders_stamp_the_time_of_signing() {
        let did = "did:web:agent.example";
        let vm = "did:web:agent.example#key-1";
        let intent = json!({"action": "pay", "target": "acme"});
        let anchor = rules_at(
            &json!({"fn": "evidenceAnchor", "claim": "price checked", "reference": "urn:x",
                    "evidence": {"price": 1}, "anchorType": "observation"}),
            SIGNED_AT,
        )
        .unwrap();
        let anchors = json!([anchor]);
        let justification = rules_at(
            &json!({"fn": "buildJustification", "intent": intent, "anchors": anchors}),
            SIGNED_AT,
        )
        .unwrap();
        let action = json!({
            "fn": "signReasonedAction", "seed": seed(), "issuerDid": did,
            "verificationMethod": vm, "intent": intent, "justification": justification,
            "validFrom": "2026-07-01T12:00:00Z", "credentialId": "urn:uuid:1",
            "postQuantum": false,
        });
        let signed = rules_at(&action, SIGNED_AT).unwrap();
        assert_eq!(created(&signed), SIGNED_AT);
        assert_eq!(signed["validFrom"], json!("2026-07-01T12:00:00Z"));
        let mut named = action.clone();
        named["created"] = json!("2026-07-01T12:00:09Z");
        assert_eq!(
            created(&rules_at(&named, SIGNED_AT).unwrap()),
            "2026-07-01T12:00:09Z"
        );

        let receipt = rules_at(
            &json!({
                "fn": "buildEscrowReceipt", "escrowSeed": seed(), "escrowDid": "did:web:escrow.example",
                "escrowVerificationMethod": "did:web:escrow.example#key-1", "agentDid": did,
                "committedDigest": "sha256:aa", "depositedAt": "2026-07-01T11:59:00Z",
                "credentialId": "urn:uuid:2", "postQuantum": false,
            }),
            SIGNED_AT,
        )
        .unwrap();
        assert_eq!(created(&receipt), SIGNED_AT);

        let resealed = rules_at(
            &json!({
                "fn": "resealIntent", "seed": seed(), "issuerDid": did, "verificationMethod": vm,
                "intent": intent, "anchors": anchors, "now": "2026-07-01T12:00:00Z",
                "credentialId": "urn:uuid:3", "postQuantum": false,
            }),
            SIGNED_AT,
        )
        .unwrap();
        assert_eq!(created(&resealed), SIGNED_AT);
        // Unsigned answers carry no proof for the host to sign.
        let mut unsigned = action;
        unsigned.as_object_mut().unwrap().remove("seed");
        assert!(rules_at(&unsigned, SIGNED_AT)
            .unwrap()
            .get("proof")
            .is_none());
    }

    #[test]
    fn a_receipt_without_deposited_at_gives_no_seal_time() {
        let with = |receipt: serde_json::Value| {
            json!({"fn": "sealTimestamp", "credential": {"credentialSubject": {"justification":
                {"sealedAt": "2026-08-02T10:00:10Z", "escrowReceipt": receipt}}}})
        };
        let at = |r| rules_at(&with(r), SIGNED_AT).unwrap()["sealedAt"].clone();
        assert_eq!(at(json!({})), json!(null));
        assert_eq!(
            at(json!({"credentialSubject": {"depositedAt": 5}})),
            json!(null)
        );
        assert_eq!(at(json!(null)), json!("2026-08-02T10:00:10Z"));
        assert_eq!(
            at(json!({"credentialSubject": {"depositedAt": "2026-08-02T10:00:09Z"}})),
            json!("2026-08-02T10:00:09Z")
        );
    }

    #[test]
    fn a_seal_age_limit_may_be_any_number() {
        let check = |max_age: serde_json::Value, fresh: serde_json::Value| {
            rules_at(
                &json!({"fn": "checkSealFreshness", "sealedAt": "2026-08-02T10:00:10Z",
                        "execTime": "2026-08-02T10:00:20Z", "lastPulse": "2026-08-02T10:00:00Z",
                        "requirement": {"requireFreshSeal": fresh, "maxAgeSeconds": max_age}}),
                SIGNED_AT,
            )
            .unwrap()["reason"]
                .clone()
        };
        let expired = |t: &str| {
            json!(format!(
                "intent_seal_expired:sealed_at=2026-08-02T10:00:10Z,max_age={t}s"
            ))
        };
        assert_eq!(check(json!(1.5), json!(true)), expired("1.5"));
        assert_eq!(check(json!(-1), json!(true)), expired("-1"));
        assert_eq!(check(json!(true), json!(true)), expired("True"));
        assert_eq!(check(json!(10.0), json!(true)), json!(null));
        assert_eq!(
            check(json!(9.999999999), json!(true)),
            expired("9.999999999")
        );
        assert_eq!(check(json!(1e30), json!(1)), json!(null));
        assert_eq!(check(json!(1), json!(0)), json!(null));
    }
}
