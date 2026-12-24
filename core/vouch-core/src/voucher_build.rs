//! Makes the voucher a validator signs, and works out how long its trust
//! lasts.
//!
//! A validator that takes a heartbeat answers with a SessionVoucher
//! (Specification 11.4): a credential, valid for the next interval, that
//! says the agent is live and how fast trust in it fades. Here is the
//! voucher before it is signed, the id every validator of a quorum gives it,
//! and two numbers an operator sizes the interval with: the half-life of
//! trust, and the time until trust falls to a threshold (Specification
//! 11.5).
//!
//! This follows `vouch/credential.py` and `vouch/heartbeat/trust.py` (the
//! reference).

// The validator's and the quorum's rules call the items marked
// `allow(dead_code)`. Take the mark off an item once a rule calls it.

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::behavioral::{refuse, MAX_SAFE_INTEGER};
use crate::credentials::{VC_CONTEXT_V2, VOUCH_CONTEXT_V1};
use crate::error::Result;
use crate::session_voucher::SESSION_VOUCHER_TYPE;

const NS_PER_SECOND: i128 = 1_000_000_000;
/// 0001-01-01T00:00:00Z and 9999-12-31T23:59:59Z, the first and the last
/// second a protocol time can name.
const FIRST_SECOND: i128 = -62_135_596_800;
const LAST_SECOND: i128 = 253_402_300_799;

/// An AuthorityState the validator verified itself, as the voucher records
/// it. Never filled from what an agent says.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct VoucherAuthority {
    pub digest: String,
    pub epoch: u64,
    pub status: String,
    pub issuer: String,
    /// The state's `validUntil`, in nanoseconds since 1970. The voucher ends
    /// no later.
    pub valid_until_ns: i128,
}

/// What a voucher is made of.
#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)]
pub struct VoucherParts<'a> {
    pub subject_did: &'a str,
    /// Its issuers: the validator, or every member of a quorum.
    pub validator_dids: &'a [String],
    pub decay_lambda: f64,
    pub initial_trust: f64,
    pub max_ttl_seconds: u64,
    pub scope: &'a [String],
    /// How long it is valid, from `issued_at_ns`. Above zero.
    pub valid_seconds: u64,
    /// An epoch to record on its own. Not with `authority`.
    pub authority_epoch: Option<u64>,
    /// When it starts, in nanoseconds since 1970. Written in whole seconds.
    pub issued_at_ns: i128,
    /// Its `id`. None makes a random `urn:uuid:` one.
    pub voucher_id: Option<&'a str>,
    pub authority: Option<&'a VoucherAuthority>,
    /// The heartbeat session it renews.
    pub session_id: Option<&'a str>,
}

/// A time in whole seconds, as the voucher writes it. None before the year 1
/// or past the year 9999.
fn written(ns: i128) -> Option<String> {
    let seconds = ns.div_euclid(NS_PER_SECOND);
    if !(FIRST_SECOND..=LAST_SECOND).contains(&seconds) {
        return None;
    }
    let seconds = i64::try_from(seconds).ok()?;
    Some(crate::time::epoch_seconds_to_iso(seconds))
}

/// The unsigned SessionVoucher, member for member the reference's
/// `build_session_voucher`. With `authority` it carries the state's digest,
/// epoch, status and issuer (all four), and it ends no later than the state.
#[allow(dead_code)]
pub fn build_session_voucher(parts: &VoucherParts) -> Result<Map<String, Value>> {
    if parts.valid_seconds == 0 {
        return Err(refuse(crate::issuance::INVALID_VALID_SECONDS));
    }
    for (name, value) in [
        ("decayLambda", parts.decay_lambda),
        ("initialTrust", parts.initial_trust),
    ] {
        if !value.is_finite() {
            return Err(refuse(format!("{name} must be a finite number")));
        }
        // A voucher with either below zero says nothing true: trust would
        // grow with time, or start below nothing. The voucher check refuses
        // both, so they are never made.
        if value < 0.0 {
            return Err(refuse(format!("{name} must be zero or more")));
        }
    }
    if parts.subject_did.is_empty() {
        return Err(refuse("subject_did must be a non-empty string"));
    }
    if parts.validator_dids.is_empty() || parts.validator_dids.iter().any(String::is_empty) {
        return Err(refuse(
            "validator_dids must name at least one validator DID",
        ));
    }
    if parts.validator_dids.iter().any(|d| d == parts.subject_did) {
        return Err(refuse("an agent never vouches for itself"));
    }
    let issued = parts.issued_at_ns;
    let mut expires = issued + i128::from(parts.valid_seconds) * NS_PER_SECOND;
    // As in the reference, the full lifetime must end by the year 9999, even
    // when the authority state ends the voucher sooner.
    if written(issued).is_none() || written(expires).is_none() {
        return Err(refuse(
            "the voucher would start or end outside the years 1 to 9999",
        ));
    }
    if let Some(authority) = parts.authority {
        if parts.authority_epoch.is_some() {
            return Err(refuse(
                "pass the epoch inside `authority`, not as authority_epoch",
            ));
        }
        expires = expires.min(authority.valid_until_ns);
    }
    let mut subject = Map::new();
    subject.insert("id".into(), parts.subject_did.into());
    subject.insert("decayLambda".into(), json!(parts.decay_lambda));
    subject.insert("initialTrust".into(), json!(parts.initial_trust));
    subject.insert("maxTtl".into(), json!(parts.max_ttl_seconds));
    subject.insert("scope".into(), json!(parts.scope));
    if let Some(epoch) = parts.authority_epoch {
        if epoch > MAX_SAFE_INTEGER {
            return Err(refuse("authority_epoch must be at most 2^53 - 1"));
        }
        subject.insert("authorityEpoch".into(), json!(epoch));
    }
    if let Some(authority) = parts.authority {
        if authority.epoch > MAX_SAFE_INTEGER {
            return Err(refuse(
                "authority epoch must be a whole number from 0 to 2^53 - 1",
            ));
        }
        for (name, value) in [
            ("digest", &authority.digest),
            ("status", &authority.status),
            ("issuer", &authority.issuer),
        ] {
            if value.is_empty() {
                return Err(refuse(format!(
                    "authority {name} must be a non-empty string"
                )));
            }
        }
        subject.insert(
            "authorityStateDigest".into(),
            authority.digest.as_str().into(),
        );
        subject.insert("authorityEpoch".into(), json!(authority.epoch));
        subject.insert("authorityStatus".into(), authority.status.as_str().into());
        subject.insert("authorityIssuer".into(), authority.issuer.as_str().into());
    }
    if let Some(session) = parts.session_id {
        subject.insert("sessionId".into(), session.into());
    }
    let (Some(valid_from), Some(valid_until)) = (written(issued), written(expires)) else {
        return Err(refuse(
            "the voucher would start or end outside the years 1 to 9999",
        ));
    };
    // Written in whole seconds, it must end after it starts. An authority
    // state that ended by then leaves nothing to vouch for.
    if expires.div_euclid(NS_PER_SECOND) <= issued.div_euclid(NS_PER_SECOND) {
        return Err(refuse(
            "the voucher would end before it starts: the authority state has ended",
        ));
    }
    let id = match parts.voucher_id {
        Some(id) => id.to_string(),
        None => crate::issuance::new_credential_id()?,
    };
    let mut voucher = Map::new();
    voucher.insert("@context".into(), json!([VC_CONTEXT_V2, VOUCH_CONTEXT_V1]));
    voucher.insert("id".into(), id.into());
    voucher.insert(
        "type".into(),
        json!(["VerifiableCredential", SESSION_VOUCHER_TYPE]),
    );
    voucher.insert("issuer".into(), json!(parts.validator_dids));
    voucher.insert("validFrom".into(), valid_from.into());
    voucher.insert("validUntil".into(), valid_until.into());
    voucher.insert("credentialSubject".into(), Value::Object(subject));
    Ok(voucher)
}

/// The `id` every validator of a quorum gives the voucher for one heartbeat:
/// a UUID URN from SHA-256 over the JCS form of `{"heartbeat": <the
/// heartbeat's content digest>, "validators": <the DIDs, sorted, each once>}`,
/// with the version 8 and RFC 9562 variant bits set. Each validator works it
/// out alone and gets the same answer, and a resend gets the same id.
#[allow(dead_code)]
pub fn quorum_voucher_id(heartbeat_digest: &str, validator_dids: &[String]) -> Result<String> {
    if heartbeat_digest.is_empty() {
        return Err(refuse("heartbeat_digest must be a non-empty string"));
    }
    let mut members: Vec<&str> = validator_dids.iter().map(String::as_str).collect();
    members.sort_unstable();
    members.dedup();
    if members.is_empty() || members.iter().any(|d| d.is_empty()) {
        return Err(refuse(
            "validator_dids must name at least one validator DID",
        ));
    }
    let material = json!({"heartbeat": heartbeat_digest, "validators": members});
    let digest = Sha256::digest(crate::jcs::canonicalize(&material));
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&digest[..16]);
    raw[6] = (raw[6] & 0x0F) | 0x80;
    raw[8] = (raw[8] & 0x3F) | 0x80;
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// How many seconds trust takes to fall to half: ln 2 / decayLambda. A
/// heartbeat interval should be shorter. `decay_lambda` must be above zero.
#[allow(dead_code)]
pub fn half_life_seconds(decay_lambda: f64) -> Result<f64> {
    if decay_lambda.is_nan() || decay_lambda <= 0.0 {
        return Err(refuse(format!(
            "decayLambda must be positive to have a finite half-life, got {}",
            crate::grant_chain::py_repr_float(decay_lambda)
        )));
    }
    let half_life = core::f64::consts::LN_2 / decay_lambda;
    if !half_life.is_finite() {
        return Err(refuse(format!(
            "decayLambda is too small for a half-life a number can hold, got {}",
            crate::grant_chain::py_repr_float(decay_lambda)
        )));
    }
    Ok(half_life)
}

/// The longest time Python's `timedelta` holds, in microseconds.
const LONGEST_MICROSECONDS: i128 = 86_399_999_999_999_999_999;

/// Seconds as Python's `timedelta(seconds=...)` keeps them: whole
/// microseconds, the last one rounded half to even. For seconds from 0 up.
fn to_microseconds(seconds: f64) -> i128 {
    let whole = seconds.trunc();
    let mut micros = whole as i128 * 1_000_000;
    let scaled = 1_000_000.0 * (seconds - whole);
    let whole_scaled = scaled.trunc();
    micros += whole_scaled as i128;
    let left = scaled - whole_scaled;
    if left != 0.0 {
        let mut rounded = left.round();
        if (rounded - left).abs() == 0.5 {
            let odd = (micros & 1) as f64;
            rounded = 2.0 * ((left + odd) * 0.5).round() - odd;
        }
        micros += rounded as i128;
    }
    micros
}

/// How long, from `from_ns`, until the voucher's trust falls to `threshold`,
/// in seconds kept to the microsecond. None when it never does (a threshold
/// of zero or less, or no decay); 0 when it is already there (a threshold
/// above the starting trust included). The voucher is read with the core's
/// trust rule ([`crate::session_voucher::trust_inputs`]), which is stricter
/// than the reference here: a voucher it cannot read is an error.
#[allow(dead_code)]
pub fn time_until_threshold(voucher: &Value, threshold: f64, from_ns: i128) -> Result<Option<f64>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); voucher);
    let inputs = crate::session_voucher::trust_inputs(voucher)?;
    if !threshold.is_finite() {
        return Err(refuse("the threshold is not a finite number"));
    }
    if threshold <= 0.0 {
        return Ok(None);
    }
    if threshold > inputs.initial_trust {
        return Ok(Some(0.0));
    }
    if inputs.decay_lambda == 0.0 {
        return Ok(None);
    }
    let to_threshold = (inputs.initial_trust / threshold).ln() / inputs.decay_lambda;
    // Python holds times to the microsecond, digits past it dropped.
    let from_us = from_ns.div_euclid(1000);
    let elapsed = ((from_us - inputs.issued_at_us) as f64 / 1e6).max(0.0);
    let remaining = to_threshold - elapsed;
    if remaining.is_nan() {
        return Err(refuse("the time until the threshold is not a number"));
    }
    if remaining <= 0.0 {
        return Ok(Some(0.0));
    }
    let too_long = || refuse("the time until the threshold is too long to write");
    // 1e15 seconds is past the longest time; checked first so the
    // microseconds below never overflow.
    if remaining >= 1e15 {
        return Err(too_long());
    }
    let micros = to_microseconds(remaining);
    if micros > LONGEST_MICROSECONDS {
        return Err(too_long());
    }
    Ok(Some(micros as f64 / 1e6))
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: i128 = 1_767_225_600 * NS_PER_SECOND; // 2026-01-01T00:00:00Z

    fn parts<'a>(validators: &'a [String], scope: &'a [String]) -> VoucherParts<'a> {
        VoucherParts {
            subject_did: "did:web:agent.example.com",
            validator_dids: validators,
            decay_lambda: 0.01,
            initial_trust: 1.0,
            max_ttl_seconds: 3600,
            scope,
            valid_seconds: 60,
            authority_epoch: None,
            issued_at_ns: T0 + 500_000_000,
            voucher_id: Some("urn:uuid:00000000-0000-4000-8000-000000000001"),
            authority: None,
            session_id: Some("urn:uuid:s"),
        }
    }

    #[test]
    fn the_voucher_member_for_member() {
        let v = ["did:web:validator.example.com".to_string()];
        let scope = ["agent_actions".to_string()];
        let voucher = build_session_voucher(&parts(&v, &scope)).unwrap();
        assert_eq!(
            Value::Object(voucher),
            json!({
                "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
                "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
                "type": ["VerifiableCredential", "SessionVoucher"],
                "issuer": ["did:web:validator.example.com"],
                "validFrom": "2026-01-01T00:00:00Z",
                "validUntil": "2026-01-01T00:01:00Z",
                "credentialSubject": {"id": "did:web:agent.example.com", "decayLambda": 0.01,
                    "initialTrust": 1.0, "maxTtl": 3600, "scope": ["agent_actions"],
                    "sessionId": "urn:uuid:s"}
            })
        );
    }

    #[test]
    fn an_authority_state_caps_the_voucher_and_is_recorded_whole() {
        let v = ["did:web:v".to_string()];
        let authority = VoucherAuthority {
            digest: "uEiX".into(),
            epoch: 4,
            status: "active".into(),
            issuer: "did:web:boss".into(),
            valid_until_ns: T0 + 30 * NS_PER_SECOND,
        };
        let mut p = parts(&v, &[]);
        p.authority = Some(&authority);
        let voucher = build_session_voucher(&p).unwrap();
        assert_eq!(voucher["validUntil"], json!("2026-01-01T00:00:30Z"));
        let subject = &voucher["credentialSubject"];
        assert_eq!(subject["authorityEpoch"], json!(4));
        assert_eq!(subject["authorityIssuer"], json!("did:web:boss"));
        p.authority_epoch = Some(1);
        assert!(build_session_voucher(&p).is_err());
        let empty = VoucherAuthority {
            status: String::new(),
            ..authority.clone()
        };
        let mut p = parts(&v, &[]);
        p.authority = Some(&empty);
        assert!(build_session_voucher(&p).is_err());
    }

    #[test]
    fn a_voucher_that_cannot_be_made_is_refused() {
        let v = ["did:web:v".to_string()];
        let mut p = parts(&v, &[]);
        p.valid_seconds = 0;
        assert!(build_session_voucher(&p).is_err());
        let mut p = parts(&v, &[]);
        p.decay_lambda = f64::NAN;
        assert!(build_session_voucher(&p).is_err());
        let mut p = parts(&v, &[]);
        p.issued_at_ns = LAST_SECOND * NS_PER_SECOND;
        assert!(build_session_voucher(&p).is_err());
        let mut p = parts(&v, &[]);
        p.authority_epoch = Some(1 << 53);
        assert!(build_session_voucher(&p).is_err());
        // Before the year 1, or a lifetime past the year 9999 that an
        // authority state would cut short: refused, as in the reference.
        let mut p = parts(&v, &[]);
        p.issued_at_ns = (FIRST_SECOND - 1) * NS_PER_SECOND;
        assert!(build_session_voucher(&p).is_err());
        let early = VoucherAuthority {
            digest: "uEiX".into(),
            epoch: 1,
            status: "active".into(),
            issuer: "did:web:boss".into(),
            valid_until_ns: (FIRST_SECOND - 100) * NS_PER_SECOND,
        };
        let mut p = parts(&v, &[]);
        p.issued_at_ns = FIRST_SECOND * NS_PER_SECOND;
        p.authority = Some(&early);
        assert!(build_session_voucher(&p).is_err());
        let soon = VoucherAuthority {
            valid_until_ns: T0 + NS_PER_SECOND,
            ..early.clone()
        };
        let mut p = parts(&v, &[]);
        p.valid_seconds = 300_000_000_000;
        p.authority = Some(&soon);
        assert!(build_session_voucher(&p).is_err());
        // An authority state that ended at or before the start, even inside
        // the first second, leaves a voucher that ends before it starts.
        for until in [T0 - 10 * NS_PER_SECOND, T0, T0 + 900_000_000] {
            let ended = VoucherAuthority {
                valid_until_ns: until,
                ..early.clone()
            };
            let mut p = parts(&v, &[]);
            p.authority = Some(&ended);
            assert!(build_session_voucher(&p).is_err(), "{until}");
        }
        let one_more = VoucherAuthority {
            valid_until_ns: T0 + NS_PER_SECOND,
            ..early.clone()
        };
        let mut p = parts(&v, &[]);
        p.authority = Some(&one_more);
        assert_eq!(
            build_session_voucher(&p).unwrap()["validUntil"],
            json!("2026-01-01T00:00:01Z")
        );
        // Trust numbers below zero, no issuer, an empty issuer, and an
        // agent among its own issuers.
        for bad in [-1.0, -1e-300, f64::NEG_INFINITY] {
            let mut p = parts(&v, &[]);
            p.decay_lambda = bad;
            assert!(build_session_voucher(&p).is_err());
            let mut p = parts(&v, &[]);
            p.initial_trust = bad;
            assert!(build_session_voucher(&p).is_err());
        }
        let mut p = parts(&v, &[]);
        p.decay_lambda = 0.0;
        p.initial_trust = 0.0;
        assert!(build_session_voucher(&p).is_ok());
        let none: [String; 0] = [];
        assert!(build_session_voucher(&parts(&none, &[])).is_err());
        let empty = ["did:web:v".to_string(), String::new()];
        assert!(build_session_voucher(&parts(&empty, &[])).is_err());
        let itself = [
            "did:web:v".to_string(),
            "did:web:agent.example.com".to_string(),
        ];
        assert!(build_session_voucher(&parts(&itself, &[])).is_err());
        let mut p = parts(&v, &[]);
        p.subject_did = "";
        assert!(build_session_voucher(&p).is_err());
        let mut p = parts(&v, &[]);
        p.voucher_id = None;
        let random = build_session_voucher(&p).unwrap();
        assert!(random["id"].as_str().unwrap().starts_with("urn:uuid:"));
        assert_ne!(random["id"], build_session_voucher(&p).unwrap()["id"]);
    }

    #[test]
    fn a_quorum_id_ignores_order_and_repeats() {
        let a = quorum_voucher_id("abc", &["did:b".into(), "did:a".into()]).unwrap();
        let b =
            quorum_voucher_id("abc", &["did:a".into(), "did:b".into(), "did:a".into()]).unwrap();
        assert_eq!(a, b);
        assert_eq!(&a[23..24], "8");
        assert!("89ab".contains(&a[28..29]));
        assert_ne!(
            a,
            quorum_voucher_id("abd", &["did:a".into(), "did:b".into()]).unwrap()
        );
        assert!(quorum_voucher_id("", &["did:a".into()]).is_err());
        assert!(quorum_voucher_id("abc", &[]).is_err());
        assert!(quorum_voucher_id("abc", &["".into()]).is_err());
    }

    #[test]
    fn the_shared_trust_vectors() {
        assert_eq!(half_life_seconds(0.01).unwrap(), 69.31471805599453);
        assert_eq!(half_life_seconds(0.1).unwrap(), 6.931471805599452);
        assert!(half_life_seconds(0.0).is_err());
        assert!(half_life_seconds(-1.0).is_err());
        assert!(half_life_seconds(f64::NAN).is_err());
        assert!(half_life_seconds(5e-324).is_err());
        assert_eq!(half_life_seconds(f64::INFINITY).unwrap(), 0.0);
        let voucher = |lambda: f64| {
            json!({"type": ["VerifiableCredential", "SessionVoucher"],
                "validFrom": "2026-01-01T00:00:00Z",
                "credentialSubject": {"id": "did:web:a", "initialTrust": 1.0, "decayLambda": lambda}})
        };
        assert_eq!(
            time_until_threshold(&voucher(0.01), 0.5, T0).unwrap(),
            Some(69.314718)
        );
        assert_eq!(
            time_until_threshold(&voucher(0.01), 2.0, T0).unwrap(),
            Some(0.0)
        );
        assert_eq!(time_until_threshold(&voucher(0.0), 0.5, T0).unwrap(), None);
        assert_eq!(time_until_threshold(&voucher(0.01), 0.0, T0).unwrap(), None);
        assert_eq!(
            time_until_threshold(&voucher(0.01), 0.5, T0 + 100 * NS_PER_SECOND).unwrap(),
            Some(0.0)
        );
        assert_eq!(
            time_until_threshold(&voucher(0.01), 0.5, T0 - 100 * NS_PER_SECOND).unwrap(),
            Some(69.314718)
        );
        assert!(time_until_threshold(&json!({}), 0.5, T0).is_err());
        // Longer than Python's timedelta holds: an error there too.
        assert!(time_until_threshold(&voucher(1e-300), 0.5, T0).is_err());
        assert!(time_until_threshold(&voucher(1e-9), 0.5, T0)
            .unwrap()
            .is_some());
        assert!(time_until_threshold(&voucher(0.01), f64::NAN, T0).is_err());
    }

    #[test]
    fn microseconds_round_half_to_even() {
        // Each value is what Python's timedelta(seconds=x) keeps.
        assert_eq!(to_microseconds(1.0000005), 1_000_001);
        assert_eq!(to_microseconds(0.5e-6), 0);
        assert_eq!(to_microseconds(1.5e-6), 2);
        assert_eq!(to_microseconds(2.5e-6), 2);
        assert_eq!(to_microseconds(2.0), 2_000_000);
        assert_eq!(to_microseconds(1e-7), 0);
        assert_eq!(to_microseconds(123456.7891235), 123_456_789_123);
    }
}
