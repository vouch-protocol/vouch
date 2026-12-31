//! Budgets: a signed limit on what an agent may spend per payment, day,
//! month and payee.
//!
//! The rules are the ones of `vouch/profiles/budgets` in Python, which is the
//! reference. A budget credential names its issuer, the agent that pays, a
//! currency, the scopes it may be spent on, and any of four limits:
//! `perTransaction`, `daily`, `monthly` and `perCounterparty` (a cap for each
//! named payee).
//!
//! The total of the day and of the month belong to the issuer, the agent, the
//! currency and the scopes, not to one credential, so a renewed budget carries
//! them on. A cap on one payee counts for the life of one credential. All of
//! it is one record in the host's store (see [`crate::limit_record`]).
//!
//! Every call checks the credential again: the proof with the issuer's key,
//! that the proof is the issuer's own, that the agent is its subject, the
//! scope and the dates. Only then is a limit in it used.
//!
//! The day and the month never go back. The record keeps the latest time a
//! payment counted at, and the later of that and the host's `now` picks the
//! day and the month. "Not yet valid" is checked with the host's `now`, and
//! "expired" with the later time too. A refusal that comes from that later
//! time also says `clock_behind_last_payment`: the payment passes once the
//! host's clock gets there.
//!
//! Reasons are codes only, such as `over_daily`. The figures behind the first
//! limit that was passed are in `numbers`: what was spent, the amount and the
//! limit, as decimal text.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeMap;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::credentials::VC_CONTEXT_V2;
use crate::error::{CoreError, Result};
use crate::exact::Exact;
use crate::limit_record::{self, Stored, Swap};
use crate::payee::COUNTERPARTY_INVALID;
use crate::rule_request::object;
use crate::signed_record::{
    method_names_party, signature_problem, ProofProblem, SecondProof, SignerKeys,
};
use crate::time::{epoch_seconds_to_iso, parse_protocol_time_ns, window_state_ns, WindowState};

/// The scope a budget grants when none is given, and the scope a payment
/// needs when the caller names none.
const DEFAULT_SCOPE: &str = "payments";
/// How long a budget lasts when the caller does not say: one day.
const DEFAULT_VALID_SECONDS: u64 = 86_400;

const CONTEXT: &str = "https://vouch-protocol.com/budget/v1";
const CREDENTIAL_TYPE: &str = "VouchBudgetCredential";

const NS: i128 = 1_000_000_000;
const DAY_SECONDS: i64 = 86_400;
/// 9999-12-31T23:59:59Z, the last whole second a protocol time can name.
const LAST_SECOND: i64 = 253_402_300_799;

// What is wrong with the credential.
const MALFORMED: &str = "budget_credential_malformed";
const CURRENCY_NOT_SET: &str = "budget_currency_missing";
const KEY_UNUSABLE: &str = "budget_public_key_missing_or_unusable";
const PROOF_INVALID: &str = "budget_credential_proof_invalid";
const PROOF_ERROR: &str = "budget_credential_proof_error";
/// The budget carries the Ed25519 proof alone, and both are asked for.
const POST_QUANTUM_REQUIRED: &str = "budget_credential_post_quantum_required";
/// The budget carries both proofs, and no ML-DSA key was given to check one.
const MLDSA_KEY_MISSING: &str = "budget_credential_mldsa_key_missing";
const ISSUER_MISSING: &str = "budget_issuer_missing";
const ISSUER_MISMATCH: &str = "budget_issuer_mismatch";
const AGENT_MISSING: &str = "agent_did_missing";
const SUBJECT_MISMATCH: &str = "budget_subject_mismatch";
const NO_WINDOW: &str = "budget_credential_has_no_validity_window";
const SCOPE_MALFORMED: &str = "budget_scope_malformed";
const LIMIT_MALFORMED: &str = "budget_limit_malformed";
const WINDOW_MALFORMED: &str = "budget_credential_window_malformed";
const NOT_YET_VALID: &str = "budget_credential_not_yet_valid";
const EXPIRED: &str = "budget_credential_expired";
const INVERTED: &str = "budget_credential_inverted";
// What is wrong with the payment.
const AMOUNT_INVALID: &str = "amount_invalid";
const CURRENCY_MISSING: &str = "currency_missing";
const CURRENCY_MISMATCH: &str = "currency_mismatch";
const SCOPE_INVALID: &str = "scope_invalid";
const SCOPE_NOT_GRANTED: &str = "scope_not_granted";
const COUNTERPARTY_REQUIRED: &str = "counterparty_required";
const COUNTERPARTY_AMBIGUOUS: &str = "counterparty_ambiguous";
const OVER_PER_TRANSACTION: &str = "over_per_transaction";
const OVER_DAILY: &str = "over_daily";
const OVER_MONTHLY: &str = "over_monthly";
const OVER_COUNTERPARTY: &str = "over_counterparty";
const TALLY_OUT_OF_RANGE: &str = "tally_out_of_range";
/// A payment was counted at a later time than the host's clock shows, and
/// that is why this one is refused. It passes once the clock gets there.
const CLOCK_BEHIND: &str = "clock_behind_last_payment";
// What is wrong with a mandate.
const MANDATE_MALFORMED: &str = "mandate_malformed";
const MANDATE_PAYER_MISMATCH: &str = "mandate_payer_mismatch";
const MANDATE_MISSING_AMOUNT: &str = "mandate_missing_amount";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    MALFORMED,
    CURRENCY_NOT_SET,
    KEY_UNUSABLE,
    PROOF_INVALID,
    PROOF_ERROR,
    POST_QUANTUM_REQUIRED,
    MLDSA_KEY_MISSING,
    ISSUER_MISSING,
    ISSUER_MISMATCH,
    AGENT_MISSING,
    SUBJECT_MISMATCH,
    NO_WINDOW,
    SCOPE_MALFORMED,
    LIMIT_MALFORMED,
    WINDOW_MALFORMED,
    NOT_YET_VALID,
    EXPIRED,
    INVERTED,
    AMOUNT_INVALID,
    CURRENCY_MISSING,
    CURRENCY_MISMATCH,
    SCOPE_INVALID,
    SCOPE_NOT_GRANTED,
    COUNTERPARTY_INVALID,
    COUNTERPARTY_REQUIRED,
    COUNTERPARTY_AMBIGUOUS,
    OVER_PER_TRANSACTION,
    OVER_DAILY,
    OVER_MONTHLY,
    OVER_COUNTERPARTY,
    TALLY_OUT_OF_RANGE,
    CLOCK_BEHIND,
    MANDATE_MALFORMED,
    MANDATE_PAYER_MISMATCH,
    MANDATE_MISSING_AMOUNT,
];

// ---------------------------------------------------------------------------
// The five rules
// ---------------------------------------------------------------------------

/// An unsigned budget, for the host to sign.
///
/// `{"fn": "budget.build", "issuer": did, "subjectDid": did, "currency":
/// text, "perTransaction"?, "daily"?, "monthly"?, "perCounterparty"?: {name:
/// amount}, "scope"?: [text], "validSeconds"?: whole number, "now": time}` to
/// `{"credential": {...}}`. Each limit is a positive amount, as text or a
/// number, and is written as it was given. It lasts `validSeconds` (one day
/// when left out) from `now`. The host signs it with `prepare` and `attach`
/// of the proof rules, so the private key never comes here.
///
/// A cap in `perCounterparty` limits that payee only. Anyone it does not name
/// can be paid up to the other limits, so set a `daily` limit too.
pub(crate) fn build_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "issuer",
            "subjectDid",
            "currency",
            "perTransaction",
            "daily",
            "monthly",
            "perCounterparty",
            "scope",
            "validSeconds",
            "now",
        ],
    )?;
    let valid_seconds = match members.get("validSeconds") {
        None => DEFAULT_VALID_SECONDS,
        Some(v) => v.as_u64().filter(|s| *s > 0).ok_or_else(|| {
            error("\"validSeconds\" must be a whole number of seconds, above zero")
        })?,
    };
    let currency = match members.get("currency") {
        Some(Value::String(c)) if !c.is_empty() => c.clone(),
        _ => return Err(error("\"currency\" must be a non-empty string")),
    };
    let mut budget = Map::new();
    budget.insert("currency".into(), json!(currency));
    for name in ["perTransaction", "daily", "monthly"] {
        match members.get(name) {
            None | Some(Value::Null) => {}
            Some(value) => {
                Exact::amount(value).map_err(|why| error(format!("\"{name}\" {why}")))?;
                budget.insert(name.into(), value.clone());
            }
        }
    }
    match members.get("perCounterparty") {
        None | Some(Value::Null) => {}
        Some(Value::Object(caps)) => {
            // The error names no payee, so a payee's name never reaches a log.
            for cap in caps.values() {
                Exact::amount(cap)
                    .map_err(|why| error(format!("a \"perCounterparty\" cap {why}")))?;
            }
            if !caps.is_empty() {
                budget.insert("perCounterparty".into(), Value::Object(caps.clone()));
            }
        }
        Some(_) => return Err(error("\"perCounterparty\" must be an object of amounts")),
    }
    let scope = match members.get("scope") {
        None | Some(Value::Null) => vec![json!(DEFAULT_SCOPE)],
        Some(Value::String(_)) => {
            return Err(error("\"scope\" must be a list of strings, not a string"))
        }
        Some(Value::Array(items)) if items.is_empty() => vec![json!(DEFAULT_SCOPE)],
        Some(Value::Array(items))
            if items
                .iter()
                .all(|s| s.as_str().is_some_and(|s| !s.is_empty())) =>
        {
            items.clone()
        }
        Some(_) => return Err(error("\"scope\" must be a list of non-empty strings")),
    };
    let issuer = text_member(members, "issuer")?;
    let subject = text_member(members, "subjectDid")?;
    let now = members
        .get("now")
        .and_then(Value::as_str)
        .ok_or_else(|| error("\"now\" must be a protocol time"))?;
    // The error never quotes the caller's text, so it cannot reach a log.
    let from = parse_protocol_time_ns(now)
        .map_err(|_| error("\"now\" must be a protocol time"))?
        .div_euclid(NS) as i64;
    let until = i64::try_from(valid_seconds)
        .ok()
        .and_then(|s| from.checked_add(s))
        .filter(|u| *u <= LAST_SECOND)
        .ok_or_else(|| error("the budget would end after the year 9999"))?;
    Ok(json!({
        "credential": {
            "@context": [VC_CONTEXT_V2, CONTEXT],
            "type": ["VerifiableCredential", CREDENTIAL_TYPE],
            "issuer": issuer,
            "validFrom": epoch_seconds_to_iso(from),
            "validUntil": epoch_seconds_to_iso(until),
            "credentialSubject": {
                "id": subject,
                "budget": budget,
                "scope": scope,
            },
        }
    }))
}

/// One payment, as an outside mandate states it, against the limits alone.
/// Nothing is read from the store and nothing is counted.
///
/// `{"fn": "budget.mandate", "credential", "publicKey", "mldsaPublicKey"?,
/// "requirePostQuantum"?, "agentDid", "now", "mandate": {"amount",
/// "currency", "payee"?, "counterparty"?, "payer"?, "agent"?}, "scope"?}` to `{"allowed", "reasons", "numbers"}`.
///
/// The mandate's `payer` or `agent`, when given, must be `agentDid`. A
/// `payee` or `counterparty` is a name, or an object whose `id` is one, and
/// when both are given they must name the same payee.
pub(crate) fn mandate_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "credential",
            "publicKey",
            "mldsaPublicKey",
            "requirePostQuantum",
            "agentDid",
            "now",
            "mandate",
            "scope",
        ],
    )?;
    let call = Call::read(members)?;
    let mandate = member(members, "mandate")?;
    let Some(mandate) = mandate.as_object() else {
        return Ok(limit_record::answer(&[MANDATE_MALFORMED], None));
    };
    let budget = Budget::read(&call);
    let mut prefix = budget.failures.clone();
    for name in ["payer", "agent"] {
        if let Some(said) = mandate.get(name) {
            if !said.is_null() && said != call.agent_did {
                prefix.push(MANDATE_PAYER_MISMATCH);
                return Ok(limit_record::answer(&prefix, None));
            }
        }
    }
    let amount = match mandate.get("amount") {
        None | Some(Value::Null) => {
            prefix.push(MANDATE_MISSING_AMOUNT);
            return Ok(limit_record::answer(&prefix, None));
        }
        Some(amount) => amount,
    };
    let payee = match mandate_payee(mandate) {
        Ok(payee) => payee,
        Err(reason) => {
            prefix.push(reason);
            return Ok(limit_record::answer(&prefix, None));
        }
    };
    let payment = Payment {
        amount,
        counterparty: payee.as_ref(),
        currency: mandate.get("currency").filter(|v| !v.is_null()),
        scope: members.get("scope"),
    };
    let fresh = Totals::fresh(call.now_ns);
    Ok(judge(&budget, &payment, call.now_ns, Some(&fresh)).answer())
}

/// Check a payment and count it, in one step. The payment is allowed only
/// once it is counted, so a crash can leave too much counted, never too
/// little.
///
/// `{"fn": "budget.spend", "credential", "publicKey", "mldsaPublicKey"?,
/// "requirePostQuantum"?, "agentDid", "issuerDid"?, "now", "payment":
/// {"amount", "currency"?, "counterparty"?, "scope"?}, "stored"?}` to `read`, `swap` or `done` (see
/// [`crate::limit_record`]).
///
/// The totals are found by the issuer the credential names, so the
/// credential has to be that issuer's own. Its proof must name a key of its
/// issuer, and a `did:key` issuer must be the key that checked the proof. It
/// carries an ML-DSA proof too, checked with `mldsaPublicKey`, unless
/// `requirePostQuantum` is false.
/// For any other kind of DID, pass the key looked up for the credential's
/// own issuer, and name that issuer in `issuerDid`.
pub(crate) fn spend_json(request: &Value) -> Result<Value> {
    limit_rule(request, Mode::Spend)
}

/// Check a payment and count nothing: a dry run. For real spending use
/// `budget.spend`, since a check and a later record leave a race.
pub(crate) fn check_json(request: &Value) -> Result<Value> {
    limit_rule(request, Mode::Check)
}

/// Count a payment that was already made. The payment is `{"amount",
/// "counterparty"?}`, and it is counted whatever the limits say, since the
/// money has moved. It is not counted when the credential does not verify or
/// the amount cannot be read: the answer then says why.
pub(crate) fn record_json(request: &Value) -> Result<Value> {
    limit_rule(request, Mode::Record)
}

// ---------------------------------------------------------------------------
// The request
// ---------------------------------------------------------------------------

fn error(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

fn member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a Value> {
    members
        .get(name)
        .ok_or_else(|| error(format!("\"{name}\" is required")))
}

fn text_member(members: &Map<String, Value>, name: &str) -> Result<String> {
    match members.get(name) {
        Some(Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        _ => Err(error(format!("\"{name}\" must be a non-empty string"))),
    }
}

/// What every check is given: the credential, the issuer's keys, the agent
/// that pays, and the host's time.
struct Call<'a> {
    credential: Value,
    /// The issuer's keys, and what is asked of the ML-DSA proof.
    keys: SignerKeys,
    agent_did: &'a Value,
    /// The issuer the caller looked the key up for, when it names one. A
    /// credential from any other issuer is refused.
    issuer_did: Option<&'a str>,
    /// The host's time in nanoseconds, cut to the microsecond as Python
    /// holds it.
    now_ns: i128,
}

/// The issuer's Ed25519 key: Multikey text, or a JWK as an object or its
/// JSON text, checked with the strict rules. None when it is not usable.
fn issuer_key(public_key: &Value) -> Option<[u8; 32]> {
    match crate::decision::key_entry_from_json(public_key) {
        crate::decision::KeyEntry::Ed25519(key)
            if crate::proof_json::ed25519_public_key_problem(&key).is_none() =>
        {
            key.try_into().ok()
        }
        _ => None,
    }
}

impl<'a> Call<'a> {
    fn read(members: &'a Map<String, Value>) -> Result<Self> {
        let issuer_did = match members.get("issuerDid") {
            None | Some(Value::Null) => None,
            Some(Value::String(did)) if !did.is_empty() => Some(did.as_str()),
            Some(_) => return Err(error("\"issuerDid\" must be a DID, or left out")),
        };
        let credential = match member(members, "credential")? {
            // The credential as it was received. Text that is not JSON, or
            // names a member twice, is not a credential.
            Value::String(text) => {
                crate::authority_state::parse_json_no_duplicates(text).unwrap_or(Value::Null)
            }
            other => other.clone(),
        };
        let now = member(members, "now")?
            .as_str()
            .ok_or_else(|| error("\"now\" must be a protocol time"))?;
        // The error never quotes the caller's text, so it cannot reach a log.
        let now_ns =
            parse_protocol_time_ns(now).map_err(|_| error("\"now\" must be a protocol time"))?;
        Ok(Call {
            credential,
            keys: SignerKeys {
                ed25519: issuer_key(member(members, "publicKey")?),
                mldsa: crate::hybrid::mldsa_public_member(
                    members.get("mldsaPublicKey"),
                    "mldsaPublicKey",
                )?,
                second: SecondProof::from_json(members.get("requirePostQuantum"))?,
            },
            agent_did: member(members, "agentDid")?,
            issuer_did,
            now_ns: now_ns - now_ns.rem_euclid(1_000),
        })
    }
}

/// A payment as the caller states it.
struct Payment<'a> {
    amount: &'a Value,
    counterparty: Option<&'a Value>,
    currency: Option<&'a Value>,
    /// None when the caller names no scope: the default scope.
    scope: Option<&'a Value>,
}

impl<'a> Payment<'a> {
    fn read(members: &'a Map<String, Value>, mode: Mode) -> Result<Self> {
        let payment = member(members, "payment")?;
        let payment = if mode == Mode::Record {
            object(payment, &["amount", "counterparty"])?
        } else {
            object(payment, &["amount", "currency", "counterparty", "scope"])?
        };
        Ok(Payment {
            amount: member(payment, "amount")?,
            counterparty: payment.get("counterparty").filter(|v| !v.is_null()),
            currency: payment.get("currency").filter(|v| !v.is_null()),
            scope: payment.get("scope"),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Spend,
    Check,
    Record,
    Reset,
}

fn limit_rule(request: &Value, mode: Mode) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "credential",
            "publicKey",
            "mldsaPublicKey",
            "requirePostQuantum",
            "agentDid",
            "issuerDid",
            "now",
            "payment",
            "stored",
        ],
    )?;
    let call = Call::read(members)?;
    let budget = Budget::read(&call);
    if mode == Mode::Reset {
        return reset(request, &budget, call.now_ns);
    }
    let payment = Payment::read(members, mode)?;

    if mode == Mode::Record {
        return record(request, &budget, &payment, call.now_ns);
    }
    if !budget.failures.is_empty() {
        // Refused whatever is stored, so the store is not asked. The totals of
        // a credential that does not verify are never shared.
        let fresh = Totals::fresh(call.now_ns);
        return Ok(limit_record::done(
            judge(&budget, &payment, call.now_ns, Some(&fresh)).answer(),
        ));
    }
    let not_known = |reason: &'static str| budget.not_known(&payment, call.now_ns, reason);
    let text = match limit_record::stored(request, &budget.key)? {
        Stored::NotRead => {
            return Ok(limit_record::ask_read(
                &budget.key,
                not_known(limit_record::UNAVAILABLE),
            ))
        }
        Stored::NotText => return Ok(limit_record::done(not_known(limit_record::UNREADABLE))),
        Stored::Nothing => None,
        Stored::Text(text) => Some(text),
    };
    let Some(mut totals) = Totals::load(&budget.key, text, call.now_ns) else {
        return Ok(limit_record::done(not_known(limit_record::UNREADABLE)));
    };
    let judged = judge(&budget, &payment, call.now_ns, Some(&totals));
    if mode == Mode::Check || !judged.reasons.is_empty() {
        return Ok(limit_record::done(judged.answer()));
    }
    // A yes always comes with the amount it counts. Without one, refuse.
    let Some(amount) = judged.amount.as_ref() else {
        return Ok(limit_record::done(not_known(AMOUNT_INVALID)));
    };
    let capped = judged
        .payee
        .as_deref()
        .filter(|name| budget.caps.contains_key(*name));
    if totals
        .add(amount, &budget.digest, capped, budget.ends)
        .is_none()
    {
        // The check above added the same numbers, so this does not happen.
        return Ok(limit_record::done(not_known(TALLY_OUT_OF_RANGE)));
    }
    let Some((new, keep_until)) = totals.written(&budget.key, budget.ends) else {
        return Ok(limit_record::done(not_known(limit_record::FULL)));
    };
    Ok(limit_record::ask_swap(Swap {
        key: budget.key.clone(),
        old: text.map(str::to_owned),
        new,
        keep_until,
        if_swapped: judged.answer(),
        if_failed: not_known(limit_record::UNAVAILABLE),
        if_busy: not_known(limit_record::BUSY),
    }))
}

/// `budget.reset`: start the totals again at zero from the current time,
/// for every budget that shares them. For the person who runs the verifier,
/// after a wrong clock or a record that cannot be read. The record keeps its
/// change count, so an old text never comes back.
pub(crate) fn reset_json(request: &Value) -> Result<Value> {
    limit_rule(request, Mode::Reset)
}

fn reset(request: &Value, budget: &Budget, now_ns: i128) -> Result<Value> {
    let mut reasons = budget.failures.clone();
    if reasons.is_empty() {
        reasons.extend(budget.window_failures(now_ns));
    }
    if !reasons.is_empty() {
        return Ok(limit_record::done(limit_record::answer(&reasons, None)));
    }
    let ok = || limit_record::answer(&[], None);
    let refused = |reason: &str| limit_record::answer(&[reason], None);
    let text = match limit_record::stored(request, &budget.key)? {
        Stored::NotRead => {
            return Ok(limit_record::ask_read(
                &budget.key,
                refused(limit_record::UNAVAILABLE),
            ))
        }
        Stored::NotText => return Ok(limit_record::done(refused(limit_record::UNREADABLE))),
        Stored::Nothing => return Ok(limit_record::done(ok())),
        Stored::Text(text) => text,
    };
    let mut fresh = Totals::fresh(now_ns);
    match Totals::load(&budget.key, Some(text), now_ns) {
        Some(held) => {
            fresh.count = held.count;
            fresh.keep_until = held.keep_until;
        }
        // A record that cannot be read is replaced as well. Its number is
        // not known, so the new one counts on from the time in seconds: more
        // than any number a record gets one change at a time.
        None => fresh.count = u64::try_from(seconds(now_ns)).unwrap_or(0),
    }
    let Some((new, keep_until)) = fresh.written(&budget.key, budget.ends) else {
        return Ok(limit_record::done(refused(limit_record::FULL)));
    };
    Ok(limit_record::ask_swap(Swap {
        key: budget.key.clone(),
        old: Some(text.to_owned()),
        new,
        keep_until,
        if_swapped: ok(),
        if_failed: refused(limit_record::UNAVAILABLE),
        if_busy: refused(limit_record::BUSY),
    }))
}

/// `budget.record`: count a payment that was made. Its time has to fall
/// inside the credential's dates, because every budget that shares the totals
/// counts on from that time.
fn record(request: &Value, budget: &Budget, payment: &Payment, now_ns: i128) -> Result<Value> {
    let mut reasons = budget.failures.clone();
    let amount = Exact::amount(payment.amount).ok();
    if amount.is_none() {
        reasons.push(AMOUNT_INVALID);
    }
    if reasons.is_empty() {
        reasons.extend(budget.window_failures(now_ns));
    }
    let (Some(amount), true) = (amount, reasons.is_empty()) else {
        return Ok(limit_record::done(limit_record::answer(&reasons, None)));
    };
    let refused = |reason: &str| limit_record::answer(&[reason], None);
    let text = match limit_record::stored(request, &budget.key)? {
        Stored::NotRead => {
            return Ok(limit_record::ask_read(
                &budget.key,
                refused(limit_record::UNAVAILABLE),
            ))
        }
        Stored::NotText => return Ok(limit_record::done(refused(limit_record::UNREADABLE))),
        Stored::Nothing => None,
        Stored::Text(text) => Some(text),
    };
    let Some(mut totals) = Totals::load(&budget.key, text, now_ns) else {
        return Ok(limit_record::done(refused(limit_record::UNREADABLE)));
    };
    // A name that cannot be read is counted in the day and the month only.
    let payee = payment
        .counterparty
        .and_then(Value::as_str)
        .and_then(payee_name)
        .filter(|name| budget.caps.contains_key(name));
    if totals
        .add(&amount, &budget.digest, payee.as_deref(), budget.ends)
        .is_none()
    {
        return Ok(limit_record::done(refused(TALLY_OUT_OF_RANGE)));
    }
    let Some((new, keep_until)) = totals.written(&budget.key, budget.ends) else {
        return Ok(limit_record::done(refused(limit_record::FULL)));
    };
    Ok(limit_record::ask_swap(Swap {
        key: budget.key.clone(),
        old: text.map(str::to_owned),
        new,
        keep_until,
        if_swapped: limit_record::answer(&[], None),
        if_failed: refused(limit_record::UNAVAILABLE),
        if_busy: refused(limit_record::BUSY),
    }))
}

// ---------------------------------------------------------------------------
// The credential
// ---------------------------------------------------------------------------

/// What a budget credential says, once checked.
struct Budget {
    /// What is wrong with it. Every payment is refused when this is not empty.
    failures: Vec<&'static str>,
    currency: Option<String>,
    per_transaction: Option<Exact>,
    daily: Option<Exact>,
    monthly: Option<Exact>,
    /// Each payee's one name, and its cap (the lowest, when two spellings of
    /// one payee have a cap).
    caps: BTreeMap<String, Exact>,
    valid_from: Option<Value>,
    valid_until: Option<Value>,
    scopes: Vec<String>,
    /// When the credential ends, in whole seconds, rounded up.
    ends: Option<i64>,
    /// The key of its record in the store.
    key: String,
    /// Its content digest, which the caps on payees are kept under.
    digest: String,
}

impl Budget {
    fn read(call: &Call) -> Budget {
        let mut budget = Budget {
            failures: Vec::new(),
            currency: None,
            per_transaction: None,
            daily: None,
            monthly: None,
            caps: BTreeMap::new(),
            valid_from: None,
            valid_until: None,
            scopes: Vec::new(),
            ends: None,
            key: String::new(),
            digest: String::new(),
        };
        let mut failures = Vec::new();
        budget.check(&mut failures, call);
        budget.failures = failures;
        budget.ends = budget.valid_until.as_ref().and_then(end_second);
        if budget.failures.is_empty() {
            budget.name_totals(&call.credential, call.agent_did);
        }
        budget
    }

    /// The checks, in the reference's order. What fails goes in `f`.
    fn check(&mut self, f: &mut Vec<&'static str>, call: &Call) {
        let (credential, agent_did) = (&call.credential, call.agent_did);
        let Some(document) = credential.as_object() else {
            f.push(MALFORMED);
            return;
        };
        let subject = document.get("credentialSubject").and_then(Value::as_object);
        let Some((subject, limits)) =
            subject.and_then(|s| Some((s, s.get("budget")?.as_object()?)))
        else {
            f.push(MALFORMED);
            return;
        };
        self.currency = limits
            .get("currency")
            .and_then(Value::as_str)
            .filter(|c| !c.is_empty())
            .map(str::to_owned);
        if self.currency.is_none() {
            f.push(CURRENCY_NOT_SET);
        }

        let key = call.keys.ed25519;
        let mut verified = false;
        // A proof of the set names somebody else than the issuer.
        let mut foreign = false;
        match &key {
            None => f.push(KEY_UNUSABLE),
            Some(key) => {
                let issuer = crate::credentials::issuer_did(credential).unwrap_or_default();
                match signature_problem(credential, issuer, key, call.keys.rule()) {
                    None => verified = true,
                    Some(ProofProblem::NotByParty) => foreign = true,
                    Some(ProofProblem::Invalid) => f.push(PROOF_INVALID),
                    Some(ProofProblem::PostQuantumRequired) => f.push(POST_QUANTUM_REQUIRED),
                    Some(ProofProblem::MldsaKeyMissing) => f.push(MLDSA_KEY_MISSING),
                    Some(_) => f.push(PROOF_ERROR),
                }
            }
        }

        // The totals are found by the issuer's name, so the proof has to be
        // the issuer's own.
        let issuer = match document.get("issuer") {
            Some(Value::Object(o)) => o.get("id"),
            other => other,
        };
        match issuer.and_then(Value::as_str).filter(|s| !s.is_empty()) {
            None => f.push(ISSUER_MISSING),
            Some(issuer) if call.issuer_did.is_some_and(|pinned| pinned != issuer) => {
                f.push(ISSUER_MISMATCH)
            }
            Some(issuer) => {
                let not_theirs = verified
                    && !key.is_some_and(|key| method_names_party(credential, issuer, &key));
                if foreign || not_theirs {
                    f.push(ISSUER_MISMATCH);
                }
            }
        }

        if agent_did.as_str().is_none_or(str::is_empty) {
            f.push(AGENT_MISSING);
        } else if subject.get("id") != Some(agent_did) {
            f.push(SUBJECT_MISMATCH);
        }

        self.valid_from = document.get("validFrom").filter(|v| !v.is_null()).cloned();
        self.valid_until = document.get("validUntil").filter(|v| !v.is_null()).cloned();
        if self.valid_from.is_none() && self.valid_until.is_none() {
            f.push(NO_WINDOW);
        }

        match subject.get("scope").and_then(Value::as_array) {
            Some(items)
                if !items.is_empty()
                    && items
                        .iter()
                        .all(|s| s.as_str().is_some_and(|s| !s.is_empty())) =>
            {
                self.scopes = items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
            }
            _ => f.push(SCOPE_MALFORMED),
        }

        for (name, slot) in [
            ("perTransaction", &mut self.per_transaction),
            ("daily", &mut self.daily),
            ("monthly", &mut self.monthly),
        ] {
            match limits.get(name) {
                None | Some(Value::Null) => {}
                Some(value) => match Exact::amount(value) {
                    Ok(limit) => *slot = Some(limit),
                    Err(_) => f.push(LIMIT_MALFORMED),
                },
            }
        }
        // A value Python reads as false is no caps at all.
        match limits.get("perCounterparty") {
            Some(Value::Object(caps)) => {
                for (name, value) in caps {
                    let Some(name) = payee_name(name) else {
                        f.push(LIMIT_MALFORMED);
                        continue;
                    };
                    let Ok(cap) = Exact::amount(value) else {
                        f.push(LIMIT_MALFORMED);
                        continue;
                    };
                    // Two spellings of one payee: the lower cap holds.
                    let lower = match self.caps.get(&name) {
                        Some(held) if cap.above(held) => held.clone(),
                        _ => cap,
                    };
                    self.caps.insert(name, lower);
                }
            }
            None | Some(Value::Null) | Some(Value::Bool(false)) => {}
            Some(Value::Number(n)) if n.as_f64() == Some(0.0) => {}
            Some(Value::String(s)) if s.is_empty() => {}
            Some(Value::Array(items)) if items.is_empty() => {}
            Some(_) => f.push(LIMIT_MALFORMED),
        }
    }

    /// The key of the record, from the signed fields, and the digest the caps
    /// on payees are kept under.
    fn name_totals(&mut self, credential: &Value, agent_did: &Value) {
        let issuer = match credential.get("issuer") {
            Some(Value::Object(o)) => o.get("id").cloned(),
            other => other.cloned(),
        };
        let mut scopes = self.scopes.clone();
        scopes.sort();
        scopes.dedup();
        let named = json!({
            "agent": agent_did,
            "currency": self.currency,
            "issuer": issuer,
            "scope": scopes,
        });
        self.key = limit_record::key("budget", &named);
        let mut unsigned = credential.clone();
        if let Some(members) = unsigned.as_object_mut() {
            members.remove("proof");
        }
        self.digest = crate::grant_chain::multihash_text(&Sha256::digest(
            crate::jcs::canonicalize(&unsigned),
        ));
    }

    /// Where `at` falls against the credential's dates.
    fn window_failures(&self, at_ns: i128) -> Option<&'static str> {
        let bound = |v: &Option<Value>| -> core::result::Result<Option<i128>, ()> {
            match v {
                None => Ok(None),
                Some(Value::String(s)) => parse_protocol_time_ns(s).map(Some).map_err(|_| ()),
                Some(_) => Err(()),
            }
        };
        let (Ok(from), Ok(until)) = (bound(&self.valid_from), bound(&self.valid_until)) else {
            return Some(WINDOW_MALFORMED);
        };
        match window_state_ns(at_ns, from, until, 0) {
            WindowState::Ok => None,
            WindowState::NotYetValid => Some(NOT_YET_VALID),
            WindowState::Expired => Some(EXPIRED),
            WindowState::Inverted => Some(INVERTED),
        }
    }

    /// The refusal when the totals are not known: what the payment fails on
    /// its own, and why the totals are not known.
    fn not_known(&self, payment: &Payment, now_ns: i128, reason: &'static str) -> Value {
        let mut judged = judge(self, payment, now_ns, None);
        judged.reasons.push(reason);
        judged.answer()
    }
}

/// When a budget ends, in whole seconds: `validUntil`, rounded up to the
/// next second when it has microseconds. None when it cannot be read, or
/// would end after the year 9999.
fn end_second(valid_until: &Value) -> Option<i64> {
    let ns = parse_protocol_time_ns(valid_until.as_str()?).ok()?;
    let second = ns.div_euclid(NS) as i64;
    let micros = ns.rem_euclid(NS) / 1_000;
    let end = if micros != 0 { second + 1 } else { second };
    (end <= LAST_SECOND).then_some(end)
}

/// The one name a payee has, however it is spelled, or None when the name
/// cannot be read. The rules are in `payee.rs`.
fn payee_name(name: &str) -> Option<String> {
    crate::payee::normalize(name).filter(|payee| !payee.is_empty())
}

/// The payee a mandate names, or the reason it cannot be used.
fn mandate_payee(
    mandate: &Map<String, Value>,
) -> core::result::Result<Option<Value>, &'static str> {
    let mut names: Vec<&str> = Vec::new();
    for field in ["payee", "counterparty"] {
        let value = match mandate.get(field) {
            None | Some(Value::Null) => continue,
            Some(Value::Object(o)) => o.get("id"),
            Some(other) => Some(other),
        };
        match value.and_then(Value::as_str) {
            Some(name) if payee_name(name).is_some() => names.push(name),
            _ => return Err(COUNTERPARTY_INVALID),
        }
    }
    let Some(first) = names.first() else {
        return Ok(None);
    };
    let one = payee_name(first);
    if names.iter().any(|name| payee_name(name) != one) {
        return Err(COUNTERPARTY_AMBIGUOUS);
    }
    Ok(Some(json!(first)))
}

// ---------------------------------------------------------------------------
// Judging one payment
// ---------------------------------------------------------------------------

/// What a payment was judged to be.
struct Judged {
    reasons: Vec<&'static str>,
    numbers: Option<Value>,
    amount: Option<Exact>,
    payee: Option<String>,
}

impl Judged {
    fn answer(&self) -> Value {
        limit_record::answer(&self.reasons, self.numbers.clone())
    }

    /// Keep the figures of the first limit that was passed.
    fn passed(
        &mut self,
        reason: &'static str,
        spent: Option<&Exact>,
        amount: &Exact,
        limit: &Exact,
    ) {
        self.reasons.push(reason);
        if self.numbers.is_none() {
            self.numbers = Some(json!({
                "spent": spent.map(Exact::plain),
                "amount": amount.plain(),
                "limit": limit.plain(),
            }));
        }
    }
}

/// Judge one payment, in the reference's order. `totals` is None when the
/// store did not say, and then only what needs no total is checked.
fn judge(budget: &Budget, payment: &Payment, now_ns: i128, totals: Option<&Totals>) -> Judged {
    let mut judged = Judged {
        reasons: budget.failures.clone(),
        numbers: None,
        amount: None,
        payee: None,
    };
    let Ok(amount) = Exact::amount(payment.amount) else {
        judged.reasons.push(AMOUNT_INVALID);
        return judged;
    };

    let mut window = budget.window_failures(now_ns);
    // True when the refusal comes from a payment counted at a later time
    // than the host's clock shows.
    let mut behind = false;
    if window.is_none() {
        if let Some(t) = totals.filter(|t| t.at_ns > now_ns) {
            // It started by this computer's clock. It ends by the later time.
            window = budget.window_failures(t.at_ns);
            behind = window.is_some();
        }
    }
    judged.reasons.extend(window);

    match (payment.currency, &budget.currency) {
        (None, _) => judged.reasons.push(CURRENCY_MISSING),
        (Some(said), Some(mine)) if said.as_str() != Some(mine.as_str()) => {
            judged.reasons.push(CURRENCY_MISMATCH)
        }
        _ => {}
    }

    match payment.scope {
        None => {
            if budget.failures.is_empty() && !budget.scopes.iter().any(|s| s == DEFAULT_SCOPE) {
                judged.reasons.push(SCOPE_NOT_GRANTED);
            }
        }
        Some(Value::String(scope)) if !scope.is_empty() => {
            if budget.failures.is_empty() && !budget.scopes.contains(scope) {
                judged.reasons.push(SCOPE_NOT_GRANTED);
            }
        }
        Some(_) => judged.reasons.push(SCOPE_INVALID),
    }

    let payee = payment
        .counterparty
        .map(|name| name.as_str().and_then(payee_name));
    if let Some(None) = payee {
        judged.reasons.push(COUNTERPARTY_INVALID);
    }
    let payee = payee.flatten();
    if !budget.caps.is_empty() && payment.counterparty.is_none() {
        judged.reasons.push(COUNTERPARTY_REQUIRED);
    }

    if let Some(limit) = &budget.per_transaction {
        if amount.above(limit) {
            judged.passed(OVER_PER_TRANSACTION, None, &amount, limit);
        }
    }
    if let Some(totals) = totals {
        let cap = payee.as_ref().and_then(|name| budget.caps.get(name));
        let paid = match (cap, &payee) {
            (Some(_), Some(name)) => totals.paid(&budget.digest, name),
            _ => Exact::zero(),
        };
        let sums = (
            totals.day.add(&amount),
            totals.month.add(&amount),
            paid.add(&amount),
        );
        let (Some(day), Some(month), Some(to_payee)) = sums else {
            judged.reasons.push(TALLY_OUT_OF_RANGE);
            return judged;
        };
        let (at, now) = (seconds(totals.at_ns), seconds(now_ns));
        if let Some(limit) = budget.daily.as_ref().filter(|limit| day.above(limit)) {
            judged.passed(OVER_DAILY, Some(&totals.day), &amount, limit);
            behind |= at.div_euclid(DAY_SECONDS) != now.div_euclid(DAY_SECONDS);
        }
        if let Some(limit) = budget.monthly.as_ref().filter(|limit| month.above(limit)) {
            judged.passed(OVER_MONTHLY, Some(&totals.month), &amount, limit);
            behind |= year_month(at) != year_month(now);
        }
        if let Some(limit) = cap.filter(|cap| to_payee.above(cap)) {
            judged.passed(OVER_COUNTERPARTY, Some(&paid), &amount, limit);
        }
        if behind {
            judged.reasons.push(CLOCK_BEHIND);
        }
    }
    judged.amount = Some(amount);
    judged.payee = payee;
    judged
}

// ---------------------------------------------------------------------------
// The record of one budget
// ---------------------------------------------------------------------------

/// What a payee got under one credential, and when that credential ends.
struct Held {
    /// Payee key to total, as the record holds them.
    spent: BTreeMap<String, String>,
    until: Option<String>,
}

/// What the record of one budget says: the latest time a payment counted at,
/// the total of that day and of that month, and the totals of each capped
/// payee under each live credential.
struct Totals {
    count: u64,
    /// The later of the host's time and the latest time counted.
    at_ns: i128,
    day: Exact,
    month: Exact,
    /// When the store may let the record go, in seconds, or None for good.
    keep_until: Option<i64>,
    caps: BTreeMap<String, Held>,
}

impl Totals {
    /// No record yet. The time is cut to whole seconds, as the record writes
    /// it, so what is judged here is what the next reader sees.
    fn fresh(now_ns: i128) -> Totals {
        let now_ns = now_ns - now_ns.rem_euclid(NS);
        Totals {
            count: 0,
            at_ns: now_ns,
            day: Exact::zero(),
            month: Exact::zero(),
            keep_until: Some(seconds(now_ns)),
            caps: BTreeMap::new(),
        }
    }

    /// The record's text, or no record. None when the text is not a record of
    /// this budget.
    fn load(key: &str, text: Option<&str>, now_ns: i128) -> Option<Totals> {
        let mut totals = Totals::fresh(now_ns);
        // From here on the host's time is in whole seconds too.
        let now_ns = totals.at_ns;
        let Some(text) = text else {
            return Some(totals);
        };
        let record = limit_record::read(text, key)?;
        let fields = &record.fields;
        let names = [
            "caps",
            "day",
            "format",
            "keepUntil",
            "key",
            "latest",
            "month",
            "n",
        ];
        if fields.len() != names.len() || !names.iter().all(|n| fields.contains_key(*n)) {
            return None;
        }
        let latest = moment(fields["latest"].as_str()?)?;
        let at_ns = now_ns.max(i128::from(latest) * NS);
        let day = Exact::total(fields["day"].as_str()?)?;
        let month = Exact::total(fields["month"].as_str()?)?;
        totals.keep_until = match &fields["keepUntil"] {
            Value::Null => None,
            Value::String(s) => Some(moment(s)?),
            _ => return None,
        };
        for (digest, held) in fields["caps"].as_object()? {
            let held = held.as_object()?;
            if held.len() != 2 {
                return None;
            }
            let until = match held.get("until")? {
                Value::Null => None,
                Value::String(s) => Some((s.clone(), moment(s)?)),
                _ => return None,
            };
            let mut spent = BTreeMap::new();
            for (payee, total) in held.get("spent")?.as_object()? {
                let total = total.as_str()?;
                Exact::total(total)?;
                spent.insert(payee.clone(), total.to_owned());
            }
            if until
                .as_ref()
                .is_some_and(|(_, ends)| i128::from(*ends) * NS < at_ns)
            {
                continue; // that credential has ended, so its caps make room
            }
            totals.caps.insert(
                digest.clone(),
                Held {
                    spent,
                    until: until.map(|(text, _)| text),
                },
            );
        }
        if day.above(&month) {
            return None;
        }
        totals.count = record.n;
        totals.at_ns = at_ns;
        let at = seconds(at_ns);
        if at.div_euclid(DAY_SECONDS) == latest.div_euclid(DAY_SECONDS) {
            totals.day = day;
        }
        if year_month(at) == year_month(latest) {
            totals.month = month;
        }
        Some(totals)
    }

    /// What a capped payee got under one credential.
    fn paid(&self, digest: &str, payee: &str) -> Exact {
        self.caps
            .get(digest)
            .and_then(|held| held.spent.get(&crate::payee::record_key(payee)))
            .and_then(|total| Exact::total(total))
            .unwrap_or_else(Exact::zero)
    }

    /// Count a payment. `payee` is None for one without a cap. None, with
    /// nothing changed, when a total would leave the range it is exact in.
    fn add(
        &mut self,
        amount: &Exact,
        digest: &str,
        payee: Option<&str>,
        ends: Option<i64>,
    ) -> Option<()> {
        let day = self.day.add(amount)?;
        let month = self.month.add(amount)?;
        if let Some(payee) = payee {
            let paid = self.paid(digest, payee).add(amount)?;
            let held = self.caps.entry(digest.to_owned()).or_insert_with(|| Held {
                spent: BTreeMap::new(),
                until: ends.map(epoch_seconds_to_iso),
            });
            held.spent
                .insert(crate::payee::record_key(payee), paid.plain());
        }
        self.day = day;
        self.month = month;
        Some(())
    }

    /// The record's new text, and how long the store keeps it: to the end of
    /// the month in which the budget ends, and a day more. None when the
    /// record would be too large.
    fn written(&self, key: &str, ends: Option<i64>) -> Option<(String, Option<String>)> {
        let at = seconds(self.at_ns);
        let keep = match (ends, self.keep_until) {
            (Some(ends), Some(keep)) => {
                next_month(ends.max(at)).map(|first| keep.max(first + DAY_SECONDS))
            }
            _ => None,
        };
        let caps: Map<String, Value> = self
            .caps
            .iter()
            .map(|(digest, held)| {
                (
                    digest.clone(),
                    json!({"spent": held.spent, "until": held.until}),
                )
            })
            .collect();
        let mut fields = Map::new();
        fields.insert("caps".into(), Value::Object(caps));
        fields.insert("day".into(), json!(self.day.plain()));
        fields.insert("keepUntil".into(), json!(keep.map(epoch_seconds_to_iso)));
        fields.insert("latest".into(), json!(epoch_seconds_to_iso(at)));
        fields.insert("month".into(), json!(self.month.plain()));
        let text = limit_record::write(key, self.count + 1, fields)?;
        Some((text, keep.map(epoch_seconds_to_iso)))
    }
}

/// Whole seconds of a time in nanoseconds, rounded down.
fn seconds(ns: i128) -> i64 {
    ns.div_euclid(NS) as i64
}

/// A time as a record holds it, `YYYY-MM-DDTHH:MM:SSZ` exactly, in seconds.
fn moment(text: &str) -> Option<i64> {
    let ns = parse_protocol_time_ns(text).ok()?;
    let second = ns.div_euclid(NS) as i64;
    (epoch_seconds_to_iso(second) == text).then_some(second)
}

/// The year and month of a time in seconds, in UTC.
fn year_month(second: i64) -> (i64, i64) {
    let (year, month, _) = civil(second.div_euclid(DAY_SECONDS));
    (year, month)
}

/// Midnight on the first day of the month after `second`. None past the year
/// 9999.
fn next_month(second: i64) -> Option<i64> {
    let (year, month) = year_month(second);
    let (year, month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    (year <= 9999).then(|| days_from_civil(year, month, 1) * DAY_SECONDS)
}

/// Year, month and day of a count of days since 1970-01-01 (Howard Hinnant's
/// civil-from-days).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Days since 1970-01-01 of a date (Howard Hinnant's days-from-civil).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_integrity::{sign, BuildProofOptions};
    use crate::keys::Ed25519KeyPair;
    use std::collections::HashMap;

    const AGENT: &str = "did:key:z6MkagentAgentAgent";
    const DAY1: &str = "2026-03-05T10:00:00Z";

    struct Issuer {
        seed: [u8; 32],
        did: String,
        key: String,
    }

    fn issuer(byte: u8) -> Issuer {
        let seed = [byte; 32];
        let pair = Ed25519KeyPair::from_seed(&seed);
        let key = crate::proof_json::multikey_encode("Ed25519", &pair.public_key()).unwrap();
        Issuer {
            seed,
            did: format!("did:key:{key}"),
            key,
        }
    }

    fn signed(by: &Issuer, unsigned: &Value) -> Value {
        let method = format!("{}#{}", by.did, by.key);
        sign(unsigned, &by.seed, &BuildProofOptions::new(method, DAY1)).unwrap()
    }

    /// A signed budget, built with `budget.build` and these members.
    fn credential(by: &Issuer, extra: Value) -> Value {
        let mut request = json!({
            "fn": "budget.build", "issuer": by.did, "subjectDid": AGENT,
            "currency": "USD", "now": "2026-03-05T00:00:00Z", "validSeconds": 30 * 86_400,
        });
        for (k, v) in extra.as_object().unwrap() {
            request[k] = v.clone();
        }
        let built = build_json(&request).unwrap();
        signed(by, &built["credential"])
    }

    /// A store in memory, and the loop a wrapper runs.
    #[derive(Default)]
    struct Store {
        records: HashMap<String, String>,
        swaps: usize,
    }

    impl Store {
        fn run(&mut self, mut request: Value) -> Value {
            for _ in 0..64 {
                let step = crate::limits::rules_json(&request).unwrap();
                match step["next"].as_str().unwrap() {
                    "done" => return step["answer"].clone(),
                    "read" => {
                        // Every read carries its finished answer for a
                        // store that cannot say.
                        assert!(!step["ifFailed"]["allowed"].as_bool().unwrap());
                        let key = step["key"].as_str().unwrap();
                        let held = self.records.get(key).cloned();
                        request["stored"] = json!({ key: held });
                    }
                    "swap" => {
                        let key = step["key"].as_str().unwrap().to_owned();
                        let old = step["old"].as_str().map(str::to_owned);
                        assert!(!step["ifFailed"]["allowed"].as_bool().unwrap());
                        assert!(!step["ifBusy"]["allowed"].as_bool().unwrap());
                        if self.records.get(&key) == old.as_ref() {
                            self.records
                                .insert(key, step["new"].as_str().unwrap().to_owned());
                            self.swaps += 1;
                            return step["ifSwapped"].clone();
                        }
                        let held = self.records.get(&key).cloned();
                        request["stored"] = json!({ key: held });
                    }
                    other => panic!("unknown step {other}"),
                }
            }
            panic!("too many rounds")
        }
    }

    fn pay(rule: &str, credential: &Value, by: &Issuer, now: &str, payment: Value) -> Value {
        json!({
            "fn": rule, "credential": credential.to_string(), "publicKey": by.key,
            "agentDid": AGENT, "now": now, "payment": payment, "requirePostQuantum": false,
        })
    }

    fn reasons(answer: &Value) -> Vec<&str> {
        answer["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap())
            .collect()
    }

    #[test]
    fn spending_counts_up_to_the_day_and_month() {
        let by = issuer(1);
        let budget = credential(&by, json!({"daily": "100", "monthly": 150}));
        let mut store = Store::default();
        let spend = |amount: &str, now: &str| {
            pay(
                "budget.spend",
                &budget,
                &by,
                now,
                json!({"amount": amount, "currency": "USD"}),
            )
        };
        assert_eq!(store.run(spend("70", DAY1))["allowed"], json!(true));
        let refused = store.run(spend("40", DAY1));
        assert_eq!(reasons(&refused), ["over_daily"]);
        assert_eq!(
            refused["numbers"],
            json!({"spent": "70", "amount": "40", "limit": "100"})
        );
        assert_eq!(store.run(spend("29.50", DAY1))["allowed"], json!(true));
        // A new day starts the day again, not the month.
        let next = "2026-03-06T09:00:00Z";
        assert_eq!(reasons(&store.run(spend("60", next))), ["over_monthly"]);
        assert_eq!(store.run(spend("50.50", next))["allowed"], json!(true));
        let record = store.records.values().next().unwrap();
        assert!(record.contains(r#""day":"50.50""#), "{record}");
        assert!(record.contains(r#""month":"150.00""#), "{record}");
        assert!(record.contains(r#""latest":"2026-03-06T09:00:00Z""#));
        assert!(record.contains(r#""n":3"#));
        // A new month starts both.
        let april = "2026-04-01T00:00:01Z";
        assert_eq!(store.run(spend("100", april))["allowed"], json!(true));
    }

    #[test]
    fn a_dry_run_counts_nothing_and_record_counts_past_the_limit() {
        let by = issuer(2);
        let budget = credential(&by, json!({"daily": 100}));
        let mut store = Store::default();
        let check = pay(
            "budget.check",
            &budget,
            &by,
            DAY1,
            json!({"amount": "90", "currency": "USD"}),
        );
        assert_eq!(store.run(check.clone())["allowed"], json!(true));
        assert!(store.records.is_empty());
        let record = pay(
            "budget.record",
            &budget,
            &by,
            DAY1,
            json!({"amount": "150"}),
        );
        assert_eq!(store.run(record)["allowed"], json!(true));
        assert_eq!(reasons(&store.run(check)), ["over_daily"]);
        // A record with a currency is not the record rule's shape.
        let wrong = pay(
            "budget.record",
            &budget,
            &by,
            DAY1,
            json!({"amount": "1", "currency": "USD"}),
        );
        assert!(crate::limits::rules_json(&wrong).is_err());
    }

    #[test]
    fn two_payments_at_once_never_pass_the_limit_together() {
        let by = issuer(3);
        let budget = credential(&by, json!({"daily": 100}));
        let mut store = Store::default();
        let spend = |amount: &str| {
            pay(
                "budget.spend",
                &budget,
                &by,
                DAY1,
                json!({"amount": amount, "currency": "USD"}),
            )
        };
        assert_eq!(store.run(spend("70"))["allowed"], json!(true));
        // Both read 70.
        let mut first = spend("20");
        let mut second = spend("20");
        let key = store.records.keys().next().unwrap().clone();
        let held = store.records[&key].clone();
        first["stored"] = json!({ &key: held });
        second["stored"] = json!({ &key: held });
        let a = crate::limits::rules_json(&first).unwrap();
        let b = crate::limits::rules_json(&second).unwrap();
        assert_eq!(
            (a["next"].as_str(), b["next"].as_str()),
            (Some("swap"), Some("swap"))
        );
        // The first one writes. The second finds 70 gone, reads 90, and is
        // worked out again.
        store
            .records
            .insert(key.clone(), a["new"].as_str().unwrap().to_owned());
        assert_ne!(Some(store.records[&key].as_str()), b["old"].as_str());
        second["stored"] = json!({ &key: store.records[&key] });
        let again = crate::limits::rules_json(&second).unwrap();
        assert_eq!(again["next"], json!("done"));
        assert_eq!(reasons(&again["answer"]), ["over_daily"]);
    }

    #[test]
    fn a_payee_cap_holds_to_the_last_second_of_a_budget() {
        let by = issuer(11);
        // Ends 2026-03-06T00:00:00Z.
        let first = credential(
            &by,
            json!({"perCounterparty": {"acme.com": 50}, "validSeconds": 86_400}),
        );
        let renewed = credential(
            &by,
            json!({"now": "2026-03-05T12:00:00Z", "validSeconds": 86_400}),
        );
        let mut store = Store::default();
        let to_acme = |now: &str| {
            pay(
                "budget.spend",
                &first,
                &by,
                now,
                json!({"amount": "50", "currency": "USD", "counterparty": "acme.com"}),
            )
        };
        assert_eq!(
            store.run(to_acme("2026-03-05T23:59:40Z"))["allowed"],
            json!(true)
        );
        for _ in 0..3 {
            // The renewal pays a fraction of a second after the first ends.
            let renewal = pay(
                "budget.spend",
                &renewed,
                &by,
                "2026-03-06T00:00:00.300000Z",
                json!({"amount": "1", "currency": "USD", "counterparty": "other.com"}),
            );
            assert_eq!(store.run(renewal)["allowed"], json!(true));
            // The first budget's cap is still spent.
            let again = store.run(to_acme("2026-03-05T23:59:50Z"));
            assert_eq!(reasons(&again), ["over_counterparty"]);
        }
        let record = store.records.values().next().unwrap();
        assert!(
            record.contains(r#""latest":"2026-03-06T00:00:00Z""#),
            "{record}"
        );
        // One second later the first budget has ended by the record's time.
        let late = pay(
            "budget.spend",
            &renewed,
            &by,
            "2026-03-06T00:00:01Z",
            json!({"amount": "1", "currency": "USD", "counterparty": "other.com"}),
        );
        assert_eq!(store.run(late)["allowed"], json!(true));
        let ended = store.run(to_acme("2026-03-05T23:59:50Z"));
        assert!(reasons(&ended).contains(&EXPIRED), "{ended}");
    }

    #[test]
    fn a_payment_is_recorded_only_inside_the_budgets_dates() {
        let by = issuer(12);
        // From 2026-03-05T00:00:00Z to 2026-03-06T00:00:00Z.
        let first = credential(&by, json!({"daily": 100, "validSeconds": 86_400}));
        let renewed = credential(
            &by,
            json!({"daily": 100, "now": "2026-03-06T00:00:00Z", "validSeconds": 86_400}),
        );
        let mut store = Store::default();
        let record = |now: &str| pay("budget.record", &first, &by, now, json!({"amount": "1"}));
        for (now, why) in [
            ("2099-01-01T00:00:00Z", EXPIRED),
            ("2026-03-06T00:00:00.000001Z", EXPIRED),
            ("2026-03-04T23:59:59Z", NOT_YET_VALID),
        ] {
            let refused = store.run(record(now));
            assert_eq!(reasons(&refused), [why], "{now}");
            assert!(store.records.is_empty(), "{now}: nothing is written");
        }
        // The last moment of the budget still counts.
        let at_end = store.run(record("2026-03-06T00:00:00Z"));
        assert_eq!(at_end["allowed"], json!(true));
        // The renewal pays on, and the day it shares holds the 1.
        let renewal = pay(
            "budget.spend",
            &renewed,
            &by,
            "2026-03-06T12:00:00Z",
            json!({"amount": "99", "currency": "USD"}),
        );
        assert_eq!(store.run(renewal.clone())["allowed"], json!(true));
        assert_eq!(reasons(&store.run(renewal)), ["over_daily"]);
    }

    #[test]
    fn a_renewed_budget_carries_the_day_and_month_but_not_payee_caps() {
        let by = issuer(4);
        let first = credential(
            &by,
            json!({"daily": 100, "perCounterparty": {"acme.com": 50}}),
        );
        let renewed = credential(
            &by,
            json!({"daily": 100, "perCounterparty": {"acme.com": 50}, "validSeconds": 31 * 86_400}),
        );
        let mut store = Store::default();
        let spend = |budget: &Value, amount: &str| {
            pay(
                "budget.spend",
                budget,
                &by,
                DAY1,
                json!({"amount": amount, "currency": "USD", "counterparty": "acme.com"}),
            )
        };
        assert_eq!(store.run(spend(&first, "50"))["allowed"], json!(true));
        assert_eq!(
            reasons(&store.run(spend(&first, "1"))),
            ["over_counterparty"]
        );
        // The renewal has caps of its own: 15 more to the same payee is fine.
        // The day it shares: 50 + 40 + 15 is over 100.
        let elsewhere = pay(
            "budget.spend",
            &renewed,
            &by,
            DAY1,
            json!({"amount": "40", "currency": "USD", "counterparty": "other.com"}),
        );
        assert_eq!(store.run(elsewhere)["allowed"], json!(true));
        let refused = store.run(spend(&renewed, "15"));
        assert_eq!(reasons(&refused), ["over_daily"]);
        assert_eq!(store.run(spend(&renewed, "10"))["allowed"], json!(true));
        assert_eq!(store.records.len(), 1);
        // Another scope is another total.
        let other = credential(&by, json!({"daily": 100, "scope": ["travel"]}));
        let travel = pay(
            "budget.spend",
            &other,
            &by,
            DAY1,
            json!({"amount": "100", "currency": "USD", "scope": "travel"}),
        );
        assert_eq!(store.run(travel)["allowed"], json!(true));
        assert_eq!(store.records.len(), 2);
    }

    #[test]
    fn setting_the_clock_back_opens_no_earlier_day() {
        let by = issuer(5);
        let budget = credential(&by, json!({"daily": 100, "monthly": 1000}));
        let mut store = Store::default();
        let spend = |now: &str| {
            pay(
                "budget.spend",
                &budget,
                &by,
                now,
                json!({"amount": "100", "currency": "USD"}),
            )
        };
        assert_eq!(
            store.run(spend("2026-03-09T12:00:00Z"))["allowed"],
            json!(true)
        );
        for earlier in ["2026-03-08T12:00:00Z", "2026-03-07T00:00:00Z"] {
            assert_eq!(
                reasons(&store.run(spend(earlier))),
                ["over_daily", "clock_behind_last_payment"],
                "{earlier}"
            );
        }
        // Later on the same day, the refusal is the day's own.
        let same_day = store.run(spend("2026-03-09T13:00:00Z"));
        assert_eq!(reasons(&same_day), ["over_daily"]);
        let record = store.records.values().next().unwrap();
        assert!(record.contains(r#""latest":"2026-03-09T12:00:00Z""#));
        // The record's time is past the end of this budget: expired, though
        // the host's clock says it is still valid.
        let short = credential(
            &by,
            json!({"daily": 100, "validSeconds": 86_400 * 4, "monthly": 999}),
        );
        let late = pay(
            "budget.spend",
            &short,
            &by,
            "2026-03-08T23:00:00Z",
            json!({"amount": "1", "currency": "USD"}),
        );
        assert_eq!(
            reasons(&store.run(late)),
            [
                "budget_credential_expired",
                "over_daily",
                "clock_behind_last_payment"
            ]
        );
        // A month limit on a later month says so too.
        let monthly = credential(
            &by,
            json!({"monthly": 100, "validSeconds": 60 * 86_400, "scope": ["m"]}),
        );
        let pay_on = |now: &str| {
            pay(
                "budget.spend",
                &monthly,
                &by,
                now,
                json!({"amount": "60", "currency": "USD", "scope": "m"}),
            )
        };
        assert_eq!(
            store.run(pay_on("2026-04-02T00:00:00Z"))["allowed"],
            json!(true)
        );
        assert_eq!(
            reasons(&store.run(pay_on("2026-03-31T00:00:00Z"))),
            ["over_monthly", "clock_behind_last_payment"]
        );
    }

    #[test]
    fn every_store_failure_is_a_finished_refusal() {
        let by = issuer(6);
        let budget = credential(&by, json!({"daily": 100, "perTransaction": 10}));
        let spend = pay(
            "budget.spend",
            &budget,
            &by,
            DAY1,
            json!({"amount": "20", "currency": "USD"}),
        );
        let first = crate::limits::rules_json(&spend).unwrap();
        assert_eq!(first["next"], json!("read"));
        assert_eq!(
            reasons(&first["ifFailed"]),
            ["over_per_transaction", "limit_store_unavailable"]
        );
        let key = first["key"].as_str().unwrap();
        let ok = pay(
            "budget.spend",
            &budget,
            &by,
            DAY1,
            json!({"amount": "5", "currency": "USD"}),
        );
        let mut asked = ok.clone();
        asked["stored"] = json!({ key: null });
        let swap = crate::limits::rules_json(&asked).unwrap();
        assert_eq!(swap["next"], json!("swap"));
        assert_eq!(swap["old"], json!(null));
        assert_eq!(swap["ifSwapped"]["allowed"], json!(true));
        assert_eq!(reasons(&swap["ifFailed"]), ["limit_store_unavailable"]);
        assert_eq!(reasons(&swap["ifBusy"]), ["limit_store_busy"]);
        assert_eq!(swap["keepUntil"], json!("2026-05-02T00:00:00Z"));
        for (stored, why) in [
            (json!(5), "limit_record_unreadable"),
            (json!("not a record"), "limit_record_unreadable"),
            (
                json!(swap["new"].as_str().unwrap().replace(':', ": ")),
                "limit_record_unreadable",
            ),
        ] {
            let mut asked = ok.clone();
            asked["stored"] = json!({ key: stored });
            let step = crate::limits::rules_json(&asked).unwrap();
            assert_eq!(step["next"], json!("done"));
            assert_eq!(reasons(&step["answer"]), [why]);
        }
        // Another budget's record under this key.
        let other = credential(&issuer(7), json!({"daily": 100}));
        let mut theirs = Store::default();
        theirs.run(pay(
            "budget.spend",
            &other,
            &issuer(7),
            DAY1,
            json!({"amount": "5", "currency": "USD"}),
        ));
        let foreign = theirs.records.values().next().unwrap().clone();
        let mut asked = ok.clone();
        asked["stored"] = json!({ key: foreign });
        let step = crate::limits::rules_json(&asked).unwrap();
        assert_eq!(reasons(&step["answer"]), ["limit_record_unreadable"]);
        // A stored member for another key is an error.
        let mut asked = ok;
        asked["stored"] = json!({"vouch-limit:budget:other": null});
        assert!(crate::limits::rules_json(&asked).is_err());
    }

    #[test]
    fn the_signature_and_the_agent_come_first() {
        let by = issuer(8);
        let budget = credential(&by, json!({"daily": 100}));
        let payment = json!({"amount": "5", "currency": "USD"});
        let mut store = Store::default();
        let wrong_key = pay("budget.spend", &budget, &issuer(9), DAY1, payment.clone());
        assert_eq!(
            reasons(&store.run(wrong_key)),
            ["budget_credential_proof_invalid"]
        );
        let mut changed = budget.clone();
        changed["credentialSubject"]["budget"]["daily"] = json!(1000);
        let tampered = pay("budget.spend", &changed, &by, DAY1, payment.clone());
        assert_eq!(
            reasons(&store.run(tampered)),
            ["budget_credential_proof_invalid"]
        );
        let mut other_agent = pay("budget.spend", &budget, &by, DAY1, payment.clone());
        other_agent["agentDid"] = json!("did:key:z6Mkother");
        assert_eq!(
            reasons(&store.run(other_agent)),
            ["budget_subject_mismatch"]
        );
        let mut no_key = pay("budget.spend", &budget, &by, DAY1, payment.clone());
        no_key["publicKey"] = json!(null);
        assert_eq!(
            reasons(&store.run(no_key)),
            ["budget_public_key_missing_or_unusable"]
        );
        let mut not_json = pay("budget.spend", &budget, &by, DAY1, payment.clone());
        not_json["credential"] = json!("{not json");
        assert_eq!(
            reasons(&store.run(not_json)),
            ["budget_credential_malformed"]
        );
        assert!(
            store.records.is_empty(),
            "a refused credential never reaches the store"
        );
        let early = pay(
            "budget.spend",
            &budget,
            &by,
            "2026-03-04T23:59:59Z",
            payment.clone(),
        );
        assert_eq!(
            reasons(&store.run(early)),
            ["budget_credential_not_yet_valid"]
        );
        let late = pay(
            "budget.spend",
            &budget,
            &by,
            "2026-04-04T00:00:01Z",
            payment,
        );
        assert_eq!(reasons(&store.run(late)), ["budget_credential_expired"]);
    }

    #[test]
    fn payment_fields_are_checked() {
        let by = issuer(10);
        let budget = credential(
            &by,
            json!({"daily": 100, "perCounterparty": {"acme.com": 20}}),
        );
        let mut store = Store::default();
        let run = |store: &mut Store, payment: Value| {
            store.run(pay("budget.spend", &budget, &by, DAY1, payment))
        };
        let cases = [
            (
                json!({"amount": "1_0", "currency": "USD"}),
                vec!["amount_invalid"],
            ),
            (
                json!({"amount": 0, "currency": "USD"}),
                vec!["amount_invalid"],
            ),
            (
                json!({"amount": true, "currency": "USD"}),
                vec!["amount_invalid"],
            ),
            (
                json!({"amount": "5"}),
                vec!["currency_missing", "counterparty_required"],
            ),
            (
                json!({"amount": "5", "currency": "EUR", "counterparty": "acme.com"}),
                vec!["currency_mismatch"],
            ),
            (
                json!({"amount": "5", "currency": "USD", "counterparty": "acme.com", "scope": "travel"}),
                vec!["scope_not_granted"],
            ),
            (
                json!({"amount": "5", "currency": "USD", "counterparty": "acme.com", "scope": ""}),
                vec!["scope_invalid"],
            ),
            (
                json!({"amount": "5", "currency": "USD", "counterparty": "Not Plain"}),
                vec!["counterparty_invalid"],
            ),
            (
                json!({"amount": "5", "currency": "USD", "counterparty": 7}),
                vec!["counterparty_invalid"],
            ),
            (
                json!({"amount": "21", "currency": "USD", "counterparty": "acme.com"}),
                vec!["over_counterparty"],
            ),
        ];
        for (payment, want) in cases {
            assert_eq!(
                reasons(&run(&mut store, payment.clone())),
                want,
                "{payment}"
            );
        }
        assert!(store.records.is_empty());
        let other = json!({"amount": "60", "currency": "USD", "counterparty": "other.com"});
        assert_eq!(run(&mut store, other)["allowed"], json!(true));
    }

    #[test]
    fn a_mandate_is_one_payment_against_the_caps() {
        let by = issuer(11);
        let budget = credential(
            &by,
            json!({"perTransaction": 50, "perCounterparty": {"acme.com": 30}}),
        );
        let check = |mandate: Value| {
            let request = json!({
                "fn": "budget.mandate", "credential": budget, "publicKey": by.key,
                "agentDid": AGENT, "now": DAY1, "mandate": mandate, "requirePostQuantum": false,
            });
            crate::limits::rules_json(&request).unwrap()
        };
        let ok = check(json!({"amount": 30, "currency": "USD", "payee": {"id": "acme.com"}}));
        assert_eq!(ok["allowed"], json!(true));
        let cases = [
            (json!([1]), vec!["mandate_malformed"]),
            (
                json!({"amount": 5, "currency": "USD", "payer": "did:key:z6Mkx"}),
                vec!["mandate_payer_mismatch"],
            ),
            (
                json!({"currency": "USD", "payee": "acme.com"}),
                vec!["mandate_missing_amount"],
            ),
            (
                json!({"amount": 5, "currency": "USD", "payee": 5}),
                vec!["counterparty_invalid"],
            ),
            (
                json!({"amount": 5, "currency": "USD", "payee": "acme.com", "counterparty": "b.com"}),
                vec!["counterparty_ambiguous"],
            ),
            (
                json!({"amount": 31, "currency": "USD", "payee": "acme.com"}),
                vec!["over_counterparty"],
            ),
            (
                json!({"amount": 51, "currency": "USD", "payee": "b.com"}),
                vec!["over_per_transaction"],
            ),
            (
                json!({"amount": 5, "currency": "USD"}),
                vec!["counterparty_required"],
            ),
            (
                json!({"amount": 5, "currency": null, "payee": "b.com"}),
                vec!["currency_missing"],
            ),
        ];
        for (mandate, want) in cases {
            assert_eq!(reasons(&check(mandate.clone())), want, "{mandate}");
        }
    }

    #[test]
    fn a_record_that_would_grow_too_large_is_refused() {
        let by = issuer(12);
        let budget = credential(&by, json!({"daily": 100}));
        let spend = pay(
            "budget.spend",
            &budget,
            &by,
            DAY1,
            json!({"amount": "5", "currency": "USD"}),
        );
        let key = crate::limits::rules_json(&spend).unwrap()["key"]
            .as_str()
            .unwrap()
            .to_owned();
        // A cap of another credential, padded to exactly 1 MiB.
        let record = |payee: &str, until: Value| {
            let mut fields = Map::new();
            fields.insert(
                "caps".into(),
                json!({"uOther": {"spent": {payee: "1"}, "until": until}}),
            );
            fields.insert("day".into(), json!("0"));
            fields.insert("keepUntil".into(), json!(null));
            fields.insert("latest".into(), json!(DAY1));
            fields.insert("month".into(), json!("0"));
            limit_record::write(&key, 1, fields)
        };
        let short = record("k", json!(null)).unwrap();
        let pad = limit_record::MAX_RECORD_BYTES - short.len();
        let text = record(&format!("k{}", "x".repeat(pad)), json!(null)).unwrap();
        assert_eq!(text.len(), limit_record::MAX_RECORD_BYTES);
        let ask = |amount: &str, now: &str, stored: &str| {
            let mut asked = pay(
                "budget.spend",
                &budget,
                &by,
                now,
                json!({"amount": amount, "currency": "USD"}),
            );
            asked["stored"] = json!({ &key: stored });
            crate::limits::rules_json(&asked).unwrap()
        };
        assert_eq!(ask("5", DAY1, &text)["next"], json!("swap"));
        // "5.25" makes the totals three characters longer.
        let step = ask("5.25", DAY1, &text);
        assert_eq!(step["next"], json!("done"));
        assert_eq!(reasons(&step["answer"]), ["limit_record_full"]);
        // Once the other credential has ended by the host's clock, its caps
        // make room, though the record's own time is before that end.
        let until = json!("2026-03-06T00:00:00Z");
        let pad = limit_record::MAX_RECORD_BYTES - record("k", until.clone()).unwrap().len();
        let text = record(&format!("k{}", "x".repeat(pad)), until).unwrap();
        assert_eq!(
            reasons(&ask("5.25", DAY1, &text)["answer"]),
            ["limit_record_full"]
        );
        let later = ask("5.25", "2026-03-06T00:00:01Z", &text);
        assert_eq!(later["next"], json!("swap"));
        assert!(!later["new"].as_str().unwrap().contains("uOther"));
    }

    #[test]
    fn the_proof_must_be_the_issuers_own() {
        let (named, signer) = (issuer(13), issuer(14));
        let payment = json!({"amount": "5", "currency": "USD"});
        let mut store = Store::default();
        // Names one did:key as issuer, signed and checked with another key.
        let unsigned = |issuer_did: &str| {
            let request = json!({
                "fn": "budget.build", "issuer": issuer_did, "subjectDid": AGENT,
                "currency": "USD", "now": "2026-03-05T00:00:00Z", "daily": 100,
            });
            build_json(&request).unwrap()["credential"].clone()
        };
        let foreign = signed(&signer, &unsigned(&named.did));
        let asked = pay("budget.spend", &foreign, &signer, DAY1, payment.clone());
        assert_eq!(reasons(&store.run(asked)), ["budget_issuer_mismatch"]);
        // The proof names the issuer's key, but the key that checked it is
        // another one.
        let method = format!("{}#{}", named.did, named.key);
        let options = BuildProofOptions::new(method, DAY1);
        let posing = sign(&unsigned(&named.did), &signer.seed, &options).unwrap();
        let asked = pay("budget.spend", &posing, &signer, DAY1, payment.clone());
        assert_eq!(reasons(&store.run(asked)), ["budget_issuer_mismatch"]);
        // A did:web issuer: the proof must name it, and a pinned issuer must
        // be it.
        let web = "did:web:shop.example";
        let options = BuildProofOptions::new(format!("{web}#key-1"), DAY1);
        let by_web = sign(&unsigned(web), &signer.seed, &options).unwrap();
        let asked = pay("budget.spend", &by_web, &signer, DAY1, payment.clone());
        assert_eq!(store.run(asked.clone())["allowed"], json!(true));
        let mut pinned = asked.clone();
        pinned["issuerDid"] = json!(web);
        assert_eq!(store.run(pinned.clone())["allowed"], json!(true));
        pinned["issuerDid"] = json!("did:web:other.example");
        assert_eq!(
            reasons(&store.run(pinned.clone())),
            ["budget_issuer_mismatch"]
        );
        for bad in [json!(""), json!(5)] {
            pinned["issuerDid"] = bad;
            assert!(crate::limits::rules_json(&pinned).is_err());
        }
        // A mandate takes no pinned issuer.
        let mut mandate = json!({
            "fn": "budget.mandate", "credential": by_web, "publicKey": signer.key,
            "agentDid": AGENT, "now": DAY1, "mandate": {"amount": 1, "currency": "USD"},
            "requirePostQuantum": false,
        });
        assert_eq!(
            crate::limits::rules_json(&mandate).unwrap()["allowed"],
            json!(true)
        );
        mandate["issuerDid"] = json!(web);
        assert!(crate::limits::rules_json(&mandate).is_err());
    }

    #[test]
    fn build_writes_what_python_writes() {
        let built = build_json(&json!({
            "fn": "budget.build", "issuer": "did:key:z6Mkissuer", "subjectDid": AGENT,
            "currency": "USD", "now": "2026-03-05T10:20:30.999Z",
            "daily": "100.50", "monthly": 1000, "perCounterparty": {},
        }))
        .unwrap();
        assert_eq!(
            built["credential"],
            json!({
                "@context": [VC_CONTEXT_V2, CONTEXT],
                "type": ["VerifiableCredential", CREDENTIAL_TYPE],
                "issuer": "did:key:z6Mkissuer",
                "validFrom": "2026-03-05T10:20:30Z",
                "validUntil": "2026-03-06T10:20:30Z",
                "credentialSubject": {
                    "id": AGENT,
                    "budget": {"currency": "USD", "daily": "100.50", "monthly": 1000},
                    "scope": ["payments"],
                },
            })
        );
        let base = json!({
            "fn": "budget.build", "issuer": "did:key:z6Mkissuer", "subjectDid": AGENT,
            "currency": "USD", "now": DAY1,
        });
        for (name, value, message) in [
            ("daily", json!("-1"), "\"daily\" is not a number"),
            ("daily", json!(0), "\"daily\" must be above zero"),
            (
                "monthly",
                json!(true),
                "\"monthly\" must be a number, not a bool",
            ),
            (
                "perTransaction",
                json!(1e30),
                "\"perTransaction\" is out of range",
            ),
            (
                "perCounterparty",
                json!({"secret-payee.example": "x"}),
                "a \"perCounterparty\" cap is not a number",
            ),
            (
                "currency",
                json!(""),
                "\"currency\" must be a non-empty string",
            ),
            (
                "scope",
                json!("payments"),
                "\"scope\" must be a list of strings, not a string",
            ),
            (
                "scope",
                json!(["ok", ""]),
                "\"scope\" must be a list of non-empty strings",
            ),
            (
                "validSeconds",
                json!(0),
                "\"validSeconds\" must be a whole number",
            ),
            (
                "validSeconds",
                json!(1.0),
                "\"validSeconds\" must be a whole number",
            ),
            (
                "validSeconds",
                json!(400_000_000_000u64),
                "after the year 9999",
            ),
            (
                "now",
                json!("2026-03-05"),
                "\"now\" must be a protocol time",
            ),
            (
                "now",
                json!("secret-payee token=abc"),
                "\"now\" must be a protocol time",
            ),
            ("unknown", json!(1), "does not know"),
        ] {
            let mut request = base.clone();
            request[name] = value;
            let err = build_json(&request).unwrap_err().to_string();
            assert!(err.contains(message), "{name}: {err}");
            // An error never repeats a payee's name.
            assert!(!err.contains("secret-payee"), "{name}: {err}");
        }
    }

    #[test]
    fn a_time_that_cannot_be_read_is_never_quoted() {
        for name in ["budget.spend", "budget.check", "budget.record"] {
            let request = json!({
                "fn": name, "credential": {}, "publicKey": "x", "agentDid": AGENT,
                "now": "secret-payee token=abc", "payment": {"amount": "1"},
            });
            let err = crate::limits::rules_json(&request).unwrap_err().to_string();
            assert!(
                err.contains("\"now\" must be a protocol time"),
                "{name}: {err}"
            );
            assert!(!err.contains("secret-payee"), "{name}: {err}");
        }
    }

    #[test]
    fn the_reasons_are_listed() {
        let listed = crate::limits::rules_json(&json!({"fn": "limits.reasons"})).unwrap();
        let listed = listed["reasons"].as_array().unwrap();
        for reason in REASONS.iter().chain(limit_record::REASONS) {
            assert!(listed.contains(&json!(reason)), "{reason}");
        }
    }

    #[test]
    fn dates_of_the_record() {
        assert_eq!(moment("2026-03-05T10:00:00Z"), Some(1_772_704_800));
        assert_eq!(moment("2026-03-05T10:00:00.0Z"), None);
        assert_eq!(moment("2026-03-05T11:00:00+01:00"), None);
        let dec = parse_protocol_time_ns("9999-12-15T00:00:00Z")
            .unwrap()
            .div_euclid(NS) as i64;
        assert_eq!(next_month(dec), None);
        let feb = parse_protocol_time_ns("2028-02-29T23:59:59Z")
            .unwrap()
            .div_euclid(NS) as i64;
        assert_eq!(
            epoch_seconds_to_iso(next_month(feb).unwrap()),
            "2028-03-01T00:00:00Z"
        );
        let until = json!("2026-03-05T10:00:00.000001Z");
        assert_eq!(end_second(&until), Some(1_772_704_801));
        // Python's datetime holds microseconds: a nanosecond is dropped.
        assert_eq!(
            end_second(&json!("2026-03-05T10:00:00.0000009Z")),
            Some(1_772_704_800)
        );
        assert_eq!(end_second(&json!("9999-12-31T23:59:59.5Z")), None);
    }
}
