//! The provider's count of the compute it handed out.
//!
//! A workload is admitted only against a signed compute mandate, and the
//! provider that admits it countersigns an allocation receipt. At the end of a
//! period the operator publishes its own ledger, and reconciling the two books
//! gives typed, attributable differences.
//!
//! This is the same as `vouch/profiles/pacing/custody.py`. A provider's
//! running totals come in with a request and go back out in the answer, so the
//! host keeps them. The core makes the credentials without a proof; the host
//! signs them.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use crate::error::Result;
use crate::grant_chain::truthy;
use crate::pace::{unsigned_credential, By, Proofs};
use crate::pace::{REASON_MLDSA_KEY_MISSING, REASON_POST_QUANTUM_REQUIRED};
use crate::rule_request::{
    object, present, refuse, refused, required, text_member, too_deep, unknown_rule,
};

const DIVERGENCE_UNBACKED_DECLARATION: &str = "unbacked_declaration";
const DIVERGENCE_UNDECLARED_ALLOCATION: &str = "undeclared_allocation";
const DIVERGENCE_MAGNITUDE_MISMATCH: &str = "magnitude_mismatch";
const DIVERGENCE_ENVELOPE_BREACH: &str = "envelope_breach";
const DIVERGENCE_INVALID_ENTRY: &str = "invalid_entry";

const REASON_INVALID_PROOF: &str = "invalid_proof";
const REASON_ENVELOPE_EXCEEDED: &str = "envelope_exceeded";
const REASON_CEILING_EXCEEDED: &str = "per_workload_ceiling_exceeded";
const REASON_WRONG_PERIOD: &str = "wrong_period";
const REASON_WRONG_OPERATOR: &str = "wrong_operator";
const REASON_UNKNOWN_MANDATE: &str = "unknown_mandate";
const REASON_PROVIDER_NOT_IN_MANDATE: &str = "provider_not_in_mandate";
const REASON_PROVIDER_ENVELOPE_EXCEEDED: &str = "provider_envelope_exceeded";
const REASON_INVALID_MAGNITUDE: &str = "invalid_magnitude";
const REASON_MALFORMED_MANDATE: &str = "malformed_mandate";

/// Every fixed reason and kind of difference this file gives.
/// `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    REASON_ENVELOPE_EXCEEDED,
    DIVERGENCE_ENVELOPE_BREACH,
    DIVERGENCE_INVALID_ENTRY,
    REASON_INVALID_MAGNITUDE,
    REASON_INVALID_PROOF,
    REASON_MLDSA_KEY_MISSING,
    REASON_POST_QUANTUM_REQUIRED,
    DIVERGENCE_MAGNITUDE_MISMATCH,
    REASON_MALFORMED_MANDATE,
    REASON_CEILING_EXCEEDED,
    REASON_PROVIDER_ENVELOPE_EXCEEDED,
    REASON_PROVIDER_NOT_IN_MANDATE,
    DIVERGENCE_UNBACKED_DECLARATION,
    DIVERGENCE_UNDECLARED_ALLOCATION,
    REASON_UNKNOWN_MANDATE,
    REASON_WRONG_OPERATOR,
    REASON_WRONG_PERIOD,
];

/// The rules of `pacing.custody`.
const RULES: &[&str] = &[
    "pacing.custody.computeMandate",
    "pacing.custody.mandateId",
    "pacing.custody.allocationReceipt",
    "pacing.custody.admissionLimit",
    "pacing.custody.admit",
    "pacing.custody.declaredLedger",
    "pacing.custody.reconcile",
    "pacing.custody.providerAggregate",
];

const MANDATE_TYPE: &str = "VouchComputeMandateCredential";
const RECEIPT_TYPE: &str = "VouchAllocationReceiptCredential";
const LEDGER_TYPE: &str = "VouchDeclaredLedgerCredential";
const AGGREGATE_TYPE: &str = "VouchProviderAggregateAttestation";

/// The rules of `pacing.custody`, by the name after it.
pub(crate) fn custody_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "computeMandate" => compute_mandate_json(request),
        "mandateId" => mandate_id_json(request),
        "allocationReceipt" => allocation_receipt_json(request),
        "admissionLimit" => admission_limit_json(request),
        "admit" => admit_json(request),
        "declaredLedger" => declared_ledger_json(request),
        "reconcile" => reconcile_json(request),
        "providerAggregate" => provider_aggregate_json(request),
        _ => unknown_rule(RULES),
    }
}

// ---------------------------------------------------------------------------
// Numbers
// ---------------------------------------------------------------------------

/// A whole number, zero or more, as it is written: not a float, not a bool.
fn count(value: Option<&Value>) -> Option<u64> {
    value.and_then(Value::as_u64)
}

/// Python's `int(x)` for a number: a float is cut toward zero. Text and
/// booleans are refused, and so is a float too large to be exact.
fn cut_whole(value: &Value, name: &str) -> Result<i128> {
    if let Some(i) = value.as_i64() {
        return Ok(i128::from(i));
    }
    if let Some(u) = value.as_u64() {
        return Ok(i128::from(u));
    }
    match value.as_f64() {
        Some(f) if f.abs() < 9_223_372_036_854_775_808.0 => Ok(f as i128),
        _ => refuse(format!("{name} must be a number")),
    }
}

/// True when a number is below zero.
fn negative(value: &Value) -> bool {
    value.as_f64().is_some_and(|f| f < 0.0)
}

/// A whole number worked out here, as JSON.
fn whole(n: i128) -> Result<Value> {
    if let Ok(i) = i64::try_from(n) {
        return Ok(Value::from(i));
    }
    u64::try_from(n)
        .map(Value::from)
        .map_err(|_| refused("an amount is too large"))
}

/// The amount of one workload or provider, added to what is there.
fn add(table: &mut BTreeMap<String, i128>, name: &str, amount: u64) {
    let total = table.entry(name.to_string()).or_insert(0);
    *total = total.saturating_add(i128::from(amount));
}

fn sum(table: &BTreeMap<String, i128>) -> i128 {
    table.values().fold(0i128, |a, b| a.saturating_add(*b))
}

// ---------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------

/// The subject of a credential, which must be an object.
fn subject_of(credential: &Value) -> Result<&Map<String, Value>> {
    credential
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("credential has no credentialSubject object"))
}

/// Python's `record.get("credentialSubject") or {}`, on a record that must be
/// an object.
fn subject_or_empty<'a>(
    record: &'a Value,
    empty: &'a Map<String, Value>,
) -> Result<&'a Map<String, Value>> {
    let Some(members) = record.as_object() else {
        return refuse("a record must be an object");
    };
    match members.get("credentialSubject") {
        Some(Value::Object(subject)) => Ok(subject),
        other if truthy(other) => refuse("a credentialSubject must be an object"),
        _ => Ok(empty),
    }
}

/// Python's `str()` of a value.
fn py_str(value: Option<&Value>) -> Result<String> {
    if value.is_some_and(too_deep) {
        return refuse("a value nests too deep to read");
    }
    Ok(crate::rule_text::py_str(value))
}

fn is_text(value: Option<&Value>, text: &str) -> bool {
    value.and_then(Value::as_str) == Some(text)
}

fn mandate_id(mandate: &Value) -> Result<&str> {
    mandate
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| refused("mandate has no credential id"))
}

fn list<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a [Value]> {
    members
        .get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| refused(format!("{name} must be a list")))
}

/// A mandate's per-provider shares: `Ok(None)` when it declares none, `Err`
/// when they are not well formed.
fn provider_envelopes(
    subject: &Map<String, Value>,
) -> core::result::Result<Option<BTreeMap<String, u64>>, ()> {
    let raw = match subject.get("providerEnvelopes") {
        None | Some(Value::Null) => return Ok(None),
        Some(raw) => raw,
    };
    let (Some(raw), Some(envelope)) = (raw.as_object(), count(subject.get("envelope"))) else {
        return Err(());
    };
    let mut shares = BTreeMap::new();
    let mut total: i128 = 0;
    for (provider, value) in raw {
        let value = count(Some(value)).ok_or(())?;
        total = total.saturating_add(i128::from(value));
        shares.insert(provider.clone(), value);
    }
    if total > i128::from(envelope) {
        return Err(());
    }
    Ok(Some(shares))
}

// ---------------------------------------------------------------------------
// The mandate and the receipt
// ---------------------------------------------------------------------------

/// `{"issuer", "operator", "period", "envelope", "perWorkloadCeiling"?,
/// "providerEnvelopes"?, "validFrom", "id"?}` to `{"credential"}`: a mandate
/// with no proof yet.
fn compute_mandate_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "issuer",
            "operator",
            "period",
            "envelope",
            "perWorkloadCeiling",
            "providerEnvelopes",
            "validFrom",
            "id",
        ],
    )?;
    let issuer = text_member(members, "issuer")?;
    let envelope = required(members, "envelope")?;
    let cut = cut_whole(envelope, "envelope")?;
    if negative(envelope) {
        return refuse("envelope must be non-negative");
    }
    let ceiling = match present(members, "perWorkloadCeiling") {
        None => None,
        Some(value) => Some(cut_whole(value, "perWorkloadCeiling")?),
    };
    if ceiling.is_some_and(|c| c < 0) {
        return refuse("per_workload_ceiling must be non-negative");
    }
    let mut shares = Map::new();
    if let Some(given) = members.get("providerEnvelopes").filter(|v| truthy(Some(v))) {
        let given = given
            .as_object()
            .ok_or_else(|| refused("providerEnvelopes must be an object"))?;
        let mut total: i128 = 0;
        for (provider, value) in given {
            let value = cut_whole(value, "a provider envelope")?;
            if value < 0 {
                return refuse("provider envelopes must be non-negative");
            }
            total = total.saturating_add(value);
            shares.insert(provider.clone(), whole(value)?);
        }
        if total > cut {
            return refuse("provider envelopes must not sum to more than the envelope");
        }
    }
    let mut subject = Map::new();
    subject.insert("id".into(), text_member(members, "operator")?.into());
    subject.insert("period".into(), text_member(members, "period")?.into());
    subject.insert("envelope".into(), whole(cut)?);
    subject.insert("issuedBy".into(), issuer.into());
    if let Some(ceiling) = ceiling {
        subject.insert("perWorkloadCeiling".into(), whole(ceiling)?);
    }
    if !shares.is_empty() {
        subject.insert("providerEnvelopes".into(), shares.into());
    }
    let credential = unsigned_credential(members, issuer, MANDATE_TYPE, subject.into())?;
    Ok(json!({ "credential": credential }))
}

/// `{"mandate"}` to `{"mandateId"}`.
fn mandate_id_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "mandate"])?;
    let mandate = required(members, "mandate")?;
    Ok(json!({ "mandateId": mandate_id(mandate)? }))
}

/// The subject of an allocation receipt. The caller has checked the
/// magnitude.
fn receipt_subject(
    signer: &str,
    mandate: &Value,
    workload_id: &str,
    period: &str,
    magnitude: Value,
) -> Result<Map<String, Value>> {
    let id = mandate_id(mandate)?;
    let operator = subject_of(mandate)?
        .get("id")
        .cloned()
        .unwrap_or(Value::Null);
    let mut subject = Map::new();
    subject.insert("id".into(), workload_id.into());
    subject.insert("mandate".into(), id.into());
    subject.insert("operator".into(), operator);
    subject.insert("provider".into(), signer.into());
    subject.insert("period".into(), period.into());
    subject.insert("magnitude".into(), magnitude);
    Ok(subject)
}

/// `{"signerDid", "mandate", "workloadId", "period", "magnitude",
/// "magnitudeCommitment"?, "validFrom", "id"?}` to `{"credential"}`: a receipt
/// with no proof yet.
fn allocation_receipt_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "signerDid",
            "mandate",
            "workloadId",
            "period",
            "magnitude",
            "magnitudeCommitment",
            "validFrom",
            "id",
        ],
    )?;
    let signer = text_member(members, "signerDid")?;
    let workload_id = text_member(members, "workloadId")?;
    if workload_id.is_empty() {
        return refuse("workload_id is required");
    }
    let magnitude = required(members, "magnitude")?;
    let cut = cut_whole(magnitude, "magnitude")?;
    if negative(magnitude) {
        return refuse("magnitude must be non-negative");
    }
    let mut subject = receipt_subject(
        signer,
        required(members, "mandate")?,
        workload_id,
        text_member(members, "period")?,
        whole(cut)?,
    )?;
    if let Some(commitment) = members
        .get("magnitudeCommitment")
        .filter(|v| truthy(Some(v)))
    {
        subject.insert("magnitudeCommitment".into(), commitment.clone());
    }
    let credential = unsigned_credential(members, signer, RECEIPT_TYPE, subject.into())?;
    Ok(json!({ "credential": credential }))
}

// ---------------------------------------------------------------------------
// Admission
// ---------------------------------------------------------------------------

/// A provider's running count against one mandate.
struct Controller<'a> {
    mandate: &'a Value,
    subject: &'a Map<String, Value>,
    provider: &'a str,
    tally: u64,
    admitted: Map<String, Value>,
}

impl<'a> Controller<'a> {
    /// From `mandate`, `mandatePublicKey`, `providerDid`, `tally`? and
    /// `admitted`?, with `mldsaKeys`? and `requirePostQuantum`?.
    fn read(members: &'a Map<String, Value>) -> Result<Controller<'a>> {
        let mandate = members.get("mandate").unwrap_or(&Value::Null);
        let key = members.get("mandatePublicKey");
        match Proofs::of(members)?.refusal(mandate, By::Issuer, key, MANDATE_TYPE)? {
            None => {}
            Some(REASON_INVALID_PROOF) => return refuse("mandate does not verify"),
            Some(REASON_MLDSA_KEY_MISSING) => return refuse(
                "mandate does not verify: mldsa_key_missing (give the ML-DSA key of its issuer)",
            ),
            Some(why) => return refuse(format!("mandate does not verify: {why}")),
        }
        let admitted = match members.get("admitted") {
            None => Map::new(),
            Some(Value::Object(admitted)) => admitted.clone(),
            Some(_) => return refuse("saved totals must be a mapping from workload id to amount"),
        };
        let tally = match members.get("tally") {
            None => Some(0),
            tally => count(tally),
        };
        let amounts: Option<Vec<u64>> = admitted.values().map(|v| count(Some(v))).collect();
        let (Some(tally), Some(amounts)) = (tally, amounts) else {
            return refuse("saved totals must be whole numbers, zero or more");
        };
        if amounts.iter().map(|a| u128::from(*a)).sum::<u128>() > u128::from(tally) {
            return refuse("tally is less than the workloads in admitted add up to");
        }
        Ok(Controller {
            mandate,
            subject: subject_of(mandate)?,
            provider: text_member(members, "providerDid")?,
            tally,
            admitted,
        })
    }

    fn envelope(&self) -> u64 {
        count(self.subject.get("envelope")).unwrap_or(0)
    }

    /// None when the mandate declares no ceiling; a ceiling that cannot be
    /// read is 0.
    fn ceiling(&self) -> Option<u64> {
        match self.subject.get("perWorkloadCeiling") {
            None | Some(Value::Null) => None,
            value => Some(count(value).unwrap_or(0)),
        }
    }

    /// This provider's limit under the mandate, or the reason it has none.
    fn limit(&self) -> core::result::Result<u64, &'static str> {
        if count(self.subject.get("envelope")).is_none() {
            return Err(REASON_MALFORMED_MANDATE);
        }
        let ceiling = self.subject.get("perWorkloadCeiling");
        if ceiling.is_some_and(|c| !c.is_null() && count(Some(c)).is_none()) {
            return Err(REASON_MALFORMED_MANDATE);
        }
        match provider_envelopes(self.subject) {
            Err(()) => Err(REASON_MALFORMED_MANDATE),
            Ok(None) => Ok(self.envelope()),
            Ok(Some(shares)) => shares
                .get(self.provider)
                .copied()
                .ok_or(REASON_PROVIDER_NOT_IN_MANDATE),
        }
    }
}

/// `{"mandate", "mandatePublicKey", "providerDid", "tally"?, "admitted"?}` to
/// `{"limit", "reason", "envelope", "ceiling"}`.
fn admission_limit_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "mandate",
            "mandatePublicKey",
            "providerDid",
            "tally",
            "admitted",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let controller = Controller::read(members)?;
    let limit = controller.limit();
    Ok(json!({
        "limit": limit.ok(),
        "reason": limit.err(),
        "envelope": controller.envelope(),
        "ceiling": controller.ceiling(),
    }))
}

/// `{"mandate", "mandatePublicKey", "providerDid", "signerDid", "workloadId",
/// "period", "magnitude", "tally"?, "admitted"?, "validFrom", "id"?}` to
/// `{"receipt", "reason", "tally", "admitted"}`. The receipt has no proof yet;
/// the host keeps the new totals once it has signed it.
fn admit_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "mandate",
            "mandatePublicKey",
            "providerDid",
            "signerDid",
            "workloadId",
            "period",
            "magnitude",
            "tally",
            "admitted",
            "validFrom",
            "id",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let mut controller = Controller::read(members)?;
    let signer = text_member(members, "signerDid")?;
    let period = text_member(members, "period")?;
    let magnitude = members.get("magnitude");
    let workload_id = members.get("workloadId").and_then(Value::as_str);

    let admitted = if !is_text(controller.subject.get("period"), period) {
        Err(REASON_WRONG_PERIOD)
    } else if let Some(magnitude) = count(magnitude) {
        controller.limit().and_then(|limit| {
            let before = workload_id
                .and_then(|w| count(controller.admitted.get(w)))
                .unwrap_or(0);
            let workload_total = u128::from(before) + u128::from(magnitude);
            let tally = u128::from(controller.tally) + u128::from(magnitude);
            if controller
                .ceiling()
                .is_some_and(|c| workload_total > u128::from(c))
            {
                Err(REASON_CEILING_EXCEEDED)
            } else if tally > u128::from(controller.envelope()) {
                Err(REASON_ENVELOPE_EXCEEDED)
            } else if tally > u128::from(limit) {
                Err(REASON_PROVIDER_ENVELOPE_EXCEEDED)
            } else {
                // Neither is above the envelope, so both fit.
                Ok((magnitude, workload_total as u64, tally as u64))
            }
        })
    } else {
        Err(REASON_INVALID_MAGNITUDE)
    };

    let (receipt, reason) = match admitted {
        Err(reason) => (Value::Null, Some(reason)),
        Ok((magnitude, workload_total, tally)) => {
            let Some(workload_id) = workload_id.filter(|w| !w.is_empty()) else {
                return refuse("workload_id is required");
            };
            let subject = receipt_subject(
                signer,
                controller.mandate,
                workload_id,
                period,
                magnitude.into(),
            )?;
            let receipt = unsigned_credential(members, signer, RECEIPT_TYPE, subject.into())?;
            controller.tally = tally;
            controller
                .admitted
                .insert(workload_id.to_string(), workload_total.into());
            (receipt, None)
        }
    };
    Ok(json!({
        "receipt": receipt,
        "reason": reason,
        "tally": controller.tally,
        "admitted": controller.admitted,
    }))
}

// ---------------------------------------------------------------------------
// The two books
// ---------------------------------------------------------------------------

/// `{"operator", "period", "entries", "mandate"?, "validFrom", "id"?}` to
/// `{"credential"}`: the operator's ledger with no proof yet.
fn declared_ledger_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "operator",
            "period",
            "entries",
            "mandate",
            "validFrom",
            "id",
        ],
    )?;
    let operator = text_member(members, "operator")?;
    let mut entries: Vec<(&str, Value)> = Vec::new();
    for entry in list(members, "entries")? {
        let Some(entry) = entry.as_object() else {
            return refuse("each ledger entry must be an object");
        };
        let magnitude = match entry.get("magnitude") {
            Some(Value::Bool(b)) => Some(Value::from(u8::from(*b))),
            Some(Value::Number(n)) if !n.is_f64() => Some(Value::Number(n.clone())),
            _ => None,
        };
        let (Some(workload), Some(magnitude)) =
            (entry.get("workload").and_then(Value::as_str), magnitude)
        else {
            return refuse("each ledger entry needs a workload string and an int magnitude");
        };
        let mut item = Map::new();
        item.insert("workload".into(), workload.into());
        item.insert("magnitude".into(), magnitude);
        if let Some(provider) = entry.get("provider").filter(|v| truthy(Some(v))) {
            item.insert("provider".into(), py_str(Some(provider))?.into());
        }
        entries.push((workload, item.into()));
    }
    entries.sort_by(|a, b| a.0.cmp(b.0));
    let entries: Vec<Value> = entries.into_iter().map(|(_, item)| item).collect();
    let mut subject = Map::new();
    subject.insert("id".into(), operator.into());
    subject.insert("period".into(), text_member(members, "period")?.into());
    subject.insert("entries".into(), entries.into());
    if let Some(mandate) = present(members, "mandate") {
        subject.insert("mandate".into(), mandate_id(mandate)?.into());
    }
    let credential = unsigned_credential(members, operator, LEDGER_TYPE, subject.into())?;
    Ok(json!({ "credential": credential }))
}

/// One difference between the two books, as Python's `Divergence.to_dict`.
#[allow(clippy::too_many_arguments)]
fn divergence(
    kind: &str,
    workload: Value,
    declared: Option<i128>,
    allocated: Option<i128>,
    operator: Option<&str>,
    provider: Value,
    period: &str,
) -> Result<Value> {
    Ok(json!({
        "kind": kind,
        "workload": workload,
        "declaredMagnitude": declared.map(whole).transpose()?,
        "allocatedMagnitude": allocated.map(whole).transpose()?,
        "operator": operator,
        "provider": provider,
        "period": period,
    }))
}

/// True when two amounts differ by more than the tolerance.
fn beyond(left: i128, right: i128, tolerance: &Value) -> Result<bool> {
    let apart = left.saturating_sub(right).saturating_abs();
    if let Some(t) = tolerance.as_i64() {
        return Ok(apart > i128::from(t));
    }
    if let Some(t) = tolerance.as_u64() {
        return Ok(apart > i128::from(t));
    }
    match tolerance.as_f64() {
        // For a whole number, above t is above the whole number below t.
        Some(t) => Ok(apart > crate::float::floor(t) as i128),
        None => refuse("tolerance must be a number"),
    }
}

/// `{"ledger", "receipts", "operatorPublicKey", "providerPublicKeys",
/// "mandate"?, "mandatePublicKey"?, "tolerance"?}` to `{"divergences"}`.
fn reconcile_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "ledger",
            "receipts",
            "operatorPublicKey",
            "providerPublicKeys",
            "mandate",
            "mandatePublicKey",
            "tolerance",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let answer = |found: Vec<Value>| Ok(json!({ "divergences": found }));
    let invalid = |operator: Option<&str>, period: &str| {
        divergence(
            DIVERGENCE_INVALID_ENTRY,
            Value::Null,
            None,
            None,
            operator,
            Value::Null,
            period,
        )
    };
    let ledger = members.get("ledger").unwrap_or(&Value::Null);
    let proofs = Proofs::of(members)?;
    let key = members.get("operatorPublicKey");
    if !proofs.hold(ledger, By::Issuer, key, LEDGER_TYPE)? {
        if !ledger.is_object() {
            return refuse("ledger must be an object");
        }
        return answer(vec![invalid(None, &py_str(ledger.get("id"))?)?]);
    }
    let ledger_subject = subject_of(ledger)?;
    let period = py_str(ledger_subject.get("period"))?;
    let operator = py_str(ledger_subject.get("id"))?;
    if !is_text(ledger.get("issuer"), &operator) {
        return answer(vec![invalid(Some(&operator), &period)?]);
    }

    let empty = Map::new();
    let mandate = present(members, "mandate");
    let mut mandate_subject = &empty;
    let mut bound: Option<&str> = None;
    if let Some(mandate) = mandate {
        let key = members.get("mandatePublicKey");
        let valid = proofs.hold(mandate, By::Issuer, key, MANDATE_TYPE)?;
        let identifier = mandate.get("id").and_then(Value::as_str).filter(|_| valid);
        let Some(identifier) = identifier else {
            return answer(vec![invalid(Some(&operator), &period)?]);
        };
        mandate_subject = subject_or_empty(mandate, &empty)?;
        if !is_text(mandate_subject.get("period"), &period)
            || !is_text(mandate_subject.get("id"), &operator)
            || !is_text(ledger_subject.get("mandate"), identifier)
            || count(mandate_subject.get("envelope")).is_none()
            || provider_envelopes(mandate_subject).is_err()
        {
            return answer(vec![invalid(Some(&operator), &period)?]);
        }
        bound = Some(identifier);
    }

    let mut found = Vec::new();
    let mut declared: BTreeMap<String, i128> = BTreeMap::new();
    let entries: &[Value] = match ledger_subject.get("entries") {
        value if !truthy(value) => &[],
        Some(Value::Array(entries)) => entries,
        _ => return refuse("a ledger's entries must be a list"),
    };
    for entry in entries {
        if !entry.is_object() {
            return refuse("each ledger entry must be an object");
        }
        match (
            entry.get("workload").and_then(Value::as_str),
            count(entry.get("magnitude")),
        ) {
            (Some(workload), Some(magnitude)) => add(&mut declared, workload, magnitude),
            _ => found.push(invalid(Some(&operator), &period)?),
        }
    }

    let mut allocated: BTreeMap<String, i128> = BTreeMap::new();
    let mut providers: BTreeMap<String, String> = BTreeMap::new();
    let mut by_provider: BTreeMap<String, i128> = BTreeMap::new();
    let receipts = list(members, "receipts")?;
    let keys = members
        .get("providerPublicKeys")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("providerPublicKeys must be an object from DID to key"))?;
    for receipt in receipts {
        let subject = subject_or_empty(receipt, &empty)?;
        let provider = subject.get("provider").unwrap_or(&Value::Null);
        if provider.is_array() || provider.is_object() {
            return refuse("a receipt's provider must be text");
        }
        let key = provider.as_str().and_then(|did| keys.get(did));
        let workload = subject.get("id").unwrap_or(&Value::Null);
        let bad = |workload: &Value| {
            divergence(
                DIVERGENCE_INVALID_ENTRY,
                workload.clone(),
                None,
                None,
                Some(&operator),
                provider.clone(),
                &period,
            )
        };
        let by = By::Named(provider.as_str().unwrap_or_default());
        let signed = proofs.hold(receipt, by, key, RECEIPT_TYPE)?
            && provider
                .as_str()
                .is_some_and(|p| is_text(receipt.get("issuer"), p));
        if !signed
            || !is_text(subject.get("period"), &period)
            || !is_text(subject.get("operator"), &operator)
            || bound.is_some_and(|id| !is_text(subject.get("mandate"), id))
        {
            found.push(bad(workload)?);
            continue;
        }
        let (Some(workload), Some(magnitude), Some(provider)) = (
            workload.as_str(),
            count(subject.get("magnitude")),
            provider.as_str(),
        ) else {
            found.push(bad(&Value::Null)?);
            continue;
        };
        add(&mut allocated, workload, magnitude);
        providers.insert(workload.to_string(), provider.to_string());
        add(&mut by_provider, provider, magnitude);
    }

    // Python sorts text by its code points, which is the order of its bytes.
    let workloads: BTreeSet<&String> = declared.keys().chain(allocated.keys()).collect();
    for workload in workloads {
        let left = declared.get(workload).copied();
        let right = allocated.get(workload).copied();
        let provider = json!(providers.get(workload));
        let (kind, provider) = match (left, right) {
            (_, None) => (DIVERGENCE_UNBACKED_DECLARATION, Value::Null),
            (None, _) => (DIVERGENCE_UNDECLARED_ALLOCATION, provider),
            (Some(left), Some(right)) => {
                let tolerance = members.get("tolerance").cloned().unwrap_or(json!(0));
                if !beyond(left, right, &tolerance)? {
                    continue;
                }
                (DIVERGENCE_MAGNITUDE_MISMATCH, provider)
            }
        };
        found.push(divergence(
            kind,
            json!(workload),
            left,
            right,
            Some(&operator),
            provider,
            &period,
        )?);
    }

    if mandate.is_some() {
        let envelope = count(mandate_subject.get("envelope")).unwrap_or(0);
        let (declared, allocated) = (sum(&declared), sum(&allocated));
        if declared.max(allocated) > i128::from(envelope) {
            found.push(divergence(
                DIVERGENCE_ENVELOPE_BREACH,
                Value::Null,
                Some(declared),
                Some(allocated),
                Some(&operator),
                Value::Null,
                &period,
            )?);
        }
        if let Ok(Some(shares)) = provider_envelopes(mandate_subject) {
            for (provider, amount) in &by_provider {
                if *amount > i128::from(shares.get(provider).copied().unwrap_or(0)) {
                    found.push(divergence(
                        DIVERGENCE_ENVELOPE_BREACH,
                        Value::Null,
                        None,
                        Some(*amount),
                        Some(&operator),
                        json!(provider),
                        &period,
                    )?);
                }
            }
        }
    }
    answer(found)
}

/// `{"signerDid", "counterparty", "period", "totalMagnitude",
/// "workloadCount"?, "validFrom", "id"?}` to `{"credential"}`: a provider's
/// total for one party, with no proof yet.
fn provider_aggregate_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "signerDid",
            "counterparty",
            "period",
            "totalMagnitude",
            "workloadCount",
            "validFrom",
            "id",
        ],
    )?;
    let signer = text_member(members, "signerDid")?;
    let total = required(members, "totalMagnitude")?;
    let cut = cut_whole(total, "totalMagnitude")?;
    if negative(total) {
        return refuse("total_magnitude must be non-negative");
    }
    let mut subject = Map::new();
    subject.insert("id".into(), text_member(members, "counterparty")?.into());
    subject.insert("provider".into(), signer.into());
    subject.insert("period".into(), text_member(members, "period")?.into());
    subject.insert("totalMagnitude".into(), whole(cut)?);
    if let Some(workloads) = present(members, "workloadCount") {
        subject.insert(
            "workloadCount".into(),
            whole(cut_whole(workloads, "workloadCount")?)?,
        );
    }
    let credential = unsigned_credential(members, signer, AGGREGATE_TYPE, subject.into())?;
    Ok(json!({ "credential": credential }))
}
