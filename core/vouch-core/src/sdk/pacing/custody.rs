//! A compute budget that only the issuer can set and the provider enforces.
//!
//! The operator keeps no number of its own: the provider signs a receipt for
//! each workload it admits.
//!
//! The rules are those of `vouch.profiles.pacing.custody` in Python. Records
//! are JSON values. An error is a refusal.
//!
//! New in 5.0.0.

use std::time::SystemTime;

use serde_json::{json, Value};

use super::{
    ask, given, list, protocol_time, sign_member, text, whole, with_proofs, PostQuantumCheck,
    RecordSigner,
};
use crate::error::Result;

/// What [`compute_mandate`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct ComputeMandateOptions<'a> {
    pub per_workload_ceiling: Option<Value>,
    pub provider_envelopes: Option<&'a Value>,
    pub id: Option<&'a str>,
}

/// The issuer's signed mandate.
pub fn compute_mandate(
    signer: &dyn RecordSigner,
    operator: &str,
    period: &str,
    envelope: impl Into<Value>,
    options: &ComputeMandateOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "issuer": signer.did(),
        "validFrom": protocol_time(now),
        "operator": operator,
        "period": period,
        "envelope": envelope.into(),
        "perWorkloadCeiling": options.per_workload_ceiling.clone(),
        "providerEnvelopes": options.provider_envelopes,
        "id": options.id,
    });
    let unsigned = ask("custody.computeMandate", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// What receipts name a mandate by.
pub fn mandate_id(mandate: &Value) -> Result<String> {
    let params = json!({
        "mandate": mandate,
    });
    text(ask("custody.mandateId", params, "mandateId")?)
}

/// A provider's signed receipt for one workload.
#[allow(clippy::too_many_arguments)]
pub fn allocation_receipt(
    signer: &dyn RecordSigner,
    mandate: &Value,
    workload_id: &str,
    period: &str,
    magnitude: impl Into<Value>,
    magnitude_commitment: Option<&str>,
    id: Option<&str>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "signerDid": signer.did(),
        "validFrom": protocol_time(now),
        "mandate": mandate,
        "workloadId": workload_id,
        "period": period,
        "magnitude": magnitude.into(),
        "magnitudeCommitment": magnitude_commitment,
        "id": id,
    });
    let unsigned = ask("custody.allocationReceipt", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// What a provider may still admit: `{"limit", "reason", "envelope",
/// "ceiling"}`.
pub fn admission_limit(
    mandate: &Value,
    mandate_public_key: &Value,
    provider_did: &str,
    tally: Option<&Value>,
    admitted: Option<&Value>,
) -> Result<Value> {
    PostQuantumCheck::default().admission_limit(
        mandate,
        mandate_public_key,
        provider_did,
        tally,
        admitted,
    )
}

impl PostQuantumCheck<'_> {
    /// [`admission_limit`] under this rule.
    pub fn admission_limit(
        &self,
        mandate: &Value,
        mandate_public_key: &Value,
        provider_did: &str,
        tally: Option<&Value>,
        admitted: Option<&Value>,
    ) -> Result<Value> {
        let params = json!({
            "mandate": mandate,
            "mandatePublicKey": mandate_public_key,
            "providerDid": provider_did,
            "tally": tally,
            "admitted": admitted,
        });
        whole(
            "custody.admissionLimit",
            self.on(given(params)),
            &["limit", "reason", "envelope", "ceiling"],
        )
    }
}

/// What [`admit_workload`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct AdmitWorkloadOptions<'a> {
    pub tally: Option<&'a Value>,
    pub admitted: Option<&'a Value>,
    pub id: Option<&'a str>,
}

/// Decide on a workload: `{"receipt", "reason", "tally", "admitted"}`. The
/// receipt is signed, or null when refused. Keep the new `tally` and `admitted`.
#[allow(clippy::too_many_arguments)]
pub fn admit_workload(
    signer: &dyn RecordSigner,
    mandate: &Value,
    mandate_public_key: &Value,
    provider_did: &str,
    workload_id: &str,
    period: &str,
    magnitude: impl Into<Value>,
    options: &AdmitWorkloadOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    PostQuantumCheck::default().admit_workload(
        signer,
        mandate,
        mandate_public_key,
        provider_did,
        workload_id,
        period,
        magnitude,
        options,
        now,
    )
}

impl PostQuantumCheck<'_> {
    /// [`admit_workload`] under this rule.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_workload(
        &self,
        signer: &dyn RecordSigner,
        mandate: &Value,
        mandate_public_key: &Value,
        provider_did: &str,
        workload_id: &str,
        period: &str,
        magnitude: impl Into<Value>,
        options: &AdmitWorkloadOptions<'_>,
        now: Option<SystemTime>,
    ) -> Result<Value> {
        let now = now.unwrap_or_else(SystemTime::now);
        let params = json!({
            "signerDid": signer.did(),
            "validFrom": protocol_time(now),
            "mandate": mandate,
            "mandatePublicKey": mandate_public_key,
            "providerDid": provider_did,
            "workloadId": workload_id,
            "period": period,
            "magnitude": magnitude.into(),
            "tally": options.tally,
            "admitted": options.admitted,
            "id": options.id,
        });
        sign_member(
            signer,
            whole(
                "custody.admit",
                self.on(given(params)),
                &["receipt", "reason", "tally", "admitted"],
            )?,
            "receipt",
            Some(now),
        )
    }
}

/// The operator's signed ledger of what it says it used.
pub fn declared_compute_ledger(
    signer: &dyn RecordSigner,
    period: &str,
    entries: &Value,
    mandate: Option<&Value>,
    id: Option<&str>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "operator": signer.did(),
        "validFrom": protocol_time(now),
        "period": period,
        "entries": entries,
        "mandate": mandate,
        "id": id,
    });
    let unsigned = ask("custody.declaredLedger", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// What [`reconcile_compute`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct ReconcileComputeOptions<'a> {
    pub mandate: Option<&'a Value>,
    pub mandate_public_key: Option<&'a Value>,
    pub tolerance: Option<Value>,
}

/// Where the operator's ledger and the provider's receipts differ.
pub fn reconcile_compute(
    ledger: &Value,
    receipts: &[Value],
    operator_public_key: &Value,
    provider_public_keys: &Value,
    options: &ReconcileComputeOptions<'_>,
) -> Result<Vec<Value>> {
    PostQuantumCheck::default().reconcile_compute(
        ledger,
        receipts,
        operator_public_key,
        provider_public_keys,
        options,
    )
}

impl PostQuantumCheck<'_> {
    /// [`reconcile_compute`] under this rule.
    pub fn reconcile_compute(
        &self,
        ledger: &Value,
        receipts: &[Value],
        operator_public_key: &Value,
        provider_public_keys: &Value,
        options: &ReconcileComputeOptions<'_>,
    ) -> Result<Vec<Value>> {
        let params = json!({
            "ledger": ledger,
            "receipts": receipts,
            "operatorPublicKey": operator_public_key,
            "providerPublicKeys": provider_public_keys,
            "mandate": options.mandate,
            "mandatePublicKey": options.mandate_public_key,
            "tolerance": options.tolerance.clone(),
        });
        list(ask(
            "custody.reconcile",
            self.on(given(params)),
            "divergences",
        )?)
    }
}

/// A provider's signed total for one party.
pub fn provider_aggregate(
    signer: &dyn RecordSigner,
    counterparty: &str,
    period: &str,
    total_magnitude: impl Into<Value>,
    workload_count: Option<Value>,
    id: Option<&str>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "signerDid": signer.did(),
        "validFrom": protocol_time(now),
        "counterparty": counterparty,
        "period": period,
        "totalMagnitude": total_magnitude.into(),
        "workloadCount": workload_count,
        "id": id,
    });
    let unsigned = ask("custody.providerAggregate", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}
