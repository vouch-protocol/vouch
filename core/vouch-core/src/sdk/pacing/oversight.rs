//! Autonomous compute that may only grow as fast as human review of it.
//!
//! The rules are those of `vouch.profiles.pacing.oversight` in Python. Records
//! are JSON values. An error is a refusal.
//!
//! New in 5.0.0.

use std::time::SystemTime;

use serde_json::{json, Value};

use super::{
    ask, given, list, object_of, protocol_time, sign_member, text, texts, whole, with_proofs,
    PostQuantumCheck, RecordSigner,
};
use crate::error::Result;

/// The ledger key of one receipt.
pub fn oversight_receipt_key(performer: &str, nonce: &str) -> Result<String> {
    let params = json!({
        "performer": performer,
        "nonce": nonce,
    });
    text(ask("oversight.receiptKey", params, "key")?)
}

/// What [`oversight_receipt`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct OversightReceiptOptions<'a> {
    pub independence: Option<&'a str>,
    pub unit: Option<&'a str>,
    pub id: Option<&'a str>,
}

/// A performer's signed receipt for oversight work.
#[allow(clippy::too_many_arguments)]
pub fn oversight_receipt(
    signer: &dyn RecordSigner,
    work_class: &str,
    measure: impl Into<Value>,
    period: &str,
    artifact_digests: &[Value],
    nonce: &str,
    options: &OversightReceiptOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "performer": signer.did(),
        "validFrom": protocol_time(now),
        "workClass": work_class,
        "measure": measure.into(),
        "period": period,
        "artifactDigests": artifact_digests,
        "nonce": nonce,
        "independence": options.independence,
        "unit": options.unit,
        "id": options.id,
    });
    let unsigned = ask("oversight.oversightReceipt", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// The ledger with a receipt's measure made available in it.
pub fn register_oversight_measure(
    key: &str,
    measure: impl Into<Value>,
    ledger: Option<&Value>,
) -> Result<Value> {
    let params = json!({
        "key": key,
        "measure": measure.into(),
        "ledger": ledger,
    });
    object_of(ask("oversight.register", given(params), "ledger")?)
}

/// How much of a receipt is still unspent.
pub fn available_oversight(
    key: &str,
    measure: impl Into<Value>,
    ledger: Option<&Value>,
) -> Result<Value> {
    let params = json!({
        "key": key,
        "measure": measure.into(),
        "ledger": ledger,
    });
    ask("oversight.available", given(params), "available")
}

/// The ledger with an amount of a receipt spent.
pub fn spend_oversight(
    key: &str,
    amount: impl Into<Value>,
    ledger: Option<&Value>,
) -> Result<Value> {
    let params = json!({
        "key": key,
        "amount": amount.into(),
        "ledger": ledger,
    });
    object_of(ask("oversight.spend", given(params), "ledger")?)
}

/// What [`accumulate_oversight`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct AccumulateOversightOptions<'a> {
    pub ledger: Option<&'a Value>,
    pub class_weights: Option<&'a Value>,
    pub independence_weights: Option<&'a Value>,
}

/// The oversight that counts for a step: `{"accumulation", "ledger"}`.
pub fn accumulate_oversight(
    receipts: &[Value],
    step_artifacts: &[Value],
    period: &str,
    public_keys: &Value,
    options: &AccumulateOversightOptions<'_>,
) -> Result<Value> {
    PostQuantumCheck::default().accumulate_oversight(
        receipts,
        step_artifacts,
        period,
        public_keys,
        options,
    )
}

impl PostQuantumCheck<'_> {
    /// [`accumulate_oversight`] under this rule.
    pub fn accumulate_oversight(
        &self,
        receipts: &[Value],
        step_artifacts: &[Value],
        period: &str,
        public_keys: &Value,
        options: &AccumulateOversightOptions<'_>,
    ) -> Result<Value> {
        let params = json!({
            "receipts": receipts,
            "stepArtifacts": step_artifacts,
            "period": period,
            "publicKeys": public_keys,
            "ledger": options.ledger,
            "classWeights": options.class_weights,
            "independenceWeights": options.independence_weights,
        });
        whole(
            "oversight.accumulate",
            self.on(given(params)),
            &["accumulation", "ledger"],
        )
    }
}

/// Why a step has too little oversight. Empty: it has enough.
pub fn check_oversight_ratio(
    compute_measure: impl Into<Value>,
    accumulation: &Value,
    ratio: impl Into<Value>,
    class_floors: Option<&Value>,
) -> Result<Vec<String>> {
    let params = json!({
        "computeMeasure": compute_measure.into(),
        "accumulation": accumulation,
        "ratio": ratio.into(),
        "classFloors": class_floors,
    });
    texts(&ask("oversight.checkRatio", given(params), "reasons")?)
}

/// What [`authorize_oversight_step`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct AuthorizeOversightStepOptions<'a> {
    pub policy_reference: Option<&'a Value>,
    pub class_floors: Option<&'a Value>,
    pub id: Option<&'a str>,
}

/// A signed authorization for a step: `{"credential", "ledger"}`. Keep the new
/// ledger: the receipts are spent in it.
#[allow(clippy::too_many_arguments)]
pub fn authorize_oversight_step(
    signer: &dyn RecordSigner,
    step_id: &str,
    compute_measure: impl Into<Value>,
    accumulation: &Value,
    ratio: impl Into<Value>,
    ledger: &Value,
    options: &AuthorizeOversightStepOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "operator": signer.did(),
        "validFrom": protocol_time(now),
        "stepId": step_id,
        "computeMeasure": compute_measure.into(),
        "accumulation": accumulation,
        "ratio": ratio.into(),
        "ledger": ledger,
        "policyReference": options.policy_reference,
        "classFloors": options.class_floors,
        "id": options.id,
    });
    sign_member(
        signer,
        whole(
            "oversight.authorizeStep",
            given(params),
            &["credential", "ledger"],
        )?,
        "credential",
        Some(now),
    )
}

/// Why an authorization does not hold. Empty: it does.
pub fn verify_oversight_authorization(
    authorization: &Value,
    public_key: &Value,
    expected_ratio: Option<Value>,
) -> Result<Vec<String>> {
    PostQuantumCheck::default().verify_oversight_authorization(
        authorization,
        public_key,
        expected_ratio,
        None,
    )
}

impl PostQuantumCheck<'_> {
    /// [`verify_oversight_authorization`] under this rule.
    /// With `expected_step`, an authorization for any other step is refused.
    pub fn verify_oversight_authorization(
        &self,
        authorization: &Value,
        public_key: &Value,
        expected_ratio: Option<Value>,
        expected_step: Option<&str>,
    ) -> Result<Vec<String>> {
        let params = json!({
            "authorization": authorization,
            "publicKey": public_key,
            "expectedRatio": expected_ratio,
            "expectedStep": expected_step,
        });
        texts(&ask(
            "oversight.verifyAuthorization",
            self.on(given(params)),
            "reasons",
        )?)
    }
}

/// The nonces the receipts carry, in order.
pub fn receipt_nonces(receipts: &[Value]) -> Result<Vec<Value>> {
    let params = json!({
        "receipts": receipts,
    });
    list(ask("oversight.receiptNonces", params, "nonces")?)
}
