//! A round where several parties commit to a measurement before any of them
//! reveals one.
//!
//! The rules are those of `vouch.profiles.pacing.disclosure` in Python. Records
//! are JSON values. An error is a refusal.
//!
//! New in 5.0.0.

use std::time::SystemTime;

use serde_json::{json, Value};

use super::{
    ask, ask_secret, given, object_of, protocol_time, text, whole, with_proofs, yes,
    PostQuantumCheck, RecordSigner,
};
use crate::error::Result;

/// What [`open_disclosure_round`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct OpenDisclosureRoundOptions<'a> {
    pub mode: Option<&'a str>,
    pub reference_value: Option<Value>,
    pub id: Option<&'a str>,
}

/// The convenor's signed description of a round.
#[allow(clippy::too_many_arguments)]
pub fn open_disclosure_round(
    signer: &dyn RecordSigner,
    round_id: &str,
    participants: &[&str],
    schema: &Value,
    closing_index: impl Into<Value>,
    reveal_index: impl Into<Value>,
    predicate: &Value,
    options: &OpenDisclosureRoundOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "convenor": signer.did(),
        "validFrom": protocol_time(now),
        "roundId": round_id,
        "participants": participants,
        "schema": schema,
        "closingIndex": closing_index.into(),
        "revealIndex": reveal_index.into(),
        "predicate": predicate,
        "mode": options.mode,
        "referenceValue": options.reference_value.clone(),
        "id": options.id,
    });
    let unsigned = ask("disclosure.openRound", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// The digest of a round's descriptor.
pub fn descriptor_digest(descriptor: &Value) -> Result<String> {
    let params = json!({
        "descriptor": descriptor,
    });
    text(ask("disclosure.descriptorDigest", params, "digest")?)
}

/// What a measurement commitment is made over.
pub fn measurement_commitment_payload(
    round: &str,
    participant: &str,
    descriptor: &str,
    value: impl Into<Value>,
) -> Result<Value> {
    let params = json!({
        "round": round,
        "participant": participant,
        "descriptor": descriptor,
        "value": value.into(),
    });
    ask("disclosure.commitmentPayload", params, "payload")
}

/// A participant's signed commitment to a measurement. Keep `blinding` secret
/// until the reveal.
pub fn commit_measurement(
    signer: &dyn RecordSigner,
    descriptor: &Value,
    value: impl Into<Value>,
    blinding: &str,
    log_index: Option<Value>,
    id: Option<&str>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "participant": signer.did(),
        "validFrom": protocol_time(now),
        "descriptor": descriptor,
        "value": value.into(),
        "blinding": blinding,
        "logIndex": log_index,
        "id": id,
    });
    let unsigned = ask_secret("disclosure.commitMeasurement", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// A participant's signed reveal that opens its commitment.
pub fn reveal_measurement(
    signer: &dyn RecordSigner,
    descriptor: &Value,
    value: impl Into<Value>,
    blinding: &str,
    log_index: Option<Value>,
    id: Option<&str>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "participant": signer.did(),
        "validFrom": protocol_time(now),
        "descriptor": descriptor,
        "value": value.into(),
        "blinding": blinding,
        "logIndex": log_index,
        "id": id,
    });
    let unsigned = ask_secret("disclosure.revealMeasurement", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// Whether a round has closed at this log size.
pub fn disclosure_round_closed(descriptor: &Value, log_size: impl Into<Value>) -> Result<bool> {
    let params = json!({
        "descriptor": descriptor,
        "logSize": log_size.into(),
    });
    yes(ask("disclosure.isClosed", params, "closed")?)
}

/// What [`collect_disclosure_round`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct CollectDisclosureRoundOptions<'a> {
    pub log_size: Option<Value>,
    pub log: Option<&'a Value>,
    pub evidence: Option<&'a Value>,
    pub allow_asserted_ordering: Option<bool>,
}

/// The state of a round: `{"roundId", "committed", "revealed", "states",
/// "reasons", "ordering", "nonCommitters", "unrevealed", "disqualified"}`.
pub fn collect_disclosure_round(
    descriptor: &Value,
    commitments: &[Value],
    reveals: &[Value],
    participant_public_keys: &Value,
    convenor_public_key: &Value,
    options: &CollectDisclosureRoundOptions<'_>,
) -> Result<Value> {
    PostQuantumCheck::default().collect_disclosure_round(
        descriptor,
        commitments,
        reveals,
        participant_public_keys,
        convenor_public_key,
        options,
    )
}

impl PostQuantumCheck<'_> {
    /// [`collect_disclosure_round`] under this rule.
    pub fn collect_disclosure_round(
        &self,
        descriptor: &Value,
        commitments: &[Value],
        reveals: &[Value],
        participant_public_keys: &Value,
        convenor_public_key: &Value,
        options: &CollectDisclosureRoundOptions<'_>,
    ) -> Result<Value> {
        let params = json!({
            "descriptor": descriptor,
            "commitments": commitments,
            "reveals": reveals,
            "participantPublicKeys": participant_public_keys,
            "convenorPublicKey": convenor_public_key,
            "logSize": options.log_size.clone(),
            "log": options.log,
            "evidence": options.evidence,
            "allowAssertedOrdering": options.allow_asserted_ordering,
        });
        whole(
            "disclosure.collectRound",
            self.on(given(params)),
            &[
                "roundId",
                "committed",
                "revealed",
                "states",
                "reasons",
                "ordering",
                "nonCommitters",
                "unrevealed",
                "disqualified",
            ],
        )
    }
}

/// The signed closure of a round, naming who did not commit.
pub fn disclosure_closure_record(
    signer: &dyn RecordSigner,
    descriptor: &Value,
    state: &Value,
    log_size: impl Into<Value>,
    id: Option<&str>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "signer": signer.did(),
        "validFrom": protocol_time(now),
        "descriptor": descriptor,
        "state": state,
        "logSize": log_size.into(),
        "id": id,
    });
    let unsigned = ask("disclosure.closureRecord", given(params), "credential")?;
    with_proofs(signer, unsigned, Some(now))
}

/// The comparison the descriptor fixed, over the revealed values.
pub fn evaluate_disclosure_predicate(
    descriptor: &Value,
    state: &Value,
    threshold: Option<Value>,
) -> Result<Value> {
    let params = json!({
        "descriptor": descriptor,
        "state": state,
        "threshold": threshold,
    });
    object_of(ask(
        "disclosure.evaluatePredicate",
        given(params),
        "evaluation",
    )?)
}

/// A measurement from its difference to the round's reference value.
pub fn absolute_from_ordinal(descriptor: &Value, difference: impl Into<Value>) -> Result<Value> {
    let params = json!({
        "descriptor": descriptor,
        "difference": difference.into(),
    });
    ask("disclosure.absoluteFromOrdinal", params, "value")
}
