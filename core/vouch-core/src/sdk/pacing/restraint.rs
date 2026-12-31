//! Proof that no device did more than the limit in a period, without
//! disclosing how much each one did.
//!
//! The rules are those of `vouch.profiles.pacing.restraint` in Python. Records
//! are JSON values. An error is a refusal.
//!
//! New in 5.0.0.

use std::time::SystemTime;

use serde_json::{json, Value};

use super::{
    ask, ask_secret, given, list, object_of, protocol_time, sign_member, text, uint, whole,
    whole_secret, with_proofs, PostQuantumCheck, RecordSigner,
};
use crate::error::Result;

/// The blinded handle of a workload. `salt` is multibase base64url of at least
/// 16 bytes.
pub fn workload_commitment(workload_id: &str, salt: &str) -> Result<Value> {
    let params = json!({
        "workloadId": workload_id,
        "salt": salt,
    });
    ask_secret("restraint.workloadCommitment", params, "workload")
}

/// What [`work_record`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct WorkRecordOptions<'a> {
    pub blinding: Option<&'a str>,
    pub chain_commitment: Option<&'a str>,
    pub chain_reveal: Option<&'a str>,
    pub id: Option<&'a str>,
}

/// A device's signed work record: `{"credential", "blinding"}`. The operator
/// keeps the blinding secret. A fresh one is drawn when none is given.
pub fn work_record(
    signer: &dyn RecordSigner,
    census_commitment: &Value,
    period: &str,
    workload: &Value,
    magnitude: impl Into<Value>,
    options: &WorkRecordOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    let now = now.unwrap_or_else(SystemTime::now);
    let params = json!({
        "device": signer.did(),
        "validFrom": protocol_time(now),
        "censusCommitment": census_commitment,
        "period": period,
        "workload": workload,
        "magnitude": magnitude.into(),
        "blinding": options.blinding,
        "chainCommitment": options.chain_commitment,
        "chainReveal": options.chain_reveal,
        "id": options.id,
    });
    sign_member(
        signer,
        whole_secret(
            "restraint.workRecord",
            given(params),
            &["credential", "blinding"],
        )?,
        "credential",
        Some(now),
    )
}

/// What [`period_accounting`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct PeriodAccountingOptions<'a> {
    pub records: Option<&'a Value>,
    pub absences: Option<&'a Value>,
    pub prior_commitments: Option<&'a Value>,
    pub log: Option<&'a Value>,
    pub log_entries: Option<&'a Value>,
    pub digest_entries: Option<&'a Value>,
    pub device_public_keys: Option<&'a Value>,
    pub operator_public_key: Option<&'a Value>,
}

/// Everything a period's records say. Give `records` and `absences`, each
/// `{"record", "publicKey"}`, or `log`, `log_entries`, `device_public_keys` and
/// `operator_public_key` to read the period from the log.
pub fn period_accounting(
    census: &Value,
    period: &str,
    options: &PeriodAccountingOptions<'_>,
) -> Result<Value> {
    PostQuantumCheck::default().period_accounting(census, period, options)
}

impl PostQuantumCheck<'_> {
    /// [`period_accounting`] under this rule.
    pub fn period_accounting(
        &self,
        census: &Value,
        period: &str,
        options: &PeriodAccountingOptions<'_>,
    ) -> Result<Value> {
        let params = json!({
            "census": census,
            "period": period,
            "records": options.records,
            "absences": options.absences,
            "priorCommitments": options.prior_commitments,
            "log": options.log,
            "logEntries": options.log_entries,
            "digestEntries": options.digest_entries,
            "devicePublicKeys": options.device_public_keys,
            "operatorPublicKey": options.operator_public_key,
        });
        whole(
            "restraint.periodAccounting",
            self.on(given(params)),
            &[
                "absences",
                "admitted",
                "brokenContinuity",
                "completenessReasons",
                "firstRecordIndex",
                "lastRecordIndex",
                "periodRoot",
                "reasons",
                "records",
                "totalCommitment",
                "totalRecordCount",
                "workloadAggregates",
                "workloadRecordCounts",
            ],
        )
    }
}

/// 32 fresh random bytes to sample by.
pub fn new_sample_seed() -> Result<String> {
    text(ask_secret("restraint.newSampleSeed", json!({}), "seed")?)
}

/// The digest of a sample seed.
pub fn sample_seed_digest(seed: &str) -> Result<String> {
    let params = json!({
        "seed": seed,
    });
    text(ask_secret("restraint.seedDigest", params, "seedDigest")?)
}

/// The log entry that commits to a seed.
pub fn sample_seed_commitment(seed: &str, period: &str) -> Result<Value> {
    let params = json!({
        "seed": seed,
        "period": period,
    });
    object_of(ask_secret("restraint.seedCommitment", params, "entry")?)
}

/// The log entry that reveals a seed. With `accounting`, the period must be
/// complete.
pub fn sample_seed_reveal(seed: &str, period: &str, accounting: Option<&Value>) -> Result<Value> {
    PostQuantumCheck::default().sample_seed_reveal(seed, period, accounting)
}

impl PostQuantumCheck<'_> {
    /// [`sample_seed_reveal`] under this rule.
    pub fn sample_seed_reveal(
        &self,
        seed: &str,
        period: &str,
        accounting: Option<&Value>,
    ) -> Result<Value> {
        let params = json!({
            "seed": seed,
            "period": period,
            "accounting": accounting,
        });
        object_of(ask_secret(
            "restraint.seedReveal",
            self.on(given(params)),
            "entry",
        )?)
    }
}

/// The seed root of a period, from the verifier's seed and the period's root.
pub fn sample_seed_for(verifier_seed: &str, period: &str, period_root: &str) -> Result<String> {
    let params = json!({
        "verifierSeed": verifier_seed,
        "period": period,
        "periodRoot": period_root,
    });
    text(ask_secret("restraint.sampleSeedFor", params, "seedRoot")?)
}

/// The workloads a seed picks.
pub fn sample_workloads(
    seed_root: &str,
    handles: &Value,
    sample_size: impl Into<Value>,
) -> Result<Vec<Value>> {
    let params = json!({
        "seedRoot": seed_root,
        "handles": handles,
        "sampleSize": sample_size.into(),
    });
    list(ask("restraint.sampleWorkloads", params, "selected")?)
}

/// How many workloads must be opened.
pub fn required_sample_size(
    workload_count: impl Into<Value>,
    policy: Option<&Value>,
) -> Result<u64> {
    let params = json!({
        "workloadCount": workload_count.into(),
        "policy": policy,
    });
    uint(ask(
        "restraint.requiredSampleSize",
        given(params),
        "sampleSize",
    )?)
}

/// One opening per workload. `per_record` maps each device to its `magnitude`
/// and `blinding`.
pub fn build_restraint_openings(accounting: &Value, per_record: &Value) -> Result<Vec<Value>> {
    PostQuantumCheck::default().build_restraint_openings(accounting, per_record)
}

impl PostQuantumCheck<'_> {
    /// [`build_restraint_openings`] under this rule.
    pub fn build_restraint_openings(
        &self,
        accounting: &Value,
        per_record: &Value,
    ) -> Result<Vec<Value>> {
        let params = json!({
            "accounting": accounting,
            "perRecord": per_record,
        });
        list(ask_secret(
            "restraint.buildOpenings",
            self.on(params),
            "openings",
        )?)
    }
}

/// What [`attest_restraint`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct AttestRestraintOptions<'a> {
    pub mode: Option<&'a str>,
    pub openings: Option<&'a Value>,
    pub seed_root: Option<&'a str>,
    pub sample_size: Option<Value>,
    pub external_proof: Option<&'a Value>,
    pub total_opening: Option<&'a Value>,
    pub id: Option<&'a str>,
}

/// The operator's signed attestation that the limits were kept.
pub fn attest_restraint(
    signer: &dyn RecordSigner,
    accounting: &Value,
    ceiling: impl Into<Value>,
    quota: impl Into<Value>,
    options: &AttestRestraintOptions<'_>,
    now: Option<SystemTime>,
) -> Result<Value> {
    PostQuantumCheck::default().attest_restraint(signer, accounting, ceiling, quota, options, now)
}

impl PostQuantumCheck<'_> {
    /// [`attest_restraint`] under this rule.
    pub fn attest_restraint(
        &self,
        signer: &dyn RecordSigner,
        accounting: &Value,
        ceiling: impl Into<Value>,
        quota: impl Into<Value>,
        options: &AttestRestraintOptions<'_>,
        now: Option<SystemTime>,
    ) -> Result<Value> {
        let now = now.unwrap_or_else(SystemTime::now);
        let params = json!({
            "operator": signer.did(),
            "validFrom": protocol_time(now),
            "accounting": accounting,
            "ceiling": ceiling.into(),
            "quota": quota.into(),
            "mode": options.mode,
            "openings": options.openings,
            "seedRoot": options.seed_root,
            "sampleSize": options.sample_size.clone(),
            "externalProof": options.external_proof,
            "totalOpening": options.total_opening,
            "id": options.id,
        });
        let unsigned = ask_secret(
            "restraint.attestRestraint",
            self.on(given(params)),
            "credential",
        )?;
        with_proofs(signer, unsigned, Some(now))
    }
}

/// What [`verify_restraint`] may also be given.
#[derive(Debug, Clone, Default)]
pub struct VerifyRestraintOptions<'a> {
    pub policy: Option<&'a Value>,
    pub sample_seed: Option<&'a str>,
    pub log: Option<&'a Value>,
    pub log_entries: Option<&'a Value>,
    pub digest_entries: Option<&'a Value>,
    pub device_public_keys: Option<&'a Value>,
    pub proof_results: Option<&'a Value>,
}

/// Check an attestation: `{"reasons", "seedBasis", "proofCheck"}`. No reasons
/// means it holds. In external-proof mode `proofCheck` holds `backend`,
/// `proof`, `params` and `key`: run the backend on `proof` and `params`, then
/// call again with `proof_results` mapping `key` to what it answered. An answer
/// under any other key is not counted.
pub fn verify_restraint(
    attestation: &Value,
    operator_public_key: &Value,
    accounting: &Value,
    options: &VerifyRestraintOptions<'_>,
) -> Result<Value> {
    PostQuantumCheck::default().verify_restraint(
        attestation,
        operator_public_key,
        accounting,
        options,
    )
}

impl PostQuantumCheck<'_> {
    /// [`verify_restraint`] under this rule.
    pub fn verify_restraint(
        &self,
        attestation: &Value,
        operator_public_key: &Value,
        accounting: &Value,
        options: &VerifyRestraintOptions<'_>,
    ) -> Result<Value> {
        let params = json!({
            "attestation": attestation,
            "operatorPublicKey": operator_public_key,
            "accounting": accounting,
            "policy": options.policy,
            "sampleSeed": options.sample_seed,
            "log": options.log,
            "logEntries": options.log_entries,
            "digestEntries": options.digest_entries,
            "devicePublicKeys": options.device_public_keys,
            "proofResults": options.proof_results,
        });
        whole_secret(
            "restraint.verifyRestraint",
            self.on(given(params)),
            &["reasons", "seedBasis", "proofCheck"],
        )
    }
}
