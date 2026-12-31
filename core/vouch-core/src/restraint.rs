//! Showing that the work done stayed under a ceiling.
//!
//! Every device in the census signs one work record per period. The record
//! seals its number of work units in a commitment. The operator opens the
//! total, and shows that no workload went over a ceiling and the period stayed
//! within a quota. A device with no record needs a signed absence.
//!
//! This is the same as `vouch/profiles/pacing/restraint.py`. A period view
//! comes in as the records and keys it is built from, or as the verifier's
//! read of its trusted log. The core makes the credentials without a proof;
//! the host signs them. A range-proof backend is code of the host, so the
//! request carries what each backend the host has answered.

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::census::{Census, DECOMMISSION_TYPE};
use crate::error::{CoreError, Result};
use crate::grant_chain::truthy;
use crate::group_commit::{self, Blinding, Commitment, MAX_MAGNITUDE};
use crate::log_order::{self, LogScan, TrustedLog};
use crate::pace::{ed25519_signed, unsigned_credential, By, Proofs};
use crate::pace::{REASON_MLDSA_KEY_MISSING, REASON_POST_QUANTUM_REQUIRED};
use crate::robotics::mb64;
use crate::rule_request::{
    has_type, object, optional_text, present, refuse, refused, required, text_member, too_deep,
    unknown_rule,
};

const REASON_INVALID_PROOF: &str = "invalid_proof";
const REASON_NOT_IN_CENSUS: &str = "device_not_in_census";
const REASON_WRONG_CENSUS: &str = "wrong_census_commitment";
const REASON_WRONG_PERIOD: &str = "wrong_period";
const REASON_DUPLICATE_RECORD: &str = "duplicate_device_record";
const REASON_INCOMPLETE_CENSUS: &str = "incomplete_census";
const REASON_UNEXPLAINED_ABSENCE: &str = "unexplained_device_absence";
const REASON_PERIOD_ROOT_MISMATCH: &str = "period_root_mismatch";
const REASON_CEILING_EXCEEDED: &str = "ceiling_exceeded";
const REASON_QUOTA_EXCEEDED: &str = "quota_exceeded";
const REASON_BAD_OPENING: &str = "bad_commitment_opening";
const REASON_SAMPLE_MISMATCH: &str = "sample_mismatch";
const REASON_UNKNOWN_MODE: &str = "unknown_disclosure_mode";
const REASON_CHAIN_BROKEN: &str = "device_continuity_chain_broken";
const REASON_NO_PROOF_BACKEND: &str = "no_proof_backend_registered";
const REASON_PROOF_REJECTED: &str = "predicate_proof_rejected";
const REASON_MODE_NOT_ALLOWED: &str = "disclosure_mode_not_allowed";
const REASON_SAMPLE_TOO_SMALL: &str = "sample_below_policy_minimum";
const REASON_BAD_TOTAL_OPENING: &str = "bad_total_opening";
const REASON_SEED_NOT_SUPPLIED: &str = "sample_seed_not_supplied";
const REASON_SEED_MISMATCH: &str = "sample_seed_mismatch";
const REASON_SEED_NOT_BOUND: &str = "sample_seed_not_bound";
const REASON_SEED_STATIC: &str = "sample_seed_static";
const REASON_SEED_NOT_COMMITTED: &str = "sample_seed_not_committed";
const REASON_SEED_COMMITTED_LATE: &str = "sample_seed_committed_late";
const REASON_SEED_REUSED: &str = "sample_seed_reused";
const REASON_SEED_REVEAL_MISSING: &str = "sample_seed_reveal_not_logged";
const REASON_RECORD_AFTER_REVEAL: &str = "record_after_seed_reveal";
const REASON_CEILING_ABOVE_POLICY: &str = "ceiling_above_policy";
const REASON_QUOTA_ABOVE_POLICY: &str = "quota_above_policy";
const REASON_BACKEND_NOT_ALLOWED: &str = "proof_backend_not_allowed";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    REASON_BAD_OPENING,
    REASON_BAD_TOTAL_OPENING,
    REASON_CEILING_ABOVE_POLICY,
    REASON_CEILING_EXCEEDED,
    REASON_CHAIN_BROKEN,
    REASON_NOT_IN_CENSUS,
    REASON_MODE_NOT_ALLOWED,
    REASON_DUPLICATE_RECORD,
    REASON_INCOMPLETE_CENSUS,
    REASON_INVALID_PROOF,
    REASON_MLDSA_KEY_MISSING,
    REASON_POST_QUANTUM_REQUIRED,
    REASON_NO_PROOF_BACKEND,
    REASON_PERIOD_ROOT_MISMATCH,
    REASON_PROOF_REJECTED,
    REASON_BACKEND_NOT_ALLOWED,
    REASON_QUOTA_ABOVE_POLICY,
    REASON_QUOTA_EXCEEDED,
    REASON_RECORD_AFTER_REVEAL,
    REASON_SAMPLE_TOO_SMALL,
    REASON_SAMPLE_MISMATCH,
    REASON_SEED_COMMITTED_LATE,
    REASON_SEED_MISMATCH,
    REASON_SEED_NOT_BOUND,
    REASON_SEED_NOT_COMMITTED,
    REASON_SEED_NOT_SUPPLIED,
    REASON_SEED_REVEAL_MISSING,
    REASON_SEED_REUSED,
    REASON_SEED_STATIC,
    REASON_UNEXPLAINED_ABSENCE,
    REASON_UNKNOWN_MODE,
    REASON_WRONG_CENSUS,
    REASON_WRONG_PERIOD,
];

/// The rules of `pacing.restraint`.
const RULES: &[&str] = &[
    "pacing.restraint.workloadCommitment",
    "pacing.restraint.workRecord",
    "pacing.restraint.periodAccounting",
    "pacing.restraint.newSampleSeed",
    "pacing.restraint.seedDigest",
    "pacing.restraint.seedCommitment",
    "pacing.restraint.seedReveal",
    "pacing.restraint.sampleSeedFor",
    "pacing.restraint.sampleWorkloads",
    "pacing.restraint.requiredSampleSize",
    "pacing.restraint.buildOpenings",
    "pacing.restraint.attestRestraint",
    "pacing.restraint.verifyRestraint",
];

const WORK_RECORD_TYPE: &str = "VouchWorkUnitRecord";
const RESTRAINT_TYPE: &str = "VouchRestraintAttestation";

const MODE_AGGREGATE_TOTAL: &str = "aggregate-total";
const MODE_SAMPLED: &str = "sampled-opening";
const MODE_EXTERNAL_PROOF: &str = "external-proof";
const KNOWN_MODES: [&str; 3] = [MODE_AGGREGATE_TOTAL, MODE_SAMPLED, MODE_EXTERNAL_PROOF];

const SEED_VERIFIER: &str = "verifier-supplied";
const SEED_OPERATOR: &str = "operator-chosen";
const SEED_COMMITMENT_TYPE: &str = "VouchRestraintSeedCommitment";
const SEED_REVEAL_TYPE: &str = "VouchRestraintSeedReveal";

/// The fewest random bytes a verifier seed carries.
const MIN_SEED_LENGTH: usize = 32;

/// The rules of `pacing.restraint`, by the name after it.
pub(crate) fn restraint_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "workloadCommitment" => workload_commitment_json(request),
        "workRecord" => work_record_json(request),
        "periodAccounting" => period_accounting_json(request),
        "newSampleSeed" => new_sample_seed_json(request),
        "seedDigest" => seed_digest_json(request),
        "seedCommitment" => seed_commitment_json(request),
        "seedReveal" => seed_reveal_json(request),
        "sampleSeedFor" => sample_seed_for_json(request),
        "sampleWorkloads" => sample_workloads_json(request),
        "requiredSampleSize" => required_sample_size_json(request),
        "buildOpenings" => build_openings_json(request),
        "attestRestraint" => attest_restraint_json(request),
        "verifyRestraint" => verify_restraint_json(request),
        _ => unknown_rule(RULES),
    }
}

// ---------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------

/// A whole number, zero or more, as it is written: not a float, not a bool.
fn count(value: Option<&Value>) -> Option<u64> {
    value.and_then(Value::as_u64)
}

/// A whole number that may be negative.
fn whole(value: Option<&Value>, name: &str) -> Result<i128> {
    value
        .and_then(|v| {
            v.as_i64()
                .map(i128::from)
                .or_else(|| v.as_u64().map(i128::from))
        })
        .ok_or_else(|| refused(format!("{name} must be a whole number")))
}

/// A whole number as JSON.
fn whole_json(n: i128) -> Result<Value> {
    if let Ok(i) = i64::try_from(n) {
        return Ok(Value::from(i));
    }
    u64::try_from(n)
        .map(Value::from)
        .map_err(|_| refused("a number is too large"))
}

fn list<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a [Value]> {
    members
        .get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| refused(format!("{name} must be a list")))
}

/// A list that may be left out.
fn list_or_empty<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a [Value]> {
    match present(members, name) {
        None => Ok(&[]),
        Some(_) => list(members, name),
    }
}

/// Text that must not be empty.
fn full_text<'a>(members: &'a Map<String, Value>, name: &str, words: &str) -> Result<&'a str> {
    members
        .get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| refused(words))
}

/// Python's `str()` of a value.
fn py_str(value: Option<&Value>) -> Result<String> {
    if value.is_some_and(too_deep) {
        return refuse("a value nests too deep to read");
    }
    Ok(crate::rule_text::py_str(value))
}

/// The subject of a credential, which must be an object.
fn subject_of(credential: &Value) -> Result<&Map<String, Value>> {
    credential
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("credential has no credentialSubject object"))
}

// ---------------------------------------------------------------------------
// The period view
// ---------------------------------------------------------------------------

/// The content of a record: what is signed, without the proof.
fn content_digest(record: &Value) -> Option<[u8; 32]> {
    if !record.is_object() || too_deep(record) {
        return None;
    }
    let content = crate::proof_json::unsecured_document(record).ok()?;
    log_order::leaf(&content)
}

/// Records of one kind, one per device, in the order they were admitted.
#[derive(Default)]
struct Entries {
    list: Vec<(String, Value)>,
    at: BTreeMap<String, usize>,
}

impl Entries {
    fn get(&self, device: &str) -> Option<&Value> {
        self.at.get(device).map(|&i| &self.list[i].1)
    }

    /// Admit a record. The same signed record again is accepted without
    /// change; a different one for the device is refused.
    fn admit(&mut self, device: &str, record: &Value) -> bool {
        if let Some(held) = self.get(device) {
            let held = content_digest(held);
            return held.is_some() && held == content_digest(record);
        }
        self.at.insert(device.to_string(), self.list.len());
        self.list.push((device.to_string(), record.clone()));
        true
    }

    fn to_json(&self) -> Value {
        Value::Object(self.list.iter().cloned().collect())
    }
}

/// The verified set of records and absences for one operator period.
struct View<'a> {
    census: Census,
    digest: String,
    period: String,
    records: Entries,
    absences: Entries,
    reasons: Vec<&'static str>,
    scan: Option<LogScan<'a>>,
    proofs: Proofs,
}

/// The sealed amounts of the records, by blinded workload handle.
struct Buckets {
    aggregates: BTreeMap<String, Commitment>,
    counts: BTreeMap<String, u64>,
}

impl Buckets {
    fn total(&self) -> Commitment {
        group_commit::aggregate(self.aggregates.values())
    }

    fn count(&self) -> u64 {
        self.counts.values().sum()
    }

    fn aggregates_json(&self) -> Value {
        Value::Object(
            self.aggregates
                .iter()
                .map(|(handle, sealed)| (handle.clone(), sealed.to_text().into()))
                .collect(),
        )
    }
}

impl<'a> View<'a> {
    fn new(census: Census, period: &str, scan: Option<LogScan<'a>>, proofs: Proofs) -> View<'a> {
        View {
            digest: census.commitment_digest(),
            census,
            period: period.to_string(),
            records: Entries::default(),
            absences: Entries::default(),
            reasons: Vec::new(),
            scan,
            proofs,
        }
    }

    fn refused(&mut self, reason: &'static str) -> bool {
        self.reasons.push(reason);
        false
    }

    /// Verify and admit one device work record.
    fn add_record(&mut self, record: &Value, key: Option<&Value>) -> Result<bool> {
        let by = By::Issuer;
        if let Some(why) = self.proofs.refusal(record, by, key, WORK_RECORD_TYPE)? {
            return Ok(self.refused(why));
        }
        let subject = subject_of(record)?;
        let device = subject.get("id").and_then(Value::as_str);
        let Some(device) = device.filter(|did| self.census.contains(did)) else {
            return Ok(self.refused(REASON_NOT_IN_CENSUS));
        };
        if record.get("issuer").and_then(Value::as_str) != Some(device) {
            return Ok(self.refused(REASON_INVALID_PROOF));
        }
        if subject.get("censusCommitment").and_then(Value::as_str) != Some(self.digest.as_str()) {
            return Ok(self.refused(REASON_WRONG_CENSUS));
        }
        if subject.get("period").and_then(Value::as_str) != Some(self.period.as_str()) {
            return Ok(self.refused(REASON_WRONG_PERIOD));
        }
        Ok(self.records.admit(device, record) || self.refused(REASON_DUPLICATE_RECORD))
    }

    /// Verify and admit a decommission record for the period.
    fn add_absence(&mut self, record: &Value, key: Option<&Value>) -> Result<bool> {
        let by = By::Issuer;
        if let Some(why) = self.proofs.refusal(record, by, key, DECOMMISSION_TYPE)? {
            return Ok(self.refused(why));
        }
        let subject = subject_of(record)?;
        let operator = Some(self.census.operator.as_str());
        if record.get("issuer").and_then(Value::as_str) != operator
            || subject.get("operator").and_then(Value::as_str) != operator
        {
            return Ok(self.refused(REASON_INVALID_PROOF));
        }
        let device = subject.get("id").and_then(Value::as_str);
        let Some(device) = device.filter(|did| self.census.contains(did)) else {
            return Ok(self.refused(REASON_NOT_IN_CENSUS));
        };
        if subject.get("period").and_then(Value::as_str) != Some(self.period.as_str()) {
            return Ok(self.refused(REASON_WRONG_PERIOD));
        }
        Ok(self.absences.admit(device, record) || self.refused(REASON_DUPLICATE_RECORD))
    }

    /// Admit the records of the scanned log that belong to this period.
    fn read_scan(
        &mut self,
        device_keys: &Map<String, Value>,
        operator_key: Option<&Value>,
    ) -> Result<()> {
        let Some(scan) = self.scan.take() else {
            return Ok(());
        };
        if !scan.opaque.is_empty() {
            self.reasons.push(log_order::REASON_LOG_SCAN_INCOMPLETE);
        }
        for (_, record) in scan.records() {
            // Python fails on a type that is a number or true.
            let kind = record.get("type");
            if truthy(kind) && kind.is_some_and(|t| t.is_number() || t.is_boolean()) {
                return refuse("a credential type must be a string or a list");
            }
            let Some(subject) = record.get("credentialSubject").and_then(Value::as_object) else {
                continue;
            };
            if subject.get("period").and_then(Value::as_str) != Some(self.period.as_str()) {
                continue;
            }
            let device = subject.get("id").and_then(Value::as_str);
            let Some(device) = device.filter(|did| self.census.contains(did)) else {
                continue;
            };
            let is =
                |name: &str| has_type(&record, name) || kind.and_then(|t| t.get(name)).is_some();
            if is(WORK_RECORD_TYPE) {
                let key = device_keys.get(device);
                // A record its device signed is never passed over: without its
                // second proof, the period is refused.
                if record.get("issuer").and_then(Value::as_str) == Some(device)
                    && ed25519_signed(&record, key, WORK_RECORD_TYPE)?
                {
                    self.add_record(&record, key)?;
                }
            } else if is(DECOMMISSION_TYPE)
                && ed25519_signed(&record, operator_key, DECOMMISSION_TYPE)?
            {
                self.add_absence(&record, operator_key)?;
            }
        }
        self.scan = Some(scan);
        Ok(())
    }

    /// Where each record and absence was first logged.
    fn indexes(&self) -> impl Iterator<Item = u64> + '_ {
        self.records
            .list
            .iter()
            .chain(&self.absences.list)
            .filter_map(|(_, record)| self.scan.as_ref()?.first_index(record))
    }

    fn completeness_reasons(&self) -> Vec<&'static str> {
        let mut found = Vec::new();
        for device in &self.census.device_dids {
            match (self.records.get(device), self.absences.get(device)) {
                (Some(_), Some(_)) => found.push(REASON_DUPLICATE_RECORD),
                (None, None) => found.push(REASON_UNEXPLAINED_ABSENCE),
                _ => {}
            }
        }
        let covered = self.records.list.len() + self.absences.list.len();
        if covered as u64 != self.census.cardinality {
            found.push(REASON_INCOMPLETE_CENSUS);
        }
        found
    }

    /// The tree hash over every record and absence, in device order.
    fn period_root(&self) -> Result<String> {
        let mut leaves: Vec<[u8; 32]> = Vec::new();
        for device in &self.census.device_dids {
            if let Some(entry) = self.records.get(device).or(self.absences.get(device)) {
                leaves.push(
                    content_digest(entry)
                        .ok_or_else(|| refused("the record has no canonical form"))?,
                );
            }
        }
        Ok(mb64(&crate::merkle::tree_hash(&leaves)))
    }

    fn buckets(&self) -> Result<Buckets> {
        let mut grouped: BTreeMap<String, Vec<Commitment>> = BTreeMap::new();
        for (_, record) in &self.records.list {
            let subject = subject_of(record)?;
            let handle = subject.get("workload").and_then(Value::as_str);
            let sealed = subject.get("magnitudeCommitment").and_then(Value::as_str);
            let (Some(handle), Some(sealed)) = (handle, sealed) else {
                continue;
            };
            grouped
                .entry(handle.to_string())
                .or_default()
                .push(Commitment::from_text(sealed)?);
        }
        Ok(Buckets {
            counts: grouped
                .iter()
                .map(|(handle, sealed)| (handle.clone(), sealed.len() as u64))
                .collect(),
            aggregates: grouped
                .iter()
                .map(|(handle, sealed)| (handle.clone(), group_commit::aggregate(sealed)))
                .collect(),
        })
    }
}

/// The census and period of an `accounting` object.
fn view_head(members: &Map<String, Value>) -> Result<(Census, &str)> {
    Ok((
        Census::from_json(required(members, "census")?)?,
        text_member(members, "period")?,
    ))
}

/// Admit the `records` and `absences` of a request, each `{"record",
/// "publicKey"}`, and say which were admitted.
fn admit_all(view: &mut View<'_>, members: &Map<String, Value>) -> Result<Vec<bool>> {
    let mut admitted = Vec::new();
    for (name, absence) in [("records", false), ("absences", true)] {
        for item in list_or_empty(members, name)? {
            let item = object(item, &["record", "publicKey"])?;
            let record = item.get("record").unwrap_or(&Value::Null);
            let key = item.get("publicKey");
            admitted.push(if absence {
                view.add_absence(record, key)?
            } else {
                view.add_record(record, key)?
            });
        }
    }
    Ok(admitted)
}

/// The view an `accounting` object stands for: `{"census", "period",
/// "records"?, "absences"?}`.
/// `request` holds the accounting, and how the proofs of its records are read.
fn given_view(request: &Map<String, Value>) -> Result<View<'_>> {
    let accounting = request.get("accounting");
    let members = object(
        accounting.ok_or_else(|| refused("accounting is required"))?,
        &["census", "period", "records", "absences"],
    )?;
    let (census, period) = view_head(members)?;
    let mut view = View::new(census, period, None, Proofs::of(request)?);
    admit_all(&mut view, members)?;
    Ok(view)
}

/// The verifier's read of its log, when the request brings `log` and
/// `logEntries`. The inner value is the refusal reason.
fn scan_of<'a>(
    members: &'a Map<String, Value>,
) -> Result<Option<core::result::Result<LogScan<'a>, &'static str>>> {
    let (Some(log), Some(entries)) = (present(members, "log"), present(members, "logEntries"))
    else {
        return Ok(None);
    };
    let log = TrustedLog::from_json(log)?;
    let digests = log_order::digest_entries(members.get("digestEntries").unwrap_or(&Value::Null))?;
    Ok(Some(
        log_order::read_log(&log, entries, &digests).map_err(|(reason, _)| reason),
    ))
}

/// The view built from the verifier's own read of the log.
fn scanned_view<'a>(
    census: Census,
    period: &str,
    scan: LogScan<'a>,
    members: &Map<String, Value>,
) -> Result<View<'a>> {
    let device_keys = members
        .get("devicePublicKeys")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("reading the period from the log needs device_public_keys"))?;
    let mut view = View::new(census, period, Some(scan), Proofs::of(members)?);
    view.read_scan(device_keys, members.get("operatorPublicKey"))?;
    Ok(view)
}

/// `{"census", "period", "records"?, "absences"?, "priorCommitments"?}`, or
/// with `"log", "logEntries", "digestEntries"?, "devicePublicKeys",
/// "operatorPublicKey"` in place of the records, to everything the view says.
fn period_accounting_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "census",
            "period",
            "records",
            "absences",
            "priorCommitments",
            "log",
            "logEntries",
            "digestEntries",
            "devicePublicKeys",
            "operatorPublicKey",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let (census, period) = view_head(members)?;
    let mut admitted = Vec::new();
    let view = match scan_of(members)? {
        Some(_) if members.contains_key("records") || members.contains_key("absences") => {
            return refuse("give the records or the log, not both");
        }
        Some(Err(reason)) => return refuse(reason),
        Some(Ok(scan)) => scanned_view(census, period, scan, members)?,
        None => {
            let mut view = View::new(census, period, None, Proofs::of(members)?);
            admitted = admit_all(&mut view, members)?;
            view
        }
    };

    let mut broken: Vec<&String> = Vec::new();
    if let Some(prior) = present(members, "priorCommitments") {
        let prior = prior
            .as_object()
            .ok_or_else(|| refused("priorCommitments must be an object"))?;
        for (device, commitment) in prior {
            let Some(record) = view.records.get(device) else {
                continue;
            };
            let opens = match subject_of(record)?
                .get("chainReveal")
                .and_then(Value::as_str)
            {
                None => false,
                Some(revealed) => {
                    let commitment = commitment
                        .as_str()
                        .ok_or_else(|| refused("a prior commitment must be text"))?;
                    crate::canary::verify_reveal(revealed, commitment)?
                }
            };
            if !opens {
                broken.push(device);
            }
        }
    }

    let buckets = view.buckets()?;
    Ok(json!({
        "admitted": admitted,
        "records": view.records.to_json(),
        "absences": view.absences.to_json(),
        "reasons": view.reasons,
        "completenessReasons": view.completeness_reasons(),
        "brokenContinuity": broken,
        "periodRoot": view.period_root()?,
        "workloadAggregates": buckets.aggregates_json(),
        "workloadRecordCounts": buckets.counts,
        "totalCommitment": buckets.total().to_text(),
        "totalRecordCount": buckets.count(),
        "firstRecordIndex": view.indexes().min(),
        "lastRecordIndex": view.indexes().max(),
    }))
}

// ---------------------------------------------------------------------------
// Work records
// ---------------------------------------------------------------------------

/// `{"workloadId", "salt"}` to `{"workload"}`: the blinded handle of a
/// workload. `salt` is multibase base64url of at least 16 bytes.
fn workload_commitment_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "workloadId", "salt"])?;
    let workload = full_text(members, "workloadId", "workload_id is required")?;
    let salt = text_member(members, "salt")?
        .strip_prefix('u')
        .and_then(|body| URL_SAFE_NO_PAD.decode(body).ok())
        .filter(|salt| salt.len() >= 16)
        .ok_or_else(|| refused("workload salt must be at least 16 bytes"))?;
    let mut hash = Sha256::new();
    hash.update(b"vouch-pacing-workload\x00");
    hash.update(&salt);
    hash.update(b"\x00");
    hash.update(workload.as_bytes());
    Ok(json!({ "workload": mb64(&hash.finalize()) }))
}

/// `{"device", "censusCommitment", "period", "workload", "magnitude",
/// "blinding"?, "chainCommitment"?, "chainReveal"?, "validFrom", "id"?}` to
/// `{"credential", "blinding"}`: a work record with no proof yet, and the
/// blinding the operator keeps. A fresh blinding is drawn when none is given.
fn work_record_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "device",
            "censusCommitment",
            "period",
            "workload",
            "magnitude",
            "blinding",
            "chainCommitment",
            "chainReveal",
            "validFrom",
            "id",
        ],
    )?;
    let device = text_member(members, "device")?;
    let census = full_text(members, "censusCommitment", "census_commitment is required")?;
    let period = full_text(members, "period", "period is required")?;
    let workload = full_text(members, "workload", "workload handle is required")?;
    let magnitude = whole(members.get("magnitude"), "magnitude")
        .map_err(|_| refused("magnitude must be an int"))?;
    let magnitude = u64::try_from(magnitude)
        .ok()
        .filter(|m| *m < MAX_MAGNITUDE)
        .ok_or_else(|| refused("magnitude must be non-negative and below the per-record cap"))?;
    let blinding = match optional_text(members, "blinding")? {
        None => group_commit::random_blinding()?,
        Some(text) => Blinding::from_text(text)?,
    };
    let sealed = group_commit::commit(magnitude, &blinding)?;
    let mut subject = Map::new();
    subject.insert("id".into(), device.into());
    subject.insert("censusCommitment".into(), census.into());
    subject.insert("period".into(), period.into());
    subject.insert("workload".into(), workload.into());
    subject.insert("magnitudeCommitment".into(), sealed.to_text().into());
    for name in ["chainCommitment", "chainReveal"] {
        if let Some(value) = members.get(name).filter(|v| truthy(Some(v))) {
            subject.insert(name.into(), value.clone());
        }
    }
    let credential = unsigned_credential(members, device, WORK_RECORD_TYPE, subject.into())?;
    Ok(json!({ "credential": credential, "blinding": blinding.to_text().as_str() }))
}

// ---------------------------------------------------------------------------
// The verifier's seed
// ---------------------------------------------------------------------------

/// A seed is unpadded base64url of at least 32 bytes, written one way.
fn check_seed(seed: Option<&Value>) -> Result<&str> {
    let good = seed.and_then(Value::as_str).filter(|seed| {
        seed.len() <= 1024
            && URL_SAFE_NO_PAD.decode(seed).is_ok_and(|raw| {
                raw.len() >= MIN_SEED_LENGTH && URL_SAFE_NO_PAD.encode(&raw) == *seed
            })
    });
    good.ok_or_else(|| {
        refused(
            "a verifier seed must be unpadded base64url of at least 32 random bytes; \
             use new_sample_seed()",
        )
    })
}

fn seed_digest(seed: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"vouch-pacing-restraint-seed\x00");
    hash.update(seed.as_bytes());
    mb64(&hash.finalize())
}

/// The seed a sample is drawn from: the verifier's seed, the period and the
/// period root, hashed.
fn sample_seed(seed: &str, period: &str, period_root: &str) -> Result<String> {
    if period.is_empty() {
        return refuse("period must be a non-empty string");
    }
    if period_root.is_empty() {
        return refuse("period_root must be a non-empty string");
    }
    let payload = json!({ "verifierSeed": seed, "period": period, "periodRoot": period_root });
    let mut hash = Sha256::new();
    hash.update(b"vouch-pacing-sample-seed\x00");
    hash.update(crate::jcs::canonicalize(&payload));
    Ok(mb64(&hash.finalize()))
}

/// The handles that must be opened, sorted.
fn sample_workloads(seed_root: &str, handles: &BTreeSet<&str>, size: i128) -> Vec<String> {
    let ordered = handles.iter().map(|h| h.to_string());
    if size <= 0 {
        return Vec::new();
    }
    if size >= handles.len() as i128 {
        return ordered.collect();
    }
    let mut scored: Vec<([u8; 32], String)> = ordered
        .map(|handle| {
            let mut hash = Sha256::new();
            hash.update(b"vouch-pacing-sample\x00");
            hash.update(seed_root.as_bytes());
            hash.update(b"\x00");
            hash.update(handle.as_bytes());
            (hash.finalize().into(), handle)
        })
        .collect();
    scored.sort();
    let mut chosen: Vec<String> = scored
        .into_iter()
        .take(size as usize)
        .map(|(_, handle)| handle)
        .collect();
    chosen.sort();
    chosen
}

/// `{}` to `{"seed"}`: 32 fresh random bytes.
fn new_sample_seed_json(request: &Value) -> Result<Value> {
    object(request, &["fn"])?;
    let mut raw = [0u8; MIN_SEED_LENGTH];
    crate::random::fill(&mut raw)
        .map_err(|e| CoreError::Crypto(format!("no random bytes for a seed: {e}")))?;
    Ok(json!({ "seed": URL_SAFE_NO_PAD.encode(raw) }))
}

/// `{"seed"}` to `{"seedDigest"}`.
fn seed_digest_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "seed"])?;
    Ok(json!({ "seedDigest": seed_digest(check_seed(members.get("seed"))?) }))
}

/// `{"seed", "period"}` to `{"entry"}`: the log entry that commits to a seed.
fn seed_commitment_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "seed", "period"])?;
    let period = full_text(members, "period", "period must be a non-empty string")?;
    let digest = seed_digest(check_seed(members.get("seed"))?);
    Ok(json!({ "entry": {
        "type": SEED_COMMITMENT_TYPE, "period": period, "seedDigest": digest,
    } }))
}

/// `{"seed", "period", "accounting"?}` to `{"entry"}`: the log entry that
/// reveals a seed. With `accounting`, the period must be complete.
fn seed_reveal_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "seed",
            "period",
            "accounting",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let seed = check_seed(members.get("seed"))?;
    let period = full_text(members, "period", "period must be a non-empty string")?;
    if present(members, "accounting").is_some() {
        let view = given_view(members)?;
        if view.period != period {
            return refuse("the view is for another period than the seed reveal");
        }
        let missing: BTreeSet<&str> = view.completeness_reasons().into_iter().collect();
        if !missing.is_empty() {
            return refuse(format!(
                "the period is not complete, so the seed stays secret: {}",
                missing.into_iter().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    Ok(json!({ "entry": { "type": SEED_REVEAL_TYPE, "period": period, "seed": seed } }))
}

/// `{"verifierSeed", "period", "periodRoot"}` to `{"seedRoot"}`.
fn sample_seed_for_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "verifierSeed", "period", "periodRoot"])?;
    let seed = check_seed(members.get("verifierSeed"))?;
    let period = full_text(members, "period", "period must be a non-empty string")?;
    let root = full_text(
        members,
        "periodRoot",
        "period_root must be a non-empty string",
    )?;
    Ok(json!({ "seedRoot": sample_seed(seed, period, root)? }))
}

/// `{"seedRoot", "handles", "sampleSize"}` to `{"selected"}`.
fn sample_workloads_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "seedRoot", "handles", "sampleSize"])?;
    let seed_root = full_text(members, "seedRoot", "seed_root is required")?;
    let handles = list(members, "handles")?
        .iter()
        .map(|h| {
            h.as_str()
                .ok_or_else(|| refused("handles must be a list of text"))
        })
        .collect::<Result<BTreeSet<_>>>()?;
    let size = whole(members.get("sampleSize"), "sampleSize")?;
    Ok(json!({ "selected": sample_workloads(seed_root, &handles, size) }))
}

// ---------------------------------------------------------------------------
// The verifier's policy
// ---------------------------------------------------------------------------

/// What a verifier is willing to accept from a restraint attestation.
struct Policy<'a> {
    allowed_modes: Vec<&'a str>,
    min_sample_size: u64,
    min_sample_fraction: f64,
    fixed_seed: bool,
    allow_operator_seed: bool,
    allowed_backends: Vec<&'a str>,
    max_ceiling: Option<u64>,
    max_quota: Option<u64>,
}

impl<'a> Policy<'a> {
    /// `{"allowedModes"?, "minSampleSize"?, "minSampleFraction"?,
    /// "sampleSeed"?, "allowOperatorSeed"?, "allowedBackends"?,
    /// "maxCeiling"?, "maxQuota"?}`, or nothing for the default.
    fn read(value: Option<&'a Value>) -> Result<Policy<'a>> {
        let mut policy = Policy {
            allowed_modes: KNOWN_MODES.to_vec(),
            min_sample_size: 1,
            min_sample_fraction: 1.0,
            fixed_seed: false,
            allow_operator_seed: false,
            allowed_backends: Vec::new(),
            max_ceiling: None,
            max_quota: None,
        };
        let Some(value) = value.filter(|v| !v.is_null()) else {
            return Ok(policy);
        };
        let members = object(
            value,
            &[
                "allowedModes",
                "minSampleSize",
                "minSampleFraction",
                "sampleSeed",
                "allowOperatorSeed",
                "allowedBackends",
                "maxCeiling",
                "maxQuota",
            ],
        )?;
        let texts = |name: &str, words: &str| -> Result<Vec<&'a str>> {
            members
                .get(name)
                .and_then(Value::as_array)
                .and_then(|items| {
                    items
                        .iter()
                        .map(|item| item.as_str().filter(|text| !text.is_empty()))
                        .collect()
                })
                .ok_or_else(|| refused(words))
        };
        if members.contains_key("minSampleSize") {
            policy.min_sample_size = count(members.get("minSampleSize"))
                .filter(|n| *n >= 1)
                .ok_or_else(|| refused("min_sample_size must be an int of at least 1"))?;
        }
        if let Some(fraction) = members.get("minSampleFraction") {
            policy.min_sample_fraction = fraction
                .as_f64()
                .filter(|f| *f > 0.0 && *f <= 1.0)
                .ok_or_else(|| {
                    refused("min_sample_fraction must be a number above 0 and at most 1")
                })?;
        }
        if members.contains_key("allowedModes") {
            policy.allowed_modes = texts("allowedModes", "allowedModes must be a list of modes")?;
            let unknown: BTreeSet<&str> = policy
                .allowed_modes
                .iter()
                .copied()
                .filter(|mode| !KNOWN_MODES.contains(mode))
                .collect();
            if !unknown.is_empty() {
                return refuse(format!(
                    "unknown disclosure modes in policy: {}",
                    crate::grant_chain::py_repr(Some(&json!(unknown)))
                ));
            }
        }
        policy.fixed_seed = match optional_text(members, "sampleSeed") {
            Ok(None) => false,
            Ok(Some(seed)) if !seed.is_empty() => true,
            _ => return refuse("sample_seed must be a non-empty string"),
        };
        if let Some(allow) = members.get("allowOperatorSeed") {
            policy.allow_operator_seed = allow
                .as_bool()
                .ok_or_else(|| refused("allowOperatorSeed must be true or false"))?;
        }
        if members.contains_key("allowedBackends") {
            policy.allowed_backends = texts(
                "allowedBackends",
                "allowed_backends must be a set of backend names",
            )?;
        }
        let limit = |name: &str, words: &str| match present(members, name) {
            None => Ok(None),
            value => count(value).map(Some).ok_or_else(|| refused(words)),
        };
        policy.max_ceiling = limit("maxCeiling", "max_ceiling must be a non-negative int")?;
        policy.max_quota = limit("maxQuota", "max_quota must be a non-negative int")?;
        Ok(policy)
    }

    /// The smallest sample accepted for `workloads` workloads: the larger of
    /// the smallest count and the smallest share (rounded up), and never more
    /// than there are.
    fn required_sample_size(&self, workloads: u64) -> u64 {
        if workloads == 0 {
            return 0;
        }
        workloads.min(
            self.min_sample_size
                .max(share_of(self.min_sample_fraction, workloads)),
        )
    }
}

/// `fraction * workloads` rounded up, worked out in decimal from the shortest
/// text of the fraction, so 0.1 of 30 is 3 and not 4. `fraction` is above 0
/// and at most 1.
fn share_of(fraction: f64, workloads: u64) -> u64 {
    let text = format!("{fraction:e}");
    let (mantissa, exponent) = text.split_once('e').unwrap_or((&text, "0"));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let after_point = digits.len().saturating_sub(1) as i64;
    let places = after_point - exponent.parse::<i64>().unwrap_or(0);
    // At most 17 digits times a u64 fits in a u128.
    let product = digits.parse::<u128>().unwrap_or(0) * u128::from(workloads);
    let share = match u32::try_from(places)
        .ok()
        .and_then(|p| 10u128.checked_pow(p))
    {
        Some(scale) => product.div_ceil(scale),
        // Far more places than digits: a part of one.
        None => 1,
    };
    u64::try_from(share).unwrap_or(u64::MAX)
}

/// `{"policy"?, "workloadCount"}` to `{"sampleSize"}`.
fn required_sample_size_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "policy", "workloadCount"])?;
    let policy = Policy::read(members.get("policy"))?;
    let workloads = whole(members.get("workloadCount"), "workloadCount")?;
    let workloads =
        u64::try_from(workloads.max(0)).map_err(|_| refused("workloadCount is too large"))?;
    Ok(json!({ "sampleSize": policy.required_sample_size(workloads) }))
}

// ---------------------------------------------------------------------------
// Attestation
// ---------------------------------------------------------------------------

/// A ceiling or quota: a number of zero or more, a float cut to a whole
/// number as Python's `int()` cuts it.
fn limit_of(members: &Map<String, Value>, name: &str) -> Result<i128> {
    let value = members.get(name);
    if value.and_then(Value::as_f64).is_some_and(|n| n < 0.0) {
        return refuse("ceiling and quota must be non-negative");
    }
    match value.and_then(Value::as_f64) {
        Some(n) if value.is_some_and(Value::is_f64) && n < 9_223_372_036_854_775_808.0 => {
            Ok(n as i128)
        }
        _ => whole(value, name),
    }
}

/// The opening of one amount: the number and the blinding that hid it.
struct Opening {
    magnitude: i128,
    blinding: Blinding,
}

impl Opening {
    fn read(members: &Map<String, Value>) -> Result<Opening> {
        Ok(Opening {
            magnitude: whole(members.get("magnitude"), "magnitude")?,
            blinding: Blinding::from_text(text_member(members, "blinding")?)?,
        })
    }

    fn to_json(&self, handle: Option<&str>) -> Result<Value> {
        let mut out = Map::new();
        if let Some(handle) = handle {
            out.insert("workload".into(), handle.into());
        }
        out.insert("magnitude".into(), whole_json(self.magnitude)?);
        out.insert("blinding".into(), self.blinding.to_text().as_str().into());
        Ok(out.into())
    }
}

/// `[{"workload", "magnitude", "blinding"}]`, one per workload.
fn read_openings(value: &[Value]) -> Result<BTreeMap<String, Opening>> {
    let mut openings = BTreeMap::new();
    for item in value {
        let item = object(item, &["workload", "magnitude", "blinding"])?;
        let handle = text_member(item, "workload")?;
        if openings
            .insert(handle.to_string(), Opening::read(item)?)
            .is_some()
        {
            return refuse("a workload is opened twice");
        }
    }
    Ok(openings)
}

fn openings_json(openings: &BTreeMap<String, Opening>) -> Result<Value> {
    openings
        .iter()
        .map(|(handle, opening)| opening.to_json(Some(handle)))
        .collect::<Result<Vec<_>>>()
        .map(Value::Array)
}

/// The sum of openings: their numbers and their blindings.
fn sum_openings<'a>(openings: impl Iterator<Item = &'a Opening> + Clone) -> Result<Opening> {
    let magnitude = openings
        .clone()
        .try_fold(0i128, |a, b| a.checked_add(b.magnitude))
        .ok_or_else(|| refused("a number is too large"))?;
    Ok(Opening {
        magnitude,
        blinding: group_commit::aggregate_blindings(openings.map(|o| &o.blinding)),
    })
}

/// `{"accounting", "perRecord": {device: {"magnitude", "blinding"}}}` to
/// `{"openings"}`: one opening per workload.
fn build_openings_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "accounting",
            "perRecord",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let view = given_view(members)?;
    let per_record = members
        .get("perRecord")
        .and_then(Value::as_object)
        .ok_or_else(|| refused("perRecord must be an object"))?;
    let mut by_handle: BTreeMap<String, Vec<Opening>> = BTreeMap::new();
    for (device, record) in &view.records.list {
        let Some(given) = per_record.get(device) else {
            return refuse(format!("missing magnitude and blinding for {device}"));
        };
        let handle = subject_of(record)?
            .get("workload")
            .and_then(Value::as_str)
            .ok_or_else(|| refused("record has no workload handle"))?;
        let opening = Opening::read(object(given, &["magnitude", "blinding"])?)?;
        by_handle
            .entry(handle.to_string())
            .or_default()
            .push(opening);
    }
    let openings = by_handle
        .into_iter()
        .map(|(handle, parts)| Ok((handle, sum_openings(parts.iter())?)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    Ok(json!({ "openings": openings_json(&openings)? }))
}

/// `{"operator", "accounting", "ceiling", "quota", "mode"?, "openings"?,
/// "seedRoot"?, "sampleSize"?, "externalProof"?, "totalOpening"?,
/// "validFrom", "id"?}` to `{"credential"}`: an attestation with no proof
/// yet.
fn attest_restraint_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "operator",
            "accounting",
            "ceiling",
            "quota",
            "mode",
            "openings",
            "seedRoot",
            "sampleSize",
            "externalProof",
            "totalOpening",
            "validFrom",
            "id",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let operator = text_member(members, "operator")?;
    let view = given_view(members)?;
    let mode = match members.get("mode") {
        None => MODE_AGGREGATE_TOTAL,
        Some(mode) => match mode.as_str().filter(|m| KNOWN_MODES.contains(m)) {
            Some(mode) => mode,
            None => {
                return refuse(format!(
                    "unknown disclosure mode: {}",
                    crate::grant_chain::py_repr(Some(mode))
                ))
            }
        },
    };
    let ceiling = limit_of(members, "ceiling")?;
    let quota = limit_of(members, "quota")?;
    let buckets = view.buckets()?;

    let mut subject = Map::new();
    subject.insert("id".into(), operator.into());
    subject.insert("period".into(), view.period.as_str().into());
    subject.insert("censusCommitment".into(), view.digest.as_str().into());
    subject.insert("censusCardinality".into(), view.census.cardinality.into());
    subject.insert("periodRoot".into(), view.period_root()?.into());
    subject.insert("recordCount".into(), view.records.list.len().into());
    subject.insert("absenceCount".into(), view.absences.list.len().into());
    subject.insert("ceiling".into(), whole_json(ceiling)?);
    subject.insert("quota".into(), whole_json(quota)?);
    subject.insert("disclosureMode".into(), mode.into());

    let openings = read_openings(list_or_empty(members, "openings")?)?;
    if mode == MODE_AGGREGATE_TOTAL {
        if openings.is_empty() {
            return refuse("aggregate-total mode requires openings for every workload");
        }
        subject.insert("openings".into(), openings_json(&openings)?);
    } else if mode == MODE_SAMPLED {
        let seed_root = full_text(members, "seedRoot", "sampled mode requires a seed_root")?;
        let size = count(members.get("sampleSize"))
            .filter(|n| *n >= 1)
            .ok_or_else(|| refused("sampled mode requires a sample_size of at least 1"))?;
        let handles = buckets.aggregates.keys().map(String::as_str).collect();
        let selected = sample_workloads(seed_root, &handles, i128::from(size));
        let missing: Vec<&String> = selected
            .iter()
            .filter(|h| !openings.contains_key(*h))
            .collect();
        if !missing.is_empty() {
            return refuse(format!(
                "sampled mode is missing openings for {}",
                crate::grant_chain::py_repr(Some(&json!(missing)))
            ));
        }
        subject.insert("seedRoot".into(), seed_root.into());
        subject.insert("sampleSize".into(), size.into());
        let chosen = selected
            .iter()
            .map(|h| openings[h].to_json(Some(h)))
            .collect::<Result<Vec<_>>>()?;
        subject.insert("openings".into(), chosen.into());
    } else {
        let proof = members
            .get("externalProof")
            .filter(|p| p.is_object() && truthy(p.get("backend")))
            .ok_or_else(|| {
                refused("external-proof mode requires a proof object naming a backend")
            })?;
        subject.insert("predicateProof".into(), proof.clone());
    }

    if !view.records.list.is_empty() {
        let total = match present(members, "totalOpening") {
            Some(given) => Opening::read(object(given, &["magnitude", "blinding"])?)?,
            None => {
                let covered: Option<Vec<&Opening>> =
                    buckets.aggregates.keys().map(|h| openings.get(h)).collect();
                let Some(covered) = covered.filter(|_| !openings.is_empty()) else {
                    return refuse(
                        "a total_opening is required when openings do not cover every workload",
                    );
                };
                sum_openings(covered.into_iter())?
            }
        };
        subject.insert("totalOpening".into(), total.to_json(None)?);
    }

    let credential = unsigned_credential(members, operator, RESTRAINT_TYPE, subject.into())?;
    Ok(json!({ "credential": credential }))
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// Whether the seed can be used: its commitment and its reveal sit in the
/// scanned log, around every record of the period. The seed to sample from,
/// or the reason.
fn committed_seed(
    seed: &str,
    view: &View<'_>,
) -> Result<core::result::Result<String, &'static str>> {
    let Some(scan) = view.scan.as_ref() else {
        return Ok(Err(REASON_SEED_NOT_BOUND));
    };
    if !scan.opaque.is_empty() {
        return Ok(Err(log_order::REASON_LOG_SCAN_INCOMPLETE));
    }
    let digest = seed_digest(seed);
    let mut mine: Option<u64> = None;
    let mut revealed: Option<u64> = None;
    let mut reused_at: Option<u64> = None;
    for (index, record) in scan.records() {
        let Some(entry) = record.as_object().filter(|e| e.len() == 3) else {
            continue;
        };
        let text = |name: &str| entry.get(name).and_then(Value::as_str);
        let (Some(kind), Some(period)) = (text("type"), text("period")) else {
            continue;
        };
        if kind == SEED_REVEAL_TYPE && text("seed").is_some() {
            if revealed.is_none() && period == view.period && text("seed") == Some(seed) {
                revealed = Some(index);
            }
        } else if kind == SEED_COMMITMENT_TYPE && text("seedDigest") == Some(digest.as_str()) {
            if period == view.period {
                mine.get_or_insert(index);
            } else {
                reused_at.get_or_insert(index);
            }
        }
    }
    let Some(mine) = mine else {
        return Ok(Err(REASON_SEED_NOT_COMMITTED));
    };
    if reused_at.is_some_and(|index| index < mine) {
        return Ok(Err(REASON_SEED_REUSED));
    }
    if view.indexes().min().is_some_and(|first| mine >= first) {
        return Ok(Err(REASON_SEED_COMMITTED_LATE));
    }
    let Some(revealed) = revealed else {
        return Ok(Err(REASON_SEED_REVEAL_MISSING));
    };
    if revealed <= mine {
        return Ok(Err(REASON_SEED_COMMITTED_LATE));
    }
    if view.indexes().max().is_some_and(|last| last >= revealed) {
        return Ok(Err(REASON_RECORD_AFTER_REVEAL));
    }
    Ok(Ok(sample_seed(seed, &view.period, &view.period_root()?)?))
}

/// True when the number and the text blinding open the commitment to
/// `records` records.
fn opens(sealed: &Commitment, magnitude: u64, blinding: Option<&Value>, records: u64) -> bool {
    blinding
        .and_then(Value::as_str)
        .and_then(|text| Blinding::from_text(text).ok())
        .is_some_and(|b| group_commit::verify_opening(sealed, magnitude.into(), &b, records))
}

/// The quota, checked by opening the total of every record.
fn verify_total(
    subject: &Map<String, Value>,
    buckets: &Buckets,
    quota: u64,
    reasons: &mut Vec<&'static str>,
) {
    let records = buckets.count();
    if records == 0 {
        return;
    }
    let entry = subject.get("totalOpening").and_then(Value::as_object);
    let magnitude = entry.and_then(|e| count(e.get("magnitude")));
    match (entry, magnitude) {
        (Some(entry), Some(magnitude))
            if opens(&buckets.total(), magnitude, entry.get("blinding"), records) =>
        {
            if magnitude > quota {
                reasons.push(REASON_QUOTA_EXCEEDED);
            }
        }
        _ => reasons.push(REASON_BAD_TOTAL_OPENING),
    }
}

/// Each opened workload against the ceiling.
fn verify_openings(
    subject: &Map<String, Value>,
    buckets: &Buckets,
    ceiling: u64,
    require_all: bool,
    reasons: &mut Vec<&'static str>,
) {
    let Some(entries) = subject.get("openings").and_then(Value::as_array) else {
        reasons.push(REASON_BAD_OPENING);
        return;
    };
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for entry in entries {
        let get = |name: &str| entry.as_object().and_then(|e| e.get(name));
        let handle = get("workload").and_then(Value::as_str);
        let sealed = handle
            .filter(|h| !seen.contains(h))
            .and_then(|h| Some((h, buckets.aggregates.get(h)?)));
        match (sealed, count(get("magnitude"))) {
            (Some((handle, sealed)), Some(magnitude))
                if opens(sealed, magnitude, get("blinding"), buckets.counts[handle]) =>
            {
                if magnitude > ceiling {
                    reasons.push(REASON_CEILING_EXCEEDED);
                }
                seen.insert(handle);
            }
            _ => reasons.push(REASON_BAD_OPENING),
        }
    }
    if require_all && seen.len() != buckets.aggregates.len() {
        reasons.push(REASON_BAD_OPENING);
    }
}

fn verdict(reasons: Vec<&'static str>, seed_basis: Option<&str>) -> Value {
    json!({ "reasons": reasons, "seedBasis": seed_basis, "proofCheck": null })
}

/// What an external-proof backend is asked to check: the attestation's proof
/// and the verifier's own aggregates, ceiling and quota, as Python's
/// `verify_restraint` hands them to the backend, with the `key` its answer is
/// given under. The key is the digest of the rest, so an answer counts only
/// for this proof over these numbers.
fn proof_check(name: &str, proof: &Value, buckets: &Buckets, ceiling: u64, quota: u64) -> Value {
    let mut check = json!({
        "backend": name,
        "proof": proof,
        "params": {
            "aggregates": buckets.aggregates_json(),
            "ceiling": ceiling,
            "quota": quota,
        },
    });
    // An object always has a leaf.
    let key = log_order::leaf(&check).map(|digest| mb64(&digest));
    check["key"] = key.into();
    check
}

/// `{"attestation", "operatorPublicKey", "accounting", "policy"?,
/// "sampleSeed"?, "log"?, "logEntries"?, "digestEntries"?,
/// "devicePublicKeys"?, "proofResults"?}` to `{"reasons", "seedBasis",
/// "proofCheck"}`. With `log` and `logEntries` the period is read from the
/// log, and `accounting` gives only the census and the period.
///
/// In external-proof mode with an allowed backend, `proofCheck` is
/// `{"key", "backend", "proof", "params"}`: the host runs that backend on
/// `proof` and `params`, then asks again with `proofResults` mapping `key` to
/// what it answered. An answer under any other key is not counted, so an
/// answer for one proof, or for other numbers, never accepts another.
fn verify_restraint_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "attestation",
            "operatorPublicKey",
            "accounting",
            "policy",
            "sampleSeed",
            "log",
            "logEntries",
            "digestEntries",
            "devicePublicKeys",
            "proofResults",
            "mldsaKeys",
            "requirePostQuantum",
        ],
    )?;
    let terms = Policy::read(members.get("policy"))?;
    let seed = match present(members, "sampleSeed") {
        None => None,
        given => Some(check_seed(given)?),
    };
    let mut results: BTreeMap<&str, bool> = BTreeMap::new();
    if let Some(given) = present(members, "proofResults") {
        let words = "proofResults must map a proof check key to true or false";
        for (name, accepted) in given.as_object().ok_or_else(|| refused(words))? {
            results.insert(name, accepted.as_bool().ok_or_else(|| refused(words))?);
        }
    }
    let attestation = members.get("attestation").unwrap_or(&Value::Null);
    if let Some(why) = Proofs::of(members)?.refusal(
        attestation,
        By::Issuer,
        members.get("operatorPublicKey"),
        RESTRAINT_TYPE,
    )? {
        return Ok(verdict(vec![why], None));
    }
    let subject = subject_of(attestation)?;

    let view = match scan_of(members)? {
        None => given_view(members)?,
        Some(scan) => {
            let accounting = object(
                required(members, "accounting")?,
                &["census", "period", "records", "absences"],
            )?;
            let (census, period) = view_head(accounting)?;
            if !members
                .get("devicePublicKeys")
                .is_some_and(Value::is_object)
            {
                return refuse("reading the period from the log needs device_public_keys");
            }
            match scan {
                Err(reason) => return Ok(verdict(vec![reason], None)),
                Ok(scan) => scanned_view(census, period, scan, members)?,
            }
        }
    };

    let mut reasons: Vec<&'static str> = Vec::new();
    let mut seed_basis = None;
    if subject.get("censusCommitment").and_then(Value::as_str) != Some(view.digest.as_str()) {
        reasons.push(REASON_WRONG_CENSUS);
    }
    if subject.get("period").and_then(Value::as_str) != Some(view.period.as_str()) {
        reasons.push(REASON_WRONG_PERIOD);
    }
    if subject.get("periodRoot").and_then(Value::as_str) != Some(view.period_root()?.as_str()) {
        reasons.push(REASON_PERIOD_ROOT_MISMATCH);
    }
    reasons.extend(view.completeness_reasons());
    reasons.extend(&view.reasons);

    let (Some(ceiling), Some(quota)) = (count(subject.get("ceiling")), count(subject.get("quota")))
    else {
        reasons.push(REASON_UNKNOWN_MODE);
        return Ok(verdict(reasons, seed_basis));
    };
    if terms.max_ceiling.is_some_and(|most| ceiling > most) {
        reasons.push(REASON_CEILING_ABOVE_POLICY);
    }
    if terms.max_quota.is_some_and(|most| quota > most) {
        reasons.push(REASON_QUOTA_ABOVE_POLICY);
    }

    let mode = subject.get("disclosureMode");
    if mode.is_some_and(|m| m.is_array() || m.is_object()) {
        return refuse("the disclosure mode must be text");
    }
    let Some(mode) = mode
        .and_then(Value::as_str)
        .filter(|m| KNOWN_MODES.contains(m))
    else {
        reasons.push(REASON_UNKNOWN_MODE);
        return Ok(verdict(reasons, seed_basis));
    };
    if !terms.allowed_modes.contains(&mode) {
        reasons.push(REASON_MODE_NOT_ALLOWED);
        return Ok(verdict(reasons, seed_basis));
    }

    let buckets = view.buckets()?;
    verify_total(subject, &buckets, quota, &mut reasons);

    if mode == MODE_AGGREGATE_TOTAL {
        verify_openings(subject, &buckets, ceiling, true, &mut reasons);
    } else if mode == MODE_SAMPLED {
        let seed_root = subject.get("seedRoot").and_then(Value::as_str);
        let mut drawn_from: Option<String> = None;
        if let Some(seed) = seed {
            seed_basis = Some(SEED_VERIFIER);
            match committed_seed(seed, &view)? {
                Err(failure) => {
                    if !reasons.contains(&failure) {
                        reasons.push(failure);
                    }
                }
                Ok(derived) => {
                    if seed_root != Some(derived.as_str()) {
                        reasons.push(REASON_SEED_MISMATCH);
                    }
                    drawn_from = Some(derived);
                }
            }
        } else if terms.fixed_seed {
            reasons.push(REASON_SEED_STATIC);
        } else if terms.allow_operator_seed {
            seed_basis = Some(SEED_OPERATOR);
            drawn_from = seed_root.filter(|r| !r.is_empty()).map(str::to_string);
        } else {
            reasons.push(REASON_SEED_NOT_SUPPLIED);
        }
        match (drawn_from, count(subject.get("sampleSize"))) {
            (Some(drawn_from), Some(size)) => {
                if size < terms.required_sample_size(buckets.aggregates.len() as u64) {
                    reasons.push(REASON_SAMPLE_TOO_SMALL);
                }
                let handles = buckets.aggregates.keys().map(String::as_str).collect();
                let expected = sample_workloads(&drawn_from, &handles, i128::from(size));
                let entries = match subject.get("openings").and_then(Value::as_array) {
                    Some(entries) => entries.as_slice(),
                    None => {
                        reasons.push(REASON_BAD_OPENING);
                        &[]
                    }
                };
                let mut opened = entries
                    .iter()
                    .filter_map(Value::as_object)
                    .map(|entry| py_str(entry.get("workload")))
                    .collect::<Result<Vec<_>>>()?;
                opened.sort();
                if opened != expected {
                    reasons.push(REASON_SAMPLE_MISMATCH);
                }
                verify_openings(subject, &buckets, ceiling, false, &mut reasons);
            }
            _ => reasons.push(REASON_SAMPLE_MISMATCH),
        }
    } else {
        let proof = subject.get("predicateProof").and_then(Value::as_object);
        let name = match proof {
            Some(proof) => match proof.get("backend") {
                None => Some(""),
                Some(name) => name.as_str(),
            },
            None => Some(""),
        };
        match name.filter(|n| terms.allowed_backends.contains(n)) {
            None => reasons.push(REASON_BACKEND_NOT_ALLOWED),
            Some(name) => {
                // Python hands the backend `dict(proof or {})`. Text or a list
                // there has no `dict` form, so Python counts it as rejected.
                let given = subject.get("predicateProof");
                if proof.is_none() && truthy(given) {
                    reasons.push(REASON_PROOF_REJECTED);
                    return Ok(verdict(reasons, seed_basis));
                }
                let proof = Value::Object(proof.cloned().unwrap_or_default());
                let check = proof_check(name, &proof, &buckets, ceiling, quota);
                match check["key"].as_str().and_then(|key| results.get(key)) {
                    None => reasons.push(REASON_NO_PROOF_BACKEND),
                    Some(false) => reasons.push(REASON_PROOF_REJECTED),
                    Some(true) => {}
                }
                let mut answer = verdict(reasons, seed_basis);
                answer["proofCheck"] = check;
                return Ok(answer);
            }
        }
    }
    Ok(verdict(reasons, seed_basis))
}
