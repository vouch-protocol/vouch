//! The list of devices, and who joined or left it.
//!
//! An operator enrolls each device with a credential it signs. The census
//! for a period is a tree of hashes over those credentials, sorted by device
//! DID. Its root and its size, with the operator, are the census commitment.
//!
//! The next period's census comes from the last one, plus signed
//! enrollments and signed decommissions. So a device cannot appear or vanish
//! without a dated record the operator signed. A decommission counts only for
//! the period it names, and the last census is worked out again from its own
//! enrollments, so an old record cannot change the count.
//!
//! This shows that a census agrees with the operator's own signed records. It
//! does not check a device's key or its hardware attestation, which is
//! carried as it is.
//!
//! This is the same as `vouch/profiles/pacing/census.py`. The core makes the
//! credentials without a proof; the host signs them with the proof rules, so
//! the private key never comes here.

use std::collections::{BTreeMap, BTreeSet};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{CoreError, Result};
use crate::rule_request::{object, unknown_rule};

/// An enrollment that is not signed by the operator's key, or not an
/// enrollment at all.
pub(crate) const REASON_INVALID_PROOF: &str = "invalid_proof";
/// A device enrolled twice.
pub(crate) const REASON_DUPLICATE_DEVICE: &str = "duplicate_device";
/// A record with no device, or about a device that is not in the census.
pub(crate) const REASON_UNKNOWN_DEVICE: &str = "unknown_device";
/// A record issued by, or naming, another operator.
pub(crate) const REASON_OPERATOR_MISMATCH: &str = "operator_mismatch";
/// The last census does not match its enrollments, or a decommission names
/// another census.
pub(crate) const REASON_CENSUS_MISMATCH: &str = "census_mismatch";
/// A decommission for another period.
pub(crate) const REASON_WRONG_PERIOD: &str = "wrong_period";

/// Every fixed reason this file gives. `limits.reasons` lists them.
pub(crate) const REASONS: &[&str] = &[
    REASON_CENSUS_MISMATCH,
    REASON_DUPLICATE_DEVICE,
    REASON_INVALID_PROOF,
    REASON_OPERATOR_MISMATCH,
    REASON_UNKNOWN_DEVICE,
    REASON_WRONG_PERIOD,
];

/// The rules of `pacing.census`.
const RULES: &[&str] = &[
    "pacing.census.enrollDevice",
    "pacing.census.decommissionDevice",
    "pacing.census.buildCensus",
    "pacing.census.chainCensus",
    "pacing.census.censusDeviceDids",
];

/// The type of an enrollment credential.
pub(crate) const ENROLLMENT_TYPE: &str = "VouchDeviceEnrollmentCredential";
/// The type of a decommission credential.
pub(crate) const DECOMMISSION_TYPE: &str = "VouchDeviceDecommissionCredential";

const VC_CONTEXT_V2: &str = "https://www.w3.org/ns/credentials/v2";
const VOUCH_CONTEXT_V1: &str = "https://vouch-protocol.com/contexts/v1";
const PACING_CONTEXT_V1: &str = "https://vouch-protocol.com/pacing/v1";

/// A credential nested deeper than this is refused before it is read, as in
/// Python (`vouch._limits.MAX_NESTING`).
const MAX_NESTING: usize = 128;

/// The reasons a census was refused. Empty when it was made.
type Reasons = Vec<&'static str>;

/// An operator's enrolled devices for one period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Census {
    pub(crate) operator: String,
    /// Multibase text of the root of the tree of hashes.
    pub(crate) root: String,
    pub(crate) cardinality: u64,
    pub(crate) device_dids: Vec<String>,
}

impl Census {
    /// The published census commitment: operator, root and size.
    pub(crate) fn commitment(&self) -> Value {
        json!({
            "operator": self.operator,
            "root": self.root,
            "cardinality": self.cardinality,
        })
    }

    /// One text that names this census, so records can be bound to it: the
    /// multibase SHA-256 of the commitment's canonical JSON.
    pub(crate) fn commitment_digest(&self) -> String {
        mb64(&Sha256::digest(crate::jcs::canonicalize(
            &self.commitment(),
        )))
    }

    /// True when the device is in this census.
    pub(crate) fn contains(&self, device_did: &str) -> bool {
        self.device_dids.iter().any(|did| did == device_did)
    }

    /// The census as JSON, with its commitment and digest.
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "operator": self.operator,
            "root": self.root,
            "cardinality": self.cardinality,
            "deviceDids": self.device_dids,
            "commitment": self.commitment(),
            "commitmentDigest": self.commitment_digest(),
        })
    }

    /// A census from the JSON [`Census::to_json`] writes. `deviceDids` may be
    /// left out (none). `commitment` and `commitmentDigest` may be left out;
    /// when they are there they must be the ones this census gives.
    pub(crate) fn from_json(value: &Value) -> Result<Census> {
        let members = object(
            value,
            &[
                "operator",
                "root",
                "cardinality",
                "deviceDids",
                "commitment",
                "commitmentDigest",
            ],
        )?;
        let text = |name: &str| {
            members
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| CoreError::Json(format!("the census's \"{name}\" must be a string")))
        };
        let census = Census {
            operator: text("operator")?,
            root: text("root")?,
            cardinality: members
                .get("cardinality")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    CoreError::Json("the census's \"cardinality\" must be a whole number".into())
                })?,
            device_dids: match members.get("deviceDids") {
                None => Vec::new(),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|item| item.as_str().map(str::to_string))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| {
                        CoreError::Json(
                            "the census's \"deviceDids\" must be a list of strings".into(),
                        )
                    })?,
                Some(_) => {
                    return Err(CoreError::Json(
                        "the census's \"deviceDids\" must be a list of strings".into(),
                    ))
                }
            },
        };
        if members
            .get("commitment")
            .is_some_and(|given| *given != census.commitment())
        {
            return Err(CoreError::Json(
                "the census's \"commitment\" is not its operator, root and cardinality".into(),
            ));
        }
        if members
            .get("commitmentDigest")
            .is_some_and(|given| given.as_str() != Some(census.commitment_digest().as_str()))
        {
            return Err(CoreError::Json(
                "the census's \"commitmentDigest\" is not the digest of its commitment".into(),
            ));
        }
        Ok(census)
    }
}

/// Build a census from enrollment credentials.
///
/// Each enrollment must carry a good proof from the operator's key, be
/// issued by the operator, name the operator, and name a device that no
/// other enrollment names. With any reason there is no census.
pub(crate) fn build_census(
    operator: &str,
    enrollments: &[Value],
    public_keys: &Map<String, Value>,
) -> Result<(Option<Census>, Reasons)> {
    let mut reasons = Reasons::new();
    let mut seen: BTreeMap<String, &Value> = BTreeMap::new();
    let key = public_keys.get(operator);
    for credential in enrollments {
        if !verify_credential(credential, key, ENROLLMENT_TYPE)? {
            reasons.push(REASON_INVALID_PROOF);
            continue;
        }
        let subject = subject_of(credential)?;
        if !is_text(subject.get("operator"), operator)
            || !is_text(credential.get("issuer"), operator)
        {
            reasons.push(REASON_OPERATOR_MISMATCH);
            continue;
        }
        let device = match subject.get("id") {
            Some(Value::String(did)) if !did.is_empty() => did,
            _ => {
                reasons.push(REASON_UNKNOWN_DEVICE);
                continue;
            }
        };
        if seen.contains_key(device) {
            reasons.push(REASON_DUPLICATE_DEVICE);
            continue;
        }
        seen.insert(device.clone(), credential);
    }
    if !reasons.is_empty() {
        return Ok((None, reasons));
    }
    Ok((Some(census_of(operator, &seen)?), reasons))
}

/// The next period's census, from the last one and signed changes.
///
/// `prior_enrollments` are the enrollments behind `prior`: its root and size
/// are worked out again from them and must match. Every decommission must
/// name `period`, so an old record cannot remove a device later. An
/// enrollment for a device already there, or a decommission for one that is
/// not, is a reason, never ignored.
pub(crate) fn chain_census(
    prior: &Census,
    period: &str,
    enrollments: &[Value],
    decommissions: &[Value],
    prior_enrollments: &[Value],
    public_keys: &Map<String, Value>,
) -> Result<(Option<Census>, Reasons)> {
    if period.is_empty() {
        return Err(CoreError::Json("period is required".into()));
    }
    let operator = prior.operator.as_str();
    let key = public_keys.get(operator);
    let mut reasons = Reasons::new();
    let mut surviving: BTreeMap<String, &Value> = BTreeMap::new();

    for credential in prior_enrollments {
        if !verify_credential(credential, key, ENROLLMENT_TYPE)? {
            reasons.push(REASON_INVALID_PROOF);
            continue;
        }
        if !from_operator(credential, operator)? {
            reasons.push(REASON_OPERATOR_MISMATCH);
            continue;
        }
        let device = match subject_of(credential)?.get("id") {
            Some(Value::String(did)) if prior.contains(did) => did,
            _ => continue,
        };
        if surviving.contains_key(device) {
            reasons.push(REASON_DUPLICATE_DEVICE);
            continue;
        }
        surviving.insert(device.clone(), credential);
    }
    let (prior_root, prior_devices) = root_of(&surviving)?;
    let mut listed = prior.device_dids.clone();
    listed.sort();
    let listed_set: BTreeSet<&String> = prior.device_dids.iter().collect();
    let surviving_set: BTreeSet<&String> = surviving.keys().collect();
    if surviving_set != listed_set
        || prior_root != prior.root
        || surviving.len() as u64 != prior.cardinality
        || prior_devices != listed
    {
        reasons.push(REASON_CENSUS_MISMATCH);
    }

    let prior_digest = prior.commitment_digest();
    for credential in decommissions {
        if !verify_credential(credential, key, DECOMMISSION_TYPE)? {
            reasons.push(REASON_INVALID_PROOF);
            continue;
        }
        if !from_operator(credential, operator)? {
            reasons.push(REASON_OPERATOR_MISMATCH);
            continue;
        }
        let subject = subject_of(credential)?;
        if !is_text(subject.get("period"), period) {
            reasons.push(REASON_WRONG_PERIOD);
            continue;
        }
        match subject.get("censusCommitment") {
            None | Some(Value::Null) => {}
            Some(bound) if is_text(Some(bound), &prior_digest) => {}
            Some(_) => {
                reasons.push(REASON_CENSUS_MISMATCH);
                continue;
            }
        }
        match subject.get("id") {
            Some(Value::String(did)) if surviving.contains_key(did) => {
                surviving.remove(did);
            }
            _ => reasons.push(REASON_UNKNOWN_DEVICE),
        }
    }

    for credential in enrollments {
        if !verify_credential(credential, key, ENROLLMENT_TYPE)? {
            reasons.push(REASON_INVALID_PROOF);
            continue;
        }
        if !from_operator(credential, operator)? {
            reasons.push(REASON_OPERATOR_MISMATCH);
            continue;
        }
        let device = match subject_of(credential)?.get("id") {
            Some(Value::String(did)) if !did.is_empty() => did,
            _ => {
                reasons.push(REASON_UNKNOWN_DEVICE);
                continue;
            }
        };
        if surviving.contains_key(device) {
            reasons.push(REASON_DUPLICATE_DEVICE);
            continue;
        }
        surviving.insert(device.clone(), credential);
    }

    if !reasons.is_empty() {
        return Ok((None, reasons));
    }
    Ok((Some(census_of(operator, &surviving)?), reasons))
}

/// The device DIDs named by enrollment credentials, in order. A record
/// with no device is passed over. Anything that is not a credential is an
/// error, as in Python.
pub(crate) fn census_device_dids(enrollments: &[Value]) -> Result<Vec<String>> {
    let mut dids = Vec::new();
    for credential in enrollments {
        let members = credential
            .as_object()
            .ok_or_else(|| CoreError::Json("each enrollment must be an object".into()))?;
        let subject = match members.get("credentialSubject") {
            Some(Value::Object(subject)) => Some(subject),
            Some(other) if truthy(other) => {
                return Err(CoreError::Json(
                    "an enrollment's credentialSubject must be an object".into(),
                ))
            }
            _ => None,
        };
        if let Some(Value::String(did)) = subject.and_then(|s| s.get("id")) {
            if !did.is_empty() {
                dids.push(did.clone());
            }
        }
    }
    Ok(dids)
}

/// The rules of `pacing.census`, by the name after it.
pub(crate) fn census_rule(name: &str, request: &Value) -> Result<Value> {
    match name {
        "enrollDevice" => enroll_device_json(request),
        "decommissionDevice" => decommission_device_json(request),
        "buildCensus" => build_census_json(request),
        "chainCensus" => chain_census_json(request),
        "censusDeviceDids" => census_device_dids_json(request),
        _ => unknown_rule(RULES),
    }
}

/// `{"operator", "deviceDid", "deviceId", "hardwareAttestation",
/// "deviceClass"?, "validFrom", "id"?}` to `{"credential"}`: an enrollment
/// with no proof yet. `deviceClass` is "accelerator" when left out. With no
/// `id`, a fresh `urn:uuid:` is made.
fn enroll_device_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "operator",
            "deviceDid",
            "deviceId",
            "hardwareAttestation",
            "deviceClass",
            "validFrom",
            "id",
        ],
    )?;
    let operator = required_text(members, "operator")?;
    let device_did = required_text(members, "deviceDid")?;
    let device_id = required_text(members, "deviceId")?;
    let attestation = match members.get("hardwareAttestation") {
        Some(Value::Object(attestation)) => attestation,
        _ => {
            return Err(CoreError::Json(
                "\"hardwareAttestation\" must be a JSON object".into(),
            ))
        }
    };
    let device_class = match members.get("deviceClass") {
        None | Some(Value::Null) => "accelerator",
        Some(Value::String(class)) => class.as_str(),
        Some(_) => return Err(CoreError::Json("\"deviceClass\" must be a string".into())),
    };
    let subject = json!({
        "id": device_did,
        "deviceId": device_id,
        "deviceClass": device_class,
        "operator": operator,
        "hardwareAttestation": attestation,
    });
    let credential = unsigned_credential(members, operator, ENROLLMENT_TYPE, subject)?;
    Ok(json!({ "credential": credential }))
}

/// `{"operator", "deviceDid", "period", "reason", "censusCommitment"?,
/// "validFrom", "id"?}` to `{"credential"}`: a decommission with no proof
/// yet, which says why a device does no work in a period.
fn decommission_device_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "operator",
            "deviceDid",
            "period",
            "reason",
            "censusCommitment",
            "validFrom",
            "id",
        ],
    )?;
    let operator = required_text(members, "operator")?;
    let mut subject = Map::new();
    subject.insert("id".into(), required_text(members, "deviceDid")?.into());
    subject.insert("operator".into(), operator.into());
    subject.insert("period".into(), required_text(members, "period")?.into());
    subject.insert("reason".into(), required_text(members, "reason")?.into());
    match members.get("censusCommitment") {
        None | Some(Value::Null) => {}
        Some(Value::String(bound)) if bound.is_empty() => {}
        Some(Value::String(bound)) => {
            subject.insert("censusCommitment".into(), bound.as_str().into());
        }
        Some(_) => {
            return Err(CoreError::Json(
                "\"censusCommitment\" must be a string".into(),
            ))
        }
    }
    let credential = unsigned_credential(members, operator, DECOMMISSION_TYPE, subject.into())?;
    Ok(json!({ "credential": credential }))
}

/// `{"operator", "enrollments", "publicKeys"}` to `{"census": C | null,
/// "reasons": [...]}`. `publicKeys` maps a DID to its key.
fn build_census_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "operator", "enrollments", "publicKeys"])?;
    let operator = members
        .get("operator")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("\"operator\" must be a string".into()))?;
    let (census, reasons) = build_census(operator, list(members, "enrollments")?, keys(members)?)?;
    Ok(answer(census, reasons))
}

/// `{"prior": C, "period", "enrollments", "decommissions",
/// "priorEnrollments", "publicKeys"}` to `{"census": C | null, "reasons":
/// [...]}`.
fn chain_census_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn",
            "prior",
            "period",
            "enrollments",
            "decommissions",
            "priorEnrollments",
            "publicKeys",
        ],
    )?;
    let prior = Census::from_json(
        members
            .get("prior")
            .ok_or_else(|| CoreError::Json("\"prior\" is required".into()))?,
    )?;
    let period = members
        .get("period")
        .and_then(Value::as_str)
        .filter(|period| !period.is_empty())
        .ok_or_else(|| CoreError::Json("period is required".into()))?;
    let (census, reasons) = chain_census(
        &prior,
        period,
        list(members, "enrollments")?,
        list(members, "decommissions")?,
        list(members, "priorEnrollments")?,
        keys(members)?,
    )?;
    Ok(answer(census, reasons))
}

/// `{"enrollments"}` to `{"deviceDids": [...]}`.
fn census_device_dids_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "enrollments"])?;
    Ok(json!({ "deviceDids": census_device_dids(list(members, "enrollments")?)? }))
}

/// The answer of `buildCensus` and `chainCensus`.
fn answer(census: Option<Census>, reasons: Reasons) -> Value {
    json!({
        "census": census.as_ref().map(Census::to_json),
        "reasons": reasons,
    })
}

/// A member that must be a list.
fn list<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a [Value]> {
    members
        .get(name)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| CoreError::Json(format!("\"{name}\" must be a list")))
}

/// `publicKeys`: an object from DID to key.
fn keys(members: &Map<String, Value>) -> Result<&Map<String, Value>> {
    members
        .get("publicKeys")
        .and_then(Value::as_object)
        .ok_or_else(|| CoreError::Json("\"publicKeys\" must be an object from DID to key".into()))
}

/// A member that must be a string that is not empty.
fn required_text<'a>(members: &'a Map<String, Value>, name: &str) -> Result<&'a str> {
    members
        .get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| CoreError::Json(format!("\"{name}\" is required and must be a string")))
}

/// A pacing credential with no proof, as Python's `base_credential` makes
/// it before signing: issued by the operator at `validFrom` (whole seconds).
fn unsigned_credential(
    members: &Map<String, Value>,
    operator: &str,
    kind: &str,
    subject: Value,
) -> Result<Value> {
    let valid_from = members
        .get("validFrom")
        .and_then(Value::as_str)
        .and_then(|text| crate::time::parse_protocol_time_ns(text).ok())
        .ok_or_else(|| CoreError::Json("\"validFrom\" must be a protocol time".into()))?;
    let seconds = i64::try_from(valid_from.div_euclid(1_000_000_000))
        .map_err(|_| CoreError::Json("\"validFrom\" must be a protocol time".into()))?;
    let id = match members.get("id") {
        None | Some(Value::Null) => uuid_urn()?,
        Some(Value::String(id)) if id.is_empty() => uuid_urn()?,
        Some(Value::String(id)) => id.clone(),
        Some(_) => return Err(CoreError::Json("\"id\" must be a string".into())),
    };
    Ok(json!({
        "@context": [VC_CONTEXT_V2, VOUCH_CONTEXT_V1, PACING_CONTEXT_V1],
        "type": ["VerifiableCredential", kind],
        "id": id,
        "issuer": operator,
        "validFrom": crate::time::epoch_seconds_to_iso(seconds),
        "credentialSubject": subject,
    }))
}

/// A fresh `urn:uuid:` (version 4) from the system's random source.
fn uuid_urn() -> Result<String> {
    let mut b = [0u8; 16];
    crate::random::fill(&mut b)
        .map_err(|e| CoreError::Crypto(format!("no random bytes for an id: {e}")))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// The census of an operator over devices and their enrollments.
fn census_of(operator: &str, devices: &BTreeMap<String, &Value>) -> Result<Census> {
    let (root, device_dids) = root_of(devices)?;
    Ok(Census {
        operator: operator.to_string(),
        root,
        cardinality: device_dids.len() as u64,
        device_dids,
    })
}

/// The root over devices and their enrollments, and the devices in order
/// (by DID, as Python sorts text). Each leaf is the SHA-256 of the
/// enrollment's canonical JSON without its proof, so the same signed
/// enrollment in any form gives the same root.
fn root_of(devices: &BTreeMap<String, &Value>) -> Result<(String, Vec<String>)> {
    let leaves = devices
        .values()
        .map(|credential| {
            let content = crate::proof_json::unsecured_document(credential)
                .map_err(|_| CoreError::Json("the record has no canonical form".into()))?;
            Ok(Sha256::digest(crate::jcs::canonicalize(&content)).to_vec())
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((
        mb64(&crate::merkle::tree_hash(&leaves)),
        devices.keys().cloned().collect(),
    ))
}

/// Python's `verify_credential`: the proof and the declared type of one
/// pacing credential. False on anything malformed, and an error only where
/// Python raises (a type that is a number or `true`).
fn verify_credential(credential: &Value, key: Option<&Value>, kind: &str) -> Result<bool> {
    let Some(members) = credential.as_object() else {
        return Ok(false);
    };
    if crate::attenuation::json_nesting_exceeds(credential, MAX_NESTING) {
        return Ok(false);
    }
    let declared = match members.get("type") {
        None => false,
        Some(value) if !truthy(value) => false,
        Some(Value::String(declared)) => declared == kind,
        Some(Value::Array(items)) => items.iter().any(|t| t.as_str() == Some(kind)),
        Some(Value::Object(names)) => names.contains_key(kind),
        Some(_) => {
            return Err(CoreError::Json(
                "a credential type must be a string or a list".into(),
            ))
        }
    };
    if !declared || proof_carries_context(members) {
        return Ok(false);
    }
    let Some(key) = key.filter(|key| !key.is_null()) else {
        return Ok(false);
    };
    let crate::decision::KeyEntry::Ed25519(raw) = crate::decision::key_entry_from_json(key) else {
        return Ok(false);
    };
    Ok(crate::proof_json::verify_eddsa(credential, &raw).unwrap_or(false))
}

/// True when a proof, or any proof in a set, carries an `@context` other
/// than an exact copy of the credential's own.
fn proof_carries_context(credential: &Map<String, Value>) -> bool {
    let context = credential.get("@context").unwrap_or(&Value::Null);
    let proofs: Vec<&Value> = match credential.get("proof") {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(one) => vec![one],
        None => Vec::new(),
    };
    proofs.iter().any(|proof| {
        proof
            .as_object()
            .and_then(|proof| proof.get("@context"))
            .is_some_and(|own| own != context)
    })
}

/// The subject of a credential, which must be an object.
fn subject_of(credential: &Value) -> Result<&Map<String, Value>> {
    credential
        .get("credentialSubject")
        .and_then(Value::as_object)
        .ok_or_else(|| CoreError::Json("credential has no credentialSubject object".into()))
}

/// Python's `from_operator` in `chain_census`: issued by the operator, and
/// naming it in the subject. The subject is read only when the issuer
/// matches; then one that is there but is not an object is an error, as in
/// Python.
fn from_operator(credential: &Value, operator: &str) -> Result<bool> {
    if !is_text(credential.get("issuer"), operator) {
        return Ok(false);
    }
    match credential.get("credentialSubject") {
        Some(Value::Object(subject)) => Ok(is_text(subject.get("operator"), operator)),
        Some(other) if truthy(other) => Err(CoreError::Json(
            "a credentialSubject must be an object".into(),
        )),
        _ => Ok(false),
    }
}

/// True when `value` is the string `text`.
fn is_text(value: Option<&Value>, text: &str) -> bool {
    value.and_then(Value::as_str) == Some(text)
}

/// Python's truth of a JSON value.
fn truthy(value: &Value) -> bool {
    crate::grant_chain::truthy(Some(value))
}

/// Multibase base64url with no padding.
fn mb64(bytes: &[u8]) -> String {
    format!("u{}", URL_SAFE_NO_PAD.encode(bytes))
}
