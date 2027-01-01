//! Helpers shared by the integration tests.

/// True when this is a build without the `std` feature and `message` is one
/// of the refusals that build gives where it would need something only `std`
/// has: an OS random source, the system clock or gzip.
/// A vector case that reaches one is skipped in that build; every other case
/// must still match the reference byte for byte.
#[allow(dead_code)]
pub fn needs_std(message: &str) -> bool {
    !cfg!(feature = "std")
        && [
            "needs the std feature",
            "no random source",
            "no system clock here",
        ]
        .iter()
        .any(|m| message.contains(m))
}

/// True when this is a build without the `std` feature and `message` is its
/// refusal of JSON nested past `vouch_core::nesting::NO_STD_MAX_NESTING`
/// (or a did:webvh log line past it). Vector cases built to test deeper
/// nesting are refused there, before anything recursive reads them.
#[allow(dead_code)]
pub fn past_no_std_nesting(message: &str) -> bool {
    !cfg!(feature = "std")
        && (message.contains("levels deep, the limit of the no_std build")
            || message.contains("a DID log line is nested too deeply"))
}

/// The rules that check a signed record, and the ones that sign one with the
/// request's own seed.
const RECORD_CHECKS: &[&str] = &[
    "attributionBlame",
    "attributionVerify",
    "budget.check",
    "budget.mandate",
    "budget.record",
    "budget.spend",
    "checkConsistency",
    "checkExecution",
    "checkInclusion",
    "governor.verifyRecord",
    "history",
    "integrationBlock",
    "integrationVerify",
    "open",
    "provenanceVerify",
    "read",
    "recordStep",
    "replayCheck",
    "reputation.admit",
    "reputation.evaluate",
    "reputation.score",
    "reputation.verify",
    "toolCheck",
    "trailRead",
    "verify",
    "verifyAttestation",
    "verifyCapability",
    "verifyCommitment",
    "verifyExport",
    "verifyIntent",
    "verifyOversight",
    "verifyTreeHead",
];
const RECORD_SIGNERS: &[&str] = &[
    "attributionFinalize",
    "attributionRecord",
    "integrationAnswer",
    "provenanceSign",
    "recordFinish",
    "recordSign",
    "toolSign",
];

/// A request with the named opt-out, for a test about something else whose
/// records carry the Ed25519 proof alone. A request that already says what it
/// wants keeps it.
#[allow(dead_code)]
pub fn ed25519_only(request: &serde_json::Value) -> serde_json::Value {
    let mut request = request.clone();
    let Some(members) = request.as_object_mut() else {
        return request;
    };
    let name = members.get("fn").or_else(|| members.get("op"));
    let name = name
        .and_then(|n| n.as_str())
        .unwrap_or_default()
        .to_string();
    if RECORD_CHECKS.contains(&name.as_str()) {
        members
            .entry("requirePostQuantum")
            .or_insert(serde_json::Value::Bool(false));
    }
    if RECORD_SIGNERS.contains(&name.as_str()) {
        members
            .entry("postQuantum")
            .or_insert(serde_json::Value::Bool(false));
    }
    if let Some(signer) = members.get_mut("signer").and_then(|s| s.as_object_mut()) {
        signer
            .entry("postQuantum")
            .or_insert(serde_json::Value::Bool(false));
    }
    request
}

/// The same for a request in text form. Only the text is changed, so what is
/// odd in it (a member twice, deep nesting) reaches the rule as it was.
#[allow(dead_code)]
pub fn ed25519_only_text(request: String) -> String {
    let compact = |name: &str| {
        request.contains(&format!("\"fn\":\"{name}\""))
            || request.contains(&format!("\"fn\": \"{name}\""))
    };
    let mut out = request.clone();
    let mut add = |member: &str| {
        if let Some(rest) = out.strip_prefix('{') {
            out = format!("{{\"{member}\":false,{rest}");
        }
    };
    if !request.contains("\"requirePostQuantum\"") && RECORD_CHECKS.iter().any(|n| compact(n)) {
        add("requirePostQuantum");
    }
    if !request.contains("\"postQuantum\"") {
        if RECORD_SIGNERS.iter().any(|n| compact(n)) {
            add("postQuantum");
        }
        for start in ["\"signer\":{", "\"signer\": {"] {
            out = out.replacen(start, &format!("{start}\"postQuantum\":false,"), 1);
        }
    }
    out
}
