//! The accountability rules as one JSON entry: the audit trail, the public log,
//! outcomes, the flight recorder and an agent's history.
//!
//! Nothing here reads a file, the clock or the network. The host gives the
//! time.

use serde_json::Value;

use crate::error::{CoreError, Result};
use crate::rule_request::{rule_name, unknown_rule, with_secrets};
use crate::{
    audit_trail, capability, deliberation, flight_recorder, history, justification, merkle,
    outcomes, transparency,
};

const RULES: &[&str] = &[
    "trailAppend",
    "trailRead",
    "signedHead",
    "signedExport",
    "verifyExport",
    "buildOversight",
    "verifyOversight",
    "entryDigest",
    "logRoot",
    "inclusionProof",
    "consistencyProof",
    "signTreeHead",
    "verifyTreeHead",
    "checkInclusion",
    "checkConsistency",
    "merkleTree",
    "verifyMerkleProof",
    "commitOutcome",
    "verifyCommitment",
    "attestOutcome",
    "verifyAttestation",
    "timestampAnchor",
    "accountabilityPointer",
    "recorderLine",
    "history",
    "historyTable",
];

/// Every accountability rule as one JSON request, with the rule's name in
/// `fn`.
pub fn rules_json(request: &Value) -> Result<Value> {
    match rule_name(request)? {
        "trailAppend" => audit_trail::trail_append_json(request),
        "trailRead" => audit_trail::trail_read_json(request),
        "signedHead" => audit_trail::signed_head_json(request),
        "signedExport" => audit_trail::signed_export_json(request),
        "verifyExport" => audit_trail::verify_export_json(request),
        "buildOversight" => audit_trail::build_oversight_json(request),
        "verifyOversight" => audit_trail::verify_oversight_json(request),
        "entryDigest" => transparency::entry_digest_json(request),
        "logRoot" => transparency::log_root_json(request),
        "inclusionProof" => transparency::inclusion_proof_json(request),
        "consistencyProof" => transparency::consistency_proof_json(request),
        "signTreeHead" => transparency::sign_tree_head_json(request),
        "verifyTreeHead" => transparency::verify_tree_head_json(request),
        "checkInclusion" => transparency::check_inclusion_json(request),
        "checkConsistency" => transparency::check_consistency_json(request),
        "merkleTree" => merkle::merkle_tree_json(request),
        "verifyMerkleProof" => merkle::verify_merkle_proof_json(request),
        "commitOutcome" => outcomes::commit_outcome_json(request),
        "verifyCommitment" => outcomes::verify_commitment_json(request),
        "attestOutcome" => outcomes::attest_outcome_json(request),
        "verifyAttestation" => outcomes::verify_attestation_json(request),
        "timestampAnchor" => outcomes::timestamp_anchor_json(request),
        "accountabilityPointer" => outcomes::accountability_pointer_json(request),
        "recorderLine" => flight_recorder::recorder_line_json(request),
        "history" => history::history_json(request),
        "historyTable" => history::history_table_json(request),
        _ => unknown_rule(RULES),
    }
}

/// [`rules_json`] on a request text that may hold a seed. The text and the
/// parsed request are wiped.
pub fn rules_json_text(request: String) -> Result<Value> {
    with_secrets(request, rules_json)
}

type Rule = fn(&Value) -> Result<Value>;

/// The rules of `vouch_reasoning_rules` that are written in their own files.
/// Their request text is read strictly. This is the one list of them.
const REASONING_RULES: &[(&str, Rule)] = &[
    (
        "verifyJustification",
        justification::verify_justification_json,
    ),
    ("commitIntent", deliberation::commit_intent_json),
    ("verifyIntent", deliberation::verify_intent_json),
    ("vetoIntent", deliberation::veto_intent_json),
    ("execute", deliberation::execute_json),
    ("checkExecution", deliberation::check_execution_json),
    ("buildCapability", capability::build_capability_json),
    ("verifyCapability", capability::verify_capability_json),
    ("evaluateCaveat", capability::evaluate_caveat_json),
    ("chainCaveats", capability::chain_caveats_json),
];

fn reasoning_entry(request: &Value) -> Option<Rule> {
    let name = rule_name(request).ok()?;
    REASONING_RULES
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, rule)| *rule)
}

/// True when the request names one of [`REASONING_RULES`]: its text is then
/// read strictly.
pub(crate) fn reads_strictly(request: &Value) -> bool {
    reasoning_entry(request).is_some()
}

/// Run one of [`REASONING_RULES`]. `None` when the request names another
/// rule.
pub(crate) fn reasoning_rule(request: &Value) -> Option<core::result::Result<Value, String>> {
    let answer = reasoning_entry(request)?(request);
    Some(answer.map_err(|e| match e {
        CoreError::Json(text) => text,
        other => other.to_string(),
    }))
}
