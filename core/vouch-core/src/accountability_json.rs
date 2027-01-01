//! The accountability rules as one JSON entry: the audit trail, the public log,
//! outcomes, the flight recorder and an agent's history.
//!
//! Nothing here reads a file, the clock or the network. The host gives the
//! time.

use serde_json::Value;

use crate::error::{CoreError, Result};
use crate::record_proof::say_one_signature;
use crate::rule_request::{rule_from, with_secrets, Rule};
use crate::{
    audit_trail, capability, deliberation, flight_recorder, history, justification, merkle,
    outcomes, transparency,
};

/// Every rule of this entry, by its name in `fn`. This is the one list of
/// them.
const RULES: &[(&str, Rule)] = &[
    ("trailAppend", audit_trail::trail_append_json),
    ("trailRead", audit_trail::trail_read_json),
    ("signedHead", audit_trail::signed_head_json),
    ("signedExport", audit_trail::signed_export_json),
    ("verifyExport", audit_trail::verify_export_json),
    ("buildOversight", audit_trail::build_oversight_json),
    ("verifyOversight", audit_trail::verify_oversight_json),
    ("entryDigest", transparency::entry_digest_json),
    ("logRoot", transparency::log_root_json),
    ("inclusionProof", transparency::inclusion_proof_json),
    ("consistencyProof", transparency::consistency_proof_json),
    ("signTreeHead", transparency::sign_tree_head_json),
    ("verifyTreeHead", transparency::verify_tree_head_json),
    ("checkInclusion", transparency::check_inclusion_json),
    ("checkConsistency", transparency::check_consistency_json),
    ("merkleTree", merkle::merkle_tree_json),
    ("verifyMerkleProof", merkle::verify_merkle_proof_json),
    ("commitOutcome", outcomes::commit_outcome_json),
    ("verifyCommitment", outcomes::verify_commitment_json),
    ("attestOutcome", outcomes::attest_outcome_json),
    ("verifyAttestation", outcomes::verify_attestation_json),
    ("timestampAnchor", outcomes::timestamp_anchor_json),
    (
        "accountabilityPointer",
        outcomes::accountability_pointer_json,
    ),
    ("recorderLine", flight_recorder::recorder_line_json),
    ("history", history::history_json),
    ("historyTable", history::history_table_json),
];

/// Every accountability rule as one JSON request, with the rule's name in
/// `fn`.
pub fn rules_json(request: &Value) -> Result<Value> {
    let answer = rule_from(RULES, request)?(request)?;
    Ok(say_one_signature(request, answer))
}

/// [`rules_json`] on a request text that may hold a seed. The text and the
/// parsed request are wiped.
pub fn rules_json_text(request: String) -> Result<Value> {
    with_secrets(request, rules_json)
}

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
    rule_from(REASONING_RULES, request).ok()
}

/// True when the request names one of [`REASONING_RULES`]: its text is then
/// read strictly.
pub(crate) fn reads_strictly(request: &Value) -> bool {
    reasoning_entry(request).is_some()
}

/// Run one of [`REASONING_RULES`]. `None` when the request names another
/// rule.
pub(crate) fn reasoning_rule(request: &Value) -> Option<core::result::Result<Value, String>> {
    let answer = reasoning_entry(request)?(request).map(|got| say_one_signature(request, got));
    Some(answer.map_err(|e| match e {
        CoreError::Json(text) => text,
        other => other.to_string(),
    }))
}
