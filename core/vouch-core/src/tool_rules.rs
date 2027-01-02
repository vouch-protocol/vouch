//! The tool rules as one JSON entry: signed tool descriptions, the
//! three-part check, proof of integration, kernel rules, signed commits and
//! the key scan.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::{rule_name, unknown_rule, with_secrets};
use crate::{commit_check, integration_proof, kernel_rules, key_scan, signed_tool, trifecta};

const RULES: &[&str] = &[
    "toolSign",
    "toolCheck",
    "toolDigest",
    "trifecta",
    "integrationChallenge",
    "integrationAnswer",
    "integrationVerify",
    "integrationBlock",
    "commitCheck",
    "kernelRules",
    "kernelNarrower",
    "kernelChainBreaker",
    "scanText",
];

/// Every rule of this area as one JSON request, with the rule's name in `fn`.
pub fn rules_json(request: &Value) -> Result<Value> {
    let answer = match rule_name(request)? {
        "toolSign" => signed_tool::tool_sign_json(request),
        "toolCheck" => signed_tool::tool_check_json(request),
        "toolDigest" => signed_tool::tool_digest_json(request),
        "trifecta" => trifecta::trifecta_json(request),
        "integrationChallenge" => integration_proof::integration_challenge_json(request),
        "integrationAnswer" => integration_proof::integration_answer_json(request),
        "integrationVerify" => integration_proof::integration_verify_json(request),
        "integrationBlock" => integration_proof::integration_block_json(request),
        "commitCheck" => commit_check::commit_check_json(request),
        "kernelRules" => kernel_rules::kernel_rules_json(request),
        "kernelNarrower" => kernel_rules::kernel_narrower_json(request),
        "kernelChainBreaker" => kernel_rules::kernel_chain_breaker_json(request),
        "scanText" => key_scan::scan_text_json(request),
        _ => unknown_rule(RULES),
    }?;
    Ok(crate::record_proof::say_one_signature(request, answer))
}

/// [`rules_json`] on a request text that may hold a secret. The text and the
/// parsed request are wiped.
pub fn rules_json_text(request: String) -> Result<Value> {
    with_secrets(request, rules_json)
}
