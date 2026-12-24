//! The rules of a policy: which action, on which target and resource, each
//! caller may do. Nothing is allowed unless a rule allows it.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::not_built;

/// The wildcard: a block for any caller, or a rule for any action or target.
pub const ANY: &str = "*";

/// The consequence tiers a rule may name.
pub const TIERS: [&str; 3] = ["routine", "sensitive", "critical"];

pub const ALLOWED: &str = "allowed";
pub const REASON_UNKNOWN_DID: &str = "unknown did";
pub const REASON_NO_MATCHING_RULE: &str = "no matching rule";
pub const REASON_RESOURCE_OUTSIDE_SCOPE: &str = "resource outside scope";
pub const REASON_INVALID_RESOURCE: &str = "invalid resource";
pub const REASON_MALFORMED_RULES: &str = "malformed rules";

/// The rules' answer for one call. `allow` is the whole answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDecision {
    pub allow: bool,
    pub reason: &'static str,
    pub rule_id: Option<String>,
    pub tier: Option<String>,
    /// The id of the entry whose `except` refused the call. For the server's
    /// own log only, never for the caller.
    pub fence: Option<String>,
}

impl RuleDecision {
    /// A refusal with one of the fixed reasons.
    pub fn refused(reason: &'static str) -> Self {
        RuleDecision {
            allow: false,
            reason,
            rule_id: None,
            tier: None,
            fence: None,
        }
    }
}

/// The rules of one policy. The default has none, so it allows nothing.
#[derive(Debug, Clone, Default)]
pub struct RuleSet {}

/// The `rules` section of a policy: a list of `{"did", "allow"}` blocks. An
/// entry without a target takes `default_target`. Every problem comes back
/// with its JSON pointer from the top of the document, such as
/// `("/rules/0/did", "must be a DID or \"*\"")`.
pub fn load_blocks(
    _blocks: &Value,
    _default_target: Option<&str>,
) -> core::result::Result<RuleSet, Vec<(String, String)>> {
    Err(vec![(
        "/rules".into(),
        "this build of the library cannot read rules".into(),
    )])
}

impl RuleSet {
    /// Whether the policy has a `rules` section, even an empty one.
    pub fn written(&self) -> bool {
        false
    }

    /// Whether there is no rule at all.
    pub fn is_empty(&self) -> bool {
        true
    }

    /// Whether a block names this DID itself (`"*"` for the block for any
    /// caller).
    pub fn names(&self, _did: &str) -> bool {
        false
    }

    /// The rules as they are written in a policy, with every default filled in.
    pub fn to_json(&self) -> Value {
        Value::Array(Vec::new())
    }

    /// Decide one call. `chain` is the DIDs of the caller's delegation chain,
    /// root first, and empty for a caller that has none. `None` means the
    /// chain is not known, and then the `except` of every block holds.
    pub fn check(
        &self,
        _did: &str,
        _action: &str,
        _target: &str,
        _resource: &str,
        _chain: Option<&[String]>,
    ) -> RuleDecision {
        RuleDecision::refused(REASON_MALFORMED_RULES)
    }
}

/// `{"fn": "allow", "document": {...}, "did": "*", "entry": {...}}` to
/// `{"document"}` with the entry added, or `{"errors": [...]}`.
pub(crate) fn allow_json(_request: &Value) -> Result<Value> {
    not_built("allow")
}
