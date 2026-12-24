//! The policy a guard reads: who may call, what a credential may look like,
//! which checks run, and what each caller may do.
//!
//! Durations are whole seconds here. In the file they are text, such as
//! `"90s"` or `"1h"`.

use serde_json::Value;

use crate::error::Result;
use crate::rule_request::{not_built, rule_name, unknown_rule};
use crate::rules::{allow_json, RuleSet};

const DAY: u64 = 86_400;

/// Keys kept for one DID, as Multikey text. With `mldsa44` or `slhdsa128`,
/// that DID's credentials must carry that signature too.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinnedKey {
    pub ed25519: String,
    pub mldsa44: Option<String>,
    pub slhdsa128: Option<String>,
}

/// Who may call (`trust`).
#[derive(Debug, Clone, Default)]
pub struct TrustPolicy {
    pub issuers: Vec<String>,
    /// A kept key for each DID, in the order written.
    pub keys: Vec<(String, PinnedKey)>,
    /// The trusted starting points of delegation chains.
    pub roots: Vec<String>,
    /// `None` when it is not written: then on whenever there is a root.
    pub accept_delegates: Option<bool>,
    pub allow_any_issuer: bool,
}

impl TrustPolicy {
    /// The key kept for this DID.
    pub fn key(&self, did: &str) -> Option<&PinnedKey> {
        self.keys.iter().find(|(d, _)| d == did).map(|(_, k)| k)
    }

    /// Whether an issuer that is not listed is accepted when its credential
    /// carries a delegation chain from a root.
    pub fn delegates_accepted(&self) -> bool {
        self.accept_delegates.unwrap_or(true) && !self.roots.is_empty()
    }

    /// The trusted starting points of a chain, sorted: the roots, or when
    /// there are none, the issuers and the DIDs with a kept key.
    pub fn chain_roots(&self) -> Vec<String> {
        let mut out: Vec<String> = if self.roots.is_empty() {
            let kept = self.keys.iter().map(|(did, _)| did.clone());
            self.issuers.iter().cloned().chain(kept).collect()
        } else {
            self.roots.clone()
        };
        out.sort();
        out.dedup();
        out
    }
}

/// What a credential may look like (`credential`).
#[derive(Debug, Clone)]
pub struct CredentialPolicy {
    pub max_lifetime: u64,
    pub max_presentation_lifetime: u64,
    pub clock_skew: u64,
    pub require_post_quantum: bool,
    /// The signatures a credential must carry, in the order written. Empty: no
    /// such rule.
    pub require_suites: Vec<String>,
    pub max_bytes: u64,
}

impl Default for CredentialPolicy {
    fn default() -> Self {
        CredentialPolicy {
            max_lifetime: 3600,
            max_presentation_lifetime: 30 * DAY,
            clock_skew: 30,
            require_post_quantum: false,
            require_suites: Vec::new(),
            max_bytes: 262_144,
        }
    }
}

/// `checks.chain`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ChainCheck {
    #[default]
    Auto,
    Required,
    Optional,
}

/// Which checks run (`checks`).
#[derive(Debug, Clone)]
pub struct ChecksPolicy {
    pub revocation: bool,
    pub chain: ChainCheck,
    pub require_resource: bool,
    /// The file `vouch revoke` keeps, when the policy names it.
    pub revoked_list: Option<String>,
}

impl Default for ChecksPolicy {
    fn default() -> Self {
        ChecksPolicy {
            revocation: true,
            chain: ChainCheck::Auto,
            require_resource: true,
            revoked_list: None,
        }
    }
}

/// The authority checks of a tier.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthorityRule {
    pub enforce_epoch: bool,
    pub require_live_cosign: bool,
}

/// The freshness settings of one tier.
#[derive(Debug, Clone)]
pub struct TierPolicy {
    pub status_max_age: u64,
    pub require_session: bool,
    pub trust_threshold: f64,
    /// `None` when the policy does not write them: see [`Self::authority_rule`].
    pub authority: Option<AuthorityRule>,
    pub intent_seal_max_age: Option<u64>,
    default_authority: AuthorityRule,
}

impl TierPolicy {
    fn of(status_max_age: u64, trust_threshold: f64, epoch: bool, cosign: bool) -> Self {
        TierPolicy {
            status_max_age,
            require_session: false,
            trust_threshold,
            authority: None,
            intent_seal_max_age: None,
            default_authority: AuthorityRule {
                enforce_epoch: epoch,
                require_live_cosign: cosign,
            },
        }
    }

    /// The authority checks that hold: the written ones, else the tier's own.
    pub fn authority_rule(&self) -> AuthorityRule {
        self.authority.unwrap_or(self.default_authority)
    }
}

/// How fresh a caller's standing must be (`freshness`).
#[derive(Debug, Clone)]
pub struct FreshnessPolicy {
    pub default_tier: String,
    pub authority_epoch_max_step: u64,
    pub routine: TierPolicy,
    pub sensitive: TierPolicy,
    pub critical: TierPolicy,
}

impl Default for FreshnessPolicy {
    fn default() -> Self {
        FreshnessPolicy {
            default_tier: "routine".into(),
            authority_epoch_max_step: 1,
            routine: TierPolicy::of(30 * DAY, 0.5, false, false),
            sensitive: TierPolicy::of(DAY, 0.75, true, false),
            critical: TierPolicy::of(3600, 0.9, true, true),
        }
    }
}

impl FreshnessPolicy {
    /// The settings of a tier. A name it does not know gets the strictest.
    pub fn tier(&self, name: &str) -> &TierPolicy {
        match name {
            "routine" => &self.routine,
            "sensitive" => &self.sensitive,
            _ => &self.critical,
        }
    }
}

/// How the host reaches others (`network`).
#[derive(Debug, Clone)]
pub struct NetworkPolicy {
    /// `"memory"` or a store's address. The address is never shown.
    pub replay_store: String,
    pub did_resolution: bool,
    pub fetch_hosts: Vec<String>,
    pub fetch_budget: u64,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub workers: u64,
    pub max_pending: u64,
    pub max_pending_per_host: Option<u64>,
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        NetworkPolicy {
            replay_store: "memory".into(),
            did_resolution: true,
            fetch_hosts: Vec::new(),
            fetch_budget: 20,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            workers: 8,
            max_pending: 64,
            max_pending_per_host: None,
        }
    }
}

/// What a heartbeat validator accepts and gives out (`heartbeat.validator`).
#[derive(Debug, Clone)]
pub struct ValidatorPolicy {
    pub agents: Vec<String>,
    pub accept_any_did_key: bool,
    pub interval: u64,
    pub max_missed: u64,
    pub voucher_validity: u64,
    pub require_audience: bool,
    pub quorum_members: Vec<String>,
    pub initial_trust: f64,
    pub decay_lambda: f64,
    pub max_ttl: u64,
    pub scope: Vec<String>,
    pub max_request_age: u64,
    pub require_action_leaf_hashes: bool,
}

impl Default for ValidatorPolicy {
    fn default() -> Self {
        ValidatorPolicy {
            agents: Vec::new(),
            accept_any_did_key: false,
            interval: 60,
            max_missed: 2,
            voucher_validity: 120,
            require_audience: true,
            quorum_members: Vec::new(),
            initial_trust: 1.0,
            decay_lambda: 0.01,
            max_ttl: 3600,
            scope: vec!["agent_actions".into()],
            max_request_age: 120,
            require_action_leaf_hashes: true,
        }
    }
}

/// Which validators a guard trusts, and the two sides of the heartbeat
/// (`heartbeat`).
#[derive(Debug, Clone)]
pub struct HeartbeatPolicy {
    pub trusted_validators: Vec<String>,
    pub quorum: u64,
    pub client_validator: Option<String>,
    pub client_interval: u64,
    pub validator: Option<ValidatorPolicy>,
}

impl Default for HeartbeatPolicy {
    fn default() -> Self {
        HeartbeatPolicy {
            trusted_validators: Vec::new(),
            quorum: 1,
            client_validator: None,
            client_interval: 60,
            validator: None,
        }
    }
}

/// What a signer will sign (`signing`).
#[derive(Debug, Clone)]
pub struct SigningPolicy {
    pub default_validity: u64,
    pub max_validity: u64,
    pub hybrid: bool,
    pub consent: String,
    pub allow_any_action: bool,
    pub allow_grants: bool,
}

impl Default for SigningPolicy {
    fn default() -> Self {
        SigningPolicy {
            default_validity: 300,
            max_validity: 3600,
            hybrid: false,
            consent: "never".into(),
            allow_any_action: false,
            allow_grants: false,
        }
    }
}

/// How much the robotics log checks read in one call (`robotics`).
#[derive(Debug, Clone)]
pub struct RoboticsPolicy {
    pub max_input_bytes: u64,
    pub max_items: u64,
}

impl Default for RoboticsPolicy {
    fn default() -> Self {
        RoboticsPolicy {
            max_input_bytes: 64 * 1024 * 1024,
            max_items: 1_000_000,
        }
    }
}

/// A loaded policy. The default one trusts nobody and allows nothing.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// The name callers sign for, when the policy gives one.
    pub target: Option<String>,
    pub trust: TrustPolicy,
    pub credential: CredentialPolicy,
    pub checks: ChecksPolicy,
    pub rules: RuleSet,
    pub freshness: FreshnessPolicy,
    pub network: NetworkPolicy,
    pub heartbeat: HeartbeatPolicy,
    pub signing: SigningPolicy,
    pub robotics: RoboticsPolicy,
    /// Where it came from, for messages.
    pub source: String,
}

impl Policy {
    /// The policy with every default filled in. It is a policy document too.
    pub fn to_json(&self) -> Value {
        Value::Null
    }
}

/// Read a policy from its JSON text. Every problem found comes back, one line
/// each: `<source>: <JSON pointer>: <message>`.
pub fn load(_text: &str, source: &str) -> core::result::Result<Policy, Vec<String>> {
    Err(vec![format!(
        "{source}: this build of the library cannot read a policy"
    )])
}

const RULES: &[&str] = &["load", "allow", "check"];

/// Every policy rule as one JSON request: `{"fn": "load" | "allow" | "check",
/// ...}`.
pub fn rules_json(request: &Value) -> Result<Value> {
    match rule_name(request)? {
        "load" => load_json(request),
        "allow" => allow_json(request),
        "check" => check_json(request),
        _ => unknown_rule(RULES),
    }
}

/// `{"fn": "load", "textB64": bytes of the file | "document": {...},
/// "source", "replayStoreEnv"}` to `{"policy", "text", "errors"}`.
fn load_json(_request: &Value) -> Result<Value> {
    not_built("load")
}

/// `{"fn": "check", "policy": text, "did", "action", "target", "resource",
/// "chain"}` to `{"allow", "reason", "ruleId", "tier"}`.
fn check_json(_request: &Value) -> Result<Value> {
    not_built("check")
}
