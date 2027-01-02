//! The policy a guard reads: who may call, what a credential may look like,
//! which checks run, and what each caller may do.
//!
//! Durations are whole seconds here. In the file they are text, such as
//! `"90s"` or `"1h"`.

use std::collections::HashSet;

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Map, Value};

use crate::attenuation::json_nesting_exceeds;
use crate::did_web::{normalize_root, py_space};
use crate::error::{CoreError, Result};
use crate::policy_text::{cut, member, parse, pointer_token, Json, Members, MAX_DEPTH};
use crate::proof_json::multikey_decode;
use crate::py_printable::is_printable;
use crate::rule_request::{object, rule_name, unknown_rule};
use crate::rules::{allow_json, load_blocks, RuleSet, TIERS};

const DAY: u64 = 86_400;

/// Keys kept for one DID, as Multikey text. With `mldsa` or `slhdsa128`,
/// that DID's credentials must carry that signature too.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinnedKey {
    pub ed25519: String,
    pub mldsa: Option<String>,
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
    /// `requirePostQuantumJobCards`: a call under a job card is refused
    /// unless the card's owner has an ML-DSA key pinned in `trust.keys`
    /// and the card names that key. The card, its yeses and its stop then
    /// carry both proofs under the pinned keys. The agent's own call is left
    /// as it is.
    pub require_post_quantum_job_cards: bool,
    /// The signatures a credential must carry, in the order written. Empty: no
    /// such rule.
    pub require_suites: Vec<String>,
    pub max_bytes: u64,
    /// The longest a grant may last (`maxGrantLifetime`), in seconds, or
    /// `None` for no limit. With it, every grant in a chain must end, and end
    /// at most this long after it starts.
    pub max_grant_lifetime: Option<u64>,
}

/// The bounds of `credential.maxGrantLifetime`, the longest a grant may last:
/// one minute to 400 days. No default: without it, a grant may last any time.
pub const MIN_GRANT_LIFETIME: u64 = 60;
pub const MAX_GRANT_LIFETIME_LIMIT: u64 = 400 * DAY;

/// Which grant breaks `credential.maxGrantLifetime`: the index of the first
/// that lasts longer than `limit` seconds, or whose start or end is missing or
/// not a protocol time, as then nobody can say how long it lasts. `windows`
/// holds one `(validFrom, validUntil)` pair per grant, root first. A grant
/// that lasts exactly `limit` keeps it. `None` when every grant keeps it, and
/// always with no limit. The vectors in `test-vectors/grant-lifetime` hold
/// every language to the same answers.
pub fn grant_too_long(
    windows: &[(Option<&str>, Option<&str>)],
    limit: Option<u64>,
) -> Option<usize> {
    let most = i128::from(limit?) * 1_000_000_000;
    let time = |text: Option<&str>| crate::time::parse_protocol_time_ns(text?).ok();
    windows
        .iter()
        .position(|(from, until)| match (time(*from), time(*until)) {
            (Some(from), Some(until)) => until - from > most,
            _ => true,
        })
}

impl Default for CredentialPolicy {
    fn default() -> Self {
        CredentialPolicy {
            max_lifetime: 3600,
            max_presentation_lifetime: 30 * DAY,
            clock_skew: 30,
            require_post_quantum: true,
            require_post_quantum_job_cards: false,
            require_suites: Vec::new(),
            max_bytes: 262_144,
            max_grant_lifetime: None,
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
    /// Whether a call on this tier must carry a live pass. `None` (not said,
    /// as in a policy built in code) asks for one when the policy names a
    /// vitals service; only `Some(false)` turns that off. See
    /// [`Self::requires_session`].
    pub require_session: Option<bool>,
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
            require_session: None,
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

    /// Whether a call on this tier must carry a live pass, under a policy
    /// that does (`vitals`) or does not name a vitals service.
    pub fn requires_session(&self, vitals: bool) -> bool {
        self.require_session.unwrap_or(vitals)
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

impl NetworkPolicy {
    /// The most lookups that may wait for one host: the written number, else
    /// half the workers.
    pub fn per_host_limit(&self) -> u64 {
        self.max_pending_per_host
            .unwrap_or_else(|| (self.workers / 2).max(1))
    }
}

/// What a heartbeat vitals service accepts and gives out (`heartbeat.vitalsService`).
#[derive(Debug, Clone)]
pub struct VitalsPolicy {
    pub agents: Vec<String>,
    pub accept_any_did_key: bool,
    pub interval: u64,
    pub max_missed: u64,
    pub live_pass_validity: u64,
    pub require_audience: bool,
    pub quorum_members: Vec<String>,
    pub initial_trust: f64,
    pub decay_lambda: f64,
    pub max_ttl: u64,
    pub scope: Vec<String>,
    pub max_request_age: u64,
    pub require_action_leaf_hashes: bool,
}

impl Default for VitalsPolicy {
    fn default() -> Self {
        VitalsPolicy {
            agents: Vec::new(),
            accept_any_did_key: false,
            interval: 60,
            max_missed: 2,
            live_pass_validity: 120,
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

/// Which vitals services a guard trusts, and the two sides of the heartbeat
/// (`heartbeat`).
#[derive(Debug, Clone)]
pub struct HeartbeatPolicy {
    pub trusted_vitals: Vec<String>,
    pub quorum: u64,
    pub client_vitals: Option<String>,
    pub client_interval: u64,
    pub vitals_service: Option<VitalsPolicy>,
}

impl Default for HeartbeatPolicy {
    fn default() -> Self {
        HeartbeatPolicy {
            trusted_vitals: Vec::new(),
            quorum: 1,
            client_vitals: None,
            client_interval: 60,
            vitals_service: None,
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
            // Post-quantum by default: a signer adds the ML-DSA proof.
            hybrid: true,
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

/// Where the guard records each decision (`audit`). Recording is on unless
/// the policy turns it off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditPolicy {
    /// False when the policy says `"audit": false`.
    pub on: bool,
    /// The file the policy names, as written: next to the policy when it is
    /// not a whole path. None means `vouch-audit.jsonl` there.
    pub file: Option<String>,
    /// Refuse a call whose entry could not be written.
    pub required: bool,
    /// Whether the policy wrote an `audit` member at all.
    pub written: bool,
}

impl Default for AuditPolicy {
    fn default() -> Self {
        AuditPolicy {
            on: true,
            file: None,
            required: false,
            written: false,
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
    pub audit: AuditPolicy,
    /// Where it came from, for messages.
    pub source: String,
}

impl Policy {
    /// The policy with every default filled in. It is a policy document too.
    /// The address of a replay store can hold a password, so it is written as
    /// `"<url>"`.
    pub fn to_json(&self) -> Value {
        let mut out = Map::new();
        out.insert("version".into(), json!(1));
        if let Some(target) = &self.target {
            out.insert("target".into(), json!(target));
        }
        let trust = &self.trust;
        let keys: Map<String, Value> = trust
            .keys
            .iter()
            .map(|(did, key)| (did.clone(), key.to_json()))
            .collect();
        out.insert(
            "trust".into(),
            json!({
                "issuers": trust.issuers,
                "keys": keys,
                "roots": trust.roots,
                "acceptDelegates": trust.delegates_accepted(),
                "allowAnyIssuer": trust.allow_any_issuer,
            }),
        );
        let credential = &self.credential;
        let mut section = json!({
            "maxLifetime": human(credential.max_lifetime),
            "maxPresentationLifetime": human(credential.max_presentation_lifetime),
            "clockSkew": human(credential.clock_skew),
            "requirePostQuantum": credential.require_post_quantum,
        });
        if credential.require_post_quantum_job_cards {
            section["requirePostQuantumJobCards"] = json!(true);
        }
        if !credential.require_suites.is_empty() {
            section["requireSuites"] = json!(credential.require_suites);
        }
        section["maxBytes"] = json!(credential.max_bytes);
        if let Some(limit) = credential.max_grant_lifetime {
            section["maxGrantLifetime"] = json!(human(limit));
        }
        out.insert("credential".into(), section);
        let checks = &self.checks;
        let mut section = json!({
            "revocation": checks.revocation,
            "chain": checks.chain.name(),
            "requireResource": checks.require_resource,
        });
        if let Some(file) = &checks.revoked_list {
            section["revokedList"] = json!(file);
        }
        out.insert("checks".into(), section);
        // Only a policy with a rules section writes one: an empty section
        // allows nothing, and that is not the same as no section.
        if self.rules.written() {
            out.insert("rules".into(), self.rules.to_json());
        }
        let freshness = &self.freshness;
        let vitals = !self.heartbeat.trusted_vitals.is_empty();
        out.insert(
            "freshness".into(),
            json!({
                "defaultTier": freshness.default_tier,
                "authorityEpochMaxStep": freshness.authority_epoch_max_step,
                "tiers": {
                    "routine": freshness.routine.to_json(vitals),
                    "sensitive": freshness.sensitive.to_json(vitals),
                    "critical": freshness.critical.to_json(vitals),
                },
            }),
        );
        let network = &self.network;
        let store = match network.replay_store.as_str() {
            "memory" => "memory",
            _ => "<url>",
        };
        out.insert(
            "network".into(),
            json!({
                "replayStore": store,
                "didResolution": network.did_resolution,
                "fetchHosts": network.fetch_hosts,
                "fetchBudget": human(network.fetch_budget),
                "allowedHosts": network.allowed_hosts,
                "allowedOrigins": network.allowed_origins,
                "workers": network.workers,
                "maxPending": network.max_pending,
                "maxPendingPerHost": network.per_host_limit(),
            }),
        );
        let heartbeat = &self.heartbeat;
        let mut client = Map::new();
        if let Some(url) = &heartbeat.client_vitals {
            client.insert("vitals".into(), json!(url));
        }
        client.insert("interval".into(), json!(human(heartbeat.client_interval)));
        let mut section = json!({
            "vitals": heartbeat.trusted_vitals,
            "quorum": heartbeat.quorum,
            "client": client,
        });
        if let Some(vitals_service) = &heartbeat.vitals_service {
            section["vitalsService"] = vitals_service.to_json();
        }
        out.insert("heartbeat".into(), section);
        let signing = &self.signing;
        out.insert(
            "signing".into(),
            json!({
                "defaultValidity": human(signing.default_validity),
                "maxValidity": human(signing.max_validity),
                "hybrid": signing.hybrid,
                "consent": signing.consent,
                "allowAnyAction": signing.allow_any_action,
                "allowGrants": signing.allow_grants,
            }),
        );
        out.insert(
            "robotics".into(),
            json!({
                "maxInputBytes": self.robotics.max_input_bytes,
                "maxItems": self.robotics.max_items,
            }),
        );
        // Written out only when the policy says it, so that a policy that
        // leaves it out reads the same as before.
        let audit = &self.audit;
        if audit.written {
            let section = match (audit.on, &audit.file, audit.required) {
                (false, _, _) => json!(false),
                (true, None, false) => json!(true),
                (true, file, required) => {
                    let mut section = Map::new();
                    if let Some(file) = file {
                        section.insert("file".into(), json!(file));
                    }
                    if required {
                        section.insert("required".into(), json!(true));
                    }
                    Value::Object(section)
                }
            };
            out.insert("audit".into(), section);
        }
        Value::Object(out)
    }
}

impl PinnedKey {
    fn to_json(&self) -> Value {
        if self.mldsa.is_none() && self.slhdsa128.is_none() {
            return json!(self.ed25519);
        }
        let mut out = json!({ "ed25519": self.ed25519 });
        if let Some(key) = &self.mldsa {
            out["mldsa"] = json!(key);
        }
        if let Some(key) = &self.slhdsa128 {
            out["slhdsa128"] = json!(key);
        }
        out
    }
}

impl ChainCheck {
    fn name(self) -> &'static str {
        match self {
            ChainCheck::Auto => "auto",
            ChainCheck::Required => "required",
            ChainCheck::Optional => "optional",
        }
    }
}

impl TierPolicy {
    fn to_json(&self, vitals: bool) -> Value {
        let rule = self.authority_rule();
        json!({
            "statusMaxAge": human(self.status_max_age),
            "requireSession": self.requires_session(vitals),
            "trustThreshold": self.trust_threshold,
            "authority": {
                "enforceEpoch": rule.enforce_epoch,
                "requireLiveCosign": rule.require_live_cosign,
            },
            "intentSealMaxAge": self.intent_seal_max_age.map(human),
        })
    }
}

impl VitalsPolicy {
    fn to_json(&self) -> Value {
        json!({
            "agents": self.agents,
            "acceptAnyDidKey": self.accept_any_did_key,
            "interval": human(self.interval),
            "maxMissed": self.max_missed,
            "livePassValidity": human(self.live_pass_validity),
            "requireAudience": self.require_audience,
            "quorumMembers": self.quorum_members,
            "initialTrust": self.initial_trust,
            "decayLambda": self.decay_lambda,
            "maxTtl": human(self.max_ttl),
            "scope": self.scope,
            "maxRequestAge": human(self.max_request_age),
            "requireActionLeafHashes": self.require_action_leaf_hashes,
        })
    }
}

/// Seconds as a policy writes them: `"1h"`, `"90s"`.
fn human(seconds: u64) -> String {
    for (unit, size) in [('d', DAY), ('h', 3600), ('m', 60)] {
        if seconds >= size && seconds.is_multiple_of(size) {
            return format!("{}{unit}", seconds / size);
        }
    }
    format!("{seconds}s")
}

// -- reading -------------------------------------------------------------------

/// Read a policy from its JSON text. Every problem found comes back, one line
/// each: `<source>: <JSON pointer>: <message>`.
pub fn load(text: &str, source: &str) -> core::result::Result<Policy, Vec<String>> {
    load_bytes(text.as_bytes(), source, None)
}

/// [`load`] from the bytes of the file. `replay_store` is what the setting
/// `VOUCH_REPLAY_STORE` holds: unless it is blank, it takes the place of
/// `network.replayStore`.
pub fn load_bytes(
    bytes: &[u8],
    source: &str,
    replay_store: Option<&str>,
) -> core::result::Result<Policy, Vec<String>> {
    read(bytes, source, replay_store, MAX_DEPTH)
}

fn read(
    bytes: &[u8],
    source: &str,
    replay_store: Option<&str>,
    max_depth: usize,
) -> core::result::Result<Policy, Vec<String>> {
    let mut reader = Reader::new(source);
    let document = match parse(bytes, max_depth) {
        Ok(document) => document,
        Err(why) => {
            reader.err("", why);
            return Err(reader.errors);
        }
    };
    for (pointer, message) in document.problems {
        reader.err(&pointer, message);
    }
    reader.policy(&document.value, replay_store)
}

const NAME_MAX: usize = 256;
const LIST_MAX: usize = 10_000;
const HOSTS_MAX: usize = 1000;
const LIFETIME_LIMIT: u64 = 12 * 3600;

/// The signatures `credential.requireSuites` can name.
const SUITES: [&str; 4] = [
    "eddsa-jcs-2022",
    "mldsa44-jcs-2024",
    "mldsa65-jcs-2024",
    "slhdsa128-jcs-2024",
];

/// Reads one document and keeps every error. A value it refuses gets its
/// default, so that the reading goes on; the policy is still refused.
struct Reader<'s> {
    source: &'s str,
    errors: Vec<String>,
    said: HashSet<String>,
}

/// Any ML-DSA level, as a pinned key's `mldsa` member takes it.
const MLDSA: &str = "ML-DSA";

/// A key written in base58btc ("z").
fn text_is_z(value: &Json) -> bool {
    matches!(value, Json::Text(t) if t.starts_with('z'))
}

impl<'s> Reader<'s> {
    fn new(source: &'s str) -> Self {
        Reader {
            source,
            errors: Vec::new(),
            said: HashSet::new(),
        }
    }

    fn err(&mut self, pointer: &str, message: impl AsRef<str>) {
        let (source, message) = (self.source, message.as_ref());
        let line = if pointer.is_empty() {
            format!("{source}: {message}")
        } else {
            format!("{source}: {pointer}: {message}")
        };
        if self.said.insert(line.clone()) {
            self.errors.push(line);
        }
    }

    // -- one value --

    /// The members of a section. A section that is not written, or is null,
    /// has none.
    fn obj<'j>(&mut self, value: Option<&'j Json>, at: &str, allowed: &[&str]) -> &'j Members {
        match value {
            None | Some(Json::Null) => &[],
            Some(Json::Object(members)) => {
                for (key, _) in members {
                    if !allowed.contains(&key.as_str()) {
                        self.err(at, format!("unknown key \"{}\"", cut(key)));
                    }
                }
                members
            }
            Some(_) => {
                self.err(at, "must be an object");
                &[]
            }
        }
    }

    fn boolean(&mut self, section: &Members, key: &str, at: &str, default: bool) -> bool {
        match member(section, key) {
            None => default,
            Some(Json::Bool(b)) => *b,
            Some(_) => {
                self.err(&format!("{at}/{key}"), "must be a boolean");
                default
            }
        }
    }

    /// A whole number, or `None` with the error said. One past 64 bits comes
    /// back as the biggest or the smallest there is, so it is out of range.
    fn whole(&mut self, value: &Json, pointer: &str) -> Option<i64> {
        let Json::Int(digits) = value else {
            self.err(pointer, "must be an integer");
            return None;
        };
        Some(digits.parse().unwrap_or(if digits.starts_with('-') {
            i64::MIN
        } else {
            i64::MAX
        }))
    }

    fn integer(
        &mut self,
        section: &Members,
        key: &str,
        at: &str,
        default: u64,
        (low, high): (i64, i64),
    ) -> u64 {
        let Some(value) = member(section, key) else {
            return default;
        };
        let pointer = format!("{at}/{key}");
        match self.whole(value, &pointer) {
            Some(n) if (low..=high).contains(&n) => n.unsigned_abs(),
            Some(_) => {
                self.err(&pointer, format!("must be between {low} and {high}"));
                default
            }
            None => default,
        }
    }

    /// A whole number up to a hard ceiling, which has a message of its own.
    fn ceiling(
        &mut self,
        section: &Members,
        key: &str,
        at: &str,
        default: u64,
        (low, ceiling): (i64, i64),
        unit: &str,
    ) -> u64 {
        let Some(value) = member(section, key) else {
            return default;
        };
        let pointer = format!("{at}/{key}");
        let why = match self.whole(value, &pointer) {
            None => return default,
            Some(n) if n < low => format!("must be at least {low}"),
            Some(n) if n > ceiling => format!(
                "is above the hard ceiling of {ceiling} {unit}; check a longer log in segments"
            ),
            Some(n) => return n.unsigned_abs(),
        };
        self.err(&pointer, why);
        default
    }

    /// A number from 0 to `high`, or above 0 with `above_zero`.
    fn number(
        &mut self,
        section: &Members,
        key: &str,
        at: &str,
        default: f64,
        high: u32,
        above_zero: bool,
    ) -> f64 {
        let Some(value) = member(section, key) else {
            return default;
        };
        let pointer = format!("{at}/{key}");
        let n = match value {
            Json::Float(f) => *f,
            Json::Int(_) => self.whole(value, &pointer).map_or(f64::NAN, |n| n as f64),
            _ => {
                self.err(&pointer, "must be a number");
                return default;
            }
        };
        let low_enough = if above_zero { n > 0.0 } else { n >= 0.0 };
        if low_enough && n <= f64::from(high) {
            return n;
        }
        let low = if above_zero { "more than 0" } else { "0" };
        self.err(&pointer, format!("must be between {low} and {high}"));
        default
    }

    fn seconds(
        &mut self,
        section: &Members,
        key: &str,
        at: &str,
        default: u64,
        (low, high): (u64, u64),
    ) -> u64 {
        let Some(value) = member(section, key) else {
            return default;
        };
        let pointer = format!("{at}/{key}");
        match duration(value) {
            Some(n) if (low..=high).contains(&n) => return n,
            Some(_) => {
                let (low, high) = (human(low), human(high));
                self.err(&pointer, format!("must be between {low} and {high}"));
            }
            None => self.err(
                &pointer,
                "must be a duration like \"90s\", \"5m\", \"1h\" or \"30d\"",
            ),
        }
        default
    }

    fn string(
        &mut self,
        section: &Members,
        key: &str,
        at: &str,
        max_chars: usize,
    ) -> Option<String> {
        let value = member(section, key)?;
        let pointer = format!("{at}/{key}");
        match value {
            Json::Text(text) if text.chars().count() <= max_chars => return Some(text.clone()),
            Json::Text(_) => {
                self.err(&pointer, format!("must be at most {max_chars} characters"));
            }
            _ => self.err(&pointer, "must be a string"),
        }
        None
    }

    fn name(&mut self, value: &Json, pointer: &str) -> Option<String> {
        match value {
            Json::Text(text) if !text.is_empty() => {
                if text.chars().count() <= NAME_MAX
                    && !text.chars().any(|c| c < ' ' || c == '\u{7f}')
                {
                    return Some(text.clone());
                }
                let why =
                    format!("must be at most {NAME_MAX} characters, with no control characters");
                self.err(pointer, why);
            }
            _ => self.err(pointer, "must be a non-empty string"),
        }
        None
    }

    /// One of a few words. `why` is the message for anything else.
    fn word(
        &mut self,
        section: &Members,
        key: &str,
        at: &str,
        words: &[&'static str],
        why: &str,
    ) -> &'static str {
        let known = match member(section, key) {
            None => words.first(),
            Some(Json::Text(text)) => words.iter().find(|w| *w == text),
            Some(_) => None,
        };
        known.copied().unwrap_or_else(|| {
            self.err(&format!("{at}/{key}"), why);
            words[0]
        })
    }

    // -- lists --

    fn list<'j>(
        &mut self,
        section: &'j Members,
        key: &str,
        at: &str,
        max_items: usize,
    ) -> &'j [Json] {
        let why = match member(section, key) {
            None => return &[],
            Some(Json::List(items)) if items.len() <= max_items => return items,
            Some(Json::List(_)) => format!("must have at most {max_items} items"),
            Some(_) => "must be a list".into(),
        };
        self.err(&format!("{at}/{key}"), why);
        &[]
    }

    /// Say which items are listed twice. Numbers are the same by their value,
    /// and true and false count as 1 and 0, as in Python.
    fn unique(&mut self, items: &[Json], pointer: &str) {
        #[derive(PartialEq, Eq, Hash)]
        enum Same<'j> {
            Text(&'j str),
            Whole(String),
            Bits(u64),
        }
        let mut seen = HashSet::new();
        for (i, item) in items.iter().enumerate() {
            let same = match item {
                Json::Text(text) => Same::Text(text),
                Json::Bool(b) => Same::Whole(u8::from(*b).to_string()),
                Json::Int(digits) => Same::Whole(digits.clone()),
                Json::Float(f) if *f == 0.0 => Same::Whole("0".into()),
                Json::Float(f) if f.fract() == 0.0 => Same::Whole(format!("{f:.0}")),
                Json::Float(f) => Same::Bits(f.to_bits()),
                Json::Null | Json::List(_) | Json::Object(_) => continue,
            };
            if !seen.insert(same) {
                let why = format!("\"{}\" is listed twice", cut(&item.shown()));
                self.err(&format!("{pointer}/{i}"), why);
            }
        }
    }

    /// The good items of a list, each read by `read`.
    fn items(
        &mut self,
        section: &Members,
        key: &str,
        at: &str,
        max_items: usize,
        mut read: impl FnMut(&mut Self, &Json, &str) -> Option<String>,
    ) -> Vec<String> {
        let items = self.list(section, key, at, max_items);
        self.unique(items, &format!("{at}/{key}"));
        items
            .iter()
            .enumerate()
            .filter_map(|(i, item)| read(self, item, &format!("{at}/{key}/{i}")))
            .collect()
    }

    /// [`Self::items`] for text of a certain form: `form` gives the item as it
    /// is kept, or `None`, and then `why` is the message.
    fn texts(
        &mut self,
        section: &Members,
        key: &str,
        at: &str,
        max_items: usize,
        form: fn(&str) -> Option<String>,
        why: &str,
    ) -> Vec<String> {
        self.items(section, key, at, max_items, |reader, item, pointer| {
            let kept = match item {
                Json::Text(text) => form(text),
                _ => None,
            };
            if kept.is_none() {
                reader.err(pointer, why);
            }
            kept
        })
    }

    fn hosts(&mut self, section: &Members, key: &str, at: &str) -> Vec<String> {
        let host =
            |text: &str| (text.len() <= 253 && is_host(text)).then(|| text.to_ascii_lowercase());
        self.texts(section, key, at, HOSTS_MAX, host, "is not a host name")
    }

    fn dids(
        &mut self,
        section: &Members,
        key: &str,
        at: &str,
        root: bool,
        max_items: usize,
    ) -> Vec<String> {
        without_repeats(
            self.items(section, key, at, max_items, |reader, item, pointer| {
                reader.did(item, pointer, root)
            }),
        )
    }

    fn did(&mut self, value: &Json, pointer: &str, root: bool) -> Option<String> {
        let did = match value {
            Json::Text(text) => did_of(text, root),
            _ => None,
        };
        if did.is_none() {
            self.err(
                pointer,
                if root {
                    "is not a DID or a domain name"
                } else {
                    "is not a DID"
                },
            );
        }
        did
    }

    fn multikey(&mut self, value: &Json, pointer: &str, want: &str) -> Option<String> {
        if let Json::Text(text) = value {
            // A post-quantum key is written in base64url ("u"), as the W3C
            // draft writes it; an Ed25519 key in base58 ("z").
            let first = if want == "Ed25519" { 'z' } else { 'u' };
            if text.starts_with(first) {
                match multikey_decode(text) {
                    Ok((algorithm, _))
                        if algorithm == want
                            || (want == MLDSA
                                && crate::pq::MlDsaLevel::of_name(algorithm).is_some()) =>
                    {
                        return Some(text.clone())
                    }
                    Err(CoreError::Crypto(_)) => {
                        self.err(pointer, "is a weak Ed25519 key");
                        return None;
                    }
                    _ => {}
                }
            }
        }
        if want != "Ed25519" && text_is_z(value) {
            self.err(pointer, crate::multikey::REASON_PQ_KEY_NOT_BASE64URL);
            return None;
        }
        self.err(pointer, format!("is not an {want} Multikey"));
        None
    }

    // -- the document --

    fn policy(
        mut self,
        document: &Json,
        replay_store: Option<&str>,
    ) -> core::result::Result<Policy, Vec<String>> {
        if !matches!(document, Json::Object(_)) {
            self.err("/", "policy must be a JSON object");
            return Err(self.errors);
        }
        let top = self.obj(
            Some(document),
            "",
            &[
                "$schema",
                "version",
                "description",
                "target",
                "trust",
                "credential",
                "checks",
                "rules",
                "freshness",
                "network",
                "heartbeat",
                "signing",
                "robotics",
                "audit",
            ],
        );
        match member(top, "version") {
            Some(Json::Int(digits)) if digits == "1" => {}
            None => self.err("/version", "version is required"),
            Some(Json::Text(text)) if text == "1" => self.err(
                "/version",
                "must be the number 1, not the text \"1\": take the quotes away",
            ),
            Some(other) => {
                let shown = cut(&other.shown());
                self.err(
                    "/version",
                    format!("unsupported version {shown}; this loader reads version 1"),
                );
            }
        }
        self.string(top, "$schema", "", 2048);
        self.string(top, "description", "", 4096);
        let written = member(top, "target");
        let target = written.and_then(|value| self.name(value, "/target"));

        let trust = self.trust(member(top, "trust"));
        let credential = self.credential(member(top, "credential"));
        let checks = self.checks(member(top, "checks"));
        // A target that is written but refused has its own error. The rules
        // then take any name, so they do not say it is missing.
        let default_target = target.as_deref().or(written.map(|_| "refused"));
        let rules = self.rules(member(top, "rules"), default_target);
        let freshness = self.freshness(member(top, "freshness"));
        let network = self.network(member(top, "network"), replay_store);
        let heartbeat = self.heartbeat(member(top, "heartbeat"));
        let signing = self.signing(member(top, "signing"));
        let robotics = self.robotics(member(top, "robotics"));
        let audit = self.audit(member(top, "audit"));

        if checks.chain == ChainCheck::Required && trust.roots.is_empty() {
            self.err(
                "/checks/chain",
                "a chain is required but trust.roots is empty, so nothing says where a chain may start",
            );
        }
        if trust.accept_delegates == Some(true) && trust.roots.is_empty() {
            self.err(
                "/trust/acceptDelegates",
                "accepting delegates needs trust.roots",
            );
        }
        if heartbeat.quorum > heartbeat.trusted_vitals.len().max(1) as u64 {
            self.err(
                "/heartbeat/quorum",
                "quorum is larger than the number of trusted vitals services",
            );
        }
        if !self.errors.is_empty() {
            return Err(self.errors);
        }
        Ok(Policy {
            target,
            trust,
            credential,
            checks,
            rules,
            freshness,
            network,
            heartbeat,
            signing,
            robotics,
            audit,
            source: self.source.into(),
        })
    }

    /// `audit`: false, true, or `{"file"?, "required"?}`.
    fn audit(&mut self, value: Option<&Json>) -> AuditPolicy {
        let at = "/audit";
        let mut audit = AuditPolicy {
            written: !matches!(value, None | Some(Json::Null)),
            ..AuditPolicy::default()
        };
        match value {
            None | Some(Json::Null) => {}
            Some(Json::Bool(on)) => audit.on = *on,
            Some(Json::Object(_)) => {
                let s = self.obj(value, at, &["file", "required"]);
                audit.file =
                    member(s, "file").and_then(|value| self.file_name(value, "/audit/file"));
                audit.required = self.boolean(s, "required", at, false);
            }
            Some(_) => self.err(
                at,
                "must be false, true, or an object with \"file\" and \"required\"",
            ),
        }
        audit
    }

    /// A file's path: text of at most 4096 characters, with no control
    /// characters.
    fn file_name(&mut self, value: &Json, pointer: &str) -> Option<String> {
        match value {
            Json::Text(text) if !text.is_empty() => {
                if text.chars().count() <= 4096 && !text.chars().any(|c| c < ' ' || c == '\u{7f}') {
                    return Some(text.clone());
                }
                self.err(
                    pointer,
                    "must be at most 4096 characters, with no control characters",
                );
            }
            _ => self.err(pointer, "must be a non-empty string"),
        }
        None
    }

    fn trust(&mut self, value: Option<&Json>) -> TrustPolicy {
        let at = "/trust";
        let section = self.obj(
            value,
            at,
            &[
                "issuers",
                "keys",
                "roots",
                "acceptDelegates",
                "allowAnyIssuer",
            ],
        );
        let keys = self.keys(member(section, "keys"));
        let accept_delegates = match member(section, "acceptDelegates") {
            None | Some(Json::Null) => None,
            Some(_) => Some(self.boolean(section, "acceptDelegates", at, false)),
        };
        TrustPolicy {
            issuers: self.dids(section, "issuers", at, false, LIST_MAX),
            keys,
            roots: self.dids(section, "roots", at, true, LIST_MAX),
            accept_delegates,
            allow_any_issuer: self.boolean(section, "allowAnyIssuer", at, false),
        }
    }

    fn keys(&mut self, value: Option<&Json>) -> Vec<(String, PinnedKey)> {
        let members = match value {
            None => return Vec::new(),
            Some(Json::Object(members)) if members.len() <= LIST_MAX => members,
            Some(Json::Object(_)) => {
                self.err("/trust/keys", format!("must have at most {LIST_MAX} keys"));
                return Vec::new();
            }
            Some(_) => {
                self.err("/trust/keys", "must be an object");
                return Vec::new();
            }
        };
        let mut kept: Vec<(String, PinnedKey)> = Vec::new();
        let mut seen = HashSet::new();
        for (written, value) in members {
            let at = format!("/trust/keys/{}", pointer_token(&cut(written)));
            let did = did_of(written, true);
            if did.is_none() {
                self.err(&at, "is not a DID or a domain name");
            }
            let key = self.pinned_key(value, &at);
            let Some(did) = did else { continue };
            if seen.contains(&did) {
                self.err(&at, format!("\"{}\" is listed twice", cut(&did)));
            } else if let Some(key) = key {
                seen.insert(did.clone());
                kept.push((did, key));
            }
        }
        kept
    }

    fn pinned_key(&mut self, value: &Json, at: &str) -> Option<PinnedKey> {
        if !matches!(value, Json::Object(_)) {
            return Some(PinnedKey {
                ed25519: self.multikey(value, at, "Ed25519")?,
                ..PinnedKey::default()
            });
        }
        let section = self.obj(Some(value), at, &["ed25519", "mldsa", "slhdsa128"]);
        let ed25519 = match member(section, "ed25519") {
            Some(key) => self.multikey(key, &format!("{at}/ed25519"), "Ed25519"),
            None => {
                self.err(at, "ed25519 is required");
                None
            }
        };
        let mldsa = member(section, "mldsa")
            .and_then(|key| self.multikey(key, &format!("{at}/mldsa"), MLDSA));
        let slhdsa128 = member(section, "slhdsa128")
            .and_then(|key| self.multikey(key, &format!("{at}/slhdsa128"), SLH));
        Some(PinnedKey {
            ed25519: ed25519?,
            mldsa,
            slhdsa128,
        })
    }

    fn credential(&mut self, value: Option<&Json>) -> CredentialPolicy {
        let at = "/credential";
        let s = self.obj(
            value,
            at,
            &[
                "maxLifetime",
                "maxPresentationLifetime",
                "clockSkew",
                "requirePostQuantum",
                "requirePostQuantumJobCards",
                "requireSuites",
                "maxBytes",
                "maxGrantLifetime",
            ],
        );
        let d = CredentialPolicy::default();
        let suite = |text: &str| SUITES.contains(&text).then(|| text.to_string());
        let not_a_suite =
            "must be \"eddsa-jcs-2022\", \"mldsa44-jcs-2024\", \"mldsa65-jcs-2024\" or \"slhdsa128-jcs-2024\"";
        CredentialPolicy {
            max_lifetime: self.seconds(s, "maxLifetime", at, d.max_lifetime, (1, LIFETIME_LIMIT)),
            max_presentation_lifetime: self.seconds(
                s,
                "maxPresentationLifetime",
                at,
                d.max_presentation_lifetime,
                (1, 366 * DAY),
            ),
            clock_skew: self.seconds(s, "clockSkew", at, d.clock_skew, (0, 120)),
            require_post_quantum: self.boolean(s, "requirePostQuantum", at, d.require_post_quantum),
            require_post_quantum_job_cards: self.boolean(
                s,
                "requirePostQuantumJobCards",
                at,
                d.require_post_quantum_job_cards,
            ),
            require_suites: without_repeats(self.texts(
                s,
                "requireSuites",
                at,
                SUITES.len(),
                suite,
                not_a_suite,
            )),
            max_bytes: self.integer(s, "maxBytes", at, d.max_bytes, (1024, 4_194_304)),
            max_grant_lifetime: member(s, "maxGrantLifetime").is_some().then(|| {
                let bounds = (MIN_GRANT_LIFETIME, MAX_GRANT_LIFETIME_LIMIT);
                self.seconds(s, "maxGrantLifetime", at, MIN_GRANT_LIFETIME, bounds)
            }),
        }
    }

    fn checks(&mut self, value: Option<&Json>) -> ChecksPolicy {
        let at = "/checks";
        let s = self.obj(
            value,
            at,
            &["revocation", "chain", "requireResource", "revokedList"],
        );
        let chain = match self.word(
            s,
            "chain",
            at,
            &["auto", "required", "optional"],
            "must be \"auto\", \"required\" or \"optional\"",
        ) {
            "required" => ChainCheck::Required,
            "optional" => ChainCheck::Optional,
            _ => ChainCheck::Auto,
        };
        ChecksPolicy {
            revocation: self.boolean(s, "revocation", at, true),
            chain,
            require_resource: self.boolean(s, "requireResource", at, true),
            revoked_list: member(s, "revokedList")
                .and_then(|value| self.name(value, "/checks/revokedList")),
        }
    }

    fn rules(&mut self, value: Option<&Json>, default_target: Option<&str>) -> RuleSet {
        let Some(blocks) = value else {
            return RuleSet::default();
        };
        load_blocks(&blocks.to_value(), default_target).unwrap_or_else(|problems| {
            // Problems with no line would leave the policy with no rules and
            // no error.
            if problems.is_empty() {
                self.err("/rules", "cannot be read");
            }
            for (pointer, message) in problems {
                self.err(&pointer, message);
            }
            RuleSet::default()
        })
    }

    fn freshness(&mut self, value: Option<&Json>) -> FreshnessPolicy {
        let at = "/freshness";
        let s = self.obj(
            value,
            at,
            &["defaultTier", "authorityEpochMaxStep", "tiers"],
        );
        let d = FreshnessPolicy::default();
        let not_a_tier = format!("must be one of {}", TIERS.join(", "));
        let default_tier = self.word(s, "defaultTier", at, &TIERS, &not_a_tier);
        let tiers = self.obj(member(s, "tiers"), "/freshness/tiers", &TIERS);
        let routine = self.tier(tiers, "routine", d.routine);
        let sensitive = self.tier(tiers, "sensitive", d.sensitive);
        let critical = self.tier(tiers, "critical", d.critical);
        FreshnessPolicy {
            default_tier: default_tier.into(),
            authority_epoch_max_step: self.integer(
                s,
                "authorityEpochMaxStep",
                at,
                d.authority_epoch_max_step,
                (1, 1_000_000),
            ),
            routine,
            sensitive,
            critical,
        }
    }

    fn tier(&mut self, tiers: &Members, name: &str, base: TierPolicy) -> TierPolicy {
        let at = format!("/freshness/tiers/{name}");
        let s = self.obj(
            member(tiers, name),
            &at,
            &[
                "statusMaxAge",
                "requireSession",
                "trustThreshold",
                "authority",
                "intentSealMaxAge",
            ],
        );
        let trust_threshold = self.number(s, "trustThreshold", &at, base.trust_threshold, 1, false);
        // A setting that a written section leaves out keeps the tier's own.
        let authority = member(s, "authority").map(|value| {
            let at = format!("{at}/authority");
            let a = self.obj(Some(value), &at, &["enforceEpoch", "requireLiveCosign"]);
            let own = base.default_authority;
            AuthorityRule {
                enforce_epoch: self.boolean(a, "enforceEpoch", &at, own.enforce_epoch),
                require_live_cosign: self.boolean(
                    a,
                    "requireLiveCosign",
                    &at,
                    own.require_live_cosign,
                ),
            }
        });
        let intent_seal_max_age = match member(s, "intentSealMaxAge") {
            None | Some(Json::Null) => None,
            Some(_) => Some(self.seconds(s, "intentSealMaxAge", &at, 1, (1, DAY))),
        };
        TierPolicy {
            status_max_age: self.seconds(
                s,
                "statusMaxAge",
                &at,
                base.status_max_age,
                (0, 366 * DAY),
            ),
            // Not written: None, so the tier asks for a live pass whenever the
            // policy names a vitals service, even one added in code after the
            // file was read.
            require_session: member(s, "requireSession")
                .map(|_| self.boolean(s, "requireSession", &at, true)),
            trust_threshold,
            authority,
            intent_seal_max_age,
            default_authority: base.default_authority,
        }
    }

    fn network(&mut self, value: Option<&Json>, replay_store: Option<&str>) -> NetworkPolicy {
        let at = "/network";
        let s = self.obj(
            value,
            at,
            &[
                "replayStore",
                "didResolution",
                "fetchHosts",
                "fetchBudget",
                "allowedHosts",
                "allowedOrigins",
                "workers",
                "maxPending",
                "maxPendingPerHost",
            ],
        );
        let d = NetworkPolicy::default();
        let given = replay_store
            .map(|text| text.trim_matches(py_space))
            .filter(|text| !text.is_empty());
        let store = match (given, member(s, "replayStore")) {
            (Some(text), _) => Some(text),
            (None, None) => Some(d.replay_store.as_str()),
            (None, Some(Json::Text(text))) => Some(text.as_str()),
            (None, Some(_)) => None,
        };
        let replay_store = match store.filter(|text| is_replay_store(text)) {
            Some(text) => text.to_string(),
            None => {
                // The value is never shown: it can hold a password.
                self.err(
                    "/network/replayStore",
                    "must be \"memory\" or a redis://, rediss:// or unix:// URL",
                );
                d.replay_store
            }
        };
        let max_pending_per_host = match member(s, "maxPendingPerHost") {
            None | Some(Json::Null) => None,
            Some(_) => Some(self.integer(s, "maxPendingPerHost", at, 1, (1, 65_536))),
        };
        NetworkPolicy {
            replay_store,
            did_resolution: self.boolean(s, "didResolution", at, d.did_resolution),
            fetch_hosts: self.hosts(s, "fetchHosts", at),
            fetch_budget: self.seconds(s, "fetchBudget", at, d.fetch_budget, (1, 300)),
            allowed_hosts: self.hosts(s, "allowedHosts", at),
            allowed_origins: without_repeats(self.texts(
                s,
                "allowedOrigins",
                at,
                HOSTS_MAX,
                as_a_browser_sends,
                "is not an origin like \"https://app.example.com\"",
            )),
            workers: self.integer(s, "workers", at, d.workers, (1, 256)),
            max_pending: self.integer(s, "maxPending", at, d.max_pending, (1, 65_536)),
            max_pending_per_host,
        }
    }

    fn heartbeat(&mut self, value: Option<&Json>) -> HeartbeatPolicy {
        let at = "/heartbeat";
        let s = self.obj(value, at, &["vitals", "quorum", "client", "vitalsService"]);
        let d = HeartbeatPolicy::default();
        let client_at = "/heartbeat/client";
        let client = self.obj(member(s, "client"), client_at, &["vitals", "interval"]);
        let mut client_vitals = self.string(client, "vitals", client_at, 2048);
        if client_vitals
            .as_ref()
            .is_some_and(|url| !url.starts_with("http://") && !url.starts_with("https://"))
        {
            self.err(
                "/heartbeat/client/vitals",
                "must be an http:// or https:// URL",
            );
            client_vitals = None;
        }
        let client_interval =
            self.seconds(client, "interval", client_at, d.client_interval, (1, DAY));
        let vitals_service = member(s, "vitalsService").map(|value| self.vitals_service(value));
        HeartbeatPolicy {
            trusted_vitals: self.dids(s, "vitals", at, false, 16),
            quorum: self.integer(s, "quorum", at, d.quorum, (1, 16)),
            client_vitals,
            client_interval,
            vitals_service,
        }
    }

    fn vitals_service(&mut self, value: &Json) -> VitalsPolicy {
        let at = "/heartbeat/vitalsService";
        let s = self.obj(
            Some(value),
            at,
            &[
                "agents",
                "acceptAnyDidKey",
                "interval",
                "maxMissed",
                "livePassValidity",
                "requireAudience",
                "quorumMembers",
                "initialTrust",
                "decayLambda",
                "maxTtl",
                "scope",
                "maxRequestAge",
                "requireActionLeafHashes",
            ],
        );
        let d = VitalsPolicy::default();
        let quorum_members = self.dids(s, "quorumMembers", at, false, 16);
        if matches!(member(s, "quorumMembers"), Some(Json::List(items)) if items.len() == 1) {
            self.err(
                "/heartbeat/vitalsService/quorumMembers",
                "must name no vitals services, or 2 to 16",
            );
        }
        let mut scope = Vec::new();
        for (i, item) in self.list(s, "scope", at, 64).iter().enumerate() {
            scope.extend(self.name(item, &format!("{at}/scope/{i}")));
        }
        if matches!(member(s, "scope"), Some(Json::List(items)) if items.is_empty()) {
            self.err(
                "/heartbeat/vitalsService/scope",
                "must name at least one scope",
            );
        }
        if scope.is_empty() {
            scope = d.scope;
        }
        let interval = self.seconds(s, "interval", at, d.interval, (1, DAY));
        let live_pass_validity = self.seconds(
            s,
            "livePassValidity",
            at,
            d.live_pass_validity,
            (1, 30 * DAY),
        );
        if live_pass_validity < interval {
            self.err(
                "/heartbeat/vitalsService/livePassValidity",
                "a live pass must last at least one interval",
            );
        }
        VitalsPolicy {
            agents: self.dids(s, "agents", at, false, 100_000),
            accept_any_did_key: self.boolean(s, "acceptAnyDidKey", at, d.accept_any_did_key),
            interval,
            max_missed: self.integer(s, "maxMissed", at, d.max_missed, (0, 1000)),
            live_pass_validity,
            require_audience: self.boolean(s, "requireAudience", at, d.require_audience),
            quorum_members,
            initial_trust: self.number(s, "initialTrust", at, d.initial_trust, 1, false),
            decay_lambda: self.number(s, "decayLambda", at, d.decay_lambda, 10, true),
            max_ttl: self.seconds(s, "maxTtl", at, d.max_ttl, (1, 30 * DAY)),
            scope,
            max_request_age: self.seconds(s, "maxRequestAge", at, d.max_request_age, (1, DAY)),
            require_action_leaf_hashes: self.boolean(
                s,
                "requireActionLeafHashes",
                at,
                d.require_action_leaf_hashes,
            ),
        }
    }

    fn signing(&mut self, value: Option<&Json>) -> SigningPolicy {
        let at = "/signing";
        let s = self.obj(
            value,
            at,
            &[
                "defaultValidity",
                "maxValidity",
                "hybrid",
                "consent",
                "allowAnyAction",
                "allowGrants",
            ],
        );
        let d = SigningPolicy::default();
        let limits = (1, LIFETIME_LIMIT);
        let default_validity = self.seconds(s, "defaultValidity", at, d.default_validity, limits);
        let max_validity = self.seconds(s, "maxValidity", at, d.max_validity, limits);
        if default_validity > max_validity {
            self.err(
                "/signing/defaultValidity",
                "default validity is longer than the maximum",
            );
        }
        let consent = self.word(
            s,
            "consent",
            at,
            &["never", "first-use", "always"],
            "must be \"never\", \"first-use\" or \"always\"",
        );
        SigningPolicy {
            default_validity,
            max_validity,
            hybrid: self.boolean(s, "hybrid", at, d.hybrid),
            consent: consent.into(),
            allow_any_action: self.boolean(s, "allowAnyAction", at, d.allow_any_action),
            allow_grants: self.boolean(s, "allowGrants", at, d.allow_grants),
        }
    }

    fn robotics(&mut self, value: Option<&Json>) -> RoboticsPolicy {
        let at = "/robotics";
        let s = self.obj(value, at, &["maxInputBytes", "maxItems"]);
        let d = RoboticsPolicy::default();
        let bytes = (1024 * 1024, 1024 * 1024 * 1024);
        let items = (10_000, 50_000_000);
        RoboticsPolicy {
            max_input_bytes: self.ceiling(
                s,
                "maxInputBytes",
                at,
                d.max_input_bytes,
                bytes,
                "bytes",
            ),
            max_items: self.ceiling(s, "maxItems", at, d.max_items, items, "items"),
        }
    }
}

/// The name of the SLH-DSA key type, as a Multikey is decoded.
const SLH: &str = crate::multikey::SLHDSA128;

fn without_repeats(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .into_iter()
        .filter(|item| seen.insert(item.clone()))
        .collect()
}

/// `"90s"`, `"5m"`, `"1h"` or `"30d"` in seconds: up to 9 digits, with no
/// zero in front.
fn duration(value: &Json) -> Option<u64> {
    let Json::Text(text) = value else {
        return None;
    };
    let (digits, size) = [("s", 1), ("m", 60), ("h", 3600), ("d", DAY)]
        .iter()
        .find_map(|(unit, size)| Some((text.strip_suffix(unit)?, size)))?;
    let plain = digits == "0"
        || (digits.len() <= 9
            && !digits.starts_with('0')
            && digits.bytes().all(|b| b.is_ascii_digit()));
    Some(digits.parse::<u64>().ok().filter(|_| plain)? * size)
}

/// The DID a text names, or `None` when it names none. With `root`, a domain
/// name stands for its did:web.
fn did_of(text: &str, root: bool) -> Option<String> {
    if text.is_empty()
        || text.chars().count() > 2048
        || text.chars().any(|c| c == ' ' || !is_printable(c))
    {
        return None;
    }
    if let Some(rest) = text.strip_prefix("did:") {
        let (method, id) = rest.split_once(':')?;
        let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if method.is_empty() || !method.bytes().all(plain) || id.is_empty() {
            return None;
        }
        return normalize_root(text).ok();
    }
    let domain = text.to_lowercase();
    let host = domain.split(':').next().unwrap_or_default();
    if !root || (!host.contains('.') && host != "localhost") {
        return None;
    }
    normalize_root(&domain).ok()
}

/// Letters, digits, dots and dashes, then maybe a port of 1 to 5 digits.
fn is_host(text: &str) -> bool {
    let (name, port) = match text.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (text, None),
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && port.is_none_or(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

/// A web origin or a browser extension's, in small letters, with the port as a
/// browser writes it: left out when it goes without saying. `None` when the
/// text is no origin.
fn as_a_browser_sends(origin: &str) -> Option<String> {
    let (scheme, rest) = origin.split_once("://")?;
    let known = match scheme {
        "http" | "https" => is_host(rest),
        "chrome-extension" => rest.len() == 32 && rest.bytes().all(|b| (b'a'..=b'p').contains(&b)),
        "moz-extension" => is_uuid(rest),
        _ => false,
    };
    if !known {
        return None;
    }
    let rest = rest.to_ascii_lowercase();
    let Some((host, port)) = rest.split_once(':') else {
        return Some(format!("{scheme}://{rest}"));
    };
    let port: u32 = port.parse().ok()?;
    Some(match (scheme, port) {
        ("http", 80) | ("https", 443) => format!("{scheme}://{host}"),
        _ => format!("{scheme}://{host}:{port}"),
    })
}

/// 8, 4, 4, 4 and 12 small hex digits with dashes between.
fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

fn is_replay_store(text: &str) -> bool {
    text == "memory"
        || ["redis://", "rediss://", "unix://"].iter().any(|scheme| {
            text.strip_prefix(scheme)
                .is_some_and(|rest| !rest.is_empty())
        })
}

// -- one JSON request ----------------------------------------------------------

/// The largest policy file read.
const MAX_FILE_BYTES: usize = 1024 * 1024;

/// How deep a `document` in a request may nest. No policy comes near it.
const MAX_DOCUMENT_DEPTH: usize = 256;

const RULES: &[&str] = &[
    "load",
    "allow",
    "check",
    "callersByName",
    "strictestTier",
    "bodyProofs",
];

/// Every policy rule as one JSON request: `{"fn": "load" | "allow" | "check" |
/// "callersByName" | "strictestTier" | "bodyProofs", ...}`.
pub fn rules_json(request: &Value) -> Result<Value> {
    match rule_name(request)? {
        "load" => load_json(request),
        "allow" => allow_json(request),
        "check" => check_json(request),
        "callersByName" => callers_by_name_json(request),
        "strictestTier" => crate::rules::strictest_tier_json(request),
        "bodyProofs" => crate::http_body::body_proofs_json(request),
        _ => unknown_rule(RULES),
    }
}

/// `{"fn": "load", "textB64": bytes of the file | "document": {...},
/// "source", "replayStoreEnv"}` to `{"policy", "text", "errors"}`.
///
/// `policy` has every default filled in, and `text` is the policy as every
/// other rule takes it. Both are null when there is an error. Give the bytes
/// of a file as `textB64`: a `document` is already read, so nobody can say
/// that a key in it was written twice.
fn load_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &["fn", "textB64", "document", "source", "replayStoreEnv"],
    )?;
    let source = text_member(members, "source")?.unwrap_or("<memory>");
    let replay_store = text_member(members, "replayStoreEnv")?;
    let loaded =
        match (members.get("textB64"), members.get("document")) {
            (Some(Value::String(encoded)), None) => {
                let bytes = STANDARD
                    .decode(encoded)
                    .map_err(|_| bad("\"textB64\" must be base64 text"))?;
                if bytes.len() > MAX_FILE_BYTES {
                    Err(vec![format!("{source}: policy file is larger than 1 MiB")])
                } else {
                    load_bytes(&bytes, source, replay_store)
                        .map(|policy| (policy, String::from_utf8_lossy(&bytes).into_owned()))
                }
            }
            (None, Some(document)) if json_nesting_exceeds(document, MAX_DOCUMENT_DEPTH) => Err(
                vec![format!("{source}: nested more than {MAX_DEPTH} levels")],
            ),
            (None, Some(document)) => {
                let text = document.to_string();
                read(text.as_bytes(), source, replay_store, MAX_DOCUMENT_DEPTH)
                    .map(|policy| (policy, text))
            }
            _ => {
                return Err(bad(
                    "\"load\" takes one of \"textB64\" (text) and \"document\"",
                ))
            }
        };
    Ok(match loaded {
        Ok((policy, text)) => json!({ "policy": policy.to_json(), "text": text, "errors": [] }),
        Err(errors) => json!({ "policy": null, "text": null, "errors": errors }),
    })
}

/// The DIDs a policy names one by one, so that what it says of them holds for
/// that one caller: the issuers, the DIDs with a kept key, the roots, the
/// vitals services and every `rules` block but `"*"`; and `also`, the ones a
/// guard names outside the policy (a role mapping, the SPIFFE bindings it
/// keeps). This is the one place that says so, for every guard.
///
/// The verifier takes them as [`crate::decision::DecisionInput::callers_by_name`]:
/// a call by one of them, when it is not the agent the chain's first grant
/// was given to, must carry a post-quantum proof checked with a key this
/// server got for that caller itself. Empty when the policy asks for no
/// post-quantum proof, as then an Ed25519 proof alone says who calls.
fn callers_by_name<'a>(
    post_quantum: bool,
    named: impl Iterator<Item = &'a str>,
    also: &[String],
) -> Vec<String> {
    if !post_quantum {
        return Vec::new();
    }
    let mut out: Vec<String> = named
        .filter(|did| *did != crate::rules::ANY)
        .map(String::from)
        .chain(also.iter().cloned())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn asks_post_quantum(required: bool, suites: &[String]) -> bool {
    required
        || suites
            .iter()
            .any(|suite| suite != crate::data_integrity::CRYPTOSUITE_ID)
}

impl Policy {
    /// The callers this policy names one by one, with the ones the guard
    /// names itself (see [`callers_by_name`]).
    pub fn callers_by_name(&self, also: &[String]) -> Vec<String> {
        let trust = &self.trust;
        let named = trust
            .issuers
            .iter()
            .chain(trust.keys.iter().map(|(did, _)| did))
            .chain(&trust.roots)
            .chain(&self.heartbeat.trusted_vitals)
            .map(String::as_str)
            .chain(self.rules.dids());
        let c = &self.credential;
        callers_by_name(
            asks_post_quantum(c.require_post_quantum, &c.require_suites),
            named,
            also,
        )
    }
}

/// `{"fn": "callersByName", "document": a policy document, "also": [DIDs]}`
/// to `{"dids": [...]}`: [`Policy::callers_by_name`] for a guard that holds
/// its policy itself. Only the members it needs are read, each in the form
/// [`Policy::to_json`] writes; another form is an error.
fn callers_by_name_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "document", "also"])?;
    let document = members
        .get("document")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("\"document\" must be a policy document"))?;
    let list = |value: Option<&Value>, name: &str| match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(all)) => all
            .iter()
            .map(|did| did.as_str().map(String::from))
            .collect::<Option<Vec<String>>>()
            .ok_or_else(|| bad(&format!("\"{name}\" must be a list of text"))),
        Some(_) => Err(bad(&format!("\"{name}\" must be a list of text"))),
    };
    let section = |name: &str| match document.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(section)) => Ok(Some(section)),
        Some(_) => Err(bad(&format!("\"{name}\" must be an object"))),
    };
    let trust = section("trust")?;
    let credential = section("credential")?;
    let heartbeat = section("heartbeat")?;
    let mut named = list(trust.and_then(|t| t.get("issuers")), "issuers")?;
    named.extend(list(trust.and_then(|t| t.get("roots")), "roots")?);
    named.extend(list(heartbeat.and_then(|h| h.get("vitals")), "vitals")?);
    match trust.and_then(|t| t.get("keys")) {
        None | Some(Value::Null) => {}
        Some(Value::Object(keys)) => named.extend(keys.keys().cloned()),
        Some(_) => return Err(bad("\"keys\" must be an object")),
    }
    match document.get("rules") {
        None | Some(Value::Null) => {}
        Some(Value::Array(blocks)) => {
            for block in blocks {
                let did = block.get("did").and_then(Value::as_str);
                named.push(
                    did.ok_or_else(|| bad("a \"rules\" block has no \"did\""))?
                        .into(),
                );
            }
        }
        Some(_) => return Err(bad("\"rules\" must be a list")),
    }
    let required = match credential.and_then(|c| c.get("requirePostQuantum")) {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(bad("\"requirePostQuantum\" must be true or false")),
    };
    let suites = list(
        credential.and_then(|c| c.get("requireSuites")),
        "requireSuites",
    )?;
    let also = list(members.get("also"), "also")?;
    let dids = callers_by_name(
        asks_post_quantum(required, &suites),
        named.iter().map(String::as_str),
        &also,
    );
    Ok(json!({ "dids": dids }))
}

/// `{"fn": "check", "policy": text, "did", "action", "target", "resource",
/// "chain"}` to `{"allow", "reason", "ruleId", "tier"}`. `chain` is the DIDs
/// of the caller's delegation chain, root first; null means it is not known. A
/// policy that does not load is an error, never an answer.
fn check_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn", "policy", "did", "action", "target", "resource", "chain",
        ],
    )?;
    let text = |name: &str| {
        text_member(members, name)?.ok_or_else(|| bad(&format!("\"{name}\" must be text")))
    };
    let chain = match members.get("chain") {
        None | Some(Value::Null) => None,
        Some(Value::Array(dids)) => Some(
            dids.iter()
                .map(|did| did.as_str().map(str::to_string))
                .collect::<Option<Vec<String>>>()
                .ok_or_else(|| bad("\"chain\" must be a list of DIDs"))?,
        ),
        Some(_) => return Err(bad("\"chain\" must be a list of DIDs")),
    };
    let policy = load(text("policy")?, "<memory>").map_err(|errors| bad(&errors.join("\n")))?;
    let decision = policy.rules.check(
        text("did")?,
        text("action")?,
        text("target")?,
        text("resource")?,
        chain.as_deref(),
    );
    Ok(json!({
        "allow": decision.allow,
        "reason": decision.reason,
        "ruleId": decision.rule_id,
        "tier": decision.tier,
    }))
}

fn bad(message: &str) -> CoreError {
    CoreError::Json(message.into())
}

/// A member that is text, or `None` when it is null or not there.
fn text_member<'a>(members: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>> {
    match members.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(bad(&format!("\"{name}\" must be text"))),
    }
}
