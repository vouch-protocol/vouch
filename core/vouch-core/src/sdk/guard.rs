//! `Guard`: may this call run?

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Map, Value};

use super::policy::{no_errors, RevokedList};
use super::replay::{default_replay_store, mark, Marked, ReplayStore, SeenVersions, SEEN_VERSIONS};
use super::{amount_json, guarded, protocol_time, BoxError, PeerCertificate, Policy, PolicyError};
use crate::authority_state::parse_json_no_duplicates;
use crate::did_webvh::is_did_webvh;
use crate::guard::{rules_json, MAX_ROUNDS};
use crate::help::help_for;
use crate::multikey;

// The answer when the guard cannot come to one.
const REASON: &str = "credential did not verify";
const DETAIL: &str = "signature, issuer binding, or validity window failed";
/// The note on a refusal whose audit entry could not be written: the same
/// in every SDK.
const AUDIT_NOTE: &str = "audit_not_written";

/// One call: what is done, and on what.
///
/// ```
/// use vouch_core::sdk::Call;
///
/// let read = Call::new("read_customer", "customers/7");
/// let pay = Call { amount: Some(20.0), ..Call::new("pay", "accounts/7") };
/// # assert!(read.consume && pay.consume);
/// ```
#[derive(Debug, Clone)]
pub struct Call {
    /// The name of the tool or the action.
    pub action: String,
    /// What it acts on. The credential must name exactly this.
    pub resource: String,
    /// The service, when it is not the one the policy names.
    pub target: Option<String>,
    /// How much is at stake, in place of what the rule says: `"routine"`,
    /// `"sensitive"` or `"critical"`.
    pub tier: Option<String>,
    /// What the call really spends, read from its own arguments. The
    /// credential must state the same.
    pub amount: Option<f64>,
    /// Whether the credential is used up. `false` only for something that is
    /// shown many times, such as a badge.
    pub consume: bool,
    /// The live pass that came with the call, or a list of them.
    pub live_pass: Option<Value>,
    /// The session proof that came with a call under a card counted at a
    /// vitals service: the call credential signed again by the session key
    /// its job pass names. The job pass goes in [`Self::live_pass`].
    pub session_proof: Option<Value>,
    /// The caller's workload, as your server read it from its mTLS
    /// certificate. A guard with no [`SpiffeBindings`] refuses a call that
    /// has one.
    pub peer_spiffe_id: Option<String>,
    /// A `VouchSpiffeBinding` that came with the call.
    pub spiffe_binding: Option<Value>,
    /// The client certificate the caller's TLS connection showed, in DER,
    /// leaf first. When it is set, or the guard reads certificates with
    /// [`GuardOptions::peer_certificate`], the caller's workload comes from it
    /// alone, and [`Self::peer_spiffe_id`] is ignored.
    pub peer_certificate: Option<Vec<Vec<u8>>>,
    /// The call's arguments, as one JSON object. A call under a job card
    /// needs them: the card's lines are checked against them, and its
    /// credential signs their hash as the resource. [`Guard::check_call`]
    /// fills them in from the signed call.
    pub arguments: Option<Value>,
    /// The DIDs your own code gives something to, outside the policy (a role
    /// for one DID, say). The guard checks a call by one of them as it does
    /// one by a DID its policy names.
    pub callers_by_name: Vec<String>,
}

impl Call {
    pub fn new(action: impl Into<String>, resource: impl Into<String>) -> Self {
        Call {
            action: action.into(),
            resource: resource.into(),
            target: None,
            tier: None,
            amount: None,
            consume: true,
            live_pass: None,
            session_proof: None,
            peer_spiffe_id: None,
            spiffe_binding: None,
            peer_certificate: None,
            arguments: None,
            callers_by_name: Vec::new(),
        }
    }

    /// The call as the core takes it.
    fn to_json(&self) -> Value {
        let mut call = json!({
            "action": self.action, "resource": self.resource, "consume": self.consume,
        });
        for (name, value) in [("target", &self.target), ("tier", &self.tier)] {
            if let Some(value) = value {
                call[name] = value.as_str().into();
            }
        }
        if let Some(amount) = self.amount {
            // An amount that is no number is null, which the core refuses.
            call["amount"] = amount_json(amount).unwrap_or(Value::Null);
        }
        if let Some(live_pass) = &self.live_pass {
            call["livePass"] = live_pass.clone();
        }
        if let Some(proof) = &self.session_proof {
            call["sessionProof"] = proof.clone();
        }
        if let Some(peer) = &self.peer_spiffe_id {
            call["peerSpiffeId"] = peer.as_str().into();
        }
        if let Some(binding) = &self.spiffe_binding {
            call["spiffeBinding"] = binding.clone();
        }
        if !self.callers_by_name.is_empty() {
            call["callersByName"] = json!(self.callers_by_name);
        }
        call
    }
}

/// How a tool is guarded, for [`Guard::check_tool_call_with`].
#[derive(Debug, Clone, Default)]
pub struct ToolOptions<'a> {
    /// What the call acts on, made from its arguments, such as
    /// `"reports/{path}"`. Without it, a credential is for exactly these
    /// arguments.
    pub resource: Option<&'a str>,
    /// The argument that holds what the call spends, such as `"cost"`.
    pub amount: Option<&'a str>,
    /// The tool's `inputSchema`, as your server publishes it. The guard reads
    /// the defaults in it, and which arguments the tool takes.
    pub input_schema: Option<Value>,
    /// The value of each argument that a caller may leave out, when you have no
    /// `input_schema`. Give one of the two.
    pub schema_defaults: Map<String, Value>,
    /// The client certificate the caller's TLS connection showed, in DER,
    /// leaf first, for [`GuardOptions::peer_certificate`].
    pub peer_certificate: Option<&'a [Vec<u8>]>,
}

/// The guard's answer for one call.
#[must_use]
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct Decision {
    /// Whether the call may run.
    pub allowed: bool,
    /// Why not, in fixed words.
    pub reason: Option<String>,
    /// More about the reason. It may quote a short part of what was sent.
    pub detail: Option<String>,
    /// What the caller can do next, in plain words. Safe to send back.
    pub help: Option<String>,
    /// A fixed code for the reason, for a program to read.
    pub code: Option<String>,
    /// For your own log only, never for the caller.
    pub note: Option<String>,
    /// Who the credential says signed it.
    pub issuer: Option<String>,
    /// The rule that allowed it, when the rule has a name.
    pub rule_id: Option<String>,
    /// How much was at stake.
    pub tier: Option<String>,
    /// Who signed what, and for how long. Only for a credential that verified.
    pub passport: Option<Value>,
    /// The arguments that were checked. Run the tool with these. Only for an
    /// allowed [`Guard::check_tool_call`].
    pub arguments: Option<Value>,
}

/// A decision, and its line for the log. Or why there is none.
type Answer = Result<(Decision, Option<String>), String>;

/// What the tool says it spends, when it is asked.
type Amount<'a> = &'a dyn Fn() -> Option<f64>;
type SpanHook = Box<dyn Fn(&Value) + Send + Sync>;
/// A check of this program's own that runs after every other check passed and
/// before the credential is marked used. `Some` refuses.
type LastCheck<'a> = &'a dyn Fn(&Decision) -> Option<Decision>;
/// What a call uses up, such as one of a task grant's calls, taken as the
/// very last step of a call every other check let through: after the mark
/// and every late check. A call refused earlier takes nothing. `Some` refuses.
pub(super) type TakeLast<'a> = &'a dyn Fn() -> Option<Decision>;

/// A credential is used up unless the call says `"consume": false`.
fn true_unless_false(call: &Value) -> bool {
    call["consume"] != false
}

impl Decision {
    /// Read a decision of the core. Anything else is no decision.
    fn read(answer: Option<&Value>) -> Answer {
        let read = || {
            let answer = answer?.as_object()?;
            let text = |name: &str| match answer.get(name) {
                None | Some(Value::Null) => Some(None),
                Some(Value::String(text)) => Some(Some(text.clone())),
                Some(_) => None,
            };
            let decision = Decision {
                // The one place where a yes is made.
                allowed: answer.get("allowed")?.as_bool()?,
                reason: text("reason")?,
                detail: text("detail")?,
                help: text("help")?,
                code: text("code")?,
                note: text("note")?,
                issuer: text("issuer")?,
                rule_id: text("ruleId")?,
                tier: text("tier")?,
                passport: answer.get("passport").filter(|p| !p.is_null()).cloned(),
                arguments: None,
            };
            Some((decision, text("log")?))
        };
        read().ok_or_else(|| "the core gave no decision".into())
    }

    /// A refusal this program makes itself, with the help the core has for it.
    pub(super) fn denied(reason: &str, detail: Option<&str>, note: Option<String>) -> Self {
        Decision {
            reason: Some(reason.into()),
            detail: detail.map(Into::into),
            help: help_for(reason, detail).map(Into::into),
            code: crate::help::code_for(reason, detail).map(Into::into),
            note,
            ..Decision::refused("")
        }
    }

    fn log_line(&self) -> String {
        let text = |value: &Option<String>| {
            // One line in the log stays one line.
            let value = value.as_deref().unwrap_or("-");
            value.replace(char::is_control, " ")
        };
        format!(
            "DENY   {}  -  -  {} ({}) [{}]",
            text(&self.issuer),
            text(&self.reason),
            text(&self.detail),
            text(&self.note),
        )
    }

    /// The refusal when there is no answer. `note` says why.
    fn refused(note: &str) -> Self {
        Decision {
            allowed: false,
            reason: Some(REASON.into()),
            detail: Some(DETAIL.into()),
            help: help_for(REASON, Some(DETAIL)).map(Into::into),
            code: None,
            note: Some(note.into()),
            issuer: None,
            rule_id: None,
            tier: None,
            passport: None,
            arguments: None,
        }
    }
}

/// A call that was refused, from [`Guard::run`]. It is safe to send back.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// Why, in fixed words.
    pub reason: String,
    /// What the caller can do next, in plain words.
    pub help: Option<String>,
    /// A fixed code for the reason, for a program to read.
    pub code: Option<String>,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for Refused {}

type Fetch = Box<dyn Fn(&str) -> Result<Value, BoxError> + Send + Sync>;
type Clock = Box<dyn Fn() -> SystemTime + Send + Sync>;
type Log = Box<dyn Fn(&str) + Send + Sync>;
type Core = Box<dyn Fn(&Value) -> crate::Result<Value> + Send + Sync>;

/// What a [`Guard`] uses from your program. All of it is optional.
///
/// The guard fetches nothing itself. Give it a function, and it asks for what
/// a call needs, and only after the policy accepted who signed. When a fetch
/// fails, or there is no function for it, the call is refused. Your function
/// sets its own time limit, and does not follow a redirect to another host.
///
/// ```
/// use vouch_core::sdk::{Guard, GuardOptions, Rules};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let options = GuardOptions::new()
///     .revocation_registry(|did| Ok(did == "did:web:rogue.example"))
///     .log(|line| println!("{line}"));
/// let rules = Rules::new("crm").trusted_root("did:web:boss.example");
/// let gate = Guard::with_options(rules.allow("read_customer", "customers/**")?, options)?;
/// # drop(gate);
/// # Ok(())
/// # }
/// ```
#[derive(Default)]
pub struct GuardOptions {
    audit: Option<Audit>,
    replay_store: Option<Arc<dyn ReplayStore>>,
    /// How to get each kind of thing that the core can ask for.
    fetch: Vec<(&'static str, Fetch)>,
    escrow_key: Option<String>,
    clock: Option<Clock>,
    log: Option<Log>,
    spiffe: Option<SpiffeBindings>,
    peer_certificate: Option<PeerCertificate>,
    span: Option<SpanHook>,
    /// Refused issuers a span may name.
    partners: Vec<String>,
    /// Where calls under a job card are counted.
    job_store: Option<Arc<dyn super::job_store::JobStore>>,
}

impl GuardOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Where used credentials are remembered. Without it, every guard in this
    /// program shares [`default_replay_store`].
    pub fn replay_store(mut self, store: impl ReplayStore + 'static) -> Self {
        self.replay_store = Some(Arc::new(store));
        self
    }

    fn fetch<T: Into<Value>>(
        mut self,
        kind: &'static str,
        fetch: impl Fn(&str) -> Result<T, BoxError> + Send + Sync + 'static,
    ) -> Self {
        self.fetch.retain(|(k, _)| *k != kind);
        self.fetch
            .push((kind, Box::new(move |name| fetch(name).map(Into::into))));
        self
    }

    /// Get the DID document of a did:web DID, as JSON text.
    pub fn fetch_document(
        self,
        fetch: impl Fn(&str) -> Result<String, BoxError> + Send + Sync + 'static,
    ) -> Self {
        self.fetch("documents", fetch)
    }

    /// Get the log (`did.jsonl`) of a did:webvh DID, as text.
    pub fn fetch_did_log(
        self,
        fetch: impl Fn(&str) -> Result<String, BoxError> + Send + Sync + 'static,
    ) -> Self {
        self.fetch("logs", fetch)
    }

    /// Get the status list at a web address, as JSON text. It says which
    /// credentials were cancelled.
    pub fn fetch_status_list(
        self,
        fetch: impl Fn(&str) -> Result<String, BoxError> + Send + Sync + 'static,
    ) -> Self {
        self.fetch("statusLists", fetch)
    }

    /// Get what the authority last said about a DID, as JSON.
    pub fn authority_source(
        self,
        ask: impl Fn(&str) -> Result<Value, BoxError> + Send + Sync + 'static,
    ) -> Self {
        self.fetch("authority", ask)
    }

    /// Get the authority epoch of a DID, by the DID of each authority that
    /// says one. The guard leaves out an authority that this server revoked.
    pub fn epochs(
        self,
        ask: impl Fn(&str) -> Result<BTreeMap<String, u64>, BoxError> + Send + Sync + 'static,
    ) -> Self {
        self.fetch("epochs", move |did| Ok(json!({"by": ask(did)?})))
    }

    /// Get the time of a DID's last heartbeat, such as
    /// `2026-12-01T10:00:00Z`. `None` when there was none.
    pub fn last_pulse(
        self,
        ask: impl Fn(&str) -> Result<Option<String>, BoxError> + Send + Sync + 'static,
    ) -> Self {
        self.fetch("lastPulse", move |did| Ok(json!({"at": ask(did)?})))
    }

    /// The Ed25519 public key of the escrow that keeps sealed reasons.
    pub fn escrow_key(mut self, public_key: &[u8; 32]) -> Self {
        self.escrow_key = multikey::encode_ed25519_public(public_key).ok();
        self
    }

    /// Ask a DID revocation registry whether a DID is revoked. The guard asks
    /// about the signer, and about who gave and who got each grant. An error
    /// refuses the call: not knowing is not a no. See [`RevocationRegistry`].
    pub fn revocation_registry(
        self,
        ask: impl Fn(&str) -> Result<bool, BoxError> + Send + Sync + 'static,
    ) -> Self {
        self.fetch("registry", ask)
    }

    /// Check each grant of a chain against these authority epochs.
    pub fn authority_epochs(self, epochs: Arc<AuthorityEpochs>) -> Self {
        self.fetch("epochs", move |did| Ok(json!({"by": epochs.said(did)})))
    }

    /// Check which workload calls, against these bindings.
    pub fn spiffe(mut self, bindings: SpiffeBindings) -> Self {
        self.spiffe = Some(bindings);
        self
    }

    /// Read each caller's workload from its client certificate
    /// ([`Call::peer_certificate`]), as your TLS layer gives it. A certificate
    /// that does not pass gives no workload, so the call is refused. It needs
    /// [`Self::spiffe`].
    pub fn peer_certificate(mut self, reader: PeerCertificate) -> Self {
        self.peer_certificate = Some(reader);
        self
    }

    /// Count calls under a job card in this store, such as a
    /// [`MemoryJobStore`](super::MemoryJobStore) in an `Arc` that every guard
    /// in the program shares. Without it, the guard counts in the folder
    /// store the card names, under `$VOUCH_DIR/jobs`, which every guard on
    /// the computer shares (with the `revoked-file` feature; without it, a
    /// call under a card is refused).
    pub fn job_store(mut self, store: Arc<dyn super::job_store::JobStore>) -> Self {
        self.job_store = Some(store);
        self
    }

    /// Take one span for each decision, to put on your tracer: `{"name",
    /// "attributes", "events"}`. `partners` are the DIDs whose refusals the
    /// span may name.
    pub fn on_span(
        mut self,
        partners: &[&str],
        hook: impl Fn(&Value) + Send + Sync + 'static,
    ) -> Self {
        self.partners = partners.iter().map(|d| d.to_string()).collect();
        self.span = Some(Box::new(hook));
        self
    }

    /// Tell the time. Without it, the computer's clock does.
    pub fn clock(mut self, clock: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.clock = Some(Box::new(clock));
        self
    }

    /// Take one line for each decision. Without it, nothing is logged. The
    /// guard's own notes, such as where it records, go to standard error.
    pub fn log(mut self, log: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.log = Some(Box::new(log));
        self
    }

    /// Where the guard records its decisions. It wins over the policy's
    /// `"audit"`. Without it, the guard records in `vouch-audit.jsonl` next
    /// to the policy file (or in the current folder), as the policy says.
    ///
    /// ```no_run
    /// use vouch_core::sdk::{Audit, GuardOptions};
    ///
    /// let off = GuardOptions::new().audit(Audit::off());
    /// let strict = GuardOptions::new().audit(Audit::file("logs/audit.jsonl").required());
    /// ```
    pub fn audit(mut self, audit: Audit) -> Self {
        self.audit = Some(audit);
        self
    }
}

/// Where a [`Guard`] records each decision, set in code (new in 5.0.0).
///
/// By default a guard writes one entry for each decision, allowed or
/// refused, to `vouch-audit.jsonl` next to the policy file, before its
/// answer goes back. Read it with `vouch history <DID>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Audit {
    off: bool,
    file: Option<std::path::PathBuf>,
    required: bool,
}

impl Audit {
    /// Record nothing.
    pub fn off() -> Self {
        Audit {
            off: true,
            ..Audit::default()
        }
    }

    /// Record in this file. A guard whose named file cannot be written does
    /// not start.
    pub fn file(path: impl Into<std::path::PathBuf>) -> Self {
        Audit {
            file: Some(path.into()),
            ..Audit::default()
        }
    }

    /// Refuse a call whose entry could not be written (`audit not written`).
    pub fn required(mut self) -> Self {
        self.off = false;
        self.required = true;
        self
    }

    /// The setting as the core reads it.
    fn given(&self) -> Value {
        if self.off {
            return json!(false);
        }
        let mut given = Map::new();
        if let Some(file) = &self.file {
            given.insert("file".into(), json!(file.display().to_string()));
        }
        if self.required {
            given.insert("required".into(), json!(true));
        }
        Value::Object(given)
    }
}

/// The fixed words of [`Decision::reason`], the same in every Vouch Protocol SDK.
pub struct GuardReason;

impl GuardReason {
    /// `no credential`.
    pub const NO_CREDENTIAL: &'static str = crate::guard::REASON_NO_CREDENTIAL;
    /// `not readable`.
    pub const NOT_READABLE: &'static str = crate::guard::REASON_NOT_READABLE;
    /// `body too large`.
    pub const BODY_TOO_LARGE: &'static str = crate::guard::REASON_BODY_TOO_LARGE;
    /// `untrusted issuer`.
    pub const UNTRUSTED_ISSUER: &'static str = crate::guard::REASON_UNTRUSTED_ISSUER;
    /// `did not verify`.
    pub const DID_NOT_VERIFY: &'static str = crate::guard::REASON_DID_NOT_VERIFY;
    /// `mismatch`.
    pub const MISMATCH: &'static str = crate::guard::REASON_MISMATCH;
    /// `already used`.
    pub const ALREADY_USED: &'static str = crate::guard::REASON_ALREADY_USED;
    /// `revoked`.
    pub const REVOKED: &'static str = crate::guard::REASON_REVOKED;
    /// `suspended`.
    pub const SUSPENDED: &'static str = crate::guard::REASON_SUSPENDED;
    /// `status unavailable`.
    pub const STATUS_UNAVAILABLE: &'static str = crate::guard::REASON_STATUS_UNAVAILABLE;
    /// `grant revoked`.
    pub const GRANT_REVOKED: &'static str = crate::guard::REASON_GRANT_REVOKED;
    /// `grant suspended`.
    pub const GRANT_SUSPENDED: &'static str = crate::guard::REASON_GRANT_SUSPENDED;
    /// `grant status unavailable`.
    pub const GRANT_STATUS_UNAVAILABLE: &'static str =
        crate::guard::REASON_GRANT_STATUS_UNAVAILABLE;
    /// `not protected`.
    pub const NOT_PROTECTED: &'static str = crate::guard::REASON_NOT_PROTECTED;
    /// `busy`.
    pub const BUSY: &'static str = crate::guard::REASON_BUSY;
    /// `busy issuer`.
    pub const BUSY_ISSUER: &'static str = crate::guard::REASON_BUSY_ISSUER;
    /// `no session`.
    pub const NO_SESSION: &'static str = crate::guard::REASON_NO_SESSION;
    /// `low trust`.
    pub const LOW_TRUST: &'static str = crate::guard::REASON_LOW_TRUST;
    /// `authority`.
    pub const AUTHORITY: &'static str = crate::guard::REASON_AUTHORITY;
    /// `intent`.
    pub const INTENT: &'static str = crate::guard::REASON_INTENT;
    /// `audit not written`.
    pub const AUDIT_NOT_WRITTEN: &'static str = crate::guard_audit::REASON_AUDIT_NOT_WRITTEN;
    /// `unknown did`.
    pub const UNKNOWN_DID: &'static str = crate::rules::REASON_UNKNOWN_DID;
    /// `no matching rule`.
    pub const NO_MATCHING_RULE: &'static str = crate::rules::REASON_NO_MATCHING_RULE;
    /// `resource outside scope`.
    pub const RESOURCE_OUTSIDE_SCOPE: &'static str = crate::rules::REASON_RESOURCE_OUTSIDE_SCOPE;
    /// `invalid resource`.
    pub const INVALID_RESOURCE: &'static str = crate::rules::REASON_INVALID_RESOURCE;
    /// `malformed rules`.
    pub const MALFORMED_RULES: &'static str = crate::rules::REASON_MALFORMED_RULES;

    /// Every reason a guard can give.
    pub const ALL: &'static [&'static str] = crate::guard::REASONS;
}

/// Where a running guard records.
#[derive(Debug, Clone)]
struct Recording {
    path: String,
    required: bool,
    policy_id: String,
    /// False when the default place could not be written at start: the
    /// guard then serves without recording.
    on: bool,
}

mod extras;
mod http;
pub use extras::{
    AuthorityEpochs, HasuraResponse, HasuraWebhook, MemoryRevocationStore, RevocationRegistry,
    RevocationStore, SpiffeBindings,
};
pub use http::{HttpCall, HttpDecision, HttpGuard, HttpRoute};

/// Decides whether a call may run, by one policy.
///
/// Nothing is allowed unless a rule allows it, and every error is a no.
///
/// ```
/// use serde_json::json;
/// use vouch_core::multikey::{encode_ed25519_public, encode_mldsa_public};
/// use vouch_core::sdk::{AgentIdentity, Call, Guard, Rules};
///
/// # fn read_customer(id: u32) -> String { format!("customer {id}") }
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # std::env::set_current_dir(std::env::temp_dir())?; // for the audit file
/// let boss = AgentIdentity::create()?;
/// // The boss signs with an Ed25519 key and an ML-DSA key. A did:key names
/// // only the Ed25519 key, so the policy pins the ML-DSA key beside it.
/// let mldsa = boss.mldsa_public_key().ok_or("no ML-DSA key")?;
/// let keys = json!({boss.did(): {
///     "ed25519": encode_ed25519_public(&boss.public_key())?,
///     "mldsa": encode_mldsa_public(&mldsa)?,
/// }});
/// let policy = json!({"version": 1, "target": "crm", "trust": {"roots": [boss.did()], "keys": keys}});
/// let rules = Rules::from_json(&policy.to_string())?;
/// let gate = Guard::new(rules.allow("read_customer", "customers/**")?)?;
///
/// let credential = boss.sign("read_customer", "crm", "customers/7")?;
/// let call = Call::new("read_customer", "customers/7");
/// let row = gate.run(&credential, &call, || read_customer(7))?;
/// assert_eq!(row, "customer 7");
///
/// // The same credential again: the function does not run.
/// let refused = gate.run(&credential, &call, || read_customer(7)).unwrap_err();
/// assert_eq!(refused.reason, "credential already used");
/// println!("{}", refused.help.unwrap_or_default()); // what to do next
/// # Ok(())
/// # }
/// ```
pub struct Guard {
    policy: Policy,
    store: Arc<dyn ReplayStore>,
    revoked: Option<RevokedList>,
    recording: Option<Recording>,
    seen: &'static SeenVersions,
    options: GuardOptions,
    core: Core,
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guard")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl Guard {
    /// A guard for a [`Policy`], or for [`Rules`](super::Rules) written in
    /// code. A policy that cannot protect anything is an error.
    pub fn new<P>(policy: P) -> Result<Self, PolicyError>
    where
        P: TryInto<Policy>,
        PolicyError: From<P::Error>,
    {
        Self::with_options(policy, GuardOptions::new())
    }

    /// [`Self::new`], with functions of yours.
    ///
    /// ```no_run
    /// use vouch_core::sdk::{Guard, GuardOptions, Policy};
    ///
    /// # fn https_get(url: &str) -> Result<String, std::io::Error> { unimplemented!() }
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let options = GuardOptions::new()
    ///     .fetch_status_list(|url| Ok(https_get(url)?))
    ///     .log(|line| eprintln!("{line}"));
    /// let gate = Guard::with_options(Policy::load()?, options)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_options<P>(policy: P, options: GuardOptions) -> Result<Self, PolicyError>
    where
        P: TryInto<Policy>,
        PolicyError: From<P::Error>,
    {
        Self::start(policy.try_into()?, options, Box::new(rules_json))
    }

    fn start(policy: Policy, options: GuardOptions, core: Core) -> Result<Self, PolicyError> {
        // What is read would be of no use, and a call would run whatever
        // workspace it came from.
        if options.peer_certificate.is_some() && options.spiffe.is_none() {
            return Err(PolicyError::new(
                "peer_certificate says which workspace a call comes from, and the guard does not \
                 check it. Say which workspace each agent may call from: \
                 GuardOptions::new().spiffe(SpiffeBindings::from_file(\"bindings.json\"))",
            ));
        }
        let store: Arc<dyn ReplayStore> = match &options.replay_store {
            Some(store) => store.clone(),
            None if policy.read.network.replay_store == "memory" => default_replay_store(),
            None => {
                return Err(PolicyError::new(
                    "network.replayStore names a shared store. Give the guard your client for \
                     it: GuardOptions::new().replay_store(store)",
                ))
            }
        };
        let recording = start_recording(&policy, &options)?;
        let guard = Guard {
            revoked: RevokedList::of(&policy)?,
            recording,
            policy,
            store,
            seen: &SEEN_VERSIONS,
            options,
            core,
        };
        let roots = guard.policy.read.trust.chain_roots();
        for root in roots.iter().filter(|did| is_did_webvh(did)) {
            guard.seen.root(root).map_err(PolicyError::new)?;
        }
        let answer = (guard.core)(&json!({
            "fn": "start",
            "policy": guard.policy.text,
            "revokedList": guard.revoked_list()?,
            "can": guard.can(),
            "workspace": guard.workspace()?,
        }))
        .map_err(|e| PolicyError::new(e.to_string()))?;
        no_errors(&answer)?;
        if let Some(text) = answer["say"]["text"].as_str() {
            say_to(text);
        }
        match answer.get("errors") {
            Some(_) => Ok(guard),
            None => Err(PolicyError::new("the policy cannot be used")),
        }
    }

    /// The policy this guard decides with.
    pub(super) fn policy_used(&self) -> &Policy {
        &self.policy
    }

    /// The file this guard records each decision in. None when recording is
    /// off.
    pub fn audit_path(&self) -> Option<&std::path::Path> {
        self.recording
            .as_ref()
            .map(|recording| std::path::Path::new(recording.path.as_str()))
    }

    /// The whole path of the revoked list this guard reads, if it has one.
    pub(super) fn revoked_list_path(&self) -> Option<std::path::PathBuf> {
        self.revoked.as_ref().map(RevokedList::path)
    }

    /// Remember the versions of did:webvh logs that the core accepted.
    fn keep_seen(&self, step: &Value) -> Result<(), &'static str> {
        const UNREADABLE: &str = "the core did not say which versions it saw";
        for (did, version) in step["seen"].as_object().ok_or(UNREADABLE)? {
            self.seen.keep(did, version.as_str().ok_or(UNREADABLE)?)?;
        }
        Ok(())
    }

    /// Whether this call may run with this credential. `credential` is the
    /// text that came with the call, and empty when none did.
    pub fn check(&self, credential: &str, call: &Call) -> Decision {
        self.check_after(credential, call, Before::default())
    }

    /// [`Self::check`], for a call that another guard of the same tool let
    /// through a moment ago with this very credential.
    pub(super) fn check_after(&self, credential: &str, call: &Call, before: Before) -> Decision {
        let arguments = call.arguments.clone();
        let call = self.call_json(call);
        self.spanned("function", &call, || {
            let input = json!({"credential": credential, "call": call});
            let input = self.with_job(input, arguments.as_ref());
            self.decide_with(input, true_unless_false(&call), None, None, before)
        })
    }

    /// Where this guard marks a credential and counts a call.
    pub(super) fn places(&self) -> Places {
        Places {
            replay: self.store.place(),
            jobs: self
                .options
                .job_store
                .as_ref()
                .map(|s| Arc::as_ptr(s).cast()),
        }
    }

    /// What the guards at these places did for this one. Without a store of
    /// their own, two guards count in the same folder store.
    pub(super) fn before(&self, let_through: &[Places]) -> Before {
        let own = self.places();
        Before {
            marked: let_through.iter().any(|p| p.replay == own.replay),
            counted: let_through.iter().any(|p| p.jobs == own.jobs),
        }
    }

    /// [`Self::check`] for a call whose amount only your tool can say.
    /// `amount` is asked once every other check passed, so a refused call
    /// asks for nothing. `None` refuses the call.
    pub fn check_with_amount(
        &self,
        credential: &str,
        call: &Call,
        amount: impl Fn() -> Option<f64>,
    ) -> Decision {
        let arguments = call.arguments.clone();
        let mut call = self.call_json(call);
        if let Some(call) = call.as_object_mut() {
            call.remove("amount");
        }
        self.spanned("function", &call, || {
            let input = json!({"credential": credential, "call": call});
            let input = self.with_job(input, arguments.as_ref());
            self.decide_input(input, true_unless_false(&call), Some(&amount))
        })
    }

    /// The call as the core takes it, with the workload taken from the
    /// certificate whenever one can be involved: then an ID your code passed
    /// in never counts.
    fn call_json(&self, call: &Call) -> Value {
        let mut json = call.to_json();
        self.read_peer(&mut json, call.peer_certificate.as_deref());
        json
    }

    fn read_peer(&self, call: &mut Value, chain: Option<&[Vec<u8>]>) {
        let reader = self.options.peer_certificate.as_ref();
        if reader.is_none() && chain.is_none() {
            return;
        }
        let Some(call) = call.as_object_mut() else {
            return;
        };
        call.remove("peerSpiffeId");
        if let Some(id) = reader
            .zip(chain)
            .and_then(|(r, c)| r.read_or_none_at(c, self.now()))
        {
            call.insert("peerSpiffeId".into(), id.into());
        }
    }

    /// Run `then` when the call may run, and only then.
    pub fn run<T>(
        &self,
        credential: &str,
        call: &Call,
        then: impl FnOnce() -> T,
    ) -> Result<T, Refused> {
        let decision = self.check(credential, call);
        if decision.allowed {
            return Ok(then());
        }
        Err(Refused {
            reason: decision.reason.unwrap_or_else(|| REASON.into()),
            help: decision.help,
            code: decision.code,
        })
    }

    /// Whether an MCP `tools/call` may run. `params_json` is its `params`, as
    /// JSON text, with the credential in `_meta`. The credential is for exactly
    /// these arguments.
    ///
    /// Run the tool with the [`arguments`](Decision::arguments) of the answer.
    ///
    /// ```
    /// use vouch_core::sdk::{AgentIdentity, Guard, Rules};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let agent = AgentIdentity::create()?;
    /// let rules = Rules::new("crm").trusted_root(agent.did());
    /// let gate = Guard::new(rules.allow("read_customer", "customers/**")?)?;
    /// // A call with no credential is refused.
    /// let params = r#"{"name": "read_customer", "arguments": {"id": 7}}"#;
    /// assert!(!gate.check_tool_call(params).allowed);
    /// # Ok(())
    /// # }
    /// ```
    pub fn check_tool_call(&self, params_json: &str) -> Decision {
        self.check_tool_call_with(params_json, ToolOptions::default())
    }

    /// [`Self::check_tool_call`], and what the tool acts on.
    ///
    /// ```
    /// use serde_json::json;
    /// use vouch_core::multikey::{encode_ed25519_public, encode_mldsa_public};
    /// use vouch_core::sdk::{AgentIdentity, Guard, Rules, ToolOptions};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # std::env::set_current_dir(std::env::temp_dir())?; // for the audit file
    /// let agent = AgentIdentity::create()?;
    /// // A did:key names only the Ed25519 key, so the policy pins the ML-DSA key.
    /// let mldsa = agent.mldsa_public_key().ok_or("no ML-DSA key")?;
    /// let keys = json!({agent.did(): {
    ///     "ed25519": encode_ed25519_public(&agent.public_key())?,
    ///     "mldsa": encode_mldsa_public(&mldsa)?,
    /// }});
    /// let policy = json!({"version": 1, "target": "crm", "trust": {"roots": [agent.did()], "keys": keys}});
    /// let rules = Rules::from_json(&policy.to_string())?;
    /// let gate = Guard::new(rules.allow("read_customer", "customers/**")?)?;
    ///
    /// let credential = agent.sign("read_customer", "crm", "customers/7")?;
    /// let params = serde_json::json!({
    ///     "name": "read_customer",
    ///     "arguments": {"id": 7},
    ///     "_meta": {"com.vouch-protocol/credential": credential},
    /// });
    /// let tool = ToolOptions { resource: Some("customers/{id}"), ..Default::default() };
    /// let decision = gate.check_tool_call_with(&params.to_string(), tool);
    ///
    /// assert!(decision.allowed);
    /// assert_eq!(decision.arguments.unwrap()["id"], 7);
    /// # Ok(())
    /// # }
    /// ```
    pub fn check_tool_call_with(&self, params_json: &str, tool: ToolOptions) -> Decision {
        const UNREADABLE: &str = "the tool call cannot be read";
        // The call as the trail shows it: never its arguments.
        self.spanned_seen("mcp", &Value::Null, |seen| {
            let params = parse_json_no_duplicates(params_json).map_err(|_| UNREADABLE)?;
            let asked = (self.core)(&json!({
                "fn": "toolCall",
                "params": params,
                "resource": tool.resource,
                "amount": tool.amount,
                "inputSchema": tool.input_schema,
                "schemaDefaults": tool.schema_defaults,
            }))
            .map_err(|e| format!("{UNREADABLE}: {e}"))?;
            let credential = match &asked["credential"] {
                Value::Null => "",
                Value::String(text) => text,
                _ => Err(UNREADABLE)?,
            };
            if !asked["call"].is_object() || !asked["arguments"].is_object() {
                Err(UNREADABLE)?;
            }
            let mut call = asked["call"].clone();
            self.read_peer(&mut call, tool.peer_certificate);
            *seen = shown_call(&call);
            // A job call may sign the arguments as the tool gets them, or as
            // they were sent: the job step reads the ones it signed.
            let mut sent = params["arguments"].clone();
            if let Some(sent) = sent.as_object_mut() {
                sent.shift_remove("credential");
            }
            let signed = job_call(credential, &mut call, [&asked["arguments"], &sent]);
            let input = json!({"credential": credential, "call": call});
            let input = self.with_job(input, Some(&signed));
            let (mut decision, line) = self.decide_input(input, true_unless_false(&call), None)?;
            if decision.allowed {
                decision.arguments = Some(asked["arguments"].clone());
            }
            Ok((decision, line))
        })
    }

    /// Write the decision to the trail, before it goes back. When the policy
    /// requires an entry and it could not be written, the answer is the
    /// refusal, and the line to log for it.
    #[allow(clippy::result_large_err)]
    fn recorded(&self, call: &Value, decision: Decision) -> Result<Decision, (Decision, String)> {
        let Some(recording) = self.recording.as_ref().filter(|r| r.on || r.required) else {
            return Ok(decision);
        };
        let request = || {
            json!({
                "fn": "record",
                "path": recording.path,
                "now": protocol_time(self.now()),
                "policyId": recording.policy_id,
                "call": call,
                "decision": {
                    "allowed": decision.allowed,
                    "reason": decision.reason,
                    "code": decision.code,
                    "issuer": decision.issuer,
                    "ruleId": decision.rule_id,
                    "passport": decision.passport,
                },
            })
        };
        // A clock or a writer that fails is an entry not written.
        let answer = guarded(|| crate::guard_audit::rules_json(&request()).ok()).flatten();
        let written = answer.as_ref().is_some_and(|a| a["written"] == true);
        if let Some(say) = answer.as_ref().and_then(|a| a["say"]["text"].as_str()) {
            self.say(say);
        }
        if written || !recording.required {
            return Ok(decision);
        }
        let reason = crate::guard_audit::REASON_AUDIT_NOT_WRITTEN;
        let line = format!("DENY   -  -  -  {reason} [{AUDIT_NOTE}]");
        let refused = Decision {
            allowed: false,
            reason: Some(reason.into()),
            detail: None,
            help: help_for(reason, None).map(Into::into),
            code: None,
            note: Some(AUDIT_NOTE.into()),
            issuer: decision.issuer,
            rule_id: None,
            tier: decision.tier,
            passport: None,
            arguments: None,
        };
        Err((refused, line))
    }

    /// A note from the guard itself: to standard error.
    fn say(&self, text: &str) {
        say_to(text);
    }

    /// The answer of `decide`, logged. No answer, for any cause, is a no.
    #[cfg(test)]
    fn answer(&self, decide: impl FnOnce() -> Answer) -> Decision {
        let (decision, line) = self.settled(guarded(decide));
        match self.log(line.as_deref()) {
            Ok(()) => decision,
            Err(note) => Decision::refused(note),
        }
    }

    /// A decision and its log line from what `decide` gave: no answer, for
    /// any cause, is a no.
    fn settled(&self, answer: Option<Answer>) -> (Decision, Option<String>) {
        let answer = answer.unwrap_or(Err("the check stopped halfway".into()));
        answer.unwrap_or_else(|note| {
            // One line in the log stays one line.
            let note = note.replace(char::is_control, " ");
            let line = format!("DENY   -  -  -  {REASON} ({DETAIL}) [{note}]");
            (Decision::refused(&note), Some(line))
        })
    }

    fn log(&self, line: Option<&str>) -> Result<(), &'static str> {
        match (&self.options.log, line) {
            (Some(log), Some(line)) => guarded(|| log(line)).ok_or("the log failed"),
            _ => Ok(()),
        }
    }

    fn now(&self) -> SystemTime {
        self.options
            .clock
            .as_ref()
            .map_or_else(SystemTime::now, |clock| clock())
    }

    /// What this guard can be asked for.
    fn can(&self) -> Vec<&'static str> {
        self.options.fetch.iter().map(|(kind, _)| *kind).collect()
    }

    /// The text of the server's own revoked list, when there is one.
    fn revoked_list(&self) -> Result<Option<String>, PolicyError> {
        self.revoked.as_ref().map_or(Ok(None), RevokedList::read)
    }

    /// Ask the core until it is done, and get what it asks for on the way.
    fn decide(&self, credential: &str, call: &Value) -> Answer {
        let input = json!({"credential": credential, "call": call});
        self.decide_input(input, true_unless_false(call), None)
    }

    /// `input`, with what the core needs to count a call under a job card:
    /// the store this guard counts in (null: the card's own) and the call's
    /// arguments. A build with no folder store and a guard with no store of
    /// its own gives nothing, so the core refuses every call under a card.
    fn with_job(&self, mut input: Value, arguments: Option<&Value>) -> Value {
        let store = self.options.job_store.as_ref().map(|s| s.store_id());
        if store.is_none() && !cfg!(feature = "revoked-file") {
            return input;
        }
        let arguments = arguments.filter(|a| a.is_object()).cloned();
        input["job"] = json!({
            "storeId": store,
            "arguments": arguments.unwrap_or_else(|| json!({})),
        });
        input
    }

    /// Ask the job store what the core said to ask (`{store, storeId,
    /// check}`). A store that fails, or gives no object, cannot answer.
    fn job_take(&self, take: &Value, arguments: &Value, now: &str) -> Value {
        let said = guarded(|| match &self.options.job_store {
            Some(store) if take["store"] == "free" => store.free(&take["check"]),
            Some(store) => store.take(&take["check"], arguments, now),
            None => super::job_store::folder_take(take, arguments, now),
        });
        super::job_store::answered(said.unwrap_or_else(|| Err("the job store panicked".into())))
    }

    /// Whether the trail can take the entry the policy requires, now. A call
    /// under a job card is counted and marked only then, so a call the trail
    /// cannot record uses no slot and can be sent again.
    fn audit_ready(&self) -> bool {
        let Some(recording) = self.recording.as_ref().filter(|r| r.required) else {
            return true;
        };
        let request = json!({"fn": "ready", "path": recording.path});
        guarded(|| crate::guard_audit::rules_json(&request).ok())
            .flatten()
            .is_some_and(|a| a["ready"] == true)
    }

    /// The refusal of a call whose required entry cannot be written now.
    fn audit_not_ready() -> Answer {
        let reason = crate::guard_audit::REASON_AUDIT_NOT_WRITTEN;
        let mut refused = Decision::refused(AUDIT_NOTE);
        refused.reason = Some(reason.into());
        refused.detail = None;
        refused.help = help_for(reason, None).map(Into::into);
        refused.code = None;
        refused.note = Some(AUDIT_NOTE.into());
        let line = format!("DENY   -  -  -  {reason} [{AUDIT_NOTE}]");
        Ok((refused, Some(line)))
    }

    /// `input` is what says which call this is: `credential` and `call`, or
    /// `card` and `singleUse`. `consume`: the credential is used up.
    fn decide_input(&self, input: Value, consume: bool, amount: Option<Amount>) -> Answer {
        self.decide_with(input, consume, amount, None, Before::default())
    }

    /// [`Self::check`] with one more check, run after every other one passed
    /// and before the credential is marked used. It can refuse and never
    /// allow.
    ///
    /// `take`, when given, runs after that: see [`TakeLast`].
    pub(super) fn check_hooked(
        &self,
        credential: &str,
        call: &Call,
        last: LastCheck,
        take: Option<TakeLast>,
    ) -> Decision {
        let arguments = call.arguments.clone();
        let call = self.call_json(call);
        self.spanned("function", &call, || {
            let input = json!({"credential": credential, "call": call});
            let input = self.with_job(input, arguments.as_ref());
            let answer = self.decide_with(input, true, None, Some(last), Before::default())?;
            self.take_last(answer, take)
        })
    }

    /// Run `take` on a call that is allowed, as the last step before the
    /// yes. A trail that cannot take the entry refuses first, so it takes
    /// nothing.
    fn take_last(&self, answer: (Decision, Option<String>), take: Option<TakeLast>) -> Answer {
        let Some(take) = take.filter(|_| answer.0.allowed) else {
            return Ok(answer);
        };
        if !self.audit_ready() {
            return Self::audit_not_ready();
        }
        match take() {
            None => Ok(answer),
            Some(mut refusal) => {
                refusal.allowed = false;
                refusal.issuer = answer.0.issuer.clone();
                refusal.passport = answer.0.passport.clone();
                let line = refusal.log_line();
                Ok((refusal, Some(line)))
            }
        }
    }

    /// Record and log a call that was refused before it could be checked.
    pub(super) fn refuse_call(&self, call: &Call, refusal: Decision) -> Decision {
        let line = refusal.log_line();
        self.spanned("function", &call.to_json(), || Ok((refusal, Some(line))))
    }

    /// The guard's clock, clock skew in seconds and replay store.
    pub(super) fn timing(&self) -> (SystemTime, u64, &dyn ReplayStore) {
        let skew = self.policy.read.credential.clock_skew;
        (self.now(), skew, &*self.store)
    }

    fn decide_with(
        &self,
        input: Value,
        consume: bool,
        amount: Option<Amount>,
        last: Option<LastCheck>,
        before: Before,
    ) -> Answer {
        // Read once, so that the whole call is decided on one list. The empty
        // text is a list that cannot be read, which refuses every call.
        let revoked = match self.revoked_list() {
            Ok(text) => text,
            Err(problem) => {
                self.log(Some(&problem.to_string()))?;
                Some(String::new())
            }
        };
        let workspace = self.workspace().map_err(|e| e.to_string())?;
        let mut can = self.can();
        if amount.is_some() {
            can.push("amount");
        }
        let started = Instant::now();
        let mut answers = Map::new();
        let mut now = self.now();
        let mut input = input;
        let mut judged = false;
        let mut taken = false;
        for _ in 0..MAX_ROUNDS {
            // Within one check the time never goes back. After the take, the
            // answer is given on the take's moment: a credential that ends in
            // between has its slot taken already, so it is not refused for it.
            if !taken {
                now = now.max(self.now());
            }
            let mut request = json!({
                "fn": "step",
                "policy": self.policy.text,
                "now": protocol_time(now),
                "revokedList": revoked,
                "can": can,
                "answers": answers,
            });
            for (name, value) in input.as_object().into_iter().flatten() {
                request[name] = value.clone();
            }
            if let Some(key) = &self.options.escrow_key {
                request["escrowKey"] = key.as_str().into();
            }
            if !workspace.is_null() {
                request["workspace"] = workspace.clone();
            }
            let step = (self.core)(&request).map_err(|e| format!("the core gave an error: {e}"))?;
            match step["next"].as_str() {
                Some("fetch") => self.fetch(&step["fetch"], &mut answers, started, amount)?,
                Some("take") => {
                    // A call under a job card, marked and checked again:
                    // count it, once the trail can take the entry.
                    self.keep_seen(&step)?;
                    if !self.audit_ready() {
                        return Self::audit_not_ready();
                    }
                    let arguments = input["job"]["arguments"].clone();
                    let mut said = self.job_take(&step["take"], &arguments, &protocol_time(now));
                    if before.counted && said["answer"] == "already_used" {
                        said = json!({"answer": "allowed"});
                    }
                    input["job"]["taken"] = said;
                    taken = true;
                }
                Some("mark") => {
                    self.keep_seen(&step)?;
                    let job_mark = step["then"] == "step";
                    // The last check runs once, before the mark and, for a
                    // call under a job card, before any job store is asked:
                    // a call it refuses uses no slot, no request and no yes.
                    if let (Some(last), false) = (last, judged) {
                        judged = true;
                        // A job call's mark allows nothing yet: the check sees
                        // the call as the core knows it so far, and can only
                        // refuse.
                        let (mut first, _) =
                            Decision::read(step.get(if job_mark { "ifUsed" } else { "ifFirst" }))?;
                        first.allowed = true;
                        if let Some(mut refusal) = last(&first) {
                            refusal.allowed = false;
                            let line = refusal.log_line();
                            return Ok((refusal, Some(line)));
                        }
                    }
                    if !job_mark {
                        return self.mark(&step);
                    }
                    // A call the trail cannot record is refused before its
                    // credential is used up, so it can be sent again.
                    if !self.audit_ready() {
                        return Self::audit_not_ready();
                    }
                    let answer = self.marked(&step, before.marked)?;
                    if answer != "ifFirst" {
                        let (mut decision, line) = Decision::read(step.get(answer))?;
                        decision.allowed = false;
                        return Ok((decision, line));
                    }
                    input["job"]["marked"] = true.into();
                }
                Some("done") => {
                    self.keep_seen(&step)?;
                    let answer = Decision::read(step.get("decision"))?;
                    // A call that uses its credential up is allowed by "mark",
                    // or for a call under a job card, here once it was marked
                    // and counted.
                    let counted = input["job"]["marked"] == true && taken;
                    if answer.0.allowed && consume && !counted {
                        Err("a yes that did not go through the replay store")?;
                    }
                    return Ok(answer);
                }
                _ => Err("the core gave an unknown answer")?,
            }
        }
        Err("the call needs too many lookups".into())
    }

    /// The bindings as the core takes them, or null. A file is read now, so
    /// that a change to it counts at once.
    fn workspace(&self) -> Result<Value, PolicyError> {
        Ok(match &self.options.spiffe {
            None => Value::Null,
            Some(bindings) => bindings.to_json().map_err(PolicyError::new)?,
        })
    }

    /// `decide`, logged, and on a span.
    fn spanned(&self, transport: &str, call: &Value, decide: impl FnOnce() -> Answer) -> Decision {
        self.spanned_seen(transport, call, |_| decide())
    }

    /// The answer of `decide`, recorded in the audit trail, logged as one
    /// line and put on a span. The trail shows `call`, or what `decide` puts
    /// in its place (never a tool call's arguments). No answer, for any
    /// cause, is a no.
    fn spanned_seen(
        &self,
        transport: &str,
        call: &Value,
        decide: impl FnOnce(&mut Value) -> Answer,
    ) -> Decision {
        let mut seen = shown_call(call);
        let answer = guarded(|| decide(&mut seen));
        let (decision, line) = self.settled(answer);
        let (decision, line) = match self.recorded(&seen, decision) {
            Ok(decision) => (decision, line),
            Err((refused, line)) => (refused, Some(line)),
        };
        let decision = match self.log(line.as_deref()) {
            Ok(()) => decision,
            Err(note) => Decision::refused(note),
        };
        self.span(transport, call, &decision);
        decision
    }

    /// Put the decision on a span. A span never changes a decision.
    fn span(&self, transport: &str, call: &Value, d: &Decision) {
        let Some(hook) = &self.options.span else {
            return;
        };
        let request = json!({
            "fn": "span",
            "kind": "guard",
            "transport": transport,
            "recordRefusedIssuers": self.options.partners,
            "call": {"action": call["action"], "tier": call["tier"]},
            "decision": {
                "allowed": d.allowed, "reason": d.reason, "detail": d.detail,
                "issuer": d.issuer, "ruleId": d.rule_id, "tier": d.tier,
                "passport": d.passport,
            },
        });
        if let Ok(span) = (self.core)(&request) {
            guarded(|| hook(&span));
        }
    }

    /// Get what the core asks for. What cannot be fetched is `null`, and so is
    /// all that comes after the policy's time for it. The core asks for each
    /// thing once.
    fn fetch(
        &self,
        asked: &Value,
        answers: &mut Map<String, Value>,
        started: Instant,
        amount: Option<Amount>,
    ) -> Result<(), &'static str> {
        const UNKNOWN: &str = "the core asked for something unknown";
        let budget = Duration::from_secs(self.policy.read.network.fetch_budget);
        let in_time = || started.elapsed() <= budget;
        let asked = asked.as_object().filter(|asked| !asked.is_empty());
        for (kind, names) in asked.ok_or(UNKNOWN)? {
            if let (Some(amount), "amount") = (amount, kind.as_str()) {
                let said = guarded(amount).flatten().and_then(amount_json);
                answers.insert(kind.clone(), json!({"call": said}));
                continue;
            }
            let known = self.options.fetch.iter().find(|(k, _)| k == kind);
            let (_, fetch) = known.ok_or(UNKNOWN)?;
            let found = answers.entry(kind.as_str()).or_insert(json!({}));
            let names = names.as_array().filter(|names| !names.is_empty());
            for name in names.ok_or(UNKNOWN)? {
                let name = name.as_str().ok_or(UNKNOWN)?;
                if found.get(name).is_some() {
                    return Err("the core asked for the same thing again");
                }
                let got = in_time().then(|| guarded(|| fetch(name))).flatten();
                // An answer that came and is no document goes to the core as
                // an empty one. Only a fetch that failed is null.
                let got = match got {
                    Some(Err(e))
                        if matches!(kind.as_str(), "documents" | "logs")
                            && e.is::<super::fetch::UnusableAnswer>() =>
                    {
                        Some(Ok(json!("")))
                    }
                    got => got,
                };
                found[name] = match got {
                    Some(Ok(text)) if in_time() && kind == "logs" => {
                        json!({"text": text, "seen": self.seen.get(name)?})
                    }
                    Some(Ok(value)) if in_time() => value,
                    _ => Value::Null,
                };
            }
        }
        Ok(())
    }

    /// The last step: mark the credential used, and give the answer the core
    /// has ready for what the store says.
    fn mark(&self, step: &Value) -> Answer {
        let answer = self.marked(step, false)?;
        let decision = Decision::read(step.get(answer))?;
        if answer != "ifFirst" && decision.0.allowed {
            Err("the core gave no decision")?;
        }
        Ok(decision)
    }

    /// Mark the credential used, and say which of the core's answers holds:
    /// `ifFirst`, `ifUsed`, `ifFailed` or `ifBindingEnded`. `before` is
    /// [`Before::marked`].
    fn marked(&self, step: &Value, before: bool) -> Result<&'static str, String> {
        const UNREADABLE: &str = "the core gave no decision";
        for other in ["ifUsed", "ifFailed"] {
            if Decision::read(step.get(other))?.0.allowed {
                Err(UNREADABLE)?;
            }
        }
        let key = step["replay"]["key"].as_str().ok_or(UNREADABLE)?;
        let expires_at = step["replay"]["expiresAt"].as_f64().ok_or(UNREADABLE)?;
        let said = match mark(&*self.store, key, expires_at, &|| self.now()) {
            Marked::Used if before => Marked::First,
            said => said,
        };
        Ok(match said {
            // A binding may end while the store is asked.
            Marked::First
                if step["bindingUntil"]
                    .as_f64()
                    .is_some_and(|until| super::seconds(self.now()) > until) =>
            {
                "ifBindingEnded"
            }
            Marked::First => "ifFirst",
            Marked::Used => "ifUsed",
            Marked::Failed => "ifFailed",
            Marked::Ended => Err("the credential ended while it was checked")?,
        })
    }
}

/// The addresses of a guard's stores, compared and never read.
#[derive(Clone, Copy)]
pub(super) struct Places {
    replay: *const (),
    jobs: Option<*const ()>,
}

/// What another guard of the same tool did a moment ago with this very
/// credential, in the stores this guard has too. That is no second use, and
/// every other check is made as always.
#[derive(Clone, Copy, Default)]
pub(super) struct Before {
    /// It marked the credential used in the same replay store.
    marked: bool,
    /// It counted the call in the same job store.
    counted: bool,
}

/// A call under a job card signs the hash of its arguments, under the card's
/// resource. `call` gets the credential's own resource when that is the job
/// call resource of exactly one of `candidates`, and the arguments it signed
/// come back (else the first). The job step checks the card id against the
/// card.
fn job_call<const N: usize>(credential: &str, call: &mut Value, candidates: [&Value; N]) -> Value {
    let read = parse_json_no_duplicates(credential).unwrap_or(Value::Null);
    let claimed = read["credentialSubject"]["intent"]["resource"]
        .as_str()
        .unwrap_or_default();
    if let Some(card) = crate::job::card_id_in(claimed) {
        let signed = |a: &&&Value| {
            a.is_object() && crate::job::call_resource(card, a).is_ok_and(|r| r == claimed)
        };
        if let Some(arguments) = candidates.iter().find(signed) {
            call["resource"] = json!(claimed);
            return (*arguments).clone();
        }
    }
    candidates.first().map_or(Value::Null, |a| (*a).clone())
}

/// A note from the guard itself, such as where it records: to standard
/// error, apart from the log of decisions, which keeps one line for each.
/// What the audit trail shows of a call: its action, and the resource a
/// tool call's template made (`logResource`, never its arguments) or else
/// the resource. A call not read yet shows neither.
fn shown_call(call: &Value) -> Value {
    match call.as_object() {
        Some(c) if c.contains_key("logResource") => {
            json!({"action": c.get("action"), "logResource": c.get("logResource")})
        }
        Some(c) => json!({"action": c.get("action"), "resource": c.get("resource")}),
        None => json!({"action": null, "logResource": null}),
    }
}

fn say_to(text: &str) {
    eprintln!("{text}");
}

/// Work out where the guard records, and check it can write there. A file
/// named on purpose that cannot be written stops the start.
fn start_recording(
    policy: &Policy,
    options: &GuardOptions,
) -> Result<Option<Recording>, PolicyError> {
    // The current folder counts only with no policy file. It is unknown
    // when it was removed, and the core then refuses only where it is needed.
    let folder = std::env::current_dir()
        .ok()
        .map(|f| f.display().to_string());
    let given = options.audit.as_ref().map_or(Value::Null, Audit::given);
    let answer = crate::guard_audit::rules_json(&json!({
        "fn": "start",
        "policy": policy.text,
        "policyFile": policy.file().map(|f| f.display().to_string()),
        "folder": folder,
        "given": given,
    }))
    .map_err(|e| PolicyError::new(e.to_string()))?;
    if let Some(error) = answer["error"].as_str() {
        return Err(PolicyError::new(error));
    }
    if let Some(text) = answer["say"]["text"].as_str() {
        say_to(text);
    }
    let Some(path) = answer["path"].as_str() else {
        return Ok(None);
    };
    Ok(Some(Recording {
        path: path.into(),
        required: answer["required"] == true,
        policy_id: answer["policyId"].as_str().unwrap_or_default().into(),
        on: answer["ok"] == true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CoreError;
    use crate::sdk::MemoryReplayStore;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// What a guard was asked, and what it asked, in order.
    type Seen<T> = Arc<Mutex<Vec<T>>>;

    fn policy() -> Policy {
        Policy::of(crate::policy::Policy::default(), None)
    }

    /// A guard whose core gives these answers, one after another.
    fn gate(options: GuardOptions, replies: Vec<Value>) -> (Guard, Seen<Value>) {
        let asked: Seen<Value> = Seen::default();
        let (seen, replies) = (asked.clone(), Mutex::new(replies.into_iter()));
        let core = move |request: &Value| {
            if request["fn"] == "start" {
                return Ok(json!({"errors": []}));
            }
            seen.lock().unwrap().push(request.clone());
            let next = replies.lock().unwrap().next();
            next.ok_or(CoreError::Json("nothing more to say".into()))
        };
        (
            Guard::start(policy(), options, Box::new(core)).unwrap(),
            asked,
        )
    }

    /// The tests here are of the steps with the core: the trail is tested
    /// in tests/interop_guard_audit.rs.
    fn alone() -> GuardOptions {
        GuardOptions::new()
            .replay_store(MemoryReplayStore::new())
            .audit(Audit::off())
    }

    fn yes() -> Value {
        json!({"allowed": true, "log": "ALLOW", "passport": {"issuer": "did:web:a.example"}})
    }

    fn no(reason: &str) -> Value {
        json!({"allowed": false, "reason": reason, "log": "DENY"})
    }

    fn done(decision: Value) -> Value {
        json!({"next": "done", "decision": decision, "seen": {}})
    }

    fn marks() -> Value {
        json!({
            "next": "mark",
            "replay": {"key": "k", "expiresAt": 4_000_000_000.0},
            "ifFirst": yes(), "ifUsed": no("used"), "ifFailed": no("failed"), "seen": {},
        })
    }

    fn fetches(what: Value) -> Value {
        json!({"next": "fetch", "fetch": what})
    }

    /// A call whose credential may be shown many times, so that a plain
    /// "done" can allow it.
    fn check(gate: &Guard) -> Decision {
        let call = Call {
            consume: false,
            ..Call::new("read", "reports/7")
        };
        gate.check("a credential", &call)
    }

    /// The guard's own refusal, with this note.
    fn assert_no_answer(decision: Decision, note: &str) {
        assert!(!decision.allowed);
        assert_eq!(decision.reason.as_deref(), Some(REASON));
        assert_eq!(decision.detail.as_deref(), Some(DETAIL));
        assert_eq!(decision.note.as_deref(), Some(note));
        assert!(decision.help.is_some());
        assert!(decision.passport.is_none() && decision.arguments.is_none());
    }

    #[test]
    fn a_yes_that_did_not_mark_the_credential_used_is_a_no() {
        // A call that uses its credential up is allowed by "mark" only.
        let used_up = Call::new("read", "reports/7");
        let call_without_consume = json!({"action": "read", "resource": "reports/7"});
        let (gate, _) = gate(alone(), vec![done(yes()), done(yes()), done(no("no"))]);
        let note = "a yes that did not go through the replay store";
        assert_no_answer(gate.check("a credential", &used_up), note);
        // A call that does not say counts as one that uses it up.
        let answer = gate.answer(|| gate.decide("a credential", &call_without_consume));
        assert_no_answer(answer, note);
        // A no stays the core's own no.
        assert_eq!(
            gate.check("a credential", &used_up).reason.as_deref(),
            Some("no")
        );
    }

    #[test]
    fn only_a_clear_yes_is_one() {
        let (gate, _) = gate(alone(), vec![done(yes()), marks(), marks()]);
        assert!(check(&gate).allowed);
        assert!(check(&gate).allowed);
        assert_eq!(check(&gate).reason.unwrap(), "used");
        let note = "the core gave an error: json error: nothing more to say";
        assert_no_answer(check(&gate), note);
    }

    #[test]
    fn an_answer_that_does_not_parse_is_a_no() {
        let mut replies = vec![
            json!(null),
            json!([]),
            json!({}),
            json!(true),
            json!({"next": "allow"}),
            json!({"next": true}),
            json!({"next": "done"}),
            json!({"next": "done", "seen": {}}),
            json!({"next": "done", "ifFirst": yes(), "seen": {}}),
            json!({"next": "done", "decision": yes()}),
            done(json!(null)),
            done(json!(true)),
            done(json!({})),
            done(json!([yes()])),
            fetches(json!(null)),
            fetches(json!({})),
            fetches(json!({"secrets": ["a"]})),
            fetches(json!({"documents": []})),
            fetches(json!({"documents": ["did:web:a.example"]})),
        ];
        for allowed in [json!("true"), json!(1), json!(null), json!([true])] {
            replies.push(done(json!({"allowed": allowed})));
        }
        for wrong in [
            "reason", "detail", "help", "code", "note", "issuer", "ruleId", "tier", "log",
        ] {
            let mut decision = yes();
            decision[wrong] = json!(7);
            replies.push(done(decision));
        }
        for left_out in ["replay", "ifFirst", "ifUsed", "ifFailed", "seen"] {
            let mut reply = marks();
            reply.as_object_mut().unwrap().remove(left_out);
            replies.push(reply);
        }
        for (place, wrong) in [
            ("/replay/key", json!(7)),
            ("/replay/expiresAt", json!("soon")),
            ("/ifUsed", yes()),
            ("/ifFailed", yes()),
        ] {
            let mut reply = marks();
            *reply.pointer_mut(place).unwrap() = wrong;
            replies.push(reply);
        }
        for reply in replies {
            let shown = reply.to_string();
            let (gate, _) = gate(alone(), vec![reply]);
            let decision = check(&gate);
            assert!(!decision.allowed, "{shown}");
            assert_eq!(decision.reason.as_deref(), Some(REASON), "{shown}");
        }
    }

    #[test]
    fn a_store_that_does_not_say_first_is_a_no() {
        struct Says(fn() -> Result<bool, BoxError>);
        impl ReplayStore for Says {
            fn check_and_mark(&self, _: &str, _: f64, _: f64) -> Result<bool, BoxError> {
                (self.0)()
            }
        }
        let ask = |store: Says| {
            let (gate, _) = gate(GuardOptions::new().replay_store(store), vec![marks()]);
            check(&gate).reason
        };
        assert_eq!(ask(Says(|| Ok(true))), None);
        assert_eq!(ask(Says(|| Ok(false))).unwrap(), "used");
        assert_eq!(ask(Says(|| Err("no answer".into()))).unwrap(), "failed");
        assert_eq!(ask(Says(|| panic!("no answer"))).unwrap(), "failed");
        let full = GuardOptions::new().replay_store(MemoryReplayStore::with_capacity(0));
        assert_eq!(
            check(&gate(full, vec![marks()]).0).reason.unwrap(),
            "failed"
        );
    }

    #[test]
    fn a_request_holds_all_that_the_core_needs() {
        let options = alone()
            .escrow_key(&[7; 32])
            .clock(|| SystemTime::UNIX_EPOCH + Duration::from_millis(1_500))
            .fetch_document(|_| Err("no".into()));
        let (gate, asked) = gate(options, vec![done(yes()), done(yes())]);
        assert!(check(&gate).allowed);
        let call = Call {
            target: Some("files".into()),
            tier: Some("critical".into()),
            amount: Some(f64::NAN),
            consume: false,
            live_pass: Some(json!({"a": 1})),
            session_proof: Some(json!({"b": 2})),
            ..Call::new("pay", "accounts/7")
        };
        assert!(gate.check("", &call).allowed);
        let asked = asked.lock().unwrap();
        let mut first = json!({
            "fn": "step",
            "policy": policy().text,
            "credential": "a credential",
            "call": {"action": "read", "resource": "reports/7", "consume": false},
            "now": "1970-01-01T00:00:01Z",
            "revokedList": null,
            "can": ["documents"],
            "answers": {},
            "escrowKey": multikey::encode_ed25519_public(&[7; 32]).unwrap(),
        });
        // With the folder store, a guard with no store of its own counts a
        // call under a card in the store the card names.
        if cfg!(feature = "revoked-file") {
            first["job"] = json!({"storeId": null, "arguments": {}});
        }
        assert_eq!(asked[0], first);
        assert_eq!(asked[1]["credential"], "");
        assert_eq!(
            asked[1]["call"],
            json!({
                "action": "pay", "resource": "accounts/7", "consume": false, "target": "files",
                "tier": "critical", "amount": null, "livePass": {"a": 1}, "sessionProof": {"b": 2},
            })
        );
    }

    #[test]
    fn what_the_core_asks_for_is_fetched_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let options = alone()
            .fetch_document(move |did| {
                counted.fetch_add(1, Ordering::SeqCst);
                match did {
                    "did:web:a.example" => Ok("{\"a\": 1}".into()),
                    "did:web:b.example" => Err("no answer".into()),
                    _ => panic!("no answer"),
                }
            })
            .fetch_did_log(|_| Ok("one\ntwo".into()))
            .fetch_status_list(|url| Ok(url.to_string()))
            .authority_source(|_| Ok(json!({"lastSeenEpoch": 3})))
            .epochs(|did| match did {
                "did:web:a.example" => Ok([("did:web:boss.example".to_string(), 3)].into()),
                _ => Err("no answer".into()),
            })
            .last_pulse(|_| Ok(None));
        let replies = vec![
            fetches(json!({"documents": ["did:web:a.example"]})),
            fetches(json!({"documents": ["did:web:b.example", "did:web:c.example"]})),
            fetches(json!({"logs": ["did:webvh:d"], "statusLists": ["https://e.example"]})),
            fetches(json!({
                "authority": ["did:web:a.example"],
                "lastPulse": ["did:web:a.example"],
                "epochs": ["did:web:a.example", "did:web:b.example"],
            })),
            done(yes()),
        ];
        let (gate, asked) = gate(options, replies);
        assert!(check(&gate).allowed);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            asked.lock().unwrap().last().unwrap()["answers"],
            json!({
                "documents": {
                    "did:web:a.example": "{\"a\": 1}", "did:web:b.example": null, "did:web:c.example": null,
                },
                "logs": {"did:webvh:d": {"text": "one\ntwo", "seen": null}},
                "statusLists": {"https://e.example": "https://e.example"},
                "authority": {"did:web:a.example": {"lastSeenEpoch": 3}},
                "lastPulse": {"did:web:a.example": {"at": null}},
                "epochs": {
                    "did:web:a.example": {"by": {"did:web:boss.example": 3}}, "did:web:b.example": null,
                },
            })
        );
    }

    #[test]
    fn every_guard_hands_over_the_versions_that_were_seen() {
        let did = "did:webvh:seen.example";
        let asks = || fetches(json!({"logs": [did]}));
        let with = |mut reply: Value, seen: Value| {
            reply["seen"] = seen;
            reply
        };
        let options = || alone().fetch_did_log(|_| Ok("the log".into()));
        let (first, _) = gate(
            options(),
            vec![asks(), with(marks(), json!({did: "2-two"}))],
        );
        assert!(check(&first).allowed);
        // A refusal can name a version too: that of a DID that has ended.
        let ended = with(done(no("ended")), json!({did: "3-three"}));
        let (second, asked) = gate(options(), vec![asks(), ended, asks(), done(yes())]);
        assert!(!check(&second).allowed);
        assert!(check(&second).allowed);
        let seen = |n: usize| asked.lock().unwrap()[n]["answers"]["logs"][did].clone();
        assert_eq!(seen(1), json!({"text": "the log", "seen": "2-two"}));
        assert_eq!(seen(3), json!({"text": "the log", "seen": "3-three"}));

        for seen in [
            json!(null),
            json!([]),
            json!("1-a"),
            json!({"a": 1}),
            json!({"a": "one"}),
        ] {
            for reply in [marks(), done(yes())] {
                let (gate, _) = gate(alone(), vec![with(reply, seen.clone())]);
                assert!(!check(&gate).allowed, "{seen}");
            }
        }
    }

    #[test]
    fn a_used_credential_that_ends_during_a_check_gets_no_second_yes() {
        let time = Arc::new(AtomicUsize::new(90));
        let (read, moved) = (time.clone(), time.clone());
        let clock = move || {
            let seconds = read.load(Ordering::SeqCst) as u64;
            SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
        };
        let options = alone().clock(clock).fetch_document(move |_| {
            moved.store(101, Ordering::SeqCst);
            Ok("{}".into())
        });
        let mut ends = marks();
        ends["replay"]["expiresAt"] = json!(100);
        let slow = fetches(json!({"documents": ["did:web:a.example"]}));
        let (gate, _) = gate(options, vec![ends.clone(), slow, ends]);
        assert!(check(&gate).allowed);
        assert_no_answer(check(&gate), "the credential ended while it was checked");
        assert_eq!(time.load(Ordering::SeqCst), 101);
    }

    #[test]
    fn of_two_calls_with_two_versions_of_a_log_the_older_is_refused() {
        let did = "did:webvh:two.example";
        let with = |version: &str| {
            let mut reply = marks();
            reply["replay"]["key"] = json!(version);
            reply["seen"] = json!({ did: version });
            reply
        };
        let asks = || fetches(json!({"logs": [did]}));
        // The quick call begins and ends while the slow one gets its log.
        let options = alone().fetch_did_log(|_| Ok("the new log".into()));
        let (quick, _) = gate(options, vec![asks(), with("2-two")]);
        let quick = Mutex::new(Some(quick));
        let options = alone().fetch_did_log(move |_| {
            if let Some(quick) = quick.lock().unwrap().take() {
                assert!(check(&quick).allowed);
            }
            Ok("the old log".into())
        });
        let replies = ["1-one", "2-another", "2-two"].map(|v| [asks(), with(v)]);
        let (slow, _) = gate(options, replies.concat());
        let note = "another version of the DID was seen meanwhile";
        assert_no_answer(check(&slow), note);
        assert_no_answer(check(&slow), note);
        assert!(check(&slow).allowed);
    }

    #[test]
    fn the_time_never_goes_back_within_one_check() {
        let times = Mutex::new([30, 30, 10, 40].into_iter());
        let clock = move || {
            let seconds = times.lock().unwrap().next().unwrap_or(0);
            SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
        };
        let round = |n: usize| fetches(json!({"documents": [format!("did:web:{n}.example")]}));
        let options = alone().clock(clock).fetch_document(|_| Ok("{}".into()));
        let (gate, asked) = gate(options, vec![round(1), round(2), done(yes())]);
        assert!(check(&gate).allowed);
        let asked = asked.lock().unwrap();
        let times: Vec<_> = asked.iter().map(|a| a["now"].as_str().unwrap()).collect();
        let at = |seconds| format!("1970-01-01T00:00:{seconds}Z");
        assert_eq!(times, [at(30), at(30), at(40)]);
    }

    #[test]
    fn a_core_that_never_ends_is_a_no() {
        let options = || alone().fetch_document(|_| Ok("{}".into()));
        let round = |n: usize| fetches(json!({"documents": [format!("did:web:{n}.example")]}));
        let mut replies: Vec<Value> = (0..MAX_ROUNDS).map(round).collect();
        replies.push(done(yes()));
        let (endless, asked) = gate(options(), replies);
        assert_no_answer(check(&endless), "the call needs too many lookups");
        assert_eq!(asked.lock().unwrap().len(), MAX_ROUNDS);
        // The same thing again is no step forward.
        let (stuck, _) = gate(options(), vec![round(1), round(1), done(yes())]);
        assert_no_answer(check(&stuck), "the core asked for the same thing again");
    }

    #[test]
    fn nothing_is_fetched_after_the_time_for_it() {
        let mut read = crate::policy::Policy::default();
        read.network.fetch_budget = 0;
        let asked: Seen<Value> = Seen::default();
        let seen = asked.clone();
        let core = move |request: &Value| {
            seen.lock().unwrap().push(request.clone());
            Ok(match seen.lock().unwrap().len() {
                1 => json!({"errors": []}),
                2 => fetches(json!({"documents": ["did:web:a.example"]})),
                _ => done(no("not fetched")),
            })
        };
        let options = alone().fetch_document(|_| panic!("it was asked"));
        let gate = Guard::start(Policy::of(read, None), options, Box::new(core)).unwrap();
        assert_eq!(check(&gate).reason.unwrap(), "not fetched");
        let answers = &asked.lock().unwrap()[2]["answers"];
        assert_eq!(*answers, json!({"documents": {"did:web:a.example": null}}));
    }

    #[test]
    fn a_failure_in_the_program_around_it_is_a_no() {
        let (gate_, _) = gate(alone().clock(|| panic!("no clock")), vec![done(yes())]);
        assert_no_answer(check(&gate_), "the check stopped halfway");
        let (gate_, _) = gate(alone().log(|_| panic!("no disk")), vec![done(yes())]);
        assert_no_answer(check(&gate_), "the log failed");
        let core = |request: &Value| match request["fn"] == "start" {
            true => Ok(json!({"errors": []})),
            false => panic!("the core stopped"),
        };
        let gate_ = Guard::start(policy(), alone(), Box::new(core)).unwrap();
        assert_no_answer(check(&gate_), "the check stopped halfway");
    }

    #[test]
    fn each_decision_is_one_line_in_the_log() {
        let lines: Seen<String> = Seen::default();
        let log = lines.clone();
        let options = alone().log(move |line| log.lock().unwrap().push(line.into()));
        let (gate, _) = gate(options, vec![marks(), marks()]);
        for _ in 0..3 {
            let _ = check(&gate);
        }
        assert_eq!(
            *lines.lock().unwrap(),
            [
                "ALLOW".to_string(),
                "DENY".into(),
                format!("DENY   -  -  -  {REASON} ({DETAIL}) [the core gave an error: json error: nothing more to say]"),
            ]
        );
    }

    #[test]
    fn the_function_runs_only_on_a_yes() {
        let runs = AtomicUsize::new(0);
        let (gate, _) = gate(alone(), vec![marks(), marks()]);
        let call = Call::new("read", "reports/7");
        let run = || {
            gate.run("a credential", &call, || {
                runs.fetch_add(1, Ordering::SeqCst) + 1
            })
        };
        assert_eq!(run(), Ok(1));
        assert_eq!(run().unwrap_err().to_string(), "used");
        let refused = run().unwrap_err();
        assert_eq!(refused.reason, REASON);
        assert!(refused.help.is_some());
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn one_of_a_hundred_at_once_gets_a_yes() {
        let (gate, _) = gate(alone(), vec![marks(); 100]);
        let allowed = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..100 {
                scope.spawn(|| {
                    if check(&gate).allowed {
                        allowed.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });
        assert_eq!(allowed.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn a_tool_runs_with_what_was_checked() {
        // The call goes back to the core as it came, whatever it holds.
        let call = json!({
            "action": "read", "resource": null, "resourceError": "KeyError", "laterRound": true,
            "consume": false,
        });
        let asked_tool = json!({"credential": "c", "call": call, "arguments": {"id": 7}});
        let replies = vec![
            asked_tool.clone(),
            done(yes()),
            asked_tool,
            done(no("mismatch")),
        ];
        let (gate_, asked) = gate(alone(), replies);
        let tool = || ToolOptions {
            resource: Some("customers/{id}"),
            ..Default::default()
        };
        let params = r#"{"name": "read", "arguments": {"id": 7, "vouch_credential": "c"}}"#;
        let decision = gate_.check_tool_call_with(params, tool());
        assert_eq!(decision.arguments, Some(json!({"id": 7})));
        assert!(gate_
            .check_tool_call_with(params, tool())
            .arguments
            .is_none());
        let asked = asked.lock().unwrap();
        assert_eq!(
            asked[0],
            json!({
                "fn": "toolCall", "params": serde_json::from_str::<Value>(params).unwrap(),
                "resource": "customers/{id}", "amount": null, "inputSchema": null,
                "schemaDefaults": {},
            })
        );
        assert_eq!(asked[1]["call"], call);
        assert_eq!(asked[1]["credential"], "c");

        let unreadable = "the tool call cannot be read";
        for params in ["", "{", r#"{"name": "a", "name": "b"}"#] {
            let (gate_, _) = gate(alone(), vec![]);
            assert_no_answer(gate_.check_tool_call(params), unreadable);
        }
        for asked in [
            json!(null),
            json!({"credential": "c", "call": {"action": "read"}}),
            json!({"credential": "c", "arguments": {}}),
            json!({"credential": {}, "call": {}, "arguments": {}}),
        ] {
            let (gate_, _) = gate(alone(), vec![asked, done(yes())]);
            assert_no_answer(gate_.check_tool_call("{}"), unreadable);
        }
    }

    #[test]
    fn a_guard_that_cannot_start_is_an_error() {
        let start = |policy, options, answer: Value| {
            let core = move |_: &Value| Ok(answer.clone());
            let guard = Guard::start(policy, options, Box::new(core));
            guard.map(|_| ()).map_err(|e| e.to_string())
        };
        assert_eq!(start(policy(), alone(), json!({"errors": []})), Ok(()));
        let lines = json!({"errors": ["one", "two"]});
        assert_eq!(start(policy(), alone(), lines), Err("one\ntwo".into()));
        for answer in [
            json!({}),
            json!(null),
            json!({"errors": null}),
            json!({"errors": "no"}),
        ] {
            assert!(start(policy(), alone(), answer).is_err());
        }
        let core = |_: &Value| Err(CoreError::Json("no such rule".into()));
        assert!(Guard::start(policy(), alone(), Box::new(core)).is_err());

        // A policy that names a shared store never falls back to memory.
        let shared = || {
            let mut shared = policy();
            shared.read.network.replay_store = "redis://cache.example.com".into();
            shared
        };
        let ok = json!({"errors": []});
        let error = start(shared(), GuardOptions::new(), ok.clone()).unwrap_err();
        assert!(error.contains("replay_store(store)"));
        assert_eq!(start(shared(), alone(), ok.clone()), Ok(()));

        // A revoked list that the policy names must be there.
        let mut read = crate::policy::Policy::default();
        read.checks.revoked_list = Some("no-such-list.json".into());
        assert!(start(Policy::of(read, None), alone(), ok).is_err());
    }

    #[test]
    fn a_revoked_list_that_is_gone_refuses_every_call() {
        let name = format!("vouch-sdk-revoked-{}.json", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, "the list").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut read = crate::policy::Policy::default();
        read.checks.revoked_list = Some(path.display().to_string());
        let asked: Seen<Value> = Seen::default();
        let seen = asked.clone();
        let core = move |request: &Value| {
            seen.lock().unwrap().push(request["revokedList"].clone());
            Ok(match request["fn"] == "start" {
                true => json!({"errors": []}),
                false => done(no("the list")),
            })
        };
        let gate = Guard::start(Policy::of(read, None), alone(), Box::new(core)).unwrap();
        let _ = check(&gate);
        std::fs::remove_file(&path).unwrap();
        let _ = check(&gate);
        assert_eq!(
            *asked.lock().unwrap(),
            [json!("the list"), json!("the list"), json!("")]
        );
    }

    /// A file of the shared test vectors.
    fn vectors(name: &str) -> Value {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test-vectors/");
        let text = std::fs::read_to_string(format!("{folder}{name}")).unwrap();
        serde_json::from_str(&text).unwrap()
    }

    /// A store that says what a vector says, and remembers what it was asked.
    struct Told(String, Seen<Value>);

    impl ReplayStore for Told {
        fn check_and_mark(&self, key: &str, expires_at: f64, _: f64) -> Result<bool, BoxError> {
            let asked = json!({"key": key, "expiresAt": expires_at});
            self.1.lock().unwrap().push(asked);
            match self.0.as_str() {
                "first" => Ok(true),
                "used" => Ok(false),
                _ => Err("no answer".into()),
            }
        }
    }

    /// A case of the guard's vectors, and a guard that is in its place.
    struct Case {
        case: Value,
        gate: Guard,
        marked: Seen<Value>,
        fetched: Seen<(String, String)>,
        lines: Seen<String>,
    }

    impl Case {
        fn new(case: &Value, policy: Policy, store: &str, core: Core) -> Self {
            let marked: Seen<Value> = Seen::default();
            let fetched: Seen<(String, String)> = Seen::default();
            let lines: Seen<String> = Seen::default();
            let now = crate::time::iso_to_epoch_seconds(case["now"].as_str().unwrap()).unwrap();
            let log = lines.clone();
            let mut options = GuardOptions::new()
                .replay_store(Told(store.into(), marked.clone()))
                .clock(move || SystemTime::UNIX_EPOCH + Duration::from_secs(now as u64))
                .log(move |line: &str| log.lock().unwrap().push(line.into()));
            options.escrow_key = case["escrowKey"].as_str().map(Into::into);
            if let Some(w) = case.get("workspace").filter(|w| w.is_object()) {
                let texts = |v: &Value| -> Vec<String> {
                    let all = v.as_array().into_iter().flatten();
                    all.filter_map(Value::as_str).map(String::from).collect()
                };
                let mut bindings = SpiffeBindings::new(w["bindings"].as_array().unwrap().clone())
                    .clock_skew_seconds(w["clockSkewSeconds"].as_u64().unwrap());
                if w["trustDomains"].is_array() {
                    let domains = texts(&w["trustDomains"]);
                    let domains: Vec<&str> = domains.iter().map(String::as_str).collect();
                    bindings = bindings.trust_domains(&domains);
                }
                if w["acceptPresented"] == true {
                    bindings = bindings.accept_presented();
                }
                options = options.spiffe(bindings);
            }
            let kinds = case["can"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str);
            for kind in kinds.chain(["freshStatusLists"]) {
                let (answers, seen) = (case["answers"][kind].clone(), fetched.clone());
                // One of the kinds, for as long as the program runs.
                let kind: &'static str = kind.to_string().leak();
                options = options.fetch(kind, move |name| {
                    seen.lock()
                        .unwrap()
                        .push((kind.to_string(), name.to_string()));
                    // A registry is asked about all at once: what the
                    // vector does not answer, nobody can say.
                    let answer = match kind {
                        "registry" => answers.get(name).unwrap_or(&Value::Null),
                        _ => answers
                            .get(name)
                            .expect("a thing the vector has no answer for"),
                    };
                    match kind {
                        "logs" if answer.is_object() => Ok(answer["text"].clone()),
                        _ => Ok(answer.clone()),
                    }
                });
            }
            let mut gate = Guard::start(policy, options, core).unwrap();
            gate.seen = Box::leak(Box::new(SeenVersions::holding(9)));
            for (did, log) in case["answers"]["logs"].as_object().into_iter().flatten() {
                if let Some(version) = log["seen"].as_str() {
                    gate.seen.keep(did, version).unwrap();
                }
            }
            let case = case.clone();
            Case {
                case,
                gate,
                marked,
                fetched,
                lines,
            }
        }

        /// Decide the call of the vector, as JSON.
        fn decide(&self) -> Value {
            let credential = self.case["credential"].as_str().unwrap_or_default();
            let decide = || match self.case.get("card") {
                None => self.gate.decide(credential, &self.case["call"]),
                Some(card) => {
                    let once = self.case["singleUse"] == true;
                    let input = json!({"card": card, "singleUse": once});
                    self.gate.decide_input(input, once, None)
                }
            };
            let d = self.gate.answer(decide);
            let lines = self.lines.lock().unwrap();
            assert_eq!(lines.len(), 1, "{lines:?}");
            json!({
                "allowed": d.allowed, "reason": d.reason, "detail": d.detail, "help": d.help,
                "issuer": d.issuer, "ruleId": d.rule_id, "tier": d.tier, "note": d.note,
                "log": lines[0], "code": d.code, "passport": d.passport,
            })
        }
    }

    /// Whether a vector is for this SDK.
    fn is_for_rust(case: &Value) -> bool {
        let languages = case["languages"].as_array();
        languages.is_none_or(|all| all.contains(&json!("rust")))
    }

    #[test]
    fn every_decision_of_the_shared_vectors_is_the_same() {
        assert!(decisions_as_in("guard-decision/vector.json") > 300);
    }

    #[test]
    fn every_late_check_of_the_shared_vectors_is_the_same() {
        assert!(decisions_as_in("guard-late/vector.json") > 85);
    }

    #[test]
    fn every_agent_card_of_the_shared_vectors_is_the_same() {
        assert!(decisions_as_in("agent-card/vector.json") > 195);
    }

    /// How many cases of a file of decisions ran, all as written.
    fn decisions_as_in(file: &str) -> usize {
        let all = vectors(file);
        let (mut ran, mut left_out, mut wrong) = (0, 0, Vec::new());
        for case in all["cases"].as_array().unwrap() {
            if !is_for_rust(case) {
                left_out += 1;
                continue;
            }
            // The list comes from the vector, and not from a file.
            let revoked = case["revokedList"].clone();
            let core = move |request: &Value| {
                let mut request = request.clone();
                if request["fn"] != "toolCall" {
                    request["revokedList"] = match request["fn"] == "start" {
                        true => Value::Null,
                        false => revoked.clone(),
                    };
                    let can = request["can"].as_array_mut().unwrap();
                    can.retain(|kind| kind != "freshStatusLists");
                }
                rules_json(&request)
            };
            let policy = Policy::from_json(case["policy"].as_str().unwrap()).unwrap();
            let store = case["store"].as_str().unwrap();
            let guard = Case::new(case, policy, store, Box::new(core));
            let mut got = table_help_checked(guard.decide());
            let mut want = case["expect"].clone();
            if case["notYet"]
                .as_array()
                .is_some_and(|all| all.contains(&json!("rust")))
            {
                left_out += 1;
                continue;
            }
            if case["freeNote"] == true {
                for name in ["note", "log"] {
                    got[name] = Value::Null;
                    want[name] = Value::Null;
                }
            }
            let mut asked: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (kind, name) in guard.fetched.lock().unwrap().iter() {
                asked.entry(kind.clone()).or_default().push(name.clone());
            }
            // A registry that answers one at a time stops at the first DID
            // that is not clear: what the vector asked comes first here.
            if let (Some(asked), Some(wanted)) = (
                asked.get_mut("registry"),
                case["asked"]["registry"].as_array(),
            ) {
                asked.truncate(wanted.len());
            }
            let marked = guard.marked.lock().unwrap().first().cloned();
            for (what, got, want) in [
                ("the decision", got, &want),
                ("what was asked", json!(asked), &case["asked"]),
                ("what was marked", json!(marked), &case["replay"]),
            ] {
                if got != *want {
                    wrong.push(format!(
                        "{}: {what}\n  got  {got}\n  want {want}",
                        case["name"]
                    ));
                }
            }
            for (did, version) in case["seen"].as_object().into_iter().flatten() {
                assert_eq!(
                    guard.gate.seen.get(did).unwrap().as_deref(),
                    version.as_str()
                );
            }
            ran += 1;
        }
        assert!(
            wrong.is_empty(),
            "{} wrong:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
        println!("{file}: {ran} ran, {left_out} left out");
        ran
    }

    #[test]
    fn a_guard_starts_or_not_as_the_shared_vectors_say() {
        let all = vectors("guard-decision/vector.json");
        for case in all["start"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| is_for_rust(c))
        {
            let mut options = alone();
            for kind in case["can"].as_array().unwrap() {
                let kind: &'static str = kind.as_str().unwrap().to_string().leak();
                options = options.fetch::<Value>(kind, |_| Err("nothing is asked".into()));
            }
            let text = case["policy"].as_str().unwrap();
            let policy = Policy::read(text.as_bytes(), "<vector>");
            let guard = policy.and_then(|p| Guard::start(p, options, Box::new(rules_json)));
            let error = guard.err().map(|e| e.to_string());
            assert_eq!(error.as_deref(), case["error"].as_str(), "{}", case["name"]);
        }
    }

    /// The decision without its help, once the help is checked against the
    /// shared table: the shared vectors leave the help out.
    fn table_help_checked(mut decision: Value) -> Value {
        if let Some(help) = decision.as_object_mut().and_then(|d| d.remove("help")) {
            let want = match decision["allowed"] == true {
                true => None,
                false => help_for(
                    decision["reason"].as_str().unwrap_or(""),
                    decision["detail"].as_str(),
                ),
            };
            assert_eq!(help.as_str(), want, "the help of {decision}");
        }
        decision
    }

    #[test]
    fn each_round_of_the_shared_vectors_is_asked_for() {
        let (steps, all) = (
            vectors("guard-decision/steps.json"),
            vectors("guard-decision/vector.json"),
        );
        let all = all["cases"].as_array().unwrap();
        for steps in steps["cases"].as_array().unwrap() {
            let case = all.iter().find(|c| c["name"] == steps["case"]).unwrap();
            let rounds = steps["rounds"].as_array().unwrap().clone();
            let last = &rounds[rounds.len() - 1]["reply"];
            let ends = match last["next"] == "mark" {
                true => vec![
                    ("first", "ifFirst"),
                    ("used", "ifUsed"),
                    ("error", "ifFailed"),
                ],
                false => vec![("first", "decision")],
            };
            for (store, name) in ends {
                let left = Mutex::new(rounds.clone().into_iter());
                let core = move |request: &Value| {
                    if request["fn"] == "start" {
                        return Ok(json!({"errors": []}));
                    }
                    let round = left.lock().unwrap().next().unwrap();
                    assert_eq!(request["answers"], round["answers"]);
                    Ok(round["reply"].clone())
                };
                let guard = Case::new(case, policy(), store, Box::new(core));
                // The core's replies in steps.json leave out the help, which
                // the core adds from the shared table: the whole cases check it.
                let mut decision = guard.decide();
                decision.as_object_mut().unwrap().remove("help");
                assert_eq!(decision, last[name], "{} {store}", steps["case"]);
            }
        }
    }

    #[test]
    fn a_bad_reply_of_the_shared_vectors_is_a_no() {
        let steps = vectors("guard-decision/steps.json");
        assert_eq!(steps["maxRounds"], MAX_ROUNDS);
        let bad = steps["badReplies"].as_array().unwrap();
        assert!(bad.len() > 20);
        for bad in bad {
            let reply = serde_json::from_str(bad["reply"].as_str().unwrap());
            let (gate, _) = gate(alone(), reply.into_iter().collect());
            let decision = check(&gate);
            let got = json!({
                "allowed": decision.allowed, "reason": decision.reason, "detail": decision.detail,
            });
            assert_eq!(got, steps["notUsable"], "{}", bad["name"]);
        }
    }

    fn lines(headers: &Value) -> Vec<(String, String)> {
        let all = headers.as_array().unwrap().iter();
        all.map(|h| (h[0].as_str().unwrap().into(), h[1].as_str().unwrap().into()))
            .collect()
    }

    /// A guard for a case of the other calls, at the time of the case.
    fn gate_at(case: &Value) -> Guard {
        let now = crate::time::iso_to_epoch_seconds(case["now"].as_str().unwrap()).unwrap();
        let store = case["store"].as_str().unwrap_or("first");
        let options = GuardOptions::new()
            .replay_store(Told(store.into(), Seen::default()))
            .clock(move || SystemTime::UNIX_EPOCH + Duration::from_secs(now as u64));
        Guard::with_options(
            Policy::from_json(case["policy"].as_str().unwrap()).unwrap(),
            options,
        )
        .unwrap()
    }

    #[test]
    fn openai_calls_and_hasura_requests_are_decided_as_the_vectors_say() {
        let all = vectors("other-calls/vector.json");
        let not_yet = |c: &Value| {
            c["notYet"]
                .as_array()
                .is_some_and(|a| a.contains(&json!("rust")))
        };
        for case in all["openai"].as_array().unwrap() {
            if !is_for_rust(case) || not_yet(case) {
                continue;
            }
            let got = gate_at(case).check_openai_tool_call(
                &case["toolCall"].to_string(),
                case["credential"].as_str().unwrap_or_default(),
                case["resource"].as_str(),
                case["amount"].as_str(),
            );
            let want = &case["expect"];
            assert_eq!(
                json!([got.allowed, got.reason, got.detail]),
                json!([want["allowed"], want["reason"], want["detail"]]),
                "{}",
                case["name"]
            );
            if got.allowed {
                assert_eq!(
                    got.arguments.as_ref(),
                    Some(&case["arguments"]),
                    "{}",
                    case["name"]
                );
            }
        }
        for case in all["hasura"].as_array().unwrap() {
            if !is_for_rust(case) || not_yet(case) {
                continue;
            }
            let mut hook = HasuraWebhook::new(
                gate_at(case),
                case["resource"].as_str().unwrap(),
                case["roles"].clone(),
            )
            .unwrap();
            if let Some(name) = case["header"].as_str() {
                hook = hook.header(name);
            }
            let headers = lines(&case["headers"]);
            let headers: Vec<(&str, &str)> = headers
                .iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect();
            let got = hook.authenticate(&headers);
            assert_eq!(json!(got.status), case["status"], "{}", case["name"]);
            let body: Value = serde_json::from_str(&got.body).unwrap();
            let want = match &case["body"] {
                Value::String(text) => serde_json::from_str(text).unwrap(),
                other => other.clone(),
            };
            assert_eq!(body, want, "{}", case["name"]);
        }
    }

    /// No rules yet, for `target`, with `root` trusted. A did:key names only
    /// its Ed25519 key, so its ML-DSA key is pinned beside it.
    fn trusting(target: &str, root: &crate::sdk::AgentIdentity) -> crate::sdk::Rules {
        let ml = root.mldsa_public_key().unwrap();
        let pinned = json!({
            "ed25519": crate::multikey::encode_ed25519_public(&root.public_key()).unwrap(),
            "mldsa": crate::multikey::encode_mldsa_public(&ml).unwrap(),
        });
        let text = json!({"version": 1, "target": target, "trust": {"keys": {root.did(): pinned}}});
        crate::sdk::Rules::from_json(&text.to_string())
            .unwrap()
            .trusted_root(root.did())
    }

    #[test]
    fn a_revoked_did_is_refused_and_a_list_that_cannot_be_read_is_no_answer() {
        let agent = crate::sdk::AgentIdentity::create().unwrap();
        let rules = trusting("crm", &agent).allow("read", "a/**").unwrap();
        let registry = Arc::new(RevocationRegistry::new());
        let asked = registry.clone();
        let options = alone().revocation_registry(move |did| asked.is_revoked(did));
        let gate = Guard::with_options(rules, options).unwrap();
        let call = Call::new("read", "a/1");
        let sign = || agent.sign("read", "crm", "a/1").unwrap();
        assert!(gate.check(&sign(), &call).allowed);
        registry.revoke(agent.did(), None).unwrap();
        let refused = gate.check(&sign(), &call);
        assert_eq!(refused.reason.as_deref(), Some("credential revoked"));
        registry.reinstate(agent.did()).unwrap();
        assert!(gate.check(&sign(), &call).allowed);

        let web = RevocationRegistry::new().domain_lists(|_| Ok((500, Vec::new())));
        assert!(web.is_revoked("did:web:example.com:a").is_err());
        assert!(!web.is_revoked(agent.did()).unwrap());
        let web = RevocationRegistry::new().domain_lists(|_| Ok((200, b"{}".to_vec())));
        assert!(web.is_revoked("did:web:example.com:a").is_err());
        let web = RevocationRegistry::new().domain_lists(|_| Ok((404, Vec::new())));
        assert!(!web.is_revoked("did:web:example.com:a").unwrap());
    }

    #[test]
    fn an_amount_is_asked_for_only_when_all_else_passed() {
        let agent = crate::sdk::AgentIdentity::create().unwrap();
        let rules = trusting("bank", &agent).allow("pay", "a/**").unwrap();
        let gate = Guard::with_options(rules, alone()).unwrap();
        let asked = AtomicUsize::new(0);
        let amount = || {
            asked.fetch_add(1, Ordering::SeqCst);
            Some(5.0)
        };
        let credential = agent.sign("pay", "bank", "a/1").unwrap();
        let wrong = gate.check_with_amount(&credential, &Call::new("pay", "a/2"), amount);
        assert!(!wrong.allowed);
        assert_eq!(asked.load(Ordering::SeqCst), 0);
        // Signed with no amount, and the tool says 5.
        let refused = gate.check_with_amount(&credential, &Call::new("pay", "a/1"), amount);
        assert_eq!(
            refused.reason.as_deref(),
            Some("credential does not match request")
        );
        assert_eq!(asked.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn authority_epochs_need_a_trusted_authority_and_never_go_down() {
        assert!(AuthorityEpochs::new(&json!({})).is_err());
        let agent = crate::sdk::AgentIdentity::create().unwrap();
        let epochs = AuthorityEpochs::new(&json!([agent.did()])).unwrap();
        assert!(epochs.publish("{}").is_err());
        assert!(epochs.publish("not json").is_err());
        assert_eq!(epochs.epoch(agent.did()), None);
    }

    #[test]
    fn a_span_says_the_decision() {
        let agent = crate::sdk::AgentIdentity::create().unwrap();
        let rules = crate::sdk::Rules::new("crm")
            .trusted_root(agent.did())
            .allow("read", "a/**")
            .unwrap();
        let spans: Seen<Value> = Seen::default();
        let kept = spans.clone();
        let options = alone().on_span(&[], move |span| kept.lock().unwrap().push(span.clone()));
        let gate = Guard::with_options(rules, options).unwrap();
        assert!(!gate.check("", &Call::new("read", "a/1")).allowed);
        let spans = spans.lock().unwrap();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0]["name"], "vouch.guard");
    }

    #[test]
    fn your_own_store_and_the_domain_together() {
        struct Said(Value, Arc<Mutex<Vec<&'static str>>>);
        impl RevocationStore for Said {
            fn is_revoked(&self, _: &str) -> Result<bool, BoxError> {
                self.1.lock().unwrap().push("own");
                self.0.as_bool().ok_or_else(|| "no answer".into())
            }
            fn revoke(&self, _: &str, _: Option<i64>) -> Result<(), BoxError> {
                Ok(())
            }
            fn reinstate(&self, _: &str) -> Result<(), BoxError> {
                Ok(())
            }
        }
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/did-registry/vector.json"
        );
        let vector: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let did = "did:web:agent.example";
        let cases = vector["together"].as_array().unwrap();
        assert!(cases.len() >= 9);
        for case in cases {
            let asked: Arc<Mutex<Vec<&'static str>>> = Arc::default();
            let (domain, seen) = (case["domain"].clone(), asked.clone());
            let registry = RevocationRegistry::with_store(Said(case["own"].clone(), asked.clone()))
                .domain_lists(move |_| {
                    seen.lock().unwrap().push("domain");
                    match domain.as_bool() {
                        Some(true) => Ok((
                            200,
                            br#"{"revocations":[{"did":"did:web:agent.example","revoked_at":1,"reason":"lost"}],"updated_at":1}"#.to_vec(),
                        )),
                        Some(false) => Ok((404, Vec::new())),
                        None => Err("no answer".into()),
                    }
                });
            assert_eq!(
                registry.is_revoked(did).ok(),
                case["revoked"].as_bool(),
                "{}",
                case["name"]
            );
            assert_eq!(
                json!(*asked.lock().unwrap()),
                case["asked"],
                "{}",
                case["name"]
            );
        }
    }
}
