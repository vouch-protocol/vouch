//! The guard's extras: an agent card, an OpenAI tool call, the Hasura
//! webhook, a DID revocation registry, authority epochs and SPIFFE bindings.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Mutex;

use serde_json::{json, Map, Value};

use super::{Answer, Decision, Guard};
use crate::authority_state::{
    parse_json_no_duplicates, trusted_authority_pins_from_json, verify_authority_state_bound_with,
    AuthorityKeys,
};
use crate::record_proof::SecondProof;
use crate::sdk::second_signature::note_checked;
use crate::sdk::{protocol_time, BoxError};

impl Guard {
    /// Whether an A2A Agent Card's credential is good for the card. `card` is
    /// the card as the text you received. A card is shown to many, so its
    /// credential is not used up, unless `single_use` is true.
    pub fn check_agent_card(&self, card: &str, single_use: bool) -> Decision {
        let call = json!({"action": crate::agent_card::CARD_ACTION});
        self.spanned("a2a", &call, || {
            let input = json!({"card": card, "singleUse": single_use});
            self.decide_input(input, single_use, None)
        })
    }

    /// Whether a tool call an OpenAI model asked for may run. `tool_call` is
    /// the call as JSON text, and `credential` came beside it. `resource` and
    /// `amount` are as in [`ToolOptions`](super::ToolOptions).
    ///
    /// Run the function with the [`arguments`](Decision::arguments) of the
    /// answer.
    pub fn check_openai_tool_call(
        &self,
        tool_call: &str,
        credential: &str,
        resource: Option<&str>,
        amount: Option<&str>,
    ) -> Decision {
        const UNREADABLE: &str = "the tool call cannot be read";
        // The call as the trail shows it: never its arguments.
        self.spanned_seen("openai", &Value::Null, |seen| -> Answer {
            let mut asked = (self.core)(&json!({
                "fn": "openaiCall",
                "toolCall": tool_call,
                "resource": resource,
                "amount": amount,
            }))
            .map_err(|e| format!("{UNREADABLE}: {e}"))?;
            if !asked["call"].is_object() {
                Err(UNREADABLE)?;
            }
            let arguments = asked["arguments"].take();
            *seen = super::shown_call(&asked["call"]);
            let mut call = asked["call"].take();
            let signed = super::job_call(credential, &mut call, [&arguments]);
            let input = json!({"credential": credential, "call": call});
            let input = self.with_job(input, Some(&signed));
            let (mut decision, line) =
                self.decide_input(input, super::true_unless_false(&call), None)?;
            if decision.allowed {
                decision.arguments = Some(arguments);
            }
            Ok((decision, line))
        })
    }
}

/// What the Hasura webhook answers a request with.
#[derive(Debug, Clone)]
pub struct HasuraResponse {
    pub allowed: bool,
    /// 200 or 401.
    pub status: u16,
    /// The JSON body: the session variables, or `{"error": reason}`.
    pub body: String,
}

/// The auth webhook Hasura GraphQL Engine calls for each request. Serve
/// [`authenticate`](Self::authenticate) with the server of your choice.
#[derive(Debug)]
pub struct HasuraWebhook {
    guard: Guard,
    resource: String,
    header: Option<String>,
    roles: Value,
}

impl HasuraWebhook {
    /// `resource` is the GraphQL endpoint URL the agents sign for. `roles`
    /// says which signer has which Hasura role: `{"didRoles", "orgRoles",
    /// "orgPrefixRoles", "defaultRole", "delegatedRole"}`, or null.
    pub fn new(guard: Guard, resource: impl Into<String>, roles: Value) -> Result<Self, BoxError> {
        let resource = resource.into();
        if resource.is_empty() {
            return Err(
                "HasuraWebhook needs resource: the GraphQL endpoint URL agents sign for".into(),
            );
        }
        if guard.policy.read.target.as_deref().unwrap_or("").is_empty() {
            return Err("the policy has no target, the name callers sign for".into());
        }
        // Roles that cannot be read are found now, not at the first request.
        (guard.core)(&json!({
            "fn": "hasuraSession",
            "decision": {"allowed": false, "reason": null},
            "roles": roles,
        }))?;
        Ok(HasuraWebhook {
            guard,
            resource,
            header: None,
            roles,
        })
    }

    /// The request header that carries the credential, when it is not
    /// `Vouch-Credential`.
    pub fn header(mut self, name: impl Into<String>) -> Self {
        self.header = Some(name.into());
        self
    }

    /// Decide one request from its header lines, one pair for each line.
    pub fn authenticate(&self, headers: &[(&str, &str)]) -> HasuraResponse {
        let refused = |reason: &str| HasuraResponse {
            allowed: false,
            status: 401,
            body: json!({ "error": reason }).to_string(),
        };
        let gate = &self.guard;
        let lines: Vec<[&str; 2]> = headers.iter().map(|(n, v)| [*n, *v]).collect();
        let mut request = json!({
            "fn": "hasuraCall", "headers": lines, "resource": self.resource,
            "roles": self.roles,
        });
        if let Some(header) = &self.header {
            request["header"] = header.as_str().into();
        }
        let Ok(asked) = (gate.core)(&request) else {
            return refused(super::REASON);
        };
        let credential = asked["credential"].as_str().unwrap_or_default();
        let decision = gate.spanned("hasura", &asked["call"], || {
            gate.decide(credential, &asked["call"])
        });
        let answer = (gate.core)(&json!({
            "fn": "hasuraSession",
            "decision": {
                "allowed": decision.allowed,
                "reason": decision.reason,
                "passport": decision.passport,
            },
            "roles": self.roles,
        }));
        let read = |answer: Value| {
            Some(HasuraResponse {
                allowed: decision.allowed && answer["allowed"] == true,
                status: u16::try_from(answer["status"].as_u64()?).ok()?,
                body: answer["body"].as_str()?.to_string(),
            })
        };
        answer
            .ok()
            .and_then(read)
            .filter(|r| r.allowed == decision.allowed)
            .unwrap_or_else(|| refused(super::REASON))
    }
}

/// Gets one domain's revocation list: the HTTP status and the body.
type FetchList = Box<dyn Fn(&str) -> Result<(u16, Vec<u8>), BoxError> + Send + Sync>;

/// Where your own revocations are kept. [`MemoryRevocationStore`] keeps them
/// in this process. Write your own over Redis or a database to share them
/// between servers, or to keep them over a restart.
pub trait RevocationStore: Send + Sync {
    /// Whether `did` is revoked now. An error means the store cannot say, and
    /// the guard then refuses the call.
    fn is_revoked(&self, did: &str) -> Result<bool, BoxError>;
    /// Revoke `did`, at once or from a time (seconds since 1970).
    fn revoke(&self, did: &str, effective_from: Option<i64>) -> Result<(), BoxError>;
    /// Take `did` off the list.
    fn reinstate(&self, did: &str) -> Result<(), BoxError>;
}

/// Revocations kept in this process. They are gone after a restart.
#[derive(Debug, Default)]
pub struct MemoryRevocationStore {
    /// By DID, the second from which the revocation counts.
    own: Mutex<HashMap<String, Option<i64>>>,
}

impl MemoryRevocationStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl RevocationStore for MemoryRevocationStore {
    fn is_revoked(&self, did: &str) -> Result<bool, BoxError> {
        let now = protocol_time(std::time::SystemTime::now());
        let seconds = crate::time::iso_to_epoch_seconds(&now)?;
        let own = self.own.lock().map_err(|_| "the store cannot be read")?;
        Ok(own
            .get(did)
            .is_some_and(|from| from.is_none_or(|from| seconds >= from)))
    }

    fn revoke(&self, did: &str, effective_from: Option<i64>) -> Result<(), BoxError> {
        let mut own = self.own.lock().map_err(|_| "the store cannot be written")?;
        own.insert(did.into(), effective_from);
        Ok(())
    }

    fn reinstate(&self, did: &str) -> Result<(), BoxError> {
        let mut own = self.own.lock().map_err(|_| "the store cannot be written")?;
        own.remove(did);
        Ok(())
    }
}

/// DIDs you revoked, and the lists that domains publish about their own
/// agents. Give it to a guard with
/// `GuardOptions::new().revocation_registry(move |did| registry.is_revoked(did))`.
pub struct RevocationRegistry {
    own: Box<dyn RevocationStore>,
    fetch: Option<FetchList>,
}

impl Default for RevocationRegistry {
    fn default() -> Self {
        Self::with_store(MemoryRevocationStore::new())
    }
}

impl RevocationRegistry {
    /// A registry that keeps your revocations in memory.
    pub fn new() -> Self {
        Self::default()
    }

    /// A registry that keeps your revocations in `store`.
    pub fn with_store(store: impl RevocationStore + 'static) -> Self {
        RevocationRegistry {
            own: Box::new(store),
            fetch: None,
        }
    }

    /// Also ask the domain of a did:web or did:webvh for its list at
    /// `/.well-known/did-revocations.json`. `fetch` gets one address over
    /// https, with no redirects and a time limit of its own.
    pub fn domain_lists(
        mut self,
        fetch: impl Fn(&str) -> Result<(u16, Vec<u8>), BoxError> + Send + Sync + 'static,
    ) -> Self {
        self.fetch = Some(Box::new(fetch));
        self
    }

    /// Revoke a DID, at once or from a time (seconds since 1970).
    pub fn revoke(&self, did: &str, effective_from: Option<i64>) -> Result<(), BoxError> {
        self.own.revoke(did, effective_from)
    }

    /// Take a DID off your own list. A domain's list is not changed.
    pub fn reinstate(&self, did: &str) -> Result<(), BoxError> {
        self.own.reinstate(did)
    }

    /// Whether `did` is revoked. An error means nobody knows.
    pub fn is_revoked(&self, did: &str) -> Result<bool, BoxError> {
        if self.own.is_revoked(did)? {
            return Ok(true);
        }
        let Some(fetch) = &self.fetch else {
            return Ok(false);
        };
        let Some(url) = crate::did_registry::registry_url(did)? else {
            return Ok(false);
        };
        let (status, body) = fetch(&url)?;
        let now = protocol_time(std::time::SystemTime::now());
        let answer = crate::did_registry::registry_read_json(&json!({
            "fn": "registryRead",
            "did": did,
            "status": status,
            "body": {"b64": base64(&body)},
            "now": now,
        }))?;
        answer["revoked"]
            .as_bool()
            .ok_or_else(|| "the revocation list cannot be used".into())
    }
}

fn base64(bytes: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    STANDARD.encode(bytes)
}

/// The highest authority epoch verified for each DID, from the
/// AuthorityStates its trusted authorities publish. Give it to a guard with
/// [`GuardOptions::authority_epochs`](super::GuardOptions::authority_epochs):
/// each grant of a chain must then hold its delegate's current epoch.
#[derive(Debug)]
pub struct AuthorityEpochs {
    trusted: BTreeMap<String, AuthorityKeys>,
    require_post_quantum: Option<bool>,
    /// Subject DID, then authority DID: the highest epoch it said.
    highest: Mutex<HashMap<String, BTreeMap<String, i64>>>,
}

impl AuthorityEpochs {
    /// `trusted` is `{authority DID: base64 Ed25519 key, or null for a
    /// did:key}`, or a list of did:key DIDs. An authority signs with two
    /// keys, so give both: `{"ed25519": base64 key or null, "mldsa": "u"
    /// Multikey}`. Each is then checked.
    pub fn new(trusted: &Value) -> Result<Self, BoxError> {
        let trusted = trusted_authority_pins_from_json(trusted)?;
        if trusted.is_empty() {
            return Err("trustedAuthorities is empty".into());
        }
        Ok(AuthorityEpochs {
            trusted,
            require_post_quantum: None,
            highest: Mutex::default(),
        })
    }

    /// What to ask of a state's second signature. `None`, the default, and
    /// `Some(true)` refuse a state with one. `Some(false)` checks the Ed25519 one
    /// alone, for an authority on an older version.
    pub fn require_post_quantum(mut self, both: Option<bool>) -> Self {
        self.require_post_quantum = both;
        self
    }

    /// Verify a state (JSON text) under a trusted authority and keep its
    /// epoch. The answer is its subject's highest epoch, which never goes
    /// down.
    pub fn publish(&self, state: &str) -> Result<i64, BoxError> {
        const REFUSED: &str = "the authority state does not verify under a trusted authority";
        let state = parse_json_no_duplicates(state).map_err(|_| REFUSED)?;
        let now = protocol_time(std::time::SystemTime::now());
        let second = match self.require_post_quantum {
            None | Some(true) => SecondProof::Required,
            Some(false) => SecondProof::Skipped,
        };
        let rule = second.with_key(None);
        let passport = verify_authority_state_bound_with(
            &state,
            None,
            Some(&self.trusted),
            None,
            rule,
            &now,
            30,
        )?;
        let issuer = crate::authority_state::authority_issuer(&state);
        let keys = issuer.and_then(|did| self.trusted.get(did));
        // A state of an authority nobody trusts here is no one to ask about.
        if let Some(keys) = keys {
            let key_given = keys.mldsa.is_some();
            note_checked(
                &state,
                passport.is_some(),
                key_given,
                self.require_post_quantum,
            );
        }
        let passport = passport.ok_or(REFUSED)?;
        let mut highest = self
            .highest
            .lock()
            .map_err(|_| "the epochs cannot be read")?;
        let said = highest.entry(passport.subject_did).or_default();
        let epoch = said.entry(passport.issuer_did).or_default();
        *epoch = (*epoch).max(passport.authority_epoch);
        Ok(said.values().copied().max().unwrap_or_default())
    }

    /// The highest epoch verified for `did`, or None when none was.
    pub fn epoch(&self, did: &str) -> Option<i64> {
        let highest = self.highest.lock().ok()?;
        highest.get(did)?.values().copied().max()
    }

    /// What each authority said of `did`.
    pub(super) fn said(&self, did: &str) -> Map<String, Value> {
        let highest = self.highest.lock().ok();
        let said = highest.as_ref().and_then(|h| h.get(did));
        said.into_iter()
            .flatten()
            .map(|(by, epoch)| (by.clone(), json!(epoch)))
            .collect()
    }
}

/// The SPIFFE bindings a guard accepts. Give it to a guard with
/// [`GuardOptions::spiffe`](super::GuardOptions::spiffe), and set
/// [`Call::peer_spiffe_id`](super::Call) on each call.
#[derive(Debug, Clone)]
pub struct SpiffeBindings {
    bindings: Vec<Value>,
    file: Option<PathBuf>,
    trust_domains: Option<Vec<String>>,
    accept_presented: bool,
    clock_skew_seconds: u64,
}

/// The largest bindings file read.
const MAX_FILE: u64 = 8 * 1024 * 1024;

impl SpiffeBindings {
    /// The binding credentials themselves.
    pub fn new(bindings: Vec<Value>) -> Self {
        SpiffeBindings {
            bindings,
            file: None,
            trust_domains: None,
            accept_presented: false,
            clock_skew_seconds: 30,
        }
    }

    /// The file that `vouch bind` writes. It is read at every check.
    pub fn from_file(path: impl Into<PathBuf>) -> Self {
        SpiffeBindings {
            file: Some(path.into()),
            ..Self::new(Vec::new())
        }
    }

    /// The only trust domains accepted.
    pub fn trust_domains(mut self, domains: &[&str]) -> Self {
        self.trust_domains = Some(domains.iter().map(|d| d.to_string()).collect());
        self
    }

    /// Also accept a binding that comes with the call.
    pub fn accept_presented(mut self) -> Self {
        self.accept_presented = true;
        self
    }

    /// Allowed clock drift for a binding's window.
    pub fn clock_skew_seconds(mut self, seconds: u64) -> Self {
        self.clock_skew_seconds = seconds;
        self
    }

    /// The bindings as the core takes them.
    pub(super) fn to_json(&self) -> Result<Value, String> {
        let mut bindings = self.bindings.clone();
        if let Some(path) = &self.file {
            // While the file cannot be used, nothing in it counts.
            bindings.extend(read_file(path).unwrap_or_default());
        }
        Ok(json!({
            "bindings": bindings,
            "trustDomains": self.trust_domains,
            "acceptPresented": self.accept_presented,
            "clockSkewSeconds": self.clock_skew_seconds,
        }))
    }
}

fn read_file(path: &std::path::Path) -> Option<Vec<Value>> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_FILE + 1).read_to_string(&mut text).ok()?;
    if text.len() as u64 > MAX_FILE {
        return None;
    }
    match parse_json_no_duplicates(text.trim_start_matches('\u{feff}')).ok()? {
        Value::Array(all) => Some(all),
        one @ Value::Object(_) => Some(vec![one]),
        _ => None,
    }
}
