//! `Vitals`: a vitals service that checks an agent's heartbeats and gives
//! back signed live passes.
//!
//! ```
//! use vouch_core::sdk::{AgentIdentity, Vitals};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let agent = AgentIdentity::create()?;
//! let vitals = Vitals::new(AgentIdentity::create()?)?;
//! // The second signature is checked with the key you trust for the agent.
//! let second = agent.public_key_mldsa_multikey().ok_or("no ML-DSA key")?;
//! vitals.trust_agent(agent.did(), &second)?;
//!
//! let live_pass = vitals.check(&agent.heartbeat(vitals.did())?)?;
//! assert!(live_pass.contains("LivePass"));
//! # agent.stop_heartbeats();
//! # Ok(())
//! # }
//! ```

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Map, Value};

use super::AgentIdentity;
use crate::error::{CoreError, Result};
use crate::heartbeat_vitals::{refusal_words, sign_live_pass_with, VitalsService, VitalsSettings};

/// The clock, in nanoseconds since 1970.
pub(crate) fn now_ns() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0)
}

/// A vitals service refused a heartbeat. Its text says why in plain words;
/// `reasons` holds the codes.
#[derive(Debug, Clone)]
pub struct HeartbeatRefused {
    pub reasons: Vec<String>,
    pub message: String,
    /// The service's whole answer.
    pub answer: Value,
}

impl std::fmt::Display for HeartbeatRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HeartbeatRefused {}

/// More about a vitals service. Every member has a default.
#[derive(Debug, Clone, Default)]
pub struct VitalsOptions {
    /// The heartbeat interval in seconds (60 by default).
    pub every: Option<f64>,
    /// Other settings, by their JSON names: `maxMissed`, `livePassValidity`,
    /// `sessionLineage`, `agents`, `trustedAuthorities` and the rest.
    /// `requirePostQuantum: false` takes heartbeats with one signature, and
    /// `postQuantum: false` signs live passes with one, for agents and guards
    /// on an older version.
    pub settings: Map<String, Value>,
}

/// A vitals service: it checks heartbeats and signs live passes with its
/// own identity. It never gives a live pass to a heartbeat from its own DID
/// or its own key.
pub struct Vitals {
    identity: AgentIdentity,
    service: Mutex<VitalsService>,
    /// The ML-DSA key of the second signature on each live pass.
    mldsa: Option<crate::pq::MlDsaKeyPair>,
}

impl Vitals {
    /// A vitals service with the default settings: a heartbeat every 60
    /// seconds, and every heartbeat must name this service.
    pub fn new(identity: AgentIdentity) -> Result<Self> {
        Self::with_options(identity, VitalsOptions::default())
    }

    /// A vitals service with settings of your own.
    pub fn with_options(identity: AgentIdentity, options: VitalsOptions) -> Result<Self> {
        let mut settings = options.settings;
        for own in ["did", "ownKey", "refuseOwn", "verificationMethod"] {
            if settings.contains_key(own) {
                return Err(CoreError::Json(format!(
                    "a vitals service takes {own} from its identity: leave it out"
                )));
            }
        }
        let mldsa = match settings.shift_remove("postQuantum") {
            None | Some(Value::Null) | Some(Value::Bool(true)) => {
                Some(identity.record_key("a live pass", "the setting \"postQuantum\": false")?)
            }
            Some(Value::Bool(false)) => None,
            Some(_) => {
                return Err(CoreError::Json(
                    "settings.postQuantum must be true or false".into(),
                ))
            }
        };
        settings.insert("did".into(), json!(identity.did()));
        settings.insert(
            "ownKey".into(),
            json!(crate::multikey::encode_ed25519_public(
                &identity.public_key()
            )?),
        );
        settings.insert("refuseOwn".into(), json!(true));
        settings.entry("requireAudience").or_insert(json!(true));
        if let Some(every) = options.every {
            if !(every.is_finite() && every > 0.0) {
                return Err(CoreError::Json(
                    "every must be a number of seconds above 0".into(),
                ));
            }
            settings.insert("interval".into(), json!(every));
        }
        let settings = VitalsSettings::from_json(&Value::Object(settings))?;
        Ok(Self {
            service: Mutex::new(VitalsService::new(settings, now_ns())),
            identity,
            mldsa,
        })
    }

    /// The service's DID: what agents name in `agent.heartbeat(to)`.
    pub fn did(&self) -> &str {
        self.identity.did()
    }

    /// Take `mldsa_public_key` (the "u" Multikey the agent prints with
    /// `vouch whoami --mldsa-key`) as the key that checks the second signature
    /// of the heartbeats of `agent`, a did:key DID. Give any other DID both
    /// its keys in the setting `agentKeys`.
    pub fn trust_agent(&self, agent: &str, mldsa_public_key: &str) -> Result<()> {
        self.service()
            .trust_agent(agent, &json!({"mldsa": mldsa_public_key}))
    }

    fn service(&self) -> std::sync::MutexGuard<'_, VitalsService> {
        self.service.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The service's answer to one heartbeat (its JSON text), as a vitals
    /// service sends it: `{"ok": true, "livePass": <signed>, ...}` or
    /// `{"ok": false, "reasons": [...], "words": ...}`.
    pub fn answer(&self, heartbeat: &str) -> Value {
        self.answer_at(heartbeat, now_ns())
    }

    pub(crate) fn answer_at(&self, heartbeat: &str, now: i128) -> Value {
        let verdict = self.service().check_text(heartbeat, now);
        let mut answer = verdict.to_json();
        if let Some(pass) = &verdict.live_pass {
            match self.sign(pass, now) {
                Ok(signed) => answer["livePass"] = Value::Object(signed),
                Err(e) => {
                    answer = json!({
                        "ok": false,
                        "reasons": ["live_pass_unsigned"],
                        "words": format!("The vitals service could not sign the live pass: {e}"),
                        "livePass": null,
                    });
                }
            }
        }
        answer
    }

    fn sign(&self, pass: &Map<String, Value>, now: i128) -> Result<Map<String, Value>> {
        let method = crate::verification_method::ed25519_method(self.did());
        let created = crate::time::epoch_seconds_to_iso(now.div_euclid(1_000_000_000) as i64);
        let second = format!("{}#key-2", self.did());
        sign_live_pass_with(
            pass,
            &method,
            &self.identity.public_key(),
            &mut |input| self.identity.sign_bytes(input),
            self.mldsa.as_ref().map(|key| crate::hybrid::PqSigner {
                key,
                verification_method: &second,
            }),
            &created,
        )
    }

    /// Check one heartbeat and give back the signed live pass, as JSON text.
    pub fn check(&self, heartbeat: &str) -> std::result::Result<String, HeartbeatRefused> {
        refused_or_pass(self.answer(heartbeat))
    }

    /// Take a newer authority state about an agent from anyone. Says
    /// whether it was kept, and why.
    pub fn push_authority_state(&self, state: &str) -> (bool, String) {
        match crate::jcs::parse_deep(state) {
            Ok(value) => self.service().push_authority_state(&value, now_ns()),
            Err(_) => (false, "authority_state_invalid".into()),
        }
    }

    /// The operator's reset of one session. True when it was latched.
    pub fn reset_session(&self, agent: &str, session_id: &str) -> bool {
        self.service().reset_session(agent, session_id, now_ns())
    }

    /// The operator's reset after an agent rotated its key (an Ed25519
    /// multikey). True when the agent was frozen.
    pub fn rotate_agent_key(&self, agent: &str, new_key: &str) -> Result<bool> {
        self.service().rotate_agent_key(agent, new_key)
    }

    /// The operator's reset of the authority records kept for an agent
    /// (of one issuer, or all). Says how many went.
    pub fn reset_authority(&self, agent: &str, issuer: Option<&str>) -> usize {
        self.service().reset_authority(agent, issuer)
    }

    /// What the service keeps of one session, as JSON, or None.
    pub fn session_state(&self, agent: &str, session_id: &str) -> Option<Value> {
        self.service()
            .session_state(agent, session_id, now_ns())
            .map(Value::Object)
    }

    /// The sessions the service keeps, as `["did", "session id"]` texts.
    pub fn known_sessions(&self) -> Vec<String> {
        self.service().known_sessions(now_ns())
    }

    /// An agent's lineage records: its chain head, frozen keys, proofs and
    /// authority records.
    pub fn lineage(&self, agent: &str) -> Value {
        self.service().lineage_view(agent)
    }
}

/// The live pass of an answer, or the refusal it says.
pub(crate) fn refused_or_pass(answer: Value) -> std::result::Result<String, HeartbeatRefused> {
    if answer["ok"] == json!(true) && answer["livePass"].is_object() {
        return Ok(answer["livePass"].to_string());
    }
    let reasons: Vec<String> = answer["reasons"]
        .as_array()
        .map(|r| {
            r.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Err(HeartbeatRefused {
        message: answer["words"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| refusal_words(&reasons)),
        reasons,
        answer,
    })
}

impl std::fmt::Debug for Vitals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Vitals({:?})", self.did())
    }
}
