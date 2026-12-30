//! Heartbeats on the agent's side: `agent.heartbeat(to)` makes one signed
//! heartbeat, `agent.start_heartbeats(...)` sends one every interval on a
//! thread of its own, and `agent.live_pass()` is the latest live pass.
//!
//! One agent DID has one heartbeat session in a program. Its first call
//! names the vitals service the heartbeats are for; later calls must name
//! the same one, until `agent.stop_heartbeats()`.
//!
//! ```
//! use std::sync::Arc;
//! use std::time::Duration;
//! use vouch_core::sdk::{AgentIdentity, Vitals};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let agent = AgentIdentity::create()?;
//! let vitals = Arc::new(Vitals::new(AgentIdentity::create()?)?);
//!
//! agent.start_heartbeats(&vitals, Duration::from_secs(60))?;
//! assert!(agent.live_pass().is_some());
//! agent.stop_heartbeats();
//! # Ok(())
//! # }
//! ```

use std::collections::HashMap;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{json, Value};

use super::vitals::{now_ns, Vitals};
use super::{AgentIdentity, BoxError, SignFunction};
use crate::canary::CanaryChain;
use crate::error::{CoreError, Result};
use crate::heartbeat_agent::{vitals_dids, AgentSession};

fn no(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

fn now_iso() -> String {
    crate::time::epoch_seconds_to_iso(now_ns().div_euclid(1_000_000_000) as i64)
}

/// One agent's heartbeat session: it makes each heartbeat, signs it with
/// the agent's key and keeps the canary chain going.
pub struct HeartbeatSession {
    state: AgentSession,
    chain: CanaryChain,
    sign: SignFunction,
}

impl std::fmt::Debug for HeartbeatSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HeartbeatSession({:?})", self.state.session_id)
    }
}

impl HeartbeatSession {
    /// A new session of `agent`, for the vitals services `to` (one DID or
    /// several).
    pub fn new(agent: &AgentIdentity, to: &[&str]) -> Result<Self> {
        Self::following(agent, to, None)
    }

    fn following(agent: &AgentIdentity, to: &[&str], after: Option<&str>) -> Result<Self> {
        let mut start = serde_json::Map::new();
        start.insert("did".into(), json!(agent.did()));
        start.insert(
            "publicKey".into(),
            json!(crate::multikey::encode_ed25519_public(&agent.public_key())?),
        );
        start.insert(
            "sessionId".into(),
            json!(crate::issuance::new_credential_id()?),
        );
        start.insert("to".into(), json!(to));
        if let Some(after) = after {
            start.insert("predecessor".into(), json!({"session": after}));
        }
        Ok(Self {
            state: AgentSession::start(&start)?,
            chain: CanaryChain::new(),
            sign: agent.sign_function()?,
        })
    }

    /// This session's id.
    pub fn session_id(&self) -> &str {
        &self.state.session_id
    }

    /// The number of the next heartbeat in this session, from 0.
    pub fn interval_index(&self) -> u64 {
        self.state.interval_index
    }

    /// Record one action the agent took. The next heartbeat reports it.
    pub fn record_action(&mut self, action: &str) -> Result<()> {
        let event = json!({"actions": [action]});
        self.state.record(event.as_object().expect("an object"))
    }

    /// Record one call the agent made, for the activity summary. The next
    /// heartbeat's `lastCallAt` is now.
    pub fn record_api_call(
        &mut self,
        endpoint: &str,
        tokens: u64,
        resource: Option<&str>,
    ) -> Result<()> {
        let event = json!({"calls": [{
            "endpoint": endpoint, "tokens": tokens, "resource": resource,
        }], "now": now_iso()});
        self.state.record(event.as_object().expect("an object"))
    }

    fn finish(&mut self, mut next: AgentSession) -> Result<String> {
        let input = next
            .signing_input()?
            .ok_or_else(|| no("no heartbeat waits for a signature"))?;
        let signature =
            (self.sign)(&input).map_err(|e| no(format!("the signer did not sign: {e}")))?;
        let wire = next.signed(&signature)?;
        self.state = next;
        Ok(Value::Object(wire).to_string())
    }

    /// The next heartbeat, signed, as JSON text. A signer that fails moves
    /// nothing: the next call makes the same heartbeat.
    pub fn build(&mut self) -> Result<String> {
        let (step, fresh) = self.chain.peek()?;
        let mut next = self.state.clone();
        next.build(&now_iso(), &step.commitment, step.reveal.as_deref())?;
        let heartbeat = self.finish(next)?;
        self.chain.keep(fresh);
        Ok(heartbeat)
    }

    /// The last heartbeat again, dated at least a second later. Send it
    /// after a failed send or a lost answer.
    pub fn retry(&mut self) -> Result<String> {
        let mut next = self.state.clone();
        next.resend(&now_iso())?;
        self.finish(next)
    }

    /// Start a new session that follows this one (after a vitals service
    /// said this one lapsed or broke). Returns the new session id.
    pub fn start_new_session(&mut self, follow: Option<&str>) -> Result<String> {
        let id = crate::issuance::new_credential_id()?;
        self.state.new_session(&id, follow)?;
        self.chain = CanaryChain::new();
        Ok(id)
    }

    /// A vitals service accepted a heartbeat of `session_id`.
    pub fn confirm(&mut self, session_id: &str) {
        self.state.confirm(session_id);
    }

    /// What the timer does about the service's answer to the heartbeat
    /// sent last, decided by the core: `{"outcome", "resend", "problem"}`.
    fn read_answer(&mut self, answer: &Value) -> Result<serde_json::Map<String, Value>> {
        let id = crate::issuance::new_credential_id()?;
        let read = self.state.read_answer(answer, &id)?;
        if read["outcome"] == json!("newSession") {
            self.chain = CanaryChain::new();
        }
        Ok(read)
    }
}

/// Where the heartbeat timer sends: a vitals service in this program, or a
/// function of yours that sends the heartbeat text and gives back the
/// service's answer text.
#[derive(Clone)]
#[allow(clippy::type_complexity)]
pub enum HeartbeatTarget {
    Vitals(Arc<Vitals>),
    Send {
        did: String,
        send: Arc<dyn Fn(&str) -> std::result::Result<String, BoxError> + Send + Sync>,
    },
}

impl HeartbeatTarget {
    fn did(&self) -> &str {
        match self {
            Self::Vitals(v) => v.did(),
            Self::Send { did, .. } => did,
        }
    }

    fn answer(&self, heartbeat: &str) -> std::result::Result<Value, String> {
        match self {
            Self::Vitals(v) => Ok(v.answer(heartbeat)),
            Self::Send { send, .. } => {
                let text = send(heartbeat).map_err(|e| e.to_string())?;
                crate::jcs::parse_deep(&text).map_err(|e| e.to_string())
            }
        }
    }
}

struct Timer {
    stop: Sender<()>,
    thread: JoinHandle<()>,
}

struct Beats {
    session: Mutex<HeartbeatSession>,
    live_pass: Mutex<Option<String>>,
    timer: Mutex<Option<Timer>>,
}

fn table() -> &'static Mutex<HashMap<String, Arc<Beats>>> {
    static BEATS: OnceLock<Mutex<HashMap<String, Arc<Beats>>>> = OnceLock::new();
    BEATS.get_or_init(Default::default)
}

/// The last session of each DID whose heartbeats were stopped: its next
/// session follows it.
fn ended() -> &'static Mutex<HashMap<String, String>> {
    static ENDED: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    ENDED.get_or_init(Default::default)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn beats_for(agent: &AgentIdentity, to: &[&str]) -> Result<Arc<Beats>> {
    let to_value = json!(to);
    vitals_dids(agent.did(), &to_value)?;
    let mut all = lock(table());
    if let Some(beats) = all.get(agent.did()) {
        lock(&beats.session).state.check_to(&to_value)?;
        return Ok(beats.clone());
    }
    let after = lock(ended()).get(agent.did()).cloned();
    let session = HeartbeatSession::following(agent, to, after.as_deref())?;
    let beats = Arc::new(Beats {
        session: Mutex::new(session),
        live_pass: Mutex::new(None),
        timer: Mutex::new(None),
    });
    all.insert(agent.did().to_string(), beats.clone());
    Ok(beats)
}

/// One beat of the timer: build (or resend after a failed send), send, and
/// read the answer.
fn beat(beats: &Beats, target: &HeartbeatTarget, resend: &mut bool) -> Option<String> {
    let mut session = lock(&beats.session);
    let heartbeat = if *resend {
        session.retry()
    } else {
        session.build()
    };
    let heartbeat = match heartbeat {
        Ok(h) => h,
        Err(e) => return Some(e.to_string()),
    };
    let answer = match target.answer(&heartbeat) {
        Ok(a) => a,
        Err(e) => {
            *resend = true;
            return Some(format!("the heartbeat was not delivered: {e}"));
        }
    };
    // Until the answer is read as accepted, the next beat sends this one again.
    *resend = true;
    let read = match session.read_answer(&answer) {
        Ok(read) => read,
        Err(e) => return Some(e.to_string()),
    };
    *resend = read["resend"] == json!(true);
    if read["outcome"] != json!("pass") {
        return read["problem"].as_str().map(str::to_string);
    }
    match crate::heartbeat_agent::live_pass_of(&answer) {
        Some(pass) => {
            *lock(&beats.live_pass) = Some(pass.to_string());
            None
        }
        None => Some("the answer carries no live pass".into()),
    }
}

impl AgentIdentity {
    /// One signed heartbeat for the vitals service `to` (its DID), as JSON
    /// text. Send it to the service; `vitals.check(&heartbeat)` gives the
    /// live pass.
    pub fn heartbeat(&self, to: &str) -> Result<String> {
        self.heartbeat_to(&[to])
    }

    /// [`Self::heartbeat`] for several vitals services at once (a quorum).
    pub fn heartbeat_to(&self, to: &[&str]) -> Result<String> {
        let beats = beats_for(self, to)?;
        if lock(&beats.timer).is_some() {
            return Err(no(
                "This agent's heartbeats run on a timer. Read agent.live_pass(), or call \
                 agent.stop_heartbeats() first.",
            ));
        }
        let mut session = lock(&beats.session);
        session.build()
    }

    /// The last heartbeat again, with a fresh time. Use it after a failed
    /// send or a lost answer.
    pub fn retry_heartbeat(&self) -> Result<String> {
        let beats = lock(table())
            .get(self.did())
            .cloned()
            .ok_or_else(|| no("there is no heartbeat to retry: build one first"))?;
        let mut session = lock(&beats.session);
        session.retry()
    }

    /// Send a heartbeat to `vitals` now and then every `every`, on a thread
    /// of its own, until [`Self::stop_heartbeats`]. The first one is sent
    /// before this returns.
    pub fn start_heartbeats(&self, vitals: &Arc<Vitals>, every: Duration) -> Result<()> {
        self.start_heartbeats_with(HeartbeatTarget::Vitals(vitals.clone()), every, None)
    }

    /// [`Self::start_heartbeats`] to any target, with a function told about
    /// each problem (a refusal, a failed send) in plain words.
    #[allow(clippy::type_complexity)]
    pub fn start_heartbeats_with(
        &self,
        target: HeartbeatTarget,
        every: Duration,
        on_problem: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    ) -> Result<()> {
        if every.is_zero() {
            return Err(no("every must be a number of seconds above 0"));
        }
        let beats = beats_for(self, &[target.did()])?;
        let mut timer = lock(&beats.timer);
        if timer.is_some() {
            return Err(no("This agent's heartbeats already run on a timer"));
        }
        let mut resend = false;
        if let Some(problem) = beat(&beats, &target, &mut resend) {
            if let Some(tell) = &on_problem {
                tell(&problem);
            }
        }
        let (stop, wait) = channel::<()>();
        let held = beats.clone();
        let thread = std::thread::Builder::new()
            .name("vouch-heartbeats".into())
            .spawn(move || loop {
                match wait.recv_timeout(every) {
                    Err(RecvTimeoutError::Timeout) => {}
                    _ => return,
                }
                if let Some(problem) = beat(&held, &target, &mut resend) {
                    if let Some(tell) = &on_problem {
                        tell(&problem);
                    }
                }
            })
            .map_err(|e| no(format!("cannot start the heartbeat thread: {e}")))?;
        *timer = Some(Timer { stop, thread });
        Ok(())
    }

    /// Stop the heartbeats and end the session. The next heartbeat starts a
    /// new session that follows this one.
    pub fn stop_heartbeats(&self) {
        let Some(beats) = lock(table()).remove(self.did()) else {
            return;
        };
        if let Some(timer) = lock(&beats.timer).take() {
            let _ = timer.stop.send(());
            let _ = timer.thread.join();
        }
        let last = lock(&beats.session).session_id().to_string();
        lock(ended()).insert(self.did().to_string(), last);
    }

    /// The latest live pass the heartbeat timer got, while it is still
    /// valid, as JSON text.
    pub fn live_pass(&self) -> Option<String> {
        let beats = lock(table()).get(self.did()).cloned()?;
        let pass = lock(&beats.live_pass).clone()?;
        let value = crate::jcs::parse_deep(&pass).ok()?;
        let until = value["validUntil"].as_str()?;
        let until = crate::time::parse_protocol_time_ns(until).ok()?;
        (until > now_ns()).then_some(pass)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_that_cannot_be_read_leaves_the_beat_to_be_sent_again() {
        let agent = AgentIdentity::create().unwrap();
        let did = "did:web:vitals.example.com";
        let beats = beats_for(&agent, &[did]).unwrap();
        // A session id too long to be followed, so reading the answer fails.
        lock(&beats.session).state.session_id = "x".repeat(10_000);
        let target = HeartbeatTarget::Send {
            did: did.into(),
            send: Arc::new(|_| Ok(r#"{"ok": false, "reasons": ["session_superseded"]}"#.into())),
        };
        let mut resend = false;
        assert!(beat(&beats, &target, &mut resend).is_some());
        assert!(resend);
        agent.stop_heartbeats();
    }
}
