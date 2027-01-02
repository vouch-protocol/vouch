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
//! let key = agent.public_key_mldsa_multikey().ok_or("no ML-DSA key")?;
//! vitals.trust_agent(agent.did(), &key)?;
//!
//! agent.start_heartbeats(&vitals, Duration::from_secs(60))?;
//! assert!(agent.live_pass().is_some());
//! agent.stop_heartbeats();
//! # Ok(())
//! # }
//! ```

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{json, Value};

use super::fetch::{exchange, rule, Answer, Network};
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
    /// The agent's ML-DSA key: the second signature of each heartbeat.
    mldsa: Option<crate::pq::MlDsaKeyPair>,
}

/// How to sign heartbeats with one signature, as the error says it.
const ONE_SIGNATURE: &str = "agent.open_heartbeats_with(&[to], false)";

impl std::fmt::Debug for HeartbeatSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HeartbeatSession({:?})", self.state.session_id)
    }
}

impl HeartbeatSession {
    /// A new session of `agent`, for the vitals services `to` (one DID or
    /// several). Each heartbeat is signed with both of the agent's keys.
    pub fn new(agent: &AgentIdentity, to: &[&str]) -> Result<Self> {
        Self::following(agent, to, None, true)
    }

    /// [`Self::new`], with `post_quantum: false` to sign with the Ed25519 key
    /// alone, for a vitals service on an older version.
    pub fn new_with(agent: &AgentIdentity, to: &[&str], post_quantum: bool) -> Result<Self> {
        Self::following(agent, to, None, post_quantum)
    }

    fn following(
        agent: &AgentIdentity,
        to: &[&str],
        after: Option<&str>,
        post_quantum: bool,
    ) -> Result<Self> {
        let mldsa = post_quantum
            .then(|| agent.record_key("a heartbeat", ONE_SIGNATURE))
            .transpose()?;
        let mut start = serde_json::Map::new();
        match &mldsa {
            Some(key) => start.insert(
                "mldsaPublicKey".into(),
                json!(crate::multikey::encode_mldsa_public(&key.public_key())?),
            ),
            None => start.insert("postQuantum".into(), json!(false)),
        };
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
            mldsa,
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
        let second = match (&self.mldsa, next.mldsa_signing_input()?) {
            (Some(key), Some(input)) => Some(key.sign(&input)?),
            _ => None,
        };
        let wire = next.signed_with(&signature, second.as_deref())?;
        self.state = next;
        Ok(Value::Object(wire).to_string())
    }

    /// The next heartbeat, signed, as JSON text. A signer that fails moves
    /// nothing: the next call makes the same heartbeat.
    pub fn build(&mut self) -> Result<String> {
        self.build_next(false)
    }

    /// With `end`, the session's last heartbeat.
    fn build_next(&mut self, end: bool) -> Result<String> {
        let (step, fresh) = self.chain.peek()?;
        let mut next = self.state.clone();
        next.ending = end;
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
    job: Mutex<Option<JobBeats>>,
}

type Post = Arc<dyn Fn(&str, &Value) -> std::result::Result<Value, String> + Send + Sync>;
type Tell = Arc<dyn Fn(&str) + Send + Sync>;

/// What the heartbeats keep for the job card they run under, in memory only.
struct JobBeats {
    card: Value,
    vitals: String,
    post: Post,
    on_problem: Option<Tell>,
    /// The session's key, as `job.sessionKeyFor` gives it.
    key: Value,
    /// The latest job pass.
    held: Value,
}

/// What [`AgentIdentity::start_heartbeats_at`] can also say. New in 5.1.0.
#[derive(Clone)]
pub struct HeartbeatsAtOptions<'a> {
    /// The job card, as JSON text. Left out, it is the one the agent holds.
    pub card: Option<&'a str>,
    /// How often to send. 60 seconds by default.
    pub every: Duration,
    /// Told about each problem (a refusal, a failed send) in plain words.
    pub on_problem: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    /// How to connect. An https address needs [`Network::tls`].
    pub network: Network,
}

impl Default for HeartbeatsAtOptions<'_> {
    fn default() -> Self {
        Self {
            card: None,
            every: Duration::from_secs(60),
            on_problem: None,
            network: Network::new(),
        }
    }
}

fn job_rule(request: Value) -> Result<Value> {
    crate::job::rules_json(&request)
}

/// The key the last session of each DID had, for the session that follows it.
fn ended_keys() -> &'static Mutex<HashMap<String, Value>> {
    static ENDED: OnceLock<Mutex<HashMap<String, Value>>> = OnceLock::new();
    ENDED.get_or_init(Default::default)
}

/// One POST to the vitals service at `url`, and its answer.
fn post(
    url: &str,
    path: &str,
    body: &Value,
    network: &Network,
) -> std::result::Result<Value, String> {
    let at = rule(json!({"fn": "vitalsRequest", "url": url, "path": path, "body": body}))?;
    if let Some(why) = at["refusal"].as_str() {
        return Err(why.into());
    }
    let host = at["host"].as_str().unwrap_or_default();
    let port = at["port"].as_u64().unwrap_or_default() as u16;
    let deadline = Instant::now() + SEND_TIMEOUT;
    let found: Vec<IpAddr> = match at["addresses"].as_array() {
        Some(ips) => ips
            .iter()
            .filter_map(|ip| ip.as_str()?.parse().ok())
            .collect(),
        None => network.addresses(host, port, deadline)?,
    };
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(at["bytesB64"].as_str().unwrap_or_default())
        .map_err(|e| e.to_string())?;
    let stream = network.open(&found, port, host, at["tls"] == true, deadline)?;
    match exchange(stream, &bytes, "vitals", deadline)? {
        Answer::Got(text) => crate::jcs::parse_deep(&text).map_err(|e| e.to_string()),
        Answer::Refused { why, .. } => Err(why),
    }
}

/// How long one request to a vitals service may take.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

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
    beats_with(agent, to, true)
}

fn beats_with(agent: &AgentIdentity, to: &[&str], post_quantum: bool) -> Result<Arc<Beats>> {
    let to_value = json!(to);
    vitals_dids(agent.did(), &to_value)?;
    let mut all = lock(table());
    if let Some(beats) = all.get(agent.did()) {
        lock(&beats.session).state.check_to(&to_value)?;
        return Ok(beats.clone());
    }
    let after = lock(ended()).get(agent.did()).cloned();
    let session = HeartbeatSession::following(agent, to, after.as_deref(), post_quantum)?;
    let beats = Arc::new(Beats {
        session: Mutex::new(session),
        live_pass: Mutex::new(None),
        timer: Mutex::new(None),
        job: Mutex::new(None),
    });
    all.insert(agent.did().to_string(), beats.clone());
    Ok(beats)
}

/// Give a session that opens under a job card its key, before its first
/// heartbeat is built.
fn key_the_session(beats: &Beats, session: &mut HeartbeatSession) -> Result<()> {
    if let Some(job) = lock(&beats.job).as_mut() {
        let made = job_rule(json!({
            "fn": "job.sessionKeyFor", "agent": session.state.to_json(),
            "card": job.card, "last": job.key,
        }))?;
        if let Some(event) = made["event"].as_object() {
            let mut members = event.clone();
            members.shift_remove("type");
            session.state.set_job_key(&members)?;
            job.key = made["key"].clone();
        }
    }
    Ok(())
}

/// One beat of the timer: build (or resend after a failed send), send, and
/// read the answer.
fn beat(beats: &Beats, target: &HeartbeatTarget, resend: &mut bool) -> Option<String> {
    let mut session = lock(&beats.session);
    if !*resend {
        if let Err(e) = key_the_session(beats, &mut session) {
            return Some(e.to_string());
        }
    }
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

    /// Open this agent's heartbeat session for the vitals services `to` now.
    /// `post_quantum: false` signs its heartbeats with the Ed25519 key alone,
    /// for a vitals service on an older version. [`Self::heartbeat`] and
    /// [`Self::start_heartbeats`] go on with this session.
    pub fn open_heartbeats_with(&self, to: &[&str], post_quantum: bool) -> Result<()> {
        if lock(table()).contains_key(self.did()) {
            return Err(no(
                "This agent's heartbeat session is open. Call agent.stop_heartbeats() first.",
            ));
        }
        beats_with(self, to, post_quantum).map(|_| ())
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
        self.start_beats(target, every, on_problem, None)
    }

    /// Send heartbeats to the vitals service at `url` that counts the job card
    /// this agent works under, until [`Self::stop_heartbeats`]. Its calls under
    /// the card then carry the job pass and session proof that service gives:
    /// [`Self::call`] and [`super::sign_tools`] send them. The service is the
    /// one the card names (`countedAt.vitals`). New in 5.1.0.
    ///
    /// ```no_run
    /// # use vouch_core::sdk::AgentIdentity;
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let lead = AgentIdentity::load_saved(None)?;
    /// let helper = lead.helper(&["look_up"], Default::default())?;
    /// helper.start_heartbeats_at("http://127.0.0.1:8088", Default::default())?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn start_heartbeats_at(&self, url: &str, options: HeartbeatsAtOptions) -> Result<()> {
        let card = self.held_chain(options.card)?.swap_remove(0);
        let vitals = crate::job::pass_context(&card)
            .and_then(|c| c["vitals"].as_str().map(String::from))
            .ok_or_else(|| {
                no("the job card is not counted at a vitals service (countedAt.vitals)")
            })?;
        let (address, network) = (url.to_string(), options.network);
        let post: Post = Arc::new(move |path, body| post(&address, path, body, &network));
        let sender = post.clone();
        let target = HeartbeatTarget::Send {
            did: vitals.clone(),
            send: Arc::new(move |heartbeat| {
                let body = crate::jcs::parse_deep(heartbeat)?;
                Ok(sender("/heartbeat", &body)?.to_string())
            }),
        };
        let job = JobBeats {
            card,
            vitals,
            post,
            on_problem: options.on_problem.clone(),
            key: lock(ended_keys())
                .get(self.did())
                .cloned()
                .unwrap_or_default(),
            held: Value::Null,
        };
        self.start_beats(target, options.every, options.on_problem, Some(job))
    }

    fn start_beats(
        &self,
        target: HeartbeatTarget,
        every: Duration,
        on_problem: Option<Tell>,
        job: Option<JobBeats>,
    ) -> Result<()> {
        if every.is_zero() {
            return Err(no("every must be a number of seconds above 0"));
        }
        let beats = beats_for(self, &[target.did()])?;
        let mut timer = lock(&beats.timer);
        if timer.is_some() {
            return Err(no("This agent's heartbeats already run on a timer"));
        }
        *lock(&beats.job) = job;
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
        let mut session = lock(&beats.session);
        let last = session.session_id().to_string();
        if let Some(job) = lock(&beats.job).take() {
            if job.key["sessionId"] == last.as_str() {
                // The session's signed last heartbeat, best effort: without it
                // the session lapses as before.
                if session.interval_index() > 0 {
                    if let Some(body) = session
                        .build_next(true)
                        .ok()
                        .and_then(|h| crate::jcs::parse_deep(&h).ok())
                    {
                        let _ = (job.post)("/heartbeat", &body);
                    }
                }
                lock(ended_keys()).insert(self.did().to_string(), job.key);
            }
        }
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

    /// The job pass for the card of [`Self::start_heartbeats_at`], as JSON
    /// text, or None. It is asked for when there is none or it has 10 seconds
    /// left or less, so this may wait for the vitals service. Send it with each
    /// call under the card, together with [`Self::session_proof`]. New in 5.1.0.
    pub fn job_pass(&self) -> Option<String> {
        let beats = lock(table()).get(self.did()).cloned()?;
        let session_id = lock(&beats.session).session_id().to_string();
        let (asked, on_problem) = {
            let mut held = lock(&beats.job);
            let job = held.as_mut()?;
            (self.ask_job_pass(job, &session_id), job.on_problem.clone())
        };
        match (asked, on_problem) {
            (Ok(pass), _) => pass.map(|p| p.to_string()),
            (Err(e), tell) => {
                // Told with no lock held, so the handler may stop the heartbeats.
                if let Some(tell) = tell {
                    tell(&format!("the vitals service gave no job pass: {e}"));
                }
                None
            }
        }
    }

    fn ask_job_pass(
        &self,
        job: &mut JobBeats,
        session_id: &str,
    ) -> std::result::Result<Option<Value>, BoxError> {
        let asked = job_rule(json!({
            "fn": "job.passAsk", "agent": self.did(), "sessionId": session_id, "key": job.key,
            "card": job.card, "held": job.held, "vitals": job.vitals, "now": now_iso(),
        }))?;
        let Some(input) = asked["signingInput"].as_str() else {
            return Ok(Some(asked["jobPass"].clone()).filter(|p| p.is_object()));
        };
        let base64 = &base64::engine::general_purpose::STANDARD;
        let signature = (self.sign_function()?)(&base64.decode(input)?)?;
        let mut send = json!({
            "fn": "job.passSend", "request": asked["request"], "card": job.card,
            "signature": base64.encode(signature),
        });
        // A session with an ML-DSA session key asks with both signatures.
        if asked["request"]["sessionMldsaKey"].is_string() {
            let pair = self.record_key("a job pass request", ONE_SIGNATURE)?;
            send["mldsaSecretKey"] = json!(base64.encode(pair.secret_key().as_slice()));
            send["mldsaPublicKey"] = json!(base64.encode(pair.public_key()));
        }
        let sent = job_rule(send)?;
        let answer = (job.post)("/job-pass", &sent["body"])?;
        let taken = job_rule(json!({
            "fn": "job.passTake", "answer": answer, "agent": self.did(), "key": job.key,
            "card": job.card,
        }))?;
        if !taken["jobPass"].is_object() {
            let why = answer["reasons"][0].as_str();
            return Err(why
                .unwrap_or("its answer holds no pass for this agent")
                .into());
        }
        job.held = taken["jobPass"].clone();
        Ok(Some(job.held.clone()))
    }

    /// The session proof of the signed call `credential` (JSON text), by this
    /// agent's session key: what a call under a card counted at a vitals
    /// service needs beside its job pass. None before
    /// [`Self::start_heartbeats_at`]. New in 5.1.0.
    pub fn session_proof(&self, credential: &str) -> Result<Option<String>> {
        let call = crate::authority_state::parse_json_no_duplicates(credential)?;
        Ok(self.proof_of(&call)?.map(|proof| proof.to_string()))
    }

    fn proof_of(&self, call: &Value) -> Result<Option<Value>> {
        let Some(beats) = lock(table()).get(self.did()).cloned() else {
            return Ok(None);
        };
        let key = match lock(&beats.job).as_ref() {
            Some(job) if job.key.is_object() => job.key.clone(),
            _ => return Ok(None),
        };
        let mut made = job_rule(json!({
            "fn": "job.sessionProofBuild", "call": call, "sessionSeed": key["sessionSeed"],
            "created": now_iso(), "mldsaSecretKey": key["sessionMldsaSecretKey"],
            "mldsaPublicKey": key["sessionMldsaPublicKey"],
            "postQuantum": key["sessionMldsaKey"].is_string(),
        }))?;
        Ok(Some(made["sessionProof"].take()))
    }

    /// What goes with a call under a job card that a vitals service counts:
    /// the job pass and the proof for this `credential`. None for any other
    /// call, and for an agent whose heartbeats do not run under the card.
    pub(super) fn passes_for(&self, credential: &Value) -> (Option<Value>, Option<Value>) {
        if crate::job::pass_context(credential).is_none() {
            return (None, None);
        }
        let pass = self
            .job_pass()
            .and_then(|p| crate::jcs::parse_deep(&p).ok());
        (pass, self.proof_of(credential).ok().flatten())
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
