//! Guard a robot's tools for Gemini Robotics-ER 2: every function call is
//! checked against the robot's signed grant before the robot moves.
//!
//! Gemini Robotics-ER 2 plans a task and asks for robot tools with function
//! calls. [`RobotTools`] sits between that call and the hardware. It checks
//! the call in the Vouch Protocol core (no emergency stop, a fresh
//! heartbeat, a grant that covers the tool and still holds, the point inside
//! the signed work area, force and speed inside the signed limits, the call
//! rate, a person's signed approval when the tool needs one) and runs the
//! tool only when every check passes. A refused call never reaches the
//! hardware: the model gets the refusal in plain words, so it can plan
//! another step. Every decision goes into a hash-chained audit trail.
//!
//! Every grant, signed call, approval and hand-over carries two proofs,
//! Ed25519 and ML-DSA, and both must hold, so each trusted key is a pin with
//! both public keys. `post_quantum: false` is the opt-out, and it is logged.
//! An emergency stop counts with its Ed25519 proof alone.
//!
//! Vouch Protocol is the permission and record layer. It is not collision
//! avoidance and not a safety-rated controller: keep the robot's own
//! emergency stop, limits and safety controller in place.
//!
//! ```no_run
//! use serde_json::json;
//! use vouch_core::sdk::{AgentIdentity, RobotTool, RobotTools, RobotToolsOptions};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let (robot, grant, operator_did, operator_key, operator_mldsa) = (AgentIdentity::create()?, json!({}), "", "", "");
//! let move_arm = RobotTool::new(
//!     json!({"name": "move_arm",
//!            "parameters": {"x": "number", "y": "number", "z": "number", "speed_mps": "number"},
//!            "robotTool": {"force": 0}}),
//!     |call| Ok(json!(format!("moved to {}", call.arguments["x"]))),
//! );
//! let tools = RobotTools::new(
//!     vec![move_arm],
//!     &robot,
//!     grant,
//!     // The operator's pin: both public keys, as a policy's trust.keys has it.
//!     json!({operator_did: {"ed25519": operator_key, "mldsa": operator_mldsa}}),
//!     RobotToolsOptions::default(),
//! )?;
//! let response = tools.call("move_arm", &json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}), None);
//! # Ok(())
//! # }
//! ```

use std::collections::{BTreeMap, HashSet};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use zeroize::{Zeroize, Zeroizing};

use super::replay::{MemoryReplayStore, ReplayStore};
use super::{guarded, AgentIdentity, BoxError};
use crate::error::{CoreError, Result};

/// What a tool function gets: the arguments it runs with (read and checked)
/// and, for a hand-off tool, the signed order to hand the robot's own
/// controller with the instruction (see [`check_motor_command`]).
#[derive(Debug, Clone)]
pub struct RobotCall {
    /// The arguments, after the defaults were filled in.
    pub arguments: Map<String, Value>,
    /// The function call id.
    pub call_id: String,
    /// The signed order, for a tool marked with an `instruction`.
    pub order: Option<Value>,
}

type ToolFn = Arc<dyn Fn(&RobotCall) -> std::result::Result<Value, BoxError> + Send + Sync>;

/// One robot tool: how its arguments map to the physical checks, and the
/// function that drives the hardware.
///
/// `spec` is `{"name", "parameters": {name: "number" | "integer" | "boolean"
/// | "string" | anything else for plain JSON}, "defaults"?: {name: value},
/// "robotTool"?: {"position"?: [x, y, z names], "force"?, "speed"?, "zone"?,
/// "needsApproval"?, "imagePoints"?, "instruction"?}}`. A force or speed is
/// an argument name, a fixed number, or a list of argument names whose
/// vector size is checked. Left out, `x`, `y`, `z`, `force_n`, `speed_mps`
/// and `zone` are read by name.
#[derive(Clone)]
pub struct RobotTool {
    spec: Value,
    run: ToolFn,
}

impl RobotTool {
    /// A tool from its description and the function that runs it.
    pub fn new(
        spec: Value,
        run: impl Fn(&RobotCall) -> std::result::Result<Value, BoxError> + Send + Sync + 'static,
    ) -> Self {
        RobotTool {
            spec,
            run: Arc::new(run),
        }
    }
}

/// One call waiting for a person's approval. The person signs a
/// physical-action approval for `action_id` and `robot_did`, and the approve
/// function returns it.
#[derive(Debug, Clone)]
pub struct RobotApprovalRequest {
    /// The tool.
    pub tool: String,
    /// The arguments it would run with.
    pub arguments: Value,
    /// What the approval must name: it holds for this one call only.
    pub action_id: String,
    /// The robot's DID.
    pub robot_did: String,
    /// The function call id.
    pub call_id: String,
    /// When the wait ends.
    pub expires: String,
    /// The place in meters the image points were turned into, to show.
    pub world: Value,
}

type Read<T> = Arc<dyn Fn() -> std::result::Result<T, BoxError> + Send + Sync>;

/// What a guard can also be given. Every function the guard calls may fail:
/// a failure counts against the call.
#[derive(Clone)]
pub struct RobotToolsOptions {
    /// The robot's position `[x, y, z]` in meters, for a tool with no point.
    pub where_: Option<Read<Value>>,
    /// Whether a person is near. No answer counts as a person near.
    pub near_humans: Option<Read<Option<bool>>>,
    /// The zone the robot is in.
    pub zone: Option<Read<Option<String>>>,
    /// Turns a tool's image points into meters: `{"point": [x, y, z],
    /// "forceN"?, "speedMps"?}`.
    #[allow(clippy::type_complexity)]
    pub resolve:
        Option<Arc<dyn Fn(&str, &Value) -> std::result::Result<Value, BoxError> + Send + Sync>>,
    /// Asks a person; returns the signed approvals, or None.
    #[allow(clippy::type_complexity)]
    pub approve: Option<
        Arc<
            dyn Fn(&RobotApprovalRequest) -> std::result::Result<Option<Value>, BoxError>
                + Send
                + Sync,
        >,
    >,
    /// `{did: pin}` of the people who may approve. A pin names both keys,
    /// `{"ed25519": key, "mldsa": Multikey}`, as a policy's `trust.keys`
    /// has it.
    pub approvers: Option<Value>,
    /// How many of them must approve (default 1).
    pub threshold: Option<i64>,
    /// How long to wait for a person, in seconds (default 60, at most 300:
    /// how long the robot's signed call holds).
    pub approval_timeout_seconds: Option<f64>,
    /// The emergency stops seen so far.
    pub stops: Option<Read<Value>>,
    /// `{did: pin}` of who may stop this robot. A stop counts with its
    /// Ed25519 proof alone.
    pub stop_authorities: Option<Value>,
    /// The fleet names this robot answers to.
    pub fleet: Option<Vec<String>>,
    /// Fetches a signed status list by its URL.
    #[allow(clippy::type_complexity)]
    pub status_lists:
        Option<Arc<dyn Fn(&str) -> std::result::Result<Value, BoxError> + Send + Sync>>,
    /// The robot's latest signed heartbeat.
    pub heartbeat: Option<Read<Option<Value>>>,
    /// `{did: pin}` of robots that may message this one.
    pub peers: Option<Value>,
    /// Where messages already read are kept (in memory by default).
    pub peer_replay_store: Option<Arc<dyn ReplayStore>>,
    /// Seconds in which the same call, sent again, is not run again.
    pub repeat_window_seconds: Option<f64>,
    /// The clock (default: the system clock).
    pub clock: Option<Arc<dyn Fn() -> SystemTime + Send + Sync>>,
    /// The local time's offset from UTC in minutes, for shift windows. A
    /// work area whose limits have shift windows needs it: the guard is not
    /// made without it.
    pub utc_offset_minutes: Option<i64>,
    /// Gets each line of the audit trail as it is written, before the tool
    /// runs (to keep the trail in a file or send it away). When it fails,
    /// the call is refused and the robot does not move. It runs while the
    /// guard holds its lock, so it must not call back into the guard (that
    /// would wait forever); keep it short, and hand slow work to a thread.
    #[allow(clippy::type_complexity)]
    pub on_record: Option<Arc<dyn Fn(&str) -> std::result::Result<(), BoxError> + Send + Sync>>,
    /// Both proofs, Ed25519 and ML-DSA (true by default): the robot signs
    /// with its ML-DSA key too, and every signer needs its ML-DSA proof.
    /// False is the opt-out, and it is logged: the robot signs with its
    /// Ed25519 key alone, and a signer pinned by its Ed25519 key alone is
    /// accepted. A pinned ML-DSA key still needs its proof.
    pub post_quantum: bool,
    /// The robot's ML-DSA key pair, for a robot identity that holds none
    /// (one made with [`AgentIdentity::load`]). An identity made with
    /// [`AgentIdentity::create`] or [`AgentIdentity::load_saved`] holds its
    /// own, and then this stays None.
    pub mldsa_key: Option<Arc<crate::pq::MlDsaKeyPair>>,
}

impl Default for RobotToolsOptions {
    fn default() -> Self {
        RobotToolsOptions {
            where_: None,
            near_humans: None,
            zone: None,
            resolve: None,
            approve: None,
            approvers: None,
            threshold: None,
            approval_timeout_seconds: None,
            stops: None,
            stop_authorities: None,
            fleet: None,
            status_lists: None,
            heartbeat: None,
            peers: None,
            peer_replay_store: None,
            repeat_window_seconds: None,
            clock: None,
            utc_offset_minutes: None,
            on_record: None,
            post_quantum: true,
            mldsa_key: None,
        }
    }
}

/// Log the opt-out sentence the core gives, when it gives one.
fn log_warning(answer: &Value) {
    if let Some(words) = answer["warning"].as_str() {
        eprintln!("{words}");
    }
}

/// Whether a work area grant's limits have shift windows (times of day the
/// robot may work), which need the local time's offset from UTC.
fn has_shift_windows(area_grant: &Value) -> bool {
    crate::robot_tools::has_shift_windows(&area_grant["credentialSubject"]["physicalScope"])
}

const GIVE_OFFSET: &str = "the work area's limits have shift windows, so give \
                           utc_offset_minutes (the local time's offset from UTC in minutes)";

/// The last call that ran, for the "already done" check.
#[derive(Clone)]
struct LastRun {
    key: String,
    call_id: String,
    done: bool,
    ok: bool,
    result: Value,
    finished_ms: i64,
}

impl LastRun {
    fn json(&self) -> Value {
        json!({"key": self.key, "callId": self.call_id, "done": self.done,
               "ok": self.ok, "finishedMs": self.finished_ms})
    }
}

#[derive(Default)]
struct State {
    generation: u64,
    cancelled: Vec<String>,
    used_actions: HashSet<String>,
    used_ms: Value,
    last_run: Option<LastRun>,
    trail_state: Value,
    trail_text: String,
    entries: Vec<Value>,
}

/// The guarded tools. Build them with [`RobotTools::new`].
pub struct RobotTools {
    robot_did: String,
    seed_b64: Zeroizing<String>,
    /// The robot's ML-DSA key pair, `(secret, public)` in standard base64,
    /// left out with the opt-out.
    mldsa_b64: Option<(Zeroizing<String>, String)>,
    grant: Value,
    trust: Value,
    tools: BTreeMap<String, (Value, ToolFn)>,
    declarations: Vec<Value>,
    resource: Value,
    status_urls: Vec<String>,
    options: RobotToolsOptions,
    state: Mutex<State>,
    ran: Condvar,
}

impl std::fmt::Debug for RobotTools {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RobotTools")
            .field("robot_did", &self.robot_did)
            .finish_non_exhaustive()
    }
}

/// Run a rule. The request may hold a seed: its text is written into a
/// buffer of exactly its size, every string of the request is wiped once it
/// is text, and the core wipes the text.
fn rules(request: Value) -> Result<Value> {
    crate::robot_tools::rules_json_text(crate::jcs::secret_json_text(request))
}

fn error_of(e: &BoxError) -> String {
    e.to_string()
}

impl RobotTools {
    /// Guard `tools` for the robot `robot` (its identity signs each call
    /// under the grant, with its Ed25519 and ML-DSA keys), with the robot's
    /// `grant` (a `RobotToolGrant`) and `trust`, `{did: pin}` of the
    /// operators whose grants the robot accepts. A pin names both keys,
    /// `{"ed25519": key, "mldsa": Multikey}`, as a policy's `trust.keys`
    /// has it. An error says what to fix.
    pub fn new(
        tools: Vec<RobotTool>,
        robot: &AgentIdentity,
        grant: Value,
        trust: Value,
        options: RobotToolsOptions,
    ) -> Result<Self> {
        if options.utc_offset_minutes.is_none() && has_shift_windows(&grant["areaGrant"]) {
            return Err(crate::rule_request::refused(GIVE_OFFSET));
        }
        if options
            .approval_timeout_seconds
            .is_some_and(|s| !s.is_finite())
        {
            return Err(crate::rule_request::refused(
                "approval_timeout_seconds must be a positive number of seconds",
            ));
        }
        let seed = Zeroizing::new(robot.seed()?);
        let seed_b64 = Zeroizing::new(STANDARD.encode(seed.as_slice()));
        let given = options.mldsa_key.as_ref().map(|pair| {
            (
                Zeroizing::new(STANDARD.encode(pair.secret_key().as_slice())),
                STANDARD.encode(pair.public_key()),
            )
        });
        let held = robot
            .mldsa_key_texts()
            .map(|(secret, public)| (Zeroizing::new(secret), public));
        if given.is_some() && held.is_some() {
            return Err(crate::rule_request::refused(
                "the robot's identity holds its own ML-DSA key, so leave mldsa_key out",
            ));
        }
        let mldsa_b64 = given.or(held).filter(|_| options.post_quantum);
        let mut robot_json = json!({"did": robot.did()});
        if let Some((_, public)) = &mldsa_b64 {
            robot_json["mldsaPublicKey"] = public.clone().into();
        }
        let mut request = json!({
            "fn": "start",
            "robot": robot_json,
            "postQuantum": options.post_quantum,
            "grant": grant,
            "trust": trust,
            "tools": tools.iter().map(|t| t.spec.clone()).collect::<Vec<_>>(),
            "where": options.where_.is_some(),
            "approve": options.approve.is_some(),
            "stops": options.stops.is_some(),
        });
        let extra = [
            ("approvers", options.approvers.clone()),
            ("threshold", options.threshold.map(Value::from)),
            (
                "approvalTimeoutSeconds",
                options.approval_timeout_seconds.map(Value::from),
            ),
            ("stopAuthorities", options.stop_authorities.clone()),
            ("fleet", options.fleet.clone().map(Value::from)),
            (
                "repeatWindowSeconds",
                options.repeat_window_seconds.map(Value::from),
            ),
        ];
        for (k, v) in extra {
            if let Some(v) = v {
                request[k] = v;
            }
        }
        let started = rules(request)?;
        log_warning(&started);
        let mut by_name = BTreeMap::new();
        for (spec, tool) in started["tools"].as_array().into_iter().flatten().zip(tools) {
            let name = spec["name"].as_str().unwrap_or_default().to_string();
            by_name.insert(name, (spec.clone(), tool.run));
        }
        let status_urls = started["statusUrls"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|u| u.as_str().map(String::from))
            .collect();
        let declarations = started["declarations"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        Ok(RobotTools {
            robot_did: robot.did().to_string(),
            seed_b64,
            mldsa_b64,
            declarations,
            resource: started["resource"].clone(),
            grant,
            trust,
            tools: by_name,
            status_urls,
            options,
            state: Mutex::new(State {
                used_ms: json!([]),
                ..Default::default()
            }),
            ran: Condvar::new(),
        })
    }

    /// The robot's DID.
    pub fn robot_did(&self) -> &str {
        &self.robot_did
    }

    /// The Gemini function declarations for the tools, to give the model
    /// (`{"functionDeclarations": ...}` in a tool): the same JSON the
    /// Python and TypeScript guards give.
    pub fn declarations(&self) -> Vec<Value> {
        self.declarations.clone()
    }

    fn now_ms(&self) -> i64 {
        let now = self
            .options
            .clock
            .as_ref()
            .map_or_else(SystemTime::now, |c| c());
        match now.duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_millis() as i64,
            Err(_) => 0,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Mark calls that have not reached the robot yet as replaced. Call it
    /// whenever the app sends new text or speech to a Live session, and after
    /// a reconnect: a call still waiting (for a person, for example) is then
    /// refused, and an approval that comes later does not move the robot.
    /// With `call_ids`, only those calls are replaced.
    pub fn supersede(&self, call_ids: Option<&[String]>) {
        let mut st = self.lock();
        match call_ids {
            None => st.generation += 1,
            Some(ids) => {
                st.cancelled.extend(ids.iter().cloned());
                let over = st.cancelled.len().saturating_sub(1024);
                st.cancelled.drain(..over);
            }
        }
        self.ran.notify_all();
    }

    fn replaced(&self, st: &State, generation: u64, cid: &str) -> bool {
        st.generation != generation || st.cancelled.iter().any(|c| c == cid)
    }

    /// Check one function call and run it when it is allowed. The answer is
    /// the function response: `{"output": result}` when the tool ran (or had
    /// already run), `{"error": words}` when it was refused or failed.
    pub fn call(&self, name: &str, arguments: &Value, call_id: Option<&str>) -> Value {
        let generation = self.lock().generation;
        self.call_at(name, arguments, call_id, generation)
    }

    /// Answer one Live API tool call message: `{"functionCalls": [{"id",
    /// "name", "args"}]}` gives one `{"id", "name", "response"}` for each call,
    /// in order. A cancellation (`{"ids": [...]}`) replaces those calls and
    /// gives none.
    pub fn respond(&self, tool_call: &Value) -> Vec<Value> {
        if let Some(ids) = tool_call.get("ids").and_then(Value::as_array) {
            let ids: Vec<String> = ids
                .iter()
                .filter_map(|i| i.as_str().map(String::from))
                .collect();
            self.supersede(Some(&ids));
            return Vec::new();
        }
        let calls = match tool_call.get("functionCalls").and_then(Value::as_array) {
            Some(c) => c.clone(),
            None => vec![tool_call.clone()],
        };
        let generation = self.lock().generation;
        calls
            .iter()
            .map(|fc| {
                let name = fc["name"].as_str().unwrap_or("");
                let id = fc["id"].as_str();
                let response = self.call_at(name, &fc["args"], id, generation);
                json!({"id": fc["id"], "name": fc["name"], "response": response})
            })
            .collect()
    }

    /// A request for a rule that needs no seed.
    fn base(&self, function: &str) -> Value {
        json!({
            "fn": function,
            "robot": {"did": self.robot_did},
            "grant": self.grant,
            "trust": self.trust,
            "postQuantum": self.options.post_quantum,
            "nowMs": self.now_ms(),
            // Shift windows need it: the guard is not made without it
            // (RobotTools::new), and the core refuses the check too.
            "utcOffsetMinutes": self.options.utc_offset_minutes,
        })
    }

    /// Run a rule that signs (`check`, `readPeer` and `signedRecord`) on
    /// `req`, a request from [`Self::base`]. The robot's seed is in it only
    /// while its text is written (into a buffer of exactly its size), then
    /// wiped and taken out again, so `req` can be used for a second call.
    fn signed_rules(&self, req: &mut Value) -> Result<Value> {
        req["robot"]["seed"] = (*self.seed_b64).clone().into();
        if let Some((secret, public)) = &self.mldsa_b64 {
            req["robot"]["mldsaSecretKey"] = (**secret).clone().into();
            req["robot"]["mldsaPublicKey"] = public.clone().into();
        }
        let text = crate::jcs::exact_json_text(req);
        if let Some(robot) = req["robot"].as_object_mut() {
            for k in ["seed", "mldsaSecretKey", "mldsaPublicKey"] {
                if let Some(Value::String(mut secret)) = robot.remove(k) {
                    secret.zeroize();
                }
            }
        }
        crate::robot_tools::rules_json_text(text)
    }

    /// Run the standing checks on a call (again, after a wait, with what the
    /// first check found).
    fn check(
        &self,
        name: &str,
        args: &Value,
        cid: Option<&str>,
        earlier: Option<&Value>,
    ) -> Result<Value> {
        let mut req = self.base("check");
        req["name"] = name.into();
        req["tool"] = self.tools.get(name).map_or(Value::Null, |t| t.0.clone());
        req["arguments"] = args.clone();
        if let Some(cid) = cid {
            req["callId"] = cid.into();
        }
        let o = &self.options;
        if let Some(stops) = &o.stops {
            req["stops"] = guarded(|| stops())
                .and_then(|r| r.ok())
                .unwrap_or(Value::Bool(false));
            req["stopAuthorities"] = o.stop_authorities.clone().unwrap_or(Value::Null);
            req["fleet"] = o.fleet.clone().map_or(Value::Null, Value::from);
        }
        if let Some(beat) = &o.heartbeat {
            req["heartbeat"] = guarded(|| beat())
                .and_then(|r| r.ok())
                .flatten()
                .unwrap_or(Value::Null);
        }
        if let Some(fetch) = &o.status_lists {
            let mut lists = Map::new();
            for url in &self.status_urls {
                let got = guarded(|| fetch(url))
                    .and_then(|r| r.ok())
                    .unwrap_or(Value::Null);
                lists.insert(url.clone(), got);
            }
            req["statusLists"] = Value::Object(lists);
        }
        if let Some(w) = &o.where_ {
            req["where"] = guarded(|| w()).and_then(|r| r.ok()).unwrap_or(Value::Null);
        }
        if let Some(n) = &o.near_humans {
            req["nearHumans"] = guarded(|| n())
                .and_then(|r| r.ok())
                .flatten()
                .map_or(Value::Null, Value::Bool);
        }
        if let Some(z) = &o.zone {
            req["zone"] = guarded(|| z())
                .and_then(|r| r.ok())
                .flatten()
                .map_or(Value::Null, Value::String);
        }
        req["resolver"] = o.resolve.is_some().into();
        if let Some(e) = earlier {
            req["signed"] = e["signed"].clone();
            if !e["world"].is_null() {
                req["world"] = e["world"].clone();
            }
        }
        let mut answer = self.signed_rules(&mut req)?;
        if answer["next"] == "resolve" {
            let resolve = o
                .resolve
                .as_ref()
                .ok_or_else(|| CoreError::Json("no resolver".into()))?;
            let got = guarded(|| resolve(name, &answer["arguments"]))
                .and_then(|r| r.ok())
                .unwrap_or(Value::Null);
            req["world"] = got;
            req["signed"] = answer["signed"].clone();
            req["callId"] = answer["callId"].clone();
            answer = self.signed_rules(&mut req)?;
        }
        Ok(answer)
    }

    fn record(&self, decision: &Value, checked: Option<&Value>) -> Result<()> {
        let mut st = self.lock();
        self.record_locked(&mut st, decision, checked)
    }

    fn record_locked(
        &self,
        st: &mut State,
        decision: &Value,
        checked: Option<&Value>,
    ) -> Result<()> {
        let mut req = json!({
            "fn": "record",
            "robot": {"did": self.robot_did},
            "resource": self.resource,
            "nowMs": self.now_ms(),
            "state": st.trail_state,
            "decision": decision,
        });
        if let Some(c) = checked {
            if !c["world"].is_null() {
                req["world"] = c["world"].clone();
            }
            if let Some(id) = c["order"].get("id") {
                req["orderId"] = id.clone();
            }
        }
        let answer = rules(req)?;
        self.keep_line(st, &answer)
    }

    /// Hand one trail line to `on_record`, then keep it. A line the sink
    /// does not take is not kept, and the error says so.
    fn keep_line(&self, st: &mut State, answer: &Value) -> Result<()> {
        let line = answer["line"].as_str().unwrap_or_default();
        if let Some(sink) = &self.options.on_record {
            match guarded(|| sink(line)) {
                Some(Ok(())) => {}
                _ => return Err(crate::rule_request::refused("the record was not taken")),
            }
        }
        st.trail_text.push_str(line);
        st.trail_text.push('\n');
        st.trail_state = answer["state"].clone();
        st.entries.push(answer["entry"].clone());
        Ok(())
    }

    fn refuse(&self, decision: &Value) -> Value {
        // A refusal stands even when it is not written.
        let _ = self.record(decision, None);
        json!({"error": decision["words"]})
    }

    fn refusal(&self, tool: &str, code: &str, cid: &str, args: &Value) -> Value {
        rules(
            json!({"fn": "refusal", "tool": tool, "code": code, "callId": cid, "arguments": args}),
        )
        .map(|a| a["decision"].clone())
        .unwrap_or_else(|_| {
            json!({"tool": tool, "decision": "refused", "reasons": [code],
                                       "words": "", "callId": cid})
        })
    }

    fn call_at(&self, name: &str, raw: &Value, call_id: Option<&str>, generation: u64) -> Value {
        let checked = match self.check(name, raw, call_id, None) {
            Ok(c) => c,
            Err(_) => {
                let shown = if name.is_empty() { "a tool" } else { name };
                let d = self.refusal(shown, "grant_not_verified", call_id.unwrap_or(""), raw);
                return self.refuse(&d);
            }
        };
        if checked["ok"] != true {
            return self.refuse(&checked["decision"]);
        }
        let (spec, run) = match self.tools.get(name) {
            Some(t) => t.clone(),
            None => return json!({"error": "unknown tool"}),
        };
        let cid = checked["callId"].as_str().unwrap_or_default().to_string();
        let args = checked["arguments"].clone();
        let key = checked["repeatKey"]
            .as_str()
            .unwrap_or_default()
            .to_string();

        // The same call, still running or done a moment ago?
        let mut waited = false;
        {
            let mut st = self.lock();
            if self.same_as_last(&st, &key) {
                waited = !st.last_run.as_ref().is_some_and(|l| l.done);
                while !st.last_run.as_ref().is_some_and(|l| l.done) {
                    st = self.ran.wait(st).unwrap_or_else(|p| p.into_inner());
                }
                if let Some(last) = st.last_run.clone().filter(|l| l.ok && l.key == key) {
                    return self.repeat_locked(&mut st, name, &cid, &args, &last);
                }
            }
        }

        let mut approvers: Vec<String> = Vec::new();
        if spec["robotTool"]["needsApproval"] == true {
            match self.ask_approval(name, &checked, &cid, generation) {
                Ok(who) => approvers = who,
                Err(decision) => return self.refuse(&decision),
            }
        }
        let checked = if waited || spec["robotTool"]["needsApproval"] == true {
            // Time passed: check again, at this moment, before the robot
            // moves, on the arguments the first check read.
            match self.check(name, &args, Some(&cid), Some(&checked)) {
                Ok(again) if again["ok"] == true => checked,
                Ok(again) => return self.refuse(&again["decision"]),
                Err(_) => {
                    let d = self.refusal(name, "grant_not_verified", &cid, &args);
                    return self.refuse(&d);
                }
            }
        } else {
            checked
        };

        // The last check, made at once with marking the call as running.
        {
            let mut st = self.lock();
            let mut req = self.base("gate");
            req["tool"] = name.into();
            req["callId"] = cid.clone().into();
            req["arguments"] = args.clone();
            req["replaced"] = self.replaced(&st, generation, &cid).into();
            req["key"] = key.clone().into();
            req["lastRun"] = st.last_run.as_ref().map_or(Value::Null, LastRun::json);
            req["repeatWindowSeconds"] = self.options.repeat_window_seconds.unwrap_or(0.0).into();
            req["usedMs"] = st.used_ms.clone();
            let gate = match rules(req) {
                Ok(g) => g,
                Err(_) => {
                    let d = self.refusal(name, "rate_limited", &cid, &args);
                    let _ = self.record_locked(&mut st, &d, None);
                    return json!({"error": d["words"]});
                }
            };
            match gate["next"].as_str() {
                Some("run") => {
                    st.used_ms = gate["usedMs"].clone();
                    st.last_run = Some(LastRun {
                        key: key.clone(),
                        call_id: cid.clone(),
                        done: false,
                        ok: false,
                        result: Value::Null,
                        finished_ms: 0,
                    });
                }
                Some("repeat") => {
                    while !st.last_run.as_ref().is_some_and(|l| l.done) {
                        st = self.ran.wait(st).unwrap_or_else(|p| p.into_inner());
                    }
                    let last = st.last_run.clone();
                    return match last {
                        Some(last) => self.repeat_locked(&mut st, name, &cid, &args, &last),
                        None => json!({"error": "no earlier run"}),
                    };
                }
                _ => {
                    let d = gate["decision"].clone();
                    let _ = self.record_locked(&mut st, &d, None);
                    return json!({"error": d["words"]});
                }
            }
        }

        let decision = rules(json!({"fn": "allowed", "tool": name, "callId": cid,
                                    "arguments": args, "approvers": approvers}))
        .map(|a| a["decision"].clone());
        let recorded = decision
            .as_ref()
            .map_err(|_| ())
            .and_then(|d| self.record(d, Some(&checked)).map_err(|_| ()));
        if recorded.is_err() {
            // A decision that is not recorded does not run.
            self.finish(&key, false, Value::Null);
            let d = self.refusal(name, "not_recorded", &cid, &args);
            return json!({"error": d["words"]});
        }
        let call = RobotCall {
            arguments: args.as_object().cloned().unwrap_or_default(),
            call_id: cid.clone(),
            order: (!checked["order"].is_null()).then(|| checked["order"].clone()),
        };
        match guarded(|| run(&call)) {
            Some(Ok(result)) => {
                self.finish(&key, true, result.clone());
                json!({"output": result})
            }
            failed => {
                let why = match failed {
                    Some(Err(e)) => error_of(&e),
                    _ => "the tool panicked".to_string(),
                };
                let words = format!("{name} failed: {why}");
                let _ = self.record(
                    &json!({"tool": name, "decision": "failed", "callId": cid, "words": words}),
                    None,
                );
                self.finish(&key, false, Value::Null);
                json!({"error": words})
            }
        }
    }

    fn finish(&self, key: &str, ok: bool, result: Value) {
        let now = self.now_ms();
        let mut st = self.lock();
        if let Some(last) = st.last_run.as_mut().filter(|l| l.key == key && !l.done) {
            last.done = true;
            last.ok = ok;
            last.result = result;
            last.finished_ms = now;
        }
        self.ran.notify_all();
    }

    fn same_as_last(&self, st: &State, key: &str) -> bool {
        let mut req = self.base("sameAsLast");
        req["key"] = key.into();
        req["lastRun"] = st.last_run.as_ref().map_or(Value::Null, LastRun::json);
        req["repeatWindowSeconds"] = self.options.repeat_window_seconds.unwrap_or(0.0).into();
        rules(req).is_ok_and(|a| a["same"] == true)
    }

    fn repeat_locked(
        &self,
        st: &mut State,
        name: &str,
        cid: &str,
        args: &Value,
        last: &LastRun,
    ) -> Value {
        let answer = rules(
            json!({"fn": "repeat", "tool": name, "callId": cid, "arguments": args,
                                  "lastRun": {"callId": last.call_id, "ok": last.ok,
                                              "finishedMs": last.finished_ms}}),
        );
        let Ok(answer) = answer else {
            return json!({"error": "the repeat could not be answered"});
        };
        let _ = self.record_locked(st, &answer["decision"], None);
        if answer["decision"]["decision"] != "already_done" {
            return json!({"error": answer["decision"]["words"]});
        }
        json!({"output": {"repeat": answer["note"], "firstResult": last.result}})
    }

    fn ask_approval(
        &self,
        name: &str,
        checked: &Value,
        cid: &str,
        generation: u64,
    ) -> std::result::Result<Vec<String>, Value> {
        let args = &checked["arguments"];
        let timeout = self.options.approval_timeout_seconds.unwrap_or(60.0);
        let mut req = self.base("approvalRequest");
        req["tool"] = name.into();
        req["arguments"] = args.clone();
        req["world"] = checked["world"].clone();
        req["callId"] = cid.into();
        req["timeoutSeconds"] = timeout.into();
        let made = rules(req).map_err(|_| self.refusal(name, "no_approval", cid, args))?;
        let request = RobotApprovalRequest {
            tool: name.into(),
            arguments: made["arguments"].clone(),
            action_id: made["actionId"].as_str().unwrap_or_default().into(),
            robot_did: self.robot_did.clone(),
            call_id: cid.into(),
            expires: made["expires"].as_str().unwrap_or_default().into(),
            world: made["world"].clone(),
        };
        let approve = self
            .options
            .approve
            .clone()
            .ok_or_else(|| self.refusal(name, "no_approval", cid, args))?;
        let (tx, rx) = mpsc::channel();
        let shown = request.clone();
        std::thread::spawn(move || {
            let got = guarded(|| approve(&shown)).and_then(|r| r.ok()).flatten();
            let _ = tx.send(got);
        });
        let deadline = Instant::now() + Duration::from_secs_f64(timeout);
        let mut answer: Option<Option<Value>> = None;
        loop {
            if self.replaced(&self.lock(), generation, cid) {
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match rx.recv_timeout(left.min(Duration::from_millis(20))) {
                Ok(got) => {
                    answer = Some(got);
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    answer = Some(None);
                    break;
                }
            }
        }
        if self.replaced(&self.lock(), generation, cid) {
            return Err(self.refusal(name, "superseded", cid, args));
        }
        let got = match answer {
            Some(a) if Instant::now() <= deadline => a.unwrap_or(Value::Null),
            _ => Value::Null,
        };
        let mut st = self.lock();
        let mut req = self.base("approval");
        req["actionId"] = request.action_id.clone().into();
        req["tool"] = name.into();
        req["callId"] = cid.into();
        req["arguments"] = args.clone();
        req["answer"] = got;
        req["used"] = st.used_actions.contains(&request.action_id).into();
        req["approvers"] = self.options.approvers.clone().unwrap_or(Value::Null);
        req["threshold"] = self.options.threshold.unwrap_or(1).into();
        req["expires"] = request.expires.clone().into();
        match rules(req) {
            Ok(a) if a["ok"] == true => {
                st.used_actions.insert(request.action_id);
                Ok(a["approvers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|w| w.as_str().map(String::from))
                    .collect())
            }
            Ok(a) => Err(a["decision"].clone()),
            Err(_) => Err(self.refusal(name, "approval_not_valid", cid, args)),
        }
    }

    /// The text of a signed message from another robot, or None. It is
    /// accepted only from a robot in `peers`, addressed to this robot,
    /// signed in the last two minutes, not seen before, its text unchanged.
    /// Every message, accepted or not, goes into the audit trail.
    pub fn read_peer_message(&self, message: &Value) -> Result<Option<String>> {
        let peers = self.options.peers.clone().unwrap_or(Value::Null);
        let mut req = self.base("readPeer");
        req["peers"] = peers;
        req["message"] = message.clone();
        let answer = self.signed_rules(&mut req)?;
        let mut accepted = answer["ok"] == true;
        if accepted {
            let store = self
                .options
                .peer_replay_store
                .clone()
                .unwrap_or_else(|| peer_store().clone());
            let now = self.now_ms() as f64 / 1000.0;
            let key = answer["replayKey"].as_str().unwrap_or_default();
            let until = answer["until"].as_f64().unwrap_or(0.0);
            accepted = guarded(|| store.check_and_mark(key, until, now))
                .and_then(|r| r.ok())
                .unwrap_or(false);
        }
        let decision = if accepted { "accepted" } else { "refused" };
        let mut st = self.lock();
        let req = json!({
            "fn": "record",
            "robot": {"did": self.robot_did},
            "nowMs": self.now_ms(),
            "state": st.trail_state,
            "peer": {"sender": answer["sender"], "decision": decision,
                     "textSha256": answer["textSha256"]},
        });
        // A message whose record is not written or not taken is refused.
        if rules(req)
            .and_then(|rec| self.keep_line(&mut st, &rec))
            .is_err()
        {
            accepted = false;
        }
        Ok(accepted.then(|| answer["text"].as_str().unwrap_or_default().to_string()))
    }

    /// Every entry of the audit trail so far.
    pub fn entries(&self) -> Vec<Value> {
        self.lock().entries.clone()
    }

    /// The audit trail's text, one JSON line for each entry.
    pub fn trail_text(&self) -> String {
        self.lock().trail_text.clone()
    }

    /// The whole audit trail, signed by the robot (a
    /// `VouchAuditTrailExport`).
    pub fn signed_record(&self) -> Result<Value> {
        let text = self.trail_text();
        let mut req = self.base("signedRecord");
        req["text"] = text.into();
        Ok(self.signed_rules(&mut req)?["export"].clone())
    }
}

/// The store a guard keeps the messages it read in, when it is given none.
fn peer_store() -> &'static Arc<dyn ReplayStore> {
    static STORE: std::sync::OnceLock<Arc<dyn ReplayStore>> = std::sync::OnceLock::new();
    STORE.get_or_init(|| Arc::new(MemoryReplayStore::new()))
}

/// A signed message from robot `sender` to the robot whose DID is `to`,
/// read with [`RobotTools::read_peer_message`].
pub fn robot_peer_message(sender: &AgentIdentity, to: &str, text: &str) -> Result<Value> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    rules(json!({
        "fn": "peerMessage",
        "sender": signer_json(sender, true)?,
        "to": to,
        "text": text,
        "nowMs": now,
    }))
}

/// A signer as the core rules take it: its DID, its seed and, unless
/// `post_quantum` is false, its ML-DSA key pair. Every string is wiped
/// when the request is run.
fn signer_json(signer: &AgentIdentity, post_quantum: bool) -> Result<Value> {
    let seed = Zeroizing::new(signer.seed()?);
    let mut out = json!({"did": signer.did(), "seed": STANDARD.encode(seed.as_slice())});
    if let Some((secret, public)) = signer.mldsa_key_texts().filter(|_| post_quantum) {
        let secret = Zeroizing::new(secret);
        out["mldsaSecretKey"] = (*secret).clone().into();
        out["mldsaPublicKey"] = public.into();
    }
    Ok(out)
}

/// What [`issue_robot_grant`] is given beside the operator.
#[derive(Clone)]
pub struct RobotGrantOptions {
    /// The robot's DID (any DID, did:web included).
    pub robot: String,
    /// The tools the robot may call.
    pub tools: Vec<String>,
    /// The work area: a box, sphere or altitude band in meters, for example
    /// `{"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}`.
    pub area: Value,
    /// How long both grants hold, in seconds.
    pub valid_seconds: i64,
    /// The physical limits (`maxForceN`, `maxSpeedMps`,
    /// `maxSpeedNearHumansMps`, `allowedZones`, `shiftWindows`).
    pub limits: Option<Value>,
    /// The call rate, for example `{"limit": 30, "window": "PT1M"}`.
    pub rate: Option<Value>,
    /// The tools that need a person's approval, for example `["grip"]`.
    /// Every guard under the grant asks a person before they run, and a
    /// step handed to the robot's controller may then do only what the
    /// other tools may do.
    pub needs_approval: Vec<String>,
    /// The resource (default `robot/<robot DID>`).
    pub resource: Option<String>,
    /// The work area's grant id (default a fresh `urn:uuid:`).
    pub grant_id: Option<String>,
    /// Both proofs, Ed25519 and ML-DSA (true by default). False signs both
    /// grants with the Ed25519 key alone, which a robot accepts only when
    /// its guard runs with `post_quantum` false too.
    pub post_quantum: bool,
}

impl Default for RobotGrantOptions {
    fn default() -> Self {
        RobotGrantOptions {
            robot: String::new(),
            tools: Vec::new(),
            area: Value::Null,
            valid_seconds: 0,
            limits: None,
            rate: None,
            resource: None,
            grant_id: None,
            needs_approval: Vec::new(),
            post_quantum: true,
        }
    }
}

/// A robot's grant for its tools (a `RobotToolGrant`), signed by
/// `operator`: a tool grant naming the tools the robot may call and a work
/// area grant with its area and physical limits. Give it to
/// [`RobotTools::new`]; the robot trusts the operator's key.
pub fn issue_robot_grant(operator: &AgentIdentity, options: &RobotGrantOptions) -> Result<Value> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    rules(json!({
        "fn": "issueGrant",
        "operator": signer_json(operator, options.post_quantum)?,
        "postQuantum": options.post_quantum,
        "robot": options.robot,
        "tools": options.tools,
        "area": options.area,
        "validSeconds": options.valid_seconds,
        "limits": options.limits,
        "rate": options.rate,
        "needsApproval": options.needs_approval,
        "resource": options.resource,
        "grantId": options.grant_id,
        "nowMs": now,
    }))
}

/// What [`check_motor_command`] is given beside the order.
#[derive(Clone)]
pub struct MotorCommand {
    /// Where the command moves to, `[x, y, z]` in meters.
    pub point: Vec<f64>,
    /// The force in newtons.
    pub force_n: Option<f64>,
    /// The speed in m/s.
    pub speed_mps: Option<f64>,
    /// Whether a person is near (None counts as near).
    pub near_humans: Option<bool>,
    /// The zone.
    pub zone: Option<String>,
    /// The emergency stops seen so far, with who may stop the robot.
    pub stops: Option<Value>,
    /// `{did: pin}` of who may stop the robot. A stop counts with its
    /// Ed25519 proof alone.
    pub stop_authorities: Option<Value>,
    /// The fleet names the robot answers to.
    pub fleet: Option<Vec<String>>,
    /// The robot's pin, `{"ed25519": key, "mldsa": Multikey}`: the order
    /// carries two proofs, and the pin's ML-DSA key checks the second. A
    /// did:key robot carries its Ed25519 key in its DID, and its pin still
    /// names its ML-DSA key. Any other robot (did:web, for example) is
    /// refused with `robot_key_needed` without it. Take it from the
    /// controller's own configuration, never from the order or a message:
    /// it is what ties the order to the robot. It only checks the robot's
    /// own signature: it never lets the robot start a grant.
    pub robot_key: Option<Value>,
    /// The time to check at (default: now).
    pub now: Option<SystemTime>,
    /// The local time's offset from UTC in minutes.
    pub utc_offset_minutes: Option<i64>,
    /// Both proofs (true by default). False is the opt-out, for a robot
    /// whose guard runs with it, and it is logged: an order or grant signed
    /// with the Ed25519 key alone is accepted when its signer's pin names
    /// no ML-DSA key.
    pub post_quantum: bool,
}

impl Default for MotorCommand {
    fn default() -> Self {
        MotorCommand {
            point: Vec::new(),
            force_n: None,
            speed_mps: None,
            near_humans: None,
            zone: None,
            stops: None,
            stop_authorities: None,
            fleet: None,
            robot_key: None,
            now: None,
            utc_offset_minutes: None,
            post_quantum: true,
        }
    }
}

/// What [`check_motor_command`] found: send the command only when `ok`.
#[derive(Debug, Clone)]
pub struct MotorCheck {
    /// Every check passed.
    pub ok: bool,
    /// The refusal codes otherwise.
    pub reasons: Vec<String>,
    /// The instruction the order carries.
    pub instruction: String,
}

/// Check one motor command on the robot's side against a signed order from
/// a hand-off tool ([`RobotCall::order`]): no trusted stop, the order signed
/// by `robot` under a grant from someone in `trust` (`{did: pin}`) and
/// holding now, both proofs checked, no
/// revocation (`status_lists` fetches a list by URL), the point inside the
/// signed work area and the force, speed, people-near flag and zone inside
/// the signed limits.
#[allow(clippy::type_complexity)]
pub fn check_motor_command(
    order: &Value,
    robot: &str,
    trust: &Value,
    command: &MotorCommand,
    status_lists: Option<&dyn Fn(&str) -> std::result::Result<Value, BoxError>>,
) -> Result<MotorCheck> {
    let area = &order["credentialSubject"]["intent"]["areaGrant"];
    if command.utc_offset_minutes.is_none() && has_shift_windows(area) {
        return Err(crate::rule_request::refused(GIVE_OFFSET));
    }
    let at = command.now.unwrap_or_else(SystemTime::now);
    let ms = at
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    let mut req = json!({
        "fn": "motorCheck",
        "order": order,
        "robot": robot,
        "trust": trust,
        "point": command.point,
        "forceN": command.force_n,
        "speedMps": command.speed_mps,
        "nearHumans": command.near_humans,
        "zone": command.zone,
        "nowMs": ms,
        "utcOffsetMinutes": command.utc_offset_minutes,
        "statusFetch": status_lists.is_some(),
        "postQuantum": command.post_quantum,
    });
    if let Some(key) = &command.robot_key {
        req["robotKey"] = key.clone();
    }
    if let Some(stops) = &command.stops {
        req["stops"] = stops.clone();
        req["stopAuthorities"] = command.stop_authorities.clone().unwrap_or(Value::Null);
        req["fleet"] = command.fleet.clone().map_or(Value::Null, Value::from);
    }
    let mut lists = Map::new();
    for _ in 0..8 {
        req["statusLists"] = Value::Object(lists.clone());
        let answer = rules(req.clone())?;
        if answer["next"] == "fetch" {
            let fetch = status_lists.ok_or_else(|| CoreError::Json("no status fetch".into()))?;
            for url in answer["urls"].as_array().into_iter().flatten() {
                let url = url.as_str().unwrap_or_default();
                let got = guarded(|| fetch(url))
                    .and_then(|r| r.ok())
                    .unwrap_or(Value::Null);
                lists.insert(url.to_string(), got);
            }
            continue;
        }
        log_warning(&answer);
        return Ok(MotorCheck {
            ok: answer["ok"] == true,
            reasons: answer["reasons"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| r.as_str().map(String::from))
                .collect(),
            instruction: answer["instruction"].as_str().unwrap_or_default().into(),
        });
    }
    Ok(MotorCheck {
        ok: false,
        reasons: vec!["status_unknown".into()],
        instruction: String::new(),
    })
}
