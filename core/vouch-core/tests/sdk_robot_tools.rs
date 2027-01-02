//! The Rust guard for Gemini Robotics-ER 2 tools plays the shared vectors
//! (test-vectors/gemini-robotics), and refuses tampered grants, wrong keys,
//! replayed approvals, approvals for another call and a stop that arrives
//! while a person decides.
#![cfg(feature = "sdk")]

use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::{json, Value};

use vouch_core::pq::MlDsaKeyPair;
use vouch_core::sdk::{
    check_motor_command, issue_robot_grant, robot_peer_message, AgentIdentity, MotorCommand,
    RobotApprovalRequest, RobotGrantOptions, RobotTool, RobotTools, RobotToolsOptions,
};

const VECTOR: &str = include_str!("../../../test-vectors/gemini-robotics/vector.json");

fn vector() -> Value {
    serde_json::from_str(VECTOR).unwrap()
}

struct Party {
    did: String,
    seed: String,
    identity: AgentIdentity,
    /// Both public keys, as a policy's trust.keys pins them.
    pin: Value,
    /// The ML-DSA key pair, standard base64 `(secret, public)`.
    mldsa: (String, String),
}

impl Party {
    fn mldsa_pair(&self) -> Arc<MlDsaKeyPair> {
        let secret = STANDARD.decode(&self.mldsa.0).unwrap();
        let public = STANDARD.decode(&self.mldsa.1).unwrap();
        Arc::new(MlDsaKeyPair::from_bytes(&secret, &public).unwrap())
    }
}

fn party(v: &Value, name: &str) -> Party {
    let p = &v["parties"][name];
    let seed = STANDARD.decode(p["seed"].as_str().unwrap()).unwrap();
    let did = p["did"].as_str().unwrap().to_string();
    let identity = AgentIdentity::load(&did, &seed).unwrap();
    let public = STANDARD
        .decode(p["mldsaPublicKey"].as_str().unwrap())
        .unwrap();
    let pin = json!({
        "ed25519": URL_SAFE_NO_PAD.encode(identity.public_key()),
        "mldsa": vouch_core::multikey::encode_mldsa_public(&public).unwrap(),
    });
    Party {
        did,
        seed: p["seed"].as_str().unwrap().into(),
        identity,
        pin,
        mldsa: (
            p["mldsaSecretKey"].as_str().unwrap().into(),
            p["mldsaPublicKey"].as_str().unwrap().into(),
        ),
    }
}

/// The pin of an identity that holds its ML-DSA key.
fn pin_of(identity: &AgentIdentity) -> Value {
    json!({
        "ed25519": URL_SAFE_NO_PAD.encode(identity.public_key()),
        "mldsa": vouch_core::multikey::encode_mldsa_public(&identity.mldsa_public_key().unwrap())
            .unwrap(),
    })
}

/// Guard options for the vector's robot, which signs with its ML-DSA key.
fn robot_options(robot: &Party) -> RobotToolsOptions {
    RobotToolsOptions {
        mldsa_key: Some(robot.mldsa_pair()),
        ..Default::default()
    }
}

fn iso(at: SystemTime, plus: i64) -> String {
    let s = at.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs() as i64 + plus;
    vouch_core::time::epoch_seconds_to_iso(s)
}

/// A person's signed answer to an approval request.
fn approval(who: &Party, action_id: &str, robot: &str, decision: &str) -> Value {
    let now = SystemTime::now();
    let req = json!({"approverSeed": who.seed, "params": {
        "approverDid": who.did, "actionId": action_id, "robotDid": robot,
        "decision": decision, "validFrom": iso(now, 0), "validUntil": iso(now, 300),
        "mldsaSecretKey": who.mldsa.0, "mldsaPublicKey": who.mldsa.1,
    }});
    let out =
        vouch_core::robotics_call::call("build_action_approval", &req.to_string(), &iso(now, 0))
            .unwrap();
    serde_json::from_str(&out).unwrap()
}

type Ran = Arc<Mutex<Vec<String>>>;
type Orders = Arc<Mutex<Vec<Option<Value>>>>;

fn tools(v: &Value, ran: &Ran) -> Vec<RobotTool> {
    tools_keeping(v["tools"].as_array().unwrap(), ran, &Orders::default())
}

/// The tools, each answering "<name> ran"; every call's signed order (a
/// hand-off tool has one) goes into `orders`.
fn tools_keeping(specs: &[Value], ran: &Ran, orders: &Orders) -> Vec<RobotTool> {
    specs
        .iter()
        .map(|spec| {
            let name = spec["name"].as_str().unwrap().to_string();
            let (ran, orders) = (ran.clone(), orders.clone());
            RobotTool::new(spec.clone(), move |call| {
                ran.lock().unwrap().push(name.clone());
                orders.lock().unwrap().push(call.order.clone());
                Ok(json!(format!("{name} ran")))
            })
        })
        .collect()
}

fn time_free(note: &str) -> String {
    // "already done at 2026-12-28T13:57:49Z for call ..." with the time as <time>.
    let start = "already done at ".len();
    format!("{}<time>{}", &note[..start], &note[start + 20..])
}

/// Every step's answer, from the Rust guard.
fn play(v: &Value, case: &Value) -> Vec<Value> {
    let operator = party(v, "operator");
    let robot = party(v, "robot");
    let person = Arc::new(party(v, "person"));
    let stranger = Arc::new(party(v, "stranger"));
    let ran: Ran = Arc::default();
    let orders: Orders = Arc::default();
    let trust = json!({operator.did.clone(): operator.pin.clone()});
    let mode = Arc::new(Mutex::new(String::new()));
    let kept: Arc<Mutex<Value>> = Arc::new(Mutex::new(Value::Null));
    let guard_slot: Arc<Mutex<Option<Arc<RobotTools>>>> = Arc::default();

    let mut options = robot_options(&robot);
    let where_ = case.get("where").cloned().unwrap_or(json!([0.5, 0.5, 0.5]));
    options.where_ = Some(Arc::new(move || Ok(where_.clone())));
    let near = match case.get("nearHumans") {
        None => Some(false),
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => None,
    };
    options.near_humans = Some(Arc::new(move || Ok(near)));
    if let Some(stops) = case.get("stops") {
        let list: Vec<Value> = stops
            .as_array()
            .unwrap()
            .iter()
            .map(|n| v["stops"][n.as_str().unwrap()].clone())
            .collect();
        options.stops = Some(Arc::new(move || Ok(Value::Array(list.clone()))));
        options.stop_authorities = Some(trust.clone());
        options.fleet = case.get("fleet").map(|f| {
            f.as_array()
                .unwrap()
                .iter()
                .map(|n| n.as_str().unwrap().to_string())
                .collect()
        });
    }
    if let Some(name) = case.get("heartbeat") {
        let beat = v["heartbeats"].get(name.as_str().unwrap()).cloned();
        options.heartbeat = Some(Arc::new(move || Ok(beat.clone())));
    }
    if let Some(name) = case.get("statusList") {
        let list = v["statusLists"][name.as_str().unwrap()].clone();
        options.status_lists = Some(Arc::new(move |_url| Ok(list.clone())));
    }
    if let Some(said) = case.get("resolve") {
        let said = said.clone();
        options.resolve = Some(Arc::new(move |_tool, _args| {
            if said == "nan" {
                // A point whose first number is NaN: JSON has no NaN, so the
                // resolver's answer carries text where the number should be.
                return Ok(json!({"point": ["NaN", 0.5, 0.5]}));
            }
            Ok(said.clone())
        }));
    }
    if let Some(w) = case.get("repeatWindow") {
        options.repeat_window_seconds = w.as_f64();
    }
    options.approvers = Some(json!({person.did.clone(): person.pin.clone()}));
    options.approval_timeout_seconds = Some(10.0);
    {
        let (mode, kept, slot, person, stranger) = (
            mode.clone(),
            kept.clone(),
            guard_slot.clone(),
            person.clone(),
            stranger.clone(),
        );
        options.approve = Some(Arc::new(move |request: &RobotApprovalRequest| {
            let m = mode.lock().unwrap().clone();
            if m == "none" {
                return Ok(None);
            }
            if m == "supersede" {
                // New text or speech came while the person was deciding.
                if let Some(g) = slot.lock().unwrap().as_ref() {
                    g.supersede(None);
                }
            }
            if m == "repeat" {
                return Ok(Some(kept.lock().unwrap().clone()));
            }
            let who = if m == "stranger" { &stranger } else { &person };
            let mut action = request.action_id.clone();
            if m == "otherCall" {
                action.push_str("-other");
            }
            let robot_did = if m == "otherRobot" {
                "did:web:other-robot.example".to_string()
            } else {
                request.robot_did.clone()
            };
            let decision = if m == "reject" { "reject" } else { "approve" };
            let made = json!([approval(who, &action, &robot_did, decision)]);
            *kept.lock().unwrap() = made.clone();
            Ok(Some(made))
        }));
    }
    let grant = v["grants"][case.get("grant").and_then(Value::as_str).unwrap_or("main")].clone();
    let list = tools_keeping(v["tools"].as_array().unwrap(), &ran, &orders);
    let guard =
        Arc::new(RobotTools::new(list, &robot.identity, grant, trust.clone(), options).unwrap());
    *guard_slot.lock().unwrap() = Some(guard.clone());

    let mut out = Vec::new();
    for step in case["steps"].as_array().unwrap() {
        *mode.lock().unwrap() = step
            .get("approval")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let before = ran.lock().unwrap().len();
        let call = &step["call"];
        let mut response = guard.call(
            call["name"].as_str().unwrap(),
            &call["args"],
            call.get("id").and_then(Value::as_str),
        );
        let entry = guard.entries().last().cloned().unwrap();
        if entry["decision"] == "already_done" {
            let note = response["output"]["repeat"].as_str().unwrap().to_string();
            response["output"]["repeat"] = time_free(&note).into();
        }
        let called = ran.lock().unwrap().len() > before;
        let mut answer = json!({
            "decision": entry["decision"],
            "reasons": entry["metadata"]["reasons"],
            "response": response,
            "hardwareCalled": called,
        });
        if let Some(commands) = step.get("motor").and_then(Value::as_array) {
            // The robot's controller checks each motor command against the order.
            let order = orders.lock().unwrap().last().cloned().flatten();
            let order = if called {
                order.unwrap_or(Value::Null)
            } else {
                Value::Null
            };
            let mut checked = Vec::new();
            for c in commands {
                let command = MotorCommand {
                    point: c["point"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|n| n.as_f64().unwrap())
                        .collect(),
                    force_n: c["forceN"].as_f64(),
                    speed_mps: c["speedMps"].as_f64(),
                    near_humans: c["nearHumans"].as_bool(),
                    robot_key: Some(robot.pin.clone()),
                    ..Default::default()
                };
                let m = check_motor_command(&order, &robot.did, &trust, &command, None).unwrap();
                checked.push(json!({"ok": m.ok, "reasons": m.reasons}));
            }
            answer["handOffLimits"] = order["credentialSubject"]["intent"]
                .get("handOffLimits")
                .cloned()
                .unwrap_or(Value::Null);
            answer["motor"] = checked.into();
        }
        out.push(answer);
    }
    drop(guard_slot.lock().unwrap().take());
    out
}

/// Numbers compared as numbers: Python writes 0 and 0.0 differently.
fn same(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
        (Value::Array(x), Value::Array(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same(p, q))
        }
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, p)| y.get(k).is_some_and(|q| same(p, q)))
        }
        _ => a == b,
    }
}

#[test]
fn the_guard_builds_or_refuses_every_shared_setup() {
    let v = vector();
    let robot = party(&v, "robot");
    let person = party(&v, "person");
    let every: Vec<Value> = v["tools"]
        .as_array()
        .unwrap()
        .iter()
        .chain(v["setupTools"].as_array().unwrap())
        .cloned()
        .collect();
    let setups = v["setups"].as_array().unwrap();
    assert!(setups.len() >= 8);
    for setup in setups {
        let specs: Vec<Value> = setup["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| every.iter().find(|t| &t["name"] == n).unwrap().clone())
            .collect();
        let grant = &v["grants"][setup["grant"].as_str().unwrap_or("main")];
        let mut options = robot_options(&robot);
        options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
        options.approvers = Some(json!({person.did.clone(): person.pin.clone()}));
        options.approve = Some(Arc::new(|_| Ok(None)));
        let built = RobotTools::new(
            tools_keeping(&specs, &Ran::default(), &Orders::default()),
            &robot.identity,
            grant.clone(),
            operator_trust(),
            options,
        );
        let got = match built {
            Ok(_) => {
                // The limits a hand-off tool that needs no approval signs into
                // its orders, as the core's setup gave them.
                let started = vouch_core::robot_tools::rules_json(&json!({
                    "fn": "start",
                    "robot": {
                        "did": robot.did,
                        "mldsaSecretKey": robot.mldsa.0,
                        "mldsaPublicKey": robot.mldsa.1,
                    },
                    "grant": grant,
                    "trust": operator_trust(),
                    "tools": specs,
                    "where": true,
                    "approve": true,
                    "approvers": {person.did.clone(): person.pin.clone()},
                }))
                .unwrap();
                let limits = started["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find_map(|t| t["robotTool"].get("handOffLimits").cloned())
                    .unwrap_or(Value::Null);
                json!({"refused": false, "mark": [], "handOffLimits": limits})
            }
            Err(e) => {
                let text = e.to_string();
                let start = text.find("so mark ").expect(&text) + "so mark ".len();
                let end = text.find(" needsApproval: true").expect(&text);
                let names: Vec<&str> = text[start..end].split(", ").collect();
                json!({"refused": true, "mark": names, "handOffLimits": null})
            }
        };
        assert!(same(&got, &setup["expect"]), "{}: got {got}", setup["name"]);
    }
}

#[test]
fn the_controller_checks_every_shared_order() {
    let v = vector();
    let robot = party(&v, "robot");
    let orders = v["orders"].as_array().unwrap();
    assert!(orders.len() >= 9);
    for played in orders {
        let mut got = Vec::new();
        for c in played["commands"].as_array().unwrap() {
            let command = MotorCommand {
                point: c["point"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|n| n.as_f64().unwrap())
                    .collect(),
                force_n: c["forceN"].as_f64(),
                speed_mps: c["speedMps"].as_f64(),
                near_humans: c["nearHumans"].as_bool(),
                robot_key: Some(robot.pin.clone()),
                ..Default::default()
            };
            let m = check_motor_command(
                &played["order"],
                &robot.did,
                &operator_trust(),
                &command,
                None,
            )
            .unwrap();
            got.push(json!({"ok": m.ok, "reasons": m.reasons}));
        }
        assert_eq!(Value::from(got), played["expect"], "{}", played["name"]);
    }
}

#[test]
fn the_guard_plays_every_shared_case() {
    let v = vector();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 55);
    let mut differ = Vec::new();
    for case in cases {
        let got = play(&v, case);
        let want: Vec<Value> = case["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["expect"].clone())
            .collect();
        if !same(&Value::from(got.clone()), &Value::from(want.clone())) {
            differ.push(format!(
                "{}\n  want {}\n  got  {}",
                case["name"],
                Value::from(want),
                Value::from(got)
            ));
        }
    }
    assert!(
        differ.is_empty(),
        "{} cases differ:\n{}",
        differ.len(),
        differ.join("\n")
    );
}

/// A guard on the main grant, with a grip that needs a person, and the
/// approve function given.
fn guard_with(
    approve: impl Fn(&RobotApprovalRequest) -> Result<Option<Value>, vouch_core::sdk::BoxError>
        + Send
        + Sync
        + 'static,
    grant: Value,
    trust: Value,
    stops: Option<Arc<Mutex<Vec<Value>>>>,
    ran: &Ran,
) -> RobotTools {
    let v = vector();
    let person = party(&v, "person");
    let operator = party(&v, "operator");
    let robot = party(&v, "robot");
    let mut options = robot_options(&robot);
    options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
    options.near_humans = Some(Arc::new(|| Ok(Some(false))));
    options.approvers = Some(json!({person.did: person.pin}));
    options.approval_timeout_seconds = Some(5.0);
    options.approve = Some(Arc::new(approve));
    if let Some(stops) = stops {
        options.stops = Some(Arc::new(move || {
            Ok(Value::Array(stops.lock().unwrap().clone()))
        }));
        options.stop_authorities = Some(json!({operator.did: operator.pin}));
    }
    RobotTools::new(tools(&v, ran), &robot.identity, grant, trust, options).unwrap()
}

fn operator_trust() -> Value {
    let v = vector();
    let operator = party(&v, "operator");
    json!({operator.did: operator.pin})
}

fn approve_by(
    who: Party,
) -> impl Fn(&RobotApprovalRequest) -> Result<Option<Value>, vouch_core::sdk::BoxError> {
    move |r: &RobotApprovalRequest| {
        Ok(Some(json!([approval(
            &who,
            &r.action_id,
            &r.robot_did,
            "approve"
        )])))
    }
}

#[test]
fn a_tampered_grant_never_moves_the_robot() {
    let v = vector();
    let ran: Ran = Arc::default();
    let mut grant = v["grants"]["main"].clone();
    grant["toolGrant"]["credentialSubject"]["intent"]["resource"] = json!("robot/everything");
    let guard = guard_with(
        approve_by(party(&v, "person")),
        grant,
        operator_trust(),
        None,
        &ran,
    );
    let r = guard.call(
        "move_arm",
        &json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}),
        None,
    );
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("signed grant does not hold"),
        "{r}"
    );
    let mut grant = v["grants"]["main"].clone();
    grant["areaGrant"]["credentialSubject"]["physicalScope"]["maxForceN"] = json!(500);
    let guard = guard_with(
        approve_by(party(&v, "person")),
        grant,
        operator_trust(),
        None,
        &ran,
    );
    let r = guard.call("grip", &json!({"force_n": 100}), None);
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("signed work area does not hold"),
        "{r}"
    );
    assert!(ran.lock().unwrap().is_empty());
}

#[test]
fn a_grant_checked_with_the_wrong_key_is_refused() {
    let v = vector();
    let ran: Ran = Arc::default();
    let operator = party(&v, "operator");
    let stranger = party(&v, "stranger");
    let trust = json!({operator.did: stranger.pin});
    let guard = guard_with(
        approve_by(party(&v, "person")),
        v["grants"]["main"].clone(),
        trust,
        None,
        &ran,
    );
    let r = guard.call(
        "move_arm",
        &json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}),
        None,
    );
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("signed grant does not hold"),
        "{r}"
    );
    assert!(ran.lock().unwrap().is_empty());
}

#[test]
fn an_approval_works_once_and_for_its_own_call_only() {
    let v = vector();
    let ran: Ran = Arc::default();
    let first: Arc<Mutex<Option<Value>>> = Arc::default();
    let kept = first.clone();
    let person = party(&v, "person");
    let guard = guard_with(
        move |r: &RobotApprovalRequest| {
            let mut k = kept.lock().unwrap();
            if let Some(old) = k.as_ref() {
                // The approval of the call before, sent again.
                return Ok(Some(old.clone()));
            }
            let made = json!([approval(&person, &r.action_id, &r.robot_did, "approve")]);
            *k = Some(made.clone());
            Ok(Some(made))
        },
        v["grants"]["main"].clone(),
        operator_trust(),
        None,
        &ran,
    );
    let r = guard.call("grip", &json!({"force_n": 10}), Some("call-1"));
    assert_eq!(r, json!({"output": "grip ran"}));
    // The same arguments, the same approval: refused (it names the first call).
    let r = guard.call("grip", &json!({"force_n": 10}), Some("call-1"));
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("does not hold for this exact call"),
        "{r}"
    );
    // Another call with that approval: refused.
    let r = guard.call("grip", &json!({"force_n": 12}), Some("call-2"));
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("does not hold for this exact call"),
        "{r}"
    );
    assert_eq!(ran.lock().unwrap().len(), 1);
}

#[test]
fn a_stop_that_arrives_while_a_person_decides_refuses_the_call() {
    let v = vector();
    let ran: Ran = Arc::default();
    let stops: Arc<Mutex<Vec<Value>>> = Arc::default();
    let seen = stops.clone();
    let stop = v["stops"]["forRobot"].clone();
    let person = party(&v, "person");
    let guard = guard_with(
        move |r: &RobotApprovalRequest| {
            // The operator hits the emergency stop while the person approves.
            seen.lock().unwrap().push(stop.clone());
            Ok(Some(json!([approval(
                &person,
                &r.action_id,
                &r.robot_did,
                "approve"
            )])))
        },
        v["grants"]["main"].clone(),
        operator_trust(),
        Some(stops),
        &ran,
    );
    let r = guard.call("grip", &json!({"force_n": 10}), None);
    assert!(
        r["error"].as_str().unwrap().contains("emergency stop"),
        "{r}"
    );
    assert!(ran.lock().unwrap().is_empty());
}

#[test]
fn stops_that_cannot_be_read_count_as_a_stop() {
    let v = vector();
    let ran: Ran = Arc::default();
    let stops: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(vec![json!({"not": "a stop"})]));
    let guard = guard_with(
        approve_by(party(&v, "person")),
        v["grants"]["main"].clone(),
        operator_trust(),
        Some(stops),
        &ran,
    );
    let r = guard.call(
        "move_arm",
        &json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}),
        None,
    );
    assert!(
        r["error"].as_str().unwrap().contains("emergency stop"),
        "{r}"
    );
    assert!(ran.lock().unwrap().is_empty());
}

#[test]
fn a_hand_off_order_is_checked_by_the_robot_controller() {
    let v = vector();
    let robot = party(&v, "robot");
    let ran: Ran = Arc::default();
    let order: Arc<Mutex<Option<Value>>> = Arc::default();
    let seen = order.clone();
    let mut list = tools(&v, &ran);
    let spec = v["tools"][5].clone();
    assert_eq!(spec["name"], "run_instruction");
    list[5] = RobotTool::new(spec, move |call| {
        *seen.lock().unwrap() = call.order.clone();
        Ok(json!("handed over"))
    });
    let mut options = robot_options(&robot);
    options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
    let person = party(&v, "person");
    options.approvers = Some(json!({person.did: person.pin}));
    options.approve = Some(Arc::new(|_| Ok(None)));
    let guard = RobotTools::new(
        list,
        &robot.identity,
        v["grants"]["main"].clone(),
        operator_trust(),
        options,
    )
    .unwrap();
    let r = guard.call(
        "run_instruction",
        &json!({"instruction": "pick up the cup"}),
        None,
    );
    assert_eq!(r, json!({"output": "handed over"}));
    let order = order.lock().unwrap().clone().unwrap();
    let inside = MotorCommand {
        point: vec![0.5, 0.5, 0.5],
        force_n: Some(0.0),
        speed_mps: Some(0.2),
        near_humans: Some(false),
        robot_key: Some(robot.pin.clone()),
        ..Default::default()
    };
    let ok = check_motor_command(&order, &robot.did, &operator_trust(), &inside, None).unwrap();
    assert!(ok.ok, "{:?}", ok.reasons);
    assert_eq!(ok.instruction, "pick up the cup");
    // grip needs a person, and the tools that run without one use no force,
    // so a step handed to the controller may use no force either.
    let limits = &order["credentialSubject"]["intent"]["handOffLimits"];
    assert_eq!(limits["maxForceN"].as_f64(), Some(0.0));
    assert_eq!(limits["maxSpeedMps"].as_f64(), Some(0.5));
    let grip = MotorCommand {
        force_n: Some(15.0),
        speed_mps: Some(0.0),
        ..inside.clone()
    };
    let no = check_motor_command(&order, &robot.did, &operator_trust(), &grip, None).unwrap();
    assert_eq!(
        no.reasons,
        vec!["over_limits", "hand_off_limits: force_exceeded: 15N > 0N"]
    );
    let unsaid = MotorCommand {
        force_n: None,
        ..inside.clone()
    };
    let no = check_motor_command(&order, &robot.did, &operator_trust(), &unsaid, None).unwrap();
    assert!(!no.ok);
    let nan = MotorCommand {
        force_n: Some(f64::NAN),
        ..inside.clone()
    };
    assert!(
        !check_motor_command(&order, &robot.did, &operator_trust(), &nan, None)
            .unwrap()
            .ok
    );
    for (name, value) in [
        ("removed", None),
        ("raised", Some(json!({"maxForceN": 20}))),
    ] {
        let mut changed = order.clone();
        let intent = changed["credentialSubject"]["intent"]
            .as_object_mut()
            .unwrap();
        match value {
            None => {
                intent.remove("handOffLimits");
            }
            Some(v) => {
                intent.insert("handOffLimits".into(), v);
            }
        }
        let no = check_motor_command(&changed, &robot.did, &operator_trust(), &grip, None).unwrap();
        assert_eq!(no.reasons, vec!["order_not_verified"], "{name}");
    }
    // Without the robot's pin its ML-DSA proof cannot be checked: refused.
    let no_pin = MotorCommand {
        robot_key: None,
        ..inside.clone()
    };
    let no = check_motor_command(&order, &robot.did, &operator_trust(), &no_pin, None).unwrap();
    assert_eq!(no.reasons, vec!["order_not_verified"]);
    // A pin whose ML-DSA key is another robot's: refused.
    let stranger = party(&v, "stranger");
    let mut mixed = robot.pin.clone();
    mixed["mldsa"] = stranger.pin["mldsa"].clone();
    let wrong_mldsa = MotorCommand {
        robot_key: Some(mixed),
        ..inside.clone()
    };
    let no =
        check_motor_command(&order, &robot.did, &operator_trust(), &wrong_mldsa, None).unwrap();
    assert_eq!(no.reasons, vec!["order_not_verified"]);
    // A did:key robot with another key given: refused.
    let other_key = MotorCommand {
        robot_key: Some(stranger.pin.clone()),
        ..inside.clone()
    };
    let no = check_motor_command(&order, &robot.did, &operator_trust(), &other_key, None).unwrap();
    assert_eq!(no.reasons, vec!["order_not_verified"]);
    let outside = MotorCommand {
        point: vec![2.0, 0.5, 0.5],
        ..inside.clone()
    };
    let no = check_motor_command(&order, &robot.did, &operator_trust(), &outside, None).unwrap();
    assert_eq!(no.reasons, vec!["outside_area"]);
    let fast = MotorCommand {
        speed_mps: Some(3.0),
        ..inside.clone()
    };
    let no = check_motor_command(&order, &robot.did, &operator_trust(), &fast, None).unwrap();
    assert_eq!(no.reasons[0], "over_limits");
    let mut tampered = order.clone();
    tampered["credentialSubject"]["intent"]["instruction"] = json!("throw the cup");
    let no = check_motor_command(&tampered, &robot.did, &operator_trust(), &inside, None).unwrap();
    assert_eq!(no.reasons, vec!["order_not_verified"]);
    let stopped = MotorCommand {
        stops: Some(json!([v["stops"]["forRobot"]])),
        stop_authorities: Some(operator_trust()),
        ..inside
    };
    let no = check_motor_command(&order, &robot.did, &operator_trust(), &stopped, None).unwrap();
    assert_eq!(no.reasons, vec!["stopped"]);
}

#[test]
fn a_peer_message_is_read_once_and_only_unchanged() {
    let v = vector();
    let robot = party(&v, "robot");
    let person = party(&v, "person");
    let other = AgentIdentity::create().unwrap();
    let ran: Ran = Arc::default();
    let mut options = robot_options(&robot);
    options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
    options.approvers = Some(json!({person.did: person.pin}));
    options.approve = Some(Arc::new(|_| Ok(None)));
    options.peers = Some(json!({other.did(): pin_of(&other)}));
    let guard = RobotTools::new(
        tools(&v, &ran),
        &robot.identity,
        v["grants"]["main"].clone(),
        operator_trust(),
        options,
    )
    .unwrap();
    let message = robot_peer_message(&other, &robot.did, "the shelf is clear").unwrap();
    assert_eq!(
        guard.read_peer_message(&message).unwrap().as_deref(),
        Some("the shelf is clear")
    );
    // The same message again: dropped.
    assert_eq!(guard.read_peer_message(&message).unwrap(), None);
    let mut changed = robot_peer_message(&other, &robot.did, "go").unwrap();
    changed["text"] = json!("drive into the wall");
    assert_eq!(guard.read_peer_message(&changed).unwrap(), None);
    // From a robot this one does not know: dropped.
    let stranger = AgentIdentity::create().unwrap();
    let unknown = robot_peer_message(&stranger, &robot.did, "hello").unwrap();
    assert_eq!(guard.read_peer_message(&unknown).unwrap(), None);
    let entries = guard.entries();
    let decisions: Vec<&str> = entries
        .iter()
        .map(|e| e["decision"].as_str().unwrap())
        .collect();
    assert_eq!(decisions, vec!["accepted", "refused", "refused", "refused"]);
    let record = guard.signed_record().unwrap();
    assert_eq!(record["count"], 4);
}

/// A replay store that moves the guard's clock far ahead once it is asked,
/// so the audit trail cannot write the message's record.
struct ClockJump {
    inner: vouch_core::sdk::MemoryReplayStore,
    jumped: Arc<std::sync::atomic::AtomicBool>,
}

impl vouch_core::sdk::ReplayStore for ClockJump {
    fn check_and_mark(
        &self,
        key: &str,
        expires_at: f64,
        now: f64,
    ) -> Result<bool, vouch_core::sdk::BoxError> {
        self.jumped.store(true, std::sync::atomic::Ordering::SeqCst);
        self.inner.check_and_mark(key, expires_at, now)
    }
}

#[test]
fn a_peer_message_whose_record_is_not_written_is_refused() {
    let v = vector();
    let robot = party(&v, "robot");
    let person = party(&v, "person");
    let other = AgentIdentity::create().unwrap();
    let ran: Ran = Arc::default();
    let jumped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = jumped.clone();
    let mut options = robot_options(&robot);
    options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
    options.approvers = Some(json!({person.did: person.pin}));
    options.approve = Some(Arc::new(|_| Ok(None)));
    options.peers = Some(json!({other.did(): pin_of(&other)}));
    options.peer_replay_store = Some(Arc::new(ClockJump {
        inner: vouch_core::sdk::MemoryReplayStore::new(),
        jumped,
    }));
    // Past the largest time the core reads, once the store was asked.
    options.clock = Some(Arc::new(move || {
        if flag.load(std::sync::atomic::Ordering::SeqCst) {
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1 << 53)
        } else {
            SystemTime::now()
        }
    }));
    let guard = RobotTools::new(
        tools(&v, &ran),
        &robot.identity,
        v["grants"]["main"].clone(),
        operator_trust(),
        options,
    )
    .unwrap();
    let message = robot_peer_message(&other, &robot.did, "the shelf is clear").unwrap();
    assert_eq!(guard.read_peer_message(&message).unwrap(), None);
    assert!(guard.entries().is_empty());
}

#[test]
fn a_fresh_heartbeat_lets_the_call_run_and_a_forged_one_does_not() {
    let v = vector();
    let robot = party(&v, "robot");
    let stranger = party(&v, "stranger");
    let stale = &v["heartbeats"]["stale"]["credentialSubject"];
    let now = SystemTime::now();
    let beat = |who: &Party| -> Value {
        let req = json!({"robotSeed": who.seed, "params": {
            "robotDid": robot.did, "sessionId": "urn:uuid:session-2", "intervalIndex": 0,
            "intervalSeconds": 10, "motionDigest": stale["motionDigest"], "validFrom": iso(now, 0),
            "mldsaSecretKey": who.mldsa.0, "mldsaPublicKey": who.mldsa.1,
        }});
        let out = vouch_core::robotics_call::call(
            "build_robot_heartbeat",
            &req.to_string(),
            &iso(now, 0),
        );
        out.map(|o| serde_json::from_str(&o).unwrap())
            .unwrap_or(Value::Null)
    };
    for (heartbeat, runs) in [(beat(&robot), true), (beat(&stranger), false)] {
        let ran: Ran = Arc::default();
        let mut options = robot_options(&robot);
        options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
        options.near_humans = Some(Arc::new(|| Ok(Some(false))));
        let person = party(&v, "person");
        options.approvers = Some(json!({person.did: person.pin}));
        options.approve = Some(Arc::new(|_| Ok(None)));
        options.heartbeat = Some(Arc::new(move || Ok(Some(heartbeat.clone()))));
        let guard = RobotTools::new(
            tools(&v, &ran),
            &robot.identity,
            v["grants"]["main"].clone(),
            operator_trust(),
            options,
        )
        .unwrap();
        let r = guard.call(
            "move_arm",
            &json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}),
            None,
        );
        assert_eq!(r.get("output").is_some(), runs, "{r}");
        assert_eq!(ran.lock().unwrap().len(), usize::from(runs));
    }
}

/// A did:web robot and its grant from a did:web operator, with the trust
/// that names the operator.
fn web_world(issuer: &AgentIdentity, robot: &AgentIdentity) -> Value {
    issue_robot_grant(
        issuer,
        &RobotGrantOptions {
            robot: robot.did().into(),
            tools: vec!["move_arm".into(), "grip".into(), "run_instruction".into()],
            area: json!({"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}),
            limits: Some(json!({"maxForceN": 20, "maxSpeedMps": 0.5})),
            valid_seconds: 3600,
            ..Default::default()
        },
    )
    .unwrap()
}

fn web_guard(
    v: &Value,
    robot: &AgentIdentity,
    grant: Value,
    trust: Value,
    ran: &Ran,
    list: Option<Vec<RobotTool>>,
) -> RobotTools {
    let mut options = RobotToolsOptions::default();
    options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
    options.near_humans = Some(Arc::new(|| Ok(Some(false))));
    let person = party(v, "person");
    options.approvers = Some(json!({person.did: person.pin}));
    options.approve = Some(Arc::new(|_| Ok(None)));
    RobotTools::new(
        list.unwrap_or_else(|| tools(v, ran)),
        robot,
        grant,
        trust,
        options,
    )
    .unwrap()
}

#[test]
fn a_did_web_robot_moves_under_a_did_web_operator_grant() {
    let v = vector();
    let operator = AgentIdentity::create_for_domain("operator.example").unwrap();
    let robot = AgentIdentity::create_for_domain("robot.example").unwrap();
    let trust = json!({operator.did(): pin_of(&operator)});
    let ran: Ran = Arc::default();
    let guard = web_guard(&v, &robot, web_world(&operator, &robot), trust, &ran, None);
    let r = guard.call(
        "move_arm",
        &json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}),
        None,
    );
    assert_eq!(r, json!({"output": "move_arm ran"}));
    assert_eq!(ran.lock().unwrap().len(), 1);
}

#[test]
fn a_did_web_grant_from_an_operator_the_robot_does_not_trust_is_refused() {
    let v = vector();
    let operator = AgentIdentity::create_for_domain("operator.example").unwrap();
    let stranger = AgentIdentity::create_for_domain("stranger.example").unwrap();
    let robot = AgentIdentity::create_for_domain("robot.example").unwrap();
    let trust = json!({operator.did(): pin_of(&operator)});
    let ran: Ran = Arc::default();
    let guard = web_guard(&v, &robot, web_world(&stranger, &robot), trust, &ran, None);
    let r = guard.call(
        "move_arm",
        &json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}),
        None,
    );
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("signed grant does not hold"),
        "{r}"
    );
    assert!(ran.lock().unwrap().is_empty());
}

#[test]
fn a_did_web_robot_hands_off_and_its_controller_checks_with_its_key() {
    let v = vector();
    let operator = AgentIdentity::create_for_domain("operator.example").unwrap();
    let robot = AgentIdentity::create_for_domain("robot.example").unwrap();
    let trust = json!({operator.did(): pin_of(&operator)});
    let ran: Ran = Arc::default();
    let order: Arc<Mutex<Option<Value>>> = Arc::default();
    let seen = order.clone();
    let mut list = tools(&v, &ran);
    list[5] = RobotTool::new(v["tools"][5].clone(), move |call| {
        *seen.lock().unwrap() = call.order.clone();
        Ok(json!("handed over"))
    });
    let guard = web_guard(
        &v,
        &robot,
        web_world(&operator, &robot),
        trust.clone(),
        &ran,
        Some(list),
    );
    let r = guard.call(
        "run_instruction",
        &json!({"instruction": "pick up the cup"}),
        None,
    );
    assert_eq!(r, json!({"output": "handed over"}));
    let order = order.lock().unwrap().clone().unwrap();
    let mut inside = MotorCommand {
        point: vec![0.5, 0.5, 0.5],
        force_n: Some(0.0),
        speed_mps: Some(0.2),
        near_humans: Some(false),
        robot_key: Some(pin_of(&robot)),
        ..Default::default()
    };
    let ok = check_motor_command(&order, robot.did(), &trust, &inside, None).unwrap();
    assert!(ok.ok, "{:?}", ok.reasons);
    // Without the robot's key a did:web order cannot be checked.
    inside.robot_key = None;
    let no = check_motor_command(&order, robot.did(), &trust, &inside, None).unwrap();
    assert_eq!(no.reasons, vec!["robot_key_needed"]);
    // Another key (a stranger's, the operator's): refused.
    let other = AgentIdentity::create_for_domain("robot.example").unwrap();
    for key in [pin_of(&other), pin_of(&operator)] {
        inside.robot_key = Some(key);
        let no = check_motor_command(&order, robot.did(), &trust, &inside, None).unwrap();
        assert_eq!(no.reasons, vec!["order_not_verified"]);
    }
    // The robot's key never lets the robot start a grant: with only the
    // robot in trust, its order is refused.
    inside.robot_key = Some(pin_of(&robot));
    let self_trust = json!({robot.did(): pin_of(&robot)});
    let no = check_motor_command(&order, robot.did(), &self_trust, &inside, None).unwrap();
    assert_eq!(no.reasons, vec!["order_not_verified"]);
}

#[test]
fn a_trusted_key_whose_base64url_text_starts_with_z_is_read() {
    // One base64url key in 64 starts with z, the letter a Multikey starts
    // with: it is still read as base64url. This operator holds no ML-DSA
    // key, so its grants and the guard use the opt-out.
    let v = vector();
    let operator = (0u8..=255)
        .map(|i| AgentIdentity::load("did:web:operator.example", &[i; 32]).unwrap())
        .find(|a| URL_SAFE_NO_PAD.encode(a.public_key()).starts_with('z'))
        .unwrap();
    let robot = AgentIdentity::create_for_domain("robot.example").unwrap();
    let trust = json!({operator.did(): URL_SAFE_NO_PAD.encode(operator.public_key())});
    let grant = issue_robot_grant(
        &operator,
        &RobotGrantOptions {
            robot: robot.did().into(),
            tools: vec!["move_arm".into()],
            area: json!({"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}),
            valid_seconds: 3600,
            post_quantum: false,
            ..Default::default()
        },
    )
    .unwrap();
    let args = json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2});
    for (post_quantum, runs) in [(false, true), (true, false)] {
        let ran: Ran = Arc::default();
        let person = party(&v, "person");
        let options = RobotToolsOptions {
            where_: Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5])))),
            approvers: Some(json!({person.did: person.pin})),
            approve: Some(Arc::new(|_| Ok(None))),
            post_quantum,
            ..Default::default()
        };
        let guard = RobotTools::new(
            tools(&v, &ran),
            &robot,
            grant.clone(),
            trust.clone(),
            options,
        )
        .unwrap();
        let r = guard.call("move_arm", &args, None);
        if runs {
            assert_eq!(r, json!({"output": "move_arm ran"}));
        } else {
            // By default a grant with the Ed25519 proof alone is refused.
            assert!(r.get("output").is_none(), "{r}");
            assert_eq!(ran.lock().unwrap().len(), 0);
        }
    }
}

#[test]
fn a_record_sink_that_fails_refuses_the_call() {
    let v = vector();
    let robot = party(&v, "robot");
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    for fails in [false, true] {
        let ran: Ran = Arc::default();
        let mut options = robot_options(&robot);
        options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
        options.near_humans = Some(Arc::new(|| Ok(Some(false))));
        let person = party(&v, "person");
        options.approvers = Some(json!({person.did: person.pin}));
        options.approve = Some(Arc::new(|_| Ok(None)));
        let lines = seen.clone();
        options.on_record = Some(Arc::new(move |line: &str| {
            if fails {
                return Err("the disk is full".into());
            }
            lines.lock().unwrap().push(line.to_string());
            Ok(())
        }));
        let guard = RobotTools::new(
            tools(&v, &ran),
            &robot.identity,
            v["grants"]["main"].clone(),
            operator_trust(),
            options,
        )
        .unwrap();
        let r = guard.call(
            "move_arm",
            &json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}),
            None,
        );
        if fails {
            assert!(
                r["error"]
                    .as_str()
                    .unwrap()
                    .contains("its record could not be written"),
                "{r}"
            );
            assert!(ran.lock().unwrap().is_empty());
            assert!(guard.entries().is_empty());
        } else {
            assert_eq!(r, json!({"output": "move_arm ran"}));
            let lines = seen.lock().unwrap();
            assert_eq!(lines.len(), 1);
            assert_eq!(format!("{}\n", lines[0]), guard.trail_text());
        }
    }
}

#[test]
fn an_approval_that_comes_after_its_wait_is_refused() {
    let v = vector();
    let ran: Ran = Arc::default();
    let robot = party(&v, "robot");
    let person = party(&v, "person");
    let start = SystemTime::now();
    let clock = Arc::new(Mutex::new(start));
    let mut options = robot_options(&robot);
    options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
    options.near_humans = Some(Arc::new(|| Ok(Some(false))));
    options.approvers = Some(json!({person.did.clone(): person.pin.clone()}));
    options.approval_timeout_seconds = Some(5.0);
    let read = clock.clone();
    options.clock = Some(Arc::new(move || *read.lock().unwrap()));
    let late = clock.clone();
    options.approve = Some(Arc::new(move |r: &RobotApprovalRequest| {
        let made = json!([approval(&person, &r.action_id, &r.robot_did, "approve")]);
        // The robot's clock says the wait is over when the answer comes.
        *late.lock().unwrap() = start + std::time::Duration::from_secs(20);
        Ok(Some(made))
    }));
    let guard = RobotTools::new(
        tools(&v, &ran),
        &robot.identity,
        v["grants"]["main"].clone(),
        operator_trust(),
        options,
    )
    .unwrap();
    let r = guard.call("grip", &json!({"force_n": 10}), None);
    assert!(
        r["error"]
            .as_str()
            .unwrap()
            .contains("no person approved it in time"),
        "{r}"
    );
    assert!(ran.lock().unwrap().is_empty());
}

#[test]
fn shift_windows_need_the_local_offset_from_utc() {
    let v = vector();
    let operator = AgentIdentity::create().unwrap();
    let trust = json!({operator.did(): pin_of(&operator)});
    let robot = party(&v, "robot");
    let grant = issue_robot_grant(
        &operator,
        &RobotGrantOptions {
            robot: robot.did.clone(),
            tools: vec!["move_arm".into(), "run_instruction".into()],
            area: json!({"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}),
            limits: Some(json!({"maxForceN": 20, "maxSpeedMps": 0.5,
                                "shiftWindows": [{"start": "00:00", "end": "23:59"}]})),
            valid_seconds: 3600,
            ..Default::default()
        },
    )
    .unwrap();
    let ran: Ran = Arc::default();
    let make = |offset: Option<i64>| {
        let mut options = robot_options(&robot);
        options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
        options.near_humans = Some(Arc::new(|| Ok(Some(false))));
        let person = party(&v, "person");
        options.approvers = Some(json!({person.did: person.pin}));
        options.approve = Some(Arc::new(|_| Ok(None)));
        options.utc_offset_minutes = offset;
        RobotTools::new(
            tools(&v, &ran),
            &robot.identity,
            grant.clone(),
            trust.clone(),
            options,
        )
    };
    let err = make(None).unwrap_err().to_string();
    assert!(err.contains("give utc_offset_minutes"), "{err}");
    let guard = make(Some(0)).unwrap();
    let r = guard.call(
        "run_instruction",
        &json!({"instruction": "pick up the cup"}),
        None,
    );
    assert_eq!(r, json!({"output": "run_instruction ran"}));
    // The controller needs the offset too.
    let signed = {
        let seen: Arc<Mutex<Option<Value>>> = Arc::default();
        let keep = seen.clone();
        let mut list = tools(&v, &ran);
        list[5] = RobotTool::new(v["tools"][5].clone(), move |call| {
            *keep.lock().unwrap() = call.order.clone();
            Ok(json!("handed over"))
        });
        let mut options = robot_options(&robot);
        options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
        let person = party(&v, "person");
        options.approvers = Some(json!({person.did: person.pin}));
        options.approve = Some(Arc::new(|_| Ok(None)));
        options.utc_offset_minutes = Some(0);
        let g =
            RobotTools::new(list, &robot.identity, grant.clone(), trust.clone(), options).unwrap();
        g.call("run_instruction", &json!({"instruction": "go"}), None);
        let order = seen.lock().unwrap().clone();
        order.unwrap()
    };
    let mut command = MotorCommand {
        point: vec![0.5, 0.5, 0.5],
        force_n: Some(0.0),
        speed_mps: Some(0.2),
        near_humans: Some(false),
        robot_key: Some(robot.pin.clone()),
        ..Default::default()
    };
    let err = check_motor_command(&signed, &robot.did, &trust.clone(), &command, None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("give utc_offset_minutes"), "{err}");
    command.utc_offset_minutes = Some(0);
    let ok = check_motor_command(&signed, &robot.did, &trust.clone(), &command, None).unwrap();
    assert!(ok.ok, "{:?}", ok.reasons);
}

#[test]
fn the_guard_gives_the_function_declarations_python_gives() {
    let v = vector();
    let ran: Ran = Arc::default();
    let guard = guard_with(
        approve_by(party(&v, "person")),
        v["grants"]["main"].clone(),
        operator_trust(),
        None,
        &ran,
    );
    let want: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/gemini-robotics/declarations.json"
    ))
    .unwrap();
    assert_eq!(Value::Array(guard.declarations()), want);
}

#[test]
fn an_approval_timeout_that_is_not_a_finite_number_is_refused() {
    let v = vector();
    let robot = party(&v, "robot");
    let person = party(&v, "person");
    let ran: Ran = Arc::default();
    for timeout in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut options = robot_options(&robot);
        options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
        options.near_humans = Some(Arc::new(|| Ok(Some(false))));
        options.approvers = Some(json!({person.did.clone(): person.pin.clone()}));
        options.approve = Some(Arc::new(|_| Ok(None)));
        options.approval_timeout_seconds = Some(timeout);
        let err = RobotTools::new(
            tools(&v, &ran),
            &robot.identity,
            v["grants"]["main"].clone(),
            operator_trust(),
            options,
        )
        .err()
        .expect("a timeout that is not finite is refused")
        .to_string();
        assert!(
            err.contains("approval_timeout_seconds must be a positive number of seconds"),
            "{err}"
        );
    }
}

#[test]
fn a_grant_that_names_a_grip_gates_it_and_narrows_the_hand_off() {
    let v = vector();
    // An operator that holds both keys, so its grants carry both proofs.
    let op = AgentIdentity::create().unwrap();
    let robot = party(&v, "robot");
    let options = |gated: Vec<String>| RobotGrantOptions {
        robot: robot.did.clone(),
        tools: vec![
            "move_arm".into(),
            "grip".into(),
            "open_gripper".into(),
            "run_instruction".into(),
        ],
        area: json!({"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}),
        limits: Some(json!({"maxForceN": 20, "maxSpeedMps": 0.5})),
        valid_seconds: 3600,
        needs_approval: gated,
        ..Default::default()
    };
    assert!(issue_robot_grant(&op, &options(vec!["open_door".into()])).is_err());
    let grant = issue_robot_grant(&op, &options(vec!["grip".into()])).unwrap();
    assert_eq!(
        grant["toolGrant"]["credentialSubject"]["intent"]["needsApproval"],
        json!(["grip"])
    );
    // A grip whose own definition asks no person: the grant gates it.
    let mut specs: Vec<Value> = ["move_arm", "grip", "open_gripper", "run_instruction"]
        .iter()
        .map(|n| {
            v["tools"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["name"] == *n)
                .unwrap()
                .clone()
        })
        .collect();
    specs[1]["robotTool"]
        .as_object_mut()
        .unwrap()
        .remove("needsApproval");
    let (ran, orders) = (Ran::default(), Orders::default());
    let person = party(&v, "person");
    let mut opts = robot_options(&robot);
    opts.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
    opts.approvers = Some(json!({person.did.clone(): person.pin.clone()}));
    opts.approve = Some(Arc::new(|_| Ok(None)));
    let guard = RobotTools::new(
        tools_keeping(&specs, &ran, &orders),
        &robot.identity,
        grant,
        json!({op.did(): pin_of(&op)}),
        opts,
    )
    .unwrap();
    let g = guard.call("grip", &json!({"force_n": 15}), None);
    assert!(g.get("error").is_some(), "{g}");
    assert!(ran.lock().unwrap().is_empty());
    let r = guard.call(
        "run_instruction",
        &json!({"instruction": "grip the red block with 15 N force"}),
        None,
    );
    assert_eq!(r, json!({"output": "run_instruction ran"}));
    let order = orders.lock().unwrap().last().cloned().flatten().unwrap();
    let limits = &order["credentialSubject"]["intent"]["handOffLimits"];
    assert_eq!(limits["maxForceN"].as_f64(), Some(0.0));
    assert_eq!(limits["maxSpeedMps"].as_f64(), Some(0.5));
    let grip = MotorCommand {
        point: vec![0.4, 0.5, 0.2],
        force_n: Some(15.0),
        speed_mps: Some(0.0),
        near_humans: Some(false),
        robot_key: Some(robot.pin.clone()),
        ..Default::default()
    };
    let trust = json!({op.did(): pin_of(&op)});
    let no = check_motor_command(&order, &robot.did, &trust, &grip, None).unwrap();
    assert_eq!(
        no.reasons,
        vec!["over_limits", "hand_off_limits: force_exceeded: 15N > 0N"]
    );
}

#[test]
fn a_tool_the_grant_lists_waits_for_a_person_and_a_gated_hand_off_must_be_listed() {
    let v = vector();
    // An operator that holds both keys, so its grants carry both proofs.
    let op = AgentIdentity::create().unwrap();
    let robot = party(&v, "robot");
    let person = party(&v, "person");
    let trust = json!({op.did(): pin_of(&op)});
    let every: Vec<Value> = v["tools"]
        .as_array()
        .unwrap()
        .iter()
        .chain(v["setupTools"].as_array().unwrap())
        .cloned()
        .collect();
    let spec = |n: &str| every.iter().find(|t| t["name"] == n).unwrap().clone();
    let grant = |gated: &[&str]| {
        issue_robot_grant(
            &op,
            &RobotGrantOptions {
                robot: robot.did.clone(),
                tools: vec![
                    "move_arm".into(),
                    "grip".into(),
                    "drive".into(),
                    "run_task".into(),
                ],
                area: json!({"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}),
                limits: Some(json!({"maxForceN": 20, "maxSpeedMps": 0.5})),
                valid_seconds: 3600,
                needs_approval: gated.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            },
        )
        .unwrap()
    };
    let build = |specs: Vec<Value>, grant: Value, ran: &Ran| {
        let mut opts = robot_options(&robot);
        opts.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
        opts.approvers = Some(json!({person.did.clone(): person.pin.clone()}));
        opts.approve = Some(Arc::new(|_| Ok(None)));
        RobotTools::new(
            tools_keeping(&specs, ran, &Orders::default()),
            &robot.identity,
            grant,
            trust.clone(),
            opts,
        )
    };
    // drive runs with no person by its own definition, but the grant lists it.
    let ran = Ran::default();
    let guard = build(vec![spec("drive")], grant(&["drive"]), &ran).unwrap();
    let r = guard.call("drive", &json!({"vx": 0.1, "vy": 0.0}), None);
    assert!(r.get("error").is_some(), "{r}");
    assert!(ran.lock().unwrap().is_empty());
    // A hand-off that waits for a person must be on the grant's list too.
    let tools = vec![spec("move_arm"), spec("grip"), spec("run_task")];
    let refused = build(tools.clone(), grant(&["grip"]), &Ran::default());
    let text = refused.err().unwrap().to_string();
    assert!(
        text.contains("add run_task to the grant's needsApproval"),
        "{text}"
    );
    assert!(build(tools, grant(&["grip", "run_task"]), &Ran::default()).is_ok());
}

/// A signed peer message from the vector's `sender`, made at `at_ms` on the
/// sender's own clock.
fn peer_message_at(sender: &Party, to: &str, text: &str, at_ms: i64) -> Value {
    vouch_core::robot_tools::rules_json(&json!({
        "fn": "peerMessage",
        "sender": {"did": sender.did, "seed": sender.seed,
                   "mldsaSecretKey": sender.mldsa.0, "mldsaPublicKey": sender.mldsa.1},
        "to": to,
        "text": text,
        "nowMs": at_ms,
    }))
    .unwrap()
}

/// What the robot's core rules answer for `message`, read at `at_ms`.
fn read_peer_at(robot: &Party, sender: &Party, message: &Value, at_ms: i64) -> Value {
    vouch_core::robot_tools::rules_json(&json!({
        "fn": "readPeer",
        "robot": {"did": robot.did, "seed": robot.seed,
                  "mldsaSecretKey": robot.mldsa.0, "mldsaPublicKey": robot.mldsa.1},
        "peers": {sender.did.clone(): sender.pin.clone()},
        "message": message,
        "nowMs": at_ms,
    }))
    .unwrap()
}

#[test]
fn a_peer_message_from_a_sender_whose_clock_is_a_little_ahead_is_read() {
    let v = vector();
    let robot = party(&v, "robot");
    let sender = party(&v, "stranger");
    // The reader is at 0.3 s before a whole second; the sender's clock is
    // 800 ms ahead, so it signs in the next second.
    let reader = 1_800_000_000_000_i64 - 300;
    let message = peer_message_at(&sender, &robot.did, "the shelf is clear", reader + 800);
    assert_eq!(message["release"]["validFrom"], "2027-01-15T08:00:00Z");
    let read = read_peer_at(&robot, &sender, &message, reader);
    assert_eq!(read["ok"], true, "{read}");
    assert_eq!(read["text"], "the shelf is clear");
    // The replay key is kept from the signed time, the same as for a
    // message read on time.
    assert_eq!(read["until"].as_f64(), Some(1_800_000_000.0 + 240.0));
    let on_time = read_peer_at(&robot, &sender, &message, reader + 800);
    assert_eq!(on_time["replayKey"], read["replayKey"]);
    assert_eq!(on_time["until"], read["until"]);

    // Exactly 5 seconds ahead is read; a millisecond more is not.
    let second = 1_800_000_100_000_i64;
    let at_limit = peer_message_at(&sender, &robot.did, "go", second + 5_000);
    assert_eq!(read_peer_at(&robot, &sender, &at_limit, second)["ok"], true);
    assert_eq!(
        read_peer_at(&robot, &sender, &at_limit, second - 1)["ok"],
        false
    );
}

#[test]
fn a_peer_message_signed_too_far_ahead_or_too_long_ago_is_refused() {
    let v = vector();
    let robot = party(&v, "robot");
    let sender = party(&v, "stranger");
    let reader = 1_800_000_000_000_i64 - 300;
    // Six seconds ahead of the reader.
    let early = peer_message_at(&sender, &robot.did, "go", reader + 6_000);
    let read = read_peer_at(&robot, &sender, &early, reader);
    assert_eq!(read["ok"], false, "{read}");
    assert!(read.get("replayKey").is_none());
    // Signed more than two minutes before the reader's clock: too old, and
    // being a little ahead earlier does not help it later.
    let message = peer_message_at(&sender, &robot.did, "go", reader + 800);
    assert_eq!(read_peer_at(&robot, &sender, &message, reader)["ok"], true);
    let signed = reader + 300;
    assert_eq!(
        read_peer_at(&robot, &sender, &message, signed + 120_000)["ok"],
        true
    );
    assert_eq!(
        read_peer_at(&robot, &sender, &message, signed + 120_001)["ok"],
        false
    );
    // A message that was changed is still refused when it is ahead.
    let mut changed = message.clone();
    changed["text"] = json!("drive into the wall");
    assert_eq!(read_peer_at(&robot, &sender, &changed, reader)["ok"], false);
}

#[test]
fn a_peer_message_a_little_ahead_is_still_read_only_once() {
    let v = vector();
    let robot = party(&v, "robot");
    let person = party(&v, "person");
    let sender = party(&v, "stranger");
    // A fixed clock, in the middle of the vector grant's window, 0.3 s
    // before a whole second.
    let now_s = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let reader = std::time::UNIX_EPOCH + std::time::Duration::from_millis(now_s * 1000 + 700);
    let reader_ms = (now_s * 1000 + 700) as i64;
    let ran: Ran = Arc::default();
    let mut options = robot_options(&robot);
    options.where_ = Some(Arc::new(|| Ok(json!([0.5, 0.5, 0.5]))));
    options.approvers = Some(json!({person.did: person.pin}));
    options.approve = Some(Arc::new(|_| Ok(None)));
    options.peers = Some(json!({sender.did.clone(): sender.pin.clone()}));
    options.clock = Some(Arc::new(move || reader));
    let guard = RobotTools::new(
        tools(&v, &ran),
        &robot.identity,
        v["grants"]["main"].clone(),
        operator_trust(),
        options,
    )
    .unwrap();
    let message = peer_message_at(&sender, &robot.did, "the shelf is clear", reader_ms + 800);
    assert_eq!(
        guard.read_peer_message(&message).unwrap().as_deref(),
        Some("the shelf is clear")
    );
    // The same message again: dropped.
    assert_eq!(guard.read_peer_message(&message).unwrap(), None);
    let early = peer_message_at(&sender, &robot.did, "go", reader_ms + 6_000);
    assert_eq!(guard.read_peer_message(&early).unwrap(), None);
    let old = peer_message_at(&sender, &robot.did, "go", reader_ms - 121_000);
    assert_eq!(guard.read_peer_message(&old).unwrap(), None);
    let decisions: Vec<String> = guard
        .entries()
        .iter()
        .map(|e| e["decision"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(decisions, vec!["accepted", "refused", "refused", "refused"]);
}

/// A peer message whose release is signed with `valid_from` as its text,
/// as a sender could build it by hand.
fn peer_message_with_time(sender: &Party, to: &str, text: &str, valid_from: &str) -> Value {
    let nonce = "cd".repeat(16);
    let digest: String = {
        use sha2::Digest as _;
        let canonical = vouch_core::jcs::canonicalize(&json!({"text": text, "nonce": nonce}));
        sha2::Sha256::digest(canonical)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    };
    let req = json!({"releaserSeed": sender.seed, "params": {
        "releaserDid": sender.did, "taskId": format!("urn:vouch:robot-message:{digest}"),
        "toActor": to, "releasedAt": valid_from,
        "mldsaSecretKey": sender.mldsa.0, "mldsaPublicKey": sender.mldsa.1,
    }});
    let release: Value = serde_json::from_str(
        &vouch_core::robotics_call::call("build_release", &req.to_string(), valid_from).unwrap(),
    )
    .unwrap();
    assert_eq!(release["validFrom"], valid_from);
    json!({"type": "RobotPeerMessage", "text": text, "nonce": nonce, "release": release})
}

#[test]
fn a_peer_message_time_with_a_fraction_reads_the_same_in_every_sdk() {
    let v = vector();
    let robot = party(&v, "robot");
    let sender = party(&v, "stranger");
    // The reader is 0.3 s before 2027-01-15T08:00:00Z.
    let reader = 1_800_000_000_000_i64 - 300;
    // Up to three fraction digits, ahead of the reader: read.
    for t in ["2027-01-15T08:00:00.500Z", "2027-01-15T08:00:00.5Z"] {
        let message = peer_message_with_time(&sender, &robot.did, "go", t);
        assert_eq!(
            read_peer_at(&robot, &sender, &message, reader)["ok"],
            true,
            "{t}"
        );
    }
    // More fraction digits than every SDK reads exactly: refused.
    let message =
        peer_message_with_time(&sender, &robot.did, "go", "2027-01-15T08:00:00.000000001Z");
    assert_eq!(read_peer_at(&robot, &sender, &message, reader)["ok"], false);
}
