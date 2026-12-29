//! The robot tools rules (vouch_core::robot_tools) on their own: a call
//! checked again must be the call that was signed, an approval that comes
//! after its wait is refused, a trusted key may be a JWK given as text, the
//! function declarations are the ones Python gives, a motor command for a
//! did:key robot whose DID does not decode is a bad order, limits with
//! shift windows need the local time's offset from UTC, and a person's wait
//! ends while the robot's signed call still holds.
#![cfg(feature = "std")]

use serde_json::{json, Value};
use vouch_core::robot_tools::rules_json;

const VECTOR: &str = include_str!("../../../test-vectors/gemini-robotics/vector.json");
const DECLARATIONS: &str = include_str!("../../../test-vectors/gemini-robotics/declarations.json");

fn vector() -> Value {
    serde_json::from_str(VECTOR).unwrap()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

fn operator_jwk(v: &Value) -> Value {
    // The operator's public key as a JWK, from its did:key.
    let did = v["parties"]["operator"]["did"].as_str().unwrap();
    let raw = vouch_core::keys::did_key_to_ed25519(did).unwrap();
    use base64::Engine as _;
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    json!({"kty": "OKP", "crv": "Ed25519", "x": x})
}

fn trust(v: &Value) -> Value {
    json!({v["parties"]["operator"]["did"].as_str().unwrap(): operator_jwk(v)})
}

fn started(v: &Value, trust: Value) -> Value {
    let person = &v["parties"]["person"]["did"];
    rules_json(&json!({
        "fn": "start",
        "robot": {"did": v["parties"]["robot"]["did"]},
        "grant": v["grants"]["main"],
        "trust": trust,
        "tools": v["tools"],
        "where": true,
        "approve": true,
        "approvers": {person.as_str().unwrap(): operator_jwk(v)},
    }))
    .unwrap()
}

fn tool<'a>(started: &'a Value, name: &str) -> &'a Value {
    started["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == name)
        .unwrap()
}

fn check(v: &Value, tool: &Value, args: Value, cid: &str, signed: Option<&Value>) -> Value {
    let mut req = json!({
        "fn": "check",
        "robot": v["parties"]["robot"],
        "grant": v["grants"]["main"],
        "trust": trust(v),
        "name": tool["name"],
        "tool": tool,
        "arguments": args,
        "callId": cid,
        "nowMs": now_ms(),
        "nearHumans": false,
        "where": [0.5, 0.5, 0.5],
    });
    if let Some(s) = signed {
        req["signed"] = s.clone();
    }
    rules_json(&req).unwrap()
}

#[test]
fn a_call_checked_again_must_be_the_call_that_was_signed() {
    let v = vector();
    let s = started(&v, trust(&v));
    let move_arm = tool(&s, "move_arm");
    let args = json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2});
    let first = check(&v, move_arm, args.clone(), "call-1", None);
    assert_eq!(first["ok"], true, "{first}");
    let signed = &first["signed"];

    let again = check(&v, move_arm, args.clone(), "call-1", Some(signed));
    assert_eq!(again["ok"], true, "{again}");

    let moved = json!({"x": 0.9, "y": 0.3, "z": 0.1, "speed_mps": 0.2});
    let changed = check(&v, move_arm, moved, "call-1", Some(signed));
    assert_eq!(changed["ok"], false);
    assert_eq!(
        changed["decision"]["reasons"],
        json!(["grant_not_verified"])
    );

    let other_id = check(&v, move_arm, args, "call-2", Some(signed));
    assert_eq!(other_id["ok"], false);
    assert_eq!(
        other_id["decision"]["reasons"],
        json!(["grant_not_verified"])
    );

    // A call signed for one tool does not pass for another.
    let drive = tool(&s, "drive");
    let other_tool = check(
        &v,
        drive,
        json!({"vx": 0.1, "vy": 0.1}),
        "call-1",
        Some(signed),
    );
    assert_eq!(
        other_tool["decision"]["reasons"],
        json!(["grant_not_verified"])
    );
}

fn approval_answer(v: &Value, action_id: &str, robot: &str, now: i64) -> Value {
    let iso = |ms: i64| vouch_core::time::epoch_seconds_to_iso(ms / 1000);
    let req = json!({"approverSeed": v["parties"]["person"]["seed"], "params": {
        "approverDid": v["parties"]["person"]["did"], "actionId": action_id,
        "robotDid": robot, "decision": "approve",
        "validFrom": iso(now), "validUntil": iso(now + 300_000),
    }});
    let out = vouch_core::robotics_call::call("build_action_approval", &req.to_string(), &iso(now))
        .unwrap();
    serde_json::from_str(&out).unwrap()
}

#[test]
fn an_approval_after_its_wait_is_refused() {
    let v = vector();
    let robot = v["parties"]["robot"]["did"].as_str().unwrap();
    let person = v["parties"]["person"]["did"].as_str().unwrap();
    let person_key = {
        let raw = vouch_core::keys::did_key_to_ed25519(person).unwrap();
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(raw)
    };
    let now = now_ms();
    let args = json!({"force_n": 10});
    let request = rules_json(&json!({
        "fn": "approvalRequest",
        "robot": {"did": robot},
        "grant": v["grants"]["main"],
        "tool": "grip",
        "arguments": args,
        "callId": "call-1",
        "nowMs": now,
        "timeoutSeconds": 10,
    }))
    .unwrap();
    let action_id = request["actionId"].as_str().unwrap();
    let answer = approval_answer(&v, action_id, robot, now);
    let approval = |at: i64, expires: &Value| {
        rules_json(&json!({
            "fn": "approval",
            "robot": {"did": robot},
            "actionId": action_id,
            "tool": "grip",
            "callId": "call-1",
            "arguments": args,
            "answer": [answer],
            "used": false,
            "approvers": {person: person_key},
            "threshold": 1,
            "expires": expires,
            "nowMs": at,
        }))
    };
    let in_time = approval(now + 1_000, &request["expires"]).unwrap();
    assert_eq!(in_time["ok"], true, "{in_time}");
    let late = approval(now + 11_000, &request["expires"]).unwrap();
    assert_eq!(late["ok"], false);
    assert_eq!(late["decision"]["reasons"], json!(["no_approval"]));
    // With no end of the wait, the answer is not read at all.
    assert!(approval(now + 1_000, &Value::Null).is_err());
}

#[test]
fn a_trusted_key_may_be_a_jwk_given_as_text() {
    let v = vector();
    let operator = v["parties"]["operator"]["did"].as_str().unwrap();
    let as_text = json!({operator: operator_jwk(&v).to_string()});
    let s = started(&v, as_text.clone());
    let mut req = json!({
        "fn": "check",
        "robot": v["parties"]["robot"],
        "grant": v["grants"]["main"],
        "trust": as_text,
        "name": "move_arm",
        "tool": tool(&s, "move_arm"),
        "arguments": {"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2},
        "nowMs": now_ms(),
    });
    let ok = rules_json(&req).unwrap();
    assert_eq!(ok["ok"], true, "{ok}");
    req["trust"] = json!({operator: "{\"kty\": \"OKP\", \"crv\": \"Ed25519\"}"});
    assert!(rules_json(&req).is_err());
}

#[test]
fn the_declarations_are_the_ones_python_gives() {
    let v = vector();
    let s = started(&v, trust(&v));
    let want: Value = serde_json::from_str(DECLARATIONS).unwrap();
    assert_eq!(s["declarations"], want);
    // Required arguments keep the order the tool lists them in.
    let text = serde_json::to_string(&s["declarations"][0]["parameters"]["required"]).unwrap();
    assert_eq!(text, r#"["x","y","z","speed_mps"]"#);
}

#[test]
fn a_did_key_that_does_not_decode_is_a_bad_order() {
    let v = vector();
    let motor = |robot: &str| {
        rules_json(&json!({
            "fn": "motorCheck",
            "order": {"issuer": robot},
            "robot": robot,
            "trust": trust(&v),
            "point": [0.5, 0.5, 0.5],
            "nowMs": now_ms(),
        }))
        .unwrap()
    };
    assert_eq!(
        motor("did:key:znot-a-key")["reasons"],
        json!(["order_not_verified"])
    );
    assert_eq!(
        motor("did:web:robot.example")["reasons"],
        json!(["robot_key_needed"])
    );
}

/// A grant whose limits have shift windows, signed by the vector's operator.
fn shift_grant(v: &Value) -> Value {
    rules_json(&json!({
        "fn": "issueGrant",
        "operator": v["parties"]["operator"],
        "robot": v["parties"]["robot"]["did"],
        "tools": ["move_arm", "run_instruction"],
        "area": {"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]},
        "validSeconds": 600,
        "limits": {"maxSpeedMps": 0.5, "shiftWindows": [{"start": "00:00", "end": "23:59"}]},
        "nowMs": now_ms(),
    }))
    .unwrap()
}

#[test]
fn shift_windows_need_the_offset_from_utc() {
    let v = vector();
    let grant = shift_grant(&v);
    let s = started(&v, trust(&v));
    let mut req = json!({
        "fn": "check",
        "robot": v["parties"]["robot"],
        "grant": grant,
        "trust": trust(&v),
        "name": "move_arm",
        "tool": tool(&s, "move_arm"),
        "arguments": {"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2},
        "callId": "call-1",
        "nowMs": now_ms(),
        "nearHumans": false,
    });
    let err = rules_json(&req).unwrap_err().to_string();
    assert!(err.contains("give utcOffsetMinutes"), "{err}");
    req["utcOffsetMinutes"] = json!(330);
    assert!(rules_json(&req).is_ok());

    // The same for a motor command checked against a signed order.
    let run = tool(&s, "run_instruction");
    let order = rules_json(&json!({
        "fn": "check",
        "robot": v["parties"]["robot"],
        "grant": grant,
        "trust": trust(&v),
        "name": "run_instruction",
        "tool": run,
        "arguments": {"instruction": "stack the cups"},
        "callId": "call-2",
        "nowMs": now_ms(),
    }))
    .unwrap();
    assert_eq!(order["ok"], true, "{order}");
    let mut motor = json!({
        "fn": "motorCheck",
        "order": order["order"],
        "robot": v["parties"]["robot"]["did"],
        "trust": trust(&v),
        "point": [0.5, 0.5, 0.5],
        "speedMps": 0.1,
        "nearHumans": false,
        "nowMs": now_ms(),
    });
    let err = rules_json(&motor).unwrap_err().to_string();
    assert!(err.contains("give utcOffsetMinutes"), "{err}");
    motor["utcOffsetMinutes"] = json!(-300);
    assert!(rules_json(&motor).is_ok());
}

#[test]
fn the_wait_for_a_person_ends_while_the_signed_call_holds() {
    let v = vector();
    let person = &v["parties"]["person"]["did"];
    let start = |seconds: Value| {
        rules_json(&json!({
            "fn": "start",
            "robot": {"did": v["parties"]["robot"]["did"]},
            "grant": v["grants"]["main"],
            "trust": trust(&v),
            "tools": v["tools"],
            "where": true,
            "approve": true,
            "approvers": {person.as_str().unwrap(): operator_jwk(&v)},
            "approvalTimeoutSeconds": seconds,
        }))
    };
    assert!(start(json!(300.0)).is_ok());
    let err = start(json!(301.0)).unwrap_err().to_string();
    assert!(err.contains("at most 300 seconds"), "{err}");
    assert!(start(json!(0.0))
        .unwrap_err()
        .to_string()
        .contains("positive"));
    // A timeout given as null (what a number that is not finite turns into)
    // is refused, not read as the default.
    let err = start(Value::Null).unwrap_err().to_string();
    assert!(
        err.contains("approval_timeout_seconds must be a positive number of seconds"),
        "{err}"
    );
}
