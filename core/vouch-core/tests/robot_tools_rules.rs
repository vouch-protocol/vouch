//! The robot tools rules (vouch_core::robot_tools) on their own: a call
//! checked again must be the call that was signed, an approval that comes
//! after its wait is refused, a trusted key may be a JWK given as text, the
//! function declarations are the ones Python gives, a motor command for a
//! did:key robot whose DID does not decode is a bad order, limits with
//! shift windows need the local time's offset from UTC, a person's wait
//! ends while the robot's signed call still holds, and every grant and
//! approval needs its ML-DSA proof (a stop counts with its Ed25519 proof
//! alone).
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

/// A party's ML-DSA public key as a Multikey, from its base64 key.
fn mldsa_of(v: &Value, name: &str) -> Value {
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(v["parties"][name]["mldsaPublicKey"].as_str().unwrap())
        .unwrap();
    json!(vouch_core::multikey::encode_mldsa_public(&raw).unwrap())
}

/// A party's pin: both public keys, as a policy's trust.keys has it.
fn pin(v: &Value, name: &str) -> Value {
    let did = v["parties"][name]["did"].as_str().unwrap();
    let raw = vouch_core::keys::did_key_to_ed25519(did).unwrap();
    use base64::Engine as _;
    let ed25519 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    json!({"ed25519": ed25519, "mldsa": mldsa_of(v, name)})
}

fn trust(v: &Value) -> Value {
    json!({v["parties"]["operator"]["did"].as_str().unwrap(): {
        "ed25519": operator_jwk(v), "mldsa": mldsa_of(v, "operator"),
    }})
}

/// The robot as `start` takes it: its DID and its ML-DSA public key.
fn robot_public(v: &Value) -> Value {
    let r = &v["parties"]["robot"];
    json!({"did": r["did"], "mldsaPublicKey": r["mldsaPublicKey"]})
}

fn started(v: &Value, trust: Value) -> Value {
    let person = &v["parties"]["person"]["did"];
    rules_json(&json!({
        "fn": "start",
        "robot": robot_public(v),
        "grant": v["grants"]["main"],
        "trust": trust,
        "tools": v["tools"],
        "where": true,
        "approve": true,
        "approvers": {person.as_str().unwrap(): pin(v, "person")},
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
    let person = &v["parties"]["person"];
    let req = json!({"approverSeed": person["seed"], "params": {
        "approverDid": person["did"], "actionId": action_id,
        "robotDid": robot, "decision": "approve",
        "validFrom": iso(now), "validUntil": iso(now + 300_000),
        "mldsaSecretKey": person["mldsaSecretKey"], "mldsaPublicKey": person["mldsaPublicKey"],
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
    let person_key = pin(&v, "person");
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
    let approval_with = |at: i64, expires: &Value, answer: &Value, key: &Value, pq: bool| {
        rules_json(&json!({
            "fn": "approval",
            "robot": {"did": robot},
            "actionId": action_id,
            "tool": "grip",
            "callId": "call-1",
            "arguments": args,
            "answer": [answer],
            "used": false,
            "approvers": {person: key},
            "threshold": 1,
            "expires": expires,
            "nowMs": at,
            "postQuantum": pq,
        }))
    };
    let approval =
        |at: i64, expires: &Value| approval_with(at, expires, &answer, &person_key, true);
    let in_time = approval(now + 1_000, &request["expires"]).unwrap();
    assert_eq!(in_time["ok"], true, "{in_time}");
    let late = approval(now + 11_000, &request["expires"]).unwrap();
    assert_eq!(late["ok"], false);
    assert_eq!(late["decision"]["reasons"], json!(["no_approval"]));
    // With no end of the wait, the answer is not read at all.
    assert!(approval(now + 1_000, &Value::Null).is_err());

    // An answer with its Ed25519 proof alone is refused while the person's
    // pin names an ML-DSA key, even with the opt-out.
    let mut ed25519_only = answer.clone();
    ed25519_only["proof"] = answer["proof"][0].clone();
    let at = now + 1_000;
    let expires = &request["expires"];
    for pq in [true, false] {
        let no = approval_with(at, expires, &ed25519_only, &person_key, pq).unwrap();
        assert_eq!(
            no["decision"]["reasons"],
            json!(["approval_not_valid"]),
            "{no}"
        );
    }
    // A person pinned by the Ed25519 key alone: refused by default, and
    // taken only with the opt-out.
    let ed25519_key = person_key["ed25519"].clone();
    let no = approval_with(at, expires, &ed25519_only, &ed25519_key, true).unwrap();
    assert_eq!(no["ok"], false, "{no}");
    let ok = approval_with(at, expires, &ed25519_only, &ed25519_key, false).unwrap();
    assert_eq!(ok["ok"], true, "{ok}");
}

#[test]
fn a_trusted_key_may_be_a_jwk_given_as_text() {
    let v = vector();
    let operator = v["parties"]["operator"]["did"].as_str().unwrap();
    let mldsa = mldsa_of(&v, "operator");
    let as_text = json!({operator: {"ed25519": operator_jwk(&v).to_string(), "mldsa": mldsa}});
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
fn a_pin_names_its_ed25519_key_and_only_known_keys() {
    let v = vector();
    let operator = v["parties"]["operator"]["did"].as_str().unwrap();
    let mldsa = mldsa_of(&v, "operator");
    let jwk = operator_jwk(&v);
    for bad in [
        json!({"mldsa": mldsa}),
        json!({"ed25519": null, "mldsa": mldsa}),
        json!({"ed25519": jwk, "mldsa": mldsa, "slhdsa128": "u..."}),
        json!({"ed25519": jwk, "mldsa": "not a key"}),
        json!({"ed25519": jwk, "mldsa": operator_jwk(&v)}),
    ] {
        let err = rules_json(&json!({
            "fn": "start",
            "robot": robot_public(&v),
            "grant": v["grants"]["main"],
            "trust": {operator: bad},
            "tools": [v["tools"][0]],
        }))
        .unwrap_err()
        .to_string();
        assert!(err.contains("trust:"), "{err}");
    }
}

#[test]
fn a_robot_with_no_ml_dsa_key_is_refused_unless_it_opts_out() {
    let v = vector();
    let robot = &v["parties"]["robot"];
    let start = |robot: Value, pq: Option<bool>| {
        let mut req = json!({
            "fn": "start",
            "robot": robot,
            "grant": v["grants"]["main"],
            "trust": trust(&v),
            "tools": [v["tools"][0]],
        });
        if let Some(pq) = pq {
            req["postQuantum"] = json!(pq);
        }
        rules_json(&req)
    };
    let err = start(json!({"did": robot["did"]}), None)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("mldsaSecretKey and mldsaPublicKey, or postQuantum false"),
        "{err}"
    );
    let on = start(robot_public(&v), None).unwrap();
    assert_eq!(on["warning"], Value::Null);
    let off = start(json!({"did": robot["did"]}), Some(false)).unwrap();
    let words = off["warning"].as_str().unwrap();
    assert!(words.contains("postQuantum: false"), "{words}");
    assert!(start(robot_public(&v), Some(true)).is_ok());
    let err = rules_json(&json!({
        "fn": "start", "robot": robot_public(&v), "grant": v["grants"]["main"],
        "trust": trust(&v), "tools": [v["tools"][0]], "postQuantum": "no",
    }))
    .unwrap_err()
    .to_string();
    assert!(err.contains("postQuantum must be true or false"), "{err}");
}

/// A credential with its Ed25519 proof alone.
fn ed25519_only(credential: &Value) -> Value {
    let mut out = credential.clone();
    let proofs = credential["proof"].as_array().unwrap();
    assert_eq!(proofs.len(), 2, "{credential}");
    out["proof"] = proofs[0].clone();
    out
}

#[test]
fn a_grant_without_its_ml_dsa_proof_never_moves_the_robot() {
    let v = vector();
    let s = started(&v, trust(&v));
    let move_arm = tool(&s, "move_arm");
    let args = json!({"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2});
    let operator = v["parties"]["operator"]["did"].as_str().unwrap();
    let main = &v["grants"]["main"];
    let run = |grant: &Value, trust: Value, pq: bool| {
        rules_json(&json!({
            "fn": "check",
            "robot": v["parties"]["robot"],
            "grant": grant,
            "trust": trust,
            "name": "move_arm",
            "tool": move_arm,
            "arguments": args,
            "nowMs": now_ms(),
            "nearHumans": false,
            "postQuantum": pq,
        }))
        .unwrap()
    };
    assert_eq!(run(main, trust(&v), true)["ok"], true);
    let mut no_tool_mldsa = main.clone();
    no_tool_mldsa["toolGrant"] = ed25519_only(&main["toolGrant"]);
    let mut no_area_mldsa = main.clone();
    no_area_mldsa["areaGrant"] = ed25519_only(&main["areaGrant"]);
    let ed25519_trust = json!({operator: operator_jwk(&v)});
    for (grant, code) in [
        (&no_tool_mldsa, "grant_not_verified"),
        (&no_area_mldsa, "area_not_verified"),
    ] {
        // Pinned with its ML-DSA key: refused, with or without the opt-out.
        for pq in [true, false] {
            let no = run(grant, trust(&v), pq);
            assert_eq!(no["decision"]["reasons"], json!([code]), "{no}");
        }
        // Trusted by its Ed25519 key alone: refused by default.
        let no = run(grant, ed25519_trust.clone(), true);
        assert_eq!(no["ok"], false, "{no}");
    }
    // The opt-out takes an operator trusted by its Ed25519 key alone.
    let mut both_stripped = main.clone();
    both_stripped["toolGrant"] = ed25519_only(&main["toolGrant"]);
    both_stripped["areaGrant"] = ed25519_only(&main["areaGrant"]);
    let ok = run(&both_stripped, ed25519_trust, false);
    assert_eq!(ok["ok"], true, "{ok}");
}

#[test]
fn a_stop_counts_with_its_ed25519_proof_alone() {
    let v = vector();
    let s = started(&v, trust(&v));
    let stop = ed25519_only(&v["stops"]["forRobot"]);
    let answer = rules_json(&json!({
        "fn": "check",
        "robot": v["parties"]["robot"],
        "grant": v["grants"]["main"],
        "trust": trust(&v),
        "name": "move_arm",
        "tool": tool(&s, "move_arm"),
        "arguments": {"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2},
        "nowMs": now_ms(),
        "nearHumans": false,
        "stops": [stop],
        "stopAuthorities": trust(&v),
    }))
    .unwrap();
    assert_eq!(
        answer["decision"]["reasons"],
        json!(["stopped"]),
        "{answer}"
    );
}

/// `credential` with its Ed25519 proof alone, as a one-item proof list.
fn ed25519_list(credential: &Value) -> Value {
    let mut out = ed25519_only(credential);
    out["proof"] = json!([out["proof"].clone()]);
    out
}

#[test]
fn a_stop_counts_with_its_ed25519_proof_in_a_one_item_list() {
    let v = vector();
    let s = started(&v, trust(&v));
    let check = |stop: Value| {
        rules_json(&json!({
            "fn": "check",
            "robot": v["parties"]["robot"],
            "grant": v["grants"]["main"],
            "trust": trust(&v),
            "name": "move_arm",
            "tool": tool(&s, "move_arm"),
            "arguments": {"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2},
            "nowMs": now_ms(),
            "nearHumans": false,
            "stops": [stop],
            "stopAuthorities": trust(&v),
        }))
        .unwrap()
    };
    let stop = &v["stops"]["forRobot"];
    let answer = check(ed25519_list(stop));
    assert_eq!(
        answer["decision"]["reasons"],
        json!(["stopped"]),
        "{answer}"
    );
    // The one proof must still hold: a changed stop is not a stop.
    let mut changed = ed25519_list(stop);
    assert_eq!(changed["credentialSubject"]["reason"], "test");
    changed["credentialSubject"]["reason"] = json!("changed");
    let answer = check(changed);
    assert_eq!(answer["ok"], true, "{answer}");
    // A one-item list that holds only the ML-DSA proof is not a stop.
    let mut mldsa_alone = stop.clone();
    mldsa_alone["proof"] = json!([stop["proof"][1].clone()]);
    let answer = check(mldsa_alone);
    assert_eq!(answer["ok"], true, "{answer}");
}

#[test]
fn a_grant_with_its_ed25519_proof_in_a_one_item_list_is_refused() {
    let v = vector();
    let s = started(&v, trust(&v));
    let operator = v["parties"]["operator"]["did"].as_str().unwrap();
    let main = &v["grants"]["main"];
    let run = |grant: &Value| {
        rules_json(&json!({
            "fn": "check",
            "robot": v["parties"]["robot"],
            "grant": grant,
            "trust": {operator: operator_jwk(&v)},
            "name": "move_arm",
            "tool": tool(&s, "move_arm"),
            "arguments": {"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2},
            "nowMs": now_ms(),
            "nearHumans": false,
            "postQuantum": false,
        }))
        .unwrap()
    };
    // The single-object form passes under the opt-out with an Ed25519 pin.
    let mut alone = main.clone();
    alone["toolGrant"] = ed25519_only(&main["toolGrant"]);
    alone["areaGrant"] = ed25519_only(&main["areaGrant"]);
    assert_eq!(run(&alone)["ok"], true);
    // The same proofs as one-item lists move nothing.
    let mut listed = alone.clone();
    listed["toolGrant"] = ed25519_list(&main["toolGrant"]);
    let no = run(&listed);
    assert_eq!(
        no["decision"]["reasons"],
        json!(["grant_not_verified"]),
        "{no}"
    );
    let mut listed = alone.clone();
    listed["areaGrant"] = ed25519_list(&main["areaGrant"]);
    let no = run(&listed);
    assert_eq!(
        no["decision"]["reasons"],
        json!(["area_not_verified"]),
        "{no}"
    );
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
        "robotKey": pin(&v, "robot"),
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
            "robot": robot_public(&v),
            "grant": v["grants"]["main"],
            "trust": trust(&v),
            "tools": v["tools"],
            "where": true,
            "approve": true,
            "approvers": {person.as_str().unwrap(): pin(&v, "person")},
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
