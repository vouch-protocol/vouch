//! The media, transport and tool vectors (mt-vec1, mt-vec2), and the Rust
//! SDK's functions for them.

#![cfg(feature = "sdk")]

mod common;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};

use vouch_core::sdk::media::*;
use vouch_core::sdk::tools::*;
use vouch_core::sdk::transport::*;
use vouch_core::sdk::{AgentIdentity, BoxError, OneSignature};
use vouch_core::{media_rules, tool_rules, transport_rules};

const VECTORS: [&str; 2] = [
    include_str!("../../../test-vectors/media/mt-vec1.json"),
    include_str!("../../../test-vectors/transport/mt-vec2.json"),
];

/// The sound the vectors name by its number of samples.
fn test_sound(samples: u64) -> Vec<u8> {
    (0..samples)
        .flat_map(|i| (((i * 7919) % 20001) as i16 - 10000).to_le_bytes())
        .collect()
}

#[test]
fn every_vector_answers_as_the_reference_did() {
    let mut count = 0;
    for vector in VECTORS {
        let vector: Value = serde_json::from_str(vector).unwrap();
        for case in vector["cases"].as_array().unwrap() {
            // The vectors hold records with one signature.
            let request = &common::ed25519_only(&case["request"]);
            let answer = match case["rules"].as_str().unwrap() {
                "media" => media_rules::rules_json(request).map(|a| (a, None)),
                "transport" => transport_rules::rules_json(request).map(|a| (a, None)),
                "tool" => tool_rules::rules_json(request).map(|a| (a, None)),
                _ => {
                    let data = match case["dataB64"].as_str() {
                        Some(text) => STANDARD.decode(text).unwrap(),
                        None => test_sound(case["sound"].as_u64().unwrap()),
                    };
                    media_rules::bytes_json(request, &data)
                }
            };
            let name = case["name"].as_str().unwrap();
            if case["error"] == true {
                assert!(answer.is_err(), "{name}");
            } else {
                let (mut answer, out) = answer.unwrap_or_else(|e| panic!("{name}: {e}"));
                // The answer names who was checked on one signature. The
                // vectors are older than that member.
                answer.as_object_mut().unwrap().remove("oneSignature");
                assert_eq!(answer, case["expect"], "{name}");
                if case["markFound"] == true {
                    let marked = out.unwrap();
                    let ask = json!({"sampleRate": request["sampleRate"]});
                    let found = detect_watermark(&marked, ask).unwrap();
                    assert_eq!(found["payloadHash"], answer["payloadHash"], "{name}");
                    // The very same samples on every platform.
                    let (digest, _) =
                        media_rules::bytes_json(&json!({"fn": "fileDigest"}), &marked).unwrap();
                    assert_eq!(digest["digest"], case["markedDigest"], "{name}");
                }
            }
            count += 1;
        }
    }
    assert_eq!(count, 100);
}

#[test]
fn a_record_is_signed_and_checked_and_tamper_or_another_key_is_refused() {
    let agent = AgentIdentity::create().unwrap();
    let other = AgentIdentity::create().unwrap();
    let members = json!({"displayName": "Ana"});
    let signed = sign_image_native_with(b"picture", &agent, members.clone()).unwrap();
    let record = signed["record"].as_str().unwrap();
    let check = |data: &[u8], record: &str, mut members: Value| {
        members["mldsaPublicKey"] = json!(agent.public_key_mldsa_multikey());
        verify_image_native(data, record, members, &MediaHost::default()).unwrap()
    };
    assert_eq!(check(b"picture", record, json!({}))["valid"], true);
    assert_eq!(check(b"picture!", record, json!({}))["valid"], false);
    let pinned = json!({"publicKey": other.did()});
    assert_eq!(check(b"picture", record, pinned)["valid"], false);
    let renamed = record.replace("Ana", "Eve");
    assert_eq!(check(b"picture", &renamed, json!({}))["valid"], false);
    assert_eq!(check(b"picture", "{}", json!({}))["valid"], false);
    // One key's name with another's ML-DSA key, no key, and one signature.
    let host = MediaHost::default();
    let ask = |record: &str, members: Value| {
        verify_image_native(b"picture", record, members, &host).unwrap()
    };
    let wrong = json!({"mldsaPublicKey": other.public_key_mldsa_multikey()});
    assert_eq!(ask(record, wrong)["valid"], false);
    assert_eq!(ask(record, json!({}))["reason"], "mldsa_key_missing");
    let once = sign_image_native_with(b"picture", &OneSignature(&agent), members).unwrap();
    let once = once["record"].as_str().unwrap();
    assert_eq!(ask(once, json!({}))["reason"], "post_quantum_required");
    assert_eq!(
        ask(once, json!({"requirePostQuantum": false}))["valid"],
        true
    );
    let named = json!({"did": other.did(), "displayName": "Ana"});
    assert!(sign_image_native_with(b"picture", &agent, named).is_err());
    // A bare seed says nothing of the second key.
    let members = json!({"did": agent.did(), "displayName": "Ana"});
    assert!(sign_image_native(b"picture", &agent.seed().unwrap(), members).is_err());

    let wrong = json!({"did": other.did(), "displayName": "Ana", "postQuantum": false});
    assert!(sign_image_native(b"picture", &agent.seed().unwrap(), wrong).is_err());
    assert!(sign_image_native(b"picture", &agent.seed().unwrap(), json!("no")).is_err());
}

#[test]
fn an_altered_envelope_is_never_routed() {
    let built = build_envelope(json!({
        "from": "did:web:a.example", "to": "did:web:b.example",
        "payload": r#"{"issuer":"did:web:a.example"}"#,
    }))
    .unwrap();
    let wire = built["wire"].as_str().unwrap();
    assert_eq!(open_envelope(wire).unwrap()["sealed"], true);
    let altered = wire.replace("did:web:a.example\"}", "did:web:evil.example\"}");
    assert!(open_envelope(&altered).unwrap_err().altered);

    struct Fixed(&'static str, Option<&'static str>);
    impl Transport for Fixed {
        fn name(&self) -> &str {
            self.0
        }
        fn can_route(&self, _: &str) -> bool {
            true
        }
        fn resolve(&self, _: &str) -> Result<Option<String>, BoxError> {
            Ok(self.1.map(str::to_string))
        }
        fn send(&self, _: &str, to: &str) -> Result<Value, BoxError> {
            match to {
                "down" => Err(TransportError::Unavailable("it is down".into()).into()),
                _ => Ok(json!({})),
            }
        }
    }
    let manager = TransportManager::new(vec![
        Box::new(Fixed("udna", None)),
        Box::new(Fixed("relay", Some("down"))),
        Box::new(Fixed("http", Some("https://b.example/inbox"))),
    ])
    .unwrap();
    let delivered = manager.dispatch(wire).unwrap();
    assert_eq!(delivered.transport, "http");
    assert_eq!(delivered.attempts, ["udna", "relay", "http"]);
    assert!(matches!(
        manager.dispatch(&altered),
        Err(TransportError::PayloadIntegrity(_))
    ));
    let down = TransportManager::new(vec![Box::new(Fixed("relay", Some("down")))]).unwrap();
    let why = down.dispatch(wire).unwrap_err().to_string();
    assert_eq!(
        why,
        "no transport could deliver to did:web:b.example (tried: relay): it is down"
    );
    assert!(TransportManager::new(Vec::new()).is_err());
}

#[test]
fn a_route_and_a_tool_are_signed_checked_and_refused_under_another_key() {
    let agent = AgentIdentity::create().unwrap();
    let seed = STANDARD.encode(agent.seed().unwrap());
    let built = build_route_record(json!({
        "seedB64": seed, "did": agent.did(), "endpoint": "https://a.example/inbox",
    }))
    .unwrap();
    let record = built["record"].as_str().unwrap();
    assert_eq!(
        verify_route_record(json!({"record": record})).unwrap()["valid"],
        true
    );
    let moved = record.replace("a.example", "evil.example");
    assert_eq!(
        verify_route_record(json!({"record": moved})).unwrap()["valid"],
        false
    );
    let replay = accept_route_record(json!({
        "record": record, "did": agent.did(), "highestSeq": built["seq"].as_u64().unwrap() + 1,
    }))
    .unwrap();
    assert!(replay["refused"].is_string());

    let tool = json!({"name": "read", "description": "Reads."}).to_string();
    let signed = sign_tool(json!({"seedB64": seed, "did": agent.did(), "tool": tool,
                                "postQuantum": false}))
    .unwrap();
    let signed = signed["tool"].as_str().unwrap();
    let publishers = json!({agent.did(): agent.did()});
    let ask = |tool: &str| {
        check_tool(json!({"tool": tool, "publishers": publishers,
                                                 "requirePostQuantum": false}))
        .unwrap()
    };
    assert_eq!(ask(signed)["allowed"], true);
    assert_eq!(ask(&signed.replace("Reads.", "Sends."))["allowed"], false);
    assert_eq!(ask(&tool)["allowed"], false);
    assert!(scan_text("nothing").unwrap()["findings"]
        .as_array()
        .unwrap()
        .is_empty());
}

#[test]
fn the_helpers_answer() {
    let did = AgentIdentity::create().unwrap().did().to_string();
    let address = udna_address(&did, None).unwrap();
    assert_eq!(parse_udna_address(&address).unwrap()["did"], did.as_str());
    assert!(!route_fingerprint(&did).unwrap().is_empty());
    assert!(inbox_url(&did).unwrap()["inbox"].is_null());
    let sound = test_sound(220_500);
    let ask = json!({"sampleRate": 44100, "did": did});
    let (_, marked) = embed_watermark(&sound, ask).unwrap();
    let found = detect_watermark(&marked, json!({"sampleRate": 44100})).unwrap();
    assert_eq!(found["valid"], true);
}
