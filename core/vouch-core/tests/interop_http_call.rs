//! The shared vectors in `test-vectors/http-call`, played through the Rust
//! SDK's `HttpGuard`.
#![cfg(feature = "sdk")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::data_integrity::{sign, BuildProofOptions};
use vouch_core::sdk::{
    AgentIdentity, Guard, GuardOptions, HttpCall, HttpGuard, HttpRoute, PeerCertificate, Policy,
    SignOptions, SpiffeBindings,
};

fn text<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name].as_str().unwrap_or_default()
}

fn der(pems: &Value) -> Vec<Vec<u8>> {
    pems.as_array()
        .unwrap()
        .iter()
        .map(|pem| {
            let body: String = pem
                .as_str()
                .unwrap()
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect();
            STANDARD.decode(body).unwrap()
        })
        .collect()
}

/// Both public keys of `agent`, as a policy's `trust.keys` pins them.
fn pins(agent: &AgentIdentity) -> Value {
    let ml = agent.mldsa_public_key().unwrap();
    json!({agent.did(): {
        "ed25519": vouch_core::multikey::encode_ed25519_public(&agent.public_key()).unwrap(),
        "mldsa": vouch_core::multikey::encode_mldsa_public(&ml).unwrap(),
    }})
}

/// The options of a guard that checks the caller's workload: the agent binds
/// itself to `peer.spiffeId`, and the guard reads certificates with
/// `peer.bundles`.
fn workload_options(agent: &AgentIdentity, peer: &Value) -> GuardOptions {
    let did = agent.did().to_string();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let at = vouch_core::time::epoch_seconds_to_iso;
    let binding = sign(
        &json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
            "type": ["VerifiableCredential", "VouchSpiffeBinding"],
            "id": "urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42",
            "issuer": did,
            "validFrom": at(now - 60),
            "validUntil": at(now + 3600),
            "credentialSubject": {"id": did, "spiffeId": peer["spiffeId"], "trustDomain": "example.org"},
        }),
        &agent.seed().unwrap(),
        &BuildProofOptions::new(
            format!("{did}#{}", did.trim_start_matches("did:key:")),
            at(now),
        ),
    )
    .unwrap();
    let pems: Vec<(String, String)> = peer["bundles"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(domain, pems)| {
            let text: String = pems
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            (domain.clone(), text)
        })
        .collect();
    let bundles: Vec<(&str, &str)> = pems.iter().map(|(d, p)| (d.as_str(), p.as_str())).collect();
    GuardOptions::new()
        .spiffe(SpiffeBindings::new(vec![binding]))
        .peer_certificate(PeerCertificate::new(&bundles).unwrap())
}

#[test]
fn http_call_vectors() {
    let mut workload_cases = 0;
    let vector: Value =
        serde_json::from_str(include_str!("../../../test-vectors/http-call/vector.json")).unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let name = text(case, "name");
        let agent = AgentIdentity::create().unwrap();
        let allow: Vec<Value> = case["allow"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| serde_json::json!({"action": "*", "resource": r}))
            .collect();
        // A case with a client certificate binds the agent to its workload.
        // The Rust SDK signs that binding with the Ed25519 proof alone, so
        // there the agent signs with Ed25519 alone and the guard opts out of
        // post-quantum, as in sdk_peer.rs. Every other case pins both keys
        // and carries both proofs.
        let workload = !case["peer"].is_null();
        let mut policy = serde_json::json!({
            "version": 1,
            "target": vector["target"],
            "trust": {"issuers": [agent.did()]},
            "rules": [{"did": agent.did(), "allow": allow}],
            "checks": {"revocation": false},
            "credential": {"maxBytes": vector["maxBytes"]},
        });
        if workload {
            policy["credential"]["requirePostQuantum"] = json!(false);
        } else {
            policy["trust"]["keys"] = pins(&agent);
        }
        let policy = Policy::from_json(&policy.to_string()).unwrap();
        let gate = if !workload {
            Guard::new(policy).unwrap()
        } else {
            Guard::with_options(policy, workload_options(&agent, &vector["peer"])).unwrap()
        };
        let chain = (!case["peer"]["chain"].is_null()).then(|| der(&case["peer"]["chain"]));
        let credential = agent
            .sign_with(
                text(&vector, "action"),
                text(&vector, "target"),
                text(case, "sign"),
                SignOptions {
                    post_quantum: !workload,
                    amount: case["amount"].as_f64(),
                    ..Default::default()
                },
            )
            .unwrap();
        let request = &case["request"];
        let mut headers: Vec<(String, String)> = request["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| (h[0].as_str().unwrap().into(), h[1].as_str().unwrap().into()))
            .collect();
        let copies = match text(case, "credential") {
            "header" => 1,
            "twice" => 2,
            _ => 0,
        };
        for _ in 0..copies {
            headers.push(("Vouch-Credential".into(), credential.clone()));
        }
        if text(case, "credential") == "long" {
            let long = "x".repeat(vector["maxBytes"].as_u64().unwrap() as usize + 1);
            headers.push(("Vouch-Credential".into(), long));
        }
        let body = text(request, "body").replace("@credential@", &credential);
        let fails = request["bodyFails"].as_bool().unwrap_or(false);
        let call = HttpCall {
            method: text(request, "method"),
            scheme: text(request, "scheme"),
            target: text(request, "target"),
            route_path: request["routePath"].as_str(),
            headers,
            server: Some((
                text(&request["server"], "host"),
                request["server"]["port"].as_u64().unwrap() as u16,
            )),
            body: (!fails).then_some(body.as_bytes()),
            peer_certificate: chain.as_deref(),
        };
        let mut route = HttpRoute::new(text(&vector, "action"));
        if let Some(template) = case["route"]["resource"].as_str() {
            route = route.resource(template).unwrap();
        }
        route.bind_body = case["route"]["bindBody"].as_bool().unwrap();
        route.params = case["route"]["params"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().into()))
            .collect();
        route.amount = case["route"]["amount"].as_str();
        route.body_has_no_amount = case["route"]["bodyHasNoAmount"].as_bool().unwrap_or(false);
        route.body_credential = case["route"]["bodyCredential"].as_bool().unwrap_or(false);
        workload_cases += usize::from(workload);
        let http = HttpGuard::new(&gate);
        for _ in 1..case["sent"].as_u64().unwrap_or(1) {
            assert!(
                http.check(&call, &route).allowed(),
                "{name}: the first time"
            );
        }
        let got = http.check(&call, &route);
        let want = &case["expect"];
        assert_eq!(
            got.allowed(),
            want["allowed"].as_bool().unwrap(),
            "{name}: {got:?}"
        );
        if got.allowed() {
            assert_eq!(json!(got.looked_in_body), want["lookedInBody"], "{name}");
        }
        if !got.allowed() && want["reason"].is_string() {
            assert_eq!(
                got.decision.reason.as_deref(),
                want["reason"].as_str(),
                "{name}"
            );
            assert_eq!(
                got.decision.detail.as_deref(),
                want["detail"].as_str(),
                "{name}"
            );
            assert_eq!(
                u64::from(got.status),
                want["status"].as_u64().unwrap(),
                "{name}"
            );
        }
    }
    assert!(workload_cases >= 6, "the cases with a client certificate");
}

#[test]
fn a_route_takes_a_resource_that_can_work() {
    let vector: Value =
        serde_json::from_str(include_str!("../../../test-vectors/http-call/vector.json")).unwrap();
    for case in vector["templates"].as_array().unwrap() {
        let made = HttpRoute::new("call").resource(text(case, "resource"));
        assert_eq!(made.is_ok(), case["works"].as_bool().unwrap(), "{case}");
    }
}

#[test]
fn a_body_the_guard_was_not_given_is_refused() {
    let agent = AgentIdentity::create().unwrap();
    let policy = json!({
        "version": 1,
        "target": "api",
        "trust": {"issuers": [agent.did()], "keys": pins(&agent)},
        "rules": [{"did": agent.did(), "allow": [{"action": "*", "resource": "**"}]}],
        "checks": {"revocation": false},
    });
    let gate = Guard::new(Policy::from_json(&policy.to_string()).unwrap()).unwrap();
    for method in ["GET", "POST"] {
        let call = HttpCall {
            method,
            scheme: "https",
            target: "/items",
            route_path: None,
            headers: vec![("Host".into(), "api.example".into())],
            server: None,
            body: None,
            peer_certificate: None,
        };
        let got = HttpGuard::new(&gate).check(&call, &HttpRoute::new("call"));
        assert!(!got.allowed(), "{method}");
        assert_eq!(
            got.decision.detail.as_deref(),
            Some("the request's body did not reach the guard"),
            "{method}"
        );
    }
}
