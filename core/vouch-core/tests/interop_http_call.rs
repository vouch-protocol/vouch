//! The shared vectors in `test-vectors/http-call`, played through the Rust
//! SDK's `HttpGuard`.
#![cfg(feature = "sdk")]

use serde_json::Value;
use vouch_core::sdk::{AgentIdentity, Guard, HttpCall, HttpGuard, HttpRoute, Policy};

fn text<'a>(v: &'a Value, name: &str) -> &'a str {
    v[name].as_str().unwrap_or_default()
}

#[test]
fn http_call_vectors() {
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
        let policy = serde_json::json!({
            "version": 1,
            "target": vector["target"],
            "trust": {"issuers": [agent.did()]},
            "rules": [{"did": agent.did(), "allow": allow}],
            "checks": {"revocation": false},
            "credential": {"maxBytes": vector["maxBytes"]},
        });
        let gate = Guard::new(Policy::from_json(&policy.to_string()).unwrap()).unwrap();
        let credential = agent
            .sign(
                text(&vector, "action"),
                text(&vector, "target"),
                text(case, "sign"),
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
        let body = text(request, "body");
        let call = HttpCall {
            method: text(request, "method"),
            scheme: text(request, "scheme"),
            target: text(request, "target"),
            route_path: None,
            headers,
            server: Some((
                text(&request["server"], "host"),
                request["server"]["port"].as_u64().unwrap() as u16,
            )),
            body: Some(body.as_bytes()),
        };
        let mut route = HttpRoute::new(text(&vector, "action"));
        route.resource = case["route"]["resource"].as_str();
        route.bind_body = case["route"]["bindBody"].as_bool().unwrap();
        route.params = case["route"]["params"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().into()))
            .collect();
        let got = HttpGuard::new(&gate).check(&call, &route);
        let want = &case["expect"];
        assert_eq!(
            got.allowed(),
            want["allowed"].as_bool().unwrap(),
            "{name}: {got:?}"
        );
        if !got.allowed() {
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
}
