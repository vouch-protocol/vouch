//! Calling guarded tools, signing function calls, the safe fetch and the
//! sidecar client of the Rust SDK.
#![cfg(feature = "sdk")]

use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use serde_json::{json, Value};

use vouch_core::identity::rules_json;
use vouch_core::sdk::calls::{
    sign_tools, CallError, McpSession, SignToolsOptions, Tool, ToolRequest,
};
use vouch_core::sdk::fetch::{safe_fetch_did_document, safe_fetch_json, Network};
use vouch_core::sdk::sidecar::{SidecarClient, SidecarSignOptions};
use vouch_core::sdk::{AgentIdentity, CallOptions};

fn vector(name: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/{name}/vector.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

struct Pages {
    pages: Value,
    sent: Vec<ToolRequest>,
}

fn session<'a>(state: &'a RefCell<Pages>, answer: impl Fn(usize) -> String + 'a) -> McpSession<'a> {
    McpSession::new(
        move |cursor| {
            let state = state.borrow();
            let at: usize = cursor.map_or(0, |c| c.parse().unwrap());
            let mut tools = Vec::new();
            for one in state.pages[at].as_array().unwrap() {
                match one.get("manyTools").and_then(Value::as_u64) {
                    Some(many) => tools.extend((0..many).map(|i| {
                        json!({"name": format!("t{i}"), "inputSchema": {"type": "object"},
                               "_meta": {"com.vouch-protocol/intent": {"arguments": "all"}}})
                    })),
                    None => tools.push(one.clone()),
                }
            }
            let mut page = json!({ "tools": tools });
            if at + 1 < state.pages.as_array().unwrap().len() {
                page["nextCursor"] = json!((at + 1).to_string());
            }
            Ok(page.to_string())
        },
        move |request| {
            state.borrow_mut().sent.push(request);
            Ok(answer(state.borrow().sent.len()))
        },
    )
}

/// The same calls sent as Python, with the same intent, and nothing sent where
/// Python sends nothing. A grant in the file was made at the file's own time,
/// so those cases are checked only where Python refuses.
#[test]
fn call_matches_the_shared_vectors() {
    let vector = vector("mcp-call");
    let seed = base64::engine::general_purpose::STANDARD
        .decode(vector["agentSeed"].as_str().unwrap())
        .unwrap();
    let agent = AgentIdentity::load(vector["agent"].as_str().unwrap(), &seed).unwrap();
    let mut ran = 0;
    for case in vector["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let state = RefCell::new(Pages {
            pages: Value::Null,
            sent: Vec::new(),
        });
        let mut connection = session(&state, |_| "{}".into());
        for call in case["calls"].as_array().unwrap() {
            state.borrow_mut().pages = call["pages"].clone();
            let expect = &call["expect"];
            let refused = !expect["refusal"].is_null() || !expect["mistake"].is_null();
            let Some(tool) = call["tool"].as_str() else {
                continue;
            };
            let parent = Some(&call["parentCredential"]).filter(|v| !v.is_null());
            if !call["argumentsText"].is_null() || (parent.is_some() && !refused) {
                continue;
            }
            let arguments = match &call["arguments"] {
                Value::Null => "{}".to_string(),
                given => given.to_string(),
            };
            let parent = parent.map(Value::to_string);
            // The vector's agent holds an Ed25519 key alone.
            let options = CallOptions {
                target: call["target"].as_str(),
                parent_credential: parent.as_deref(),
                post_quantum: false,
                ..Default::default()
            };
            if options.target == Some("") {
                continue;
            }
            let before = state.borrow().sent.len();
            ran += 1;
            let made = agent.call_with(&mut connection, tool, &arguments, &options);
            if refused {
                assert!(made.is_err(), "{name}: sent, and Python refuses");
                assert_eq!(before, state.borrow().sent.len(), "{name}");
                continue;
            }
            made.unwrap_or_else(|e| panic!("{name}: {e}"));
            let state = state.borrow();
            let last = state.sent.last().unwrap();
            let meta: Value = serde_json::from_str(&last.meta).unwrap();
            let intent = &meta["com.vouch-protocol/credential"]["credentialSubject"]["intent"];
            for (key, want) in expect["sign"].as_object().unwrap() {
                if key != "validSeconds" {
                    assert_eq!(&intent[key], want, "{name}: {key}");
                }
            }
            if let Some(wanted) = expect.get("arguments") {
                let sent: Value = serde_json::from_str(&last.arguments).unwrap();
                assert_eq!(&sent, wanted, "{name}");
            }
        }
    }
    assert!(ran > 100, "only {ran} calls ran");
}

#[test]
fn call_signs_each_round_and_stops_outside_the_grant() {
    let boss = AgentIdentity::create().unwrap();
    let agent = AgentIdentity::create().unwrap();
    let grant = boss
        .delegate(agent.did(), "read", "crm", "customers")
        .unwrap();
    let state = RefCell::new(Pages {
        pages: json!([[{"name": "read",
            "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}},
            "_meta": {"com.vouch-protocol/intent": {"resource": "customers/{id}"}}}]]),
        sent: Vec::new(),
    });
    let mut connection = session(&state, |n| {
        if n < 3 {
            format!(
                r#"{{"resultType":"input_required","inputRequests":{{"q":{{}}}},"requestState":"s{n}"}}"#
            )
        } else {
            "{}".into()
        }
    })
    .answer_input(|_| Ok(r#"{"q":{}}"#.into()));
    let under = CallOptions {
        parent_credential: Some(&grant),
        ..Default::default()
    };
    agent
        .call_with(&mut connection, "read", r#"{"id":"7"}"#, &under)
        .unwrap();
    {
        let sent = &state.borrow().sent;
        assert_eq!(sent.len(), 3);
        assert_ne!(sent[0].meta, sent[1].meta);
        assert_eq!(sent[2].request_state.as_deref(), Some("s2"));
    }
    state.borrow_mut().sent.clear();
    for bad in [
        r#"{"id":"../7"}"#,
        "[1]",
        r#"{"id":"1","id":"2"}"#,
        "nonsense",
    ] {
        let made = agent.call_with(&mut connection, "read", bad, &under);
        assert!(matches!(made, Err(CallError::NotSent(_))), "{bad}");
    }
    assert!(state.borrow().sent.is_empty());

    let mut asking = session(&state, |_| {
        r#"{"resultType":"input_required","requestState":"s"}"#.into()
    })
    .answer_input(|_| Ok("{}".into()));
    let crm = CallOptions {
        target: Some("crm"),
        ..Default::default()
    };
    assert!(agent
        .call_with(&mut asking, "read", r#"{"id":"7"}"#, &crm)
        .is_err());
    assert_eq!(state.borrow().sent.len(), 2);
}

#[test]
fn sign_tools_runs_only_what_is_signed() {
    let agent = AgentIdentity::create().unwrap();
    let ran = RefCell::new(Vec::new());
    let keep = |credential: &str| ran.borrow_mut().push(credential.to_string());
    let pay: Tool = Box::new(|args, _| Ok(args["invoice"].clone()));
    let tools = sign_tools(
        &agent,
        vec![("pay", pay)],
        SignToolsOptions {
            target: Some("billing"),
            resource: Some("invoices/{invoice}"),
            amount: Some("cost"),
            on_signed: Some(&keep),
            ..Default::default()
        },
    );
    let out = tools["pay"].run(&json!({"invoice": "42", "cost": 10}));
    assert_eq!(out.unwrap(), json!("42"));
    let signed: Value = serde_json::from_str(&ran.borrow()[0]).unwrap();
    let intent = &signed["credentialSubject"]["intent"];
    assert_eq!(intent["resource"], "invoices/42");
    assert_eq!(intent["amount"], 10);
    for bad in [
        json!({"invoice": "42"}),
        json!({"invoice": "42", "cost": -1}),
        json!({"cost": 1}),
        json!({"invoice": "*", "cost": 1}),
        json!([1]),
    ] {
        assert!(tools["pay"].run(&bad).is_err(), "{bad}");
    }
    assert_eq!(ran.borrow().len(), 1);
}

/// A server on this machine that keeps each request and answers with what it
/// is told.
fn serve(answer: impl Fn(&str) -> String + Send + 'static) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let kept = requests.clone();
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let mut client: TcpStream = client.unwrap();
            let mut got = Vec::new();
            let mut buffer = [0u8; 65536];
            while let Ok(read) = client.read(&mut buffer) {
                if read == 0 {
                    break;
                }
                got.extend_from_slice(&buffer[..read]);
                let text = String::from_utf8_lossy(&got);
                let Some(head) = text.find("\r\n\r\n") else {
                    continue;
                };
                let length = text
                    .to_lowercase()
                    .split("content-length: ")
                    .nth(1)
                    .and_then(|rest| rest.split("\r\n").next()?.parse::<usize>().ok());
                if length.is_none_or(|length| text.len() - head - 4 >= length) {
                    break;
                }
            }
            let request = String::from_utf8_lossy(&got).into_owned();
            kept.lock().unwrap().push(request.clone());
            let _ = client.write_all(answer(&request).as_bytes());
        }
    });
    (port, requests)
}

fn http(status: &str, body: &str, more: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{more}Connection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Every name stands for `found`, every connection goes to the local server,
/// and "TLS" is the connection as it is.
fn at(port: u16, dialed: &Arc<Mutex<Vec<String>>>, found: &[&str]) -> Network {
    let found: Vec<IpAddr> = found.iter().map(|ip| ip.parse().unwrap()).collect();
    let dialed = dialed.clone();
    Network::new()
        .resolve(move |_, _| Ok(found.clone()))
        .connect(move |ip, _, _| {
            dialed.lock().unwrap().push(ip.to_string());
            TcpStream::connect(("127.0.0.1", port))
        })
        .tls(|tcp, _| Ok(Box::new(tcp)))
}

#[test]
fn sidecar_client_keeps_the_token_nearby() {
    let (port, requests) = serve(|request| {
        if request.starts_with("GET /did") {
            http("403 Forbidden", "no grant", "")
        } else if request.starts_with("GET /pubkey") {
            http("302 Found", "", "Location: /health\r\n")
        } else if request.starts_with("POST /sign/content") {
            http("200 OK", "not json", "")
        } else {
            http("200 OK", r#"{"ok":true}"#, "")
        }
    });
    let local = format!("http://127.0.0.1:{port}");
    let client = SidecarClient::new().url(&local).token("t0k3n");
    client
        .sign_with(
            r#"{"action":"a"}"#,
            &SidecarSignOptions {
                valid_seconds: Some(5),
                post_quantum: true,
                ..Default::default()
            },
        )
        .unwrap();
    let last = requests.lock().unwrap().last().unwrap().clone();
    assert!(last.starts_with("POST /sign/hybrid"), "{last}");
    assert!(last.contains("Authorization: Bearer t0k3n"));
    assert_eq!(client.did().unwrap_err().status, 403);
    assert_eq!(client.public_keys().unwrap_err().status, 0);
    assert_eq!(client.sign_content("x").unwrap_err().status, 0);
    assert!(client.sign("nonsense").is_err());
    for url in [
        "http://sidecar.example:8877",
        "http://8.8.8.8",
        "http://user:pw@127.0.0.1:1",
        "http://127.1:8877",
    ] {
        let other = SidecarClient::new().url(url).token("t0k3n");
        assert!(other.health().is_err(), "{url}");
    }

    // A one-word name gets the token only at its private addresses.
    let dialed = Arc::new(Mutex::new(Vec::new()));
    let count = requests.lock().unwrap().len();
    let word = SidecarClient::new()
        .url("http://vouch-sidecar")
        .token("t0k3n");
    let public_only = word.network(at(port, &dialed, &["8.8.8.8", "::ffff:8.8.8.8"]));
    let refused = public_only.health().unwrap_err();
    assert!(refused.reason.contains("private network"), "{refused}");
    assert!(dialed.lock().unwrap().is_empty());
    assert_eq!(requests.lock().unwrap().len(), count);
    SidecarClient::new()
        .url("http://vouch-sidecar")
        .token("t0k3n")
        .network(at(port, &dialed, &["8.8.8.8", "10.0.0.5"]))
        .health()
        .unwrap();
    assert_eq!(*dialed.lock().unwrap(), ["10.0.0.5"]);
}

#[test]
fn safe_fetch_refuses_what_it_should() {
    let (port, _) = serve(|request| {
        if request.starts_with("GET /moved") {
            http("302 Found", "", "Location: https://status.example/list\r\n")
        } else if request.starts_with("GET /big") {
            http(
                "200 OK",
                &format!(r#"{{"a":"{}"}}"#, "x".repeat(6 << 20)),
                "",
            )
        } else if request.starts_with("GET /twice") {
            http("200 OK", "[1]", "")
        } else {
            http("200 OK", r#"{"id":"list"}"#, "")
        }
    });
    let dialed = Arc::new(Mutex::new(Vec::new()));
    let good = at(port, &dialed, &["93.184.216.34"]);
    assert!(safe_fetch_json("https://status.example/list", &good)
        .unwrap()
        .contains("list"));
    for path in ["/moved", "/big", "/twice"] {
        let url = format!("https://status.example{path}");
        assert!(safe_fetch_json(&url, &good).is_err(), "{path}");
    }
    dialed.lock().unwrap().clear();
    for found in [
        &["127.0.0.1"][..],
        &["93.184.216.34", "10.0.0.1"],
        &["::ffff:169.254.169.254"],
        &[],
    ] {
        let network = at(port, &dialed, found);
        assert!(
            safe_fetch_json("https://status.example/list", &network).is_err(),
            "{found:?}"
        );
    }
    for url in [
        "http://status.example/list",
        "https://127.0.0.1/list",
        "https://localhost/x",
        "https://a@status.example/",
    ] {
        assert!(safe_fetch_json(url, &good).is_err(), "{url}");
    }
    assert!(safe_fetch_did_document("did:web:status.example", &["else.example"], &good).is_err());
    assert!(dialed.lock().unwrap().is_empty());
    let no_tls = Network::new().resolve(|_, _| Ok(vec!["93.184.216.34".parse().unwrap()]));
    let refused = safe_fetch_json("https://status.example/list", &no_tls);
    assert!(refused.is_err());
}

/// The private-address filter and the saved token the other languages use.
#[test]
fn nearby_addresses_and_the_saved_token() {
    let keep = |ips: &[&str]| {
        rules_json(&json!({"fn": "nearbyAddresses", "ips": ips, "host": "sidecar"})).unwrap()
    };
    assert_eq!(
        keep(&[
            "8.8.8.8",
            "10.1.2.3",
            "fe80::1%eth0",
            "172.32.0.1",
            "::ffff:10.0.0.1"
        ])["ips"],
        json!(["10.1.2.3", "fe80::1%eth0"])
    );
    let none = keep(&["8.8.8.8", "100.64.0.1", "nonsense"]);
    assert!(none["refusal"]
        .as_str()
        .unwrap()
        .contains("private network"));
}

// What Python's `sign_tools` signs (test-vectors/sign-tools).
#[test]
fn sign_tools_matches_the_python_vector() {
    let agent = AgentIdentity::create().unwrap();
    for case in vector("sign-tools")["cases"].as_array().unwrap() {
        let seen = RefCell::new(None);
        let keep = |credential: &str| *seen.borrow_mut() = Some(credential.to_string());
        let name = case["tool"].as_str().unwrap();
        let run: Tool = Box::new(|_, _| Ok(Value::Null));
        let tools = sign_tools(
            &agent,
            vec![(name, run)],
            SignToolsOptions {
                target: case["target"].as_str(),
                resource: case["resource"].as_str(),
                amount: case["amount"].as_str(),
                on_signed: Some(&keep),
                ..Default::default()
            },
        );
        let answer = tools[name].run(&case["arguments"]);
        let label = &case["name"];
        if case["expect"]["refused"] == true {
            assert!(answer.is_err(), "{label}");
            continue;
        }
        assert!(answer.is_ok(), "{label}");
        let credential: Value = serde_json::from_str(seen.borrow().as_ref().unwrap()).unwrap();
        let intent = &credential["credentialSubject"]["intent"];
        for key in ["action", "target", "resource", "amount"] {
            assert_eq!(intent.get(key), case["expect"].get(key), "{label}: {key}");
        }
    }
}

/// The suites of a credential's proofs, in order.
fn suites(credential: &Value) -> Vec<String> {
    match &credential["proof"] {
        Value::Array(items) => items
            .iter()
            .map(|p| p["cryptosuite"].as_str().unwrap().to_string())
            .collect(),
        one => vec![one["cryptosuite"].as_str().unwrap().to_string()],
    }
}

fn one_tool_session(state: &RefCell<Pages>) -> McpSession<'_> {
    state.borrow_mut().pages = json!([[{"name": "read", "inputSchema": {"type": "object"},
        "_meta": {"com.vouch-protocol/intent": {"arguments": "all"}}}]]);
    session(state, |_| r#"{"content": []}"#.into())
}

fn sent_credential(state: &RefCell<Pages>) -> Value {
    let state = state.borrow();
    let meta: Value = serde_json::from_str(&state.sent.last().unwrap().meta).unwrap();
    meta["com.vouch-protocol/credential"].clone()
}

#[test]
fn a_call_signs_both_proofs_by_default_and_one_when_told() {
    let agent = AgentIdentity::create().unwrap();
    let state = RefCell::new(Pages {
        pages: Value::Null,
        sent: Vec::new(),
    });
    let mut connection = one_tool_session(&state);
    let target = CallOptions {
        target: Some("crm"),
        ..Default::default()
    };
    agent
        .call_with(&mut connection, "read", "{}", &target)
        .unwrap();
    let both = sent_credential(&state);
    assert_eq!(suites(&both), ["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
    // The server's default verifier takes it once it knows the ML-DSA key.
    let mut server = AgentIdentity::create().unwrap();
    server
        .trust(
            agent.did(),
            &agent.public_key(),
            agent.mldsa_public_key().as_deref(),
        )
        .unwrap();
    assert!(server.verify(&both.to_string()).valid);

    let classical = CallOptions {
        post_quantum: false,
        ..target.clone()
    };
    agent
        .call_with(&mut connection, "read", "{}", &classical)
        .unwrap();
    let one = sent_credential(&state);
    assert_eq!(suites(&one), ["eddsa-jcs-2022"]);
    // The default verifier refuses an Ed25519-only call.
    assert!(!server.verify(&one.to_string()).valid);
}

#[test]
fn a_call_from_an_identity_without_a_post_quantum_key_is_not_sent_by_default() {
    let full = AgentIdentity::create().unwrap();
    let alone = AgentIdentity::load(full.did(), &full.seed().unwrap()).unwrap();
    let state = RefCell::new(Pages {
        pages: Value::Null,
        sent: Vec::new(),
    });
    let mut connection = one_tool_session(&state);
    let target = CallOptions {
        target: Some("crm"),
        ..Default::default()
    };
    let refused = alone
        .call_with(&mut connection, "read", "{}", &target)
        .unwrap_err();
    assert!(
        refused.to_string().contains("holds no post-quantum key"),
        "{refused}"
    );
    assert!(state.borrow().sent.is_empty(), "nothing is sent");
    let classical = CallOptions {
        post_quantum: false,
        ..target
    };
    alone
        .call_with(&mut connection, "read", "{}", &classical)
        .unwrap();
    assert_eq!(suites(&sent_credential(&state)), ["eddsa-jcs-2022"]);
}

#[test]
fn sign_tools_signs_both_proofs_by_default_and_one_when_told() {
    let agent = AgentIdentity::create().unwrap();
    let alone = AgentIdentity::load(agent.did(), &agent.seed().unwrap()).unwrap();
    let seen = RefCell::new(Vec::new());
    let keep = |credential: &str| seen.borrow_mut().push(credential.to_string());
    let run = || -> Tool { Box::new(|_, _| Ok(Value::Null)) };
    let base = SignToolsOptions {
        target: Some("billing"),
        on_signed: Some(&keep),
        ..Default::default()
    };
    sign_tools(&agent, vec![("pay", run())], base)["pay"]
        .run(&json!({}))
        .unwrap();
    let classical = SignToolsOptions {
        post_quantum: false,
        ..base
    };
    sign_tools(&agent, vec![("pay", run())], classical)["pay"]
        .run(&json!({}))
        .unwrap();
    let made: Vec<Value> = seen
        .borrow()
        .iter()
        .map(|c| serde_json::from_str(c).unwrap())
        .collect();
    assert_eq!(suites(&made[0]), ["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
    assert_eq!(suites(&made[1]), ["eddsa-jcs-2022"]);
    // Without a post-quantum key the function does not run by default.
    let refused = sign_tools(&alone, vec![("pay", run())], base)["pay"].run(&json!({}));
    assert!(refused
        .unwrap_err()
        .to_string()
        .contains("holds no post-quantum key"));
    assert_eq!(seen.borrow().len(), 2);
}
