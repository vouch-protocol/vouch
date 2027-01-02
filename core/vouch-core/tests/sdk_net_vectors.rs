//! The Rust SDK's safe fetch and sidecar client against the shared vectors:
//! test-vectors/safe-fetch, sidecar-client and sidecar-token-hosts.
#![cfg(all(feature = "sdk", unix))]

use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use vouch_core::sdk::fetch::{
    safe_fetch_did_document, safe_fetch_did_log, safe_fetch_json, Network,
};
use vouch_core::sdk::sidecar::{SidecarClient, SidecarSignOptions};

fn read(path: &str) -> Value {
    let path = format!("{}/../../test-vectors/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn unb64(text: &Value) -> Vec<u8> {
    let text = text.as_str().unwrap();
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .unwrap()
}

#[derive(Default)]
struct Seen {
    reply: Vec<u8>,
    requests: Vec<Vec<u8>>,
    dialed: Vec<(IpAddr, u16)>,
    secured: Vec<String>,
}

/// A server on this machine that stands for every address: it keeps what was
/// sent and answers with `reply`. "TLS" hands the same connection back.
struct Wire {
    seen: Arc<Mutex<Seen>>,
    port: u16,
}

fn whole(got: &[u8]) -> bool {
    let Some(head) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let length = String::from_utf8_lossy(&got[..head])
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: ")?.parse().ok())
        .unwrap_or(0usize);
    got.len() >= head + 4 + length
}

impl Wire {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: Arc<Mutex<Seen>> = Arc::default();
        let kept = seen.clone();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let mut client = client.unwrap();
                let mut got = Vec::new();
                let mut buffer = [0u8; 65_536];
                while !whole(&got) {
                    match client.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buffer[..n]),
                    }
                }
                let reply = {
                    let mut seen = kept.lock().unwrap();
                    seen.requests.push(got);
                    seen.reply.clone()
                };
                // A client that has read enough may already be gone.
                let _ = client.write_all(&reply);
            }
        });
        Wire { seen, port }
    }

    fn reply(&self, reply: Vec<u8>) {
        let mut seen = self.seen.lock().unwrap();
        *seen = Seen {
            reply,
            ..Seen::default()
        };
    }

    fn network(&self, found: &[&str]) -> Network {
        let port = self.port;
        let found: Vec<String> = found.iter().map(|ip| ip.to_string()).collect();
        let (dialed, secured) = (self.seen.clone(), self.seen.clone());
        Network::new()
            .resolve(move |host, _| {
                if host.contains('%') {
                    return Err(std::io::Error::other("no such name"));
                }
                Ok(found.iter().filter_map(|ip| ip.parse().ok()).collect())
            })
            .connect(move |ip, to, _| {
                dialed.lock().unwrap().dialed.push((ip, to));
                TcpStream::connect(("127.0.0.1", port))
            })
            .tls(move |tcp, host| {
                secured.lock().unwrap().secured.push(host.to_string());
                Ok(Box::new(tcp))
            })
    }
}

fn ok(body: &[u8]) -> Vec<u8> {
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
    [head.into_bytes(), body.to_vec()].concat()
}

fn fetch(kind: &str, at: &str, hosts: &[&str], network: &Network) -> Result<String, String> {
    match kind {
        "document" => safe_fetch_did_document(at, hosts, network),
        "log" => safe_fetch_did_log(at, hosts, network),
        _ => safe_fetch_json(at, network),
    }
    .map_err(|e| e.to_string())
}

const DID: [(&str, &str); 3] = [
    ("document", "did:web:example.com"),
    (
        "log",
        "did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com",
    ),
    ("statusList", "https://example.com/status/1"),
];

fn address_of(kind: &str) -> &'static str {
    DID.iter().find(|(k, _)| *k == kind).unwrap().1
}

fn parts(case: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    for part in case["parts"].as_array().unwrap() {
        for _ in 0..part["count"].as_u64().unwrap_or(1) {
            out.extend(unb64(&part["b64"]));
        }
    }
    out
}

fn same(text: &str, expect: &Value, prefix: &str) -> bool {
    if let Some(all) = expect[prefix].as_str() {
        return text == all;
    }
    if expect[format!("{prefix}B64")].is_string() {
        return text.as_bytes() == unb64(&expect[format!("{prefix}B64")]);
    }
    let hash: String = Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    expect[format!("{prefix}Sha256")].as_str() == Some(hash.as_str())
}

#[test]
fn safe_fetch_matches_the_shared_urls() {
    let wire = Wire::new();
    let file = read("safe-fetch/urls.json");
    let looked_up = file["lookedUp"].as_str().unwrap();
    for case in file["cases"].as_array().unwrap() {
        let (name, kind, expect) = (
            &case["name"],
            case["kind"].as_str().unwrap(),
            &case["expect"],
        );
        // The status list's host list is a verifier setting, not part of this call.
        if kind == "statusList" && !case["hosts"].is_null() {
            continue;
        }
        let at = case["did"].as_str().or(case["url"].as_str()).unwrap();
        let hosts: Vec<&str> = case["hosts"]
            .as_array()
            .map(|all| all.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        wire.reply(ok(b"{}"));
        let got = fetch(kind, at, &hosts, &wire.network(&[looked_up]));
        let seen = wire.seen.lock().unwrap();
        if let Some(why) = expect["refusal"].as_str() {
            let said = got.expect_err(&name.to_string());
            assert!(seen.dialed.is_empty(), "{name}: connected");
            if case["freeWords"] != true && expect["stage"] != "lookup" {
                assert_eq!(said, why, "{name}");
            }
            continue;
        }
        if case["mayRefuse"] == true && got.is_err() {
            continue;
        }
        assert_eq!(got.as_deref(), Ok("{}"), "{name}");
        let request = String::from_utf8_lossy(&seen.requests[0]);
        assert_eq!(request, expect["request"].as_str().unwrap(), "{name}");
        assert_eq!(u64::from(seen.dialed[0].1), expect["port"], "{name}");
        assert_eq!(seen.secured[0], expect["host"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn safe_fetch_matches_the_shared_addresses() {
    let wire = Wire::new();
    for case in read("safe-fetch/addresses.json")["cases"]
        .as_array()
        .unwrap()
    {
        let name = &case["name"];
        let ips: Vec<&str> = case["ips"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        // Text that is no address cannot come out of a look-up here.
        if ips.iter().any(|ip| ip.parse::<IpAddr>().is_err()) {
            continue;
        }
        wire.reply(ok(b"{}"));
        let got = safe_fetch_json("https://status.example/list", &wire.network(&ips));
        let allowed = case["expect"]["allowed"] == true;
        if !(case["mayRefuse"] == true && got.is_err()) {
            assert_eq!(got.is_ok(), allowed, "{name}: {got:?}");
        }
        assert_eq!(
            wire.seen.lock().unwrap().dialed.is_empty(),
            got.is_err(),
            "{name}"
        );
    }
}

#[test]
fn safe_fetch_matches_the_shared_answers() {
    let wire = Wire::new();
    let file = read("safe-fetch/answers.json");
    let network = wire.network(&["93.184.215.14"]);
    for case in file["answers"].as_array().unwrap() {
        let (name, kind, expect) = (
            &case["name"],
            case["kind"].as_str().unwrap(),
            &case["expect"],
        );
        wire.reply(parts(case));
        let got = fetch(kind, address_of(kind), &[], &network);
        if let Some(why) = expect["refusal"].as_str() {
            assert_eq!(got.unwrap_err(), why, "{name}");
        } else if expect["status"] != 200 {
            assert!(got.is_err(), "{name}");
        } else if let Ok(text) = got {
            assert!(same(&text, expect, "body"), "{name}");
        } else {
            // The body has rules of its own: see `bodies`.
            assert!(kind != "log", "{name}: {got:?}");
        }
    }
    for case in file["bodies"].as_array().unwrap() {
        let (name, kind, expect) = (
            &case["name"],
            case["kind"].as_str().unwrap(),
            &case["expect"],
        );
        wire.reply(ok(&parts(case)));
        let got = fetch(kind, address_of(kind), &[], &network);
        match (expect["refusal"].as_str(), got) {
            (Some(why), got) => {
                assert!(
                    case["mayRefuse"] == true || got == Err(why.to_string()),
                    "{name}: {got:?}"
                )
            }
            (None, Ok(text)) => assert!(same(&text, expect, "text"), "{name}"),
            (None, Err(why)) => assert!(case["mayRefuse"] == true, "{name}: {why}"),
        }
    }
}

/// A server that answers with no document or log did answer: a guard refuses
/// the agent, also with both of its keys pinned. An error page is a fetch that
/// failed, and then the pins count.
#[test]
fn a_guard_tells_an_unusable_answer_from_a_failed_fetch() {
    use std::time::{Duration, SystemTime};
    use vouch_core::sdk::{Guard, GuardOptions, MemoryJobStore, MemoryReplayStore, Policy};

    let wire = Arc::new(Wire::new());
    let vector = read("delegatee-keys/vector.json");
    let guards = vector["guards"].as_array().unwrap();
    let down = b"HTTP/1.1 500 Down\r\nContent-Length: 0\r\n\r\n".to_vec();
    for (name, unusable) in [
        (
            "a-did-document-that-is-not-json-and-both-pins",
            ok(b"<html></html>"),
        ),
        ("a-did-log-that-is-an-empty-body-and-both-pins", ok(b"\xff")),
    ] {
        let case = guards.iter().find(|one| one["name"] == name).unwrap();
        let now = vouch_core::time::iso_to_epoch_seconds(case["now"].as_str().unwrap()).unwrap();
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(now as u64);
        for (reply, allowed) in [(unusable, false), (down.clone(), true)] {
            wire.reply(reply);
            let (one, two) = (wire.clone(), wire.clone());
            let store = MemoryJobStore::with_id(case["storeId"].as_str().unwrap()).unwrap();
            let options = GuardOptions::new()
                .job_store(Arc::new(store))
                .replay_store(MemoryReplayStore::new())
                .clock(move || at)
                .log(|_| {})
                .fetch_document(move |did| {
                    safe_fetch_did_document(did, &[], &one.network(&["93.184.215.14"]))
                })
                .fetch_did_log(move |did| {
                    safe_fetch_did_log(did, &[], &two.network(&["93.184.215.14"]))
                });
            let policy = Policy::from_json(&case["policy"].to_string()).unwrap();
            let request = json!({
                "action": case["action"],
                "arguments": case["arguments"],
                "credential": case["credential"],
            });
            let decision = Guard::with_options(policy, options)
                .unwrap()
                .check_call(&request.to_string(), Default::default());
            assert_eq!(decision.allowed, allowed, "{name}: {decision:?}");
        }
    }
}

/// Head byte for byte; the body as the same JSON, since each SDK writes the
/// members in the order Python's client does.
fn same_request(sent: &[u8], expected: &[u8], name: &Value) {
    let split = |bytes: &[u8]| {
        let at = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let body: Option<Value> = serde_json::from_slice(&bytes[at..]).ok();
        (String::from_utf8_lossy(&bytes[..at]).into_owned(), body)
    };
    assert!(sent.is_ascii(), "{name}");
    assert_eq!(split(sent), split(expected), "{name}");
}

fn call(client: &SidecarClient, case: &Value) -> Option<Result<String, String>> {
    let body = &case["body"];
    let text = |name: &str| (!body[name].is_null()).then(|| body[name].to_string());
    let got = match case["path"].as_str().unwrap() {
        "/health" => client.health(),
        "/did" => client.did(),
        "/pubkey" => client.public_keys(),
        "/sign/content" => client.sign_content(body["content"].as_str().unwrap()),
        // A request with no intent cannot be made through this API.
        _ if body["intent"].is_null() => return None,
        path => {
            let (parent, status) = (text("parentCredential"), text("credentialStatus"));
            client.sign_with(
                &body["intent"].to_string(),
                &SidecarSignOptions {
                    valid_seconds: body["validSeconds"].as_i64(),
                    parent_credential: parent.as_deref(),
                    reputation_score: body["reputationScore"].as_i64(),
                    credential_status: status.as_deref(),
                    post_quantum: path == "/sign/hybrid",
                },
            )
        }
    };
    Some(got.map_err(|e| e.reason))
}

fn save_token(home: &std::path::Path, token: &str) {
    use std::os::unix::fs::PermissionsExt;
    let folder = home.join(".vouch");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = folder.join("sidecar-token");
    std::fs::write(&file, format!("{token}\n")).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
}

// One test, because it sets HOME for the whole process.
#[test]
fn the_sidecar_client_matches_the_shared_vectors() {
    let home = std::env::temp_dir().join(format!("vouch-sidecar-vectors-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    std::env::set_var("HOME", &home);
    std::env::remove_var("VOUCH_SIDECAR_TOKEN");
    std::env::remove_var("VOUCH_SIDECAR_URL");
    let wire = Wire::new();
    let file = read("sidecar-client/requests.json");
    let answer = unb64(&file["answer"]);
    for case in file["cases"].as_array().unwrap() {
        let (name, expect) = (&case["name"], &case["expect"]);
        let url = case["url"].as_str().unwrap();
        let saved = case["tokenSaved"] == true;
        if saved {
            save_token(&home, case["token"].as_str().unwrap());
        }
        wire.reply(answer.clone());
        let mut client = SidecarClient::new()
            .url(url)
            .network(wire.network(&["8.8.8.8", "10.0.0.5"]));
        if !saved {
            client = client.token(case["token"].as_str().unwrap_or(""));
        }
        let Some(got) = call(&client, case) else {
            continue;
        };
        let _ = std::fs::remove_file(home.join(".vouch/sidecar-token"));
        let seen = wire.seen.lock().unwrap();
        if let Some(why) = expect["refusal"].as_str() {
            assert_eq!(got, Err(why.to_string()), "{name}");
            assert!(seen.dialed.is_empty(), "{name}: connected");
            continue;
        }
        if case["mayRefuse"] == true && got.is_err() {
            continue;
        }
        assert!(got.is_ok(), "{name}: {got:?}");
        same_request(&seen.requests[0], &unb64(&expect["bytesB64"]), name);
        assert_eq!(u64::from(seen.dialed[0].1), expect["port"], "{name}");
        assert_eq!(!seen.secured.is_empty(), expect["tls"] == true, "{name}");
        if expect["privateOnly"] == true {
            assert_eq!(seen.dialed[0].0.to_string(), "10.0.0.5", "{name}");
        }
    }

    for case in read("sidecar-token-hosts/vector.json")["cases"]
        .as_array()
        .unwrap()
    {
        let url = case["url"].as_str().unwrap();
        let secure = url.replacen("http", "https", 1);
        // Whether the request that went out held the token. Nothing sent is no.
        let carries = |url: &str, token: Option<&str>| {
            wire.reply(answer.clone());
            let mut client = SidecarClient::new()
                .url(url)
                .network(wire.network(&["10.0.0.5"]));
            if let Some(token) = token {
                client = client.token(token);
            }
            let _ = client.health();
            let seen = wire.seen.lock().unwrap();
            seen.requests
                .iter()
                .any(|r| String::from_utf8_lossy(r).contains("Bearer t0k3n"))
        };
        assert_eq!(carries(url, Some("t0k3n")), case["nearby"] == true, "{url}");
        // https takes a given token anywhere an address can be read.
        if case["nearby"] == true {
            assert!(carries(&secure, Some("t0k3n")), "{secure}");
        }
        save_token(&home, "t0k3n");
        assert_eq!(
            carries(url, None),
            case["thisMachine"] == true,
            "{url} (saved)"
        );
        assert_eq!(
            carries(&secure, None),
            case["thisMachine"] == true,
            "{secure} (saved)"
        );
        std::fs::remove_file(home.join(".vouch/sidecar-token")).unwrap();
    }
    std::fs::remove_dir_all(home).unwrap();
}
