//! Policy files against the Python reference: the same error lines, the same
//! defaults, and no policy at all from a document with anything wrong in it.

#![cfg(feature = "std")]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Map, Value};

use vouch_core::policy::{self, ChainCheck, Policy};
use vouch_core::proof_json::multikey_encode;

const SOURCE: &str = "vouch-policy.json";
const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn policy_file(name: &str) -> Value {
    let path = format!("{ROOT}/tests/policy_files/{name}");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap()
}

/// One of the examples without its rules, which have tests of their own.
fn example(name: &str) -> Value {
    let mut document = policy_file(name);
    document.as_object_mut().unwrap().remove("rules");
    document
}

fn errors_of(text: &str) -> Vec<String> {
    policy::load(text, SOURCE).err().unwrap_or_default()
}

/// The errors of a document, without the name of the file.
fn said(document: &Value) -> Vec<String> {
    let front = format!("{SOURCE}: ");
    errors_of(&document.to_string())
        .iter()
        .map(|line| line.strip_prefix(&front).unwrap().to_string())
        .collect()
}

fn request(members: Value) -> Value {
    policy::rules_json(&members).unwrap()
}

/// `{"version": 1}` with these members.
fn base(members: Value) -> Value {
    let mut document = json!({ "version": 1 });
    for (key, value) in members.as_object().unwrap() {
        document[key] = value.clone();
    }
    document
}

/// Whether this build reads rules. One that does not says so in one line.
fn reads_rules() -> bool {
    let text = r#"{"version": 1, "target": "t", "rules": []}"#;
    policy::load(text, SOURCE).is_ok()
}

fn about_rules(line: &str) -> bool {
    line.contains(": /rules")
}

#[test]
fn every_error_vector_gives_the_same_lines() {
    let vectors = policy_file("error_vectors.json");
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() >= 118);
    let rules = reads_rules();
    let mut in_part = 0;
    for case in cases {
        let mut want: Vec<String> = serde_json::from_value(case["errors"].clone()).unwrap();
        let text = match &case["text"] {
            Value::String(text) => text.clone(),
            _ => case["document"].to_string(),
        };
        let mut answers = vec![request(
            json!({"fn": "load", "textB64": STANDARD.encode(&text), "source": SOURCE}),
        )];
        if let Some(document) = case.get("document") {
            answers.push(request(
                json!({"fn": "load", "document": document, "source": SOURCE}),
            ));
        }
        for answer in answers {
            let mut got: Vec<String> = serde_json::from_value(answer["errors"].clone()).unwrap();
            assert_eq!(answer["policy"].is_null(), !got.is_empty(), "{case}");
            assert_eq!(answer["text"].is_null(), !got.is_empty(), "{case}");
            if !rules && got.iter().any(|line| about_rules(line)) {
                got.retain(|line| !about_rules(line));
                want.retain(|line| !about_rules(line));
                in_part += 1;
            }
            got.sort();
            want.sort();
            assert_eq!(got, want, "{}", case["name"]);
        }
    }
    println!(
        "{} cases, {in_part} answers without their rules",
        cases.len()
    );
}

#[test]
fn the_smallest_policy_gets_every_default() {
    let answer = request(json!({"fn": "load", "document": {"version": 1}}));
    let tier = |age: &str, threshold: f64, epoch: bool, cosign: bool| {
        json!({
            "statusMaxAge": age,
            "requireSession": false,
            "trustThreshold": threshold,
            "authority": {"enforceEpoch": epoch, "requireLiveCosign": cosign},
            "intentSealMaxAge": null,
        })
    };
    let want = json!({
        "version": 1,
        "trust": {
            "issuers": [], "keys": {}, "roots": [],
            "acceptDelegates": false, "allowAnyIssuer": false,
        },
        "credential": {
            "maxLifetime": "1h", "maxPresentationLifetime": "30d", "clockSkew": "30s",
            "requirePostQuantum": false, "maxBytes": 262144,
        },
        "checks": {"revocation": true, "chain": "auto", "requireResource": true},
        "freshness": {
            "defaultTier": "routine",
            "authorityEpochMaxStep": 1,
            "tiers": {
                "routine": tier("30d", 0.5, false, false),
                "sensitive": tier("1d", 0.75, true, false),
                "critical": tier("1h", 0.9, true, true),
            },
        },
        "network": {
            "replayStore": "memory", "didResolution": true, "fetchHosts": [],
            "fetchBudget": "20s", "allowedHosts": [], "allowedOrigins": [],
            "workers": 8, "maxPending": 64, "maxPendingPerHost": 4,
        },
        "heartbeat": {"trustedValidators": [], "quorum": 1, "client": {"interval": "1m"}},
        "signing": {
            "defaultValidity": "5m", "maxValidity": "1h", "hybrid": false,
            "consent": "never", "allowAnyAction": false, "allowGrants": false,
        },
        "robotics": {"maxInputBytes": 67108864, "maxItems": 1000000},
    });
    assert_eq!(answer["policy"].to_string(), want.to_string());
    assert_eq!(answer["errors"], json!([]));
    // The default policy is the same one: nobody is trusted.
    assert_eq!(Policy::default().to_json(), want);
    assert!(Policy::default().trust.chain_roots().is_empty());
}

/// Whole policies with their defaults, as Python fills them in. The vectors
/// come with the guard's; without the file there is nothing to check here.
#[test]
fn every_policy_vector_is_filled_in_the_same_way() {
    let path = format!("{ROOT}/test-vectors/policy-rules/effective.json");
    let Ok(text) = fs::read_to_string(&path) else {
        println!("skipped: no {path}");
        return;
    };
    let vectors: Value = serde_json::from_str(&text).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() >= 22);
    let (rules, mut left_out) = (reads_rules(), 0);
    for case in cases {
        let answer = request(json!({
            "fn": "load",
            "textB64": STANDARD.encode(case["policy"].as_str().unwrap()),
            "source": SOURCE,
            "replayStoreEnv": case["replayStoreEnv"],
        }));
        if !rules && answer["errors"].to_string().contains(": /rules") {
            left_out += 1;
            continue;
        }
        assert_eq!(answer["errors"], json!([]), "{}", case["name"]);
        assert_eq!(answer["policy"], case["effective"], "{}", case["name"]);
    }
    println!("{} cases, {left_out} left out", cases.len());
}

#[test]
fn the_examples_load_with_their_meaning() {
    let load = |name: &str| policy::load(&example(name).to_string(), SOURCE).unwrap();
    let a = load("example_a.json");
    assert_eq!(a.source, SOURCE);
    assert_eq!(a.target.as_deref(), Some("reports"));
    assert_eq!(a.trust.roots, ["did:web:acme.com"]);
    assert!(a.trust.delegates_accepted());
    assert!(a.trust.key("did:web:agents.acme.com:nightly").is_some());
    assert_eq!(a.credential.max_lifetime, 600);
    assert_eq!(
        a.network.fetch_hosts,
        ["acme.com", "agents.acme.com", "status.acme.com"]
    );
    assert_eq!(a.freshness.tier("sensitive").status_max_age, 3600);

    let b = load("example_b.json");
    let payer = b.trust.key("did:web:agents.example.org:payer").unwrap();
    assert!(payer.mldsa44.is_some() && payer.slhdsa128.is_none());
    assert_eq!(b.checks.chain, ChainCheck::Optional);
    let critical = b.freshness.tier("critical");
    assert!(critical.require_session);
    assert!(critical.authority_rule().enforce_epoch);
    assert!(!critical.authority_rule().require_live_cosign);
    let validator = b.heartbeat.validator.as_ref().unwrap();
    assert_eq!((validator.interval, validator.voucher_validity), (30, 45));
    assert!(validator.require_audience);

    // The filled-in policy is a policy too, and reads back the same.
    for policy in [a, b] {
        let filled = policy.to_json();
        let again = policy::load(&filled.to_string(), SOURCE).unwrap();
        assert_eq!(again.to_json().to_string(), filled.to_string());
    }
}

#[test]
fn every_problem_comes_back_at_once_in_the_order_of_the_reference() {
    let document = r#"{
        "version": 2, "version": 3, "resourse": 1,
        "trust": {"issuers": ["bogus", "bogus"], "keys": {"nohost": 5}, "roots": [NaN]},
        "credential": {"maxLifetime": 3600, "maxBytes": 99999999999999999999},
        "checks": {"chain": "required"},
        "heartbeat": {"quorum": 2, "validator": {"interval": "5m"}}
    }"#;
    let want = [
        r#"/: duplicate key "version""#,
        "/trust/roots/0: NaN and Infinity are not allowed",
        r#"unknown key "resourse""#,
        "/version: unsupported version 3; this loader reads version 1",
        "/trust/keys/nohost: is not a DID or a domain name",
        "/trust/keys/nohost: is not an Ed25519 Multikey",
        r#"/trust/issuers/1: "bogus" is listed twice"#,
        "/trust/issuers/0: is not a DID",
        "/trust/issuers/1: is not a DID",
        "/trust/roots/0: is not a DID or a domain name",
        r#"/credential/maxLifetime: must be a duration like "90s", "5m", "1h" or "30d""#,
        "/credential/maxBytes: must be between 1024 and 4194304",
        "/heartbeat/validator/voucherValidity: a voucher must last at least one interval",
        "/checks/chain: a chain is required but trust.roots is empty, so nothing says where a chain may start",
        "/heartbeat/quorum: quorum is larger than the number of trusted validators",
    ];
    let want: Vec<String> = want
        .iter()
        .map(|line| format!("{SOURCE}: {line}"))
        .collect();
    assert_eq!(errors_of(document), want);
}

#[test]
fn a_weak_key_and_a_key_of_the_wrong_kind_are_refused() {
    let key = |algorithm: &str, raw: &[u8]| multikey_encode(algorithm, raw).unwrap();
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let mut not_canonical = [0xff; 32];
    not_canonical[31] = 0x7f;
    let slh = key("SLH-DSA-SHA2-128s", &[7; 32]);
    for weak in [[0; 32], identity, not_canonical] {
        let weak = key("Ed25519", &weak);
        for entry in [json!(weak), json!({"ed25519": weak})] {
            let lines = said(&base(json!({"trust": {"keys": {"a.example": entry}}})));
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(lines[0].ends_with(": is a weak Ed25519 key"), "{lines:?}");
        }
    }
    let good = "z6MkwSLrSh4gKCCa9ceVpRRe6AMnfU7K35u1fErjVKpiqWyx";
    for (kind, value, want) in [
        ("ed25519", json!(slh), "is not an Ed25519 Multikey"),
        ("ed25519", json!(null), "is not an Ed25519 Multikey"),
        ("mldsa44", json!(good), "is not an ML-DSA-44 Multikey"),
        ("mldsa44", json!("z"), "is not an ML-DSA-44 Multikey"),
        (
            "slhdsa128",
            json!(good),
            "is not an SLH-DSA-SHA2-128s Multikey",
        ),
        (
            "slhdsa128",
            json!(slh[1..]),
            "is not an SLH-DSA-SHA2-128s Multikey",
        ),
    ] {
        let mut entry = json!({"ed25519": good, "slhdsa128": slh});
        entry[kind] = value;
        let lines = said(&base(json!({"trust": {"keys": {"a.example": entry}}})));
        assert_eq!(lines, [format!("/trust/keys/a.example/{kind}: {want}")]);
    }
    // The same DID written two ways is one DID.
    let twice = json!({"trust": {"keys": {"a.example": good, "did:web:a.example": good}}});
    assert_eq!(
        said(&base(twice)),
        [r#"/trust/keys/did:web:a.example: "did:web:a.example" is listed twice"#]
    );
}

#[test]
fn values_that_look_the_same_are_one() {
    let listed = json!([
        "https://App.Example.com",
        "https://app.example.com:443",
        "http://a.example:80",
        "http://a.example:443",
        "https://b.example:08443",
        format!("chrome-extension://{}", "a".repeat(32)),
    ]);
    let text = base(
        json!({"network": {"allowedOrigins": listed, "fetchHosts": ["A.example"]},
        "trust": {"roots": ["Acme.com", "did:web:acme.com", "acme.com:8443"]}}),
    );
    let policy = policy::load(&text.to_string(), SOURCE).unwrap();
    let extension = format!("chrome-extension://{}", "a".repeat(32));
    assert_eq!(
        policy.network.allowed_origins,
        [
            "https://app.example.com",
            "http://a.example",
            "http://a.example:443",
            "https://b.example:8443",
            extension.as_str(),
        ]
    );
    assert_eq!(policy.network.fetch_hosts, ["a.example"]);
    assert_eq!(
        policy.trust.roots,
        ["did:web:acme.com", "did:web:acme.com%3A8443"]
    );
    let lines = said(&base(
        json!({"network": {"allowedHosts": [1, true, 1.0, 0, false, null, null]}}),
    ));
    let twice: Vec<&String> = lines.iter().filter(|l| l.contains("twice")).collect();
    assert_eq!(
        twice,
        [
            r#"/network/allowedHosts/1: "True" is listed twice"#,
            r#"/network/allowedHosts/2: "1.0" is listed twice"#,
            r#"/network/allowedHosts/4: "False" is listed twice"#,
        ]
    );
}

#[test]
fn the_replay_store_setting_wins_and_its_address_is_never_shown() {
    let load = |document: Value, setting: Value| {
        request(json!({"fn": "load", "document": document, "replayStoreEnv": setting}))
    };
    let secret = "rediss://:hunter2@cache:6380/0";
    let in_file = base(json!({"network": {"replayStore": secret}}));
    for (document, setting, want) in [
        (base(json!({})), json!(secret), "<url>"),
        (in_file.clone(), json!(null), "<url>"),
        (in_file.clone(), json!(" \u{1f}\u{a0} "), "<url>"),
        (in_file, json!(" memory "), "memory"),
    ] {
        let answer = load(document, setting);
        assert_eq!(answer["policy"]["network"]["replayStore"], want, "{answer}");
        assert!(!answer["policy"].to_string().contains("hunter2"));
    }
    for bad in ["http://:hunter2@x", "redis://", "Memory", "redis:/hunter2"] {
        let answer = load(base(json!({})), json!(bad));
        assert!(answer["policy"].is_null());
        assert!(!answer.to_string().contains("hunter2"));
        assert_eq!(
            answer["errors"],
            json!(["<memory>: /network/replayStore: must be \"memory\" or a redis://, rediss:// or unix:// URL"])
        );
    }
    let kept = policy::load_bytes(br#"{"version": 1}"#, SOURCE, Some(secret)).unwrap();
    assert_eq!(kept.network.replay_store, secret);
}

#[test]
fn a_text_that_cannot_be_read_never_gives_a_policy() {
    let text = serde_json::to_string_pretty(&example("example_b.json")).unwrap();
    assert!(policy::load(&text, SOURCE).is_ok());
    // Cut short anywhere, it is not a policy.
    for end in 0..text.len() {
        assert!(policy::load(&text[..end], SOURCE).is_err(), "cut at {end}");
    }
    for (bytes, want) in [
        (
            &b"\xef\xbb\xbf{\"version\": 1}"[..],
            "not valid JSON (it starts with a byte-order mark)",
        ),
        (b"\xff\xfe", "not valid JSON (not UTF-8 text)"),
        (b"{\"version\": 1,}", "not valid JSON (near line 1)"),
        (
            b"{\"version\": 1}{\"version\": 1}",
            "not valid JSON (near line 1)",
        ),
        (
            b"{\"version\": 1, \"description\": \"\\ud800\"}",
            "not valid JSON",
        ),
        (b"", "not valid JSON (near line 1)"),
        (b"null", "/: policy must be a JSON object"),
        (b"[{\"version\": 1}]", "/: policy must be a JSON object"),
        (
            b"{\"version\": 1, \"version\": 1}",
            "/: duplicate key \"version\"",
        ),
        (b"{\"version\": 1, \"x\\nY\": 1}", "unknown key \"x\nY\""),
    ] {
        let want = vec![format!("{SOURCE}: {want}")];
        assert_eq!(policy::load_bytes(bytes, SOURCE, None).unwrap_err(), want);
        let answer =
            request(json!({"fn": "load", "textB64": STANDARD.encode(bytes), "source": SOURCE}));
        assert_eq!(
            answer,
            json!({"policy": null, "text": null, "errors": want})
        );
    }
    let big = format!("{{\"version\": 1}}{}", " ".repeat(1024 * 1024));
    let answer = request(json!({"fn": "load", "textB64": STANDARD.encode(big)}));
    assert_eq!(
        answer["errors"],
        json!(["<memory>: policy file is larger than 1 MiB"])
    );
    let mut deep = json!(1);
    for _ in 0..300 {
        deep = json!([deep]);
    }
    let answer = request(json!({"fn": "load", "document": {"version": 1, "description": deep}}));
    assert_eq!(
        answer["errors"],
        json!(["<memory>: nested more than 64 levels"])
    );
}

#[test]
fn a_request_that_is_not_understood_is_an_error() {
    let document = json!({"version": 1});
    let text = STANDARD.encode("{\"version\": 1}");
    let check = |name: &str, value: Value| {
        let mut request = json!({"fn": "check", "policy": "{\"version\": 1}", "did": "did:web:a.example",
            "action": "read", "target": "t", "resource": "a", "chain": null});
        request[name] = value;
        request
    };
    for request in [
        json!(null),
        json!([]),
        json!({}),
        json!({"fn": "Load", "document": document}),
        json!({"fn": "load"}),
        json!({"fn": "load", "document": document, "textB64": text}),
        json!({"fn": "load", "textB64": null}),
        json!({"fn": "load", "textB64": "{}"}),
        json!({"fn": "load", "textB64": format!("{text}\n")}),
        json!({"fn": "load", "document": document, "sauce": "x"}),
        json!({"fn": "load", "document": document, "source": 1}),
        json!({"fn": "load", "document": document, "replayStoreEnv": false}),
        // A policy that does not load is an error, never an answer.
        check("policy", json!("{\"version\": 2}")),
        check("policy", json!("")),
        check("policy", json!({"version": 1})),
        check("policy", json!(null)),
        check("did", json!(null)),
        check("action", json!(["read"])),
        check("resource", json!(1)),
        check("chain", json!("did:web:a.example")),
        check("chain", json!(["did:web:a.example", null])),
        check("allow", json!(true)),
    ] {
        assert!(policy::rules_json(&request).is_err(), "{request}");
    }
    // A policy with no rules allows nothing.
    assert_eq!(request(check("chain", json!([])))["allow"], json!(false));
}

// -- damaged documents, against Python -------------------------------------------

/// Answers one JSON line with one: the errors, or the policy filled in.
const PYTHON: &str = r#"
import base64, json, sys
import vouch.policy as p
from vouch.policy._file import parse_policy_text

class Kept(p._Reader):
    def __init__(self, source):
        super().__init__(source)
        Kept.last = self

p._Reader = Kept
print(json.dumps(list(sys.version_info[:2])), flush=True)
for line in sys.stdin:
    case = json.loads(line)
    env = {} if case["env"] is None else {"VOUCH_REPLAY_STORE": case["env"]}
    Kept.last = None
    try:
        if "textB64" in case:
            document, problems = parse_policy_text(base64.b64decode(case["textB64"]), "p.json")
        else:
            document, problems = case["document"], []
        policy = p.Policy.from_dict(document, source="p.json", env=env, _problems=problems)
        out = {"policy": policy.to_dict(), "errors": []}
    except p.PolicyError as e:
        out = {"policy": None, "errors": Kept.last.errors if Kept.last else [str(e)]}
    print(json.dumps(out), flush=True)
"#;

/// Run it with, for example:
/// `POLICY_PYTHON=python3 POLICY_ROUNDS=20000 POLICY_SEED=7 cargo test --test interop_policy_file -- --ignored --nocapture`
///
/// Python 3.13 names the line of the comma when a comma stands before a
/// closing bracket, and older ones the line of the bracket. This reader goes
/// with the older ones, so the line is not compared against 3.13 and later.
/// Python 3.13 also knows a few characters of a newer Unicode than this reader
/// (15.1, not 15.0). No document here holds one.
#[test]
#[ignore = "needs a Python that can import vouch: set POLICY_PYTHON"]
fn damaged_documents_get_the_same_answer_as_in_python() {
    let python = std::env::var("POLICY_PYTHON").expect("POLICY_PYTHON names a Python");
    let number = |name: &str, default: u64| {
        std::env::var(name).map_or(default, |text| text.parse().expect("a number"))
    };
    let (rounds, seed) = (number("POLICY_ROUNDS", 5000), number("POLICY_SEED", 1));
    let mut child = Command::new(python)
        .args(["-c", PYTHON])
        .env("PYTHONPATH", ROOT)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start Python");
    let mut stdin = child.stdin.take().unwrap();
    let mut answers = BufReader::new(child.stdout.take().unwrap()).lines();
    let version: (u32, u32) = serde_json::from_str(&answers.next().unwrap().unwrap()).unwrap();
    let mut ask = |case: &Value| -> Value {
        writeln!(stdin, "{case}").unwrap();
        serde_json::from_str(&answers.next().expect("Python stopped").unwrap()).unwrap()
    };

    let rules = reads_rules();
    let parts = Parts::new();
    let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (mut loaded, mut refused, mut unread, mut different) = (0, 0, 0, 0);
    for round in 0..rounds {
        let bytes = damaged(&mut dice, &parts);
        let env = match dice.below(8) {
            0 => json!(dice.pick(&[
                "memory",
                " ",
                "",
                "redis://h/0",
                "\u{1c}unix://x\u{85}",
                "x"
            ])),
            _ => Value::Null,
        };
        let mut cases = vec![json!({"textB64": STANDARD.encode(&bytes), "env": env})];
        if let Ok(document) = serde_json::from_slice::<Value>(&bytes) {
            cases.push(json!({"document": document, "env": env}));
        }
        for case in cases {
            let want = ask(&case);
            let mut asked = json!({"fn": "load", "source": "p.json", "replayStoreEnv": env});
            for name in ["textB64", "document"] {
                if let Some(value) = case.get(name) {
                    asked[name] = value.clone();
                }
            }
            let got = request(asked);
            let lines = |answer: &Value| -> Vec<String> {
                let lines: Vec<String> = serde_json::from_value(answer["errors"].clone()).unwrap();
                lines
                    .into_iter()
                    .filter(|line| rules || !about_rules(line))
                    .map(|line| match line.split_once(" (near line ") {
                        Some((front, _)) if version >= (3, 13) => front.to_string(),
                        _ => line,
                    })
                    .collect()
            };
            let policy_differs = got["policy"].to_string() != want["policy"].to_string()
                && (rules || !got["errors"].to_string().contains(": /rules"));
            if lines(&got) != lines(&want) || policy_differs {
                different += 1;
                if different <= 10 {
                    let text = String::from_utf8_lossy(&bytes);
                    println!("seed {seed} round {round}\n{text}\nPython: {want}\nhere:   {got}\n");
                }
            }
            match want["errors"][0].as_str() {
                None => loaded += 1,
                Some(line) if line.contains(": not valid") || line.contains(": nested") => {
                    unread += 1
                }
                Some(_) => refused += 1,
            }
        }
    }
    println!(
        "Python {}.{}: {loaded} loaded, {refused} refused, {unread} not read, {different} different{}",
        version.0,
        version.1,
        if rules { "" } else { " (rules left out)" }
    );
    drop(stdin);
    child.wait().unwrap();
    assert_eq!(different, 0);
    assert!(loaded > 0 && refused > 0 && unread > 0);
}

/// A small random number generator, so that a seed gives the same run.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize % n
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }
}

/// A document whose values and keys are JSON text as it will be written, so it
/// can hold what no parsed document can.
#[derive(Clone)]
enum Tree {
    Text(String),
    List(Vec<Tree>),
    Object(Vec<(String, Tree)>),
}

impl Tree {
    fn of(value: &Value) -> Tree {
        match value {
            Value::Array(items) => Tree::List(items.iter().map(Tree::of).collect()),
            Value::Object(members) => Tree::Object(
                members
                    .iter()
                    .map(|(k, v)| (json!(k).to_string(), Tree::of(v)))
                    .collect(),
            ),
            other => Tree::Text(other.to_string()),
        }
    }

    fn size(&self) -> usize {
        1 + match self {
            Tree::Text(_) => 0,
            Tree::List(items) => items.iter().map(Tree::size).sum(),
            Tree::Object(members) => members.iter().map(|(_, v)| v.size()).sum(),
        }
    }

    /// The node with this number, counted from the top.
    fn node(&mut self, mut n: usize) -> &mut Tree {
        if n == 0 {
            return self;
        }
        n -= 1;
        let children: Vec<&mut Tree> = match self {
            Tree::Text(_) => Vec::new(),
            Tree::List(items) => items.iter_mut().collect(),
            Tree::Object(members) => members.iter_mut().map(|(_, v)| v).collect(),
        };
        for child in children {
            let size = child.size();
            if n < size {
                return child.node(n);
            }
            n -= size;
        }
        unreachable!("no such node")
    }

    fn write(&self, dice: &mut Dice, out: &mut String) {
        let mut gap = |out: &mut String| match dice.below(12) {
            0 => out.push('\n'),
            1 => out.push_str(" \t"),
            2 => out.push_str("\r\n"),
            _ => {}
        };
        gap(out);
        match self {
            Tree::Text(text) => out.push_str(text),
            Tree::List(items) => {
                out.push('[');
                gap(out);
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(dice, out);
                }
                out.push(']');
            }
            Tree::Object(members) => {
                out.push('{');
                gap(out);
                for (i, (key, value)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(key);
                    out.push(':');
                    value.write(dice, out);
                }
                out.push('}');
            }
        }
        if dice.below(12) == 0 {
            out.push('\n');
        }
    }
}

/// A policy that uses every setting there is.
fn full() -> Value {
    let key = |raw: u8| multikey_encode("SLH-DSA-SHA2-128s", &[raw; 32]).unwrap();
    let b = example("example_b.json");
    let payer = &b["trust"]["keys"]["did:web:agents.example.org:payer"];
    json!({
        "$schema": "x", "version": 1, "description": "d", "target": "t",
        "trust": {
            "issuers": ["did:web:a.example", "did:key:z6MkwSLrSh4gKCCa9ceVpRRe6AMnfU7K35u1fErjVKpiqWyx"],
            "keys": {
                "b.example": "z6MkwSLrSh4gKCCa9ceVpRRe6AMnfU7K35u1fErjVKpiqWyx",
                "did:web:c.example": {"ed25519": payer["ed25519"], "slhdsa128": key(7)},
                "did:web:d.example": {"ed25519": payer["ed25519"], "mldsa44": payer["mldsa44"], "slhdsa128": key(9)},
            },
            "roots": ["acme.com", "did:web:Root.example:x"], "acceptDelegates": true, "allowAnyIssuer": false,
        },
        "credential": {
            "maxLifetime": "10m", "maxPresentationLifetime": "40d", "clockSkew": "0s",
            "requirePostQuantum": true, "requireSuites": ["eddsa-jcs-2022", "slhdsa128-jcs-2024"], "maxBytes": 2048,
        },
        "checks": {"revocation": false, "chain": "required", "requireResource": false, "revokedList": "revoked.json"},
        "freshness": {
            "defaultTier": "sensitive", "authorityEpochMaxStep": 3,
            "tiers": {
                "routine": {"statusMaxAge": "0s", "trustThreshold": 1, "intentSealMaxAge": null},
                "sensitive": {"requireSession": true, "trustThreshold": 0.25, "authority": {"enforceEpoch": false}},
                "critical": {"statusMaxAge": "15m", "authority": null, "intentSealMaxAge": "90s"},
            },
        },
        "network": {
            "replayStore": "redis://h:1/0", "didResolution": false, "fetchHosts": ["A.example", "b.example:8443"],
            "fetchBudget": "5s", "allowedHosts": ["c.example"],
            "allowedOrigins": ["https://A.example:443", "chrome-extension://abcdefghijklmnopabcdefghijklmnop",
                "moz-extension://01234567-89ab-cdef-0123-456789abcdef"],
            "workers": 3, "maxPending": 9, "maxPendingPerHost": null,
        },
        "heartbeat": {
            "trustedValidators": ["did:web:v.example", "did:web:w.example"], "quorum": 2,
            "client": {"validator": "https://v.example", "interval": "30s"},
            "validator": {
                "agents": ["did:web:a.example"], "acceptAnyDidKey": true, "interval": "30s", "maxMissed": 0,
                "voucherValidity": "45s", "requireAudience": false,
                "quorumMembers": ["did:web:v.example", "did:web:w.example"],
                "initialTrust": 0.5, "decayLambda": 1e-5, "maxTtl": "2h", "scope": ["a", "b"],
                "maxRequestAge": "1m", "requireActionLeafHashes": false,
            },
        },
        "signing": {
            "defaultValidity": "1m", "maxValidity": "2m", "hybrid": true, "consent": "first-use",
            "allowAnyAction": true, "allowGrants": true,
        },
        "robotics": {"maxInputBytes": 1048576, "maxItems": 10000},
    })
}

/// Values that are nearly right, or not right at all, as JSON text.
fn odd_values() -> Vec<String> {
    let mut out: Vec<String> = [
        "null",
        "true",
        "false",
        "0",
        "-0",
        "-0.0",
        "0.0",
        "1",
        "1.0",
        "1e0",
        "-1",
        "2",
        "3",
        "16",
        "17",
        "10",
        "10.0",
        "10.000001",
        "0.5",
        "1.0000000000000002",
        "1e-400",
        "1e-5",
        "1e16",
        "1e22",
        "1e23",
        "2.5",
        "99999999999999991611392",
        "100000000000000000000000",
        "9007199254740993",
        "9007199254740992.0",
        "9223372036854775807",
        "9223372036854775808",
        "-9223372036854775809",
        "18446744073709551616",
        "1e999",
        "-1e999",
        "NaN",
        "Infinity",
        "-Infinity",
        "1023",
        "1024",
        "4194304",
        "4194305",
        "256",
        "257",
        "65536",
        "65537",
        "1000",
        "1001",
        "1000000",
        "1000001",
        "1048575",
        "1073741824",
        "1073741825",
        "50000000",
        "50000001",
        "9999",
        "[]",
        "{}",
        "[[]]",
        "[null]",
        "[1, true]",
        "{\"a\": 1, \"a\": 2}",
        "[\"it's\", {\"k\": [false, 2.0, null]}, \"\\n\\u00ad\\ud83d\\ude00\"]",
        "\"\\ud800\"",
        "\"\\u212a.com\"",
        "\"did:web:a.example\\u0020\"",
        "\"\\ud83d\\ude00\"",
        "\"a\\/b\"",
    ]
    .iter()
    .map(|text| text.to_string())
    .collect();
    for text in [
        "",
        " ",
        "1",
        "a",
        "auto",
        "required",
        "optional",
        "Auto",
        "routine",
        "sensitive",
        "critical",
        "never",
        "first-use",
        "always",
        "memory",
        "redis://",
        "redis://h",
        "rediss://h\nx",
        "unix:///x",
        "http://h",
        "https://",
        "HTTP://h",
        "0s",
        "1s",
        "05s",
        "59s",
        "60s",
        "61s",
        "120s",
        "121s",
        "300s",
        "301s",
        "5m",
        "12h",
        "13h",
        "24h",
        "25h",
        "1d",
        "2d",
        "30d",
        "31d",
        "366d",
        "367d",
        "999999999d",
        "1000000000s",
        "1s\n",
        " 1s",
        "1S",
        "1w",
        "s",
        "-1s",
        "+1s",
        "１s",
        "1.5h",
        "did:web:a.example",
        "did:web:A.example",
        "did:web:a.example%3A443",
        "did:web:a.example:8443",
        "did:web:",
        "did:web:a.example#k",
        "did:x:y",
        "did:X:y",
        "did::y",
        "did:x:",
        "did:example:é",
        "did:example:\u{ad}",
        "did:example:a b",
        "did:example:\u{2028}",
        "DID:web:a.example",
        "Acme.com",
        "ACME.com:8443",
        "acme.com:0",
        "acme.com:99999",
        "acme.com:x",
        "acme.com.",
        "localhost",
        "Localhost:80",
        "localhosts",
        "K.com",
        "İ.com",
        "ΑΣ.com",
        "bücher.example",
        "xn--bcher-kva.example",
        "127.0.0.1",
        "[::1]",
        "a.b:1",
        "a.b:",
        "a.b:123456",
        "a_b.c",
        "-",
        "é.com",
        "https://a.example",
        "https://a.example:443",
        "http://a.example:443",
        "http://a.example:00080",
        "https://a.example:0",
        "https://a.example:99999",
        "https://a.example/",
        "HTTPS://a.example",
        "https://A.example",
        "chrome-extension://abcdefghijklmnopabcdefghijklmnoq",
        "moz-extension://01234567-89AB-cdef-0123-456789abcdef",
        "eddsa-jcs-2022",
        "mldsa44-jcs-2024",
        "slhdsa128-jcs-2024",
        "slhdsa128",
        "\u{7f}",
        "a\u{80}",
        "a\tb",
        "z",
        "z0",
        "u",
        "z6MkwSLrSh4gKCCa9ceVpRRe6AMnfU7K35u1fErjVKpiqWyx",
        "z6MkwSLrSh4gKCCa9ceVpRRe6AMnfU7K35u1fErjVKpiqWyy",
        "did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com",
    ] {
        out.push(json!(text).to_string());
    }
    for n in [80, 81, 253, 254, 256, 257, 2040, 2048, 2049, 4096, 4097] {
        out.push(json!("a".repeat(n)).to_string());
        out.push(json!("é".repeat(n)).to_string());
        out.push(json!(format!("did:example:{}", "a".repeat(n - 12))).to_string());
    }
    out.push("9".repeat(4300));
    out.push("9".repeat(4301));
    out.push(format!("{}.5", "9".repeat(4301)));
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let raws = [[0; 32], identity, [0xff; 32], [2; 32], [3; 32]];
    for raw in raws {
        out.push(json!(multikey_encode("Ed25519", &raw).unwrap()).to_string());
        out.push(json!(multikey_encode("SLH-DSA-SHA2-128s", &raw).unwrap()).to_string());
    }
    let slh = multikey_encode("SLH-DSA-SHA2-128s", &[7; 32]).unwrap();
    out.push(json!(format!("{}{}", &slh[..46], "x")).to_string());
    out.push(json!(multikey_encode("ML-DSA-44", &[5; 1312]).unwrap()).to_string());
    out
}

/// Every name a policy uses, and a few it does not.
fn names() -> Vec<String> {
    fn collect(value: &Value, out: &mut Vec<String>) {
        match value {
            Value::Object(members) => {
                for (key, value) in members {
                    out.push(json!(key).to_string());
                    collect(value, out);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| collect(item, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    collect(&full(), &mut out);
    for odd in [
        "", "a/b~c", "é", "Version", "a\nb", "\"q\"", "\\", "rules", "did", "allow",
    ] {
        out.push(json!(odd).to_string());
    }
    out.push(json!("k".repeat(80)).to_string());
    out.push(json!("k/".repeat(41)).to_string());
    out.push("\"\\ud800\"".into());
    out.push("\"\\u0076ersion\"".into());
    out
}

/// What damaged documents are made from.
struct Parts {
    documents: [Value; 4],
    odd: Vec<String>,
    names: Vec<String>,
}

impl Parts {
    fn new() -> Self {
        Parts {
            documents: [
                full(),
                example("example_a.json"),
                example("example_b.json"),
                json!({"version": 1}),
            ],
            odd: odd_values(),
            names: names(),
        }
    }
}

fn damaged(dice: &mut Dice, parts: &Parts) -> Vec<u8> {
    let Parts {
        documents,
        odd,
        names,
    } = parts;
    let mut tree = Tree::of(dice.pick(documents));
    if dice.below(6) == 0 {
        let rules =
            json!([{"did": "*", "allow": [{"action": "read", "target": "t", "resource": "a/**"}]}]);
        if let Tree::Object(members) = &mut tree {
            members.push(("\"rules\"".into(), Tree::of(&rules)));
        }
    }
    for _ in 0..dice.below(5) {
        let odd = Tree::Text(dice.pick(odd).clone());
        let other = tree.clone().node(dice.below(tree.size())).clone();
        let value = if dice.below(5) == 0 { other } else { odd };
        let place = dice.below(tree.size());
        match tree.node(place) {
            Tree::Object(members) if !members.is_empty() && dice.below(5) > 0 => {
                let at = dice.below(members.len());
                match dice.below(5) {
                    0 => drop(members.remove(at)),
                    1 => members[at].0 = dice.pick(names).clone(),
                    2 => members.push((members[at].0.clone(), value)),
                    3 => members.insert(at, (dice.pick(names).clone(), value)),
                    _ => members[at].1 = value,
                }
            }
            Tree::List(items) if !items.is_empty() && dice.below(5) > 0 => {
                let at = dice.below(items.len());
                match dice.below(6) {
                    0 => drop(items.remove(at)),
                    1 => items.push(items[at].clone()),
                    2 => items.push(value),
                    3 => {
                        let many = *dice.pick(&[4, 17, 65, 1001]);
                        items.extend(
                            (0..many).map(|i| Tree::Text(format!("\"did:web:x{i}.example\""))),
                        );
                    }
                    _ => items[at] = value,
                }
            }
            node => *node = value,
        }
    }
    let mut text = String::new();
    tree.write(dice, &mut text);
    let mut bytes = text.into_bytes();
    if dice.below(4) == 0 {
        for _ in 0..1 + dice.below(3) {
            let at = dice.below(bytes.len() + 1);
            let bits: [&[u8]; 28] = [
                b",",
                b"}",
                b"{",
                b"]",
                b"[",
                b"\"",
                b"\\",
                b"\n",
                b":",
                b" ",
                b"NaN",
                b"-",
                b"0",
                b"1",
                b".",
                b"e",
                b"+",
                b"\\u12",
                b"\\ud83d",
                b"\xff",
                b"\xef\xbb\xbf",
                b"\x00",
                b"//",
                b"null",
                b"-Infinity",
                b"\x0b",
                b"\xc2\x85",
                &[b'['; 70],
            ];
            match dice.below(5) {
                0 => bytes.truncate(at),
                1 | 2 => drop(bytes.splice(at..at, dice.pick(&bits).iter().copied())),
                3 if at < bytes.len() => drop(bytes.remove(at)),
                _ if at < bytes.len() => bytes[at] = dice.pick(&bits)[0],
                _ => bytes.extend(*dice.pick(&bits)),
            }
        }
    }
    bytes
}

/// The helpers make the same document for the same seed, and most of what
/// they make is no policy.
#[test]
fn damaged_documents_never_load_with_an_error_in_hand() {
    let parts = Parts::new();
    let mut dice = Dice(42);
    let mut same = Dice(42);
    let mut loaded = 0;
    for _ in 0..1500 {
        let bytes = damaged(&mut dice, &parts);
        assert_eq!(bytes, damaged(&mut same, &parts));
        let answer = request(json!({"fn": "load", "textB64": STANDARD.encode(&bytes)}));
        let members: &Map<String, Value> = answer.as_object().unwrap();
        assert_eq!(members.len(), 3);
        let errors = members["errors"].as_array().unwrap();
        assert_eq!(members["policy"].is_null(), !errors.is_empty());
        if errors.is_empty() {
            loaded += 1;
            // The text that comes back loads again to the same policy.
            let again = policy::load(members["text"].as_str().unwrap(), "<memory>").unwrap();
            assert_eq!(again.to_json(), members["policy"]);
        }
    }
    assert!((100..1000).contains(&loaded), "{loaded} loaded");
}
