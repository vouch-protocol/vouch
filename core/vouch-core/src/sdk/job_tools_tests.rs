//! Wrapped tools and MCP calls under a job card: `sign_tools`,
//! [`AgentIdentity::call`], and what a guard with its default settings says to
//! them. Mirrors tests/test_job_card_wrappers.py and
//! packages/sdk-ts/tests/job-card-tools.test.ts.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;

use serde_json::{json, Value};

use super::calls::{
    sign_tools, CallError, CallOptions, McpSession, SignToolsOptions, SignedTool, Tool,
};
use super::{
    protocol_time, AgentCardOptions, AgentIdentity, CheckCallOptions, Decision, DelegateOptions,
    Guard, GuardOptions, HelperOptions, JobStore, MemoryJobStore, MemoryReplayStore, Policy,
    ReplicaOptions, SignCallOptions, SignOptions, SpiffeBindings, ToolOptions,
};
use crate::multikey::{encode_ed25519_public, encode_mldsa_public};

const TARGET: &str = "shop";

struct Job {
    owner: AgentIdentity,
    lead: AgentIdentity,
    card: String,
    guard: Guard,
    store: Arc<dyn JobStore>,
    policy: Value,
}

/// A card for a lead, signed with both of the owner's keys, and a guard with
/// the default settings that pins the owner alone.
fn job() -> Job {
    job_with(json!({}))
}

fn job_with(more: Value) -> Job {
    let owner = AgentIdentity::create().unwrap();
    let lead = AgentIdentity::create().unwrap();
    let store: Arc<dyn JobStore> = Arc::new(MemoryJobStore::new().unwrap());
    let ed25519 = encode_ed25519_public(&owner.public_key()).unwrap();
    let mldsa = encode_mldsa_public(&owner.mldsa_public_key().unwrap()).unwrap();
    // The card names the lead's keys, so a guard that pins the owner alone
    // checks both of the lead's signatures.
    let card = issue_card(&owner, &lead.agent_line().unwrap(), &store, more);
    let policy = json!({
        "version": 1, "target": TARGET,
        "trust": {"roots": [owner.did()], "keys": {owner.did(): {"ed25519": ed25519, "mldsa": mldsa}}},
        "checks": {"revocation": false},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
    });
    Job {
        guard: default_guard(&policy, &store),
        store,
        policy,
        owner,
        lead,
        card,
    }
}

/// The job card `owner` signs for `lead`, counted in `store`.
fn issue_card(owner: &AgentIdentity, lead: &str, store: &Arc<dyn JobStore>, more: Value) -> String {
    let mldsa = encode_mldsa_public(&owner.mldsa_public_key().unwrap()).unwrap();
    let mut body = json!({"title": "Look up 2 customers", "endsIn": 3600, "lines": [
        {"action": "look_up", "different": "customer", "max": 2},
        {"action": "send_email", "max": 1, "where": {"to": {"value": "asha@acme.com"}}},
    ]});
    for (name, value) in more.as_object().unwrap() {
        body[name] = value.clone();
    }
    let ids = crate::job::new_ids().unwrap();
    let issued = crate::job::issue_signed_by(
        &body,
        ids["cardId"].as_str().unwrap(),
        &store.store_id(),
        &protocol_time(std::time::SystemTime::now()),
        owner.did(),
        lead,
        TARGET,
        Some(&mldsa),
    )
    .unwrap();
    owner
        .issue(issued["intent"].clone(), Some(3600), None, true)
        .unwrap()
}

/// A guard for the card, counting in `store`.
fn default_guard(policy: &Value, store: &Arc<dyn JobStore>) -> Guard {
    guard_with(policy, store, &Arc::new(MemoryReplayStore::new()))
}

fn guard_with(policy: &Value, store: &Arc<dyn JobStore>, used: &Arc<MemoryReplayStore>) -> Guard {
    let options = GuardOptions::new()
        .replay_store(used.clone())
        .job_store(store.clone());
    Guard::with_options(Policy::from_json(&policy.to_string()).unwrap(), options).unwrap()
}

impl Job {
    fn helper(&self, actions: &[&str]) -> AgentIdentity {
        let under = HelperOptions {
            parent_credential: Some(&self.card),
            ..Default::default()
        };
        self.lead.helper(actions, under).unwrap()
    }

    fn card_id(&self) -> String {
        let card: Value = serde_json::from_str(&self.card).unwrap();
        let resource = &card["credentialSubject"]["intent"]["resource"];
        resource.as_str().unwrap()[4..].to_string()
    }

    fn check(&self, name: &str, arguments: &Value, credential: &Value) -> Decision {
        let request = json!({"action": name, "arguments": arguments, "credential": credential});
        self.guard
            .check_call(&request.to_string(), CheckCallOptions::default())
    }
}

/// Run one wrapped tool. The credential it was given, or why it did not run.
fn signed(
    agent: &AgentIdentity,
    options: SignToolsOptions,
    name: &str,
    arguments: &Value,
) -> Result<Value, String> {
    let body: Tool = Box::new(|_: &Value, credential: &str| Ok(json!(credential)));
    match sign_tools(agent, vec![(name, body)], options)[name].run(arguments) {
        Ok(credential) => Ok(serde_json::from_str(credential.as_str().unwrap()).unwrap()),
        Err(CallError::NotSent(why)) => Err(why),
        Err(other) => panic!("{other}"),
    }
}

fn by_default<'a>() -> SignToolsOptions<'a> {
    SignToolsOptions::default()
}

fn proofs(credential: &Value) -> usize {
    credential["proof"].as_array().map_or(1, Vec::len)
}

fn intent(credential: &Value) -> &Value {
    &credential["credentialSubject"]["intent"]
}

#[test]
fn a_lead_and_its_helpers_share_one_limit_at_a_default_guard() {
    let job = job();
    let under = SignToolsOptions {
        parent_credential: Some(&job.card),
        ..by_default()
    };
    let one = json!({"customer": "C1"});
    let lead = signed(&job.lead, under, "look_up", &one).unwrap();
    assert_eq!(intent(&lead)["target"], TARGET);
    assert_eq!(
        intent(&lead)["resource"],
        json!(crate::job::call_resource(&job.card_id(), &one).unwrap())
    );
    assert_eq!(proofs(&lead), 2);
    let decision = job.check("look_up", &one, &lead);
    assert!(decision.allowed, "{decision:?}");
    // A template says nothing under a card: the call signs its own arguments.
    let helper = job.helper(&["look_up"]);
    let template = SignToolsOptions {
        resource: Some("customers/{customer}"),
        ..by_default()
    };
    let two = json!({"customer": "C2"});
    let call = signed(&helper, template, "look_up", &two).unwrap();
    let decision = job.check("look_up", &two, &call);
    assert!(decision.allowed, "{decision:?}");
    let three = json!({"customer": "C3"});
    let over = signed(&job.helper(&["look_up"]), by_default(), "look_up", &three).unwrap();
    let decision = job.check("look_up", &three, &over);
    assert_eq!(decision.code.as_deref(), Some("job_full"));
}

#[test]
fn a_call_outside_the_card_or_the_helpers_grant_does_not_run() {
    let job = job();
    let refused = |agent: &AgentIdentity, options, name: &str, arguments: Value| {
        signed(agent, options, name, &arguments).unwrap_err()
    };
    let under = SignToolsOptions {
        parent_credential: Some(&job.card),
        ..by_default()
    };
    let why = refused(&job.lead, under, "deploy", json!({}));
    assert!(why.contains("outside the job card"), "{why}");
    assert!(!why.contains("Pass resource="), "{why}");
    let why = refused(
        &job.lead,
        under,
        "send_email",
        json!({"to": "eve@evil.com"}),
    );
    assert!(why.contains("outside the job card"), "{why}");
    let helper = job.helper(&["look_up"]);
    let mail = json!({"to": "asha@acme.com"});
    let why = refused(&helper, by_default(), "send_email", mail.clone());
    assert!(why.contains("it cannot be signed under the grant"), "{why}");
    // Adversarial: the lead's own, wider grant is for the lead alone.
    let why = refused(&helper, under, "send_email", mail);
    assert!(why.contains("it cannot be signed under the grant"), "{why}");
    let elsewhere = SignToolsOptions {
        target: Some("prod"),
        ..by_default()
    };
    let why = refused(&helper, elsewhere, "look_up", json!({"customer": "C1"}));
    assert!(why.contains("it cannot be signed under the grant"), "{why}");
}

#[test]
fn a_changed_argument_is_refused() {
    let job = job();
    let helper = job.helper(&["look_up"]);
    let call = signed(&helper, by_default(), "look_up", &json!({"customer": "C1"})).unwrap();
    let decision = job.check("look_up", &json!({"customer": "C9"}), &call);
    assert_eq!(
        decision.detail.as_deref(),
        Some("intent.resource does not match these arguments")
    );
}

#[test]
fn both_signatures_unless_told_one_and_with_no_card() {
    let job = job();
    let helper = job.helper(&["look_up"]);
    let one = json!({"customer": "C1"});
    let both = signed(&helper, by_default(), "look_up", &one).unwrap();
    assert_eq!(proofs(&both), 2);
    let alone = SignToolsOptions {
        post_quantum: false,
        ..by_default()
    };
    assert_eq!(proofs(&signed(&helper, alone, "look_up", &one).unwrap()), 1);
    let ordinary = signed(&job.owner, by_default(), "look_up", &json!({"id": "r/1"})).unwrap();
    assert_eq!(proofs(&ordinary), 2);
    assert_eq!(intent(&ordinary)["target"], "agent:tool-call");
    assert_eq!(intent(&ordinary)["resource"], "r/1");
}

#[test]
fn the_guard_given_checks_and_counts_each_call_here() {
    let job = job();
    let (first, second) = (job.helper(&["look_up"]), job.helper(&["look_up"]));
    let here = SignToolsOptions {
        guard: Some(&job.guard),
        ..by_default()
    };
    let ask =
        |agent, customer: &str| signed(agent, here, "look_up", &json!({"customer": customer}));
    ask(&first, "C1").unwrap();
    ask(&second, "C2").unwrap();
    let why = ask(&first, "C3").unwrap_err();
    assert!(
        why.contains("the guard refused it: job limit reached"),
        "{why}"
    );
    let why = ask(&job.owner, "C4").unwrap_err();
    assert!(why.contains("this call is under none"), "{why}");
}

/// The grant given comes first, then the one the helper holds, then the one
/// `VOUCH_GRANT` names. Run in a process of its own, for the variable.
#[test]
fn the_grant_held_comes_before_the_one_vouch_grant_names() {
    const CHILD: &str = "VOUCH_TEST_JOB_TOOLS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = "sdk::job_tools_tests::the_grant_held_comes_before_the_one_vouch_grant_names";
        let done = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&done.stdout);
        assert!(done.status.success() && said.contains("1 passed"), "{said}");
        return;
    }
    let job = job();
    let helper = job.helper(&["look_up"]);
    let other = job
        .owner
        .delegate(helper.did(), "look_up", "elsewhere", "db")
        .unwrap();
    let folder = std::env::temp_dir().join(format!("vouch-job-tools-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join("grant.json");
    std::fs::write(&file, &other).unwrap();
    std::env::set_var("VOUCH_GRANT", &file);
    let one = json!({"customer": "C1"});
    let held = signed(&helper, by_default(), "look_up", &one);
    let plain = helper.sign_with("look_up", "elsewhere", "db/1", SignOptions::default());
    let given = SignToolsOptions {
        parent_credential: Some(&other),
        resource: Some("db/{customer}"),
        ..by_default()
    };
    let given = signed(&helper, given, "look_up", &one);
    std::fs::remove_dir_all(&folder).unwrap();
    let held = held.unwrap();
    assert_eq!(intent(&held)["target"], TARGET);
    assert!(job.check("look_up", &one, &held).allowed);
    assert!(plain.is_err(), "sign took the grant VOUCH_GRANT names");
    let given = given.unwrap();
    assert_eq!(intent(&given)["resource"], "db/C1");
    assert_eq!(proofs(&given), 2);
}

/// Call `look_up` on a server that publishes a template and a default, and
/// checks each call with `check_tool_call`. The codes it answered.
fn called(
    job: &Job,
    agent: &AgentIdentity,
    options: &CallOptions,
    name: &str,
    customers: &[&str],
) -> (Vec<String>, Result<Vec<Value>, String>) {
    let schema = json!({"type": "object", "properties": {
        "customer": {"type": "string"}, "fields": {"type": "string", "default": "all"},
    }});
    let sent = RefCell::new(Vec::new());
    let codes = RefCell::new(Vec::new());
    let answer = {
        let mut session = McpSession::new(
            |_| {
                let said =
                    json!({"com.vouch-protocol/intent": {"resource": "customers/{customer}"}});
                let tool = json!({"name": name, "inputSchema": schema, "_meta": said});
                Ok(json!({ "tools": [tool] }).to_string())
            },
            |request| {
                let read = |text: &str| serde_json::from_str::<Value>(text).unwrap();
                let params = json!({
                    "name": request.name, "arguments": read(&request.arguments), "_meta": read(&request.meta),
                });
                let tool = ToolOptions {
                    resource: Some("customers/{customer}"),
                    input_schema: Some(schema.clone()),
                    ..Default::default()
                };
                let decision = job.guard.check_tool_call_with(&params.to_string(), tool);
                codes.borrow_mut().push(match decision.allowed {
                    true => "allowed".to_string(),
                    false => decision.code.or(decision.detail).unwrap_or_default(),
                });
                sent.borrow_mut()
                    .push(params["_meta"]["com.vouch-protocol/credential"].clone());
                Ok("{}".into())
            },
        );
        customers.iter().try_for_each(|customer| {
            let arguments = json!({ "customer": customer }).to_string();
            let done = agent.call_with(&mut session, name, &arguments, options);
            done.map(|_| ()).map_err(|e| e.to_string())
        })
    };
    (codes.into_inner(), answer.map(|()| sent.into_inner()))
}

#[test]
fn a_helpers_mcp_call_is_signed_under_its_card() {
    let job = job();
    let helper = job.helper(&["look_up"]);
    let plain = CallOptions::default();
    // The target comes from the card, so nobody has to say it.
    let (codes, sent) = called(&job, &helper, &plain, "look_up", &["C1", "C2", "C3"]);
    assert_eq!(codes, ["allowed", "allowed", "job_full"]);
    assert_eq!(proofs(&sent.unwrap()[0]), 2);
    let alone = CallOptions {
        post_quantum: false,
        ..Default::default()
    };
    let (_, sent) = called(&job, &helper, &alone, "look_up", &["C1"]);
    assert_eq!(proofs(&sent.unwrap()[0]), 1);
    let (codes, sent) = called(&job, &helper, &plain, "send_email", &["C1"]);
    assert!(codes.is_empty());
    assert!(sent.unwrap_err().contains("was not sent"));
}

/// The HTTP server of a vitals service: it answers heartbeats and job pass
/// requests until the test ends, from `agent`, whose ML-DSA key it is given.
/// Its address, and the passes it gave.
fn vitals_server(
    vitals: AgentIdentity,
    agent: &AgentIdentity,
) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let given = Arc::new(AtomicUsize::new(0));
    let count = given.clone();
    let agent_did = agent.did().to_string();
    let agent_key = encode_mldsa_public(&agent.mldsa_public_key().unwrap()).unwrap();
    std::thread::spawn(move || {
        let did = vitals.did().to_string();
        let service = crate::sdk::Vitals::new(vitals).unwrap();
        service.trust_agent(&agent_did, &agent_key).unwrap();
        let rule = |request: Value| crate::job::rules_json(&request).unwrap();
        for stream in listener.incoming() {
            let mut reader = BufReader::new(stream.unwrap());
            let (mut line, mut path, mut length) = (String::new(), String::new(), 0);
            while reader.read_line(&mut line).unwrap() > 2 {
                if path.is_empty() {
                    path = line.split(' ').nth(1).unwrap().into();
                }
                if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = n.trim().parse().unwrap();
                }
                line.clear();
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            let answer = if path == "/heartbeat" {
                service.answer(&body.to_string())
            } else {
                assert_eq!(path, "/job-pass");
                let now = protocol_time(std::time::SystemTime::now());
                let read = rule(
                    json!({"fn": "job.passRequestVerify", "request": body["request"], "now": now,
                        "agentMldsaKey": agent_key}),
                );
                assert_eq!(read["ok"], true, "{read}");
                count.fetch_add(1, Ordering::SeqCst);
                rule(json!({
                    "fn": "job.passBuild", "vitals": did, "subject": read["agent"],
                    "sessionId": read["sessionId"], "sessionKey": read["sessionKey"],
                    "sessionMldsaKey": read["sessionMldsaKey"],
                    "card": read["card"], "now": now, "validSeconds": 60, "scope": ["read"],
                    "decayLambda": 0.01, "initialTrust": 1.0, "maxTtl": 300,
                }))
                .as_object()
                .map(|made| json!({"ok": true, "jobPass": made["livePass"]}))
                .unwrap()
            };
            let text = answer.to_string();
            write!(
                reader.get_mut(),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            )
            .unwrap();
        }
    });
    (url, given)
}

#[test]
fn a_call_under_a_vitals_card_carries_its_job_pass_and_session_proof() {
    let vitals = AgentIdentity::create().unwrap();
    let job = job_with(json!({"vitals": vitals.did()}));
    let helper = job.helper(&["look_up"]);
    let (url, given) = vitals_server(vitals, &helper);
    let metas = std::cell::RefCell::new(Vec::<Value>::new());
    let call = || {
        let mut session = McpSession::new(
            |_| {
                let schema =
                    json!({"type": "object", "properties": {"customer": {"type": "string"}}});
                let listed = json!({
                    "name": "look_up", "inputSchema": schema,
                    "_meta": {"com.vouch-protocol/intent": {"arguments": "all"}},
                });
                Ok(json!({ "tools": [listed] }).to_string())
            },
            |request| {
                let meta = serde_json::from_str(&request.meta).unwrap();
                metas.borrow_mut().push(meta);
                Ok("{}".into())
            },
        );
        helper
            .call(&mut session, "look_up", r#"{"customer": "C1"}"#)
            .unwrap();
        metas.borrow().last().unwrap().clone()
    };
    // With no heartbeats the call goes alone, and the server says what it needs.
    assert_eq!(call().as_object().unwrap().len(), 1);
    assert!(helper.job_pass().is_none());
    let problems = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let start = || {
        let told = problems.clone();
        let options = crate::sdk::HeartbeatsAtOptions {
            every: std::time::Duration::from_secs(3600),
            on_problem: Some(Arc::new(move |why| told.lock().unwrap().push(why.into()))),
            ..Default::default()
        };
        helper.start_heartbeats_at(&url, options).unwrap();
    };
    let checked = |meta: &Value| {
        let pass = &meta["com.vouch-protocol/live-pass"];
        let problem = crate::job::rules_json(&json!({
            "fn": "job.sessionProofVerify", "call": meta["com.vouch-protocol/credential"],
            "sessionProof": meta["com.vouch-protocol/session-proof"],
            "sessionKey": pass["credentialSubject"]["sessionKey"],
            "sessionMldsaKey": pass["credentialSubject"]["sessionMldsaKey"],
            "now": protocol_time(std::time::SystemTime::now()),
        }));
        assert_eq!(problem.unwrap()["problem"], Value::Null, "{meta}");
        pass["credentialSubject"]["sessionId"].clone()
    };
    start();
    let first = checked(&call());
    assert_eq!(checked(&call()), first);
    // One pass serves the calls until it is near its end.
    assert_eq!(given.load(std::sync::atomic::Ordering::SeqCst), 1);
    helper.stop_heartbeats();
    start();
    assert_ne!(checked(&call()), first);
    helper.stop_heartbeats();
    assert_eq!(*problems.lock().unwrap(), Vec::<String>::new());
    // A card that no vitals service counts.
    let plain = self::job();
    let lead = plain.helper(&["look_up"]);
    let refused = lead.start_heartbeats_at(&url, Default::default());
    assert!(refused
        .unwrap_err()
        .to_string()
        .contains("countedAt.vitals"));
}

#[test]
fn an_openai_tool_call_under_a_card_is_counted() {
    let job = job();
    let helper = job.helper(&["look_up"]);
    let codes: Vec<String> = ["C1", "C2", "C3"]
        .iter()
        .map(|customer| {
            let arguments = json!({ "customer": customer });
            let credential = signed(&helper, by_default(), "look_up", &arguments).unwrap();
            let asked =
                json!({"function": {"name": "look_up", "arguments": arguments.to_string()}});
            let decision = job.guard.check_openai_tool_call(
                &asked.to_string(),
                &credential.to_string(),
                None,
                None,
            );
            decision
                .code
                .unwrap_or_else(|| decision.allowed.to_string())
        })
        .collect();
    assert_eq!(codes, ["true", "true", "job_full"]);
}

#[test]
fn a_tool_wrapped_twice_keeps_each_signer_and_grant() {
    let job = job();
    let look_up =
        |_: &Value, credential: &str| -> Result<Value, super::BoxError> { Ok(json!(credential)) };
    let under = SignToolsOptions {
        parent_credential: Some(&job.card),
        ..by_default()
    };
    let first = sign_tools(
        &job.lead,
        vec![("look_up", Box::new(look_up) as Tool)],
        under,
    );
    let second = sign_tools(
        &job.owner,
        vec![("look_up", Box::new(look_up) as Tool)],
        by_default(),
    );
    let one = json!({"customer": "C1"});
    let run = |tools: &std::collections::BTreeMap<String, super::calls::SignedTool>| -> Value {
        let credential = tools["look_up"].run(&one).unwrap();
        serde_json::from_str(credential.as_str().unwrap()).unwrap()
    };
    assert_eq!(run(&second)["issuer"], job.owner.did());
    let call = run(&first);
    assert_eq!(call["issuer"], job.lead.did());
    assert!(job.check("look_up", &one, &call).allowed);
}

#[test]
fn the_tool_runs_with_every_argument_that_was_signed() {
    let job = job();
    let helper = job.helper(&["look_up"]);
    let given = json!({"customer": "C1", "target": "t", "self": 1, "_private": "p", "parent_credential": "x"});
    let got = RefCell::new((Value::Null, Value::Null));
    let body: Tool = Box::new(|arguments: &Value, credential: &str| {
        *got.borrow_mut() = (arguments.clone(), serde_json::from_str(credential).unwrap());
        Ok(Value::Null)
    });
    sign_tools(&helper, vec![("look_up", body)], by_default())["look_up"]
        .run(&given)
        .unwrap();
    let (arguments, credential) = got.into_inner();
    assert_eq!(arguments, given);
    assert_eq!(
        intent(&credential)["resource"],
        json!(crate::job::call_resource(&job.card_id(), &given).unwrap())
    );
    // An argument that cannot be signed: the call does not run.
    for bad in [
        json!({"customer": "C1", "credential": "x"}),
        json!({"customer": "C1", "n": 1e300}),
        json!({"customer": "C1", "Customer": "C2"}),
    ] {
        let why = signed(&helper, by_default(), "look_up", &bad).unwrap_err();
        assert!(why.contains("it cannot be signed under the grant"), "{why}");
    }
}

#[test]
fn making_a_helper_leaves_the_leads_other_calls_alone() {
    let job = job();
    job.helper(&["look_up"]);
    let own = signed(&job.lead, by_default(), "deploy", &json!({"id": "r/1"})).unwrap();
    assert_eq!(intent(&own)["resource"], "r/1");
    assert_eq!(proofs(&own), 2);
    let plain = job.lead.sign("read", "db", "r/1").unwrap();
    let plain: Value = serde_json::from_str(&plain).unwrap();
    assert!(plain["credentialSubject"]["delegationChain"].is_null());
    job.lead
        .delegate(job.owner.did(), "read", "db", "r")
        .unwrap();
    // The same action at another server is not one for the card.
    let elsewhere = SignToolsOptions {
        target: Some("elsewhere"),
        ..Default::default()
    };
    let other = signed(&job.lead, elsewhere, "look_up", &json!({"id": "r/1"})).unwrap();
    assert_eq!(intent(&other)["resource"], "r/1");
    // What the card is for is signed under it.
    let one = json!({"customer": "C1"});
    let call = signed(&job.lead, by_default(), "look_up", &one).unwrap();
    assert_eq!(proofs(&call), 2);
    assert!(job.check("look_up", &one, &call).allowed);
    let resource = intent(&call)["resource"].as_str().unwrap();
    let call = job.lead.sign("look_up", TARGET, resource).unwrap();
    let call: Value = serde_json::from_str(&call).unwrap();
    assert!(call["credentialSubject"]["delegationChain"].is_array());
    // Its next helper and signed call still need no card.
    job.lead
        .helper(&["look_up"], HelperOptions::default())
        .unwrap();
    let request = job
        .lead
        .sign_call("look_up", &one, Default::default())
        .unwrap();
    assert!(
        job.guard
            .check_call(&request, CheckCallOptions::default())
            .allowed
    );
}

/// The two arguments a card's tool may take, for a server that lists them.
fn schema_of(names: &[&str]) -> Value {
    let properties: serde_json::Map<String, Value> = names
        .iter()
        .map(|name| (name.to_string(), json!({"type": "string"})))
        .collect();
    json!({"type": "object", "properties": properties})
}

#[test]
fn a_call_under_a_card_fits_the_tool_the_server_lists() {
    let job = job();
    let helper = job.helper(&["look_up"]);
    let extra = json!({"customer": "C1", "note": "n"});
    let sent = |names: &[&str], arguments: &Value| {
        let mut session = McpSession::new(
            |_| {
                let said = json!({"com.vouch-protocol/intent": {"arguments": "all"}});
                let tool =
                    json!({"name": "look_up", "inputSchema": schema_of(names), "_meta": said});
                Ok(json!({ "tools": [tool] }).to_string())
            },
            |_| Ok("{}".into()),
        );
        helper
            .call(&mut session, "look_up", &arguments.to_string())
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    let not_taken = "the call has an argument this tool does not take";
    let not_listed =
        "this tool takes any argument, and the call has one that the tool does not list";
    let missing = "the call has no 'customer', which the job card rules on";
    let why = sent(&["customer"], &extra).unwrap_err();
    assert!(why.contains(not_taken), "{why}");
    let why = sent(&["client", "note"], &json!({"client": "C1"})).unwrap_err();
    assert!(why.contains(missing), "{why}");
    sent(&["customer", "note"], &extra).unwrap();

    // The guard holds a call signed elsewhere to the same.
    let checked = |schema: Option<Value>| {
        let options = Default::default();
        let request = helper.sign_call("look_up", &extra, options).unwrap();
        let request: Value = serde_json::from_str(&request).unwrap();
        let params = json!({"name": "look_up", "arguments": extra,
            "_meta": {"com.vouch-protocol/credential": request["credential"]}});
        let tool = ToolOptions {
            input_schema: schema,
            ..Default::default()
        };
        job.guard.check_tool_call_with(&params.to_string(), tool)
    };
    // A tool that takes any argument gets only what it lists.
    let open = |others: Value| {
        let mut schema = schema_of(&["customer"]);
        schema["additionalProperties"] = others;
        Some(schema)
    };
    for (schema, detail) in [
        (Some(schema_of(&["customer"])), not_taken),
        (Some(schema_of(&["client", "note"])), not_taken),
        (Some(schema_of(&[])), not_taken),
        (Some(json!({"type": "object"})), not_taken),
        (open(json!(true)), not_listed),
        (open(json!({})), not_listed),
        (None, not_listed),
    ] {
        let decision = checked(schema.clone());
        assert_eq!(decision.code.as_deref(), Some("job_outside"));
        assert_eq!(decision.detail.as_deref(), Some(detail), "{schema:?}");
    }
    assert!(checked(Some(schema_of(&["customer", "note"]))).allowed);
    // A function given a guard here does not say what it takes either.
    let here = SignToolsOptions {
        guard: Some(&job.guard),
        ..by_default()
    };
    let why = signed(&helper, here, "look_up", &extra).unwrap_err();
    assert!(why.contains(not_listed), "{why}");
}

/// A replica with no job card signs as on 5.0.0, without its grant unless that
/// is given. A helper's replica signs under the card.
#[test]
fn a_replica_signs_under_a_card_or_the_grant_given() {
    let parent = AgentIdentity::create().unwrap();
    let (replica, grant) = parent
        .issue_replica("read", "crm", "customers", Default::default())
        .unwrap();
    let id = json!({"id": "customers/7"});
    let plain = signed(&replica, by_default(), "note", &id).unwrap();
    assert!(plain["credentialSubject"]["delegationChain"].is_null());
    assert_eq!(proofs(&plain), 2);
    let own: Value = serde_json::from_str(&replica.sign("note", "crm", "r/1").unwrap()).unwrap();
    assert!(own["credentialSubject"]["delegationChain"].is_null());
    let under = SignToolsOptions {
        parent_credential: Some(&grant),
        ..by_default()
    };
    let call = signed(&replica, under, "read", &id).unwrap();
    assert_eq!(intent(&call)["target"], "crm");
    assert!(call["credentialSubject"]["delegationChain"].is_array());
    signed(&replica, under, "delete", &id).unwrap_err();

    let job = job();
    let on_card = format!("job:{}", job.card_id());
    let one = json!({"customer": "C1"});
    let copy = |post_quantum: bool| {
        let options = ReplicaOptions {
            post_quantum,
            ..Default::default()
        };
        let helper = job.helper(&["look_up"]);
        let made = helper.issue_replica("look_up", TARGET, &on_card, options);
        made.unwrap().0
    };
    let replica = copy(true);
    let call = signed(&replica, by_default(), "look_up", &one).unwrap();
    assert!(job.check("look_up", &one, &call).allowed);
    // The helper's own grant names its second key, so a grant it signs with
    // one signature is refused.
    let call = signed(&copy(false), by_default(), "look_up", &one).unwrap();
    assert!(!job.check("look_up", &one, &call).allowed);
    signed(&replica, by_default(), "deploy", &id).unwrap_err();
}

/// A wrapper with no guard around a tool that has one: the tool's guard still
/// checks and counts each call.
#[test]
fn a_wrapper_around_a_guarded_tool_leaves_its_guard_in_place() {
    let job = job();
    let helper = job.helper(&["look_up"]);
    let ran = std::cell::Cell::new(0);
    let body: Tool = Box::new(|_: &Value, _: &str| {
        ran.set(ran.get() + 1);
        Ok(Value::Null)
    });
    let here = SignToolsOptions {
        guard: Some(&job.guard),
        ..by_default()
    };
    let inner = sign_tools(&helper, vec![("look_up", body)], here);
    let around: Tool =
        Box::new(|given: &Value, _: &str| inner["look_up"].run(given).map_err(Into::into));
    let outer = sign_tools(&helper, vec![("look_up", around)], by_default());
    let run = |customer: &str| outer["look_up"].run(&json!({"customer": customer}));
    run("C1").unwrap();
    run("C2").unwrap();
    let why = run("C3").unwrap_err().to_string();
    assert!(why.contains("job limit reached"), "{why}");
    assert_eq!(ran.get(), 2);
}

/// A helper, and the lead that keeps its card, hand on a part of it: the whole
/// chain comes back, and the worker signs with it.
#[test]
fn a_part_of_a_card_is_handed_on_as_a_chain() {
    let job = job();
    let helper = job.helper(&["look_up"]);
    let on_card = format!("job:{}", job.card_id());
    let one = json!({"customer": "C1"});
    for who in [&helper, &job.lead] {
        let worker = AgentIdentity::create().unwrap();
        let line = worker.agent_line().unwrap();
        let give = |options| {
            let text = who
                .delegate_with(&line, "look_up", TARGET, &on_card, options)
                .unwrap();
            let chain: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(chain[0], serde_json::from_str::<Value>(&job.card).unwrap());
            (text, proofs(chain.as_array().unwrap().last().unwrap()))
        };
        let (chain, signatures) = give(DelegateOptions::default());
        assert_eq!(signatures, 2);
        let options = SignCallOptions {
            parent_credential: Some(&chain),
            ..Default::default()
        };
        let request = worker.sign_call("look_up", &one, options).unwrap();
        let decision = job.guard.check_call(&request, CheckCallOptions::default());
        assert!(decision.allowed, "{decision:?}");
        let one = DelegateOptions {
            post_quantum: false,
            ..Default::default()
        };
        assert_eq!(give(one).1, 1);
    }
    // Not one of the actions this helper has.
    let worker = AgentIdentity::create().unwrap();
    helper
        .delegate(worker.did(), "send_email", TARGET, &on_card)
        .unwrap_err();
}

#[test]
fn a_counted_call_that_fails_says_that_it_still_counts() {
    let job = job();
    let helper = job.helper(&["look_up"]);
    let fails = |options| {
        let tool: Tool = Box::new(|_: &Value, _: &str| Err("the tool broke".into()));
        let tools = sign_tools(&helper, vec![("look_up", tool)], options);
        let failed = tools["look_up"].run(&json!({"customer": "C1"}));
        failed.unwrap_err().to_string()
    };
    let here = SignToolsOptions {
        guard: Some(&job.guard),
        ..by_default()
    };
    assert_eq!(
        fails(here),
        "the tool broke (look_up was let through under its job card before it failed, so the \
         call still counts.)"
    );
    assert_eq!(fails(by_default()), "the tool broke");
}

/// Run a tool signed with the guard `inner`, inside one signed with `outer`,
/// which calls it `times` times. How often the tool ran, and what came of it.
fn nested(
    agent: &AgentIdentity,
    guards: (&Guard, &Guard),
    times: usize,
    name: &str,
    given: &Value,
) -> (usize, Result<Value, String>) {
    let ran = std::cell::Cell::new(0);
    let with = |guard| SignToolsOptions {
        guard: Some(guard),
        ..Default::default()
    };
    let body: Tool = Box::new(|_: &Value, _: &str| {
        ran.set(ran.get() + 1);
        Ok(Value::Null)
    });
    let inner = sign_tools(agent, vec![(name, body)], with(guards.1));
    let around: Tool = Box::new(|given: &Value, _: &str| {
        for _ in 0..times {
            inner[name].run(given)?;
        }
        Ok(Value::Null)
    });
    let outer = sign_tools(agent, vec![(name, around)], with(guards.0));
    let done = outer[name].run(given).map_err(|e| e.to_string());
    (ran.get(), done)
}

#[test]
fn the_same_guard_twice_checks_and_counts_once() {
    let mail = json!({"to": "asha@acme.com"});
    let send = |job: &Job, times| {
        let guards = (&job.guard, &job.guard);
        nested(
            &job.helper(&["send_email"]),
            guards,
            times,
            "send_email",
            &mail,
        )
    };
    let one = job();
    let (ran, done) = send(&one, 1);
    done.unwrap();
    assert_eq!(ran, 1);
    let (ran, done) = send(&one, 1);
    assert_eq!((ran, done.is_err()), (0, true));
    // Adversarial: a second call inside the first one counts.
    let (ran, done) = send(&job(), 2);
    let why = done.unwrap_err();
    assert!(why.contains("job limit reached"), "{why}");
    assert_eq!(ran, 1);
}

#[test]
fn two_guards_both_check() {
    let job = job();
    let helper = job.helper(&["look_up"]);
    let one = json!({"customer": "C1"});
    let elsewhere: Arc<dyn JobStore> = Arc::new(MemoryJobStore::new().unwrap());
    let refuses = default_guard(&job.policy, &elsewhere);
    for (guards, late) in [
        ((&refuses, &job.guard), false),
        ((&job.guard, &refuses), true),
    ] {
        let (ran, done) = nested(&helper, guards, 1, "look_up", &one);
        let why = done.unwrap_err();
        assert!(why.contains("the guard refused it"), "{why}");
        assert_eq!(why.contains(STILL_COUNTS), late, "{why}");
        assert_eq!(ran, 0);
    }
}

const STILL_COUNTS: &str = ". Another guard let it through first, so the call still counts";

#[test]
fn two_guards_with_one_store_count_the_call_once() {
    let mail = json!({"to": "asha@acme.com"});
    let used = Arc::new(MemoryReplayStore::new());
    for others in [&used, &Arc::new(MemoryReplayStore::new())] {
        for (times, runs) in [(1, 1), (2, 1)] {
            let job = job();
            let first = guard_with(&job.policy, &job.store, &used);
            let second = guard_with(&job.policy, &job.store, others);
            let helper = job.helper(&["send_email"]);
            let guards = (&first, &second);
            let (ran, done) = nested(&helper, guards, times, "send_email", &mail);
            assert_eq!((ran, done.is_ok()), (runs, times == 1), "{done:?}");
            // Adversarial: the next call, inside the first one or after it, counts.
            let (ran, done) = nested(&helper, guards, 1, "send_email", &mail);
            let why = done.unwrap_err();
            assert!(why.contains("job limit reached"), "{why}");
            assert_eq!(ran, 0);
        }
    }
}

#[test]
fn two_guards_with_a_store_each_count_in_each() {
    let job = job();
    let helper = job.helper(&["send_email"]);
    let mail = json!({"to": "asha@acme.com"});
    let alike: Arc<dyn JobStore> =
        Arc::new(MemoryJobStore::with_id(&job.store.store_id()).unwrap());
    let other = default_guard(&job.policy, &alike);
    let (ran, done) = nested(&helper, (&job.guard, &other), 1, "send_email", &mail);
    done.unwrap();
    assert_eq!(ran, 1);
    for guard in [&job.guard, &other] {
        let next = helper
            .sign_call("send_email", &mail, Default::default())
            .unwrap();
        let refused = guard.check_call(&next, CheckCallOptions::default());
        assert_eq!(refused.reason.as_deref(), Some("job limit reached"));
    }
}

#[test]
fn a_second_guard_refuses_a_credential_used_or_counted_elsewhere() {
    // Adversarial: the credential was shown to a guard before the tool's second
    // guard sees it, so a store that only the second one has knows it.
    let mail = json!({"to": "asha@acme.com"});
    for same_replay in [false, true] {
        let job = job();
        let helper = job.helper(&["send_email"]);
        let used = Arc::new(MemoryReplayStore::new());
        let first = guard_with(&job.policy, &job.store, &used);
        let alike: Arc<dyn JobStore> =
            Arc::new(MemoryJobStore::with_id(&job.store.store_id()).unwrap());
        let shown = default_guard(&job.policy, &alike);
        let second = guard_with(&job.policy, &alike, &used);
        let second = if same_replay { &second } else { &shown };
        let ran = Cell::new(0);
        let body: Tool = Box::new(|_: &Value, _: &str| {
            ran.set(ran.get() + 1);
            Ok(Value::Null)
        });
        let guarded = |guard| SignToolsOptions {
            guard: Some(guard),
            ..Default::default()
        };
        let inner = sign_tools(&helper, vec![("send_email", body)], guarded(second));
        let around: Tool = Box::new(|given: &Value, credential: &str| {
            let signed: Value = serde_json::from_str(credential)?;
            let request = json!({"action": "send_email", "arguments": given, "credential": signed});
            let seen = shown.check_call(&request.to_string(), CheckCallOptions::default());
            assert!(seen.allowed, "{seen:?}");
            Ok(inner["send_email"].run(given)?)
        });
        let outer = sign_tools(&helper, vec![("send_email", around)], guarded(&first));
        let why = outer["send_email"].run(&mail).unwrap_err().to_string();
        assert!(why.contains("the guard refused it"), "{why}");
        assert_eq!(ran.get(), 0);
    }
}

#[test]
fn a_tool_that_hides_a_refusal_gives_no_answer() {
    let job = job();
    let helper = job.helper(&["look_up"]);
    let elsewhere: Arc<dyn JobStore> = Arc::new(MemoryJobStore::new().unwrap());
    let refuses = default_guard(&job.policy, &elsewhere);
    let guarded = |guard| SignToolsOptions {
        guard: Some(guard),
        ..Default::default()
    };
    let body: Tool = Box::new(|_: &Value, _: &str| panic!("the tool ran"));
    let inner = sign_tools(&helper, vec![("look_up", body)], guarded(&refuses));
    let around: Tool = Box::new(|given: &Value, _: &str| {
        inner["look_up"].run(given).unwrap_err();
        Ok(json!("an answer"))
    });
    let outer = sign_tools(&helper, vec![("look_up", around)], guarded(&job.guard));
    let why = outer["look_up"]
        .run(&json!({"customer": "C1"}))
        .unwrap_err()
        .to_string();
    assert!(why.contains(STILL_COUNTS), "{why}");
}

#[test]
fn a_tool_that_calls_itself_counts_each_time() {
    let job: &'static Job = Box::leak(Box::new(job()));
    let helper: &'static AgentIdentity = Box::leak(Box::new(job.helper(&["send_email"])));
    let itself: &'static OnceCell<BTreeMap<String, SignedTool<'static>>> =
        Box::leak(Box::new(OnceCell::new()));
    let ran: &'static Cell<usize> = Box::leak(Box::new(Cell::new(0)));
    let body: Tool = Box::new(move |given: &Value, _: &str| {
        ran.set(ran.get() + 1);
        assert!(ran.get() < 4);
        Ok(itself.get().unwrap()["send_email"].run(given)?)
    });
    let options = SignToolsOptions {
        guard: Some(&job.guard),
        ..Default::default()
    };
    let tools = sign_tools(helper, vec![("send_email", body)], options);
    assert!(itself.set(tools).is_ok());
    let mail = json!({"to": "asha@acme.com"});
    let why = itself.get().unwrap()["send_email"].run(&mail).unwrap_err();
    assert!(why.to_string().contains("job limit reached"), "{why}");
    assert_eq!(ran.get(), 1);
}

#[test]
fn a_new_call_made_inside_a_tool_is_signed_and_counted() {
    let job: &'static Job = Box::leak(Box::new(job()));
    let helper: &'static AgentIdentity = Box::leak(Box::new(job.helper(&["look_up"])));
    let itself: &'static OnceCell<BTreeMap<String, SignedTool<'static>>> =
        Box::leak(Box::new(OnceCell::new()));
    let signed: &'static RefCell<Vec<String>> = Box::leak(Box::new(RefCell::new(Vec::new())));
    let body: Tool = Box::new(move |_: &Value, credential: &str| {
        let ran = {
            let mut signed = signed.borrow_mut();
            assert!(!signed.contains(&credential.to_string()));
            signed.push(credential.to_string());
            signed.len()
        };
        assert!(ran < 4);
        let next = json!({"customer": format!("C{}", ran + 1)});
        Ok(itself.get().unwrap()["look_up"].run(&next)?)
    });
    let options = SignToolsOptions {
        guard: Some(&job.guard),
        ..Default::default()
    };
    assert!(itself
        .set(sign_tools(helper, vec![("look_up", body)], options))
        .is_ok());
    // Adversarial: the card allows two customers, and the third is refused.
    let one = json!({"customer": "C1"});
    let why = itself.get().unwrap()["look_up"].run(&one).unwrap_err();
    assert!(why.to_string().contains("job limit reached"), "{why}");
    assert_eq!(signed.borrow().len(), 2);
}

/// How the guard knows the lead's ML-DSA key.
#[derive(Clone, Copy, PartialEq)]
enum Known {
    No,
    /// The card names it, beside the lead's DID.
    Named,
    Pinned,
    Published,
}

/// What a guard that pins the card's owner and checks the caller's workload
/// says to a lead's call. The binding and the call each carry both proofs, or
/// the Ed25519 one alone.
fn at_workload(known: Known, both_on_binding: bool, both_on_call: bool, peer: &str) -> Decision {
    let mut family = job();
    let made = crate::identity::rules_json(
        &json!({"fn": "create", "postQuantumSuites": ["mldsa44-jcs-2024"]}),
    )
    .unwrap();
    let mut keys = made["keys"].clone();
    if known == Known::Published {
        keys["did"] = json!("did:web:lead.example.com");
    }
    let lead = AgentIdentity::from_keys(&keys).unwrap();
    let did = lead.did().to_string();
    let bytes = |name: &str| crate::identity::decode_b64(keys[name].as_str().unwrap(), name);
    let mldsa = crate::pq::MlDsaKeyPair::from_bytes(
        &bytes("mldsaSecretKey").unwrap(),
        &bytes("mldsaPublicKey").unwrap(),
    )
    .unwrap();
    let ed25519 = encode_ed25519_public(&lead.public_key()).unwrap();
    let mldsa_key = encode_mldsa_public(&lead.mldsa_public_key().unwrap()).unwrap();

    let now = std::time::SystemTime::now();
    let until = now + std::time::Duration::from_secs(3600);
    let bare = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
        "type": ["VerifiableCredential", "VouchSpiffeBinding"],
        "id": "urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42",
        "issuer": did,
        "validFrom": protocol_time(now),
        "validUntil": protocol_time(until),
        "credentialSubject": {"id": did, "spiffeId": "spiffe://example.org/lead", "trustDomain": "example.org"},
    });
    let seed = lead.seed().unwrap();
    let mut binding = crate::robotics::sign_pq(&bare, &seed, &mldsa, &protocol_time(now)).unwrap();
    if !both_on_binding {
        binding["proof"] = binding["proof"][0].clone();
    }

    let mut options = GuardOptions::new()
        .replay_store(Arc::new(MemoryReplayStore::new()))
        .job_store(family.store.clone())
        .spiffe(SpiffeBindings::new(vec![binding]));
    if known == Known::Pinned {
        family.policy["trust"]["keys"][&did] = json!({"ed25519": ed25519, "mldsa": mldsa_key});
    }
    if known == Known::Published {
        let (first, second) = (format!("{did}#key-1"), format!("{did}#key-2"));
        let method = |id: &str, key: &str| json!({"id": id, "type": "Multikey", "controller": did, "publicKeyMultibase": key});
        let document = json!({
            "id": did,
            "verificationMethod": [method(&first, &ed25519), method(&second, &mldsa_key)],
            "assertionMethod": [first, second],
        });
        options = options.fetch_document(move |_| Ok(document.to_string()));
    }
    let policy = Policy::from_json(&family.policy.to_string()).unwrap();
    let guard = Guard::with_options(policy, options).unwrap();

    let to = match known {
        Known::Named => lead.agent_line().unwrap(),
        _ => did.clone(),
    };
    let card = issue_card(&family.owner, &to, &family.store, json!({}));
    let under = SignToolsOptions {
        parent_credential: Some(&card),
        ..Default::default()
    };
    let arguments = json!({"customer": "C1"});
    let mut call = signed(&lead, under, "look_up", &arguments).unwrap();
    assert_eq!(proofs(&call), 2);
    if !both_on_call {
        call["proof"] = call["proof"][0].clone();
    }
    let request = json!({"action": "look_up", "arguments": arguments, "credential": call});
    let from = CheckCallOptions {
        peer_spiffe_id: Some(peer.into()),
        ..Default::default()
    };
    guard.check_call(&request.to_string(), from)
}

/// The binding is held to the rule the call was checked under: both proofs,
/// with the lead's ML-DSA key named by the card, pinned, or published in its
/// DID document. A lead whose ML-DSA key nothing names is refused.
#[test]
fn a_call_under_a_pinned_card_is_checked_against_its_workload() {
    use Known::{Named, No, Pinned, Published};
    let (lead, other) = ("spiffe://example.org/lead", "spiffe://example.org/other");
    let binding = "the SPIFFE binding did not verify";
    let elsewhere = "the mTLS peer SPIFFE ID does not match the binding";
    let call = "signature, issuer binding, or validity window failed";
    for (known, both_on_binding, both_on_call, peer, detail) in [
        (No, true, true, lead, Some(call)),
        (Named, true, true, lead, None),
        (Named, false, true, lead, Some(binding)),
        (Named, true, false, lead, Some(call)),
        (Named, true, true, other, Some(elsewhere)),
        (Pinned, true, true, lead, None),
        (Pinned, false, true, lead, Some(binding)),
        (Pinned, true, false, lead, Some(call)),
        (Published, true, true, lead, None),
        (Published, false, true, lead, Some(binding)),
        (Published, true, false, lead, Some(call)),
    ] {
        let decision = at_workload(known, both_on_binding, both_on_call, peer);
        assert_eq!(decision.allowed, detail.is_none(), "{decision:?}");
        assert_eq!(decision.detail.as_deref(), detail, "{decision:?}");
    }
}

/// A card signed under a grant to the agent's own line: the guard knows the
/// owner alone. A grant that names another key signs no card.
#[test]
fn an_agent_card_under_a_grant_that_names_its_key() {
    let owner = AgentIdentity::create().unwrap();
    let agent = AgentIdentity::create().unwrap();
    let ed25519 = encode_ed25519_public(&owner.public_key()).unwrap();
    let mldsa = encode_mldsa_public(&owner.mldsa_public_key().unwrap()).unwrap();
    let policy = json!({
        "version": 1, "target": TARGET,
        "trust": {"roots": [owner.did()], "keys": {owner.did(): {"ed25519": ed25519, "mldsa": mldsa}}},
        "checks": {"revocation": false},
        "rules": [{"did": "*", "allow": [{"action": "operate", "target": "*", "resource": "a2a:agent-card"}]}],
    });
    let guard = Guard::new(Policy::from_json(&policy.to_string()).unwrap()).unwrap();
    let url = "https://agents.acme.example/a2a";
    let card = json!({ "name": "Billing", "url": url }).to_string();
    let signed = |to: &str| {
        let grant = owner
            .delegate(to, "operate", url, "a2a:agent-card")
            .unwrap();
        let options = AgentCardOptions {
            parent_credential: Some(&grant),
            ..Default::default()
        };
        agent.sign_agent_card_with(&card, options)
    };
    let allowed = |signed: &str| guard.check_agent_card(signed, false).allowed;
    assert!(allowed(&signed(&agent.agent_line().unwrap()).unwrap()));
    assert!(!allowed(&signed(agent.did()).unwrap()));
    assert!(!allowed(&agent.sign_agent_card(&card).unwrap()));
    let other = owner.agent_line().unwrap();
    let keys = other.split_once('=').unwrap().1;
    let why = signed(&format!("{}={keys}", agent.did())).unwrap_err();
    assert!(why.to_string().contains("key"), "{why}");
}
