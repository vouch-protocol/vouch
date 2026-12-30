//! Signing a call under a card in one line (`job.callIntent`), reading a
//! signed call at the guard (`job.readCall`), the owner's grouped requests
//! (`job.requests`), the look-alike words, the replica rule under a card, and
//! the shared vector test-vectors/job/calls.json.

use super::tests::{body, call_cred, card, helper_grant, sign, who, CARD_ID, NOW, STORE_ID};
use super::*;

fn rule(request: Value) -> Result<Value> {
    rules_json(&request)
}

fn chain_of(lead: &tests::Who, helper: &tests::Who, card: &Value) -> Vec<Value> {
    let grant = helper_grant(lead, helper, &[card.clone()], json!(["crm_lookup"]));
    crate::grant_chain::grant_chain(card, &grant).unwrap()
}

// --- job.callIntent ----------------------------------------------------------

#[test]
fn the_lead_signs_under_the_card_alone() {
    let (owner, lead) = (who(1), who(2));
    let card = card(&owner, &lead);
    let args = json!({"customer_id": "C1"});
    let out = rule(
        json!({"fn": "job.callIntent", "chain": card, "action": "crm_lookup",
                          "arguments": args}),
    )
    .unwrap();
    assert_eq!(out["cardId"], CARD_ID);
    assert_eq!(out["intent"]["target"], "acme-dev");
    assert_eq!(
        out["intent"]["resource"],
        call_resource(CARD_ID, &args).unwrap()
    );
    // The same as the list with the card alone.
    let listed = rule(
        json!({"fn": "job.callIntent", "chain": [card], "action": "crm_lookup",
                             "arguments": args}),
    )
    .unwrap();
    assert_eq!(listed, out);
}

#[test]
fn a_helper_signs_only_what_its_grant_and_the_card_give() {
    let (owner, lead, helper) = (who(1), who(2), who(3));
    let card = card(&owner, &lead);
    let chain = chain_of(&lead, &helper, &card);
    let ask = |action: &str, target: Option<&str>| {
        let mut request = json!({"fn": "job.callIntent", "chain": chain, "action": action,
                                 "arguments": {"customer_id": "C1"}});
        if let Some(t) = target {
            request["target"] = json!(t);
        }
        rule(request)
    };
    assert!(ask("crm_lookup", None).is_ok());
    assert!(ask("crm_lookup", Some("acme-dev")).is_ok());
    let not_given = ask("send_email", None).unwrap_err().to_string();
    assert!(
        not_given.contains("does not give it 'send_email'"),
        "{not_given}"
    );
    assert!(not_given.contains("crm_lookup"), "{not_given}");
    let not_on_card = ask("wire_money", None).unwrap_err().to_string();
    assert!(
        not_on_card.contains("not on this job card"),
        "{not_on_card}"
    );
    let other_target = ask("crm_lookup", Some("prod")).unwrap_err().to_string();
    assert!(other_target.contains("'acme-dev'"), "{other_target}");
    assert!(ask("", None).is_err());
    assert!(ask("crm\nlookup", None).is_err());
}

#[test]
fn a_chain_that_does_not_start_with_a_card_signs_nothing() {
    let (owner, agent) = (who(1), who(2));
    let plain = sign(
        &owner,
        json!({"action": "crm_lookup", "target": "acme-dev", "resource": format!("job:{CARD_ID}"),
               "delegatee": agent.did}),
        None,
        600,
    );
    let err = rule(
        json!({"fn": "job.callIntent", "chain": [plain], "action": "crm_lookup",
                          "arguments": {}}),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("not a job card"), "{err}");
    for chain in [json!([]), json!("card"), json!([1])] {
        assert!(rule(
            json!({"fn": "job.callIntent", "chain": chain, "action": "crm_lookup",
                            "arguments": {}})
        )
        .is_err());
    }
}

#[test]
fn arguments_no_card_can_take_are_refused_before_signing() {
    let (owner, lead) = (who(1), who(2));
    let card = card(&owner, &lead);
    for args in [
        json!({"credential": "x"}),
        json!({"To": "a", "to": "b"}),
        json!("not an object"),
    ] {
        assert!(
            rule(
                json!({"fn": "job.callIntent", "chain": card, "action": "send_email",
                        "arguments": args})
            )
            .is_err(),
            "{args}"
        );
    }
}

// --- job.readCall --------------------------------------------------------------

fn signed_call() -> (Value, Value) {
    let (owner, lead) = (who(1), who(2));
    let card = card(&owner, &lead);
    let args = json!({"customer_id": "C1"});
    let credential = call_cred(&lead, &[card], "crm_lookup", &args);
    (
        json!({"action": "crm_lookup", "arguments": args, "credential": credential}),
        args,
    )
}

#[test]
fn a_signed_call_reads_back_as_the_call_it_signed() {
    let (signed, args) = signed_call();
    let out = rule(json!({"fn": "job.readCall", "request": signed})).unwrap();
    assert_eq!(out["call"]["action"], "crm_lookup");
    assert_eq!(out["call"]["arguments"], args);
    assert_eq!(
        out["call"]["resource"],
        signed["credential"]["credentialSubject"]["intent"]["resource"]
    );
    assert!(out.get("refusal").is_none());
}

#[test]
fn changed_arguments_give_a_resource_the_credential_does_not_name() {
    let (mut signed, _) = signed_call();
    signed["arguments"]["customer_id"] = json!("C2");
    let out = rule(json!({"fn": "job.readCall", "request": signed})).unwrap();
    assert_ne!(
        out["call"]["resource"],
        signed["credential"]["credentialSubject"]["intent"]["resource"]
    );
}

#[test]
fn a_signed_call_that_cannot_be_read_is_refused_in_fixed_words() {
    use crate::guard::{
        DETAIL_NOT_OBJECT, DETAIL_RESOURCE, REASON_MISMATCH, REASON_NOT_READABLE,
        REASON_NO_CREDENTIAL,
    };
    let (signed, _) = signed_call();
    let mut extra = signed.clone();
    extra["resource"] = json!("job:x");
    let mut no_credential = signed.clone();
    no_credential.as_object_mut().unwrap().remove("credential");
    let mut text_credential = signed.clone();
    text_credential["credential"] = json!("{}");
    let mut no_action = signed.clone();
    no_action["action"] = json!("");
    let mut list_args = signed.clone();
    list_args["arguments"] = json!([1]);
    let mut plain = signed.clone();
    plain["credential"]["credentialSubject"]["intent"]["resource"] = json!("reports/q3");
    let mut card_only = signed.clone();
    card_only["credential"]["credentialSubject"]["intent"]["resource"] =
        json!(format!("job:{CARD_ID}"));
    let mut reserved = signed.clone();
    reserved["arguments"]["credential"] = json!("x");
    let cases = [
        (extra, REASON_MISMATCH, Some(DETAIL_SIGNED_CALL)),
        (no_credential, REASON_NO_CREDENTIAL, None),
        (
            text_credential,
            REASON_NOT_READABLE,
            Some(DETAIL_NOT_OBJECT),
        ),
        (no_action, REASON_MISMATCH, Some(DETAIL_SIGNED_CALL)),
        (list_args, REASON_MISMATCH, Some(DETAIL_SIGNED_CALL)),
        (plain, REASON_MISMATCH, Some(DETAIL_RESOURCE)),
        (card_only, REASON_MISMATCH, Some(DETAIL_RESOURCE)),
        (
            reserved,
            REASON_MISMATCH,
            Some(crate::guard::DETAIL_NOT_CANONICAL),
        ),
        (json!("text"), REASON_MISMATCH, Some(DETAIL_SIGNED_CALL)),
        (Value::Null, REASON_MISMATCH, Some(DETAIL_SIGNED_CALL)),
    ];
    for (request, reason, detail) in cases {
        let out = rule(json!({"fn": "job.readCall", "request": request})).unwrap();
        assert_eq!(out["refusal"]["reason"], reason, "{request}");
        assert_eq!(out["refusal"]["detail"], json!(detail), "{request}");
        assert!(out.get("call").is_none());
    }
}

// --- job.requests ----------------------------------------------------------------

fn requests_of_rams_run() -> Vec<Value> {
    // 20 helpers try 100 lookups on a line of 20, 1 deploy asks first, and
    // 19 helpers try the one email.
    let mut requests = Vec::new();
    let mut n = 0;
    let mut file = |kind: &str, line: &str, action: &str, caller: String, args: Value| {
        n += 1;
        json!({"n": n, "kind": kind, "lineId": line, "action": action, "arguments": args,
               "caller": caller, "requestId": format!("r{n}"), "approved": false, "used": false})
    };
    for i in 0..80 {
        requests.push(file(
            "full",
            "l1",
            "crm_lookup",
            format!("did:key:helper{}", i % 20 + 1),
            json!({"customer_id": format!("C{i}")}),
        ));
    }
    requests.push(file(
        "ask",
        "a1",
        "deploy",
        "did:key:helper3".into(),
        json!({"env": "prod"}),
    ));
    for i in 0..19 {
        requests.push(file(
            "full",
            "l2",
            "send_email",
            format!("did:key:helper{}", i + 2),
            json!({"to": "asha@acme.com"}),
        ));
    }
    requests
}

#[test]
fn full_requests_are_one_entry_per_line_with_each_agent_and_asks_come_first() {
    let (owner, lead) = (who(1), who(2));
    let card = card(&owner, &lead);
    let job = job_of(&card).unwrap().clone();
    let out = rule(json!({"fn": "job.requests", "requests": requests_of_rams_run(), "card": job}))
        .unwrap();
    let lines: Vec<&str> = out["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l.as_str().unwrap())
        .collect();
    // One entry per line: the deploy, then the lookups (20 agents), then the
    // email (19 agents), each agent once under its entry.
    let entries: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| !l.starts_with("  - "))
        .collect();
    assert_eq!(entries.len(), 3, "{lines:?}");
    assert_eq!(lines.len(), 3 + 1 + 20 + 19, "{lines:?}");
    assert_eq!(
        lines[0],
        "deploy: 1 call from 1 agent waits for you, because it needs your yes."
    );
    assert_eq!(
        lines[1],
        "  - did:key:helper3 asked 1 time. Say yes to its first with: vouch job approve 81"
    );
    assert_eq!(
        lines[2],
        "crm_lookup: 80 calls from 20 agents wait for you, because its limit of 20 is reached."
    );
    assert_eq!(
        lines[3],
        "  - did:key:helper1 asked 4 times. Say yes to its first with: vouch job approve 1"
    );
    assert_eq!(
        lines[22],
        "  - did:key:helper20 asked 4 times. Say yes to its first with: vouch job approve 20"
    );
    assert_eq!(
        lines[23],
        "send_email: 19 calls from 19 agents wait for you, because its limit of 1 is reached."
    );
    assert_eq!(
        lines[24],
        "  - did:key:helper2 asked 1 time. Say yes to its first with: vouch job approve 82"
    );
}

#[test]
fn the_inbox_entries_read_the_same_as_the_requests() {
    // The vitals service's inbox already gives one entry per line, with
    // agents: the words are the same as for the requests themselves.
    let requests = requests_of_rams_run();
    let raw = rule(json!({"fn": "job.requests", "requests": requests[..80].to_vec()})).unwrap();
    let mut agents: Vec<Value> = Vec::new();
    for r in &requests[..80] {
        let caller = r["caller"].clone();
        match agents.iter_mut().find(|a| a["caller"] == caller) {
            Some(a) => a["count"] = json!(a["count"].as_u64().unwrap() + 1),
            None => agents.push(json!({"caller": caller, "count": 1, "n": r["n"]})),
        }
    }
    let mut entry = requests[0].clone();
    entry["agents"] = json!(agents);
    let grouped = rule(json!({"fn": "job.requests", "requests": [entry]})).unwrap();
    assert_eq!(raw, grouped);
    assert!(raw["lines"][0].as_str().unwrap().starts_with(
        "crm_lookup: 80 calls from 20 agents wait for you, because its line is full."
    ));
}

#[test]
fn used_and_approved_requests_and_the_command() {
    let mut requests = requests_of_rams_run();
    requests[0]["used"] = json!(true);
    requests[1]["approved"] = json!(true);
    let out = rule(json!({"fn": "job.requests", "requests": requests,
                          "command": "vouch job approve {n} --vitals https://v"}))
    .unwrap();
    let lines: Vec<String> = serde_json::from_value(out["lines"].clone()).unwrap();
    assert!(lines[1].ends_with("vouch job approve 81 --vitals https://v"));
    // No card: no limit number, and 78 calls left in the entry. Helper 1's
    // first is used, so its next one is the one to say yes to.
    assert!(
        lines[2].starts_with(
            "crm_lookup: 78 calls from 20 agents wait for you, because its line is full."
        ),
        "{}",
        lines[2]
    );
    // Agents come in the order their first open request came: helper 3
    // first, since helper 1's first is used and helper 2's is said yes to.
    assert_eq!(
        lines[3],
        "  - did:key:helper3 asked 4 times. Say yes to its first with: vouch job approve 3 --vitals https://v"
    );
    for (helper, first) in [("helper1", 21), ("helper2", 22)] {
        let want = format!(
            "  - did:key:{helper} asked 3 times. Say yes to its first with: vouch job approve {first} --vitals https://v"
        );
        assert!(lines.contains(&want), "{want} in {lines:?}");
    }
    assert_eq!(
        lines.last().unwrap(),
        "request 2 (approved): crm_lookup {\"customer_id\":\"C1\"}. The agent's next try of it runs once"
    );
    for bad in [json!("approve"), json!("a {n}\nrm -rf"), json!(7)] {
        assert!(rule(json!({"fn": "job.requests", "requests": [], "command": bad})).is_err());
    }
    assert_eq!(
        rule(json!({"fn": "job.requests"})).unwrap()["lines"],
        json!([])
    );
}

// --- The look-alike words ----------------------------------------------------------

#[test]
fn sentence_marks_are_never_part_of_an_address() {
    use crate::job_text::look_alike;
    for text in [
        "send 1 email to asha@acme.com.",
        "send 1 email to asha@acme.com, then stop",
        "email Asha (acme.com) when done",
        "Email \"asha@acme.com\"!",
        "Look at acme.com; then acme.io.",
        "asha@acme.com.",
    ] {
        assert_eq!(look_alike(text), None, "{text}");
    }
    let why = look_alike("send 1 email to asha@acme.com.evil.io.").unwrap();
    assert_eq!(
        why,
        "names the domain acme.com.evil.io, which only starts like a familiar one"
    );
    assert!(look_alike("(asha@acme.com.evil.io)").is_some());
    assert!(look_alike("email \u{430}sha@acme.com.")
        .unwrap()
        .contains("mixes letters"));
    assert!(look_alike("pay pаypal.com")
        .unwrap()
        .contains("mixes letters"));
}

#[test]
fn the_screen_warns_in_whole_sentences() {
    let mut b = body();
    b["title"] = json!("send 1 email to asha@acme.com.evil.io.");
    let shown = crate::job_text::show(&json!({"fn": "job.show", "body": b,
        "agentDid": who(2).did, "fence": "on"}))
    .unwrap();
    let text = shown["text"].as_str().unwrap();
    assert!(
        text.contains("Check the title: it names the domain acme.com.evil.io, which only starts like a familiar one."),
        "{text}"
    );
    b["title"] = json!("send 1 email to asha@acme.com.");
    let shown = crate::job_text::show(&json!({"fn": "job.show", "body": b,
        "agentDid": who(2).did, "fence": "on"}))
    .unwrap();
    assert!(!shown["text"].as_str().unwrap().contains("Check the title"));
}

// --- The replica rule under a card --------------------------------------------------

#[test]
fn the_replica_rule_under_a_card_and_without_one() {
    use crate::grant_chain::replica_rule_broken;
    // Without a card: a replica hands nothing on.
    assert_eq!(replica_rule_broken(&[false, true], false), None);
    assert_eq!(replica_rule_broken(&[false, true, false], false), Some(1));
    // Under a card: ordinary helpers below a replica, never another replica.
    assert_eq!(replica_rule_broken(&[false, true, false], true), None);
    assert_eq!(
        replica_rule_broken(&[false, true, false, false], true),
        None
    );
    assert_eq!(replica_rule_broken(&[false, true, true], true), Some(1));
    assert_eq!(
        replica_rule_broken(&[false, true, false, true], true),
        Some(1)
    );
    assert_eq!(replica_rule_broken(&[], true), None);
}

fn replica_grant(lead: &tests::Who, replica: &tests::Who, card: &Value) -> Value {
    sign(
        lead,
        json!({"action": ["crm_lookup", "send_email"], "target": "acme-dev",
               "resource": format!("job:{CARD_ID}"), "delegatee": replica.did,
               "replicaOf": lead.did}),
        Some(card.clone()),
        600,
    )
}

#[test]
fn a_replica_signs_a_helper_under_a_card_but_never_another_replica() {
    let (owner, lead, replica, helper) = (who(1), who(2), who(5), who(6));
    let card = card(&owner, &lead);
    let chain =
        crate::grant_chain::grant_chain(&card, &replica_grant(&lead, &replica, &card)).unwrap();
    let helper_intent = json!({"action": ["crm_lookup"], "target": "acme-dev",
                               "resource": format!("job:{CARD_ID}"), "delegatee": helper.did});
    crate::grant_chain::check_grant_chain(&chain, &helper_intent).unwrap();
    let mut copy = helper_intent.clone();
    copy["replicaOf"] = json!(replica.did);
    let err = crate::grant_chain::check_grant_chain(&chain, &copy).unwrap_err();
    assert!(err.0.contains("replica_chain_too_long"), "{}", err.0);
    // The helper's grant, signed: a chain the verifier binds, and a helper of
    // the helper that makes a copy is refused too.
    let helper_grant = sign(
        &replica,
        helper_intent,
        Some(Value::Array(chain.clone())),
        300,
    );
    let longer = crate::grant_chain::grant_chain(&Value::Array(chain), &helper_grant).unwrap();
    let links: Vec<Value> = longer
        .iter()
        .map(|g| json!({"parentCredential": g}))
        .collect();
    assert_eq!(crate::grant_chain::chain_binding_problem(&links), None);
    let mut far = json!({"action": ["crm_lookup"], "target": "acme-dev",
                         "resource": format!("job:{CARD_ID}"), "delegatee": who(7).did});
    crate::grant_chain::check_grant_chain(&longer, &far).unwrap();
    far["replicaOf"] = json!(helper.did);
    assert!(crate::grant_chain::check_grant_chain(&longer, &far).is_err());
}

#[test]
fn without_a_card_a_replica_still_hands_nothing_on() {
    let (owner, replica) = (who(1), who(5));
    let grant = sign(
        &owner,
        json!({"action": "read", "target": "reports", "resource": "reports/q3",
               "delegatee": replica.did, "replicaOf": owner.did}),
        None,
        600,
    );
    let err = crate::grant_chain::check_grant_chain(
        &[grant],
        &json!({"action": "read", "target": "reports", "resource": "reports/q3",
                "delegatee": who(6).did}),
    )
    .unwrap_err();
    assert!(err.0.contains("replica_chain_too_long"), "{}", err.0);
}

#[test]
fn the_live_pass_detail_says_which_fact_failed_and_no_more() {
    use crate::live_pass::*;
    let r = REASON_NO_SESSION;
    assert_eq!(
        live_pass_detail(r, "live_pass_missing"),
        Some(DETAIL_PASS_MISSING)
    );
    assert_eq!(
        live_pass_detail(r, "live_pass_expired"),
        Some(DETAIL_PASS_EXPIRED)
    );
    assert_eq!(
        live_pass_detail(r, "live_pass_not_yet_valid"),
        Some(DETAIL_PASS_NOT_YET)
    );
    assert_eq!(
        live_pass_detail(r, "live_pass_subject_mismatch"),
        Some(DETAIL_PASS_OTHER)
    );
    for hidden in [
        "live_pass_signature_invalid",
        "live_pass_unverified:no vitals service key supplied",
        "live_pass_quorum_not_met:have=1,need=2",
        "live_pass_self_issued",
        "live_pass_malformed:ValueError",
        "live_pass_copies_differ",
    ] {
        assert_eq!(
            live_pass_detail(r, hidden),
            Some(DETAIL_PASS_FAILED),
            "{hidden}"
        );
    }
    assert_eq!(
        live_pass_detail(REASON_LOW_TRUST, "live_pass_expired"),
        None
    );
}

// --- The shared vector --------------------------------------------------------------

fn calls_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/job/calls.json")
}

fn calls_vector() -> Value {
    let (owner, lead, helper, replica) = (who(1), who(2), who(3), who(5));
    let card = card(&owner, &lead);
    let chain = chain_of(&lead, &helper, &card);
    let args = json!({"customer_id": "C1"});
    let mut intents = Vec::new();
    for (chain, action, arguments, target) in [
        (json!(card), "crm_lookup", args.clone(), None),
        (
            json!([card]),
            "send_email",
            json!({"to": "asha@acme.com", "body": "Done."}),
            None,
        ),
        (json!(chain), "crm_lookup", args.clone(), Some("acme-dev")),
        (
            json!(chain),
            "send_email",
            json!({"to": "asha@acme.com"}),
            None,
        ),
        (json!(chain), "wire_money", json!({}), None),
        (json!(chain), "crm_lookup", args.clone(), Some("prod")),
        (json!(card), "crm_lookup", json!({"credential": "x"}), None),
    ] {
        let mut request = json!({"fn": "job.callIntent", "chain": chain, "action": action,
                                 "arguments": arguments});
        if let Some(t) = target {
            request["target"] = json!(t);
        }
        intents.push(match rules_json(&request) {
            Ok(answer) => json!({"request": request, "answer": answer}),
            Err(_) => json!({"request": request, "refused": true}),
        });
    }
    let credential = call_cred(&helper, &chain, "crm_lookup", &args);
    let good = json!({"action": "crm_lookup", "arguments": args, "credential": credential});
    let mut changed = good.clone();
    changed["arguments"]["customer_id"] = json!("C2");
    let mut extra = good.clone();
    extra["target"] = json!("acme-dev");
    let mut none = good.clone();
    none.as_object_mut().unwrap().remove("credential");
    let mut plain = good.clone();
    plain["credential"]["credentialSubject"]["intent"]["resource"] = json!("reports/q3");
    let reads: Vec<Value> = [good, changed, extra, none, plain, json!([1])]
        .into_iter()
        .map(|signed| {
            let request = json!({"fn": "job.readCall", "request": signed});
            json!({"answer": rules_json(&request).unwrap(), "request": request})
        })
        .collect();
    let job = job_of(&card).unwrap().clone();
    let requests: Vec<Value> = [
        json!({"fn": "job.requests", "requests": requests_of_rams_run(), "card": job}),
        json!({"fn": "job.requests", "requests": requests_of_rams_run()[78..82].to_vec(),
               "command": "vouch job approve {n} --job st_x"}),
    ]
    .into_iter()
    .map(|request| json!({"answer": rules_json(&request).unwrap(), "request": request}))
    .collect();
    let look: Vec<Value> = [
        "send 1 email to asha@acme.com.",
        "send 1 email to asha@acme.com, then stop",
        "email Asha (acme.com) when done",
        "send 1 email to asha@acme.com.evil.io.",
        "(asha@acme.com.evil.io)",
        "email \u{430}sha@acme.com.",
    ]
    .iter()
    .map(|text| {
        let request = json!({"fn": "job.lookAlike", "text": text});
        json!({"answer": rules_json(&request).unwrap(), "request": request})
    })
    .collect();
    let rg = replica_grant(&lead, &replica, &card);
    let intent_of = |g: &Value| g["credentialSubject"]["intent"].clone();
    let plain_replica = json!({"action": "read", "target": "r", "resource": "r/1",
                               "delegatee": replica.did, "replicaOf": owner.did});
    let helper_intent = json!({"action": ["crm_lookup"], "target": "acme-dev",
                               "resource": format!("job:{CARD_ID}"), "delegatee": who(6).did});
    let mut copy_intent = helper_intent.clone();
    copy_intent["replicaOf"] = json!(replica.did);
    let replicas: Vec<Value> = [
        vec![intent_of(&card), intent_of(&rg), helper_intent.clone()],
        vec![intent_of(&card), intent_of(&rg), copy_intent],
        vec![intent_of(&card), intent_of(&rg)],
        vec![
            plain_replica.clone(),
            json!({"action": "read", "target": "r", "resource": "r/1",
                                           "delegatee": who(6).did}),
        ],
        vec![plain_replica],
    ]
    .into_iter()
    .map(|intents| {
        let answer = crate::grant_chain::replica_rule_broken_intents(&intents);
        json!({"intents": intents, "answer": answer})
    })
    .collect();
    json!({
        "about": [
            "Signing a call under a job card in one line, and checking it at the guard.",
            "job.callIntent: the intent a call signs, for an agent holding the card (alone, or with the grants down to its own). A case with refused: true is refused before anything is signed: an action not on the card or not in the agent's grant, another target, or arguments no card can take.",
            "job.readCall: a signed call {action, arguments, credential} as the guard reads it. The resource is worked out from the card id and the arguments sent, so changed arguments give one the credential does not name. A signed call it cannot read is a refusal in the guard's fixed words.",
            "job.requests: the owner's open requests in plain words, one entry per card line and kind (ask-first lines first), each agent that asked there under it with how many times and the command that says yes to its first, then the ones said yes to.",
            "job.lookAlike: a full stop, comma or bracket next to an address is never part of it; a domain that only starts like a familiar one still warns.",
            "replicaRule: the grant rule replicaRuleBroken on a chain's intents, root first. Under a job card a replica may hand on ordinary helper grants, never another replica grant; without a card it hands nothing on. The answer is the index of the replica grant that broke the rule, or null.",
        ],
        "now": NOW,
        "storeId": STORE_ID,
        "callIntent": intents,
        "readCall": reads,
        "requests": requests,
        "lookAlike": look,
        "replicaRule": replicas,
    })
}

/// Write test-vectors/job/calls.json: `cargo test --lib write_the_calls_vector
/// -- --ignored`.
#[test]
#[ignore]
fn write_the_calls_vector() {
    let text = serde_json::to_string_pretty(&calls_vector()).unwrap() + "\n";
    std::fs::write(calls_path(), text).unwrap();
}

#[test]
fn the_calls_vector_is_what_the_core_says() {
    let stored: Value = serde_json::from_slice(&std::fs::read(calls_path()).unwrap()).unwrap();
    let mut played = 0;
    for group in ["callIntent", "readCall", "requests", "lookAlike"] {
        for case in stored[group].as_array().unwrap() {
            let got = rules_json(&case["request"]);
            if case.get("refused").is_some() {
                assert!(got.is_err(), "{group}: {}", case["request"]);
            } else {
                assert_eq!(got.unwrap(), case["answer"], "{group}: {}", case["request"]);
            }
            played += 1;
        }
    }
    for case in stored["replicaRule"].as_array().unwrap() {
        let intents = case["intents"].as_array().unwrap();
        let got = crate::grant_chain::replica_rule_broken_intents(intents);
        assert_eq!(json!(got), case["answer"]);
        played += 1;
    }
    assert!(played >= 25, "{played}");
}
