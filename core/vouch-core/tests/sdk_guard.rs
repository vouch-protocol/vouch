//! The Rust SDK as a program uses it, with the real core.
#![cfg(feature = "sdk")]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde_json::json;
use vouch_core::multikey::{encode_ed25519_public, encode_mldsa_public};
use vouch_core::sdk::{
    grant_chain, AgentIdentity, BoxError, Call, Decision, DelegateOptions, Guard, GuardOptions,
    MemoryReplayStore, Policy, ReplayStore, RuleOptions, Rules, SignOptions, ToolOptions,
};

fn agent() -> AgentIdentity {
    AgentIdentity::create().unwrap()
}

fn options() -> GuardOptions {
    GuardOptions::new().replay_store(MemoryReplayStore::new())
}

/// No rules yet, for `target`, with these roots. A did:key names only its
/// Ed25519 key, so each root's ML-DSA key is pinned beside it. Then the
/// guard checks the post-quantum proof each credential carries by default.
fn trusting(target: &str, roots: &[&AgentIdentity]) -> Rules {
    pinning(target, roots, &[])
}

/// [`trusting`], with the keys of these others pinned too: the agents a
/// grant names sign with their own ML-DSA keys, and a did:key does not
/// name those either.
fn pinning(target: &str, roots: &[&AgentIdentity], others: &[&AgentIdentity]) -> Rules {
    let keys: serde_json::Map<String, serde_json::Value> = roots
        .iter()
        .chain(others)
        .map(|root| {
            let ml = root.mldsa_public_key().unwrap();
            let pinned = json!({
                "ed25519": encode_ed25519_public(&root.public_key()).unwrap(),
                "mldsa": encode_mldsa_public(&ml).unwrap(),
            });
            (root.did().to_string(), pinned)
        })
        .collect();
    let text = json!({"version": 1, "target": target, "trust": {"keys": keys}});
    let dids: Vec<&str> = roots.iter().map(|root| root.did()).collect();
    Rules::from_json(&text.to_string())
        .unwrap()
        .trusted_root(dids)
}

/// Whoever `boss` trusts may read customers.
fn rules(boss: &AgentIdentity) -> Rules {
    let rules = trusting("crm", &[boss]);
    rules.allow("read_customer", "customers/**").unwrap()
}

fn gate(rules: Rules) -> Guard {
    Guard::with_options(rules, options()).unwrap()
}

fn read(id: u32) -> Call {
    Call::new("read_customer", format!("customers/{id}"))
}

fn sign(agent: &AgentIdentity, id: u32) -> String {
    let resource = format!("customers/{id}");
    agent.sign("read_customer", "crm", &resource).unwrap()
}

fn under(grant: &str) -> SignOptions<'_> {
    SignOptions {
        parent_credential: Some(grant),
        ..Default::default()
    }
}

#[track_caller]
fn assert_refused(decision: Decision, reason: &str) {
    assert!(!decision.allowed);
    assert_eq!(decision.reason.as_deref(), Some(reason), "{decision:?}");
    assert!(decision.help.is_some());
    assert!(decision.arguments.is_none());
}

#[test]
fn a_signed_call_runs_once() {
    let boss = agent();
    let gate = gate(rules(&boss));
    let credential = sign(&boss, 7);
    let runs = AtomicUsize::new(0);
    let run = || {
        gate.run(&credential, &read(7), || {
            runs.fetch_add(1, Ordering::SeqCst)
        })
    };
    assert_eq!(run(), Ok(0));
    let refused = run().unwrap_err();
    assert_eq!(refused.reason, "credential already used");
    assert!(refused.help.is_some());
    assert_eq!(runs.load(Ordering::SeqCst), 1);
}

#[test]
fn a_yes_says_who_and_by_which_rule() {
    let boss = agent();
    let options = RuleOptions {
        id: Some("readers"),
        ..Default::default()
    };
    let rules = trusting("crm", &[&boss]);
    let gate = gate(
        rules
            .allow_with("read_customer", "customers/**", options)
            .unwrap(),
    );
    let decision = gate.check(&sign(&boss, 7), &read(7));
    assert!(decision.allowed, "{decision:?}");
    assert_eq!(decision.issuer.as_deref(), Some(boss.did()));
    assert_eq!(decision.rule_id.as_deref(), Some("readers"));
    assert_eq!(decision.passport.unwrap()["issuer"], boss.did());
    assert!(decision.reason.is_none() && decision.help.is_none());
}

#[test]
fn nothing_is_allowed_without_a_rule() {
    let boss = agent();
    let none = Rules::new("crm").trusted_root(boss.did());
    assert!(Guard::new(none)
        .unwrap_err()
        .to_string()
        .contains("no rules"));
    let nobody = Rules::new("crm").allow("read_customer", "customers/**");
    assert!(Guard::new(nobody.unwrap()).is_err());

    let gate = gate(rules(&boss));
    let erase = boss.sign("erase_customer", "crm", "customers/7").unwrap();
    assert_refused(
        gate.check(&erase, &Call::new("erase_customer", "customers/7")),
        "no matching rule",
    );
    let pay = boss.sign("read_customer", "crm", "salaries/7").unwrap();
    assert_refused(
        gate.check(&pay, &Call::new("read_customer", "salaries/7")),
        "resource outside scope",
    );
}

#[test]
fn a_mistake_in_a_rule_is_found_where_it_is_made() {
    let rules = Rules::new("crm").trusted_root("did:web:boss.example.com");
    let error = rules.clone().allow("read_customer", "").unwrap_err();
    assert_eq!(
        error.errors(),
        ["<rules>: /rules/0/allow/0/resource: must be a non-empty string"]
    );
    assert!(!error.help().is_empty());
    let tier = RuleOptions {
        tier: Some("huge"),
        ..Default::default()
    };
    assert!(rules
        .clone()
        .allow_with("read_customer", "customers/**", tier)
        .is_err());
    // The one it was called on is as it was.
    assert!(rules.allow("read_customer", "customers/**").is_ok());
    let root = Rules::new("crm").trusted_root("nobody at all");
    assert!(root.allow("read_customer", "customers/**").is_err());
}

#[test]
fn a_call_that_is_not_the_signed_one_is_refused() {
    let boss = agent();
    let gate = gate(rules(&boss));
    let credential = sign(&boss, 7);
    let mismatch = "credential does not match request";
    assert_refused(gate.check(&credential, &read(8)), mismatch);
    assert_refused(
        gate.check(&credential, &Call::new("erase_customer", "customers/7")),
        mismatch,
    );
    let elsewhere = Call {
        target: Some("payroll".into()),
        ..read(7)
    };
    assert_refused(gate.check(&credential, &elsewhere), mismatch);
    assert_refused(gate.check("", &read(7)), "no credential");
    assert_refused(gate.check("{", &read(7)), "credential not readable");
    // None of that used it up.
    assert!(gate.check(&credential, &read(7)).allowed);
}

#[test]
fn a_credential_that_was_changed_or_forged_is_refused() {
    let boss = agent();
    let gate = gate(rules(&boss));
    let changed = sign(&boss, 7).replace("customers/7", "customers/8");
    assert_refused(gate.check(&changed, &read(8)), "credential did not verify");
    let stranger = agent();
    assert_refused(
        gate.check(&sign(&stranger, 7), &read(7)),
        "untrusted issuer",
    );
    let forged = sign(&stranger, 7).replace(stranger.did(), boss.did());
    assert_refused(gate.check(&forged, &read(7)), "credential did not verify");
}

#[test]
fn the_post_quantum_proof_is_checked_by_default() {
    let boss = agent();
    let gate = gate(rules(&boss));
    let credential = sign(&boss, 7);
    let mut parsed: serde_json::Value = serde_json::from_str(&credential).unwrap();
    let suites: Vec<&str> = parsed["proof"]
        .as_array()
        .unwrap()
        .iter()
        .map(|proof| proof["cryptosuite"].as_str().unwrap())
        .collect();
    assert_eq!(suites, ["eddsa-jcs-2022", "mldsa44-jcs-2024"]);
    // The ML-DSA proof stripped off.
    parsed["proof"] = parsed["proof"][0].clone();
    assert_refused(
        gate.check(&parsed.to_string(), &read(7)),
        "credential did not verify",
    );
    // Signed with the Ed25519 key alone.
    let classical = SignOptions {
        post_quantum: false,
        ..Default::default()
    };
    let alone = boss
        .sign_with("read_customer", "crm", "customers/7", classical)
        .unwrap();
    assert_refused(gate.check(&alone, &read(7)), "credential did not verify");
    // A root named without its ML-DSA key: its proof cannot be checked.
    let unpinned = Rules::new("crm").trusted_root(boss.did());
    let unpinned = Guard::with_options(
        unpinned.allow("read_customer", "customers/**").unwrap(),
        options(),
    )
    .unwrap();
    assert_refused(
        unpinned.check(&credential, &read(7)),
        "credential did not verify",
    );
    assert!(gate.check(&credential, &read(7)).allowed);

    // The opt-out takes an Ed25519-only credential, but never from a root
    // whose ML-DSA key is pinned.
    let opt_out = |pinned: bool| {
        let text = if pinned {
            rules(&boss).to_json()
        } else {
            let rules = Rules::new("crm").trusted_root(boss.did());
            rules
                .allow("read_customer", "customers/**")
                .unwrap()
                .to_json()
        };
        let mut document: serde_json::Value = serde_json::from_str(&text).unwrap();
        document["credential"] = json!({"requirePostQuantum": false});
        Guard::with_options(Rules::from_json(&document.to_string()).unwrap(), options()).unwrap()
    };
    assert_refused(
        opt_out(true).check(&alone, &read(7)),
        "credential did not verify",
    );
    assert!(opt_out(false).check(&alone, &read(7)).allowed);
}

#[test]
fn a_helper_may_do_what_it_was_given_and_no_more() {
    let (boss, manager, helper) = (agent(), agent(), agent());
    let rules = pinning("crm", &[&boss], &[&manager, &helper]);
    let gate = gate(rules.allow("read_customer", "customers/**").unwrap());
    let grant = boss
        .delegate(manager.did(), "read_customer", "crm", "customers")
        .unwrap();
    let call = |who: &AgentIdentity, grant: &str, id| {
        let resource = format!("customers/{id}");
        let credential = who.sign_with("read_customer", "crm", &resource, under(grant));
        credential.map(|credential| gate.check(&credential, &read(id)))
    };
    assert!(call(&manager, &grant, 7).unwrap().allowed);
    // A pinned key is no trust: without the grant, the manager needs a chain.
    let alone = gate.check(&sign(&manager, 7), &read(7));
    assert_eq!(alone.code.as_deref(), Some("delegation_chain_required"));
    assert_refused(alone, "credential did not verify");

    let part = manager
        .delegate_with(
            helper.did(),
            "read_customer",
            "crm",
            "customers/7",
            DelegateOptions {
                parent_credential: Some(&grant),
                ..Default::default()
            },
        )
        .unwrap();
    let chain = grant_chain(&grant, &part).unwrap();
    assert!(call(&helper, &chain, 7).unwrap().allowed);
    assert!(call(&helper, &chain, 8).is_err());
    // A grant from someone who is not trusted opens nothing.
    let stranger = agent();
    let own = stranger
        .delegate(helper.did(), "read_customer", "crm", "customers")
        .unwrap();
    assert!(!call(&helper, &own, 7).unwrap().allowed);
}

#[test]
fn except_holds_for_everyone() {
    let boss = agent();
    let options = RuleOptions {
        except: &["customers/7"],
        ..Default::default()
    };
    let rules = trusting("crm", &[&boss]);
    let gate = gate(
        rules
            .allow_with("read_customer", "customers/**", options)
            .unwrap(),
    );
    assert!(gate.check(&sign(&boss, 8), &read(8)).allowed);
    assert_refused(
        gate.check(&sign(&boss, 7), &read(7)),
        "resource outside scope",
    );
}

#[test]
fn a_resource_not_in_a_strict_form_says_so_in_the_note_only() {
    let boss = agent();
    let options = RuleOptions {
        except: &["customers/7"],
        ..Default::default()
    };
    let rules = trusting("crm", &[&boss]);
    let gate = gate(
        rules
            .allow_with("read_customer", "customers/**", options)
            .unwrap(),
    );
    let resource = "customers/local:7";
    let credential = boss.sign("read_customer", "crm", resource).unwrap();
    let decision = gate.check(&credential, &Call::new("read_customer", resource));
    let note = decision.note.clone().unwrap_or_default();
    assert!(note.contains("not in a strict form"), "{note}");
    assert!(note.ends_with(vouch_core::rules::STRICT_FORM), "{note}");
    assert!(!note.contains("local"), "{note}");
    assert!(decision
        .detail
        .is_none_or(|detail| !detail.contains("local")));
    assert_refused(
        gate.check(&sign(&boss, 7), &read(7)),
        "resource outside scope",
    );
}

#[test]
fn what_a_call_spends_is_what_was_signed() {
    let boss = agent();
    let rules = trusting("bank", &[&boss]);
    let gate = gate(rules.allow("pay", "accounts/**").unwrap());
    let check = |stated: Option<f64>, spent: f64| {
        let options = SignOptions {
            amount: stated,
            ..Default::default()
        };
        let credential = boss
            .sign_with("pay", "bank", "accounts/7", options)
            .unwrap();
        let call = Call {
            amount: Some(spent),
            ..Call::new("pay", "accounts/7")
        };
        gate.check(&credential, &call)
    };
    assert!(check(Some(20.0), 20.0).allowed);
    assert!(check(Some(0.1), 0.1).allowed);
    let mismatch = "credential does not match request";
    for (stated, spent) in [
        (Some(20.0), 80.0),
        (None, 20.0),
        (Some(20.0), f64::NAN),
        (None, f64::NAN),
        (Some(20.0), f64::INFINITY),
        (Some(20.0), 1e300),
    ] {
        assert_refused(check(stated, spent), mismatch);
    }
}

#[test]
fn an_mcp_call_is_checked_with_its_own_arguments() {
    let boss = agent();
    let gate = gate(rules(&boss));
    let tool = || ToolOptions {
        resource: Some("customers/{id}"),
        ..Default::default()
    };
    let params = |id: u32, credential: &str| {
        json!({
            "name": "read_customer",
            "arguments": {"id": id},
            "_meta": {"com.vouch-protocol/credential": credential},
        })
        .to_string()
    };
    let credential = sign(&boss, 7);
    let other = gate.check_tool_call_with(&params(8, &credential), tool());
    assert_refused(other, "credential does not match request");
    let decision = gate.check_tool_call_with(&params(7, &credential), tool());
    assert!(decision.allowed, "{decision:?}");
    assert_eq!(decision.arguments, Some(json!({"id": 7})));
    let again = gate.check_tool_call_with(&params(7, &credential), tool());
    assert_refused(again, "credential already used");

    let bare = json!({"name": "read_customer", "arguments": {"id": 7}}).to_string();
    assert_refused(gate.check_tool_call_with(&bare, tool()), "no credential");
    // An argument that would lead somewhere else.
    let away = boss
        .sign("read_customer", "crm", "customers/../salaries")
        .unwrap();
    let params = json!({
        "name": "read_customer",
        "arguments": {"id": "../salaries"},
        "_meta": {"com.vouch-protocol/credential": away},
    });
    assert!(
        !gate
            .check_tool_call_with(&params.to_string(), tool())
            .allowed
    );
    assert!(!gate.check_tool_call("not json").allowed);
}

#[test]
fn the_schema_of_a_tool_says_what_it_takes() {
    let boss = agent();
    let gate = gate(rules(&boss));
    let field = json!({"type": "integer", "default": 7});
    let check = |fields: serde_json::Value, params: serde_json::Value| {
        let tool = ToolOptions {
            resource: Some("customers/{id}"),
            input_schema: Some(json!({"type": "object", "properties": fields})),
            ..Default::default()
        };
        gate.check_tool_call_with(&params.to_string(), tool)
    };
    let params = |id: u32, arguments: serde_json::Value| {
        json!({
            "name": "read_customer",
            "arguments": arguments,
            "_meta": {"com.vouch-protocol/credential": sign(&boss, id)},
        })
    };
    // What the caller left out is filled in, for the check and for the tool.
    let decision = check(json!({"id": field}), params(7, json!({})));
    assert!(decision.allowed, "{decision:?}");
    assert_eq!(decision.arguments, Some(json!({"id": 7})));
    let mismatch = "credential does not match request";
    assert_refused(check(json!({"id": field}), params(8, json!({}))), mismatch);
    // The same name in other letters, and a name the tool does not take.
    let twice = params(7, json!({"id": 7, "ID": 8}));
    assert_refused(check(json!({"id": field}), twice), mismatch);
    let other = params(7, json!({"id": 7}));
    assert_refused(check(json!({"number": field}), other), mismatch);
    // A tool with a `credential` argument of its own cannot be guarded.
    let own = params(7, json!({"id": 7, "credential": "mine"}));
    let fields = json!({"id": field, "credential": {"type": "string"}});
    assert_refused(check(fields, own), "tool is not protected");
}

#[test]
fn an_answer_to_a_question_needs_a_new_credential() {
    let boss = agent();
    let gate = gate(rules(&boss));
    let credential = sign(&boss, 7);
    let mut params = json!({
        "name": "read_customer",
        "arguments": {"id": 7},
        "_meta": {"com.vouch-protocol/credential": credential},
    });
    let check = |params: &serde_json::Value| {
        let tool = ToolOptions {
            resource: Some("customers/{id}"),
            ..Default::default()
        };
        gate.check_tool_call_with(&params.to_string(), tool)
    };
    assert!(check(&params).allowed);
    let again = check(&params);
    assert!(again.detail.is_none());
    params["requestState"] = json!("the tool asked something");
    let later = check(&params);
    assert!(later.detail.is_some(), "{later:?}");
    assert_ne!(later.help, again.help);
    assert_refused(later, "credential already used");
}

#[test]
fn a_credential_that_has_ended_is_refused() {
    let boss = agent();
    let credential = sign(&boss, 7);
    let later = |seconds| {
        let clock = move || SystemTime::now() + Duration::from_secs(seconds);
        Guard::with_options(rules(&boss), options().clock(clock)).unwrap()
    };
    assert_refused(
        later(3600).check(&credential, &read(7)),
        "credential did not verify",
    );
    assert!(later(60).check(&credential, &read(7)).allowed);
}

#[test]
fn a_slow_fetch_never_gives_a_second_yes() {
    let shop = AgentIdentity::create_for_domain("shop.example.com").unwrap();
    let method = format!("{}#key-1", shop.did());
    let key = encode_ed25519_public(&shop.public_key()).unwrap();
    // The document publishes both keys, so the guard pins nothing.
    let ml_method = format!("{}#key-2", shop.did());
    let ml = encode_mldsa_public(&shop.mldsa_public_key().unwrap()).unwrap();
    let document = json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": shop.did(),
        "verificationMethod": [{
            "id": method, "type": "Multikey", "controller": shop.did(), "publicKeyMultibase": key,
        }, {
            "id": ml_method, "type": "Multikey", "controller": shop.did(), "publicKeyMultibase": ml,
        }],
        "assertionMethod": [method, ml_method],
    });
    // How far the server's clock is ahead, and how long the next fetch takes.
    let (ahead, slow) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (read_ahead, takes, moves) = (ahead.clone(), slow.clone(), ahead.clone());
    let clock =
        move || SystemTime::now() + Duration::from_secs(read_ahead.load(Ordering::SeqCst) as u64);
    let options = options().clock(clock).fetch_document(move |did| {
        assert_eq!(did, "did:web:shop.example.com");
        moves.fetch_add(takes.load(Ordering::SeqCst), Ordering::SeqCst);
        Ok(document.to_string())
    });
    let rules = Rules::new("crm").trusted_root(shop.did());
    let rules = rules.allow("read_customer", "customers/**").unwrap();
    let gate = Guard::with_options(rules, options).unwrap();
    let credential = sign(&shop, 7);
    assert!(gate.check(&credential, &read(7)).allowed);
    assert_refused(gate.check(&credential, &read(7)), "credential already used");
    // Well past the five minutes that the credential lasts.
    slow.store(3600, Ordering::SeqCst);
    assert_refused(
        gate.check(&credential, &read(7)),
        "credential did not verify",
    );
    assert_eq!(ahead.load(Ordering::SeqCst), 3600);
}

#[test]
fn a_slow_store_that_forgot_never_gives_a_second_yes() {
    /// A store that others share. It forgets a key that has ended, also while
    /// it is answering.
    struct Shared {
        held: MemoryReplayStore,
        ahead: Arc<AtomicUsize>,
        takes: Arc<AtomicUsize>,
    }
    impl ReplayStore for Shared {
        fn check_and_mark(&self, key: &str, until: f64, now: f64) -> Result<bool, BoxError> {
            let takes = self.takes.load(Ordering::SeqCst);
            self.ahead.fetch_add(takes, Ordering::SeqCst);
            self.held.check_and_mark(key, until, now + takes as f64)
        }
    }
    let (ahead, takes) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let store = Shared {
        held: MemoryReplayStore::new(),
        ahead: ahead.clone(),
        takes: takes.clone(),
    };
    let clock =
        move || SystemTime::now() + Duration::from_secs(ahead.load(Ordering::SeqCst) as u64);
    let boss = agent();
    let options = GuardOptions::new().replay_store(store).clock(clock);
    let gate = Guard::with_options(rules(&boss), options).unwrap();
    let credential = sign(&boss, 7);
    assert!(gate.check(&credential, &read(7)).allowed);
    // The store says "first use" here: the key ran out while it answered.
    takes.store(3600, Ordering::SeqCst);
    let decision = gate.check(&credential, &read(7));
    let note = "the credential ended while it was checked";
    assert_eq!(decision.note.as_deref(), Some(note));
    assert_refused(decision, "credential did not verify");
}

#[test]
fn a_store_that_fails_refuses() {
    struct Broken;
    impl ReplayStore for Broken {
        fn check_and_mark(&self, _: &str, _: f64, _: f64) -> Result<bool, BoxError> {
            Err("no answer".into())
        }
    }
    let boss = agent();
    let gate = Guard::with_options(rules(&boss), GuardOptions::new().replay_store(Broken));
    let decision = gate.unwrap().check(&sign(&boss, 7), &read(7));
    assert_eq!(decision.detail.as_deref(), Some("replay store unavailable"));
    assert_refused(decision, "credential did not verify");
}

#[test]
fn one_of_a_hundred_callers_gets_a_yes() {
    let boss = agent();
    let gate = gate(rules(&boss));
    let credential = sign(&boss, 7);
    let allowed = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..100 {
            scope.spawn(|| {
                if gate.check(&credential, &read(7)).allowed {
                    allowed.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    assert_eq!(allowed.load(Ordering::SeqCst), 1);
}

#[test]
fn two_guards_share_what_was_used() {
    let boss = agent();
    let credential = sign(&boss, 7);
    let guards = [rules(&boss), rules(&boss)].map(|rules| Guard::new(rules).unwrap());
    assert!(guards[0].check(&credential, &read(7)).allowed);
    assert!(!guards[1].check(&credential, &read(7)).allowed);
}

/// A folder of its own, gone afterwards.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("vouch-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Folder(path)
    }

    fn write(&self, name: &str, text: &str, mode: u32) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let _ = mode;
        path
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_policy_file_works_as_the_rules_do() {
    let folder = Folder::new("file");
    let boss = agent();
    let text = rules(&boss).to_json();
    let file = folder.write("vouch-policy.json", &text, 0o600);
    let guard = Guard::with_options(Policy::load_file(&file).unwrap(), options()).unwrap();
    assert!(guard.check(&sign(&boss, 7), &read(7)).allowed);

    // From the next call on, `vouch revoke` counts.
    let list = json!({"version": 1, "revoked": [{"did": boss.did()}]});
    folder.write("vouch-revoked.json", &list.to_string(), 0o600);
    assert_refused(guard.check(&sign(&boss, 7), &read(7)), "credential revoked");
    folder.write("vouch-revoked.json", "not a list", 0o600);
    assert_refused(
        guard.check(&sign(&boss, 7), &read(7)),
        "revocation status unavailable",
    );
    // A guard does not start on such a list.
    let policy = Policy::load_file(&file).unwrap();
    assert!(Guard::with_options(policy, options()).is_err());

    #[cfg(unix)]
    {
        folder.write("vouch-policy.json", &text, 0o666);
        let error = Policy::load_file(&file).unwrap_err().to_string();
        assert!(error.contains("changed by other users"), "{error}");
    }
}

/// A folder where `current/../shared` is not `shared`: `current` is a link to
/// `releases/v1`, so it is `releases/shared`. Both hold the policy, and only
/// the real one has a revoked list.
#[cfg(unix)]
fn linked_folder(name: &str, policy: &str, revoked: &str) -> Folder {
    let folder = Folder::new(name);
    for inside in ["releases/v1", "releases/shared", "shared"] {
        std::fs::create_dir_all(folder.0.join(inside)).unwrap();
    }
    std::os::unix::fs::symlink("releases/v1", folder.0.join("current")).unwrap();
    folder.write("releases/shared/vouch-policy.json", policy, 0o600);
    folder.write("releases/shared/vouch-revoked.json", revoked, 0o600);
    folder.write("shared/vouch-policy.json", policy, 0o600);
    folder
}

#[cfg(unix)]
const LINKED: &str = "current/../shared/vouch-policy.json";

#[cfg(unix)]
#[test]
fn a_revoked_agent_stays_out_when_the_policy_path_goes_through_a_link() {
    let (boss, other) = (agent(), agent());
    let rules = trusting("crm", &[&boss, &other]);
    let rules = rules.allow("read_customer", "customers/**").unwrap();
    let list = json!({"version": 1, "revoked": [{"did": boss.did()}]});
    let folder = linked_folder("linked", &rules.to_json(), &list.to_string());
    let policy = Policy::load_file(folder.0.join(LINKED)).unwrap();
    let guard = Guard::with_options(policy, options()).unwrap();
    assert_refused(guard.check(&sign(&boss, 7), &read(7)), "credential revoked");
    assert!(guard.check(&sign(&other, 7), &read(7)).allowed);
}

#[test]
fn a_policy_with_a_mistake_is_an_error() {
    for text in [
        "",
        "{",
        "null",
        "[]",
        "{}",
        r#"{"version": 2}"#,
        r#"{"version": 1, "version": 1}"#,
        r#"{"version": 1, "trusts": {}}"#,
        r#"{"version": 1, "trust": {"roots": "nobody"}}"#,
    ] {
        assert!(Policy::from_json(text).is_err(), "{text}");
        assert!(Rules::from_json(text).is_err(), "{text}");
    }
}

#[test]
fn the_rules_alone_can_be_asked() {
    let boss = agent();
    let policy = Policy::try_from(rules(&boss)).unwrap();
    let ask = |action, resource| policy.check_rules(boss.did(), action, "crm", resource, Some(&[]));
    assert!(ask("read_customer", "customers/7").allow);
    assert_eq!(
        ask("read_customer", "salaries/7").reason,
        "resource outside scope"
    );
    assert!(!ask("erase_customer", "customers/7").allow);
}

/// The environment belongs to the whole program, so this test runs itself
/// again in one of its own.
#[test]
fn the_environment_names_the_policy_and_the_store() {
    if let Some(want) = std::env::var_os("VOUCH_SDK_TEST") {
        let loaded = Policy::load()
            .and_then(Guard::new)
            .map(|_| "a guard".to_string());
        let got = loaded.unwrap_or_else(|e| e.to_string());
        assert!(got.contains(want.to_str().unwrap()), "{got}");
        return;
    }
    let folder = Folder::new("env");
    let text = rules(&agent()).to_json();
    let named = folder.write("mine.json", &text, 0o600);
    let empty = folder.0.join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    let run = |want: &str, at: &PathBuf, set: &[(&str, &str)]| {
        let done = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_environment_names_the_policy_and_the_store"])
            .current_dir(at)
            .env_remove("VOUCH_POLICY")
            .env_remove("VOUCH_REPLAY_STORE")
            .env("VOUCH_SDK_TEST", want)
            .envs(set.iter().copied())
            .output()
            .unwrap();
        assert!(
            done.status.success(),
            "{}",
            String::from_utf8_lossy(&done.stdout)
        );
    };
    let named = named.to_str().unwrap();
    run("no policy file", &empty, &[]);
    run("a guard", &empty, &[("VOUCH_POLICY", named)]);
    run(
        "there is no such file",
        &empty,
        &[("VOUCH_POLICY", "gone.json")],
    );
    folder.write("empty/vouch-policy.json", &text, 0o600);
    run("a guard", &empty, &[]);
    // A name that leads nowhere never falls back to the one that is there.
    run(
        "there is no such file",
        &empty,
        &[("VOUCH_POLICY", "gone.json")],
    );
    let shared = ("VOUCH_REPLAY_STORE", "redis://cache.example.com");
    run("replay_store(store)", &empty, &[shared]);
    #[cfg(unix)]
    {
        // The list beside the real file is found, so its mistake is too.
        let linked = linked_folder("env-linked", &text, "not a list");
        run("revoked list", &linked.0, &[("VOUCH_POLICY", LINKED)]);
        run(
            "a guard",
            &linked.0,
            &[("VOUCH_POLICY", "shared/vouch-policy.json")],
        );
    }
}
