//! Capabilities with caveats, through `vouch_reasoning_rules` as every
//! binding calls it.
//!
//! The tests attack the rules: changed links, the wrong key, a revoked link,
//! a child that widens or drops what it was given, numbers no reader can hold
//! exactly, and answers from the host that do not make sense. None of them may
//! end in a yes.
//!
//! With VOUCH_CAPABILITY_CASES set to a file of cases made from Python (see
//! the lane's private probes), `python_cases_match` checks the core gives
//! Python's answer to each.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Map, Value};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::reasoning_json::rules_json_text;

const NOW: &str = "2026-07-01T12:00:05Z";
const START: &str = "2026-07-01T12:00:00Z";

fn call(request: &Value) -> Result<Value, String> {
    rules_json_text(request.to_string()).map_err(|e| e.to_string())
}

fn pair(n: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(&[n; 32])
}

fn did(n: u8) -> String {
    pair(n).did_key()
}

fn seed(n: u8) -> String {
    STANDARD.encode([n; 32])
}

/// Whether an answer holds a yes a wrapper could act on.
fn says_yes(value: &Value) -> bool {
    match value {
        Value::Object(m) => m.iter().any(|(k, v)| {
            (["ok", "valid", "allow", "allowed", "accepted", "verified"].contains(&k.as_str())
                && v == &json!(true))
                || says_yes(v)
        }),
        Value::Array(a) => a.iter().any(says_yes),
        _ => false,
    }
}

struct Link {
    signer: u8,
    to: String,
    attenuation: Value,
    caveats: Vec<Value>,
    parent: Option<String>,
    id: String,
    valid_from: String,
    valid_seconds: i64,
}

impl Link {
    fn new(signer: u8, to: &str) -> Self {
        Link {
            signer,
            to: to.into(),
            attenuation: json!({}),
            caveats: Vec::new(),
            parent: None,
            id: format!("urn:cap:{signer}"),
            valid_from: START.into(),
            valid_seconds: 3600,
        }
    }
    fn grants(mut self, attenuation: Value) -> Self {
        self.attenuation = attenuation;
        self
    }
    fn caveat(mut self, caveat: Value) -> Self {
        self.caveats.push(caveat);
        self
    }
    fn under(mut self, parent: &str) -> Self {
        self.parent = Some(parent.into());
        self
    }
    fn request(&self) -> Value {
        let mut request = json!({
            "fn": "buildCapability",
            "signer": {"did": did(self.signer), "seed": seed(self.signer)},
            "to": self.to,
            "attenuation": self.attenuation.to_string(),
            "credentialId": self.id,
            "validFrom": self.valid_from,
            "validSeconds": self.valid_seconds,
            "now": NOW,
        });
        if !self.caveats.is_empty() {
            request["caveats"] = json!(self
                .caveats
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>());
        }
        if let Some(parent) = &self.parent {
            request["parent"] = json!(parent);
        }
        request
    }
    fn build(&self) -> String {
        let out = call(&self.request()).expect("a link");
        assert_eq!(out["signed"], json!(true));
        out["credential"].as_str().unwrap().to_string()
    }
}

/// Sign a link again with `signer`, after a change, so the signature holds
/// and only the rules can refuse it.
fn resign(link: &Value, signer: u8) -> String {
    let mut unsigned = link.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    let vm = vouch_core::verification_method::ed25519_method(&did(signer));
    let options = vouch_core::data_integrity::BuildProofOptions::new(vm, NOW);
    let signed = vouch_core::data_integrity::sign(&unsigned, &[signer; 32], &options).unwrap();
    signed.to_string()
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

/// What the host answers, and what the core asked on the way.
#[derive(Default)]
struct Host {
    keys: Map<String, Value>,
    revoked: Vec<String>,
    asked_keys: Vec<String>,
    asked_revoked: Vec<String>,
}

impl Host {
    fn verify(&mut self, mut request: Value) -> Result<Value, String> {
        let mut keys = Map::new();
        let mut revoked = Map::new();
        for _ in 0..64 {
            request["answers"] = json!({"keys": keys, "revoked": revoked});
            let out = call(&request)?;
            let Some(ask) = out.get("ask") else {
                return Ok(out);
            };
            assert!(!says_yes(&out), "{out}");
            let dids = ask["keys"].as_array().unwrap();
            let ids = ask["revoked"].as_array().unwrap();
            assert!(!dids.is_empty() || !ids.is_empty(), "an empty ask: {out}");
            for d in dids {
                let d = d.as_str().unwrap();
                assert!(!keys.contains_key(d), "asked again for the key of {d}");
                self.asked_keys.push(d.into());
                keys.insert(d.into(), self.keys.get(d).cloned().unwrap_or(Value::Null));
            }
            for id in ids {
                let id = id.as_str().unwrap();
                assert!(!revoked.contains_key(id), "asked again about {id}");
                self.asked_revoked.push(id.into());
                revoked.insert(id.into(), json!(self.revoked.iter().any(|r| r == id)));
            }
        }
        panic!("more than 64 rounds");
    }
}

fn verify_request(chain: &[String], context: Value, root: &str) -> Value {
    json!({
        "fn": "verifyCapability",
        "chain": chain,
        "context": context.to_string(),
        "now": NOW,
        "trustedRoot": root,
    })
}

/// The answer's reason, after checking `allowed` agrees with it.
fn reason(out: &Value) -> Option<String> {
    let reason = out["reason"].as_str().map(String::from);
    assert_eq!(out["allowed"], json!(reason.is_none()), "{out}");
    reason
}

fn check(chain: &[String], context: Value) -> Option<String> {
    let out = Host::default()
        .verify(verify_request(chain, context, &did(1)))
        .unwrap();
    reason(&out)
}

/// Root 1 lets 2 read and write customers, never above 200. 2 lets 3 read,
/// at most 3 calls. 3 lets 4 read customer 7.
fn three_links() -> Vec<String> {
    let root = Link::new(1, &did(2))
        .grants(json!({"action": ["read", "write"], "resource": "customers"}))
        .caveat(json!({"id": "cap200", "type": "value_ceiling", "params": {"field": "amount", "max": 200}}))
        .build();
    let middle = Link::new(2, &did(3))
        .grants(json!({"action": "read"}))
        .caveat(json!({"id": "rate", "type": "rate_limit", "params": {"count_field": "recentCount", "max_count": 3}}))
        .under(&root)
        .build();
    let leaf = Link::new(3, &did(4))
        .grants(json!({"resource": "customers/7"}))
        .under(&middle)
        .build();
    vec![root, middle, leaf]
}

fn good_facts() -> Value {
    json!({"action": "read", "resource": "customers/7", "amount": 150, "recentCount": 1})
}

// ---------------------------------------------------------------------------
// A good chain, and how the host is asked
// ---------------------------------------------------------------------------

#[test]
fn a_chain_of_three_holds_and_every_caveat_binds_below() {
    let chain = three_links();
    assert_eq!(check(&chain, good_facts()), None);
    let mut facts = good_facts();
    facts["amount"] = json!(201);
    assert_eq!(
        check(&chain, facts).as_deref(),
        Some("caveat_denied:cap200")
    );
    let mut facts = good_facts();
    facts["recentCount"] = json!(3);
    assert_eq!(check(&chain, facts).as_deref(), Some("caveat_denied:rate"));
    let mut facts = good_facts();
    facts["action"] = json!("write");
    assert_eq!(
        check(&chain, facts).as_deref(),
        Some("outside_capability:action")
    );
    let mut facts = good_facts();
    facts["resource"] = json!("customers/8");
    assert_eq!(
        check(&chain, facts).as_deref(),
        Some("outside_capability:resource")
    );
    let mut facts = good_facts();
    facts.as_object_mut().unwrap().remove("resource");
    assert_eq!(
        check(&chain, facts).as_deref(),
        Some("context_missing:resource")
    );
    let mut facts = good_facts();
    facts["resource"] = json!("customers/7/../8");
    assert_eq!(
        check(&chain, facts).as_deref(),
        Some("outside_capability:resource")
    );
}

#[test]
fn the_host_is_asked_one_step_at_a_time() {
    let chain = three_links();
    let mut host = Host::default();
    let out = host
        .verify(verify_request(&chain, good_facts(), &did(1)))
        .unwrap();
    assert_eq!(reason(&out), None);
    assert_eq!(host.asked_keys, vec![did(1), did(2), did(3)]);
    assert_eq!(
        host.asked_revoked,
        vec![
            "urn:cap:1".to_string(),
            did(1),
            did(2),
            "urn:cap:2".into(),
            did(3),
            "urn:cap:3".into(),
            did(4),
        ]
    );
    // The first call asks for the first issuer's key only.
    let first = call(&verify_request(&chain, good_facts(), &did(1))).unwrap();
    assert_eq!(first, json!({"ask": {"keys": [did(1)], "revoked": []}}));
}

#[test]
fn nothing_is_asked_for_a_chain_that_does_not_start_at_a_trusted_root() {
    let chain = three_links();
    for (root, want) in [
        (json!(did(9)), "unrooted_capability"),
        (
            json!([]),
            "the chain's starting point is not trusted: pass trusted roots",
        ),
        (json!("a.example"), "unrooted_capability"),
    ] {
        let mut request = verify_request(&chain, good_facts(), "x");
        request["trustedRoot"] = root;
        let out = call(&request).unwrap();
        assert_eq!(out, json!({"allowed": false, "reason": want}));
    }
    let mut request = verify_request(&chain, good_facts(), "x");
    request.as_object_mut().unwrap().remove("trustedRoot");
    let out = call(&request).unwrap();
    assert_eq!(reason(&out).as_deref(), Some(REASON_UNTRUSTED));
    // A link out of order: refused from the fields alone.
    let swapped = vec![chain[0].clone(), chain[2].clone(), chain[1].clone()];
    let out = call(&verify_request(&swapped, good_facts(), &did(1))).unwrap();
    assert_eq!(reason(&out).as_deref(), Some("not_delegatee"));
}

const REASON_UNTRUSTED: &str = "the chain's starting point is not trusted: pass trusted roots";

#[test]
fn a_forged_first_link_stops_before_anyone_else_is_looked_up() {
    let chain = three_links();
    // Signed by 9, naming 1 as its issuer.
    let mut forged = parse(&chain[0]);
    forged["credentialSubject"]["to"] = json!("did:web:inside.example");
    let mut forged = parse(&resign(&forged, 9));
    forged["proof"]["verificationMethod"] =
        json!(vouch_core::verification_method::ed25519_method(&did(1)));
    let mut next = parse(&chain[1]);
    next["issuer"] = json!("did:web:inside.example");
    let forged_chain = vec![forged.to_string(), next.to_string()];
    let mut host = Host::default();
    let out = host
        .verify(verify_request(&forged_chain, good_facts(), &did(1)))
        .unwrap();
    assert_eq!(reason(&out).as_deref(), Some("invalid_link_proof"));
    assert_eq!(host.asked_keys, vec![did(1)]);
    assert!(host.asked_revoked.is_empty());
}

// ---------------------------------------------------------------------------
// Changed links
// ---------------------------------------------------------------------------

#[test]
fn a_changed_link_is_refused() {
    let chain = three_links();
    for (i, path, value) in [
        (0, "/credentialSubject/caveats/0/params/max", json!(2000)),
        (0, "/credentialSubject/attenuation/action", json!("delete")),
        (1, "/credentialSubject/caveats", json!([])),
        (2, "/validUntil", json!("2027-01-01T00:00:00Z")),
        (2, "/credentialSubject/to", json!(did(9))),
        (1, "/proof/created", json!("2026-07-01T12:00:06Z")),
        (0, "/proof/proofValue", json!("z1111")),
    ] {
        let mut changed = chain.clone();
        let mut link = parse(&changed[i]);
        *link.pointer_mut(path).unwrap() = value;
        changed[i] = link.to_string();
        let got = check(&changed, good_facts());
        assert_eq!(got.as_deref(), Some("invalid_link_proof"), "{path}");
    }
}

#[test]
fn any_one_changed_byte_in_a_link_is_never_a_yes() {
    let chain = three_links();
    let mut tried = 0;
    for i in 0..chain.len() {
        let bytes = chain[i].as_bytes();
        for at in (0..bytes.len()).step_by(11) {
            let b = bytes[at];
            let swap = match b {
                b'a'..=b'y' | b'A'..=b'Y' | b'0'..=b'8' => b + 1,
                b'z' | b'Z' | b'9' => b - 1,
                _ => continue,
            };
            let mut changed = bytes.to_vec();
            changed[at] = swap;
            let mut links = chain.clone();
            links[i] = String::from_utf8(changed).unwrap();
            let request = verify_request(&links, good_facts(), &did(1));
            if let Ok(out) = Host::default().verify(request) {
                assert!(!says_yes(&out), "link {i} byte {at}: {out}");
            }
            tried += 1;
        }
    }
    assert!(tried > 100);
}

#[test]
fn a_child_cannot_widen_or_drop_what_it_was_given() {
    let root_text = Link::new(1, &did(2))
        .grants(json!({"action": "read", "resource": "customers"}))
        .caveat(
            json!({"id": "cap", "type": "value_ceiling", "params": {"field": "amount", "max": 10}}),
        )
        .build();
    let root = parse(&root_text);
    // Wider action, signed by the right key.
    let wider = Link::new(2, &did(3))
        .grants(json!({"action": ["read", "write"]}))
        .under(&root_text)
        .build();
    assert_eq!(
        check(
            &[root_text.clone(), wider],
            json!({"action": "read", "resource": "customers", "amount": 1})
        )
        .as_deref(),
        Some("scope_exceeds_parent:action")
    );
    let outside = Link::new(2, &did(3))
        .grants(json!({"resource": "orders"}))
        .under(&root_text)
        .build();
    assert_eq!(
        check(
            &[root_text.clone(), outside],
            json!({"action": "read", "resource": "orders", "amount": 1})
        )
        .as_deref(),
        Some("scope_exceeds_parent:resource")
    );
    // The child alone, without the link that carries the caveat.
    let child = Link::new(2, &did(3)).under(&root_text).build();
    let alone = Host::default()
        .verify(verify_request(
            &[child.clone()],
            json!({"amount": 50}),
            &did(1),
        ))
        .unwrap();
    assert_eq!(reason(&alone).as_deref(), Some("unrooted_capability"));
    // Under another parent of the same issuer: the digest does not match.
    let mut other_root = root.clone();
    other_root["credentialSubject"]["caveats"] = json!([]);
    let other_root = resign(&other_root, 1);
    assert_eq!(
        check(
            &[other_root, child.clone()],
            json!({"action": "read", "resource": "customers", "amount": 50})
        )
        .as_deref(),
        Some("broken_chain")
    );
    // A null bound is never "no bound".
    let mut nulled = parse(&child);
    nulled["credentialSubject"]["attenuation"] = json!({"action": null});
    let nulled = resign(&nulled, 2);
    assert_eq!(
        check(
            &[root_text.clone(), nulled],
            json!({"action": "read", "resource": "customers", "amount": 5})
        )
        .as_deref(),
        Some("scope_exceeds_parent:action")
    );
    // And the good pair holds, with the root's caveat in force.
    assert_eq!(
        check(
            &[root_text.clone(), child.clone()],
            json!({"action": "read", "resource": "customers", "amount": 5})
        ),
        None
    );
    assert_eq!(
        check(
            &[root_text, child],
            json!({"action": "read", "resource": "customers", "amount": 11})
        )
        .as_deref(),
        Some("caveat_denied:cap")
    );
}

// ---------------------------------------------------------------------------
// Keys and revocation from the host
// ---------------------------------------------------------------------------

#[test]
fn the_wrong_key_or_a_failed_lookup_refuses() {
    let chain = three_links();
    let x = URL_SAFE_NO_PAD.encode(pair(2).public_key());
    for (answer, want) in [
        (json!(pair(9).public_multikey()), Some("invalid_link_proof")),
        (json!(false), Some("invalid_link_proof")),
        (json!(5), Some("invalid_link_proof")),
        (json!("not a key"), Some("invalid_link_proof")),
        (
            json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(pair(9).public_key())}),
            Some("invalid_link_proof"),
        ),
        (json!(null), None),
        (json!(pair(2).public_multikey()), None),
        (json!({"kty": "OKP", "crv": "Ed25519", "x": x}), None),
        (
            json!(json!({"kty": "OKP", "crv": "Ed25519", "x": x}).to_string()),
            None,
        ),
    ] {
        let mut host = Host::default();
        host.keys.insert(did(2), answer.clone());
        let out = host
            .verify(verify_request(&chain, good_facts(), &did(1)))
            .unwrap();
        assert_eq!(reason(&out).as_deref(), want, "{answer}");
    }
}

#[test]
fn a_did_web_issuer_needs_its_key_from_the_host() {
    let web = "did:web:a.example";
    let root = parse(&Link::new(1, web).grants(json!({"action": "read"})).build());
    let mut request = json!({
        "fn": "buildCapability",
        "signer": {"did": web, "seed": seed(5)},
        "to": did(3),
        "attenuation": "{}",
        "parent": root.to_string(),
        "credentialId": "urn:cap:web",
        "now": NOW,
        "validFrom": START,
    });
    let child = call(&request).unwrap()["credential"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        parse(&child)["proof"]["verificationMethod"],
        json!("did:web:a.example#key-1")
    );
    let chain = vec![root.to_string(), child];
    let facts = json!({"action": "read"});
    let none = Host::default()
        .verify(verify_request(&chain, facts.clone(), &did(1)))
        .unwrap();
    assert_eq!(reason(&none).as_deref(), Some("invalid_link_proof"));
    let mut host = Host::default();
    host.keys
        .insert(web.into(), json!(pair(5).public_multikey()));
    let out = host
        .verify(verify_request(&chain, facts.clone(), &did(1)))
        .unwrap();
    assert_eq!(reason(&out), None);
    // A domain root stands for its did:web.
    let mut host = Host::default();
    host.keys
        .insert(web.into(), json!(pair(5).public_multikey()));
    request["parent"] = Value::Null;
    let alone = call(&request).unwrap()["credential"]
        .as_str()
        .unwrap()
        .to_string();
    let out = host
        .verify(verify_request(&[alone], facts, "a.example"))
        .unwrap();
    assert_eq!(reason(&out), None);
}

#[test]
fn a_revoked_link_issuer_or_delegatee_is_refused() {
    let chain = three_links();
    for id in ["urn:cap:2", &did(2), &did(4)] {
        let mut host = Host::default();
        host.revoked.push(id.to_string());
        let out = host
            .verify(verify_request(&chain, good_facts(), &did(1)))
            .unwrap();
        assert_eq!(reason(&out).as_deref(), Some("capability_revoked"), "{id}");
    }
    // An answer that is not true or false is an error, never a yes.
    for answer in [json!(null), json!("no"), json!(0), json!([])] {
        let mut request = verify_request(&chain, good_facts(), &did(1));
        request["answers"] = json!({
            "keys": {did(1): null, did(2): null, did(3): null},
            "revoked": {"urn:cap:1": answer},
        });
        assert!(call(&request).is_err(), "{answer}");
    }
    // A revoked id that comes first wins over a fault found later.
    let mut broken = chain.clone();
    let mut leaf = parse(&broken[2]);
    leaf["credentialSubject"]["parent"]["digest"] = json!("u0");
    broken[2] = resign(&leaf, 3);
    let mut host = Host::default();
    host.revoked.push("urn:cap:1".into());
    let out = host
        .verify(verify_request(&broken, good_facts(), &did(1)))
        .unwrap();
    assert_eq!(reason(&out).as_deref(), Some("capability_revoked"));
    let out = Host::default()
        .verify(verify_request(&broken, good_facts(), &did(1)))
        .unwrap();
    assert_eq!(reason(&out).as_deref(), Some("broken_chain"));
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

#[test]
fn a_link_outside_its_window_is_refused_with_the_skew_at_each_edge() {
    let chain = three_links();
    for (now, skew, want) in [
        ("2026-07-01T13:00:30Z", 30, None),
        (
            "2026-07-01T13:00:30.000000001Z",
            30,
            Some("capability_expired"),
        ),
        ("2026-07-01T13:00:01Z", 0, Some("capability_expired")),
        ("2026-07-01T11:59:30Z", 30, None),
        ("2026-07-01T11:59:29Z", 30, Some("capability_not_yet_valid")),
        ("2026-07-01T11:59:59Z", 0, Some("capability_not_yet_valid")),
    ] {
        let mut request = verify_request(&chain, good_facts(), &did(1));
        request["now"] = json!(now);
        request["clockSkewSeconds"] = json!(skew);
        let out = Host::default().verify(request).unwrap();
        assert_eq!(reason(&out).as_deref(), want, "{now} {skew}");
    }
    for skew in [json!(-1), json!(121), json!(true), json!("30"), json!(1.5)] {
        let mut request = verify_request(&chain, good_facts(), &did(1));
        request["clockSkewSeconds"] = skew.clone();
        assert!(call(&request).is_err(), "{skew}");
    }
    for now in [
        json!("yesterday"),
        json!(null),
        json!(5),
        json!("2026-07-01T12:00:05"),
    ] {
        let mut request = verify_request(&chain, good_facts(), &did(1));
        request["now"] = now.clone();
        assert!(call(&request).is_err(), "{now}");
    }
}

#[test]
fn a_proof_that_expired_or_names_another_key_is_refused() {
    let chain = three_links();
    for (member, value, want) in [
        ("expires", json!("2026-07-01T12:00:00Z"), None),
        (
            "expires",
            json!("2026-07-01T11:59:34Z"),
            Some("invalid_link_proof"),
        ),
        ("expires", json!(null), None),
        ("expires", json!(5), Some("invalid_link_proof")),
        ("created", json!("bad"), Some("invalid_link_proof")),
        (
            "proofPurpose",
            json!("authentication"),
            Some("invalid_link_proof"),
        ),
        (
            "verificationMethod",
            json!(format!("{}#other", did(3))),
            Some("invalid_link_proof"),
        ),
        (
            "verificationMethod",
            json!(format!("{}#key-1", did(3))),
            None,
        ),
    ] {
        // The last link, signed with the change, so only the proof rules can
        // refuse. A change to a middle link would break the next link's parent.
        let link = parse(&chain[2]);
        let mut unsigned = link.clone();
        unsigned.as_object_mut().unwrap().remove("proof");
        let mut proof = link["proof"].as_object().unwrap().clone();
        proof.remove("proofValue");
        proof.insert(member.into(), value.clone());
        let data = vouch_core::data_integrity::hash_data(&unsigned, &proof).unwrap();
        let signature = pair(3).sign(&data);
        proof.insert(
            "proofValue".into(),
            json!(format!("z{}", bs58::encode(signature).into_string())),
        );
        unsigned["proof"] = Value::Object(proof);
        let mut changed = chain.clone();
        changed[2] = unsigned.to_string();
        assert_eq!(
            check(&changed, good_facts()).as_deref(),
            want,
            "{member} {value}"
        );
    }
}

// ---------------------------------------------------------------------------
// Text that cannot be read exactly
// ---------------------------------------------------------------------------

#[test]
fn numbers_and_names_no_reader_can_hold_exactly_are_refused() {
    let chain = three_links();
    // In a link: a name twice, or a whole number past 64 bits.
    let twice = chain[2].replacen("{", "{\"issuer\":\"x\",", 1);
    let huge = chain[2].replacen("{", "{\"n\":100000000000000000001,", 1);
    for bad in [twice, huge, "{".into(), "NaN".into()] {
        let out = call(&verify_request(
            &[chain[0].clone(), chain[1].clone(), bad.clone()],
            good_facts(),
            &did(1),
        ))
        .unwrap();
        assert_eq!(
            out,
            json!({"allowed": false, "reason": "capability_malformed"}),
            "{bad:.60}"
        );
    }
    // In the facts, a caveat or a new link: an error.
    let mut request = verify_request(&chain, good_facts(), &did(1));
    request["context"] = json!("{\"amount\":100000000000000000001}");
    assert!(call(&request).is_err());
    request["context"] = json!("{\"amount\":1,\"amount\":2}");
    assert!(call(&request).is_err());
    request["context"] = json!({"amount": 1});
    assert!(call(&request).is_err(), "facts must be text");
    let caveat =
        r#"{"type":"value_ceiling","params":{"field":"amount","max":100000000000000000001}}"#;
    assert!(call(&json!({"fn": "evaluateCaveat", "caveat": caveat, "context": "{}"})).is_err());
    let mut build = Link::new(1, &did(2)).request();
    build["caveats"] = json!([caveat]);
    assert!(call(&build).is_err());
    let mut build = Link::new(1, &did(2)).request();
    build["attenuation"] = json!("{\"policy\":{\"maxSpend\":18446744073709551616}}");
    assert!(call(&build).is_err());
    // 64-bit edges still read.
    let edge = r#"{"type":"value_ceiling","params":{"field":"amount","max":18446744073709551615}}"#;
    let out = call(&json!({"fn": "evaluateCaveat", "caveat": edge, "context": "{\"amount\":-9223372036854775808}"})).unwrap();
    assert_eq!(out, json!({"allowed": true, "reason": null}));
}

#[test]
fn a_request_the_rule_does_not_know_is_refused() {
    let chain = three_links();
    let mut request = verify_request(&chain, good_facts(), &did(1));
    request["trustedRoots"] = json!([did(1)]);
    assert!(call(&request).is_err(), "both spellings");
    let mut request = verify_request(&chain, good_facts(), &did(1));
    request["trustedroot"] = json!(did(1));
    assert!(call(&request).is_err(), "an unknown member");
    for bad in [
        json!("not a domain name"),
        json!(5),
        json!([5]),
        json!({did(1): null}),
    ] {
        let mut request = verify_request(&chain, good_facts(), &did(1));
        request["trustedRoot"] = bad.clone();
        assert!(call(&request).is_err(), "{bad}");
    }
    for bad in [
        json!([]),
        json!(chain[0]),
        json!([parse(&chain[0])]),
        json!(null),
    ] {
        let mut request = verify_request(&chain, good_facts(), &did(1));
        request["chain"] = bad.clone();
        assert!(call(&request).is_err(), "{bad:.60}");
    }
    for bad in [json!(1.5), json!(true), json!("3")] {
        let mut request = verify_request(&chain, good_facts(), &did(1));
        request["maxCaveats"] = bad.clone();
        assert!(call(&request).is_err(), "{bad}");
    }
    for bad in [
        json!([]),
        json!({"keys": []}),
        json!({"keys": {}, "other": {}}),
    ] {
        let mut request = verify_request(&chain, good_facts(), &did(1));
        request["answers"] = bad.clone();
        assert!(call(&request).is_err(), "{bad}");
    }
    let mut request = verify_request(&chain, good_facts(), &did(1));
    request["context"] = json!("[1]");
    assert!(call(&request).is_err());
    // The plural spelling alone works, and so does rootIssuer.
    let mut request = verify_request(&chain, good_facts(), &did(1));
    request.as_object_mut().unwrap().remove("trustedRoot");
    request["trustedRoots"] = json!([did(9), did(1)]);
    assert_eq!(
        reason(&Host::default().verify(request.clone()).unwrap()),
        None
    );
    request.as_object_mut().unwrap().remove("trustedRoots");
    request["rootIssuer"] = json!(did(1));
    assert_eq!(reason(&Host::default().verify(request).unwrap()), None);
}

#[test]
fn the_caveat_count_can_be_limited() {
    let chain = three_links();
    for (max, want) in [
        (json!(2), None),
        (json!(1), Some("verifier_budget_exceeded")),
        (json!(-1), Some("verifier_budget_exceeded")),
        (json!(null), None),
    ] {
        let mut request = verify_request(&chain, good_facts(), &did(1));
        request["maxCaveats"] = max.clone();
        let out = Host::default().verify(request).unwrap();
        assert_eq!(reason(&out).as_deref(), want, "{max}");
    }
}

// ---------------------------------------------------------------------------
// Making links
// ---------------------------------------------------------------------------

#[test]
fn a_new_link_is_shaped_as_python_shapes_it() {
    let text = Link::new(1, &did(2))
        .grants(json!({"action": "read"}))
        .caveat(json!({"id": "c", "type": "flag_true", "params": {"field": "shipped"}}))
        .build();
    let link = parse(&text);
    let names: Vec<&String> = link.as_object().unwrap().keys().collect();
    assert_eq!(
        names,
        [
            "@context",
            "type",
            "id",
            "issuer",
            "validFrom",
            "validUntil",
            "credentialSubject",
            "proof"
        ]
    );
    assert_eq!(link["validFrom"], json!(START));
    assert_eq!(link["validUntil"], json!("2026-07-01T13:00:00Z"));
    assert_eq!(link["proof"]["created"], json!(NOW));
    assert_eq!(
        link["proof"]["verificationMethod"],
        json!(vouch_core::verification_method::ed25519_method(&did(1)))
    );
    let subject: Vec<&String> = link["credentialSubject"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(subject, ["to", "attenuation", "caveats"]);
    assert!(vouch_core::proof_json::verify_eddsa(&link, &pair(1).public_key()).unwrap());

    // A child is cut to fit inside its parent.
    let mut child = Link::new(2, &did(3)).under(&text);
    child.valid_from = "2026-07-01T11:00:00.75Z".into();
    child.valid_seconds = 86400;
    let child = parse(&child.build());
    assert_eq!(child["validFrom"], json!(START));
    assert_eq!(child["validUntil"], json!("2026-07-01T13:00:00Z"));
    assert_eq!(
        child["credentialSubject"]["parent"]["id"],
        json!("urn:cap:1")
    );

    // No id given: a fresh one each time.
    let mut request = Link::new(1, &did(2)).request();
    request["credentialId"] = json!("");
    let a = parse(call(&request).unwrap()["credential"].as_str().unwrap());
    let b = parse(call(&request).unwrap()["credential"].as_str().unwrap());
    assert!(a["id"].as_str().unwrap().starts_with("urn:uuid:"));
    assert_ne!(a["id"], b["id"]);
}

#[test]
fn a_link_with_no_seed_has_no_proof_and_never_verifies() {
    let mut request = Link::new(1, &did(2)).request();
    request["signer"] = json!({"did": did(1)});
    let out = call(&request).unwrap();
    assert_eq!(out["signed"], json!(false));
    let text = out["credential"].as_str().unwrap().to_string();
    assert!(parse(&text).get("proof").is_none());
    let got = Host::default()
        .verify(verify_request(&[text], json!({}), &did(1)))
        .unwrap();
    assert_eq!(reason(&got).as_deref(), Some("invalid_link_proof"));
}

#[test]
fn a_link_that_cannot_be_made_is_an_error() {
    let parent = Link::new(1, &did(2)).build();
    let mut expired_parent = parse(&parent);
    expired_parent["validUntil"] = json!("2026-07-01T12:00:00Z");
    let mut no_window = parse(&parent);
    no_window.as_object_mut().unwrap().remove("validUntil");
    let cases: Vec<(&str, Value)> = vec![
        ("validSeconds", json!(0)),
        ("validSeconds", json!(-1)),
        ("validSeconds", json!(true)),
        ("validSeconds", json!(2.5)),
        ("validSeconds", json!(253_402_300_799_i64)),
        ("validFrom", json!("9999-12-31T23:00:00Z")),
        ("validFrom", json!("noon")),
        ("now", json!(null)),
        ("to", json!(5)),
        ("attenuation", json!("[]")),
        ("attenuation", json!({})),
        (
            "caveats",
            json!(["{\"type\":\"value_ceiling\",\"params\":{\"field\":\"amount\"}}"]),
        ),
        ("caveats", json!(["{\"type\":[1]}"])),
        (
            "caveats",
            json!([{"type": "flag_true", "params": {"field": "x"}}]),
        ),
        ("parent", json!(expired_parent.to_string())),
        ("parent", json!(no_window.to_string())),
        ("parent", json!("[]")),
        ("signer", json!({"did": did(1), "seed": "not base64!"})),
        (
            "signer",
            json!({"did": did(1), "seed": STANDARD.encode([1u8; 31])}),
        ),
        ("signer", json!({"did": did(1), "other": 1})),
        ("credentialId", json!(5)),
        ("extra", json!(1)),
    ];
    for (member, value) in cases {
        let mut request = Link::new(1, &did(2)).request();
        request[member] = value.clone();
        assert!(call(&request).is_err(), "{member} = {value}");
    }
}

// ---------------------------------------------------------------------------
// One caveat
// ---------------------------------------------------------------------------

fn evaluate(caveat: Value, context: Value) -> Value {
    call(&json!({"fn": "evaluateCaveat", "caveat": caveat.to_string(), "context": context.to_string()})).unwrap()
}

fn holds(caveat: &Value, context: Value) -> bool {
    let out = evaluate(caveat.clone(), context);
    reason(&out).is_none()
}

#[test]
fn each_caveat_at_its_edge() {
    let ceiling =
        json!({"id": "c", "type": "value_ceiling", "params": {"field": "amount", "max": 200}});
    assert!(holds(&ceiling, json!({"amount": 200})));
    assert!(holds(&ceiling, json!({"amount": 200.0})));
    assert!(!holds(&ceiling, json!({"amount": 200.00000000000003})));
    assert!(!holds(&ceiling, json!({"amount": 201})));
    assert!(!holds(&ceiling, json!({"amount": "150"})));
    assert!(!holds(&ceiling, json!({"amount": true})));
    assert!(!holds(&ceiling, json!({})));
    let exact = json!({"type": "value_ceiling", "params": {"field": "amount", "max": 9007199254740992_u64}});
    assert!(!holds(&exact, json!({"amount": 9007199254740993_u64})));
    assert!(holds(&exact, json!({"amount": 9007199254740992.0})));

    let total = json!({"id": "t", "type": "running_total_ceiling", "params": {"field": "amount", "total_field": "runningTotal", "max": 10000000000000003_u64}});
    // Whole numbers add exactly.
    assert!(holds(
        &total,
        json!({"amount": 3, "runningTotal": 10000000000000000_u64})
    ));
    // A float sum rounds to 1e16 + 4, above the limit.
    assert!(!holds(&total, json!({"amount": 3, "runningTotal": 1e16})));
    let huge = json!({"type": "running_total_ceiling", "params": {"field": "a", "total_field": "b", "max": 1e308}});
    assert!(!holds(&huge, json!({"a": 1e308, "b": 1e308})));
    assert!(holds(&huge, json!({"a": -1e308, "b": -1e308})));
    assert!(holds(
        &huge,
        json!({"a": 18446744073709551615_u64, "b": 18446744073709551615_u64})
    ));

    let window = json!({"type": "time_window", "params": {"field": "hour", "start": 9, "end": 17}});
    assert!(holds(&window, json!({"hour": 9})));
    assert!(holds(&window, json!({"hour": 16.999})));
    assert!(!holds(&window, json!({"hour": 17})));
    assert!(!holds(&window, json!({"hour": 8.999})));

    let allow = json!({"type": "allowlist", "params": {"field": "region", "values": ["eu", 1, {"a": [1]}]}});
    assert!(holds(&allow, json!({"region": "eu"})));
    assert!(holds(&allow, json!({"region": 1.0})));
    assert!(holds(&allow, json!({"region": {"a": [1.0]}})));
    assert!(!holds(&allow, json!({"region": true})));
    assert!(!holds(&allow, json!({"region": "EU"})));
    assert!(!holds(&allow, json!({})));
    let null_allowed =
        json!({"type": "allowlist", "params": {"field": "region", "values": [null]}});
    assert!(holds(&null_allowed, json!({"region": null})));
    assert!(!holds(&null_allowed, json!({})));

    for kind in ["flag_true", "incident_gate"] {
        let flag = json!({"type": kind, "params": {"field": "f"}});
        assert!(holds(&flag, json!({"f": true})));
        for no in [json!(1), json!("true"), json!(false), json!(null)] {
            assert!(!holds(&flag, json!({"f": no})));
        }
    }
    let rate =
        json!({"id": "r", "type": "rate_limit", "params": {"count_field": "n", "max_count": 3}});
    assert!(holds(&rate, json!({"n": 2})));
    assert_eq!(
        evaluate(rate, json!({"n": 3})),
        json!({"allowed": false, "reason": "caveat_denied:r"})
    );
}

#[test]
fn a_caveat_that_cannot_be_checked_says_no() {
    for (caveat, want) in [
        (json!({"type": "does_not_exist"}), "caveat_unknown_type"),
        (
            json!({"type": "custom", "moduleHash": "sha256:ab"}),
            "caveat_module_unavailable",
        ),
        (
            json!({"type": "custom", "moduleHash": ""}),
            "caveat_unknown_type",
        ),
        (
            json!({"type": "custom", "moduleHash": 0}),
            "caveat_unknown_type",
        ),
        (
            json!({"type": "custom", "moduleHash": -0.0}),
            "caveat_unknown_type",
        ),
        (
            json!({"type": "custom", "moduleHash": [0]}),
            "caveat_module_unavailable",
        ),
        (json!({"moduleHash": "x"}), "caveat_module_unavailable"),
        (json!({"type": [1]}), "caveat_malformed"),
        (json!({"type": {"a": 1}}), "caveat_malformed"),
        (
            json!({"type": "value_ceiling", "params": {"field": "amount"}}),
            "caveat_malformed",
        ),
        (
            json!({"type": "value_ceiling", "params": {"field": "amount", "max": "5"}}),
            "caveat_malformed",
        ),
        (
            json!({"type": "allowlist", "params": {"field": "r", "values": "eu"}}),
            "caveat_malformed",
        ),
        (
            json!({"id": 5, "type": "flag_true", "params": {"field": "f"}}),
            "caveat_malformed",
        ),
        (
            json!({"type": "flag_true", "params": null}),
            "caveat_malformed",
        ),
        (json!([]), "caveat_malformed"),
    ] {
        let out = evaluate(caveat.clone(), json!({"f": true, "amount": 1, "r": "eu"}));
        assert_eq!(out, json!({"allowed": false, "reason": want}), "{caveat}");
    }
    let flag = json!({"type": "flag_true", "params": {"field": "f"}});
    for facts in [json!([]), json!("x"), json!(null)] {
        let out = evaluate(flag.clone(), facts);
        assert_eq!(reason(&out).as_deref(), Some("caveat_malformed"));
    }
    assert_eq!(
        evaluate(
            json!({"type": "flag_true", "params": {"field": "f"}}),
            json!({})
        ),
        json!({"allowed": false, "reason": "caveat_denied"})
    );
    for bad in [
        json!({"fn": "evaluateCaveat", "caveat": {"type": "flag_true"}, "context": "{}"}),
        json!({"fn": "evaluateCaveat", "caveat": "{", "context": "{}"}),
        json!({"fn": "evaluateCaveat", "caveat": "{}"}),
        json!({"fn": "evaluateCaveat", "caveat": "{}", "context": "{}", "now": NOW}),
    ] {
        assert!(call(&bad).is_err(), "{bad}");
    }
}

#[test]
fn every_caveat_of_a_chain_once_with_whole_numbers_and_floats_kept_apart() {
    let link = |caveats: Value| json!({"credentialSubject": {"caveats": caveats}}).to_string();
    let a = json!({"id": "a", "type": "value_ceiling", "params": {"field": "x", "max": 1}});
    let a_float = json!({"id": "a", "type": "value_ceiling", "params": {"field": "x", "max": 1.0}});
    let zero = json!({"type": "rate_limit", "params": {"count_field": "n", "max_count": 0.0}});
    let minus_zero =
        json!({"type": "rate_limit", "params": {"count_field": "n", "max_count": -0.0}});
    let reordered = json!({"params": {"max": 1, "field": "x"}, "type": "value_ceiling", "id": "a"});
    let chain = vec![
        link(json!([a, a_float, zero])),
        link(json!([reordered, minus_zero, a])),
        json!({"credentialSubject": "x"}).to_string(),
    ];
    let out = call(&json!({"fn": "chainCaveats", "chain": chain})).unwrap();
    let got: Vec<String> = out["caveats"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        got,
        vec![
            a.to_string(),
            a_float.to_string(),
            zero.to_string(),
            minus_zero.to_string()
        ]
    );
    for bad in [
        vec![link(json!(null))],
        vec![link(json!([{"type": [1]}]))],
        vec!["[]".to_string()],
        vec!["{\"a\":1,\"a\":1}".to_string()],
    ] {
        assert!(call(&json!({"fn": "chainCaveats", "chain": bad})).is_err());
    }
    let out = call(&json!({"fn": "chainCaveats", "chain": []})).unwrap();
    assert_eq!(out, json!({"caveats": []}));
}

#[test]
fn a_minus_zero_reads_as_python_reads_it() {
    // Python reads -0 as the whole number 0 and -0.0 as a float. Text
    // inside a string stays as it is.
    let chain = vec![
        json!({"credentialSubject": {"caveats": [{"type": "x", "params": {"v": 0}}]}}).to_string(),
        concat!(
            r#"{"credentialSubject":{"caveats":[{"type":"x","params":{"v":-0}},"#,
            r#"{"type":"x","params":{"v":-0.0}},{"type":"x","params":{"v":-0e0}},"#,
            r#"{"type":"x-0","params":{"v":"a\"-0"}}]}}"#
        )
        .to_string(),
    ];
    let out = call(&json!({"fn": "chainCaveats", "chain": chain})).unwrap();
    let got: Vec<Value> = out["caveats"]
        .as_array()
        .unwrap()
        .iter()
        .map(|text| parse(text.as_str().unwrap()))
        .collect();
    assert_eq!(got.len(), 3, "{out}");
    assert!(got[0]["params"]["v"].is_u64());
    assert!(got[1]["params"]["v"].is_f64());
    assert_eq!(got[2], json!({"type": "x-0", "params": {"v": "a\"-0"}}));
}

// ---------------------------------------------------------------------------
// The same answers as Python
// ---------------------------------------------------------------------------

/// Re-written by serde, so two texts of one value compare equal and a whole
/// number never equals a float.
fn same_text(a: &str, b: &str) -> bool {
    match (
        serde_json::from_str::<Value>(a),
        serde_json::from_str::<Value>(b),
    ) {
        (Ok(x), Ok(y)) => x.to_string() == y.to_string(),
        _ => false,
    }
}

#[test]
fn python_cases_match() {
    let Ok(path) = std::env::var("VOUCH_CAPABILITY_CASES") else {
        eprintln!("VOUCH_CAPABILITY_CASES is not set: no Python cases run");
        return;
    };
    let file: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let cases = file["cases"].as_array().unwrap();
    let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
    let mut problems: Vec<String> = Vec::new();
    let mut note = |kind: &str, what: &str| {
        *counts.entry(format!("{kind} {what}")).or_default() += 1;
    };
    for (n, case) in cases.iter().enumerate() {
        let kind = case["kind"].as_str().unwrap();
        let python = &case["python"];
        let python_error = python.get("error").and_then(Value::as_str);
        match kind {
            "evaluate" => {
                let got = call(
                    &json!({"fn": "evaluateCaveat", "caveat": case["caveat"], "context": case["context"]}),
                );
                match (python_error, got) {
                    (None, Ok(out)) => {
                        let want = &python["value"];
                        if out["allowed"] == want[0] && out["reason"] == want[1] {
                            note(kind, "same");
                        } else {
                            problems.push(format!(
                                "#{n} evaluate: python {want} core {out} for {} {}",
                                case["caveat"], case["context"]
                            ));
                        }
                    }
                    (Some(e), Ok(out))
                        if e.starts_with("TypeError: unhashable")
                            && out["allowed"] == json!(false) =>
                    {
                        note(kind, "python raised, core refused");
                    }
                    (Some(_), Err(_)) => note(kind, "both errors"),
                    (e, got) => problems.push(format!(
                        "#{n} evaluate: python {e:?} {python} core {got:?} for {} {}",
                        case["caveat"], case["context"]
                    )),
                }
            }
            "chain" => {
                let got = call(&json!({"fn": "chainCaveats", "chain": case["chain"]}));
                match (python_error, got) {
                    (None, Ok(out)) => {
                        let want = python["value"].as_array().unwrap();
                        let have = out["caveats"].as_array().unwrap();
                        let same = want.len() == have.len()
                            && want
                                .iter()
                                .zip(have)
                                .all(|(w, h)| same_text(w.as_str().unwrap(), h.as_str().unwrap()));
                        if same {
                            note(kind, "same");
                        } else {
                            problems.push(format!("#{n} chain: python {want:?} core {have:?}"));
                        }
                    }
                    (Some(_), Err(_)) => note(kind, "both errors"),
                    (e, got) => problems.push(format!(
                        "#{n} chain: python {e:?} core {got:?} for {}",
                        case["chain"]
                    )),
                }
            }
            "build" => {
                let got = call(&case["request"]);
                match (python_error, got) {
                    (None, Ok(out)) => {
                        if same_text(
                            python["value"].as_str().unwrap(),
                            out["credential"].as_str().unwrap(),
                        ) {
                            note(kind, "same");
                        } else {
                            problems.push(format!(
                                "#{n} build: python {} core {}",
                                python["value"], out["credential"]
                            ));
                        }
                    }
                    (Some(_), Err(_)) => note(kind, "both errors"),
                    (e, got) => problems.push(format!(
                        "#{n} build: python {e:?} core {got:?} for {}",
                        case["request"]
                    )),
                }
            }
            "verify" => {
                let mut host = Host::default();
                host.keys = case["keys"].as_object().cloned().unwrap_or_default();
                host.revoked = case["revoked"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect();
                let got = host.verify(case["request"].clone());
                match (python_error, got) {
                    (None, Ok(out)) => {
                        let want = &python["value"];
                        if out["reason"] == *want && out["allowed"] == json!(want.is_null()) {
                            note(
                                kind,
                                if want.is_null() {
                                    "same yes"
                                } else {
                                    "same no"
                                },
                            );
                        } else {
                            let worse = out["allowed"] == json!(true);
                            problems.push(format!(
                                "#{n} verify{}: python {want} core {out}",
                                if worse { " (A YES PYTHON REFUSES)" } else { "" }
                            ));
                        }
                    }
                    (Some(e), Ok(out))
                        if e.starts_with("TypeError: unhashable")
                            && out["allowed"] == json!(false) =>
                    {
                        note(kind, "python raised, core refused");
                    }
                    (Some(_), Err(_)) => note(kind, "both errors"),
                    (e, got) => {
                        problems.push(format!("#{n} verify: python {e:?} {python} core {got:?}"))
                    }
                }
            }
            other => panic!("unknown case kind {other}"),
        }
    }
    for (what, count) in &counts {
        eprintln!("{count:>6}  {what}");
    }
    for p in problems.iter().take(40) {
        eprintln!("{p}");
    }
    assert!(
        problems.is_empty(),
        "{} of {} cases differ",
        problems.len(),
        cases.len()
    );
}
