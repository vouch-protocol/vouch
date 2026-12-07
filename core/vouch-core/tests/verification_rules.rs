//! Verification rules across the core: required credential fields, trusted
//! roots given as an empty list, delegation links and chains, replica
//! grants, exact number comparisons, required suites, and status lists
//! signed with post-quantum proof sets.
#![cfg(feature = "std")]

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};
use vouch_core::credentials::{self, BuildCredentialOptions};
use vouch_core::data_integrity::{self, BuildProofOptions};
use vouch_core::decision::{self, DecisionInput, KeyEntry, TrustedRoots};
use vouch_core::delegation::{self, ChainOptions};
use vouch_core::hybrid::{self, PqSigner, Suite};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::pq::MlDsa44KeyPair;
use vouch_core::slh::SlhDsa128KeyPair;
use vouch_core::{attenuation, fleet, grant_chain, multikey, status_list};

const NOW: &str = "2026-04-26T10:01:00Z";
const CREATED: &str = "2026-04-26T10:00:00Z";
const STATUS_URL: &str = "https://root.example/status/1";

struct Party {
    seed: [u8; 32],
    did: String,
}

fn key_party(n: u8) -> Party {
    let seed = [n; 32];
    Party {
        seed,
        did: Ed25519KeyPair::from_seed(&seed).did_key(),
    }
}

fn public(p: &Party) -> Vec<u8> {
    Ed25519KeyPair::from_seed(&p.seed).public_key().to_vec()
}

fn vm(p: &Party) -> String {
    format!("{}#key-1", p.did)
}

fn build(issuer: &str, intent: Value, chain: Option<Value>, status: Option<Value>) -> Value {
    credentials::build_vouch_credential(&BuildCredentialOptions {
        issuer_did: issuer.into(),
        credential_id: format!("urn:uuid:{}", issuer.len()),
        intent,
        valid_from: "2026-04-26T09:00:00Z".into(),
        valid_until: "2026-04-26T12:00:00Z".into(),
        reputation_score: None,
        delegation_chain: chain,
        credential_status: status,
    })
    .unwrap()
}

/// A credential with `intent` as given, past the builder's own intent rule.
fn build_unchecked(issuer: &str, intent: Value) -> Value {
    let mut cred = build(issuer, leaf_intent(), None, None);
    cred["credentialSubject"]["intent"] = intent;
    cred
}

fn sign(body: &Value, by: &Party) -> Value {
    data_integrity::sign(body, &by.seed, &BuildProofOptions::new(vm(by), CREATED)).unwrap()
}

fn grant_intent(to: &str) -> Value {
    json!({"action": "read", "target": "t", "resource": "https://x/a", "delegatee": to})
}

fn leaf_intent() -> Value {
    json!({"action": "read", "target": "t", "resource": "https://x/a/b"})
}

/// The first 64 characters of a grant's eddsa-jcs-2022 proofValue.
fn binding(grant: &Value) -> String {
    let proof = match &grant["proof"] {
        Value::Array(items) => items
            .iter()
            .find(|p| p["cryptosuite"] == "eddsa-jcs-2022")
            .unwrap()
            .clone(),
        other => other.clone(),
    };
    proof["proofValue"]
        .as_str()
        .unwrap()
        .chars()
        .take(64)
        .collect()
}

fn link(issuer: &str, subject: &str, grant: &Value) -> Value {
    json!({"issuer": issuer, "subject": subject,
           "intent": grant["credentialSubject"]["intent"],
           "validFrom": grant["validFrom"], "validUntil": grant["validUntil"],
           "parentProofValue": binding(grant), "parentCredential": grant})
}

fn decide_with(cred: &Value, roots: Option<Vec<String>>) -> decision::Decision {
    let mut input = DecisionInput::new(cred.clone(), NOW);
    input.trusted_roots = roots.map(|dids| TrustedRoots {
        dids,
        keys: BTreeMap::new(),
    });
    input.chain_required_outside_roots = input.trusted_roots.is_some();
    decision::decide(&input).unwrap()
}

// ---------------------------------------------------------------------------
// Required credential fields
// ---------------------------------------------------------------------------

#[test]
fn every_required_credential_field_is_enforced() {
    let agent = key_party(1);
    let body = build(&agent.did, leaf_intent(), None, None);
    let good = sign(&body, &agent);
    assert!(decide_with(&good, None).valid);
    let explained = credentials::verify(&good, &public(&agent), NOW, 30).unwrap();
    assert!(explained.is_valid());

    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut c = body.clone();
    c["@context"] = json!(["https://www.w3.org/ns/credentials/v2"]);
    cases.push(("no Vouch Protocol context", c));
    let mut c = body.clone();
    c["credentialSubject"].as_object_mut().unwrap().remove("id");
    cases.push(("no subject id", c));
    let mut c = body.clone();
    c["credentialSubject"]["id"] = json!("agent-7");
    cases.push(("subject id not a DID", c));
    let mut c = body.clone();
    c["credentialSubject"]["intent"]
        .as_object_mut()
        .unwrap()
        .remove("action");
    cases.push(("no action", c));
    let mut c = body.clone();
    c["credentialSubject"]["intent"]["target"] = json!("");
    cases.push(("empty target", c));
    let mut c = body.clone();
    c["credentialSubject"]["intent"]["target"] = Value::Null;
    cases.push(("null target", c));
    for (what, unsigned) in cases {
        let signed = sign(&unsigned, &agent);
        assert!(!decide_with(&signed, None).valid, "decide accepted: {what}");
        let direct = credentials::verify(&signed, &public(&agent), NOW, 30);
        assert!(
            direct.map_or(true, |r| !r.is_valid()),
            "verify accepted: {what}"
        );
    }

    // A proof without created, signed that way.
    let mut proof = data_integrity::build_proof(
        &body,
        &agent.seed,
        &BuildProofOptions::new(vm(&agent), CREATED),
    )
    .unwrap()
    .as_object()
    .unwrap()
    .clone();
    proof.remove("created");
    proof.remove("proofValue");
    let input = data_integrity::hash_data(&body, &proof).unwrap();
    let sig = Ed25519KeyPair::from_seed(&agent.seed).sign(&input);
    proof.insert(
        "proofValue".into(),
        json!(format!("z{}", bs58::encode(sig).into_string())),
    );
    let mut no_created = body.clone();
    no_created["proof"] = Value::Object(proof);
    assert!(data_integrity::verify_proof(&no_created, &public(&agent)).unwrap());
    let refused = decide_with(&no_created, None);
    assert!(!refused.valid);
    assert_eq!(
        refused.reason.as_deref(),
        Some("a proof has no created time")
    );
    let direct = credentials::verify(&no_created, &public(&agent), NOW, 30).unwrap();
    assert!(!direct.is_valid());
}

#[test]
fn a_grant_may_leave_its_target_out_only_in_a_grant_role() {
    // Issuance lets a grant (an intent with a delegatee) omit target. Checked
    // as a grant it verifies; presented as the credential to act on it does
    // not, and the refusal says why.
    let root = key_party(2);
    let mut body = build(&root.did, grant_intent(&key_party(3).did), None, None);
    body["credentialSubject"]["intent"]
        .as_object_mut()
        .unwrap()
        .remove("target");
    let grant = sign(&body, &root);
    let as_grant = ChainOptions {
        credential_role: credentials::SubjectRole::Grant,
        ..Default::default()
    };
    assert!(
        credentials::verify_with_keys(&grant, &public(&root), None, NOW, 30, &as_grant)
            .unwrap()
            .0
            .is_valid()
    );
    let leaf = credentials::verify(&grant, &public(&root), NOW, 30).unwrap_err();
    assert!(
        leaf.to_string().contains("intent.target is missing"),
        "{leaf}"
    );
    // A host that checks a grant on its own says so.
    let mut as_grant_input = DecisionInput::new(grant.clone(), NOW);
    as_grant_input.credential_role = credentials::SubjectRole::Grant;
    let checked = decision::decide(&as_grant_input).unwrap();
    assert!(checked.valid, "{:?}", checked.reason);
    let json_grant =
        decision::decide_json(&json!({"credential": grant, "now": NOW, "credentialRole": "grant"}))
            .unwrap();
    assert_eq!(json_grant["valid"], json!(true), "{json_grant}");
    assert!(decision::decide_json(
        &json!({"credential": grant, "now": NOW, "credentialRole": "root"}),
    )
    .is_err());
    let refused = decide_with(&grant, None);
    assert!(!refused.valid);
    assert!(
        refused
            .reason
            .as_deref()
            .is_some_and(|r| r.starts_with("intent.target is missing: a grant")),
        "{:?}",
        refused.reason
    );

    // Embedded as a delegation link's grant, the target-less grant is used
    // as a grant and the chain verifies.
    let agent = key_party(3);
    let chained = sign(
        &build(
            &agent.did,
            leaf_intent(),
            Some(json!([link(&root.did, &agent.did, &grant)])),
            None,
        ),
        &agent,
    );
    let decided = decide_with(&chained, Some(vec![root.did.clone()]));
    assert!(decided.valid, "{:?}", decided.reason);
}

#[test]
fn action_and_target_are_non_empty_strings_or_lists_and_a_delegatee_is_a_did() {
    let agent = key_party(20);
    let shaped = |field: &str, value: Value| {
        let mut intent = leaf_intent();
        intent[field] = value;
        sign(&build_unchecked(&agent.did, intent), &agent)
    };
    for (field, value) in [
        ("action", json!([])),
        ("action", json!([""])),
        ("action", json!(0)),
        ("action", json!({})),
        ("target", json!(false)),
        ("target", json!([])),
        ("target", json!(["t", ""])),
        ("target", json!(7)),
        ("delegatee", json!("x")),
        ("delegatee", json!("did:")),
        ("delegatee", json!("did:web:")),
        ("delegatee", json!("did::x")),
        ("delegatee", Value::Null),
    ] {
        let cred = shaped(field, value.clone());
        let decided = decide_with(&cred, None);
        assert!(!decided.valid, "{field} = {value}");
        assert!(
            credentials::verify(&cred, &public(&agent), NOW, 30).is_err(),
            "{field} = {value}"
        );
    }
    // A leaf that names a delegatee still needs its target.
    let mut intent = leaf_intent();
    intent.as_object_mut().unwrap().remove("target");
    intent["delegatee"] = json!(key_party(21).did);
    let refused = decide_with(&sign(&build_unchecked(&agent.did, intent), &agent), None);
    assert!(!refused.valid);
    // Lists of non-empty strings are fine.
    let mut intent = leaf_intent();
    intent["action"] = json!(["read", "list"]);
    intent["target"] = json!(["t"]);
    let ok = decide_with(
        &sign(&build(&agent.did, intent.clone(), None, None), &agent),
        None,
    );
    assert!(ok.valid, "{:?}", ok.reason);
    // Issuance holds an intent to the same shapes.
    intent["action"] = json!([]);
    assert!(credentials::validate_intent(&intent).is_err());
    let mut bad_delegatee = leaf_intent();
    bad_delegatee["delegatee"] = json!("x");
    assert!(credentials::validate_intent(&bad_delegatee).is_err());
    assert!(vouch_core::issuance::validate_intent(&bad_delegatee).is_err());
}

#[test]
fn an_embedded_grant_and_its_link_carry_every_required_field() {
    let (root, agent) = (key_party(22), key_party(23));
    let grant_body = build(&root.did, grant_intent(&agent.did), None, None);
    let chained = |grant_body: &Value, edit_link: &dyn Fn(&mut Value)| {
        let grant = sign(grant_body, &root);
        let mut l = link(&root.did, &agent.did, &grant);
        edit_link(&mut l);
        sign(
            &build(&agent.did, leaf_intent(), Some(json!([l])), None),
            &agent,
        )
    };
    let roots = Some(vec![root.did.clone()]);
    let ok = decide_with(&chained(&grant_body, &|_| {}), roots.clone());
    assert!(ok.valid, "{:?}", ok.reason);
    // The signed grant: envelope, version, subject id, action, resource.
    let edits: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "no Vouch context",
            Box::new(|g: &mut Value| {
                g["@context"] = json!(["https://www.w3.org/ns/credentials/v2"])
            }),
        ),
        (
            "no type",
            Box::new(|g: &mut Value| {
                g.as_object_mut().unwrap().remove("type");
            }),
        ),
        (
            "no vouchVersion",
            Box::new(|g: &mut Value| {
                g["credentialSubject"]
                    .as_object_mut()
                    .unwrap()
                    .remove("vouchVersion");
            }),
        ),
        (
            "no subject id",
            Box::new(|g: &mut Value| {
                g["credentialSubject"].as_object_mut().unwrap().remove("id");
            }),
        ),
        (
            "no action",
            Box::new(|g: &mut Value| {
                g["credentialSubject"]["intent"]
                    .as_object_mut()
                    .unwrap()
                    .remove("action");
            }),
        ),
        (
            "no resource",
            Box::new(|g: &mut Value| {
                g["credentialSubject"]["intent"]
                    .as_object_mut()
                    .unwrap()
                    .remove("resource");
            }),
        ),
    ];
    for (what, edit) in &edits {
        let mut body = grant_body.clone();
        edit(&mut body);
        let refused = decide_with(&chained(&body, &|_| {}), roots.clone());
        assert_eq!(
            refused.reason.as_deref(),
            Some("malformed_delegation"),
            "grant with {what}"
        );
    }
    // The link: intent with its resource, validFrom and validUntil.
    for field in ["intent", "validFrom", "validUntil"] {
        let refused = decide_with(
            &chained(&grant_body, &|l: &mut Value| {
                l.as_object_mut().unwrap().remove(field);
            }),
            roots.clone(),
        );
        assert_eq!(
            refused.reason.as_deref(),
            Some("malformed_delegation"),
            "{field}"
        );
    }
    let refused = decide_with(
        &chained(&grant_body, &|l: &mut Value| {
            l["intent"].as_object_mut().unwrap().remove("resource");
        }),
        roots.clone(),
    );
    assert_eq!(refused.reason.as_deref(), Some("malformed_delegation"));
    let refused = decide_with(
        &chained(&grant_body, &|l: &mut Value| {
            l["validUntil"] = json!("soon")
        }),
        roots,
    );
    assert_eq!(refused.reason.as_deref(), Some("malformed_delegation"));
}

#[test]
fn a_budget_refusal_names_the_limit_reached() {
    let (root, agent) = (key_party(24), key_party(25));
    let grant = sign(
        &build(&root.did, grant_intent(&agent.did), None, None),
        &root,
    );
    let cred = sign(
        &build(
            &agent.did,
            leaf_intent(),
            Some(json!([link(&root.did, &agent.did, &grant)])),
            None,
        ),
        &agent,
    );
    let answer = decision::decide_json(&json!({
        "credential": cred, "now": NOW, "trustedRoots": [root.did], "maxDepth": 0,
    }))
    .unwrap();
    assert_eq!(answer["reason"], json!(decision::REASON_BUDGET));
    assert_eq!(answer["limit"], json!("depth"));
    let fine = decision::decide_json(&json!({
        "credential": cred, "now": NOW, "trustedRoots": [root.did],
    }))
    .unwrap();
    assert_eq!(fine["valid"], json!(true), "{fine}");
    assert!(fine.get("limit").is_none());
    let mut big = cred.clone();
    big["credentialSubject"]["delegationChain"][0]["pad"] =
        json!("a".repeat(attenuation::MAX_CHAIN_BYTES));
    let answer = decision::decide_json(&json!({
        "credential": big, "now": NOW, "trustedRoots": [root.did],
    }))
    .unwrap();
    assert_eq!(answer["reason"], json!(decision::REASON_BUDGET));
    assert_eq!(answer["limit"], json!("size"));
    let roots = vec![root.did.clone()];
    let opts = ChainOptions {
        trusted_roots: Some(&roots),
        max_depth: Some(0),
        ..Default::default()
    };
    let reason = delegation::verify_delegation_chain_with(&cred, NOW, 30, &opts);
    assert_eq!(
        delegation::budget_limit(&cred, reason.as_deref(), &opts),
        Some("depth")
    );
}

// ---------------------------------------------------------------------------
// Trusted roots given as an empty list
// ---------------------------------------------------------------------------

#[test]
fn an_empty_trusted_root_list_trusts_no_issuer() {
    let agent = key_party(4);
    let cred = sign(&build(&agent.did, leaf_intent(), None, None), &agent);
    assert!(decide_with(&cred, None).valid);
    let refused = decide_with(&cred, Some(Vec::new()));
    assert!(!refused.valid);
    assert_eq!(
        refused.reason.as_deref(),
        Some(decision::REASON_CHAIN_REQUIRED)
    );
    // The JSON request reads [] the same way.
    let answer = decision::decide_json(&json!({
        "credential": cred, "now": NOW, "trustedRoots": [],
    }))
    .unwrap();
    assert_eq!(answer["valid"], json!(false), "{answer}");
    assert_eq!(answer["reason"], json!(decision::REASON_CHAIN_REQUIRED));
    // A root that names the issuer still accepts it.
    assert!(decide_with(&cred, Some(vec![agent.did.clone()])).valid);
}

// ---------------------------------------------------------------------------
// Delegation links and chains
// ---------------------------------------------------------------------------

fn one_link_chain(drop_binding: bool) -> (Value, String) {
    let (root, agent) = (key_party(5), key_party(6));
    let grant = sign(
        &build(&root.did, grant_intent(&agent.did), None, None),
        &root,
    );
    let mut l = link(&root.did, &agent.did, &grant);
    if drop_binding {
        l.as_object_mut().unwrap().remove("parentProofValue");
    }
    let cred = sign(
        &build(&agent.did, leaf_intent(), Some(json!([l])), None),
        &agent,
    );
    (cred, root.did)
}

#[test]
fn a_link_without_parent_proof_value_is_malformed() {
    let (cred, root) = one_link_chain(false);
    let roots = vec![root.clone()];
    let opts = ChainOptions {
        trusted_roots: Some(&roots),
        ..Default::default()
    };
    assert_eq!(
        delegation::verify_delegation_chain_with(&cred, NOW, 30, &opts),
        None
    );
    assert!(decide_with(&cred, Some(roots.clone())).valid);

    let (unbound, root) = one_link_chain(true);
    let roots = vec![root];
    let opts = ChainOptions {
        trusted_roots: Some(&roots),
        ..Default::default()
    };
    assert_eq!(
        delegation::verify_delegation_chain_with(&unbound, NOW, 30, &opts),
        Some("malformed_delegation".into())
    );
    let refused = decide_with(&unbound, Some(roots));
    assert!(!refused.valid);
    assert_eq!(refused.reason.as_deref(), Some("malformed_delegation"));
}

/// Grants root -> a, a -> b, b -> a (each later grant names its parent by
/// digest) and a leaf from a carrying all three links.
fn looping_chain() -> (Value, Vec<Value>, Value, String) {
    let (root, a, b) = (key_party(7), key_party(8), key_party(9));
    let g1 = sign(&build(&root.did, grant_intent(&a.did), None, None), &root);
    let sub = |from: &Party, to: &Party, parent: &Value| {
        let mut body = build(&from.did, grant_intent(&to.did), None, None);
        body["credentialSubject"][grant_chain::PARENT_GRANT_DIGEST] =
            json!(grant_chain::grant_digest(parent).unwrap());
        sign(&body, from)
    };
    let g2 = sub(&a, &b, &g1);
    let g3 = sub(&b, &a, &g2);
    let chain = json!([
        link(&root.did, &a.did, &g1),
        link(&a.did, &b.did, &g2),
        link(&b.did, &a.did, &g3),
    ]);
    let leaf = sign(&build(&a.did, leaf_intent(), Some(chain), None), &a);
    let mut presented = leaf.clone();
    presented["credentialSubject"]
        .as_object_mut()
        .unwrap()
        .remove("delegationChain");
    presented["credentialSubject"][grant_chain::PARENT_GRANT_DIGEST] =
        json!(grant_chain::grant_digest(&g3).unwrap());
    let presented = sign(&presented, &a);
    (leaf, vec![g1, g2, g3], presented, root.did)
}

#[test]
fn a_chain_that_revisits_a_principal_is_refused() {
    let (leaf, grants, presented, root) = looping_chain();
    let roots = vec![root.clone()];
    let opts = ChainOptions {
        trusted_roots: Some(&roots),
        ..Default::default()
    };
    assert_eq!(
        delegation::verify_delegation_chain_with(&leaf, NOW, 30, &opts),
        Some(grant_chain::REASON_DELEGATION_CYCLE.into())
    );
    let refused = decide_with(&leaf, Some(roots));
    assert_eq!(
        refused.reason.as_deref(),
        Some(grant_chain::REASON_DELEGATION_CYCLE)
    );

    // Presented one by one (a fleet chain), the same loop is refused.
    let mut creds = grants.clone();
    creds.push(presented);
    assert_eq!(
        grant_chain::presented_chain_problem(&creds),
        Some((3, grant_chain::REASON_DELEGATION_CYCLE))
    );
    let root_party = key_party(7);
    let trusted: BTreeMap<String, Vec<u8>> = [(root, public(&root_party))].into_iter().collect();
    let result = fleet::verify_delegated_chain(
        &creds,
        &fleet::FleetOptions {
            trusted_roots: &trusted,
            revoked: &[],
            now_iso: NOW,
            clock_skew_seconds: 30,
            require_action: None,
            require_target: None,
            require_resource: None,
            check_status: false,
            status_lists: None,
        },
    );
    assert!(!result.ok);
    assert_eq!(
        result.reason.as_deref(),
        Some("credential 3: delegation_cycle")
    );
}

#[test]
fn a_presented_chain_cannot_continue_past_a_replica_grant() {
    let (parent, replica, helper) = (key_party(10), key_party(11), key_party(12));
    let mut replica_intent = grant_intent(&replica.did);
    replica_intent[grant_chain::REPLICA_OF] = json!(parent.did);
    let replica_grant = sign(&build(&parent.did, replica_intent, None, None), &parent);
    let mut onward = build(&replica.did, grant_intent(&helper.did), None, None);
    onward["credentialSubject"][grant_chain::PARENT_GRANT_DIGEST] =
        json!(grant_chain::grant_digest(&replica_grant).unwrap());
    let onward = sign(&onward, &replica);
    let mut action = build(&helper.did, leaf_intent(), None, None);
    action["credentialSubject"][grant_chain::PARENT_GRANT_DIGEST] =
        json!(grant_chain::grant_digest(&onward).unwrap());
    let action = sign(&action, &helper);
    assert_eq!(
        grant_chain::presented_chain_problem(&[replica_grant.clone(), onward.clone(), action]),
        Some((0, grant_chain::REASON_REPLICA_CHAIN_TOO_LONG))
    );
    assert_eq!(
        grant_chain::presented_chain_problem(&[replica_grant.clone(), onward]),
        Some((0, grant_chain::REASON_REPLICA_CHAIN_TOO_LONG))
    );
    // The replica's own action under the replica grant is fine.
    let mut own = build(&replica.did, leaf_intent(), None, None);
    own["credentialSubject"][grant_chain::PARENT_GRANT_DIGEST] =
        json!(grant_chain::grant_digest(&replica_grant).unwrap());
    let own = sign(&own, &replica);
    assert_eq!(
        grant_chain::presented_chain_problem(&[replica_grant, own]),
        None
    );
}

// ---------------------------------------------------------------------------
// Exact number comparisons
// ---------------------------------------------------------------------------

#[test]
fn policy_bounds_and_spend_compare_exactly() {
    let view = |policy: Value, amount: Option<Value>| {
        let mut intent = json!({"action": "pay", "target": "t", "resource": "https://x/a"});
        if let Some(a) = amount {
            intent["amount"] = a;
        }
        json!({"intent": intent, "policy": policy})
    };
    let big: Value = serde_json::from_str("9007199254740992").unwrap(); // 2^53
    let bigger: Value = serde_json::from_str("9007199254740993").unwrap(); // 2^53 + 1
    let parent = view(
        json!({"maxSpend": big.clone(), "minAge": big.clone()}),
        None,
    );
    // A raised ceiling or a lowered floor past 2^53 is broader.
    let raised = view(
        json!({"maxSpend": bigger.clone(), "minAge": big.clone()}),
        None,
    );
    assert!(attenuation::non_expansion(&parent, &raised).is_err());
    let floor = view(
        json!({"maxSpend": big.clone(), "minAge": 9007199254740991u64}),
        None,
    );
    assert!(attenuation::non_expansion(&parent, &floor).is_err());
    assert!(attenuation::non_expansion(&parent, &parent).is_ok());
    // An integer against a float that rounds to it is still compared exactly.
    let float_parent = view(json!({"maxSpend": 9007199254740992.0}), None);
    let int_child = view(json!({"maxSpend": bigger.clone()}), None);
    assert!(attenuation::non_expansion(&float_parent, &int_child).is_err());

    // Spend: over the cap by one past 2^53, or negative, is refused.
    let capped = view(json!({"maxSpend": big.clone()}), None);
    let over = view(json!({"maxSpend": big.clone()}), Some(bigger));
    assert!(attenuation::non_expansion(&capped, &over).is_err());
    let negative = view(json!({"maxSpend": big.clone()}), Some(json!(-50)));
    assert!(attenuation::non_expansion(&capped, &negative).is_err());
    let at_cap = view(json!({"maxSpend": big.clone()}), Some(big));
    assert!(attenuation::non_expansion(&capped, &at_cap).is_ok());
    let fraction = view(json!({"maxSpend": 10}), Some(json!(9.5)));
    assert!(attenuation::non_expansion(&view(json!({"maxSpend": 10}), None), &fraction).is_ok());
}

// ---------------------------------------------------------------------------
// Required suites on the credential itself
// ---------------------------------------------------------------------------

#[test]
fn required_suites_hold_for_the_credential_itself() {
    let agent = key_party(13);
    let cred = sign(&build(&agent.did, leaf_intent(), None, None), &agent);
    let wanted = [Suite::Eddsa, Suite::Slhdsa128];
    let opts = ChainOptions {
        require_suites: &wanted,
        ..Default::default()
    };
    let (r, _) =
        credentials::verify_with_keys(&cred, &public(&agent), None, NOW, 30, &opts).unwrap();
    assert!(!r.is_valid());
    let (r, _) = credentials::verify_with_keys(
        &cred,
        &public(&agent),
        None,
        NOW,
        30,
        &ChainOptions::default(),
    )
    .unwrap();
    assert!(r.is_valid());
}

// ---------------------------------------------------------------------------
// Status lists and post-quantum proof sets
// ---------------------------------------------------------------------------

fn status_entry() -> Value {
    json!({"id": format!("{STATUS_URL}#5"), "type": "BitstringStatusListEntry",
           "statusPurpose": "revocation", "statusListIndex": "5",
           "statusListCredential": STATUS_URL})
}

fn unsigned_list(issuer: &str, revoked: bool) -> Value {
    let mut bits = vec![0u8; status_list::DEFAULT_BITSTRING_LENGTH / 8];
    if revoked {
        status_list::set_status(&mut bits, 5, true).unwrap();
    }
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": STATUS_URL,
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": issuer,
        "validFrom": "2026-04-26T09:00:00Z",
        "credentialSubject": {
            "id": format!("{STATUS_URL}#list"),
            "type": "BitstringStatusList",
            "statusPurpose": "revocation",
            "encodedList": status_list::encode_bitstring(&bits).unwrap(),
        }
    })
}

struct PqIssuer {
    ed: Party,
    ml: MlDsa44KeyPair,
    slh: SlhDsa128KeyPair,
}

impl PqIssuer {
    fn new(did: &str, n: u8) -> Self {
        PqIssuer {
            ed: Party {
                seed: [n; 32],
                did: did.into(),
            },
            ml: MlDsa44KeyPair::generate().unwrap(),
            slh: SlhDsa128KeyPair::generate().unwrap(),
        }
    }

    fn sign_with(&self, body: &Value, ml: bool, slh: bool) -> Value {
        let (ml_vm, slh_vm) = (
            format!("{}#key-2", self.ed.did),
            format!("{}#key-3", self.ed.did),
        );
        if !ml && !slh {
            return sign(body, &self.ed);
        }
        hybrid::sign_set(
            body,
            &self.ed.seed,
            &vm(&self.ed),
            ml.then(|| PqSigner {
                key: &self.ml,
                verification_method: &ml_vm,
            }),
            slh.then(|| PqSigner {
                key: &self.slh,
                verification_method: &slh_vm,
            }),
            CREATED,
        )
        .unwrap()
    }

    /// The did:web document: Ed25519 (#key-1) and ML-DSA-44 (#key-2) for
    /// assertions.
    fn document(&self) -> Value {
        let did = &self.ed.did;
        let ed = multikey::encode_ed25519_public(&public(&self.ed)).unwrap();
        let ml = multikey::encode_mldsa44_public(&self.ml.public_key()).unwrap();
        json!({
            "id": did,
            "verificationMethod": [
                {"id": format!("{did}#key-1"), "type": "Multikey", "controller": did, "publicKeyMultibase": ed},
                {"id": format!("{did}#key-2"), "type": "Multikey", "controller": did, "publicKeyMultibase": ml},
            ],
            "assertionMethod": [format!("{did}#key-1"), format!("{did}#key-2")],
        })
    }
}

#[test]
fn status_lists_meet_the_exact_suites_required() {
    let issuer = PqIssuer::new("did:web:lists.example", 14);
    let cred = issuer.sign_with(
        &build(&issuer.ed.did, leaf_intent(), None, Some(status_entry())),
        true,
        true,
    );
    let check = |list: &Value, required: hybrid::Required| {
        let mut lists = Map::new();
        lists.insert(STATUS_URL.into(), list.clone());
        status_list::check_credential_status_required(
            &cred,
            &lists,
            Some(&public(&issuer.ed)),
            Some(&issuer.ml.public_key()),
            Some(&issuer.slh.public_key()),
            NOW,
            30,
            required,
        )
        .unwrap()
    };
    let slh_required = hybrid::Required::default().with(Suite::Slhdsa128);
    let body = unsigned_list(&issuer.ed.did, false);
    // An ML-DSA-44 list does not meet an SLH-DSA requirement.
    let ml_only = issuer.sign_with(&body, true, false);
    assert_eq!(
        check(&ml_only, slh_required).reason,
        status_list::STATUS_UNAVAILABLE
    );
    // An SLH-DSA list, or one carrying all three proofs, does.
    let slh_list = issuer.sign_with(&body, false, true);
    assert_eq!(
        check(&slh_list, slh_required).reason,
        status_list::STATUS_OK
    );
    let all = issuer.sign_with(&body, true, true);
    assert_eq!(check(&all, slh_required).reason, status_list::STATUS_OK);
    assert_eq!(
        check(&all, hybrid::Required::default()).reason,
        status_list::STATUS_OK
    );
    // A tampered SLH-DSA member fails the list.
    let mut tampered = all.clone();
    let pv = tampered["proof"][2]["proofValue"]
        .as_str()
        .unwrap()
        .to_string();
    let flipped = if pv.ends_with('A') { "B" } else { "A" };
    tampered["proof"][2]["proofValue"] = json!(format!("{}{flipped}", &pv[..pv.len() - 1]));
    assert_eq!(
        check(&tampered, slh_required).reason,
        status_list::STATUS_UNAVAILABLE
    );

    // Through a decision: requireSuites with SLH-DSA refuses the ML-DSA list.
    let mut input = DecisionInput::new(cred.clone(), NOW);
    input.public_key = Some(KeyEntry::Ed25519(public(&issuer.ed)));
    input.mldsa44_public_key = Some(Some(issuer.ml.public_key().to_vec()));
    input.slhdsa128_public_key = Some(Some(issuer.slh.public_key().to_vec()));
    input.require_suites = vec![Suite::Eddsa, Suite::Slhdsa128];
    input.status_lists.insert(STATUS_URL.into(), ml_only);
    let refused = decision::decide(&input).unwrap();
    assert_eq!(
        refused.reason.as_deref(),
        Some(status_list::STATUS_UNAVAILABLE)
    );
    // The ML-DSA-44 key handed over makes that proof required on the list
    // too: an SLH-DSA list alone is refused, one with all three accepted.
    input.status_lists.insert(STATUS_URL.into(), slh_list);
    assert!(!decision::decide(&input).unwrap().valid);
    input.status_lists.insert(STATUS_URL.into(), all);
    assert!(decision::decide(&input).unwrap().valid);
}

#[test]
fn a_grant_issuer_that_publishes_a_post_quantum_key_needs_it_on_its_lists() {
    let root = PqIssuer::new("did:web:root.example", 15);
    let agent = key_party(16);
    let grant = root.sign_with(
        &build(
            &root.ed.did,
            grant_intent(&agent.did),
            None,
            Some(status_entry()),
        ),
        true,
        false,
    );
    let chain = json!([link(&root.ed.did, &agent.did, &grant)]);
    let leaf = sign(&build(&agent.did, leaf_intent(), Some(chain), None), &agent);
    for pinned in [false, true] {
        // With the root's Ed25519 key pinned, its document's post-quantum keys
        // are still read and still required.
        let keys: BTreeMap<String, KeyEntry> = if pinned {
            [(root.ed.did.clone(), KeyEntry::Ed25519(public(&root.ed)))]
                .into_iter()
                .collect()
        } else {
            BTreeMap::new()
        };
        let decide_list = |list: Value| {
            let mut input = DecisionInput::new(leaf.clone(), NOW);
            input.documents.insert(root.ed.did.clone(), root.document());
            input.trusted_roots = Some(TrustedRoots {
                dids: vec![root.ed.did.clone()],
                keys: keys.clone(),
            });
            input.status_lists.insert(STATUS_URL.into(), list);
            decision::decide(&input).unwrap()
        };
        let body = unsigned_list(&root.ed.did, false);
        // A clean list signed with both of the root's published keys.
        let dual = decide_list(root.sign_with(&body, true, false));
        assert!(dual.valid, "{:?}", dual.reason);
        // The same clean list signed with Ed25519 alone does not decide it.
        let ed_only = decide_list(root.sign_with(&body, false, false));
        assert!(!ed_only.valid);
        assert_eq!(
            ed_only.reason.as_deref(),
            Some("delegation_status_unavailable")
        );
        // And the real, PQ-signed list that revokes the grant refuses it.
        let revoked = decide_list(root.sign_with(&unsigned_list(&root.ed.did, true), true, false));
        assert_eq!(revoked.reason.as_deref(), Some("delegation_revoked"));
    }
}
