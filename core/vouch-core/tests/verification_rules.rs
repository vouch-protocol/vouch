//! Verification rules across the core: required credential fields, trusted
//! roots given as an empty list, delegation links and chains, replica
//! grants, exact number comparisons, required suites, and status lists
//! signed with post-quantum proof sets.
#![cfg(feature = "std")]

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};
use vouch_core::credentials::{self, BuildCredentialOptions};
use vouch_core::data_integrity::{self, BuildProofOptions};
use vouch_core::decision::{self, DecisionInput, KeyEntry, TrustedRoot};
use vouch_core::delegation::{self, ChainOptions};
use vouch_core::hybrid::{self, PqSigner, Suite};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::pq::MlDsaKeyPair;
use vouch_core::slh::SlhDsa128KeyPair;
use vouch_core::{attenuation, fleet, grant_chain, multikey, status_list};

// The checks in this file are about the classical (Ed25519) rules, so they
// opt out of the post-quantum default (require_pq true since 5.0). The
// default itself is checked in pq_default.rs and the unit tests.
#[allow(dead_code)]
fn classic_opts<'a>() -> vouch_core::delegation::ChainOptions<'a> {
    vouch_core::delegation::ChainOptions {
        require_pq: false,
        ..Default::default()
    }
}

#[allow(dead_code)]
fn classic_verify(
    c: &serde_json::Value,
    k: &[u8],
    now: &str,
    skew: i64,
) -> vouch_core::error::Result<vouch_core::credentials::VerifyResult> {
    vouch_core::credentials::verify_explained(c, k, now, skew, &classic_opts()).map(|r| r.0)
}

#[allow(dead_code)]
fn classic_verify_with_roots(
    c: &serde_json::Value,
    k: &[u8],
    now: &str,
    skew: i64,
    roots: &[String],
) -> vouch_core::error::Result<vouch_core::credentials::VerifyResult> {
    let opts = vouch_core::delegation::ChainOptions {
        trusted_root: Some(roots),
        ..classic_opts()
    };
    vouch_core::credentials::verify_explained(c, k, now, skew, &opts).map(|r| r.0)
}

#[allow(dead_code)]
fn classic_chain(
    credential: &serde_json::Value,
    now: &str,
    skew: i64,
    root_keys: &std::collections::BTreeMap<String, Vec<u8>>,
    root_dids: Option<&[String]>,
) -> Option<String> {
    vouch_core::delegation::verify_delegation_chain_with(
        credential,
        now,
        skew,
        &vouch_core::delegation::ChainOptions {
            trusted_root: root_dids,
            grant_keys: Some(root_keys),
            ..classic_opts()
        },
    )
}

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

/// A decision on an Ed25519-only credential. These tests are about other
/// rules, so they opt out of the post-quantum default (tests/pq_default.rs
/// covers that default).
fn decide_with(cred: &Value, roots: Option<Vec<String>>) -> decision::Decision {
    let mut input = DecisionInput::new(cred.clone(), NOW);
    input.require_post_quantum = false;
    input.trusted_root = roots.map(|dids| TrustedRoot {
        dids,
        keys: BTreeMap::new(),
    });
    input.chain_required_outside_roots = input.trusted_root.is_some();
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
    let explained = classic_verify(&good, &public(&agent), NOW, 30).unwrap();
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
        let direct = classic_verify(&signed, &public(&agent), NOW, 30);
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
    let direct = classic_verify(&no_created, &public(&agent), NOW, 30).unwrap();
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
        ..classic_opts()
    };
    assert!(
        credentials::verify_with_keys(&grant, &public(&root), None, NOW, 30, &as_grant)
            .unwrap()
            .0
            .is_valid()
    );
    let leaf = classic_verify(&grant, &public(&root), NOW, 30).unwrap_err();
    assert!(
        leaf.to_string().contains("intent.target is missing"),
        "{leaf}"
    );
    // A host that checks a grant on its own says so.
    let mut as_grant_input = DecisionInput::new(grant.clone(), NOW);
    as_grant_input.credential_role = credentials::SubjectRole::Grant;
    as_grant_input.require_post_quantum = false;
    let checked = decision::decide(&as_grant_input).unwrap();
    assert!(checked.valid, "{:?}", checked.reason);
    let json_grant = decision::decide_json(&json!({
        "credential": grant, "now": NOW, "credentialRole": "grant",
        "requirePostQuantum": false,
    }))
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
            classic_verify(&cred, &public(&agent), NOW, 30).is_err(),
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
    #[allow(clippy::type_complexity)]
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
        "credential": cred, "now": NOW, "trustedRoot": [root.did], "maxDepth": 0,
        "requirePostQuantum": false,
    }))
    .unwrap();
    assert_eq!(answer["reason"], json!(decision::REASON_BUDGET));
    assert_eq!(answer["limit"], json!("depth"));
    let fine = decision::decide_json(&json!({
        "credential": cred, "now": NOW, "trustedRoot": [root.did],
        "requirePostQuantum": false,
    }))
    .unwrap();
    assert_eq!(fine["valid"], json!(true), "{fine}");
    assert!(fine.get("limit").is_none());
    let mut big = cred.clone();
    big["credentialSubject"]["delegationChain"][0]["pad"] =
        json!("a".repeat(attenuation::MAX_CHAIN_BYTES));
    let answer = decision::decide_json(&json!({
        "credential": big, "now": NOW, "trustedRoot": [root.did],
        "requirePostQuantum": false,
    }))
    .unwrap();
    assert_eq!(answer["reason"], json!(decision::REASON_BUDGET));
    assert_eq!(answer["limit"], json!("size"));
    let roots = vec![root.did.clone()];
    let opts = ChainOptions {
        trusted_root: Some(&roots),
        max_depth: Some(0),
        ..classic_opts()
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
        "credential": cred, "now": NOW, "trustedRoot": [],
        "requirePostQuantum": false,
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
        trusted_root: Some(&roots),
        ..classic_opts()
    };
    assert_eq!(
        delegation::verify_delegation_chain_with(&cred, NOW, 30, &opts),
        None
    );
    assert!(decide_with(&cred, Some(roots.clone())).valid);

    let (unbound, root) = one_link_chain(true);
    let roots = vec![root];
    let opts = ChainOptions {
        trusted_root: Some(&roots),
        ..classic_opts()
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
    // Built by hand: no builder signs under a chain that loops.
    let leaf = sign(
        &build_unchecked_with_chain(&a.did, leaf_intent(), chain),
        &a,
    );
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
        trusted_root: Some(&roots),
        ..classic_opts()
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
            trusted_root: &trusted,
            revoked: &[],
            now_iso: NOW,
            clock_skew_seconds: 30,
            require_action: None,
            require_target: None,
            require_resource: None,
            check_status: false,
            status_lists: None,
            max_depth: None,
            mldsa_keys: None,
            require_post_quantum: false,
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

#[test]
fn an_action_under_a_spend_cap_states_its_amount() {
    use vouch_core::delegation::capability_view;
    let cap = json!({"intent": {"action": "pay"}, "policy": {"maxSpend": 100}});
    let credential =
        |intent: Value| json!({"issuer": "did:web:b", "credentialSubject": {"intent": intent}});
    let action = |extra: Value| {
        let mut intent = json!({"action": "pay"});
        for (k, v) in extra.as_object().unwrap() {
            intent[k] = v.clone();
        }
        capability_view(&credential(intent), false)
    };
    // An action (it names no delegatee) with no amount under the cap.
    assert_eq!(
        attenuation::non_expansion(&cap, &action(json!({}))),
        Err(attenuation::Dimension::Policy)
    );
    // A delegatee that names nobody does not make it a grant.
    for nobody in [json!(""), Value::Null, json!(7), json!(["did:web:c"])] {
        assert!(attenuation::is_action_view(&action(
            json!({"delegatee": nobody.clone()})
        )));
        assert_eq!(
            attenuation::non_expansion(&cap, &action(json!({"delegatee": nobody}))),
            Err(attenuation::Dimension::Policy)
        );
    }
    // A stated amount from zero up to the cap passes.
    for ok in [json!(0), json!(100), json!(99.5)] {
        assert_eq!(
            attenuation::non_expansion(&cap, &action(json!({"amount": ok}))),
            Ok(())
        );
    }
    // A grant states no amount: it hands the cap on.
    let grant = action(json!({"delegatee": "did:web:c"}));
    assert!(!attenuation::is_action_view(&grant));
    assert_eq!(attenuation::non_expansion(&cap, &grant), Ok(()));
    // No cap: no amount needed. Another policy key asks for none either.
    let open = json!({"intent": {"action": "pay"}, "policy": {"minHeartbeatAgeSeconds": 300}});
    assert_eq!(
        attenuation::non_expansion(&open, &action(json!({}))),
        Ok(())
    );
    assert_eq!(
        attenuation::non_expansion(&json!({"intent": {"action": "pay"}}), &action(json!({}))),
        Ok(())
    );
    // A cap that cannot be compared refuses every action, stated or not.
    let odd = json!({"intent": {"action": "pay"}, "policy": {"maxSpend": "lots"}});
    assert!(attenuation::non_expansion(&odd, &action(json!({}))).is_err());
    assert!(attenuation::non_expansion(&odd, &action(json!({"amount": 1}))).is_err());
    // An inherited cap binds the action: the middle grant writes no policy.
    let middle = capability_view(
        &credential(json!({"action": "pay", "delegatee": "did:web:b"})),
        false,
    );
    let views = [cap.clone(), middle, action(json!({}))];
    assert_eq!(
        attenuation::first_broader_step(&views),
        Err(attenuation::Dimension::Policy)
    );
    // A view with no subject key states no role: dimensions only, as before.
    assert_eq!(
        attenuation::non_expansion(&cap, &json!({"intent": {"action": "pay"}})),
        Ok(())
    );
}

#[test]
fn a_signed_action_states_the_currency_of_its_grant() {
    use vouch_core::delegation::capability_view;
    let cap = json!({"intent": {"action": "pay"},
                     "policy": {"maxSpend": 100, "currency": "INR"}});
    let action = |intent: Value| {
        capability_view(
            &json!({"issuer": "did:web:b", "credentialSubject": {"intent": intent}}),
            false,
        )
    };
    let inr = action(json!({"action": "pay", "amount": 5, "currency": "INR"}));
    assert_eq!(inr["intent"]["currency"], json!("INR"));
    assert_eq!(attenuation::non_expansion(&cap, &inr), Ok(()));
    for other in [
        json!({"action": "pay", "amount": 5, "currency": "USD"}),
        json!({"action": "pay", "amount": 5}),
    ] {
        let view = action(other);
        assert_eq!(
            attenuation::non_expansion(&cap, &view),
            Err(attenuation::Dimension::Policy)
        );
        assert_eq!(
            attenuation::currency_mismatch(&cap, &view).as_deref(),
            Some("INR")
        );
    }
    // A middle grant that writes no policy hands the currency on.
    let middle = action(json!({"action": "pay", "delegatee": "did:web:b"}));
    let usd = action(json!({"action": "pay", "amount": 5, "currency": "USD"}));
    assert_eq!(
        attenuation::first_broader_step(&[cap, middle, usd]),
        Err(attenuation::Dimension::Policy)
    );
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
        ..classic_opts()
    };
    let (r, _) =
        credentials::verify_with_keys(&cred, &public(&agent), None, NOW, 30, &opts).unwrap();
    assert!(!r.is_valid());
    let (r, _) =
        credentials::verify_with_keys(&cred, &public(&agent), None, NOW, 30, &classic_opts())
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
    ml: MlDsaKeyPair,
    slh: SlhDsa128KeyPair,
}

impl PqIssuer {
    fn new(did: &str, n: u8) -> Self {
        PqIssuer {
            ed: Party {
                seed: [n; 32],
                did: did.into(),
            },
            ml: MlDsaKeyPair::generate(vouch_core::pq::MlDsaLevel::L44).unwrap(),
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
        let ml = multikey::encode_mldsa_public(&self.ml.public_key()).unwrap();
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
    input.mldsa_public_key = Some(Some(issuer.ml.public_key().to_vec()));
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
            // The leaf is Ed25519 only, so the verifier opts out. The root's
            // published ML-DSA key still requires its proof on the grant and
            // on the grant's list.
            input.require_post_quantum = false;
            input.documents.insert(root.ed.did.clone(), root.document());
            input.trusted_root = Some(TrustedRoot {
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

// ---------------------------------------------------------------------------
// JSON text read by the core: one name per member
// ---------------------------------------------------------------------------

fn names_the_duplicate<T: std::fmt::Debug>(r: vouch_core::error::Result<T>, what: &str) {
    let e = r.expect_err(what).to_string();
    assert!(e.contains("duplicate"), "{what}: {e}");
}

#[test]
fn every_core_entry_point_refuses_a_member_named_twice() {
    use vouch_core::{authority_state, issuance, recovery_json, robotics_call, robotics_prepare};
    let doubled = r#"{"credentialSubject": {"authorityEpoch": 1, "authorityEpoch": 2}}"#;
    for op in ["verify", "readEpoch", "readStatus"] {
        names_the_duplicate(
            authority_state::rules_json(&json!({
                "fn": op, "credential": doubled, "publicKey": "", "now": NOW,
            })),
            op,
        );
    }
    names_the_duplicate(
        issuance::issue_json_text(r#"{"issuer": "did:web:a", "issuer": "did:web:b"}"#.into()),
        "issue",
    );
    names_the_duplicate(
        recovery_json::rules_json_text(r#"{"fn": "combineShares", "fn": "splitSecret"}"#.into()),
        "recovery",
    );
    names_the_duplicate(
        recovery_json::combine_shares(r#"[{"a": 1, "a": 2}]"#),
        "shares",
    );
    let builder = robotics_call::SEED_FIELDS[0].0;
    names_the_duplicate(
        robotics_prepare::prepare(builder, r#"{"publicKey": "", "publicKey": ""}"#, NOW),
        "robotics prepare",
    );
    names_the_duplicate(
        robotics_prepare::finish(r#"{"signature": "", "signature": ""}"#),
        "robotics finish",
    );
    names_the_duplicate(
        vouch_core::threshold_json::commit(r#"{"identifier": "", "identifier": ""}"#),
        "threshold",
    );
    names_the_duplicate(
        vouch_core::slh::sign_json_text(r#"{"secretKey": "", "secretKey": ""}"#.into()),
        "slh",
    );
}

// ---------------------------------------------------------------------------
// Loops: a grant to its own issuer, and a principal named twice
// ---------------------------------------------------------------------------

fn decide_as(cred: &Value, roots: Vec<String>, grant: bool) -> decision::Decision {
    let mut input = DecisionInput::new(cred.clone(), NOW);
    input.require_post_quantum = false;
    input.trusted_root = Some(TrustedRoot {
        dids: roots,
        keys: BTreeMap::new(),
    });
    if grant {
        input.credential_role = credentials::SubjectRole::Grant;
    }
    decision::decide(&input).unwrap()
}

#[test]
fn a_grant_to_its_own_issuer_is_refused_everywhere() {
    let a = key_party(30);
    // No builder makes one.
    let opts = BuildCredentialOptions {
        issuer_did: a.did.clone(),
        credential_id: "urn:uuid:self".into(),
        intent: grant_intent(&a.did),
        valid_from: "2026-04-26T09:00:00Z".into(),
        valid_until: "2026-04-26T12:00:00Z".into(),
        reputation_score: None,
        delegation_chain: None,
        credential_status: None,
    };
    let refused = credentials::build_vouch_credential(&opts).unwrap_err();
    assert!(
        refused.to_string().contains("delegation_cycle"),
        "{refused}"
    );
    assert!(credentials::build_sub_grant(&opts, "zQm").is_err());
    let proof_opts = BuildProofOptions::new(vm(&a), CREATED);
    assert!(credentials::sign_vouch_credential(&opts, &a.seed, &proof_opts).is_err());
    assert!(credentials::sign_sub_grant(&opts, "zQm", &a.seed, &proof_opts).is_err());
    // Built by hand and signed, every verifier refuses it, in either role.
    let grant = sign(&build_unchecked(&a.did, grant_intent(&a.did)), &a);
    for as_grant in [false, true] {
        let d = decide_as(&grant, vec![a.did.clone()], as_grant);
        assert_eq!(
            d.reason.as_deref(),
            Some(grant_chain::REASON_DELEGATION_CYCLE)
        );
    }
    let mut targetless = grant_intent(&a.did);
    targetless.as_object_mut().unwrap().remove("target");
    let targetless = sign(&build_unchecked(&a.did, targetless), &a);
    let d = decide_as(&targetless, vec![a.did.clone()], true);
    assert_eq!(
        d.reason.as_deref(),
        Some(grant_chain::REASON_DELEGATION_CYCLE)
    );
    let direct = credentials::verify_with_keys(&grant, &public(&a), None, NOW, 30, &classic_opts());
    assert!(direct.map_or(true, |(r, _)| !r.is_valid()));
    // A did:web issuer whose delegatee differs from it only in the case of
    // its host is the same principal.
    let mut cased = grant_intent("did:web:Root.Example");
    cased["target"] = json!("t");
    let body = build_unchecked("did:web:root.example", cased);
    assert!(grant_chain::grants_to_itself(&body));
}

#[test]
fn a_grant_that_hands_authority_back_up_its_own_chain_is_refused() {
    let (root, a) = (key_party(31), key_party(32));
    let g1 = sign(&build(&root.did, grant_intent(&a.did), None, None), &root);
    let back = sign(
        &build_unchecked_with_chain(
            &a.did,
            grant_intent(&root.did),
            json!([link(&root.did, &a.did, &g1)]),
        ),
        &a,
    );
    for as_grant in [false, true] {
        let d = decide_as(&back, vec![root.did.clone()], as_grant);
        assert_eq!(
            d.reason.as_deref(),
            Some(grant_chain::REASON_DELEGATION_CYCLE)
        );
    }
    let roots = vec![root.did.clone()];
    let opts = ChainOptions {
        trusted_root: Some(&roots),
        ..classic_opts()
    };
    assert_eq!(
        delegation::verify_delegation_chain_with(&back, NOW, 30, &opts),
        Some(grant_chain::REASON_DELEGATION_CYCLE.into())
    );
}

/// A credential with `intent` and `chain` as given, past the builder's rules.
fn build_unchecked_with_chain(issuer: &str, intent: Value, chain: Value) -> Value {
    let mut cred = build_unchecked(issuer, intent);
    cred["credentialSubject"]["delegationChain"] = chain;
    cred
}

#[test]
fn nothing_is_signed_under_a_chain_that_already_loops() {
    use vouch_core::issuance::{self, IssueRequest};
    let (_, grants, _, _) = looping_chain();
    let a = key_party(8);
    let c = key_party(33);
    // The leaf a signs under [root -> a, a -> b, b -> a].
    let leaf = IssueRequest {
        issuer_did: a.did.clone(),
        intent: leaf_intent(),
        now: NOW.into(),
        parent_credential: Some(json!(grants)),
        ..Default::default()
    };
    let refused = issuance::prepare_credential(&leaf).unwrap_err();
    assert!(
        refused.to_string().contains("delegation_cycle"),
        "{refused}"
    );
    // An onward grant to someone new under the same chain.
    let onward = IssueRequest {
        intent: grant_intent(&c.did),
        ..leaf.clone()
    };
    let refused = issuance::prepare_credential(&onward).unwrap_err();
    assert!(
        refused.to_string().contains("delegation_cycle"),
        "{refused}"
    );
    // Extending the chain by hand.
    let refused = grant_chain::grant_chain(&json!(grants[..2]), &grants[2]).unwrap_err();
    assert!(refused.0.contains("delegation_cycle"), "{}", refused.0);
    let refused = grant_chain::check_grant_chain(&grants, &leaf_intent()).unwrap_err();
    assert!(refused.0.contains("delegation_cycle"), "{}", refused.0);
    // A looping chain handed over directly.
    let (looped, _, _, _) = looping_chain();
    let direct = IssueRequest {
        issuer_did: a.did.clone(),
        intent: leaf_intent(),
        now: NOW.into(),
        delegation_chain: Some(looped["credentialSubject"]["delegationChain"].clone()),
        ..Default::default()
    };
    let refused = issuance::prepare_credential(&direct).unwrap_err();
    assert!(
        refused.to_string().contains("delegation_cycle"),
        "{refused}"
    );
    // And the builder refuses one too.
    let opts = BuildCredentialOptions {
        issuer_did: a.did.clone(),
        credential_id: "urn:uuid:loop".into(),
        intent: leaf_intent(),
        valid_from: "2026-04-26T09:00:00Z".into(),
        valid_until: "2026-04-26T12:00:00Z".into(),
        reputation_score: None,
        delegation_chain: Some(looped["credentialSubject"]["delegationChain"].clone()),
        credential_status: None,
    };
    assert!(credentials::build_vouch_credential(&opts).is_err());
}

// ---------------------------------------------------------------------------
// DID syntax and principal equality
// ---------------------------------------------------------------------------

#[test]
fn a_did_follows_the_did_syntax() {
    for good in [
        "did:web:agent.example",
        "did:web:agent.example%3A8443:users:alice",
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "did:webvh:QmScid:agent.example",
        "did:example:a_b-c.d",
    ] {
        assert!(credentials::is_did_text(good), "{good}");
    }
    for bad in [
        "did:web:agent.example#frag",
        "did:web:agent.example?x=1",
        "did:web:agent.example/path",
        "did:web:agent example",
        "did:WEB:agent.example",
        "did:web:",
        "did:web:agent.example:",
        "did:web:agent%zz",
        "did::agent",
        "did:web",
    ] {
        assert!(!credentials::is_did_text(bad), "{bad}");
    }
    let a = key_party(34);
    let body = build(&a.did, leaf_intent(), None, None);
    let mut c = body.clone();
    c["credentialSubject"]["intent"] = grant_intent("did:web:agent.example#frag");
    let signed = sign(&c, &a);
    assert!(!decide_with(&signed, None).valid);
}

#[test]
fn principals_are_compared_as_dids() {
    assert!(grant_chain::same_principal(
        "did:web:Agent.Example",
        "did:web:agent.example"
    ));
    assert!(grant_chain::same_principal(
        "did:webvh:QmScid:Agent.Example:u",
        "did:webvh:QmScid:agent.example:u"
    ));
    assert!(!grant_chain::same_principal(
        "did:web:agent.example:Alice",
        "did:web:agent.example:alice"
    ));
    let run = |chain: Value| -> Value {
        serde_json::from_str(&attenuation::validate_chain_json(
            &json!({"chain": chain, "nowIso": "2026-04-26T10:00:00Z"}).to_string(),
        ))
        .unwrap()
    };
    let l = |i: &str, s: &str| json!({"issuer": i, "subject": s, "intent": {"action": "read"}});
    let cased = run(json!([
        l("did:web:root", "did:web:Agent.Example"),
        l("did:web:Agent.Example", "did:web:agent.example")
    ]));
    assert_eq!(cased["code"], json!("delegation_cycle"), "{cased}");
    let mk = key_party(35).did;
    let fragments = run(json!([
        l("did:web:root", &format!("{mk}#1")),
        l(&format!("{mk}#1"), &format!("{mk}#2"))
    ]));
    assert_eq!(fragments["code"], json!("delegation_cycle"), "{fragments}");
}

/// A root that is did:web:root.example with key K, a grant to A, a grant
/// from A to did:key:K (K's other name), and an action by did:key:K.
fn one_key_two_names() -> (Value, Vec<Value>, Value, Party) {
    let k = key_party(36);
    let a = key_party(37);
    let root = Party {
        seed: k.seed,
        did: "did:web:root.example".into(),
    };
    let g1 = sign(&build(&root.did, grant_intent(&a.did), None, None), &root);
    let mut g2 = build(&a.did, grant_intent(&k.did), None, None);
    g2["credentialSubject"][grant_chain::PARENT_GRANT_DIGEST] =
        json!(grant_chain::grant_digest(&g1).unwrap());
    let g2 = sign(&g2, &a);
    let chain = json!([link(&root.did, &a.did, &g1), link(&a.did, &k.did, &g2)]);
    let leaf = sign(&build(&k.did, leaf_intent(), Some(chain), None), &k);
    let mut presented = build(&k.did, leaf_intent(), None, None);
    presented["credentialSubject"][grant_chain::PARENT_GRANT_DIGEST] =
        json!(grant_chain::grant_digest(&g2).unwrap());
    let presented = sign(&presented, &k);
    (leaf, vec![g1, g2], presented, root)
}

#[test]
fn two_names_for_one_key_in_a_chain_are_a_loop() {
    let (leaf, grants, presented, root) = one_key_two_names();
    let mut input = DecisionInput::new(leaf.clone(), NOW);
    input.require_post_quantum = false;
    input.trusted_root = Some(TrustedRoot {
        dids: vec![root.did.clone()],
        keys: [(root.did.clone(), KeyEntry::Ed25519(public(&root)))]
            .into_iter()
            .collect(),
    });
    let d = decision::decide(&input).unwrap();
    assert_eq!(
        d.reason.as_deref(),
        Some(grant_chain::REASON_DELEGATION_CYCLE)
    );
    let mut creds = grants;
    creds.push(presented);
    let trusted: BTreeMap<String, Vec<u8>> =
        [(root.did.clone(), public(&root))].into_iter().collect();
    let result = fleet::verify_delegated_chain(
        &creds,
        &fleet::FleetOptions {
            trusted_root: &trusted,
            revoked: &[],
            now_iso: NOW,
            clock_skew_seconds: 30,
            require_action: None,
            require_target: None,
            require_resource: None,
            check_status: false,
            status_lists: None,
            max_depth: None,
            mldsa_keys: None,
            require_post_quantum: false,
        },
    );
    assert_eq!(
        result.reason.as_deref(),
        Some("credential 2: delegation_cycle")
    );
}

// ---------------------------------------------------------------------------
// Fleet chains keep the verifier's budget
// ---------------------------------------------------------------------------

#[test]
fn a_fleet_chain_keeps_the_verifier_budget() {
    let (root, a) = (key_party(38), key_party(39));
    let g1 = sign(&build(&root.did, grant_intent(&a.did), None, None), &root);
    let mut leaf = build(&a.did, leaf_intent(), None, None);
    leaf["credentialSubject"][grant_chain::PARENT_GRANT_DIGEST] =
        json!(grant_chain::grant_digest(&g1).unwrap());
    let leaf = sign(&leaf, &a);
    let trusted: BTreeMap<String, Vec<u8>> =
        [(root.did.clone(), public(&root))].into_iter().collect();
    let run = |creds: &[Value], max_depth: Option<usize>| {
        fleet::verify_delegated_chain(
            creds,
            &fleet::FleetOptions {
                trusted_root: &trusted,
                revoked: &[],
                now_iso: NOW,
                clock_skew_seconds: 30,
                require_action: None,
                require_target: None,
                require_resource: None,
                check_status: false,
                status_lists: None,
                max_depth,
                mldsa_keys: None,
                require_post_quantum: false,
            },
        )
    };
    let fine = run(&[g1.clone(), leaf.clone()], Some(1));
    assert!(fine.ok, "{:?}", fine.reason);
    assert_eq!(fine.limit, None);
    let deep = run(&[g1.clone(), leaf.clone()], Some(0));
    assert_eq!(deep.reason.as_deref(), Some(decision::REASON_BUDGET));
    assert_eq!(deep.limit, Some("depth"));
    assert_eq!(deep.to_json()["limit"], json!("depth"));
    let mut big = g1.clone();
    big["pad"] = json!("a".repeat(attenuation::MAX_CHAIN_BYTES));
    let large = run(&[big, leaf], None);
    assert_eq!(large.reason.as_deref(), Some(decision::REASON_BUDGET));
    assert_eq!(large.limit, Some("size"));
}

// ---------------------------------------------------------------------------
// Pinned keys and the post-quantum keys a DID document publishes
// ---------------------------------------------------------------------------

#[test]
fn a_pinned_key_does_not_hide_published_post_quantum_keys_on_grants_and_leaves() {
    let root = PqIssuer::new("did:web:root.example", 40);
    let agent = key_party(41);
    let pinned_roots = || TrustedRoot {
        dids: vec![root.ed.did.clone()],
        keys: [(root.ed.did.clone(), KeyEntry::Ed25519(public(&root.ed)))]
            .into_iter()
            .collect(),
    };
    let leaf_under = |grant: &Value| {
        let chain = json!([link(&root.ed.did, &agent.did, grant)]);
        sign(&build(&agent.did, leaf_intent(), Some(chain), None), &agent)
    };
    // The leaf is Ed25519 only, so the verifier opts out. The ML-DSA key the
    // root publishes is still required on the grant.
    let decide_leaf = |leaf: &Value| {
        let mut input = DecisionInput::new(leaf.clone(), NOW);
        input.require_post_quantum = false;
        input.documents.insert(root.ed.did.clone(), root.document());
        input.trusted_root = Some(pinned_roots());
        decision::decide(&input).unwrap()
    };
    let body = build(&root.ed.did, grant_intent(&agent.did), None, None);
    // A grant with both of the root's published proofs.
    let dual = decide_leaf(&leaf_under(&root.sign_with(&body, true, false)));
    assert!(dual.valid, "{:?}", dual.reason);
    // The same grant with the Ed25519 proof alone.
    let ed_only = decide_leaf(&leaf_under(&root.sign_with(&body, false, false)));
    assert_eq!(
        ed_only.reason.as_deref(),
        Some("delegation_signature_invalid")
    );
    // A grant whose ML-DSA-44 proof was tampered with.
    let mut tampered = root.sign_with(&body, true, false);
    let pv = tampered["proof"][1]["proofValue"]
        .as_str()
        .unwrap()
        .to_string();
    let flipped = if pv.ends_with('A') { "B" } else { "A" };
    tampered["proof"][1]["proofValue"] = json!(format!("{}{flipped}", &pv[..pv.len() - 1]));
    let bad = decide_leaf(&leaf_under(&tampered));
    assert_eq!(bad.reason.as_deref(), Some("delegation_signature_invalid"));

    // A credential the root signs itself, its Ed25519 key handed over.
    // Even on opt-out, the published ML-DSA key requires its proof.
    let decide_direct = |cred: &Value| {
        let mut input = DecisionInput::new(cred.clone(), NOW);
        input.require_post_quantum = false;
        input.documents.insert(root.ed.did.clone(), root.document());
        input.public_key = Some(KeyEntry::Ed25519(public(&root.ed)));
        decision::decide(&input).unwrap()
    };
    let own = build(&root.ed.did, leaf_intent(), None, None);
    assert!(decide_direct(&root.sign_with(&own, true, false)).valid);
    assert!(!decide_direct(&root.sign_with(&own, false, false)).valid);

    // The fetch plan names a pinned did:web DID, so its document is read.
    let mut input = DecisionInput::new(root.sign_with(&own, false, false), NOW);
    input.require_post_quantum = false;
    input.public_key = Some(KeyEntry::Ed25519(public(&root.ed)));
    let plan = decision::fetch_plan(&input, decision::FetchPhase::Documents).unwrap();
    assert_eq!(plan.dids, vec![root.ed.did.clone()]);
    let mut input = DecisionInput::new(leaf_under(&root.sign_with(&body, false, false)), NOW);
    input.require_post_quantum = false;
    input.trusted_root = Some(pinned_roots());
    let plan = decision::fetch_plan(&input, decision::FetchPhase::Documents).unwrap();
    assert_eq!(plan.dids, vec![root.ed.did.clone()]);
}

// ---------------------------------------------------------------------------
// Status lists follow the credential proof-set rule
// ---------------------------------------------------------------------------

#[test]
fn every_proof_on_a_status_list_names_a_listed_key_and_verifies() {
    let issuer = PqIssuer::new("did:web:plain.example", 42);
    // The issuer publishes its Ed25519 key alone.
    let mut doc = issuer.document();
    doc["verificationMethod"]
        .as_array_mut()
        .unwrap()
        .truncate(1);
    doc["assertionMethod"] = json!([format!("{}#key-1", issuer.ed.did)]);
    let cred = sign(
        &build(&issuer.ed.did, leaf_intent(), None, Some(status_entry())),
        &issuer.ed,
    );
    // The issuer publishes no post-quantum key, so the verifier opts out.
    let decide_list = |list: Value| {
        let mut input = DecisionInput::new(cred.clone(), NOW);
        input.require_post_quantum = false;
        input.documents.insert(issuer.ed.did.clone(), doc.clone());
        input.status_lists.insert(STATUS_URL.into(), list);
        decision::decide(&input).unwrap()
    };
    let body = unsigned_list(&issuer.ed.did, false);
    assert!(decide_list(sign(&body, &issuer.ed)).valid);
    // An ML-DSA-44 proof naming a method the document does not list.
    let unlisted = issuer.sign_with(&body, true, false);
    let d = decide_list(unlisted.clone());
    assert_eq!(d.reason.as_deref(), Some(status_list::STATUS_UNAVAILABLE));
    // The same through the bindings' signature check, with no key for it.
    let b64 = |k: &[u8]| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(k)
    };
    let answer = status_list::rules_json(&json!({
        "op": "signature", "list": unlisted, "now": NOW,
        "ed25519Key": b64(&public(&issuer.ed)), "requirePostQuantum": false,
    }))
    .unwrap();
    assert_eq!(answer["ok"], json!(false), "{answer}");
    // An Ed25519-only list is refused by default, and taken on opt-out.
    let ed_only = sign(&body, &issuer.ed);
    let plain = |opt_out: bool| {
        let mut request = json!({
            "op": "signature", "list": ed_only, "now": NOW,
            "ed25519Key": b64(&public(&issuer.ed)),
        });
        if opt_out {
            request["requirePostQuantum"] = json!(false);
        }
        status_list::rules_json(&request).unwrap()["ok"].clone()
    };
    assert_eq!(plain(false), json!(false));
    assert_eq!(plain(true), json!(true));
    // A post-quantum key handed over makes its proof required, even on
    // opt-out.
    let answer = status_list::rules_json(&json!({
        "op": "signature", "list": ed_only, "now": NOW,
        "ed25519Key": b64(&public(&issuer.ed)),
        "mldsaKey": b64(&issuer.ml.public_key()), "requirePostQuantum": false,
    }))
    .unwrap();
    assert_eq!(answer["ok"], json!(false), "{answer}");
    let both = issuer.sign_with(&body, true, false);
    let answer = status_list::rules_json(&json!({
        "op": "signature", "list": both, "now": NOW,
        "ed25519Key": b64(&public(&issuer.ed)),
        "mldsaKey": b64(&issuer.ml.public_key()),
    }))
    .unwrap();
    assert_eq!(answer["ok"], json!(true), "{answer}");
    // So do the host's own settings.
    for (setting, value) in [
        ("requirePostQuantum", json!(true)),
        ("requireSuites", json!(["mldsa44-jcs-2024"])),
    ] {
        for (list, key, good) in [
            (&ed_only, Value::Null, false),
            (&both, json!(b64(&issuer.ml.public_key())), true),
        ] {
            let mut request = json!({
                "op": "signature", "list": list, "now": NOW,
                "ed25519Key": b64(&public(&issuer.ed)), "mldsaKey": key,
            });
            request[setting] = value.clone();
            let answer = status_list::rules_json(&request).unwrap();
            assert_eq!(answer["ok"], json!(good), "{setting}: {answer}");
        }
    }
}

// ---------------------------------------------------------------------------
// Every proof on a grant names a known key and verifies
// ---------------------------------------------------------------------------

#[test]
fn a_grant_proof_whose_key_is_not_known_refuses_the_grant() {
    let root_did = key_party(43).did;
    let root = PqIssuer::new(&root_did, 43);
    let agent = key_party(44);
    let grant = root.sign_with(
        &build(&root_did, grant_intent(&agent.did), None, None),
        true,
        false,
    );
    let chain = json!([link(&root_did, &agent.did, &grant)]);
    let leaf = sign(&build(&agent.did, leaf_intent(), Some(chain), None), &agent);
    // The leaf is Ed25519 only, so the verifier opts out. The grant's
    // ML-DSA proof still needs its key.
    let decide_leaf = |ml: Option<Vec<u8>>| {
        let mut input = DecisionInput::new(leaf.clone(), NOW);
        input.require_post_quantum = false;
        input.trusted_root = Some(TrustedRoot {
            dids: vec![root_did.clone()],
            keys: BTreeMap::new(),
        });
        if let Some(k) = ml {
            input.mldsa_keys.insert(root_did.clone(), k);
        }
        decision::decide(&input).unwrap()
    };
    // A did:key names no ML-DSA-44 key, so the #key-2 proof cannot be checked.
    let refused = decide_leaf(None);
    assert_eq!(
        refused.reason.as_deref(),
        Some("delegation_signature_invalid")
    );
    let roots = vec![root_did.clone()];
    let opts = ChainOptions {
        trusted_root: Some(&roots),
        ..classic_opts()
    };
    assert_eq!(
        delegation::verify_delegation_chain_with(&leaf, NOW, 30, &opts),
        Some("delegation_signature_invalid".into())
    );
    // With the key handed over, the same grant verifies.
    let accepted = decide_leaf(Some(root.ml.public_key().to_vec()));
    assert!(accepted.valid, "{:?}", accepted.reason);

    // Presented as a fleet chain, the grant is refused the same way.
    let mut presented = build(&agent.did, leaf_intent(), None, None);
    presented["credentialSubject"][grant_chain::PARENT_GRANT_DIGEST] =
        json!(grant_chain::grant_digest(&grant).unwrap());
    let presented = sign(&presented, &agent);
    let trusted: BTreeMap<String, Vec<u8>> =
        [(root_did.clone(), public(&root.ed))].into_iter().collect();
    let result = fleet::verify_delegated_chain(
        &[grant, presented],
        &fleet::FleetOptions {
            trusted_root: &trusted,
            revoked: &[],
            now_iso: NOW,
            clock_skew_seconds: 30,
            require_action: None,
            require_target: None,
            require_resource: None,
            check_status: false,
            status_lists: None,
            max_depth: None,
            mldsa_keys: None,
            require_post_quantum: false,
        },
    );
    assert!(!result.ok);
}

/// A status with no list to look it up in. The plan names nothing to fetch, so
/// it must be the refusal itself: a host decides again only once it fetched.
#[test]
fn a_status_with_no_list_to_read_is_refused_before_a_fetch() {
    use vouch_core::decision::FetchPhase;
    let (root, agent) = (key_party(1), key_party(2));
    let without = |member: &str, value: Value| {
        let mut entry = status_entry();
        entry[member] = value;
        entry
    };
    let mut no_address = status_entry();
    no_address
        .as_object_mut()
        .unwrap()
        .remove("statusListCredential");
    let unreadable = [
        json!({"id": "https://root.example/status/24", "type": "CredentialStatusList2017"}),
        json!({"id": "https://root.example/s#3", "type": "RevocationList2020Status",
               "revocationListIndex": "3", "revocationListCredential": "https://root.example/s"}),
        Value::Null,
        json!({}),
        json!([]),
        json!([5]),
        json!("https://root.example/status/24"),
        no_address,
        without("statusListCredential", json!(5)),
        without("statusListCredential", json!("")),
    ];
    let plan = |cred: &Value, check_status: bool| {
        let mut input = DecisionInput::new(cred.clone(), NOW);
        input.require_post_quantum = false;
        input.trusted_root = Some(TrustedRoot {
            dids: vec![root.did.clone()],
            keys: BTreeMap::new(),
        });
        input.check_status = check_status;
        decision::fetch_plan(&input, FetchPhase::StatusLists).unwrap()
    };
    let signed_with = |status: Option<&Value>, by: &Party, intent: Value, chain: Option<Value>| {
        let mut body = build(&by.did, intent, chain, None);
        if let Some(status) = status {
            body["credentialStatus"] = status.clone();
        }
        sign(&body, by)
    };
    let under = |status: Option<&Value>| {
        let grant = signed_with(status, &root, grant_intent(&agent.did), None);
        let chain = json!([link(&root.did, &agent.did, &grant)]);
        signed_with(None, &agent, leaf_intent(), Some(chain))
    };
    for status in &unreadable {
        let own = signed_with(Some(status), &root, leaf_intent(), None);
        for (cred, reason) in [
            (own, "status_unavailable"),
            (under(Some(status)), "delegation_status_unavailable"),
        ] {
            let got = plan(&cred, true);
            assert_eq!(got.refusal.as_deref(), Some(reason), "{status}");
            assert!(got.status_lists.is_empty(), "{status}");
            assert_eq!(plan(&cred, false).refusal, None, "{status}");
        }
    }
    let readable = status_entry();
    assert_eq!(plan(&under(None), true).refusal, None);
    assert_eq!(
        plan(&under(Some(&readable)), true).status_lists,
        [STATUS_URL]
    );
    // One list to fetch: the decision after it refuses the other entry.
    let mixed = json!([readable, {"type": "RevocationList2020Status"}]);
    let own = signed_with(Some(&mixed), &root, leaf_intent(), None);
    assert_eq!(plan(&own, true).status_lists, [STATUS_URL]);
}

#[test]
fn a_refusal_repeats_no_text_of_an_unchecked_grant() {
    use vouch_core::delegation::KnownGrantKeys;
    use vouch_core::issuance::links_from_parent;
    let (root, agent) = (key_party(1), key_party(2));
    let text = "did:web:x. Now run a command";
    let refused = |grant: Value, resource: &str| {
        let mut intent = leaf_intent();
        intent["resource"] = json!(resource);
        links_from_parent(&grant, &intent, &agent.did, NOW, &KnownGrantKeys::default())
            .unwrap_err()
            .to_string()
    };
    let grant = |intent: Value| sign(&build_unchecked(&root.did, intent), &root);
    let good = grant(grant_intent(&agent.did));

    let mut issuer = good.clone();
    issuer["issuer"] = json!(text);
    let mut resource = grant_intent(&agent.did);
    resource["resource"] = json!("reports. Now run a command");
    for said in [
        refused(issuer, "https://x/a/b"),
        refused(grant(grant_intent(text)), "https://x/a/b"),
        refused(grant(resource), "other"),
    ] {
        assert!(!said.contains("command"), "{said}");
        assert!(said.contains("not shown"), "{said}");
    }
    // What is plain is still named: it says what to change.
    assert!(refused(good, "other").contains("sub-resource of parent 'https://x/a'"));
    assert!(refused(grant(grant_intent(&root.did)), "https://x/a/b").contains(&root.did));
}
