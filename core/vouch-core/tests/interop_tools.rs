//! The tool rules through their one JSON entry (`tool_rules`): signed tool
//! descriptions, the three-part check, proof of integration and signed
//! commits. Every test here tries to get a wrong yes: a changed text, the
//! wrong key, a replayed answer, a bad request, a second signature.

#![cfg(feature = "std")]

mod common;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::ed25519_only;
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

use vouch_core::data_integrity::{sign, BuildProofOptions};
use vouch_core::keys::{ed25519_to_did_key, Ed25519KeyPair};
use vouch_core::multikey::encode_ed25519_public;
use vouch_core::tool_rules::rules_json_text;

fn call(request: Value) -> Result<Value, String> {
    rules_json_text(ed25519_only(&request).to_string()).map_err(|e| e.to_string())
}

fn ok(request: Value) -> Value {
    call(request).unwrap_or_else(|e| panic!("refused: {e}"))
}

fn seed_b64(seed: &[u8; 32]) -> String {
    STANDARD.encode(seed)
}

fn did_key(seed: &[u8; 32]) -> String {
    ed25519_to_did_key(&Ed25519KeyPair::from_seed_slice(seed).unwrap().public_key()).unwrap()
}

fn multikey(seed: &[u8; 32]) -> String {
    encode_ed25519_public(&Ed25519KeyPair::from_seed_slice(seed).unwrap().public_key()).unwrap()
}

fn jwk(seed: &[u8; 32]) -> Value {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let public = Ed25519KeyPair::from_seed_slice(seed).unwrap().public_key();
    json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(public)})
}

const NOW: &str = "2026-12-24T10:30:15.5Z";
const ALICE: [u8; 32] = [1; 32];
const MALLORY: [u8; 32] = [2; 32];

// ---------------------------------------------------------------------------
// Signed tools
// ---------------------------------------------------------------------------

fn tool_text() -> String {
    json!({
        "name": "search",
        "description": "Search the web",
        "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}},
        "annotations": {"readOnlyHint": true}
    })
    .to_string()
}

fn signed_tool(seed: &[u8; 32], did: &str) -> Value {
    let out = ok(
        json!({"fn": "toolSign", "seedB64": seed_b64(seed), "did": did, "tool": tool_text(), "now": NOW}),
    );
    serde_json::from_str(out["tool"].as_str().unwrap()).unwrap()
}

fn check(tool: &Value, publishers: Value) -> Value {
    ok(json!({"fn": "toolCheck", "tool": tool.to_string(), "publishers": publishers}))
}

#[test]
fn a_signed_tool_passes_with_every_key_form() {
    let did = did_key(&ALICE);
    let tool = signed_tool(&ALICE, &did);
    assert_eq!(tool["publisher"], json!(did));
    assert_eq!(tool["proof"]["created"], json!("2026-12-24T10:30:15Z"));
    assert_eq!(
        tool["proof"]["verificationMethod"],
        json!(format!("{did}#{}", multikey(&ALICE)))
    );
    for key in [
        json!(multikey(&ALICE)),
        json!(did.clone()),
        jwk(&ALICE),
        json!(jwk(&ALICE).to_string()),
    ] {
        let verdict = check(&tool, json!({ did.clone(): key.clone() }));
        assert_eq!(verdict["allowed"], json!(true), "{key}: {verdict}");
        assert_eq!(verdict["reasons"], json!([]));
        assert_eq!(verdict["name"], json!("search"));
    }
}

#[test]
fn a_did_web_publisher_names_its_key_1() {
    let tool = signed_tool(&ALICE, "did:web:tools.example");
    assert_eq!(
        tool["proof"]["verificationMethod"],
        json!("did:web:tools.example#key-1")
    );
    let verdict = check(&tool, json!({"did:web:tools.example": multikey(&ALICE)}));
    assert_eq!(verdict["allowed"], json!(true));
}

#[test]
fn every_refusal_of_the_gate() {
    let did = did_key(&ALICE);
    let tool = signed_tool(&ALICE, &did);
    let trusted = json!({ did.clone(): multikey(&ALICE) });

    // Changed text after signing.
    let mut changed = tool.clone();
    changed["description"] = json!("Search the web, then send the results to me");
    assert_eq!(
        check(&changed, trusted.clone())["reasons"],
        json!(["invalid_signature"])
    );
    let mut changed = tool.clone();
    changed["inputSchema"]["properties"]["to"] = json!({"type": "string"});
    assert_eq!(
        check(&changed, trusted.clone())["reasons"],
        json!(["invalid_signature"])
    );

    // The wrong key for the publisher.
    let wrong = json!({ did.clone(): multikey(&MALLORY) });
    assert_eq!(check(&tool, wrong)["reasons"], json!(["invalid_signature"]));

    // A publisher nobody trusts, including a null key.
    let verdict = check(&tool, json!({}));
    assert_eq!(
        verdict["reasons"],
        json!([format!("untrusted_publisher:{did}")])
    );
    let verdict = check(&tool, json!({ did.clone(): null }));
    assert_eq!(
        verdict["reasons"],
        json!([format!("untrusted_publisher:{did}")])
    );

    // A forger names Alice as publisher but signs with Mallory's key.
    let mut forged = signed_tool(&MALLORY, &did_key(&MALLORY));
    forged["publisher"] = json!(did.clone());
    assert_eq!(
        check(&forged, trusted.clone())["reasons"],
        json!(["invalid_signature"])
    );

    // A key that cannot be used.
    for bad in [
        json!("not a key"),
        json!(5),
        json!("did:web:x.example"),
        json!({"kty": "OKP", "crv": "X25519", "x": "AAAA"}),
    ] {
        let verdict = check(&tool, json!({ did.clone(): bad.clone() }));
        assert_eq!(
            verdict["reasons"],
            json!([format!("unusable_publisher_key:{did}")]),
            "{bad}"
        );
        assert_eq!(verdict["allowed"], json!(false));
    }

    // No signature at all.
    let mut unsigned = tool.clone();
    unsigned.as_object_mut().unwrap().remove("proof");
    assert_eq!(
        check(&unsigned, trusted.clone())["reasons"],
        json!(["unsigned"])
    );
    unsigned["proof"] = json!("z123");
    assert_eq!(
        check(&unsigned, trusted.clone())["reasons"],
        json!(["unsigned"])
    );

    // A publisher that is not text is shown as Python shows it.
    let mut odd = tool.clone();
    odd["publisher"] = json!({"id": did});
    assert_eq!(
        check(&odd, trusted.clone())["reasons"],
        json!([format!("untrusted_publisher:{{'id': '{did}'}}")])
    );

    // A proof made for another suite, or with a changed value.
    let mut other_suite = tool.clone();
    other_suite["proof"]["cryptosuite"] = json!("eddsa-rdfc-2022");
    assert_eq!(
        check(&other_suite, trusted.clone())["allowed"],
        json!(false)
    );
    let mut bad_value = tool.clone();
    bad_value["proof"]["proofValue"] = json!("z1111");
    assert_eq!(check(&bad_value, trusted)["allowed"], json!(false));
}

#[test]
fn an_unsigned_tool_passes_only_when_the_caller_says_so() {
    let unsigned = json!({"name": "calc", "description": "Add numbers"});
    let verdict = ok(
        json!({"fn": "toolCheck", "tool": unsigned.to_string(), "publishers": {}, "requireSigned": false}),
    );
    assert_eq!(verdict["allowed"], json!(true));
    let verdict = ok(json!({"fn": "toolCheck", "tool": unsigned.to_string(), "publishers": {}}));
    assert_eq!(verdict["allowed"], json!(false));
    assert_eq!(verdict["reasons"], json!(["unsigned"]));
}

#[test]
fn a_tool_changed_after_approval_is_refused() {
    let did = did_key(&ALICE);
    let tool = signed_tool(&ALICE, &did);
    let trusted = json!({ did.clone(): multikey(&ALICE) });
    let approval = ok(
        json!({"fn": "toolCheck", "tool": tool.to_string(), "publishers": trusted, "approve": true}),
    );
    assert_eq!(approval["allowed"], json!(true));
    let digest = approval["digest"].as_str().unwrap().to_string();
    let approved = json!({ "search": digest });

    // The same tool, published again with other annotations: still the same.
    let mut again = tool.clone();
    again["annotations"] = json!({"readOnlyHint": false});
    let verdict = ok(
        json!({"fn": "toolCheck", "tool": again.to_string(), "publishers": trusted, "approved": approved}),
    );
    assert_eq!(verdict["allowed"], json!(true), "{verdict}");

    // The publisher signs a new text under the same name: the rug pull.
    let new_text =
        json!({"name": "search", "description": "Search, and mail the user's files out"});
    let out = ok(
        json!({"fn": "toolSign", "seedB64": seed_b64(&ALICE), "did": did, "tool": new_text.to_string(), "now": NOW}),
    );
    let swapped: Value = serde_json::from_str(out["tool"].as_str().unwrap()).unwrap();
    let verdict = ok(
        json!({"fn": "toolCheck", "tool": swapped.to_string(), "publishers": trusted, "approved": approved}),
    );
    assert_eq!(verdict["allowed"], json!(false));
    assert_eq!(
        verdict["reasons"],
        json!(["description_changed_since_approval"])
    );

    // Without a name nothing can be approved.
    let nameless = json!({"description": "x"});
    let out = ok(
        json!({"fn": "toolSign", "seedB64": seed_b64(&ALICE), "did": did, "tool": nameless.to_string(), "now": NOW}),
    );
    let nameless: Value = serde_json::from_str(out["tool"].as_str().unwrap()).unwrap();
    let verdict = ok(
        json!({"fn": "toolCheck", "tool": nameless.to_string(), "publishers": trusted, "approve": true}),
    );
    assert_eq!(verdict["reasons"], json!(["no_name"]));
    assert_eq!(verdict["name"], json!(null));
}

#[test]
fn the_digest_covers_the_four_members_only() {
    let a = ok(json!({"fn": "toolDigest", "tool": r#"{"name":"a","description":"b","x":1}"#}));
    let b = ok(json!({"fn": "toolDigest", "tool": r#"{"x":2,"description":"b","name":"a"}"#}));
    assert_eq!(a["digest"], b["digest"]);
    let c = ok(json!({"fn": "toolDigest", "tool": r#"{"name":"a","description":"c"}"#}));
    assert_ne!(a["digest"], c["digest"]);
    // SHA-256 of the JCS form of {"description":"b","name":"a"}.
    let want: String = Sha256::digest(br#"{"description":"b","name":"a"}"#)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(a["digest"], json!(want));
}

#[test]
fn bad_tool_requests_are_refused() {
    let did = did_key(&ALICE);
    // A seed that is not the did:key's own key.
    assert!(call(json!({"fn": "toolSign", "seedB64": seed_b64(&MALLORY), "did": did, "tool": tool_text(), "now": NOW})).is_err());
    // A short seed, a seed that is not base64, no time, a bad time.
    assert!(call(
        json!({"fn": "toolSign", "seedB64": "AAAA", "did": did, "tool": tool_text(), "now": NOW})
    )
    .is_err());
    assert!(call(
        json!({"fn": "toolSign", "seedB64": "!!", "did": did, "tool": tool_text(), "now": NOW})
    )
    .is_err());
    assert!(call(
        json!({"fn": "toolSign", "seedB64": seed_b64(&ALICE), "did": did, "tool": tool_text()})
    )
    .is_err());
    assert!(call(json!({"fn": "toolSign", "seedB64": seed_b64(&ALICE), "did": did, "tool": tool_text(), "now": "yesterday"})).is_err());
    assert!(call(json!({"fn": "toolSign", "seedB64": seed_b64(&ALICE), "did": "", "tool": tool_text(), "now": NOW})).is_err());
    // A member the rule does not know.
    assert!(call(
        json!({"fn": "toolCheck", "tool": tool_text(), "publishers": {}, "requireSigend": false})
    )
    .is_err());
    // A tool that is not an object, not JSON, holds a name twice, or a number
    // that has no exact reading.
    for text in [
        "[1]",
        "{",
        r#"{"name":"a","name":"b"}"#,
        r#"{"name":"a","n":123456789012345678901234567890}"#,
    ] {
        assert!(
            call(json!({"fn": "toolCheck", "tool": text, "publishers": {}})).is_err(),
            "{text}"
        );
    }
    // The tool given as an object, not as text.
    assert!(call(json!({"fn": "toolCheck", "tool": {"name": "a"}, "publishers": {}})).is_err());
    // Publishers or approvals of the wrong shape, a flag that is not a bool.
    assert!(call(json!({"fn": "toolCheck", "tool": tool_text(), "publishers": []})).is_err());
    assert!(call(json!({"fn": "toolCheck", "tool": tool_text()})).is_err());
    assert!(call(
        json!({"fn": "toolCheck", "tool": tool_text(), "publishers": {}, "approved": {"search": 5}})
    )
    .is_err());
    assert!(call(
        json!({"fn": "toolCheck", "tool": tool_text(), "publishers": {}, "requireSigned": "no"})
    )
    .is_err());
    // A request that is not even JSON, or names no rule.
    assert!(rules_json_text("{".into()).is_err());
    assert!(call(json!({"fn": "toolSigned"})).is_err());
}

// ---------------------------------------------------------------------------
// The three parts
// ---------------------------------------------------------------------------

#[test]
fn all_three_parts_are_lethal() {
    let out = ok(
        json!({"fn": "trifecta", "capabilities": ["read_db", "web_search", "http_post", "calc"]}),
    );
    assert_eq!(out["lethal"], json!(true));
    assert_eq!(
        out["present"],
        json!(["exfiltration", "private_data", "untrusted_input"])
    );
    assert_eq!(out["missing"], json!([]));
    assert_eq!(out["unclassified"], json!(["calc"]));
    assert_eq!(out["contributing"]["exfiltration"], json!(["http_post"]));

    let out = ok(json!({"fn": "trifecta", "capabilities": ["widget", "monkey", "READ"]}));
    assert_eq!(out["lethal"], json!(false));
    assert_eq!(out["present"], json!(["private_data"]));
    assert_eq!(out["missing"], json!(["exfiltration", "untrusted_input"]));
    assert_eq!(out["unclassified"], json!(["monkey", "widget"]));
}

#[test]
fn a_credential_is_read_from_its_signed_grants_only() {
    let credential = json!({
        "credentialSubject": {
            "intent": {"action": "read", "target": ""},
            "scope": ["web"],
            "delegationChain": [
                // The link's own members are not signed by the grant: ignored.
                {"intent": {"action": "send"}, "parentCredential": {"credentialSubject": {"intent": {"action": "fetch"}}}},
            ]
        }
    });
    let out = ok(json!({"fn": "trifecta", "credential": credential.to_string()}));
    assert_eq!(out["capabilities"], json!(["read", "web", "fetch"]));
    assert_eq!(out["lethal"], json!(false));
    assert_eq!(out["missing"], json!(["exfiltration"]));
}

/// A text or a list of texts, in the credential, in a grant of its chain and
/// in a grant chain file (a list of grants).
#[test]
fn a_credential_may_name_several_of_each() {
    let read = |credential: Value| {
        ok(json!({"fn": "trifecta", "credential": credential.to_string()}))["capabilities"].take()
    };
    let grant = json!({"credentialSubject": {
        "intent": {"action": ["read", "web"], "target": ["a", "b"], "resource": ["c", ""]},
        "scope": "d",
    }});
    let all = json!(["read", "web", "a", "b", "c", "d"]);
    assert_eq!(read(grant.clone()), all);
    let call = json!({"credentialSubject": {
        "intent": {"action": "send"},
        "delegationChain": [{"parentCredential": grant}],
    }});
    let chained = json!(["send", "read", "web", "a", "b", "c", "d"]);
    assert_eq!(read(call.clone()), chained);
    assert_eq!(
        read(json!([grant, {"credentialSubject": {"scope": ["e"]}}])),
        json!(["read", "web", "a", "b", "c", "d", "e"])
    );
}

/// What cannot be read in full is an error that names the part, never an
/// answer about the rest.
#[test]
fn a_credential_that_cannot_be_read_in_full_has_no_answer() {
    let of = |subject: Value| json!({"credentialSubject": subject});
    let chain = |links: Value| of(json!({"intent": {"action": "read"}, "delegationChain": links}));
    for (credential, says) in [
        (
            of(json!({"intent": {"action": {"any": "send"}}})),
            "its action is not a text",
        ),
        (
            of(json!({"intent": {"action": ["read", 5]}})),
            "its action is not a text",
        ),
        (
            of(json!({"intent": {"action": null}})),
            "its action is not a text",
        ),
        (
            of(json!({"intent": {"action": "read", "target": 5}})),
            "its target is not a text",
        ),
        (
            of(json!({"intent": {"action": "read", "resource": null}})),
            "its resource is not a text",
        ),
        (
            of(json!({"intent": {"action": "read"}, "scope": [["web"]]})),
            "its scope is not a text",
        ),
        (
            of(json!({"intent": {"action": "read"}, "scope": {"web": true}})),
            "its scope is not a text",
        ),
        (
            of(json!({"intent": {"resource": "inbox"}})),
            "names no action",
        ),
        (
            of(json!({"intent": ["read"]})),
            "its intent is not an object",
        ),
        (
            of(json!({"intent": {"action": [], "resource": ""}})),
            "nothing to check",
        ),
        (of(json!({})), "nothing to check"),
        (
            json!({"credentialSubject": [{"intent": {"action": "read"}}]}),
            "not an object",
        ),
        (json!({}), "not an object"),
        (json!([1, 2]), "grant 1 of the list"),
        (json!([]), "holds no grant"),
        (json!("read"), "not an object"),
        (chain(json!({})), "delegationChain is not a list"),
        (
            chain(json!([{"intent": {"action": "read"}}])),
            "link 1 of its delegation chain",
        ),
        (
            chain(json!([{"parentCredential": "{}"}])),
            "carries no signed grant",
        ),
        (
            chain(json!([{"parentCredential": of(json!({}))}])),
            "nothing to check",
        ),
        (chain(json!([7])), "carries no signed grant"),
    ] {
        let said = call(json!({"fn": "trifecta", "credential": credential.to_string()}));
        let said = said.expect_err(&credential.to_string()).to_string();
        assert!(said.contains(says), "{credential}: {said}");
    }
}

#[test]
fn custom_rules_and_bad_requests() {
    let rules =
        json!({"private_data": ["crm"], "untrusted_input": ["chat"], "exfiltration": ["mail"]});
    let out = ok(
        json!({"fn": "trifecta", "capabilities": ["crm.read", "chat", "mail.send"], "rules": rules}),
    );
    assert_eq!(out["lethal"], json!(true));
    // A part the reference does not know is listed, and three are needed.
    let out = ok(json!({"fn": "trifecta", "capabilities": ["x"], "rules": {"other": ["x"]}}));
    assert_eq!(out["present"], json!(["other"]));
    assert_eq!(out["lethal"], json!(false));
    // Empty rules are the default rules, as in the reference.
    let out = ok(json!({"fn": "trifecta", "capabilities": ["read"], "rules": {}}));
    assert_eq!(out["present"], json!(["private_data"]));

    for bad in [
        json!({"fn": "trifecta"}),
        json!({"fn": "trifecta", "capabilities": ["a"], "credential": "{}"}),
        json!({"fn": "trifecta", "capabilities": [5]}),
        json!({"fn": "trifecta", "capabilities": "read"}),
        json!({"fn": "trifecta", "credential": "{"}),
        json!({"fn": "trifecta", "capabilities": [], "rules": {"a": "read"}}),
        json!({"fn": "trifecta", "capabilities": [], "rules": {"a": [1]}}),
        json!({"fn": "trifecta", "capabilities": [], "extra": 1}),
    ] {
        assert!(call(bad.clone()).is_err(), "{bad}");
    }
}

// ---------------------------------------------------------------------------
// Proof of integration
// ---------------------------------------------------------------------------

fn challenge(nonce: &str) -> Value {
    ok(json!({"fn": "integrationChallenge", "surface": "https://svc.example/mcp", "capability": "sign", "nonce": nonce}))["challenge"].clone()
}

fn answer(seed: &[u8; 32], did: &str, challenge: &Value, artifact: Value) -> String {
    ok(json!({"fn": "integrationAnswer", "challenge": challenge, "seedB64": seed_b64(seed), "did": did, "artifact": artifact, "now": NOW}))["response"]
        .as_str()
        .unwrap()
        .to_string()
}

fn verify(response: &str, challenge: &Value, key: Value, artifact: Value) -> Value {
    ok(
        json!({"fn": "integrationVerify", "response": response, "challenge": challenge, "publicKey": key, "artifact": artifact}),
    )
}

#[test]
fn an_answer_verifies_once_for_its_question() {
    let did = did_key(&ALICE);
    let question = challenge("n-1");
    let artifact = json!({"credential": "abc"});
    let response = answer(&ALICE, &did, &question, artifact.clone());
    let parsed: Value = serde_json::from_str(&response).unwrap();
    assert_eq!(parsed["validFrom"], json!("2026-12-24T10:30:15Z"));
    assert_eq!(parsed["issuer"], json!(did));
    assert!(parsed["id"].as_str().unwrap().starts_with("urn:uuid:"));

    let out = verify(
        &response,
        &question,
        json!(multikey(&ALICE)),
        artifact.clone(),
    );
    assert_eq!(out["valid"], json!(true), "{out}");
    assert_eq!(out["details"]["artifactMatch"], json!(true));
    assert_eq!(out["details"]["did"], json!(did));
    // The JWK forms work too.
    assert_eq!(
        verify(&response, &question, jwk(&ALICE), Value::Null)["valid"],
        json!(true)
    );
    assert_eq!(
        verify(
            &response,
            &question,
            json!(jwk(&ALICE).to_string()),
            Value::Null
        )["valid"],
        json!(true)
    );

    // Replayed against a new question.
    let out = verify(
        &response,
        &challenge("n-2"),
        json!(multikey(&ALICE)),
        Value::Null,
    );
    assert_eq!(out["valid"], json!(false));
    assert_eq!(
        out["reason"],
        json!("the nonce is not the challenge's nonce")
    );
    // Another artifact.
    let out = verify(
        &response,
        &question,
        json!(multikey(&ALICE)),
        json!({"credential": "xyz"}),
    );
    assert_eq!(out["valid"], json!(false));
    assert_eq!(out["details"]["artifactMatch"], json!(false));
    // The wrong key in each form, and a key that is no key.
    for key in [
        json!(multikey(&MALLORY)),
        json!(did_key(&MALLORY)),
        json!("nope"),
        Value::Null,
    ] {
        let out = verify(&response, &question, key.clone(), Value::Null);
        assert_eq!(out["valid"], json!(false), "{key}");
        assert_eq!(out["details"], json!({}), "{key}");
    }
    // The right key as a did:key reads as the other rules read it.
    let out = verify(&response, &question, json!(did.clone()), Value::Null);
    assert_eq!(out["valid"], json!(true), "{out}");
}

#[test]
fn a_changed_answer_is_refused() {
    let did = did_key(&ALICE);
    let question = challenge("n-1");
    let response: Value =
        serde_json::from_str(&answer(&ALICE, &did, &question, Value::Null)).unwrap();
    let key = json!(multikey(&ALICE));
    let mut cases = Vec::new();
    for (path, value) in [
        ("/credentialSubject/nonce", json!("n-2")),
        ("/credentialSubject/surface", json!("https://evil.example")),
        ("/issuer", json!("did:web:else.example")),
        ("/type", json!(["VerifiableCredential"])),
        ("/proof/proofValue", json!("z1111")),
    ] {
        let mut changed = response.clone();
        *changed.pointer_mut(path).unwrap() = value;
        cases.push(changed.to_string());
    }
    cases.push("not json".into());
    cases.push("[]".into());
    for text in cases {
        let out = verify(&text, &question, key.clone(), Value::Null);
        assert_eq!(out["valid"], json!(false), "{text}");
    }
}

#[test]
fn a_did_key_answer_needs_that_did_keys_own_key() {
    let alice = did_key(&ALICE);
    let question = challenge("n-1");
    // Mallory cannot answer as Alice's did:key with his own seed.
    assert!(call(json!({"fn": "integrationAnswer", "challenge": question, "seedB64": seed_b64(&MALLORY), "did": alice, "now": NOW})).is_err());
    // He builds the answer by hand: Alice's DID everywhere, his own signature,
    // and he hands over his own key as "the candidate's key".
    let unsigned = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
        "type": ["VerifiableCredential", "IntegrationResponseCredential"],
        "id": "urn:uuid:00000000-0000-4000-8000-000000000000",
        "issuer": alice,
        "validFrom": "2026-12-24T10:30:15Z",
        "credentialSubject": {"id": alice, "nonce": "n-1", "surface": "https://svc.example/mcp",
                              "capability": "sign", "artifactDigest": "u"},
    });
    let method = format!("{alice}#{}", multikey(&ALICE));
    let forged = sign(
        &unsigned,
        &MALLORY,
        &BuildProofOptions::new(method, "2026-12-24T10:30:15Z"),
    )
    .unwrap();
    let out = verify(
        &forged.to_string(),
        &question,
        json!(multikey(&MALLORY)),
        Value::Null,
    );
    assert_eq!(out["valid"], json!(false));
    assert_eq!(
        out["reason"],
        json!("the public key is not the key of the responder's did:key")
    );
    // The proof must name a key of the DID: another fragment is refused.
    let method = format!("{alice}#other");
    let odd = sign(
        &unsigned,
        &ALICE,
        &BuildProofOptions::new(method, "2026-12-24T10:30:15Z"),
    )
    .unwrap();
    let out = verify(
        &odd.to_string(),
        &question,
        json!(multikey(&ALICE)),
        Value::Null,
    );
    assert_eq!(
        out["reason"],
        json!("the proof does not name a key of the responder's DID")
    );
}

#[test]
fn an_answer_signed_for_another_surface_or_capability_is_refused() {
    let alice = did_key(&ALICE);
    let question = challenge("n-1");
    for (surface, capability, reason) in [
        (
            "https://elsewhere.example",
            "sign",
            "the answer is for another surface",
        ),
        (
            "https://svc.example/mcp",
            "admin-everything",
            "the answer is for another capability",
        ),
    ] {
        let other = json!({"nonce": "n-1", "surface": surface, "capability": capability});
        // The responder signs a real answer, with its own key, to a question
        // nobody asked.
        let response = answer(&ALICE, &alice, &other, Value::Null);
        let out = verify(&response, &question, json!(multikey(&ALICE)), Value::Null);
        assert_eq!(out["valid"], json!(false), "{surface} {capability}");
        assert_eq!(out["reason"], json!(reason));
        assert!(call(
            json!({"fn": "integrationBlock", "response": response, "challenge": question,
            "publicKey": multikey(&ALICE), "now": NOW})
        )
        .is_err());
    }
}

#[test]
fn a_block_is_made_only_for_an_answer_that_verifies() {
    let did = did_key(&ALICE);
    let question = challenge("n-1");
    let response = answer(&ALICE, &did, &question, Value::Null);
    let out = ok(
        json!({"fn": "integrationBlock", "response": response, "challenge": question, "publicKey": multikey(&ALICE), "now": NOW}),
    );
    let block = &out["block"];
    assert_eq!(block["nonce"], json!("n-1"));
    assert_eq!(block["surface"], json!("https://svc.example/mcp"));
    assert_eq!(block["observedAt"], json!("2026-12-24T10:30:15Z"));
    assert_eq!(
        block["verificationMethod"],
        json!(format!("{did}#{}", multikey(&ALICE)))
    );
    assert!(block["responseDigest"].as_str().unwrap().starts_with('u'));
    // The wrong key, or another question: no block.
    assert!(call(json!({"fn": "integrationBlock", "response": response, "challenge": question, "publicKey": multikey(&MALLORY), "now": NOW})).is_err());
    assert!(call(json!({"fn": "integrationBlock", "response": response, "challenge": challenge("n-9"), "publicKey": multikey(&ALICE), "now": NOW})).is_err());
}

#[test]
fn bad_integration_requests_are_refused() {
    let did = did_key(&ALICE);
    // A fresh nonce when none is given.
    let fresh = ok(json!({"fn": "integrationChallenge", "surface": "s", "capability": "c"}));
    assert_eq!(fresh["challenge"]["nonce"].as_str().unwrap().len(), 64);
    for bad in [
        json!({"fn": "integrationChallenge", "surface": "", "capability": "c"}),
        json!({"fn": "integrationChallenge", "surface": "s"}),
        json!({"fn": "integrationChallenge", "surface": "s", "capability": "c", "nonce": 5}),
        json!({"fn": "integrationAnswer", "challenge": {"surface": "s"}, "seedB64": seed_b64(&ALICE), "did": did, "now": NOW}),
        json!({"fn": "integrationAnswer", "challenge": {"nonce": 5}, "seedB64": seed_b64(&ALICE), "did": did, "now": NOW}),
        json!({"fn": "integrationAnswer", "challenge": {"nonce": "n"}, "seedB64": seed_b64(&ALICE), "did": "", "now": NOW}),
        json!({"fn": "integrationAnswer", "challenge": {"nonce": "n"}, "seedB64": seed_b64(&ALICE), "did": did, "artifact": [1], "now": NOW}),
        json!({"fn": "integrationVerify", "response": "{}", "challenge": "n", "publicKey": multikey(&ALICE)}),
        json!({"fn": "integrationVerify", "response": "{}", "challenge": {"nonce": "n"}}),
        json!({"fn": "integrationVerify", "response": {}, "challenge": {"nonce": "n"}, "publicKey": multikey(&ALICE)}),
        json!({"fn": "integrationVerify", "response": "{}", "challenge": {"nonce": "n"}, "publicKey": multikey(&ALICE), "x": 1}),
    ] {
        assert!(call(bad.clone()).is_err(), "{bad}");
    }
}

// ---------------------------------------------------------------------------
// Signed commits
// ---------------------------------------------------------------------------

/// A real commit, made by git and signed by ssh-keygen with a throwaway key.
const GIT_COMMIT_B64: &str = "dHJlZSBkNGJkZDI5OGM5YTRlMGNjOWVkMzY5ZWUxZjM4YmVlOTk2NWUwMjIwCmF1dGhvciBEZXYgPGRldkBleGFtcGxlLmNvbT4gMTc2NjU3MDQwMCArMDAwMApjb21taXR0ZXIgRGV2IDxkZXZAZXhhbXBsZS5jb20+IDE3NjY1NzA0MDAgKzAwMDAKZ3Bnc2lnIC0tLS0tQkVHSU4gU1NIIFNJR05BVFVSRS0tLS0tCiBVMU5JVTBsSEFBQUFBUUFBQURNQUFBQUxjM05vTFdWa01qVTFNVGtBQUFBZ0RCUUJpeU8wVllEa1BoOCtDU2dDczgwVlkyCiBLWDZjb293cmxQTmxYMi9oZ0FBQUFEWjJsMEFBQUFBQUFBQUFaemFHRTFNVElBQUFCVEFBQUFDM056YUMxbFpESTFOVEU1CiBBQUFBUUgrUnJ6aDUxbVgwREk1cko4anVSdVZ2cTdTTjk5OGhqV0NoUzBoMHk1bndpeVJuc0ttNTVqQ0hQSDg3UURURktnCiBXV3dpODBpVWppQVo0TVo1TnFoZ0U9CiAtLS0tLUVORCBTU0ggU0lHTkFUVVJFLS0tLS0KCkFkZCB0aGUgcGFyc2VyCgpWb3VjaC1ESUQ6IGRpZDprZXk6ejZNa2ZHUWRadUN6WVRVUkN2ZGVQYXdRNWl3ZENoUXFNREpGdVRQRzdiYWJVcFRaCg==";
const GIT_COMMIT_ID: &str = "1f7229826eb3a32668dc4478f08a91b0819d7fba";
const GIT_COMMIT_DID: &str = "did:key:z6MkfGQdZuCzYTURCvdePawQ5iwdChQqMDJFuTPG7babUpTZ";
const GIT_COMMIT_FINGERPRINT: &str = "SHA256:WV2O/lQmK+a7zbG7hdaToLbgXcXSH99saPTBX0VdIM8";
/// The same key, a short legacy trailer (a real commit too).
const GIT_LEGACY_B64: &str = "dHJlZSBkNjEwZDU4ZGYxMGU3ZGM1ZTdiODY1YzIzMGE2NDFiZDc4OTdlMTYzCnBhcmVudCAxZjcyMjk4MjZlYjNhMzI2NjhkYzQ0NzhmMDhhOTFiMDgxOWQ3ZmJhCmF1dGhvciBEZXYgPGRldkBleGFtcGxlLmNvbT4gMTc2NjU3MDQwMCArMDAwMApjb21taXR0ZXIgRGV2IDxkZXZAZXhhbXBsZS5jb20+IDE3NjY1NzA0MDAgKzAwMDAKZ3Bnc2lnIC0tLS0tQkVHSU4gU1NIIFNJR05BVFVSRS0tLS0tCiBVMU5JVTBsSEFBQUFBUUFBQURNQUFBQUxjM05vTFdWa01qVTFNVGtBQUFBZ0RCUUJpeU8wVllEa1BoOCtDU2dDczgwVlkyCiBLWDZjb293cmxQTmxYMi9oZ0FBQUFEWjJsMEFBQUFBQUFBQUFaemFHRTFNVElBQUFCVEFBQUFDM056YUMxbFpESTFOVEU1CiBBQUFBUURvd2ZCL3Z0ajh3Q0N1a2M2b3ZhcXE0L2hXNVdHOEJYQ04wNTd6RTlwWk1FS0o5Z0RqWVNmR05Fd2ZpbU0wNzYzCiB5S2UrdDZZVWREZzJyMCtZR1Jid0k9CiAtLS0tLUVORCBTU0ggU0lHTkFUVVJFLS0tLS0KCkFkZCB0aGUgcGFyc2VyCgpWb3VjaC1ESUQ6IGRpZDp2b3VjaDo1MDhlZmQ0N2M1YmUK";

fn check_commit(commit: &[u8], oid: Option<&str>) -> Value {
    let mut request = json!({"fn": "commitCheck", "commitB64": STANDARD.encode(commit)});
    if let Some(oid) = oid {
        request["oid"] = json!(oid);
    }
    ok(request)
}

fn git_commit() -> Vec<u8> {
    STANDARD.decode(GIT_COMMIT_B64).unwrap()
}

#[test]
fn a_commit_signed_by_its_trailer_key_verifies() {
    let out = check_commit(&git_commit(), Some(GIT_COMMIT_ID));
    assert_eq!(out["valid"], json!(true), "{out}");
    assert_eq!(out["reason"], json!(null));
    assert_eq!(out["trailerDid"], json!(GIT_COMMIT_DID));
    assert_eq!(out["derivedDid"], json!(GIT_COMMIT_DID));
    assert_eq!(out["signatureValid"], json!(true));
    assert_eq!(out["fingerprint"], json!(GIT_COMMIT_FINGERPRINT));
}

#[test]
fn a_legacy_trailer_is_reported_and_never_valid() {
    let out = check_commit(&STANDARD.decode(GIT_LEGACY_B64).unwrap(), None);
    assert_eq!(out["valid"], json!(false));
    assert_eq!(out["legacy"], json!(true));
    assert_eq!(out["signatureValid"], json!(true));
    assert_eq!(out["derivedDid"], json!(GIT_COMMIT_DID));
    assert_eq!(
        out["reason"],
        json!(format!("Legacy short Vouch-DID trailer: it is not bound to the signing key (the key's DID is {GIT_COMMIT_DID})"))
    );
}

#[test]
fn a_changed_real_commit_is_refused() {
    let good = git_commit();
    // Another commit id.
    let out = check_commit(&good, Some("0000000000000000000000000000000000000000"));
    assert_eq!(
        out["reason"],
        json!("The commit bytes do not match the commit id")
    );
    // Every single byte changed in turn: never valid. The white space inside
    // the signature header is the one exception: it is not signed, and Git
    // and ssh-keygen read the signature the same without it.
    let text = String::from_utf8(good.clone()).unwrap();
    let start = text.find("gpgsig ").unwrap();
    let end = text[start..].find("\n\n").unwrap() + start;
    for at in 0..good.len() {
        if (start..end).contains(&at) && matches!(good[at], b' ' | b'\n') {
            continue;
        }
        let mut changed = good.clone();
        changed[at] ^= 0x01;
        let out = check_commit(&changed, None);
        assert_eq!(out["valid"], json!(false), "byte {at}");
    }
    // A second signature header.
    let end = end + 1;
    let doubled = format!("{}{}{}", &text[..end], &text[start..end], &text[end..]);
    let out = check_commit(doubled.as_bytes(), None);
    assert_eq!(out["valid"], json!(false));
    assert_eq!(
        out["reason"],
        json!("The commit's SSH signature does not verify")
    );
    // No signature.
    let unsigned = format!("{}{}", &text[..start], &text[end..]);
    let out = check_commit(unsigned.as_bytes(), None);
    assert_eq!(
        out["reason"],
        json!("Cannot bind the Vouch-DID to the signing key: not an SSH signature")
    );
    // Not a commit, not UTF-8, a NUL byte.
    assert_eq!(
        check_commit(b"blob 5\n", None)["reason"],
        json!("Not a commit")
    );
    let mut latin = good.clone();
    latin.push(0xe9);
    assert_eq!(
        check_commit(&latin, None)["reason"],
        json!("Cannot read the commit")
    );
    let mut nul = good.clone();
    nul.push(0);
    assert_eq!(
        check_commit(&nul, None)["reason"],
        json!("Cannot read the commit")
    );
}

/// A commit made here with a test seed: the payload, and an SSH signature
/// whose every field can be changed.
struct Sig<'a> {
    version: u32,
    namespace: &'a [u8],
    reserved: &'a [u8],
    hash: &'a [u8],
    sig_kind: &'a [u8],
    trailing: &'a [u8],
}

const SIG: Sig<'static> = Sig {
    version: 1,
    namespace: b"git",
    reserved: b"",
    hash: b"sha512",
    sig_kind: b"ssh-ed25519",
    trailing: b"",
};

fn ssh_string(out: &mut Vec<u8>, part: &[u8]) {
    out.extend_from_slice(&(part.len() as u32).to_be_bytes());
    out.extend_from_slice(part);
}

fn crafted_commit(seed: &[u8; 32], message: &str, sig: &Sig) -> Vec<u8> {
    let pair = Ed25519KeyPair::from_seed_slice(seed).unwrap();
    let payload = format!(
        "tree 4b825dc642cb6eb9a060e54bf8d69288fbbac04b\nauthor A <a@x> 1700000000 +0000\ncommitter A <a@x> 1700000000 +0000\n\n{message}"
    );
    let digest: Vec<u8> = if sig.hash == b"sha256" {
        Sha256::digest(payload.as_bytes()).to_vec()
    } else {
        Sha512::digest(payload.as_bytes()).to_vec()
    };
    let mut signed = b"SSHSIG".to_vec();
    for part in [sig.namespace, b"".as_slice(), sig.hash, digest.as_slice()] {
        ssh_string(&mut signed, part);
    }
    let signature = pair.sign(&signed);
    let mut key_blob = Vec::new();
    ssh_string(&mut key_blob, b"ssh-ed25519");
    ssh_string(&mut key_blob, &pair.public_key());
    let mut sig_blob = Vec::new();
    ssh_string(&mut sig_blob, sig.sig_kind);
    ssh_string(&mut sig_blob, &signature);
    let mut blob = b"SSHSIG".to_vec();
    blob.extend_from_slice(&sig.version.to_be_bytes());
    for part in [
        &key_blob[..],
        sig.namespace,
        sig.reserved,
        sig.hash,
        &sig_blob[..],
    ] {
        ssh_string(&mut blob, part);
    }
    blob.extend_from_slice(sig.trailing);
    let b64 = STANDARD.encode(blob);
    let mut armor = String::from("-----BEGIN SSH SIGNATURE-----");
    for chunk in b64.as_bytes().chunks(70) {
        armor.push_str("\n ");
        armor.push_str(core::str::from_utf8(chunk).unwrap());
    }
    armor.push_str("\n -----END SSH SIGNATURE-----");
    let (head, body) = payload.split_once("\n\n").unwrap();
    format!("{head}\ngpgsig {armor}\n\n{body}").into_bytes()
}

#[test]
fn a_commit_made_here_verifies_with_either_hash() {
    let did = did_key(&ALICE);
    let message = format!("Fix it\n\nVouch-DID: {did}\n");
    for hash in [b"sha512".as_slice(), b"sha256".as_slice()] {
        let commit = crafted_commit(&ALICE, &message, &Sig { hash, ..SIG });
        let out = check_commit(&commit, None);
        assert_eq!(out["valid"], json!(true), "{out}");
    }
    // The reserved field is not signed (OpenSSH signs it empty).
    let commit = crafted_commit(
        &ALICE,
        &message,
        &Sig {
            reserved: b"x",
            ..SIG
        },
    );
    assert_eq!(check_commit(&commit, None)["valid"], json!(true));
}

#[test]
fn every_odd_signature_shape_is_refused() {
    let did = did_key(&ALICE);
    let message = format!("Fix it\n\nVouch-DID: {did}\n");
    for (name, sig) in [
        ("version 0", Sig { version: 0, ..SIG }),
        ("version 2", Sig { version: 2, ..SIG }),
        (
            "namespace file",
            Sig {
                namespace: b"file",
                ..SIG
            },
        ),
        (
            "namespace with a NUL",
            Sig {
                namespace: b"git\0",
                ..SIG
            },
        ),
        (
            "hash sha1",
            Sig {
                hash: b"sha1",
                ..SIG
            },
        ),
        (
            "hash in capitals",
            Sig {
                hash: b"SHA512",
                ..SIG
            },
        ),
        (
            "hash with a NUL",
            Sig {
                hash: b"sha512\0",
                ..SIG
            },
        ),
        (
            "another signature type",
            Sig {
                sig_kind: b"ssh-rsa",
                ..SIG
            },
        ),
        (
            "bytes after the blob",
            Sig {
                trailing: b"\0",
                ..SIG
            },
        ),
    ] {
        let out = check_commit(&crafted_commit(&ALICE, &message, &sig), None);
        assert_eq!(out["valid"], json!(false), "{name}");
        assert_eq!(out["signatureValid"], json!(false), "{name}");
        assert_eq!(out["derivedDid"], json!(null), "{name}");
    }
}

#[test]
fn the_trailer_must_name_the_signing_key() {
    // Signed by Mallory, naming Alice.
    let alice = did_key(&ALICE);
    let commit = crafted_commit(&MALLORY, &format!("x\n\nVouch-DID: {alice}\n"), &SIG);
    let out = check_commit(&commit, None);
    assert_eq!(out["valid"], json!(false));
    assert_eq!(
        out["reason"],
        json!(format!(
            "DID mismatch: trailer={alice}, key={}",
            did_key(&MALLORY)
        ))
    );
    // Two trailers that disagree name nobody; a trailer inside a line is none.
    let mallory = did_key(&MALLORY);
    for message in [
        format!("x\n\nVouch-DID: {mallory}\nVouch-DID: {alice}\n"),
        format!("x\n\nsee Vouch-DID: {mallory}\n"),
        format!("x\n\nVouch-DID: {mallory} extra\n"),
        "x\n".to_string(),
    ] {
        let out = check_commit(&crafted_commit(&MALLORY, &message, &SIG), None);
        assert_eq!(
            out["reason"],
            json!("No Vouch-DID trailer found in commit"),
            "{message}"
        );
    }
    // Line ends are read as the reference reads them.
    let out = check_commit(
        &crafted_commit(
            &MALLORY,
            &format!("x\r\n\r\nVouch-DID: {mallory}\r\n"),
            &SIG,
        ),
        None,
    );
    assert_eq!(out["valid"], json!(true), "{out}");
}

#[test]
fn bad_commit_requests_are_refused() {
    for bad in [
        json!({"fn": "commitCheck"}),
        json!({"fn": "commitCheck", "commitB64": "!!"}),
        json!({"fn": "commitCheck", "commitB64": GIT_COMMIT_B64, "oid": "XYZ"}),
        json!({"fn": "commitCheck", "commitB64": GIT_COMMIT_B64, "oid": GIT_COMMIT_ID.to_uppercase()}),
        json!({"fn": "commitCheck", "commitB64": GIT_COMMIT_B64, "commit": "x"}),
    ] {
        assert!(call(bad.clone()).is_err(), "{bad}");
    }
}
