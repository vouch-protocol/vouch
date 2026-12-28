//! A guard that reads the caller's workload from its client certificate.

#![cfg(feature = "sdk")]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use vouch_core::data_integrity::{sign, BuildProofOptions};
use vouch_core::sdk::{
    AgentIdentity, Call, Guard, GuardOptions, PeerCertificate, Rules, SpiffeBindings, ToolOptions,
};

const AGENT: &str = "spiffe://example.org/ns/prod/sa/agent";

fn read_vector(file: &str) -> Value {
    let path = format!(
        "{}/../../test-vectors/spiffe/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn vector() -> Value {
    read_vector("peer-certificates.json")
}

fn vector_now() -> std::time::SystemTime {
    std::time::UNIX_EPOCH
        + std::time::Duration::from_secs(
            vouch_core::time::iso_to_epoch_seconds("2026-12-01T12:00:00Z").unwrap() as u64,
        )
}

fn case(name: &str) -> Value {
    vector()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap()
        .clone()
}

fn chain(name: &str) -> Vec<Vec<u8>> {
    chain_in(&case(name))
}

fn chain_in(case: &Value) -> Vec<Vec<u8>> {
    case["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pem| {
            let body: String = pem
                .as_str()
                .unwrap()
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect();
            STANDARD.decode(body).unwrap()
        })
        .collect()
}

fn reader() -> PeerCertificate {
    reader_of(&vector())
}

fn reader_of(vector: &Value) -> PeerCertificate {
    let pems: Vec<(String, String)> = vector["bundles"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(domain, pems)| {
            let text: String = pems
                .as_array()
                .unwrap()
                .iter()
                .filter_map(Value::as_str)
                .collect();
            (domain.clone(), text)
        })
        .collect();
    let bundles: Vec<(&str, &str)> = pems.iter().map(|(d, p)| (d.as_str(), p.as_str())).collect();
    PeerCertificate::new(&bundles).unwrap()
}

/// An agent bound to [`AGENT`], and a guard that reads certificates.
fn gate(with_reader: bool) -> (AgentIdentity, Guard) {
    let agent = AgentIdentity::create().unwrap();
    let did = agent.did().to_string();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let at = vouch_core::time::epoch_seconds_to_iso;
    let binding = sign(
        &json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
            "type": ["VerifiableCredential", "VouchSpiffeBinding"],
            "id": "urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42",
            "issuer": did,
            "validFrom": at(now - 60),
            "validUntil": at(now + 3600),
            "credentialSubject": {"id": did, "spiffeId": AGENT, "trustDomain": "example.org"},
        }),
        &agent.seed().unwrap(),
        &BuildProofOptions::new(
            format!("{did}#{}", did.trim_start_matches("did:key:")),
            at(now),
        ),
    )
    .unwrap();
    let rules = Rules::new("crm")
        .trusted_root(agent.did())
        .allow("read_customer", "customers/**")
        .unwrap();
    let mut options = GuardOptions::new().spiffe(SpiffeBindings::new(vec![binding]));
    if with_reader {
        options = options.peer_certificate(reader());
    }
    (agent, Guard::with_options(rules, options).unwrap())
}

fn credential(agent: &AgentIdentity) -> String {
    agent.sign("read_customer", "crm", "customers/7").unwrap()
}

fn call(peer: Option<&str>, name: Option<&str>) -> Call {
    Call {
        peer_spiffe_id: peer.map(str::to_string),
        peer_certificate: name.map(chain),
        ..Call::new("read_customer", "customers/7")
    }
}

#[test]
fn the_workload_comes_from_the_certificate_alone() {
    let (agent, gate) = gate(true);
    let ask = |peer: Option<&str>, name: Option<&str>| {
        gate.check(&credential(&agent), &call(peer, name)).allowed
    };
    assert!(ask(None, Some("a long-lived workload")));
    // A passed-in ID never beats the certificate, either way round.
    assert!(ask(
        Some("spiffe://example.org/other"),
        Some("a long-lived workload")
    ));
    assert!(!ask(Some(AGENT), Some("another long-lived workload")));
    // And never stands in for a certificate that is missing or refused.
    assert!(!ask(Some(AGENT), None));
    for refused in [
        "two SPIFFE IDs",
        "a web address only",
        "a partner's authority signs our ID",
        "a trust domain nobody accepts",
        "expired",
    ] {
        assert!(!ask(Some(AGENT), Some(refused)), "{refused}");
    }
}

#[test]
fn a_certificate_with_no_reader_ignores_the_passed_id_too() {
    let (agent, gate) = gate(false);
    let allowed = gate.check(&credential(&agent), &call(Some(AGENT), None));
    assert!(allowed.allowed, "{:?}", allowed.detail);
    let refused = gate.check(
        &credential(&agent),
        &call(Some(AGENT), Some("a long-lived workload")),
    );
    assert!(!refused.allowed);
    assert_eq!(
        refused.detail.as_deref(),
        Some("no SPIFFE ID from the mTLS peer")
    );
}

#[test]
fn a_tool_call_reads_the_certificate_too() {
    let (agent, gate) = gate(true);
    let params = json!({
        "name": "read_customer",
        "arguments": {"id": 7},
        "_meta": {"com.vouch-protocol/credential": credential(&agent)},
    });
    let chain = chain("a long-lived workload");
    let tool = ToolOptions {
        resource: Some("customers/{id}"),
        peer_certificate: Some(&chain),
        ..Default::default()
    };
    let decision = gate.check_tool_call_with(&params.to_string(), tool);
    assert!(decision.allowed, "{:?}", decision.detail);
}

#[test]
fn rsa_needs_your_signature_check_and_the_refusal_names_it() {
    let at = vector_now();
    let refused = reader()
        .read_at(&chain("a long-lived RSA workload"), at)
        .unwrap_err();
    assert_eq!(refused.reason(), "svid_untrusted");
    let said = refused.to_string();
    assert!(said.contains("RSA (rsa-sha256)"), "{said}");
    assert_eq!(
        reader()
            .read_at(&chain("a long-lived ECDSA workload"), at)
            .unwrap(),
        AGENT
    );
}

#[test]
fn your_signature_check_takes_the_place_of_the_built_in_one() {
    for name in ["a long-lived ECDSA workload", "a long-lived RSA workload"] {
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = asked.clone();
        let yes = reader().verify_with(move |check| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert!(check.algorithm.starts_with("ecdsa-") || check.algorithm.starts_with("rsa-"));
            assert!(!check.public_key.is_empty() && !check.message.is_empty());
            true
        });
        assert_eq!(yes.read(&chain(name)).unwrap(), AGENT);
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        let no = reader().verify_with(|_| false);
        let refused = no.read(&chain(name)).unwrap_err();
        assert_eq!(refused.reason(), "svid_untrusted");
        assert_eq!(refused.detail(), None);
    }
}

#[test]
fn p256_certificates_as_the_vector_says() {
    let vector = read_vector("p256-certificates.json");
    let cases = vector["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let built_in = case.get("builtIn");
        if let Some(differs) = built_in {
            assert!(differs["languages"]
                .as_array()
                .unwrap()
                .contains(&json!("rust")));
        }
        let expected = built_in.unwrap_or(case);
        // A reader of its own: it remembers the intermediates it has seen.
        let got = reader_of(&vector).read_at(&chain_in(case), vector_now());
        match (expected["spiffeId"].as_str(), got) {
            (Some(id), Ok(got)) => assert_eq!(got, id, "{name}"),
            (None, Err(refused)) => {
                assert_eq!(refused.reason(), expected["reason"], "{name}");
                match expected["names"].as_str() {
                    Some(names) => {
                        let said = refused.detail().unwrap_or_default();
                        assert!(
                            said.starts_with(&format!("a certificate is signed with {names}.")),
                            "{name}: {said}"
                        );
                    }
                    None => assert_eq!(refused.detail(), None, "{name}"),
                }
            }
            (_, got) => panic!("{name}: {got:?}"),
        }
    }
}

#[test]
fn a_setup_mistake_stops_the_start() {
    assert!(PeerCertificate::new(&[]).is_err());
    assert!(PeerCertificate::new(&[("example.org", "junk")]).is_err());
}

#[test]
fn a_resumed_session_shows_the_leaf_alone_and_still_reads() {
    let reader = reader();
    let at = vector_now();
    let full = chain("an intermediate");
    assert_eq!(
        reader.read_at(&full[..1], at).unwrap_err().reason(),
        "svid_untrusted"
    );
    assert_eq!(reader.read_at(&full, at).unwrap(), AGENT);
    assert_eq!(reader.read_at(&full[..1], at).unwrap(), AGENT);
}

#[test]
fn a_reader_without_spiffe_bindings_stops_the_start() {
    let agent = AgentIdentity::create().unwrap();
    let rules = Rules::new("crm")
        .trusted_root(agent.did())
        .allow("read_customer", "customers/**")
        .unwrap();
    let error = Guard::with_options(rules, GuardOptions::new().peer_certificate(reader()))
        .unwrap_err()
        .to_string();
    assert!(
        error.starts_with("peer_certificate says which workspace a call comes from, and the guard does not check it."),
        "{error}"
    );
    assert!(error.contains("GuardOptions::new().spiffe("), "{error}");
}
