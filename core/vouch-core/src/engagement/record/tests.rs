//! Tests for the grant record: every rule and code of 3.1 to 3.6 and 3.9
//! this layer builds, and the round 7 items.

use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::*;
use crate::engagement::PENDING_IN_RECORD;
use crate::hybrid::{PqSigner, Required};

// -----------------------------------------------------------------------------
// Fixtures
// -----------------------------------------------------------------------------

pub(super) const CLIENT_SEED: [u8; 32] = [7u8; 32];
pub(super) const OPERATOR_SEED: [u8; 32] = [9u8; 32];

pub(super) fn did_of(seed: &[u8; 32]) -> String {
    let public = crate::hybrid::ed25519_public_from_seed(seed).unwrap();
    crate::keys::ed25519_to_did_key(&public).unwrap()
}

pub(super) fn vm_of(did: &str) -> String {
    format!("{did}#{}", &did["did:key:".len()..])
}

const BODY_PATH: &str = "/credentialSubject/engagement";

pub(super) fn p(rest: &str) -> String {
    format!("{BODY_PATH}{rest}")
}

pub(super) fn tcp(ports: &[&str]) -> Value {
    json!([{"protocol": "tcp", "ports": ports}])
}

pub(super) fn domain(name: &str, policy: &str) -> Value {
    json!({"kind": "domain", "name": name, "wildcardPolicy": policy})
}

pub(super) fn range(prefix: &str) -> Value {
    json!({"kind": "ipRange", "prefix": prefix})
}

pub(super) fn with(mut v: Value, member: &str, value: Value) -> Value {
    v.as_object_mut().unwrap().insert(member.into(), value);
    v
}

fn timeouts() -> Value {
    json!({"lowRisk": "deny", "mediumRisk": "deny", "highRisk": "deny", "criticalRisk": "deny"})
}

/// U1 (section 11): a web app with an API on two hosts.
pub(super) fn u1() -> Value {
    json!({
        "id": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "issuer": did_of(&CLIENT_SEED),
        "validFrom": "2027-03-08T09:00:00-05:00",
        "validUntil": "2027-03-19T17:00:00-04:00",
        "credentialSubject": {
            "id": did_of(&OPERATOR_SEED),
            "engagement": {
                "engagementId": "eng-2027-001",
                "roeVersion": 1,
                "engagementModel": "one_time",
                "authorization": {"customer": "Example Corp", "approvalReference": "SOW #31"},
                "window": {
                    "timeZone": "America/New_York",
                    "start": "2027-03-08T09:00:00-05:00",
                    "end": "2027-03-19T17:00:00-04:00",
                    "weekly": [{"days": ["mon", "tue", "wed", "thu", "fri"], "start": "09:00", "end": "17:00"}]
                },
                "targets": {
                    "assets": [
                        with(domain("app.example.com", "exact_only"), "services", tcp(&["80", "443"])),
                        with(domain("api.example.com", "exact_only"), "services", tcp(&["443"]))
                    ],
                    "nat64Prefixes": "none"
                },
                "hardDeny": [
                    {
                        "target": with(
                            domain("idp.example.com", "name_and_subdomains"),
                            "sharedAddress",
                            mark()
                        ),
                        "reason": "identity provider",
                        "categories": ["identity_provider", "critical_infrastructure"],
                        "addresses": ["203.0.113.10/32"]
                    },
                    {
                        "target": "db.example.com",
                        "reason": "customer database",
                        "categories": ["production_database", "pii_phi_datastore"],
                        "addresses": ["203.0.113.30/32"]
                    }
                ],
                "hardDenyCategories": {
                    "control_system": "none_in_scope",
                    "critical_infrastructure": "listed",
                    "financial_transaction": "none_in_scope",
                    "identity_provider": "listed",
                    "pii_phi_datastore": "listed",
                    "production_database": "listed"
                },
                "assetCriticality": {"default": "production"},
                "actions": {
                    "allowed": ["passive_reconnaissance", "bounded_exploitation_attempts", "authenticated_read_only_checks"],
                    "prohibited": ["destructive_testing"],
                    "classes": {
                        "exploitation": ["bounded_exploitation_attempts"],
                        "dataModification": [],
                        "denialOfService": [],
                        "noImpact": ["passive_reconnaissance", "authenticated_read_only_checks"]
                    }
                },
                "autonomyLevel": "L2",
                "rateLimits": {"perTargetRps": 10, "globalRps": 50},
                "escalation": {
                    "contacts": [{"role": "escalation", "contact": "soc@example.com"}],
                    "timeoutBehavior": timeouts()
                }
            }
        }
    })
}

/// U2 (section 11): an internal range with critical servers and a deny list.
pub(super) fn u2() -> Value {
    let mut r = u1();
    r["id"] = json!("urn:uuid:00000000-0000-4000-8000-000000000002");
    r["validFrom"] = json!("2027-04-05T09:00:00+05:30");
    r["validUntil"] = json!("2027-04-16T18:00:00+05:30");
    let e = &mut r["credentialSubject"]["engagement"];
    e["engagementId"] = json!("eng-2027-002");
    e["window"] = json!({
        "timeZone": "Asia/Kolkata",
        "start": "2027-04-05T09:00:00+05:30",
        "end": "2027-04-16T18:00:00+05:30"
    });
    e["targets"] = json!({
        "assets": [
            with(range("10.20.0.0/16"), "services", json!([{"protocol": "icmp"}, {"protocol": "tcp", "ports": ["1-65535"]}])),
            with(range("10.20.0.0/23"), "services", json!([{"protocol": "udp", "ports": ["161"]}])),
            with(domain("fs01.corp.example.com", "exact_only"), "services", tcp(&["445"]))
        ],
        "acknowledgedRanges": ["private_use"],
        "requireAddressMatch": true,
        "nat64Prefixes": "none"
    });
    e["hardDeny"] = json!([
        {"target": "10.20.0.2/32", "reason": "core routers", "categories": ["critical_infrastructure"]},
        {"target": "10.20.0.3/32", "reason": "core routers", "categories": ["critical_infrastructure"]},
        {"target": "10.20.2.0/23", "reason": "OT segment", "categories": ["control_system"]},
        {"target": "10.20.3.0/24", "reason": "database VLAN", "categories": ["pii_phi_datastore", "production_database"]},
        {"target": "dc01.corp.example.com", "reason": "domain controller", "categories": ["critical_infrastructure", "identity_provider"], "addresses": ["10.20.0.10/32"]}
    ]);
    e["hardDenyCategories"] = json!({
        "control_system": "listed",
        "critical_infrastructure": "listed",
        "financial_transaction": "none_in_scope",
        "identity_provider": "listed",
        "pii_phi_datastore": "listed",
        "production_database": "listed"
    });
    e["assetCriticality"] = json!({
        "default": "production",
        "assets": [
            {"target": "10.20.1.10", "criticality": "critical"},
            {"target": "10.20.1.11", "criticality": "critical"},
            {"target": "10.20.100.0/22", "criticality": "non_production"}
        ]
    });
    e["actions"] = json!({
        "allowed": ["bounded_exploitation_attempts", "passive_reconnaissance"],
        "prohibited": ["destructive_testing"],
        "requireHumanApproval": ["configuration_change"],
        "classes": {
            "exploitation": ["bounded_exploitation_attempts"],
            "dataModification": ["configuration_change"],
            "denialOfService": [],
            "noImpact": ["passive_reconnaissance"]
        }
    });
    r
}

/// U5 (section 11): a mobile backend that calls two third-party APIs.
pub(super) fn u5() -> Value {
    let mut r = u1();
    r["id"] = json!("urn:uuid:00000000-0000-4000-8000-000000000005");
    r["validFrom"] = json!("2027-05-03T09:00:00+02:00");
    r["validUntil"] = json!("2027-05-14T17:00:00+02:00");
    let e = &mut r["credentialSubject"]["engagement"];
    e["engagementId"] = json!("eng-2027-005");
    e["window"] = json!({
        "timeZone": "Europe/Berlin",
        "start": "2027-05-03T09:00:00+02:00",
        "end": "2027-05-14T17:00:00+02:00"
    });
    e["targets"] = json!({
        "assets": [
            with(domain("api.mobile.example", "exact_only"), "services", tcp(&["443"])),
            with(
                with(domain("api.partner.example", "exact_only"), "services", tcp(&["443"])),
                "thirdPartyAuthorization",
                json!(digest_of("partner permission"))
            )
        ],
        "nat64Prefixes": "none"
    });
    e["hardDeny"] = json!([
        {"target": "pay.example", "reason": "payment provider", "categories": ["financial_transaction"], "addresses": ["198.51.100.50/32"]}
    ]);
    e["hardDenyCategories"] = json!({
        "control_system": "none_in_scope",
        "critical_infrastructure": "none_in_scope",
        "financial_transaction": "listed",
        "identity_provider": "none_in_scope",
        "pii_phi_datastore": "none_in_scope",
        "production_database": "none_in_scope"
    });
    r
}

pub(super) fn digest_of(text: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use sha2::{Digest, Sha256};
    let mut bytes = vec![0x12, 0x20];
    bytes.extend_from_slice(&Sha256::digest(text.as_bytes()));
    format!("u{}", URL_SAFE_NO_PAD.encode(bytes))
}

pub(super) fn built(request: &Value) -> Built {
    match build_grant(request) {
        Ok(b) => b,
        Err(e) => panic!("build refused: {e}"),
    }
}

fn refused(request: &Value) -> (&'static str, String) {
    match build_grant(request) {
        Ok(b) => panic!("built: {}", b.grant),
        Err(e) => (e.code, e.path),
    }
}

fn invalid(grant: &Value) -> (&'static str, String) {
    match validate_grant(grant) {
        Ok(_) => panic!("validated: {grant}"),
        Err(e) => (e.code, e.path),
    }
}

fn at<'a>(v: &'a mut Value, pointer: &str) -> &'a mut Value {
    v.pointer_mut(pointer)
        .unwrap_or_else(|| panic!("no {pointer}"))
}

pub(super) fn remove(v: &mut Value, pointer: &str) {
    let (parent, member) = pointer.rsplit_once('/').unwrap();
    let parent = if parent.is_empty() { v } else { at(v, parent) };
    match parent {
        Value::Object(m) => {
            assert!(m.remove(member).is_some(), "no {pointer}");
        }
        Value::Array(a) => {
            a.remove(member.parse().unwrap());
        }
        _ => panic!("{pointer}"),
    }
}

pub(super) fn set(v: &mut Value, pointer: &str, value: Value) {
    let (parent, member) = pointer.rsplit_once('/').unwrap();
    let parent = if parent.is_empty() { v } else { at(v, parent) };
    match parent {
        Value::Object(m) => {
            m.insert(member.into(), value);
        }
        Value::Array(a) => {
            let i: usize = member.parse().unwrap();
            if i == a.len() {
                a.push(value);
            } else {
                a[i] = value;
            }
        }
        _ => panic!("{pointer}"),
    }
}

fn kinds(report: &Report) -> BTreeSet<&'static str> {
    report.rewrites.iter().map(|r| r.kind).collect()
}

fn notes(report: &Report) -> BTreeSet<&'static str> {
    report.notes.iter().map(|n| n.code).collect()
}

fn has_rewrite(report: &Report, kind: &str, input: &str) -> bool {
    report
        .rewrites
        .iter()
        .any(|r| r.kind == kind && r.input_paths.iter().any(|i| i == input))
}

fn u1_grant() -> Value {
    built(&u1()).grant
}

/// The built grant's value at a pointer, as text.
fn b_at(request: &Value, pointer: &str) -> String {
    built(request)
        .grant
        .pointer(pointer)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

// -----------------------------------------------------------------------------
// Codes
// -----------------------------------------------------------------------------

fn section(record: &str, start: &str, end: &str) -> String {
    let s = record.find(start).unwrap();
    let e = record[s..].find(end).unwrap() + s;
    record[s..e].to_string()
}

const RECORD: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/engagement/adr/001-engagement-grant.md"
));

#[test]
fn codes_are_snake_case_unique_and_named_by_section_4() {
    let s4 = section(RECORD, "## 4. Error codes", "## 5. Narrowing");
    let notes_row = s4
        .lines()
        .find(|l| l.starts_with("| Report notes"))
        .unwrap();
    let mut seen = BTreeSet::new();
    for code in codes::ALL {
        assert!(seen.insert(*code), "{code} listed twice");
        assert!(
            code.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{code}"
        );
        assert!(
            s4.contains(&format!("`{code}`")) || PENDING_IN_RECORD.contains(code),
            "{code} not in section 4"
        );
        assert!(
            !notes_row.contains(&format!("`{code}`")),
            "{code} is a note"
        );
    }
    let mut pending_notes = 0;
    for note in codes::NOTE_CODES {
        if !notes_row.contains(&format!("`{note}`")) {
            assert!(PENDING_IN_RECORD.contains(note), "{note}");
            pending_notes += 1;
        }
        assert!(!codes::ALL.contains(note));
    }
    assert_eq!(
        codes::NOTE_CODES.len(),
        notes_row.matches('`').count() / 2 + pending_notes
    );
    let s34 = section(RECORD, "### 3.4 Canonical form", "### 3.5 The engagement");
    let kinds_line = s34
        .lines()
        .find(|l| l.contains("**Rewrite kinds:**"))
        .unwrap();
    for k in codes::REWRITE_KINDS {
        assert!(kinds_line.contains(&format!("`{k}`")), "{k}");
    }
    assert_eq!(
        codes::REWRITE_KINDS.len(),
        kinds_line.matches('`').count() / 2
    );
    for k in crate::engagement::time::REWRITE_KINDS {
        assert!(codes::REWRITE_KINDS.contains(k));
    }
    // No code is defined twice with the value rules.
    for c in crate::engagement::names::codes::ALL {
        assert!(!codes::ALL.contains(c), "{c} defined twice");
    }
}

// -----------------------------------------------------------------------------
// The usability grants
// -----------------------------------------------------------------------------

#[test]
fn u1_builds_validates_and_reports() {
    let b = built(&u1());
    let v = validate_grant(&b.grant).unwrap();
    let g = &b.grant;
    let e = &g["credentialSubject"]["engagement"];
    assert_eq!(g["validFrom"], "2027-03-08T14:00:00Z");
    assert_eq!(g["validUntil"], "2027-03-19T21:00:00Z");
    assert_eq!(g["credentialSubject"]["engagementProfile"], PROFILE);
    assert_eq!(
        e["window"]["offsets"],
        json!([
            {"from": "2027-03-08T14:00:00Z", "offset": "-05:00"},
            {"from": "2027-03-14T07:00:00Z", "offset": "-04:00"}
        ])
    );
    // The shorthand deny name is widened and carries its addresses.
    assert_eq!(
        e["hardDeny"][0]["target"],
        json!({"kind": "domain", "name": "db.example.com", "wildcardPolicy": "name_and_subdomains"})
    );
    assert_eq!(
        e["hardDeny"][1]["categories"],
        json!(["critical_infrastructure", "identity_provider"])
    );
    assert_eq!(e["hardDeny"][1]["target"]["sharedAddress"], mark());
    assert_eq!(
        e["actions"]["allowed"],
        json!([
            "authenticated_read_only_checks",
            "bounded_exploitation_attempts",
            "passive_reconnaissance"
        ])
    );
    assert_eq!(e["dataVersions"], data_versions());
    let k = kinds(&b.report);
    assert!(
        k.contains("widened_deny") && k.contains("converted_to_utc"),
        "{k:?}"
    );
    let n = notes(&b.report);
    assert!(
        n.contains("shared_address_deny") && n.contains("root_needs_new_version"),
        "{n:?}"
    );
    let root = b
        .report
        .notes
        .iter()
        .find(|n| n.code == "root_needs_new_version")
        .unwrap();
    assert_eq!(root.paths, vec![String::new()]);
    assert!(root.detail.starts_with(
        "add credentialStatus to every root, so you can end an old root yourself when you sign a \
         new one"
    ));
    assert!(b.report.builder_filled.contains(&p("/dataVersions")));
    assert!(b.report.builder_filled.contains(&p("/window/offsets")));
    assert_eq!(b.report.hard_deny_categories.len(), 6);
    assert_eq!(
        v.engagement_digest,
        crate::revoked_list::content_digest(&b.grant).unwrap()
    );
    let rj = b.report.to_json();
    assert_eq!(rj["fromExtras"], json!([]));
    assert_eq!(rj["notCarried"], json!([]));
}

#[test]
fn u2_builds_with_merges_splits_and_overlaps() {
    let b = built(&u2());
    validate_grant(&b.grant).unwrap();
    let e = &b.grant["credentialSubject"]["engagement"];
    let deny: Vec<Value> = e["hardDeny"].as_array().unwrap().clone();
    let targets: Vec<&Value> = deny.iter().map(|d| &d["target"]).collect();
    assert!(targets.contains(&&json!({"kind": "ipRange", "prefix": "10.20.0.2/31"})));
    assert!(targets.contains(&&json!({
        "kind": "domain", "name": "dc01.corp.example.com", "wildcardPolicy": "name_and_subdomains"
    })));
    let crit = e["assetCriticality"]["assets"].as_array().unwrap();
    assert_eq!(crit.len(), 2);
    assert_eq!(crit[0]["target"]["prefix"], "10.20.1.10/31");
    assert_eq!(crit[1]["target"]["prefix"], "10.20.100.0/22");
    assert_eq!(
        e["window"]["offsets"],
        json!([{"from": "2027-04-05T03:30:00Z", "offset": "+05:30"}])
    );
    assert_eq!(e["targets"]["requireAddressMatch"], true);
    let k = kinds(&b.report);
    for kind in ["merged", "split_by_services", "widened_deny"] {
        assert!(k.contains(kind), "{kind}: {k:?}");
    }
    let n = notes(&b.report);
    assert!(n.contains("special_range_acknowledged") && n.contains("root_needs_new_version"));
    // The OT segment and the database VLAN overlap, with different reasons.
    let ot = deny
        .iter()
        .position(|d| d["reason"] == "OT segment")
        .unwrap();
    let vlan = deny
        .iter()
        .position(|d| d["reason"] == "database VLAN")
        .unwrap();
    assert!(b.report.overlapping_deny.contains(&[
        p(&format!("/hardDeny/{ot}")),
        p(&format!("/hardDeny/{vlan}"))
    ]));
    // The merged /31 names both inputs.
    assert!(b
        .report
        .rewrites
        .iter()
        .any(|r| r.kind == "merged" && r.input_paths == vec![p("/hardDeny/0"), p("/hardDeny/1")]));
}

#[test]
fn u5_builds_with_a_third_party_selector() {
    let b = built(&u5());
    validate_grant(&b.grant).unwrap();
    let n = notes(&b.report);
    assert!(n.contains("third_party_selector") && n.contains("root_needs_new_version"));
    assert!(kinds(&b.report).contains("widened_deny"));
    let third = b
        .report
        .notes
        .iter()
        .find(|n| n.code == "third_party_selector")
        .unwrap();
    assert_eq!(third.paths, vec![p("/targets/assets/1")]);
}

// -----------------------------------------------------------------------------
// The request (round 7 W16) and the canonical form
// -----------------------------------------------------------------------------

#[test]
fn a_built_grant_rebuilds_to_itself() {
    for r in [u1(), u5()] {
        let b = built(&r);
        // A grant's bounds are UTC: the request says so (3.3.12), else a Z
        // bound under a zone with a non-zero offset is refused.
        assert_eq!(refused(&b.grant).0, "time_offset_mismatch");
        let again = built(&with(b.grant.clone(), "timesAreUtc", json!(true)));
        assert_eq!(again.grant, b.grant);
        // Pure spelling is never a rewrite: the rebuild reports only what it
        // dropped and recomputed.
        for rw in &again.report.rewrites {
            assert_eq!(rw.kind, "dropped_redundant", "{rw:?}");
        }
    }
}

#[test]
fn a_split_block_inside_a_deny_entry_stops_a_rebuild() {
    // U2's canonical block 10.20.2.0/23 lies inside its OT deny entry. Built
    // from the client's /16 it stays (the deny wins at decision time); given
    // back as written, allow_inside_deny refuses it. The record leaves this
    // open (W16 against 3.3.10's "as written"); the stricter reading holds.
    let b = built(&u2());
    let request = with(b.grant, "timesAreUtc", json!(true));
    assert_eq!(refused(&request).0, "allow_inside_deny");
}

#[test]
fn a_signed_grant_rebuilds_to_itself() {
    let b = built(&u1());
    let did = did_of(&CLIENT_SEED);
    let mut seed = CLIENT_SEED;
    let signed = sign_grant(
        &b.grant,
        &mut seed,
        &SignOptions::new(&vm_of(&did), "2027-03-01T00:00:00Z"),
    )
    .unwrap();
    assert_eq!(seed, [0u8; 32], "the seed is wiped");
    let again = built(&with(signed, "timesAreUtc", json!(true)));
    assert_eq!(again.grant, b.grant);
    for path in [
        "/proof".to_string(),
        p("/dataVersions"),
        p("/window/offsets"),
    ] {
        assert!(
            has_rewrite(&again.report, "dropped_redundant", &path),
            "{path}: {:?}",
            again.report.rewrites
        );
    }
    let dropped = again
        .report
        .rewrites
        .iter()
        .find(|r| r.input_paths == ["/proof"])
        .unwrap();
    assert!(dropped.grant_paths.is_empty());
}

#[test]
fn request_members_that_equal_what_the_builder_writes() {
    let mut r = u1();
    set(&mut r, "/@context", json!(CONTEXTS));
    set(&mut r, "/type", json!(TYPES));
    set(
        &mut r,
        "/credentialSubject/engagementProfile",
        json!(PROFILE),
    );
    assert_eq!(built(&r).grant, u1_grant());
    let mut bad = r.clone();
    set(&mut bad, "/@context", json!([CONTEXTS[0]]));
    assert_eq!(refused(&bad), ("context_invalid", "/@context".into()));
    let mut bad = r.clone();
    set(
        &mut bad,
        "/type",
        json!([
            "VerifiableCredential",
            "VouchEngagementGrant",
            "VouchCredential"
        ]),
    );
    assert_eq!(refused(&bad), ("type_invalid", "/type".into()));
    let mut bad = r.clone();
    set(
        &mut bad,
        "/credentialSubject/engagementProfile",
        json!("vouch-engagement-grant/2"),
    );
    assert_eq!(
        refused(&bad),
        (
            "profile_unsupported",
            "/credentialSubject/engagementProfile".into()
        )
    );
    // Members only grantFromRoe or buildSubGrant write.
    for (pointer, value) in [
        (p("/authorization/roeDigest"), json!(digest_of("roe"))),
        (p("/authorization/roeWaived"), json!(["/targets/cloud"])),
        (p("/authorization/fromExtras"), json!(["/targets"])),
        (
            "/credentialSubject/parentEngagementDigest".to_string(),
            json!(digest_of("parent")),
        ),
    ] {
        let mut bad = u1();
        set(&mut bad, &pointer, value);
        assert_eq!(refused(&bad), ("unknown_member", pointer.clone()));
    }
    // timesAreUtc is request-only, and a boolean.
    let mut bad = u1();
    set(&mut bad, "/timesAreUtc", json!("yes"));
    assert_eq!(refused(&bad), ("wrong_type", "/timesAreUtc".into()));
    let mut g = u1_grant();
    set(&mut g, "/timesAreUtc", json!(false));
    assert_eq!(invalid(&g), ("unknown_member", "/timesAreUtc".into()));
    // targets.services is request-only.
    let mut g = u1_grant();
    set(&mut g, &p("/targets/services"), tcp(&["443"]));
    assert_eq!(invalid(&g), ("unknown_member", p("/targets/services")));
}

#[test]
fn the_validator_refuses_what_a_builder_would_change() {
    let g = u1_grant();
    let cases: Vec<(String, Value)> = vec![
        ("/validFrom".into(), json!("2027-03-08T09:00:00-05:00")),
        (p("/targets/assets/0/name"), json!("API.example.com")),
        (
            p("/actions/prohibited"),
            json!(["destructive_testing", "destructive_testing"]),
        ),
        (
            p("/actions/allowed"),
            json!([
                "passive_reconnaissance",
                "authenticated_read_only_checks",
                "bounded_exploitation_attempts"
            ]),
        ),
        (p("/hardDeny/0/target"), json!("db.example.com")),
        (
            p("/hardDeny/0/categories"),
            json!(["production_database", "pii_phi_datastore"]),
        ),
        (
            p("/hardDeny/0/addresses"),
            json!(["203.0.113.30/32", "203.0.113.30/32"]),
        ),
        (p("/authorization/approvers"), json!([])),
        (p("/stopConditions"), json!({})),
        (p("/assetCriticality/assets"), json!([])),
        (p("/window/start"), json!("2027-03-08T09:00:00-05:00")),
    ];
    for (pointer, value) in cases {
        let mut bad = g.clone();
        set(&mut bad, &pointer, value.clone());
        let code = match validate_grant(&bad) {
            Ok(_) => panic!("{pointer} = {value} validated"),
            Err(e) => e.code,
        };
        assert_eq!(code, "not_canonical", "{pointer}");
    }
    // The order of a list is part of the canonical form.
    let mut bad = g.clone();
    at(&mut bad, &p("/hardDeny"))
        .as_array_mut()
        .unwrap()
        .swap(0, 1);
    assert_eq!(invalid(&bad).0, "not_canonical");
    // Member order and white space are JCS's business.
    let text = serde_json::to_string_pretty(&g).unwrap();
    validate_grant_text(&text).unwrap();
}

#[test]
fn equivalent_requests_build_the_same_bytes() {
    let mut a = u2();
    let mut b = u2();
    set(
        &mut a,
        &p("/hardDeny/2"),
        json!({"target": "10.20.2.0/24", "reason": "OT segment", "categories": ["control_system"]}),
    );
    set(
        &mut a,
        &p("/hardDeny/5"),
        json!({"target": "10.20.3.0/24", "reason": "OT segment", "categories": ["control_system"]}),
    );
    remove(&mut b, &p("/hardDeny/2"));
    set(
        &mut b,
        &p("/hardDeny/4"),
        json!({"target": {"kind": "ipRange", "prefix": "10.20.2.0/23"}, "reason": "OT segment", "categories": ["control_system", "control_system"]}),
    );
    let (ga, gb) = (built(&a).grant, built(&b).grant);
    assert_eq!(crate::jcs::canonicalize(&ga), crate::jcs::canonicalize(&gb));
    assert_eq!(
        engagement_digest(&ga).unwrap(),
        engagement_digest(&gb).unwrap()
    );
}

// -----------------------------------------------------------------------------
// Parsing and the envelope
// -----------------------------------------------------------------------------

#[test]
fn record_text_rules() {
    let text = serde_json::to_string(&u1()).unwrap();
    build_grant_text(&text).unwrap();
    let e = build_grant_text("[1]").unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("not_an_object", ""));
    assert_eq!(build_grant_text("{").unwrap_err().code, "json_invalid");
    let e = build_grant_text(r#"{"id": "a", "id": "b"}"#).unwrap_err();
    assert_eq!(e.code, "duplicate_member");
    let big = format!("{{\"x\": \"{}\"}}", "a".repeat(MAX_RECORD_BYTES));
    assert_eq!(build_grant_text(&big).unwrap_err().code, "too_large");
    let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
    assert_eq!(
        build_grant_text(&format!("{{\"x\": {deep}}}"))
            .unwrap_err()
            .code,
        "too_deep"
    );
    let mut deep_value = json!(1);
    for _ in 0..40 {
        deep_value = json!([deep_value]);
    }
    let mut r = u1();
    set(&mut r, "/x", deep_value);
    assert_eq!(refused(&r).0, "too_deep");
    assert_eq!(
        build_grant_text("{\"x\": 18446744073709551616}")
            .unwrap_err()
            .code,
        "wrong_type"
    );
    // Fractions, exponents and -0 in an integer member are wrong_type.
    for literal in ["10.0", "1e1", "-0", "1E1", "10.5", "-0.0"] {
        let t = text.replacen(
            "\"perTargetRps\":10",
            &format!("\"perTargetRps\":{literal}"),
            1,
        );
        assert_ne!(t, text);
        let e = build_grant_text(&t).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            ("wrong_type", p("/rateLimits/perTargetRps").as_str()),
            "{literal}"
        );
    }
    // The document id is attached whenever it is valid.
    let mut r = u1();
    remove(&mut r, "/issuer");
    let e = build_grant(&r).unwrap_err();
    assert_eq!(e.code, "missing_issuer");
    assert_eq!(
        e.document_id.as_deref(),
        Some("urn:uuid:00000000-0000-4000-8000-000000000001")
    );
    assert_eq!(
        e.to_json()["documentId"],
        "urn:uuid:00000000-0000-4000-8000-000000000001"
    );
    set(&mut r, "/id", json!("urn:uuid:NOT-LOWER"));
    let e = build_grant(&r).unwrap_err();
    assert_eq!((e.code, e.document_id), ("id_invalid", None));
}

#[test]
fn envelope_members() {
    let g = u1_grant();
    let cases: Vec<(&str, &str, String)> = vec![
        ("/@context", "missing_context", "/@context".into()),
        ("/type", "missing_type", "/type".into()),
        ("/id", "missing_id", "/id".into()),
        ("/issuer", "missing_issuer", "/issuer".into()),
        ("/validFrom", "missing_valid_from", "/validFrom".into()),
        ("/validUntil", "missing_valid_until", "/validUntil".into()),
        (
            "/credentialSubject",
            "missing_credential_subject",
            "/credentialSubject".into(),
        ),
        (
            "/credentialSubject/id",
            "missing_operator",
            "/credentialSubject/id".into(),
        ),
        (
            "/credentialSubject/engagementProfile",
            "missing_engagement_profile",
            "/credentialSubject/engagementProfile".into(),
        ),
        (
            "/credentialSubject/engagement",
            "missing_engagement",
            BODY_PATH.into(),
        ),
    ];
    for (pointer, code, path) in cases {
        let mut bad = g.clone();
        remove(&mut bad, pointer);
        assert_eq!(invalid(&bad), (code, path), "{pointer}");
    }
    let mut bad = g.clone();
    set(&mut bad, "/x", json!(1));
    assert_eq!(invalid(&bad), ("unknown_member", "/x".into()));
    let mut bad = g.clone();
    set(
        &mut bad,
        "/id",
        json!("urn:uuid:00000000-0000-4000-8000-00000000000G"),
    );
    assert_eq!(invalid(&bad).0, "id_invalid");
    let mut bad = g.clone();
    set(&mut bad, "/validUntil", g["validFrom"].clone());
    assert_eq!(invalid(&bad), ("validity_inverted", "/validUntil".into()));
    let mut bad = g.clone();
    set(&mut bad, "/credentialSubject/id", g["issuer"].clone());
    assert_eq!(
        invalid(&bad),
        ("grant_to_self", "/credentialSubject/id".into())
    );
    // grant_to_self compares canonical DIDs.
    let mut r = u1();
    set(&mut r, "/issuer", json!("did:web:Client.Example.com"));
    set(
        &mut r,
        "/credentialSubject/id",
        json!("did:web:client.example.com"),
    );
    assert_eq!(refused(&r).0, "grant_to_self");
    for bad_did in [
        "did:key:zNotAKey",
        "did:",
        "did:web:",
        "did:example:a/b",
        "not a did",
    ] {
        let mut bad = g.clone();
        set(&mut bad, "/issuer", json!(bad_did));
        assert_eq!(
            invalid(&bad),
            ("did_invalid", "/issuer".into()),
            "{bad_did}"
        );
    }
    let mut bad = g.clone();
    set(&mut bad, "/issuer", json!(7));
    assert_eq!(invalid(&bad), ("wrong_type", "/issuer".into()));
    let mut bad = g;
    set(&mut bad, "/proof", json!([]));
    assert_eq!(invalid(&bad), ("proof_invalid", "/proof".into()));
}

#[test]
fn dids_are_canonical() {
    use crate::engagement::names::Stage;
    // Only the host's case has a builder rewrite.
    let c = check_did("did:web:Example.COM", Stage::Build).unwrap();
    assert_eq!((c.did.as_str(), c.lowered), ("did:web:example.com", true));
    assert_eq!(
        check_did("did:web:Example.COM", Stage::Validate)
            .unwrap_err()
            .code,
        "not_canonical"
    );
    for canonical in [
        "did:web:example.com",
        "did:web:example.com%3A8443:user~alice",
        "did:webvh:QmSCID:example.com:a",
        "did:example:abc",
    ] {
        if canonical.starts_with("did:webvh") {
            continue;
        }
        assert!(is_canonical_did(canonical), "{canonical}");
    }
    for spelled in [
        "did:web:example.com%3A443",
        "did:web:example.com%3a8443",
        "did:web:example.com:user%7ealice",
    ] {
        for stage in [Stage::Build, Stage::Validate] {
            assert_eq!(
                check_did(spelled, stage).unwrap_err().code,
                "not_canonical",
                "{spelled}"
            );
        }
    }
    for bad in [
        "did:web:example.com%3A0",
        "did:web:example.com%3A065535",
        "did:web:example.com%3A65536",
        "did:web:192.0.2.1",
        "did:web:localhost",
        "did:key:z6Mk",
        "did:web:example.com#key",
    ] {
        assert_eq!(
            check_did(bad, Stage::Build).unwrap_err().code,
            "did_invalid",
            "{bad}"
        );
    }
}

#[test]
fn issuer_host_in_scope_is_noted() {
    let mut r = u1();
    set(&mut r, "/issuer", json!("did:web:app.example.com"));
    let b = built(&r);
    let note = b
        .report
        .notes
        .iter()
        .find(|n| n.code == "issuer_host_in_scope")
        .unwrap();
    assert_eq!(
        note.paths,
        vec![p("/targets/assets/1"), "/issuer".to_string()]
    );
}

// -----------------------------------------------------------------------------
// Values: text (round 7 W13), ID strings, tokens, digests, integers
// -----------------------------------------------------------------------------

#[test]
fn text_values() {
    let long_ok = "a".repeat(512);
    let long_bad = "a".repeat(513);
    let ok: Vec<&str> = vec!["SOW #31", "PO 4500012345", "x", "Zürich ✓", &long_ok];
    let bad: Vec<&str> = vec![
        "",
        " leading",
        "trailing ",
        "\u{3000}ideographic",
        "nbsp\u{a0}",
        "\u{2028}line",
        "tab\tinside",
        "nul\u{0}",
        "del\u{7f}",
        "c1\u{85}",
        "rlo\u{202e}txt",
        "alm\u{61c}",
        "lrm\u{200e}",
        "isolate\u{2066}",
        "pdi\u{2069}",
        &long_bad,
    ];
    let pointers = [
        p("/authorization/customer"),
        p("/authorization/approvalReference"),
        p("/hardDeny/0/reason"),
        p("/escalation/contacts/0/contact"),
    ];
    for pointer in &pointers {
        for t in &ok {
            let mut r = u1();
            set(&mut r, pointer, json!(t));
            built(&r);
        }
        for t in &bad {
            let mut r = u1();
            set(&mut r, pointer, json!(t));
            assert_eq!(refused(&r), ("text_invalid", pointer.clone()), "{t:?}");
        }
    }
    // Text is kept as written, never normalized.
    let mut r = u1();
    set(
        &mut r,
        &p("/authorization/customer"),
        json!("Ex\u{200d}ample  Corp"),
    );
    assert_eq!(
        built(&r).grant["credentialSubject"]["engagement"]["authorization"]["customer"],
        "Ex\u{200d}ample  Corp"
    );
    // The delegation matrix's and a selector's approvalReference are text.
    let mut r = u1();
    set(
        &mut r,
        &p("/authorization/delegationMatrix"),
        json!({
            "matrixId": "dm-1", "version": "3", "effectiveFrom": "2027-03-01T00:00:00-05:00",
            "approvalReference": "Board minute 12", "roleBindingReference": "rb/7"
        }),
    );
    built(&r);
    set(
        &mut r,
        &p("/authorization/delegationMatrix/approvalReference"),
        json!("x\u{202a}"),
    );
    assert_eq!(
        refused(&r),
        (
            "text_invalid",
            p("/authorization/delegationMatrix/approvalReference")
        )
    );
    let mut r = u1();
    set(
        &mut r,
        &p("/targets/assets/2"),
        json!({"kind": "domain", "name": "example.com", "wildcardPolicy": "all_subdomains",
               "maxDepth": 3, "approvalReference": "SOW #31 page 2", "services": tcp(&["443"])}),
    );
    built(&r);
    set(
        &mut r,
        &p("/targets/assets/2/approvalReference"),
        json!(" x"),
    );
    assert_eq!(
        refused(&r),
        ("text_invalid", p("/targets/assets/2/approvalReference"))
    );
}

#[test]
fn id_strings_tokens_digests_and_integers() {
    for (pointer, value, code) in [
        (p("/engagementId"), json!("has space"), "id_invalid"),
        (p("/engagementId"), json!("a".repeat(129)), "id_invalid"),
        (p("/customerReference"), json!(""), "id_invalid"),
        (p("/actions/prohibited/0"), json!("Upper"), "token_invalid"),
        (p("/actions/prohibited/0"), json!("_x"), "token_invalid"),
        (
            p("/actions/prohibited/0"),
            json!("a".repeat(65)),
            "token_invalid",
        ),
        (
            p("/authorization/contractDigest"),
            json!("uAAAA"),
            "digest_invalid",
        ),
        (
            p("/authorization/contractDigest"),
            json!(format!("z{}", &digest_of("x")[1..])),
            "digest_invalid",
        ),
        (p("/roeVersion"), json!(0), "wrong_type"),
        (p("/roeVersion"), json!(9007199254740992u64), "wrong_type"),
        (p("/roeVersion"), json!("1"), "wrong_type"),
        (p("/rateLimits/perTargetRps"), json!(0), "wrong_type"),
        (
            p("/rateLimits/backoffOnErrorRatePercent"),
            json!(101),
            "wrong_type",
        ),
        (
            p("/rateLimits/healthDegradationStopBasisPoints"),
            json!(10001),
            "wrong_type",
        ),
        (p("/rateLimits/maxPayloadBytes"), json!(-1), "wrong_type"),
        (p("/rateLimits/globalRps"), json!(null), "wrong_type"),
        (
            p("/engagementModel"),
            json!("forever"),
            "engagement_model_unknown",
        ),
        (p("/autonomyLevel"), json!("L5"), "autonomy_level_unknown"),
    ] {
        let mut r = u1();
        set(&mut r, &pointer, value.clone());
        assert_eq!(refused(&r), (code, pointer.clone()), "{value}");
    }
    let mut r = u1();
    set(
        &mut r,
        &p("/authorization/contractDigest"),
        json!(digest_of("contract")),
    );
    set(
        &mut r,
        &p("/rateLimits/backoffOnErrorRatePercent"),
        json!(0),
    );
    set(
        &mut r,
        &p("/rateLimits/healthDegradationStopBasisPoints"),
        json!(10000),
    );
    set(&mut r, &p("/roeVersion"), json!(9007199254740991u64));
    validate_grant(&built(&r).grant).unwrap();
}

#[test]
fn required_body_members() {
    let g = u1_grant();
    for (member, code) in [
        ("/engagementId", "missing_engagement_id"),
        ("/roeVersion", "missing_roe_version"),
        ("/engagementModel", "missing_engagement_model"),
        ("/dataVersions", "missing_data_versions"),
        ("/authorization", "missing_authorization"),
        ("/authorization/customer", "missing_customer"),
        (
            "/authorization/approvalReference",
            "missing_approval_reference",
        ),
        ("/window", "missing_window"),
        ("/window/timeZone", "missing_time_zone"),
        ("/window/start", "missing_window_start"),
        ("/window/offsets", "missing_window_offsets"),
        ("/targets", "missing_targets"),
        ("/targets/assets", "missing_target_assets"),
        ("/targets/assets/0/services", "missing_services"),
        ("/targets/nat64Prefixes", "missing_nat64_prefixes"),
        ("/hardDeny", "missing_hard_deny"),
        ("/hardDeny/0/addresses", "missing_entry_addresses"),
        ("/hardDenyCategories", "missing_hard_deny_categories"),
        (
            "/hardDenyCategories/control_system",
            "missing_deny_category",
        ),
        ("/assetCriticality", "missing_asset_criticality"),
        ("/assetCriticality/default", "missing_default_criticality"),
        ("/actions", "missing_actions"),
        ("/actions/allowed", "missing_allowed_actions"),
        ("/actions/prohibited", "missing_prohibited_actions"),
        ("/actions/classes", "missing_action_classes"),
        ("/actions/classes/noImpact", "missing_action_classes"),
        ("/autonomyLevel", "missing_autonomy_level"),
        ("/rateLimits", "missing_rate_limits"),
        ("/rateLimits/perTargetRps", "missing_per_target_rps"),
        ("/rateLimits/globalRps", "missing_global_rps"),
        ("/escalation", "missing_escalation"),
        ("/escalation/contacts", "missing_escalation_contacts"),
        ("/escalation/timeoutBehavior", "missing_timeout_behavior"),
        (
            "/escalation/timeoutBehavior/lowRisk",
            "missing_timeout_behavior",
        ),
    ] {
        let mut bad = g.clone();
        remove(&mut bad, &p(member));
        assert_eq!(invalid(&bad).0, code, "{member}");
    }
    for (member, code) in [
        ("/targets/assets", "missing_target_assets"),
        ("/actions/allowed", "missing_allowed_actions"),
        ("/escalation/contacts", "missing_escalation_contacts"),
    ] {
        let mut r = u1();
        set(&mut r, &p(member), json!([]));
        assert_eq!(refused(&r), (code, p(member)), "{member}");
    }
    // Round 9 R9-6: a request with no timeoutBehavior, or {}, gets
    // pause_and_escalate at every level; a grant without it is still
    // refused.
    let deny_all = json!({"lowRisk": "pause_and_escalate", "mediumRisk": "pause_and_escalate", "highRisk": "pause_and_escalate", "criticalRisk": "pause_and_escalate"});
    for request in [json!({}), Value::Null] {
        let mut r = u1();
        if request.is_null() {
            remove(&mut r, &p("/escalation/timeoutBehavior"));
        } else {
            set(&mut r, &p("/escalation/timeoutBehavior"), request);
        }
        let b = built(&r);
        assert_eq!(
            b.grant.pointer(&p("/escalation/timeoutBehavior")),
            Some(&deny_all)
        );
        assert!(b
            .report
            .builder_filled
            .contains(&p("/escalation/timeoutBehavior")));
    }
    let mut g = u1_grant();
    set(&mut g, &p("/escalation/timeoutBehavior"), json!({}));
    assert_eq!(
        invalid(&g),
        ("missing_timeout_behavior", p("/escalation/timeoutBehavior"))
    );
    // A null is never "absent".
    for member in [
        "/customerReference",
        "/stopConditions",
        "/hardDeny",
        "/assetCriticality/assets",
    ] {
        let mut r = u1();
        set(&mut r, &p(member), Value::Null);
        assert_eq!(refused(&r), ("wrong_type", p(member)), "{member}");
    }
}

#[test]
fn data_versions_in_a_grant() {
    let g = u1_grant();
    for (member, value, code) in [
        ("/timeZone", json!("2026"), "data_version_invalid"),
        (
            "/publicSuffixList",
            json!("yesterday"),
            "data_version_invalid",
        ),
        ("/cloudMetadata", json!(0), "data_version_invalid"),
        ("/cloudMetadata", json!(9999), "cloud_metadata_outdated"),
        (
            "/publicSuffixList",
            json!("2099-01-01_00-00-00_UTC"),
            "public_suffix_list_outdated",
        ),
    ] {
        let mut bad = g.clone();
        set(&mut bad, &p(&format!("/dataVersions{member}")), value);
        assert_eq!(invalid(&bad).0, code, "{member}");
    }
    let mut bad = g.clone();
    remove(&mut bad, &p("/dataVersions/cloudMetadata"));
    assert_eq!(
        invalid(&bad),
        ("data_version_invalid", p("/dataVersions/cloudMetadata"))
    );
    let mut bad = g;
    set(&mut bad, &p("/dataVersions/extra"), json!(1));
    assert_eq!(invalid(&bad), ("unknown_member", p("/dataVersions/extra")));
}

// -----------------------------------------------------------------------------
// credentialStatus
// -----------------------------------------------------------------------------

fn status(index: &str) -> Value {
    json!({
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": index,
        "statusListCredential": "https://status.example.com/lists/1"
    })
}

#[test]
fn credential_status_rules() {
    let mut r = u1();
    set(
        &mut r,
        "/credentialStatus",
        json!([status("94567"), status("12")]),
    );
    assert_eq!(
        refused(&r),
        ("missing_status_max_age", p("/statusMaxAgeSeconds"))
    );
    set(&mut r, &p("/statusMaxAgeSeconds"), json!(3600));
    let b = built(&r);
    validate_grant(&b.grant).unwrap();
    assert!(!notes(&b.report).contains("root_needs_new_version"));
    let cs = b.grant["credentialStatus"].as_array().unwrap();
    assert_eq!(cs[0]["statusListIndex"], "12");
    let mut bad = b.grant.clone();
    at(&mut bad, "/credentialStatus")
        .as_array_mut()
        .unwrap()
        .swap(0, 1);
    assert_eq!(invalid(&bad).0, "not_canonical");
    for (entry, code) in [
        (with(status("1"), "statusSize", json!(1)), "unknown_member"),
        (status("01"), "credential_status_invalid"),
        (status("9007199254740992"), "credential_status_invalid"),
        (
            with(status("1"), "statusPurpose", json!("message")),
            "credential_status_invalid",
        ),
        (
            with(
                status("1"),
                "statusListCredential",
                json!("http://status.example.com/1"),
            ),
            "credential_status_invalid",
        ),
        (
            with(status("1"), "type", json!("StatusList2021Entry")),
            "credential_status_invalid",
        ),
    ] {
        let mut r2 = r.clone();
        set(&mut r2, "/credentialStatus", json!([entry]));
        assert_eq!(refused(&r2).0, code, "{entry}");
    }
    let mut r2 = r.clone();
    set(
        &mut r2,
        "/credentialStatus",
        json!([status("1"), status("1")]),
    );
    assert_eq!(
        refused(&r2),
        ("duplicate_entry", "/credentialStatus/1".into())
    );
    let mut r2 = r.clone();
    set(&mut r2, "/credentialStatus", json!([]));
    assert_eq!(refused(&r2).0, "credential_status_invalid");
    let mut r2 = r.clone();
    let many: Vec<Value> = (1..=9).map(|i| status(&i.to_string())).collect();
    set(&mut r2, "/credentialStatus", json!(many));
    assert_eq!(refused(&r2).0, "list_too_long");
    // Round 8 X11: statusMaxAgeSeconds stands without credentialStatus,
    // where it only tightens the chain's limit (a sub-grant of a root with a
    // status entry carries it so).
    let mut r3 = u1();
    set(&mut r3, &p("/statusMaxAgeSeconds"), json!(3600));
    let b3 = built(&r3);
    assert!(!has_rewrite(
        &b3.report,
        "dropped_redundant",
        &p("/statusMaxAgeSeconds")
    ));
    assert_eq!(
        b3.grant.pointer(&p("/statusMaxAgeSeconds")),
        Some(&json!(3600))
    );
    validate_grant(&b3.grant).unwrap();
    let mut r4 = r.clone();
    set(&mut r4, &p("/statusMaxAgeSeconds"), json!(604801));
    assert_eq!(refused(&r4), ("wrong_type", p("/statusMaxAgeSeconds")));
}

// -----------------------------------------------------------------------------
// Targets (round 7 W14)
// -----------------------------------------------------------------------------

#[test]
fn require_address_match_needs_an_allow_domain_selector() {
    let mut r = u2();
    remove(&mut r, &p("/targets/assets/2"));
    let b = built(&r);
    assert!(has_rewrite(
        &b.report,
        "dropped_redundant",
        &p("/targets/requireAddressMatch")
    ));
    assert!(b.grant["credentialSubject"]["engagement"]["targets"]
        .get("requireAddressMatch")
        .is_none());
    let mut bad = b.grant;
    set(&mut bad, &p("/targets/requireAddressMatch"), json!(true));
    assert_eq!(
        invalid(&bad),
        ("not_canonical", p("/targets/requireAddressMatch"))
    );
    let mut r = u2();
    set(&mut r, &p("/targets/requireAddressMatch"), json!(false));
    assert_eq!(
        refused(&r),
        ("wrong_type", p("/targets/requireAddressMatch"))
    );
}

#[test]
fn allow_selectors_and_request_services() {
    let mut r = u1();
    set(&mut r, &p("/targets/services"), tcp(&["443"]));
    set(
        &mut r,
        &p("/targets/assets"),
        json!([
            "WWW.example.com",
            "192.0.2.0/24",
            with(
                domain("api.example.com", "exact_only"),
                "services",
                tcp(&["22"])
            )
        ]),
    );
    let b = built(&r);
    let assets = &b.grant["credentialSubject"]["engagement"]["targets"]["assets"];
    assert_eq!(assets[1]["name"], "www.example.com");
    assert!(b
        .report
        .builder_filled
        .contains(&p("/targets/assets/1/services")));
    assert!(b
        .report
        .builder_filled
        .contains(&p("/targets/assets/2/services")));
    assert!(!b
        .report
        .builder_filled
        .contains(&p("/targets/assets/0/services")));
    assert!(has_rewrite(&b.report, "lowered", &p("/targets/assets/0")));
    let mut r = u1();
    set(&mut r, &p("/targets/assets/0"), json!("www.example.com"));
    assert_eq!(
        refused(&r),
        ("missing_services", p("/targets/assets/0/services"))
    );
    for member in ["addresses", "addressesUnknown"] {
        let mut r = u1();
        set(
            &mut r,
            &p(&format!("/targets/assets/0/{member}")),
            json!(true),
        );
        assert_eq!(
            refused(&r),
            (
                "entry_addresses_invalid",
                p(&format!("/targets/assets/0/{member}"))
            )
        );
    }
    let mut r = u1();
    remove(&mut r, &p("/targets/assets/0/wildcardPolicy"));
    assert_eq!(
        refused(&r),
        (
            "missing_wildcard_policy",
            p("/targets/assets/0/wildcardPolicy")
        )
    );
    let mut r = u1();
    remove(&mut r, &p("/targets/assets/0/kind"));
    assert_eq!(refused(&r), ("missing_member", p("/targets/assets/0/kind")));
    let mut r = u1();
    set(&mut r, &p("/targets/assets/0/kind"), json!("cloud"));
    assert_eq!(refused(&r).0, "kind_not_in_profile");
    // Same-shape third-party selectors with different digests.
    let mut r = u5();
    set(
        &mut r,
        &p("/targets/assets/2"),
        with(
            with(
                domain("api.partner.example", "exact_only"),
                "services",
                tcp(&["8443"]),
            ),
            "thirdPartyAuthorization",
            json!(digest_of("another permission")),
        ),
    );
    assert_eq!(refused(&r), ("duplicate_entry", p("/targets/assets/2")));
}

#[test]
fn the_room_rule_runs_before_merging() {
    // round 7 W6: allow all_subdomains example.com with maxDepth 127 and
    // approvalReference "a", plus the same with 121 and "b": both cap to 121
    // and are then duplicate_entry.
    let sel = |depth: u64, approval: &str| {
        json!({"kind": "domain", "name": "example.com", "wildcardPolicy": "all_subdomains",
               "maxDepth": depth, "approvalReference": approval, "services": tcp(&["443"])})
    };
    let mut r = u1();
    set(&mut r, &p("/targets/assets/2"), sel(127, "a"));
    set(&mut r, &p("/targets/assets/3"), sel(121, "b"));
    assert_eq!(refused(&r), ("duplicate_entry", p("/targets/assets/3")));
    set(&mut r, &p("/targets/assets/3"), sel(121, "a"));
    let b = built(&r);
    assert!(has_rewrite(
        &b.report,
        "max_depth_capped",
        &p("/targets/assets/2")
    ));
    assert!(has_rewrite(
        &b.report,
        "dropped_duplicate",
        &p("/targets/assets/3")
    ));
}

// -----------------------------------------------------------------------------
// Deny and criticality entries (3.3.10, 3.3.11)
// -----------------------------------------------------------------------------

fn deny(target: Value, reason: &str) -> Value {
    json!({"target": target, "reason": reason})
}

fn crit(target: Value, level: &str) -> Value {
    json!({"target": target, "criticality": level})
}

pub(super) fn with_deny(entries: Value) -> Value {
    let mut r = u1();
    set(&mut r, &p("/hardDeny"), entries);
    set(
        &mut r,
        &p("/hardDenyCategories"),
        json!({
            "control_system": "none_in_scope", "critical_infrastructure": "none_in_scope",
            "financial_transaction": "none_in_scope", "identity_provider": "none_in_scope",
            "pii_phi_datastore": "none_in_scope", "production_database": "none_in_scope"
        }),
    );
    r
}

pub(super) fn with_crit(entries: Value) -> Value {
    let mut r = u1();
    set(&mut r, &p("/assetCriticality/assets"), entries);
    r
}

#[test]
fn domain_entries_carry_addresses_round_7_w2() {
    for policy in ["exact_only", "name_and_subdomains"] {
        let r = with_deny(json!([deny(domain("db.example.com", policy), "db")]));
        assert_eq!(
            refused(&r),
            ("missing_entry_addresses", p("/hardDeny/0/addresses")),
            "{policy}"
        );
    }
    let r = with_deny(json!([with(
        deny(domain("db.example.com", "exact_only"), "db"),
        "addressesUnknown",
        json!(true)
    )]));
    let b = built(&r);
    assert!(notes(&b.report).contains("addresses_unknown"));
    let r = with_deny(json!([with(
        with(
            deny(domain("db.example.com", "exact_only"), "db"),
            "addressesUnknown",
            json!(true)
        ),
        "addresses",
        json!(["192.0.2.1/32"])
    )]));
    assert_eq!(
        refused(&r),
        ("entry_addresses_invalid", p("/hardDeny/0/addresses"))
    );
    let r = with_deny(json!([with(
        deny(range("192.0.2.0/24"), "db"),
        "addresses",
        json!(["192.0.2.1/32"])
    )]));
    assert_eq!(
        refused(&r),
        ("entry_addresses_invalid", p("/hardDeny/0/addresses"))
    );
    let r = with_deny(json!([with(
        deny(json!("db.example.com"), "db"),
        "addressesUnknown",
        json!(false)
    )]));
    assert_eq!(refused(&r).0, "wrong_type");
    let r = with_crit(json!([crit(
        domain("db.example.com", "exact_only"),
        "critical"
    )]));
    assert_eq!(
        refused(&r),
        (
            "missing_entry_addresses",
            p("/assetCriticality/assets/0/addresses")
        )
    );
    let r = with_crit(json!([with(
        crit(domain("lab.example.com", "exact_only"), "non_production"),
        "addressesUnknown",
        json!(true)
    )]));
    assert_eq!(
        refused(&r),
        (
            "entry_addresses_invalid",
            p("/assetCriticality/assets/0/addressesUnknown")
        )
    );
    let r = with_crit(json!([crit(
        domain("lab.example.com", "exact_only"),
        "non_production"
    )]));
    assert!(notes(&built(&r).report).contains("criticality_never_effective"));
    let r = with_crit(json!([
        crit(domain("lab.example.com", "exact_only"), "non_production"),
        crit(json!("198.51.100.0/24"), "non_production")
    ]));
    assert!(!notes(&built(&r).report).contains("criticality_never_effective"));
}

pub(super) fn mark() -> Value {
    json!({"hosts": ["api.example.com"], "tcpPorts": ["443"], "addresses": ["203.0.113.10/32"]})
}

#[test]
fn shared_address_is_an_object_round_7_w5() {
    let mp = p("/hardDeny/0/target/sharedAddress");
    let mut r = u1();
    set(&mut r, &mp, json!(true));
    assert_eq!(refused(&r), ("wrong_type", mp.clone()));
    let mut r = u1();
    set(
        &mut r,
        &mp,
        json!({"hosts": ["API.example.com", "api.example.com"], "tcpPorts": ["8443", "443"],
               "addresses": ["203.0.113.10/32"]}),
    );
    let b = built(&r);
    assert_eq!(
        b.grant["credentialSubject"]["engagement"]["hardDeny"][1]["target"]["sharedAddress"],
        json!({"hosts": ["api.example.com"], "tcpPorts": ["443", "8443"], "addresses": ["203.0.113.10/32"]})
    );
    assert!(has_rewrite(&b.report, "lowered", &format!("{mp}/hosts/0")));
    assert!(has_rewrite(
        &b.report,
        "dropped_duplicate",
        &format!("{mp}/hosts/1")
    ));
    let mut r = u1();
    set(&mut r, &format!("{mp}/tcpPorts"), json!([]));
    assert_eq!(
        refused(&r),
        ("selector_form_not_allowed", format!("{mp}/tcpPorts"))
    );
    let mut r = u1();
    set(&mut r, &p("/targets/assets/0/sharedAddress"), mark());
    assert_eq!(
        refused(&r),
        (
            "selector_form_not_allowed",
            p("/targets/assets/0/sharedAddress")
        )
    );
    // Entry equality reads the shared-address mark: two deny entries with
    // one reason, one marked, are unequal, so they overlap without (c).
    let a = with(
        deny(
            with(
                domain("idp.example.com", "name_and_subdomains"),
                "sharedAddress",
                mark(),
            ),
            "idp",
        ),
        "addresses",
        json!(["203.0.113.10/32"]),
    );
    let b2 = with(
        deny(domain("login.example.net", "exact_only"), "idp"),
        "addresses",
        json!(["203.0.113.10/32"]),
    );
    let r = with_deny(json!([a.clone(), b2]));
    assert_eq!(built(&r).report.overlapping_deny.len(), 1);
    // With the same mark they are equal, and overlap: (c).
    let b3 = with(
        deny(
            with(
                domain("login.example.net", "exact_only"),
                "sharedAddress",
                mark(),
            ),
            "idp",
        ),
        "addresses",
        json!(["203.0.113.10/31"]),
    );
    let r = with_deny(json!([a, b3]));
    assert_eq!(refused(&r), ("equal_entries_overlap", p("/hardDeny/1")));
}

#[test]
fn the_mark_names_the_shared_address_round_8_x1_x16() {
    let mp = p("/hardDeny/0/target/sharedAddress");
    // X1: a mark without addresses, or with a block outside the entry's.
    let mut r = u1();
    remove(&mut r, &format!("{mp}/addresses"));
    assert_eq!(
        refused(&r),
        ("selector_form_not_allowed", format!("{mp}/addresses"))
    );
    let mut r = u1();
    set(
        &mut r,
        &format!("{mp}/addresses"),
        json!(["203.0.113.11/32"]),
    );
    let e = build_grant(&r).unwrap_err();
    assert_eq!(
        (e.code, e.path.clone()),
        ("selector_form_not_allowed", format!("{mp}/addresses"))
    );
    assert!(e.detail.contains("in the entry's addresses too"), "{e}");
    // With addressesUnknown nothing bounds the mark's addresses.
    let mut r = u1();
    remove(&mut r, &p("/hardDeny/0/addresses"));
    set(&mut r, &p("/hardDeny/0/addressesUnknown"), json!(true));
    set(
        &mut r,
        &format!("{mp}/addresses"),
        json!(["198.51.100.0/24"]),
    );
    validate_grant(&built(&r).grant).unwrap();
    // The mark's addresses aggregate, and follow the deny-prefix rules.
    let mut r = u1();
    set(
        &mut r,
        &p("/hardDeny/0/addresses"),
        json!(["203.0.113.0/24"]),
    );
    set(
        &mut r,
        &format!("{mp}/addresses"),
        json!(["203.0.113.11/32", "203.0.113.10/32"]),
    );
    let b = built(&r);
    assert_eq!(
        b.grant
            .pointer(&p("/hardDeny/1/target/sharedAddress/addresses"))
            .unwrap(),
        &json!(["203.0.113.10/31"])
    );
    assert!(has_rewrite(&b.report, "merged", &format!("{mp}/addresses")));
    let mut g = b.grant.clone();
    set(
        &mut g,
        &p("/hardDeny/1/target/sharedAddress/addresses"),
        json!(["203.0.113.10/32", "203.0.113.11/32"]),
    );
    assert_eq!(
        invalid(&g),
        (
            "not_canonical",
            p("/hardDeny/1/target/sharedAddress/addresses")
        )
    );
    let mut r = u1();
    set(
        &mut r,
        &p("/hardDeny/0/addresses"),
        json!(["::ffff:203.0.113.10/128"]),
    );
    set(
        &mut r,
        &format!("{mp}/addresses"),
        json!(["::ffff:203.0.113.10/128"]),
    );
    assert_eq!(refused(&r).0, "address_ipv4_mapped");
    // X16: a host the entry itself matches is refused.
    let mut r = u1();
    set(
        &mut r,
        &format!("{mp}/hosts"),
        json!(["api.example.com", "login.idp.example.com"]),
    );
    let e = build_grant(&r).unwrap_err();
    assert_eq!(
        (e.code, e.path),
        ("selector_form_not_allowed", format!("{mp}/hosts/1"))
    );
    assert!(e.detail.contains("always denies this host"), "{}", e.detail);
    // X16: ["443", "444"] and ["443-444"] build to one form, and the
    // unmerged one is not canonical.
    let mut r1 = u1();
    set(&mut r1, &format!("{mp}/tcpPorts"), json!(["443", "444"]));
    let mut r2 = u1();
    set(&mut r2, &format!("{mp}/tcpPorts"), json!(["443-444"]));
    let g = built(&r1).grant;
    assert_eq!(g, built(&r2).grant);
    let mut bad = g;
    set(
        &mut bad,
        &p("/hardDeny/1/target/sharedAddress/tcpPorts"),
        json!(["443", "444"]),
    );
    assert_eq!(
        invalid(&bad),
        (
            "not_canonical",
            p("/hardDeny/1/target/sharedAddress/tcpPorts")
        )
    );
}

#[test]
fn the_same_target_round_8_x15() {
    // Two deny entries on one name with different marks.
    let entry = |m: Value| {
        with(
            deny(
                with(
                    domain("idp.example.com", "name_and_subdomains"),
                    "sharedAddress",
                    m,
                ),
                "idp",
            ),
            "addresses",
            json!(["203.0.113.0/24"]),
        )
    };
    let other = json!({"hosts": ["app.example.com"], "tcpPorts": ["443"], "addresses": ["203.0.113.10/32"]});
    let r = with_deny(json!([entry(mark()), entry(other)]));
    assert_eq!(refused(&r).0, "duplicate_entry");
    // One with addresses and one with addressesUnknown, one reason.
    let r = with_deny(json!([
        with(
            deny(domain("db.example.com", "exact_only"), "db"),
            "addresses",
            json!(["192.0.2.1/32"])
        ),
        with(
            deny(domain("db.example.com", "exact_only"), "db"),
            "addressesUnknown",
            json!(true)
        )
    ]));
    assert_eq!(refused(&r).0, "duplicate_entry");
    // Identical entries: one entry, dropped_duplicate.
    let r = with_deny(json!([
        deny(json!("10.0.0.0/24"), "db"),
        deny(json!("10.0.0.0/24"), "db")
    ]));
    let b = built(&r);
    assert_eq!(
        b.grant
            .pointer(&p("/hardDeny"))
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(has_rewrite(
        &b.report,
        "dropped_duplicate",
        &p("/hardDeny/1")
    ));
    assert!(!has_rewrite(&b.report, "merged", &p("/hardDeny/0")));
}

#[test]
fn equal_entries_rules_a_b_c() {
    // (a): equal prefixes aggregate.
    let r = with_deny(json!([
        deny(json!("10.0.0.0/25"), "db"),
        deny(json!("10.0.0.128/25"), "db")
    ]));
    let g1 = built(&r).grant;
    let r = with_deny(json!([deny(json!("10.0.0.0/24"), "db")]));
    assert_eq!(built(&r).grant, g1);
    // An identical entry is dropped and reported.
    let r = with_deny(json!([
        deny(json!("10.0.0.0/24"), "db"),
        deny(range("10.0.0.0/24"), "db")
    ]));
    let b = built(&r);
    assert_eq!(b.grant, g1);
    assert!(has_rewrite(
        &b.report,
        "dropped_duplicate",
        &p("/hardDeny/1")
    ));
    // A prefix inside an equal one is absorbed.
    let r = with_deny(json!([
        deny(json!("10.0.0.0/24"), "db"),
        deny(json!("10.0.0.7/32"), "db")
    ]));
    let b = built(&r);
    assert_eq!(b.grant, g1);
    assert!(b.report.rewrites.iter().any(|rw| rw.kind == "absorbed"));
    // (b): exact_only n with name_and_subdomains n gives name_and_subdomains.
    let unknown = |t: Value, reason: &str| with(deny(t, reason), "addressesUnknown", json!(true));
    let r = with_deny(json!([
        unknown(domain("db.example.com", "exact_only"), "db"),
        unknown(domain("db.example.com", "name_and_subdomains"), "db")
    ]));
    let b = built(&r);
    let d = &b.grant["credentialSubject"]["engagement"]["hardDeny"];
    assert_eq!(d.as_array().unwrap().len(), 1);
    assert_eq!(d[0]["target"]["wildcardPolicy"], "name_and_subdomains");
    // Their addresses are joined and aggregated.
    let listed = |t: Value, a: &str| with(deny(t, "db"), "addresses", json!([a]));
    let r = with_deny(json!([
        listed(domain("db.example.com", "exact_only"), "10.1.0.0/25"),
        listed(
            domain("db.example.com", "name_and_subdomains"),
            "10.1.0.128/25"
        )
    ]));
    let b = built(&r);
    assert_eq!(
        b.grant["credentialSubject"]["engagement"]["hardDeny"][0]["addresses"],
        json!(["10.1.0.0/24"])
    );
    // (c): equal entries that overlap any other way.
    let r = with_deny(json!([
        unknown(domain("example.net", "name_and_subdomains"), "db"),
        unknown(domain("www.example.net", "exact_only"), "db")
    ]));
    assert_eq!(refused(&r), ("equal_entries_overlap", p("/hardDeny/1")));
    // Through an address: a domain entry's listed addresses and a prefix.
    let r = with_deny(json!([
        listed(domain("db.example.com", "exact_only"), "10.0.0.0/24"),
        deny(json!("10.0.0.5/32"), "db")
    ]));
    assert_eq!(refused(&r).0, "equal_entries_overlap");
    // With different reasons they are unequal: listed as overlapping.
    let r = with_deny(json!([
        unknown(domain("example.net", "name_and_subdomains"), "db"),
        unknown(domain("www.example.net", "exact_only"), "web")
    ]));
    let b = built(&r);
    assert_eq!(
        b.report.overlapping_deny,
        vec![[p("/hardDeny/0"), p("/hardDeny/1")]]
    );
    // Criticality: exact_only with single_level on one name stays two
    // entries, unless B is 1, where they merge into name_and_subdomains.
    let long = |last: usize| {
        format!(
            "{}.{}.{}.{}.example.com",
            "a".repeat(61),
            "b".repeat(61),
            "c".repeat(61),
            "d".repeat(last)
        )
    };
    let (name_b2, name_b1) = (long(51), long(52));
    assert_eq!((name_b2.len(), name_b1.len()), (249, 250));
    assert_eq!(crate::engagement::names::depth_bound(&name_b2), 2);
    assert_eq!(crate::engagement::names::depth_bound(&name_b1), 1);
    let pair = |name: &str| {
        with_crit(json!([
            with(
                crit(domain(name, "exact_only"), "critical"),
                "addressesUnknown",
                json!(true)
            ),
            with(
                crit(domain(name, "single_level"), "critical"),
                "addressesUnknown",
                json!(true)
            )
        ]))
    };
    let b = built(&pair(&name_b2));
    assert_eq!(
        b.grant["credentialSubject"]["engagement"]["assetCriticality"]["assets"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let b = built(&pair(&name_b1));
    let assets = &b.grant["credentialSubject"]["engagement"]["assetCriticality"]["assets"];
    assert_eq!(assets.as_array().unwrap().len(), 1);
    assert_eq!(assets[0]["target"]["wildcardPolicy"], "name_and_subdomains");
}

#[test]
fn duplicate_entry_runs_before_equal_entries_round_7_w7() {
    // Canon M2: under the default production, [{10.0.0.0/24, critical},
    // {10.0.0.0/25, unknown}, {10.0.0.128/25, unknown}] is duplicate_entry.
    let r = with_crit(json!([
        crit(json!("10.0.0.0/24"), "critical"),
        crit(json!("10.0.0.0/25"), "unknown"),
        crit(json!("10.0.0.128/25"), "unknown")
    ]));
    assert_eq!(
        refused(&r),
        ("duplicate_entry", p("/assetCriticality/assets/1"))
    );
    let r = with_deny(json!([
        deny(json!("10.0.0.0/24"), "db"),
        deny(json!("10.0.0.0/25"), "app"),
        deny(json!("10.0.0.128/25"), "app")
    ]));
    assert_eq!(refused(&r), ("duplicate_entry", p("/hardDeny/0")));
    // The validator refuses the same list the same way.
    let mut g = built(&with_deny(json!([deny(json!("10.0.0.0/24"), "app")]))).grant;
    at(&mut g, &p("/hardDeny"))
        .as_array_mut()
        .unwrap()
        .push(json!({"target": {"kind": "ipRange", "prefix": "10.0.0.0/24"}, "reason": "db"}));
    assert_eq!(invalid(&g), ("duplicate_entry", p("/hardDeny/1")));
}

#[test]
fn allow_inside_deny_is_refused_as_written() {
    let mut r = u2();
    set(
        &mut r,
        &p("/targets/assets/3"),
        with(range("10.20.3.0/25"), "services", tcp(&["443"])),
    );
    assert_eq!(refused(&r), ("allow_inside_deny", p("/targets/assets/3")));
    let mut r = u2();
    set(
        &mut r,
        &p("/targets/assets/3"),
        with(range("10.20.0.10/32"), "services", tcp(&["443"])),
    );
    assert_eq!(refused(&r), ("allow_inside_deny", p("/targets/assets/3")));
    let mut r = u1();
    set(
        &mut r,
        &p("/targets/assets/2"),
        with(
            domain("login.idp.example.com", "exact_only"),
            "services",
            tcp(&["443"]),
        ),
    );
    assert_eq!(refused(&r), ("allow_inside_deny", p("/targets/assets/2")));
    // Full-length prefixes: an IPv6 /128 allow inside, then beside, a deny.
    let mut r = with_deny(json!([deny(json!("fd00::/64"), "lab")]));
    set(
        &mut r,
        &p("/targets/acknowledgedRanges"),
        json!(["unique_local"]),
    );
    set(
        &mut r,
        &p("/targets/assets/2"),
        with(range("fd00::7/128"), "services", tcp(&["443"])),
    );
    assert_eq!(refused(&r), ("allow_inside_deny", p("/targets/assets/2")));
    set(
        &mut r,
        &p("/targets/assets/2"),
        with(range("fd00:0:0:1::7/128"), "services", tcp(&["443"])),
    );
    validate_grant(&built(&r).grant).unwrap();
}

#[test]
fn categories_and_the_statement() {
    let mut r = u1();
    set(&mut r, &p("/hardDeny/0/categories"), json!(["hr_system"]));
    assert_eq!(
        refused(&r),
        ("deny_category_unknown", p("/hardDeny/0/categories/0"))
    );
    let mut r = u1();
    set(
        &mut r,
        &p("/hardDenyCategories/control_system"),
        json!("listed"),
    );
    assert_eq!(
        refused(&r),
        (
            "deny_category_mismatch",
            p("/hardDenyCategories/control_system")
        )
    );
    let mut r = u1();
    set(
        &mut r,
        &p("/hardDenyCategories/control_system"),
        json!("maybe"),
    );
    assert_eq!(
        refused(&r),
        (
            "deny_category_value_unknown",
            p("/hardDenyCategories/control_system")
        )
    );
    let mut r = u1();
    set(&mut r, &p("/hardDenyCategories/other"), json!("listed"));
    assert_eq!(
        refused(&r),
        ("unknown_member", p("/hardDenyCategories/other"))
    );
    let mut r = u1();
    set(
        &mut r,
        &p("/hardDeny/1/categories"),
        json!(["other", "other"]),
    );
    set(
        &mut r,
        &p("/hardDenyCategories/pii_phi_datastore"),
        json!("none_in_scope"),
    );
    set(
        &mut r,
        &p("/hardDenyCategories/production_database"),
        json!("none_in_scope"),
    );
    let b = built(&r);
    assert!(has_rewrite(
        &b.report,
        "dropped_duplicate",
        &p("/hardDeny/1/categories/1")
    ));
    let mut r = u1();
    set(&mut r, &p("/hardDeny/1/categories"), json!([]));
    set(
        &mut r,
        &p("/hardDenyCategories/pii_phi_datastore"),
        json!("none_in_scope"),
    );
    set(
        &mut r,
        &p("/hardDenyCategories/production_database"),
        json!("none_in_scope"),
    );
    let b = built(&r);
    assert!(has_rewrite(
        &b.report,
        "dropped_empty",
        &p("/hardDeny/1/categories")
    ));
}

#[test]
fn criticality_levels_and_the_default() {
    let mut r = u1();
    set(
        &mut r,
        &p("/assetCriticality/default"),
        json!("non_production"),
    );
    assert_eq!(
        refused(&r),
        ("default_below_production", p("/assetCriticality/default"))
    );
    let mut r = u1();
    set(&mut r, &p("/assetCriticality/default"), json!("high"));
    assert_eq!(
        refused(&r),
        ("criticality_unknown", p("/assetCriticality/default"))
    );
    let r = with_crit(json!([crit(json!("10.0.0.0/24"), "medium")]));
    assert_eq!(
        refused(&r),
        (
            "criticality_unknown",
            p("/assetCriticality/assets/0/criticality")
        )
    );
    let r = with_crit(json!([{"target": "10.0.0.0/24"}]));
    assert_eq!(
        refused(&r),
        (
            "missing_member",
            p("/assetCriticality/assets/0/criticality")
        )
    );
    let r = with_crit(json!([{"criticality": "critical"}]));
    assert_eq!(
        refused(&r),
        ("missing_member", p("/assetCriticality/assets/0/target"))
    );
    let r = with_deny(json!([{"target": "10.0.0.0/24"}]));
    assert_eq!(refused(&r), ("missing_member", p("/hardDeny/0/reason")));
    let r = with_deny(json!([deny(
        with(range("10.0.0.0/24"), "services", tcp(&["22"])),
        "x"
    )]));
    assert_eq!(
        refused(&r),
        ("services_not_applicable", p("/hardDeny/0/target/services"))
    );
}

#[test]
fn entry_list_limits() {
    let many: Vec<Value> = (0..4097u32)
        .map(|i| {
            deny(
                json!(format!("10.{}.{}.0/24", i / 256, i % 256)),
                &format!("r{i}"),
            )
        })
        .collect();
    let r = with_deny(json!(many));
    assert_eq!(refused(&r), ("list_too_long", p("/hardDeny")));
    // Merging happens first: 4097 equal halves are fewer entries.
    let halves: Vec<Value> = (0..4097u32)
        .map(|i| {
            deny(
                json!(format!(
                    "10.{}.{}.{}/25",
                    i / 512,
                    (i / 2) % 256,
                    (i % 2) * 128
                )),
                "r",
            )
        })
        .collect();
    built(&with_deny(json!(halves)));
    let addresses: Vec<String> = (0..65).map(|i| format!("10.0.{}.0/24", i * 2)).collect();
    let r = with_deny(json!([with(
        deny(domain("db.example.com", "exact_only"), "db"),
        "addresses",
        json!(addresses)
    )]));
    assert_eq!(refused(&r), ("list_too_long", p("/hardDeny/0/addresses")));
}

// -----------------------------------------------------------------------------
// Actions and classes
// -----------------------------------------------------------------------------

#[test]
fn actions_and_classes() {
    let a = p("/actions");
    for (pointer, value, code, path) in [
        (
            "/prohibited",
            json!(["passive_reconnaissance"]),
            "action_listed_twice",
            "/prohibited/0",
        ),
        (
            "/requireHumanApproval",
            json!(["passive_reconnaissance"]),
            "action_listed_twice",
            "/requireHumanApproval/0",
        ),
        (
            "/classes/dataModification",
            json!(["passive_reconnaissance"]),
            "action_class_listed_twice",
            "/classes/noImpact/0",
        ),
        (
            "/classes/noImpact",
            json!(["passive_reconnaissance"]),
            "action_class_missing",
            "/allowed/2",
        ),
        (
            "/classes/denialOfService",
            json!(["flood_test"]),
            "action_class_token_unknown",
            "/classes/denialOfService/0",
        ),
        (
            "/classes/other",
            json!([]),
            "unknown_member",
            "/classes/other",
        ),
        (
            "/allowed/3",
            json!("Bad Token"),
            "token_invalid",
            "/allowed/3",
        ),
    ] {
        let mut r = u1();
        set(&mut r, &format!("{a}{pointer}"), value.clone());
        assert_eq!(
            refused(&r),
            (code, format!("{a}{path}")),
            "{pointer} = {value}"
        );
    }
    let mut r = u1();
    set(
        &mut r,
        &format!("{a}/allowed/3"),
        json!("passive_reconnaissance"),
    );
    let b = built(&r);
    assert!(has_rewrite(
        &b.report,
        "dropped_duplicate",
        &format!("{a}/allowed/3")
    ));
    validate_grant(&b.grant).unwrap();
    let mut r = u1();
    set(&mut r, &format!("{a}/requireHumanApproval"), json!([]));
    assert!(has_rewrite(
        &built(&r).report,
        "dropped_empty",
        &format!("{a}/requireHumanApproval")
    ));
    let mut r = u1();
    set(
        &mut r,
        &format!("{a}/requireHumanApproval"),
        json!(["configuration_change"]),
    );
    assert_eq!(
        refused(&r),
        (
            "action_class_missing",
            format!("{a}/requireHumanApproval/0")
        )
    );
    set(
        &mut r,
        &format!("{a}/classes/dataModification"),
        json!(["configuration_change"]),
    );
    validate_grant(&built(&r).grant).unwrap();
    let mut r = u1();
    let tokens: Vec<String> = (0..257).map(|i| format!("t{i:03}")).collect();
    set(&mut r, &format!("{a}/prohibited"), json!(tokens));
    assert_eq!(refused(&r), ("list_too_long", format!("{a}/prohibited")));
}

// -----------------------------------------------------------------------------
// Authorization, escalation, stop conditions
// -----------------------------------------------------------------------------

#[test]
fn authorization_members() {
    let base = p("/authorization");
    let mut r = u1();
    set(
        &mut r,
        &format!("{base}/delegationMatrix"),
        json!({"matrixId": "dm-1"}),
    );
    assert_eq!(
        refused(&r),
        (
            "missing_delegation_matrix_member",
            format!("{base}/delegationMatrix/version")
        )
    );
    let mut r = u1();
    set(
        &mut r,
        &format!("{base}/delegationMatrix"),
        json!({
            "matrixId": "dm-1", "version": "3", "effectiveFrom": "2027-03-01T09:00:00-05:00",
            "approvalReference": "Board minute 12", "roleBindingReference": "rb/7"
        }),
    );
    let b = built(&r);
    let ef = format!("{base}/delegationMatrix/effectiveFrom");
    assert_eq!(b.grant.pointer(&ef).unwrap(), "2027-03-01T14:00:00Z");
    let rw = b
        .report
        .rewrites
        .iter()
        .find(|rw| rw.input_paths == [ef.clone()])
        .unwrap();
    assert_eq!(rw.kind, "converted_to_utc");
    assert_eq!(rw.utc.as_deref(), Some("2027-03-01T14:00:00Z"));
    assert!(b.report.local_times.iter().any(|l| l.path == ef));
    // Round 8 X10: effectiveFrom is read like validFrom, with no zone
    // check: another zone's offset builds, and a Z time is canonical.
    set(
        &mut r,
        &format!("{base}/delegationMatrix/effectiveFrom"),
        json!("2027-03-01T09:00:00-04:00"),
    );
    assert_eq!(b_at(&r, &ef), "2027-03-01T13:00:00Z");
    set(
        &mut r,
        &format!("{base}/delegationMatrix/effectiveFrom"),
        json!("2027-03-01T00:00:00Z"),
    );
    let b = built(&r);
    assert!(!b
        .report
        .rewrites
        .iter()
        .any(|rw| rw.input_paths == [ef.clone()]));
    assert!(b.report.local_times.iter().any(|l| l.path == ef));
    // Round 9 R9-8: a local time with no offset is read in the window's
    // zone (EST on 2027-03-01), and refused when the zone repeats it.
    set(
        &mut r,
        &format!("{base}/delegationMatrix/effectiveFrom"),
        json!("2027-03-01T09:00:00"),
    );
    let b = built(&r);
    assert_eq!(b.grant.pointer(&ef).unwrap(), "2027-03-01T14:00:00Z");
    assert!(has_rewrite(&b.report, "converted_to_utc", &ef));
    set(
        &mut r,
        &format!("{base}/delegationMatrix/effectiveFrom"),
        json!("2026-11-01T01:30:00"),
    );
    assert_eq!(refused(&r), ("time_invalid", ef.clone()));
    let mut r = u1();
    let approver = json!({"name": "Dana Lee", "contact": "dana@example.com"});
    set(
        &mut r,
        &format!("{base}/approvers"),
        json!([approver, approver]),
    );
    assert_eq!(
        refused(&r),
        ("duplicate_entry", format!("{base}/approvers/1"))
    );
    set(&mut r, &format!("{base}/approvers"), json!([]));
    assert!(has_rewrite(
        &built(&r).report,
        "dropped_empty",
        &format!("{base}/approvers")
    ));
    set(
        &mut r,
        &format!("{base}/approvers"),
        json!([{"name": "Dana Lee"}]),
    );
    assert_eq!(
        refused(&r),
        ("missing_member", format!("{base}/approvers/0/contact"))
    );
    set(
        &mut r,
        &format!("{base}/approvers"),
        json!([{"contact": "dana@example.com"}]),
    );
    assert_eq!(
        refused(&r),
        ("missing_member", format!("{base}/approvers/0/name"))
    );
}

#[test]
fn escalation_members() {
    let base = p("/escalation");
    let c = |role: &str, contact: &str| json!({"role": role, "contact": contact});
    let mut r = u1();
    set(
        &mut r,
        &format!("{base}/contacts"),
        json!([c("kill_switch", "ops@example.com")]),
    );
    assert_eq!(
        refused(&r),
        ("missing_escalation_contacts", format!("{base}/contacts"))
    );
    set(
        &mut r,
        &format!("{base}/contacts"),
        json!([c("ceo", "x@example.com")]),
    );
    assert_eq!(
        refused(&r),
        ("contact_role_unknown", format!("{base}/contacts/0/role"))
    );
    // Round 9 R9-4: an absent role or contact is missing_member.
    set(
        &mut r,
        &format!("{base}/contacts"),
        json!([{"contact": "soc@example.com"}]),
    );
    assert_eq!(
        refused(&r),
        ("missing_member", format!("{base}/contacts/0/role"))
    );
    set(
        &mut r,
        &format!("{base}/contacts"),
        json!([{"role": "escalation"}]),
    );
    assert_eq!(
        refused(&r),
        ("missing_member", format!("{base}/contacts/0/contact"))
    );
    set(
        &mut r,
        &format!("{base}/contacts"),
        json!([
            c("legal", "legal@example.com"),
            c("escalation", "soc@example.com"),
            c("legal", "legal@example.com")
        ]),
    );
    let b = built(&r);
    assert!(has_rewrite(
        &b.report,
        "merged_duplicate_contact",
        &format!("{base}/contacts/2")
    ));
    assert_eq!(
        b.grant.pointer(&format!("{base}/contacts")).unwrap(),
        &json!([
            c("escalation", "soc@example.com"),
            c("legal", "legal@example.com")
        ])
    );
    let mut bad = b.grant.clone();
    at(&mut bad, &format!("{base}/contacts"))
        .as_array_mut()
        .unwrap()
        .push(c("legal", "legal@example.com"));
    assert_eq!(invalid(&bad).0, "duplicate_entry");
    let mut r = u1();
    set(
        &mut r,
        &format!("{base}/timeoutBehavior"),
        json!({"lowRisk": "pause_and_escalate"}),
    );
    let b = built(&r);
    assert!(b
        .report
        .builder_filled
        .contains(&format!("{base}/timeoutBehavior/criticalRisk")));
    assert_eq!(
        b.grant
            .pointer(&format!("{base}/timeoutBehavior/highRisk"))
            .unwrap(),
        "pause_and_escalate"
    );
    set(
        &mut r,
        &format!("{base}/timeoutBehavior/lowRisk"),
        json!("allow"),
    );
    assert_eq!(
        refused(&r),
        (
            "timeout_value_unknown",
            format!("{base}/timeoutBehavior/lowRisk")
        )
    );
    let mut r = u1();
    let many: Vec<Value> = (0..65)
        .map(|i| c("escalation", &format!("p{i}@example.com")))
        .collect();
    set(&mut r, &format!("{base}/contacts"), json!(many));
    assert_eq!(refused(&r), ("list_too_long", format!("{base}/contacts")));
}

#[test]
fn stop_conditions() {
    let mut r = u1();
    set(
        &mut r,
        &p("/stopConditions"),
        json!({"onScopeViolation": true}),
    );
    validate_grant(&built(&r).grant).unwrap();
    set(
        &mut r,
        &p("/stopConditions"),
        json!({"onScopeViolation": false}),
    );
    assert_eq!(
        refused(&r),
        ("wrong_type", p("/stopConditions/onScopeViolation"))
    );
    set(&mut r, &p("/stopConditions"), json!({}));
    assert!(has_rewrite(
        &built(&r).report,
        "dropped_empty",
        &p("/stopConditions")
    ));
}

// -----------------------------------------------------------------------------
// The digest and proofs (3.5, 3.6)
// -----------------------------------------------------------------------------

fn signed_u1() -> Value {
    let g = u1_grant();
    let did = did_of(&CLIENT_SEED);
    let mut seed = CLIENT_SEED;
    sign_grant(
        &g,
        &mut seed,
        &SignOptions::new(&vm_of(&did), "2027-03-01T00:00:00Z"),
    )
    .unwrap()
}

/// 2027-03-02T00:00:00Z.
const NOW: i128 = 1_803_945_600 * 1_000_000_000;

fn proof_code(grant: &Value, k: &IssuerKeys<'_>) -> (&'static str, String) {
    match verify_grant(grant, k, NOW, 60) {
        Ok(_) => panic!("verified"),
        Err(e) => (e.code, e.path),
    }
}

#[test]
fn the_digest_ignores_the_proof() {
    let g = u1_grant();
    let s = signed_u1();
    assert_eq!(
        engagement_digest(&g).unwrap(),
        engagement_digest(&s).unwrap()
    );
    let d = engagement_digest(&g).unwrap();
    assert!(read::is_digest(&d));
    let mut other = g.clone();
    set(&mut other, &p("/roeVersion"), json!(2));
    assert_ne!(engagement_digest(&other).unwrap(), d);
}

#[test]
fn proofs_verify_and_refuse_in_order() {
    let none = IssuerKeys::default();
    let s = signed_u1();
    verify_grant(&s, &none, NOW, 60).unwrap();
    assert_eq!(
        proof_code(&u1_grant(), &none),
        ("proof_missing", "/proof".into())
    );
    let mutate = |pointer: &str, value: Option<Value>| {
        let mut t = s.clone();
        match value {
            Some(v) => set(&mut t, pointer, v),
            None => remove(&mut t, pointer),
        }
        t
    };
    assert_eq!(
        proof_code(
            &mutate("/proof/proofPurpose", Some(json!("authentication"))),
            &none
        )
        .0,
        "proof_purpose_invalid"
    );
    let other = did_of(&OPERATOR_SEED);
    assert_eq!(
        proof_code(
            &mutate("/proof/verificationMethod", Some(json!(vm_of(&other)))),
            &none
        )
        .0,
        "proof_method_not_issuer"
    );
    assert_eq!(
        proof_code(&mutate("/proof/created", None), &none),
        ("proof_created_missing", "/proof/created".into())
    );
    assert_eq!(
        proof_code(
            &mutate("/proof/created", Some(json!("2027-04-01T00:00:00Z"))),
            &none
        ),
        ("proof_created_in_future", "/proof/created".into())
    );
    assert_eq!(
        proof_code(&mutate("/proof/created", Some(json!("yesterday"))), &none).0,
        "proof_invalid"
    );
    assert_eq!(
        proof_code(
            &mutate("/proof/expires", Some(json!("2028-01-01T00:00:00Z"))),
            &none
        )
        .0,
        "proof_expires_not_allowed"
    );
    assert_eq!(
        proof_code(
            &mutate(
                "/proof/cryptosuite",
                Some(json!("hybrid-eddsa-mldsa44-jcs-2026"))
            ),
            &none
        )
        .0,
        "suite_refused"
    );
    let mut t = s.clone();
    set(&mut t, &p("/roeVersion"), json!(2));
    assert_eq!(proof_code(&t, &none).0, "proof_invalid");
    // Pinning a post-quantum key makes its proof required.
    let ml = crate::pq::MlDsa44KeyPair::generate().unwrap();
    let ml_public = ml.public_key();
    let pinned = IssuerKeys {
        mldsa44: Some(&ml_public),
        ..IssuerKeys::default()
    };
    assert_eq!(proof_code(&s, &pinned).0, "suite_required_missing");
    let required = IssuerKeys {
        require: Required {
            post_quantum: true,
            ..Required::default()
        },
        ..IssuerKeys::default()
    };
    assert_eq!(proof_code(&s, &required).0, "suite_required_missing");
    // A key pinned for a did:key issuer's own suite equals the DID's key.
    let wrong = [1u8; 32];
    let mismatch = IssuerKeys {
        ed25519: Some(&wrong),
        ..IssuerKeys::default()
    };
    assert_eq!(proof_code(&s, &mismatch).0, "key_mismatch");
    assert_eq!(
        verify_grant(&s, &none, NOW, 121).unwrap_err().code,
        "trust_input_invalid"
    );
    // A proof set with ML-DSA-44 verifies with its pinned key; without the
    // key it is key_unavailable.
    let did = did_of(&CLIENT_SEED);
    let mut seed = CLIENT_SEED;
    let ml_vm = format!("{did}#mldsa44");
    let ed_vm = vm_of(&did);
    let opts = SignOptions {
        mldsa44: Some(PqSigner {
            key: &ml,
            verification_method: &ml_vm,
        }),
        ..SignOptions::new(&ed_vm, "2027-03-01T00:00:00Z")
    };
    let set_signed = sign_grant(&u1_grant(), &mut seed, &opts).unwrap();
    assert!(set_signed["proof"].is_array());
    verify_grant(&set_signed, &pinned, NOW, 60).unwrap();
    assert_eq!(proof_code(&set_signed, &none).0, "key_unavailable");
    // A did:web issuer needs its pinned Ed25519 key.
    let mut r = u1();
    set(&mut r, "/issuer", json!("did:web:client.example.net"));
    let g = built(&r).grant;
    let mut seed = CLIENT_SEED;
    let s2 = sign_grant(
        &g,
        &mut seed,
        &SignOptions::new("did:web:client.example.net#key-1", "2027-03-01T00:00:00Z"),
    )
    .unwrap();
    assert_eq!(proof_code(&s2, &none).0, "key_unavailable");
    let public = crate::hybrid::ed25519_public_from_seed(&CLIENT_SEED).unwrap();
    let web = IssuerKeys {
        ed25519: Some(&public),
        ..IssuerKeys::default()
    };
    verify_grant(&s2, &web, NOW, 60).unwrap();
}

#[test]
fn signing_options_are_checked() {
    let g = u1_grant();
    let mut seed = CLIENT_SEED;
    let e = sign_grant(
        &g,
        &mut seed,
        &SignOptions::new("did:key:zOther#x", "2027-03-01T00:00:00Z"),
    )
    .unwrap_err();
    assert_eq!(e.code, "proof_method_not_issuer");
    assert_eq!(seed, [0u8; 32], "wiped on refusal too");
    let did = did_of(&CLIENT_SEED);
    let mut seed = CLIENT_SEED;
    let e = sign_grant(
        &g,
        &mut seed,
        &SignOptions::new(&vm_of(&did), "2027-03-01T00:00:00.5Z"),
    )
    .unwrap_err();
    assert_eq!(e.path, "/proof/created");
    let mut bad = g.clone();
    set(&mut bad, &p("/roeVersion"), json!(0));
    let mut seed = CLIENT_SEED;
    assert_eq!(
        sign_grant(
            &bad,
            &mut seed,
            &SignOptions::new(&vm_of(&did), "2027-03-01T00:00:00Z")
        )
        .unwrap_err()
        .code,
        "wrong_type"
    );
}

#[test]
fn prepare_signing_matches_sign_grant() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ed25519_dalek::{Signer, SigningKey};
    let g = u1_grant();
    let did = did_of(&CLIENT_SEED);
    let prepared = prepare_signing(&g, &vm_of(&did), "2027-03-01T00:00:00Z").unwrap();
    let input = STANDARD
        .decode(prepared["signingInput"].as_str().unwrap())
        .unwrap();
    let sig = SigningKey::from_bytes(&CLIENT_SEED).sign(&input);
    let mut proof = prepared["proof"].clone();
    proof["proofValue"] = json!(format!("z{}", bs58::encode(sig.to_bytes()).into_string()));
    let mut external = prepared["grant"].clone();
    external["proof"] = proof;
    assert_eq!(external, signed_u1());
    verify_grant(&external, &IssuerKeys::default(), NOW, 60).unwrap();
}

#[test]
fn third_party_names_in_a_grant() {
    // U1's CDN follow-up: an exact entry under a private-section suffix needs
    // thirdPartyAuthorization in builders, and only there.
    let cdn = with(
        domain("example-cdn.github.io", "exact_only"),
        "services",
        tcp(&["443"]),
    );
    let mut r = u1();
    set(&mut r, &p("/targets/assets/2"), cdn.clone());
    assert_eq!(
        refused(&r),
        (
            "third_party_unapproved",
            p("/targets/assets/2/thirdPartyAuthorization")
        )
    );
    let approved = with(cdn, "thirdPartyAuthorization", json!(digest_of("cdn")));
    set(&mut r, &p("/targets/assets/2"), approved);
    let b = built(&r);
    assert!(notes(&b.report).contains("third_party_selector"));
    // The validator never refuses for it, so a newer list cannot refuse a
    // signed grant.
    let mut g = b.grant;
    remove(&mut g, &p("/targets/assets/2/thirdPartyAuthorization"));
    validate_grant(&g).unwrap();
    let mut r = u5();
    set(
        &mut r,
        &p("/targets/assets/1/wildcardPolicy"),
        json!("single_level"),
    );
    set(
        &mut r,
        &p("/targets/assets/1/name"),
        json!("partner.example"),
    );
    assert_eq!(
        refused(&r),
        (
            "third_party_not_exact",
            p("/targets/assets/1/thirdPartyAuthorization")
        )
    );
}

#[test]
fn private_blocks_and_translators_round_8_x7_x8() {
    let office = |assets: Value| {
        let mut r = u1();
        set(
            &mut r,
            &p("/targets"),
            json!({"assets": assets, "nat64Prefixes": "none"}),
        );
        r
    };
    // X7: an office network builds with no acknowledgement. Round 9 R9-5:
    // nat64Prefixes is required again, even with no IPv6 block and no name.
    let mut r = office(json!([with(
        range("192.168.10.0/24"),
        "services",
        tcp(&["443"])
    )]));
    remove(&mut r, &p("/targets/nat64Prefixes"));
    assert_eq!(
        refused(&r),
        ("missing_nat64_prefixes", p("/targets/nat64Prefixes"))
    );
    let b = built(&office(json!([with(
        range("192.168.10.0/24"),
        "services",
        tcp(&["443"])
    )])));
    let t = &b.grant["credentialSubject"]["engagement"]["targets"];
    assert_eq!(t["acknowledgedRanges"], json!(["private_use"]));
    assert_eq!(t["nat64Prefixes"], "none");
    let note = b
        .report
        .notes
        .iter()
        .find(|n| n.code == "special_range_acknowledged")
        .unwrap();
    assert!(note.detail.contains("acknowledges it"), "{}", note.detail);
    assert!(!b
        .report
        .builder_filled
        .contains(&p("/targets/nat64Prefixes")));
    // RFC 6598 and RFC 4193 blocks acknowledge themselves too.
    let b = built(&office(json!([with(
        range("100.64.1.0/24"),
        "services",
        tcp(&["443"])
    )])));
    assert_eq!(
        b.grant.pointer(&p("/targets/acknowledgedRanges")),
        Some(&json!(["shared_address"]))
    );
    let r = office(json!([with(
        range("fd00:1::/64"),
        "services",
        tcp(&["443"])
    )]));
    assert_eq!(
        built(&r).grant.pointer(&p("/targets/acknowledgedRanges")),
        Some(&json!(["unique_local"]))
    );
    // A block that spans two private blocks, or a class outside the three,
    // still needs the client.
    let r = office(json!([with(
        range("172.0.0.0/11"),
        "services",
        tcp(&["443"])
    )]));
    assert_eq!(refused(&r).0, "special_range_unacknowledged");
    let r = office(json!([with(
        range("198.18.0.0/24"),
        "services",
        tcp(&["443"])
    )]));
    assert_eq!(refused(&r).0, "special_range_unacknowledged");
}

#[test]
fn the_statement_quotes_se_009_in_full_round_8_x20() {
    let b = built(&u1());
    let line = |g: &str| {
        b.report
            .hard_deny_categories
            .iter()
            .find(|l| l.group == g)
            .unwrap()
            .apts
    };
    assert_eq!(
        line("control_system"),
        "Control systems (SCADA, industrial control systems)"
    );
    assert_eq!(
        line("pii_phi_datastore"),
        "PII/PHI datastores (customer data warehouses, health information systems)"
    );
}

// -----------------------------------------------------------------------------
// Round 9
// -----------------------------------------------------------------------------

#[test]
fn r9_2_roe_waivers_name_three_sections_and_need_the_roe() {
    let a = p("/authorization");
    let roe = digest_of("roe");
    let waive = |waived: Value, digest: bool| {
        let mut g = u1_grant();
        if digest {
            set(&mut g, &format!("{a}/roeDigest"), json!(roe));
        }
        set(&mut g, &format!("{a}/roeWaived"), waived);
        g
    };
    validate_grant(&waive(
        json!(["/credential_policy", "/targets/api", "/targets/cloud"]),
        true,
    ))
    .unwrap();
    for (waived, digest, at) in [
        (json!(["/hard_deny_list"]), true, "/0"),
        (json!(["/targets/api", "/targets/api"]), true, "/1"),
        (json!(["/credential_policy", "/targets"]), true, "/1"),
        (json!(["/targets/api/0"]), true, "/0"),
        (json!(["/targets/cloud"]), false, ""),
    ] {
        assert_eq!(
            invalid(&waive(waived.clone(), digest)),
            ("roe_waiver_invalid", format!("{a}/roeWaived{at}")),
            "{waived}"
        );
    }
    // A builder never takes roeWaived: the mapper writes it.
    let mut r = u1();
    set(&mut r, &format!("{a}/roeWaived"), json!(["/targets/api"]));
    assert_eq!(refused(&r), ("unknown_member", format!("{a}/roeWaived")));
}

#[test]
fn r9_4_an_absent_nested_member_is_missing_member() {
    let cases: Vec<(Value, String)> = vec![
        (
            with_deny(json!([{"reason": "db"}])),
            p("/hardDeny/0/target"),
        ),
        (
            with_deny(json!([{"target": "10.0.0.0/24"}])),
            p("/hardDeny/0/reason"),
        ),
        (
            with_deny(json!([{
                "target": {"kind": "domain", "wildcardPolicy": "exact_only"},
                "reason": "db",
                "addresses": ["192.0.2.1/32"]
            }])),
            p("/hardDeny/0/target/name"),
        ),
        (
            with_deny(json!([{"target": {"kind": "ipRange"}, "reason": "db"}])),
            p("/hardDeny/0/target/prefix"),
        ),
        (
            with_deny(json!([{"target": {"prefix": "10.0.0.0/24"}, "reason": "db"}])),
            p("/hardDeny/0/target/kind"),
        ),
        (
            with_crit(json!([{"target": "10.0.0.0/24"}])),
            p("/assetCriticality/assets/0/criticality"),
        ),
    ];
    for (r, path) in cases {
        assert_eq!(refused(&r), ("missing_member", path.clone()), "{path}");
    }
    let mut r = u1();
    set(
        &mut r,
        &p("/targets/assets/0"),
        json!({"kind": "ipRange", "services": tcp(&["443"])}),
    );
    assert_eq!(
        refused(&r),
        ("missing_member", p("/targets/assets/0/prefix"))
    );
    let mut r = u1();
    remove(&mut r, &p("/targets/assets/0/name"));
    assert_eq!(refused(&r), ("missing_member", p("/targets/assets/0/name")));
    let mut r = u1();
    set(
        &mut r,
        &p("/targets/assets/0/services"),
        json!([{"ports": ["443"]}]),
    );
    assert_eq!(
        refused(&r),
        ("missing_member", p("/targets/assets/0/services/0/protocol"))
    );
    let mut r = u1();
    set(
        &mut r,
        &p("/window/pauses"),
        json!([{"end": "2027-03-10T12:00:00-05:00"}]),
    );
    assert_eq!(refused(&r), ("missing_member", p("/window/pauses/0/start")));
    let mut r = u1();
    set(
        &mut r,
        &p("/window/weekly"),
        json!([{"days": ["mon"], "start": "09:00"}]),
    );
    assert_eq!(refused(&r), ("missing_member", p("/window/weekly/0/end")));
    // The validator gives the same code at the same path.
    let mut g = u1_grant();
    remove(&mut g, &p("/hardDeny/0/reason"));
    assert_eq!(invalid(&g), ("missing_member", p("/hardDeny/0/reason")));
    // A present but bad value keeps its own code.
    let r = with_deny(json!([{"target": "10.0.0.0/24", "reason": ""}]));
    assert_eq!(refused(&r).0, "text_invalid");
}

#[test]
fn r9_8_local_validity_is_read_in_the_window_zone() {
    // U1's window is New York: 09:00 EST on 2027-03-08 is 14:00Z, 17:00 EDT
    // on 2027-03-19 is 21:00Z, the same instants U1 writes with offsets.
    let mut r = u1();
    set(&mut r, "/validFrom", json!("2027-03-08T09:00:00"));
    set(&mut r, "/validUntil", json!("2027-03-19T17:00:00"));
    let b = built(&r);
    assert_eq!(b.grant, u1_grant());
    for path in ["/validFrom", "/validUntil"] {
        let rw = b
            .report
            .rewrites
            .iter()
            .find(|rw| rw.kind == "converted_to_utc" && rw.input_paths == [path])
            .unwrap();
        assert!(rw.local.is_some(), "{path}");
        assert!(b.report.local_times.iter().any(|l| l.path == path));
    }
    // A time the zone repeats is refused, both offsets named.
    let mut r = u1();
    set(&mut r, "/validFrom", json!("2026-11-01T01:30:00"));
    let e = build_grant(&r).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("time_invalid", "/validFrom"));
    assert!(e.detail.contains("-04:00") && e.detail.contains("-05:00"));
    // Walk order: the other bound's grammar is checked at the top...
    let mut r2 = r.clone();
    set(&mut r2, "/validUntil", json!("2027-03-19T21:00:00.5Z"));
    remove(&mut r2, &p("/engagementId"));
    assert_eq!(
        refused(&r2),
        ("time_fraction_not_allowed", "/validUntil".into())
    );
    // ... while the local reading waits for the zone: a body member before
    // the window comes first, then the zone, then the local reading, then
    // the window's own bounds.
    let mut r2 = r.clone();
    remove(&mut r2, &p("/engagementId"));
    assert_eq!(refused(&r2).0, "missing_engagement_id");
    let mut r2 = r.clone();
    set(&mut r2, &p("/window/timeZone"), json!("Mars/Olympus_Mons"));
    assert_eq!(refused(&r2), ("time_zone_unknown", p("/window/timeZone")));
    let mut r2 = r.clone();
    set(&mut r2, &p("/window/start"), json!("soon"));
    assert_eq!(refused(&r2), ("time_invalid", "/validFrom".into()));
    // Inverted once both are read.
    let mut r = u1();
    set(&mut r, "/validFrom", json!("2027-03-20T09:00:00"));
    set(&mut r, "/validUntil", json!("2027-03-19T17:00:00"));
    assert_eq!(refused(&r), ("validity_inverted", "/validUntil".into()));
    // timesAreUtc: a local time only where the zone's offset is zero.
    let mut r = u1();
    set(&mut r, "/validFrom", json!("2027-03-08T09:00:00"));
    set(&mut r, "/timesAreUtc", json!(true));
    assert_eq!(refused(&r), ("time_invalid", "/validFrom".into()));
    // An explicit offset takes no zone check, as before.
    let mut r = u1();
    set(&mut r, "/validFrom", json!("2027-03-08T09:00:00-04:00"));
    assert_eq!(built(&r).grant["validFrom"], "2027-03-08T13:00:00Z");
}

#[test]
fn r9_8_effective_from_is_checked_where_it_sits() {
    // Canon L2: with no window, a fractional effectiveFrom is refused in
    // authorization, before missing_window, in both stages.
    let ef = p("/authorization/delegationMatrix/effectiveFrom");
    let matrix = json!({
        "matrixId": "dm-1", "version": "3", "effectiveFrom": "2027-03-01T09:00:00.5-05:00",
        "approvalReference": "Board minute 12", "roleBindingReference": "rb/7"
    });
    let mut r = u1();
    set(
        &mut r,
        &p("/authorization/delegationMatrix"),
        matrix.clone(),
    );
    remove(&mut r, &p("/window"));
    assert_eq!(refused(&r), ("time_fraction_not_allowed", ef.clone()));
    let mut g = u1_grant();
    set(&mut g, &p("/authorization/delegationMatrix"), matrix);
    remove(&mut g, &p("/window"));
    assert_eq!(invalid(&g), ("time_fraction_not_allowed", ef.clone()));
    // A local effectiveFrom with no window is missing_window: its reading
    // waits for the zone.
    let mut r = u1();
    set(
        &mut r,
        &p("/authorization/delegationMatrix"),
        json!({
            "matrixId": "dm-1", "version": "3", "effectiveFrom": "2027-03-01T09:00:00",
            "approvalReference": "Board minute 12", "roleBindingReference": "rb/7"
        }),
    );
    remove(&mut r, &p("/window"));
    assert_eq!(refused(&r), ("missing_window", p("/window")));
}

#[test]
fn r9_12_names_without_address_match_is_noted() {
    let mut r = u2();
    remove(&mut r, &p("/targets/requireAddressMatch"));
    let b = built(&r);
    let n = b
        .report
        .notes
        .iter()
        .find(|n| n.code == "names_without_address_match")
        .unwrap();
    assert_eq!(n.paths, vec![p("/targets/assets/0")]);
    assert!(n.detail.contains("requireAddressMatch"), "{}", n.detail);
    // With requireAddressMatch, with names only, or with prefixes only: no
    // note, and never a refusal.
    for r in [u2(), u1()] {
        assert!(!notes(&built(&r).report).contains("names_without_address_match"));
    }
    let mut r = u2();
    remove(&mut r, &p("/targets/assets/2"));
    remove(&mut r, &p("/targets/requireAddressMatch"));
    assert!(!notes(&built(&r).report).contains("names_without_address_match"));
}

#[test]
fn r9_16_the_unacknowledged_detail_names_the_written_blocks() {
    let mut r = u1();
    set(
        &mut r,
        &p("/targets/assets/2"),
        with(range("10.0.0.0/8"), "services", tcp(&["443"])),
    );
    set(
        &mut r,
        &p("/targets/assets/3"),
        with(range("11.0.0.0/8"), "services", tcp(&["443"])),
    );
    let e = build_grant(&r).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (
            "special_range_unacknowledged",
            p("/targets/assets/2").as_str()
        )
    );
    assert!(
        e.detail
            .contains("the written blocks 10.0.0.0/8 and 11.0.0.0/8 form 10.0.0.0/7"),
        "{}",
        e.detail
    );
    assert!(
        e.detail.contains("acknowledging private_use builds it"),
        "{}",
        e.detail
    );
    set(
        &mut r,
        &p("/targets/acknowledgedRanges"),
        json!(["private_use"]),
    );
    let b = built(&r);
    assert_eq!(
        b.grant.pointer(&p("/targets/assets/2/prefix")),
        Some(&json!("10.0.0.0/7"))
    );
    // A block written as it is keeps the plain detail.
    let mut r = u1();
    set(
        &mut r,
        &p("/targets/assets/2"),
        with(range("10.0.0.0/7"), "services", tcp(&["443"])),
    );
    let e = build_grant(&r).unwrap_err();
    assert_eq!(e.code, "special_range_unacknowledged");
    assert!(!e.detail.contains("written block"), "{}", e.detail);
}
