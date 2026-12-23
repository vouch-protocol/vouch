//! Tests for the grant record: every rule and code of 3.1 to 3.6 and 3.9
//! this layer builds, and the round 7 items.

use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::*;
use crate::engagement::PENDING_IN_RECORD;
use crate::hybrid::Required;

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
    // Round 14 F14-20: the payment provider by name with addressesUnknown,
    // and its one known address as an ipRange entry.
    e["hardDeny"] = json!([
        {"target": "pay.example", "reason": "payment provider", "categories": ["financial_transaction"], "addressesUnknown": true},
        {"target": "198.51.100.50/32", "reason": "payment provider", "categories": ["financial_transaction"]}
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
    let mut pending_kinds = 0;
    for k in codes::REWRITE_KINDS {
        if !kinds_line.contains(&format!("`{k}`")) {
            assert!(PENDING_IN_RECORD.contains(k), "{k}");
            pending_kinds += 1;
        }
    }
    assert_eq!(
        codes::REWRITE_KINDS.len(),
        kinds_line.matches('`').count() / 2 + pending_kinds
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
    // Round 13 F13-10: every root gets the note; without credentialStatus
    // the detail adds the advice to add it.
    assert!(root.detail.starts_with(
        "a corrected root needs a higher roeVersion at any gateway that has loaded this one, \
         with or without a status entry (A16-24); in the RoE route that means a new roe_version"
    ));
    assert!(root
        .detail
        .ends_with("; add credentialStatus, so you can end an old root yourself"));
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
    assert!(n.contains("addresses_unknown"), "{n:?}");
    assert!(kinds(&b.report).contains("widened_deny"));
    // Both deny entries stay: they are not equal.
    assert_eq!(
        b.grant
            .pointer(&p("/hardDeny"))
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );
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
    // Round 11 F11-9: one leading byte order mark is skipped, in both text
    // forms; two, or one between tokens, are json_invalid.
    let bom = '\u{feff}';
    let with_bom = format!("{bom}{text}");
    assert_eq!(
        build_grant_text(&with_bom).unwrap().grant,
        built(&u1()).grant
    );
    let grant_text = serde_json::to_string(&u1_grant()).unwrap();
    let plain = validate_grant_text(&grant_text).unwrap();
    let marked = validate_grant_text(&format!("{bom}{grant_text}")).unwrap();
    assert_eq!(marked.engagement_digest, plain.engagement_digest);
    for t in [
        format!("{bom}{bom}{text}"),
        format!("{{{bom}{}", &text[1..]),
        format!(" {bom}{text}"),
        format!("{text}{bom}"),
    ] {
        assert_eq!(build_grant_text(&t).unwrap_err().code, "json_invalid");
        assert_eq!(validate_grant_text(&t).unwrap_err().code, "json_invalid");
    }
    // Round 12 F12-6: the size limit counts the text after the one mark,
    // so a host that strips the mark and one that keeps it agree.
    let pad = MAX_RECORD_BYTES - "{\"x\": \"\"}".len();
    let just = format!("{{\"x\": \"{}\"}}", "a".repeat(pad));
    let over = format!("{{\"x\": \"{}\"}}", "a".repeat(pad + 1));
    assert_eq!(just.len(), MAX_RECORD_BYTES);
    assert_eq!(over.len(), MAX_RECORD_BYTES + 1);
    for t in [just.clone(), format!("{bom}{just}")] {
        assert_ne!(build_grant_text(&t).unwrap_err().code, "too_large");
        assert_ne!(validate_grant_text(&t).unwrap_err().code, "too_large");
    }
    for t in [over.clone(), format!("{bom}{over}")] {
        assert_eq!(build_grant_text(&t).unwrap_err().code, "too_large");
        assert_eq!(validate_grant_text(&t).unwrap_err().code, "too_large");
    }
    // A second mark is still json_invalid, also at the limit; a large text
    // with two marks counts one of them.
    assert_eq!(
        build_grant_text(&format!("{bom}{bom}{just}"))
            .unwrap_err()
            .code,
        "too_large"
    );
    assert_eq!(
        build_grant_text(&format!("{bom}{bom}{}", &just[3..]))
            .unwrap_err()
            .code,
        "json_invalid"
    );
    // Round 12 F12-14: a UTF-8 mark read as windows-1252 names the cause.
    let misread = format!("\u{ef}\u{bb}\u{bf}{text}");
    let e = build_grant_text(&misread).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("json_invalid", ""));
    assert!(e.detail.contains("wrong encoding"), "{}", e.detail);
    let e = validate_grant_text(&format!("{bom}{misread}")).unwrap_err();
    assert!(e.detail.contains("wrong encoding"), "{}", e.detail);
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

/// Round 13 F13-6: the ignorable table is the record's 17 ranges, pinned to
/// the core's one Unicode version, and `versions.json` records it.
#[test]
fn r13_ignorable_table_is_pinned() {
    use super::ignorable;
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/engagement-grant/versions.json"
    ));
    let v: Value = serde_json::from_str(text).unwrap();
    let rec = &v["defaultIgnorable"];
    assert_eq!(
        ignorable::UNICODE_VERSION,
        crate::engagement::names::SEPARATOR_UNICODE_VERSION
    );
    assert_eq!(rec["unicodeVersion"], ignorable::UNICODE_VERSION);
    assert_eq!(rec["count"], u64::from(ignorable::COUNT));
    assert_eq!(rec["ranges"], ignorable::RANGES.len() as u64);
    assert_eq!(rec["sha256"], ignorable::SHA256);
    assert_eq!(rec["source"], ignorable::SOURCE);
    assert_eq!(rec["sourceSha256"], ignorable::SOURCE_SHA256);
    // The record's 17 ranges, written out.
    let record: [(u32, u32); 17] = [
        (0x00AD, 0x00AD),
        (0x034F, 0x034F),
        (0x061C, 0x061C),
        (0x115F, 0x1160),
        (0x17B4, 0x17B5),
        (0x180B, 0x180F),
        (0x200B, 0x200F),
        (0x202A, 0x202E),
        (0x2060, 0x206F),
        (0x3164, 0x3164),
        (0xFE00, 0xFE0F),
        (0xFEFF, 0xFEFF),
        (0xFFA0, 0xFFA0),
        (0xFFF0, 0xFFF8),
        (0x1BCA0, 0x1BCA3),
        (0x1D173, 0x1D17A),
        (0xE0000, 0xE0FFF),
    ];
    assert_eq!(ignorable::RANGES, &record[..]);
    let count: u32 = record.iter().map(|(lo, hi)| hi - lo + 1).sum();
    assert_eq!(count, ignorable::COUNT);
    // The digest is SHA-256 over the set's JSON form, recomputed here.
    let ranges: Vec<Value> = record.iter().map(|(lo, hi)| json!([lo, hi])).collect();
    let form = json!({
        "count": count,
        "ranges": ranges,
        "unicodeVersion": ignorable::UNICODE_VERSION,
    });
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(crate::jcs::canonicalize(&form));
    assert_eq!(hex::encode(digest), ignorable::SHA256);
    // Every end of every range is in the set, and the neighbours are not.
    for (lo, hi) in record {
        for c in [lo, hi] {
            assert!(read::is_default_ignorable(char::from_u32(c).unwrap()));
        }
        for c in [lo - 1, hi + 1] {
            if let Some(c) = char::from_u32(c) {
                assert!(!read::is_default_ignorable(c), "U+{:04X}", c as u32);
            }
        }
    }
    // The seven characters of round 12 F12-8 are all in it, and no White_Space
    // character is.
    for c in [
        '\u{ad}', '\u{180e}', '\u{200b}', '\u{200c}', '\u{200d}', '\u{2060}', '\u{feff}',
    ] {
        assert!(read::is_default_ignorable(c));
    }
    for (lo, hi) in record {
        for c in (lo..=hi).filter_map(char::from_u32) {
            assert!(!c.is_whitespace(), "U+{:04X}", c as u32);
        }
    }
}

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
        // Round 12 F12-8: format characters that print as nothing, at
        // either end.
        "\u{200b}PO 4500012345",
        "PO 4500012345\u{200b}",
        "\u{ad}soft hyphen",
        "soft hyphen\u{ad}",
        "\u{180e}mongolian",
        "zwnj\u{200c}",
        "\u{200d}zwj",
        "word joiner\u{2060}",
        "\u{feff}bom",
        "bom\u{feff}",
        "\u{200b}",
        // Round 13 F13-6: every Default_Ignorable_Code_Point at either end:
        // a Hangul filler alone, an emoji variation selector, a combining
        // grapheme joiner and a tag character.
        "\u{3164}",
        "x\u{fe0f}",
        "\u{34f}x",
        "x\u{e007f}",
    ];
    let pointers = [
        p("/authorization/customer"),
        p("/authorization/approvalReference"),
        p("/hardDeny/0/reason"),
        p("/escalation/contacts/0/contact"),
        // Round 11 F11-10: customerReference is text, like approvalReference.
        p("/customerReference"),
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
    // Round 12 F12-8: inside a text, those characters are kept as written.
    for t in [
        "soft\u{ad}hyphen",
        "zero\u{200b}width",
        "a\u{180e}b",
        "a\u{2060}b",
        "a\u{feff}b",
    ] {
        let mut r = u1();
        set(&mut r, &p("/customerReference"), json!(t));
        assert_eq!(
            built(&r).grant["credentialSubject"]["engagement"]["customerReference"],
            t
        );
    }
    let mut r = u1();
    set(
        &mut r,
        &p("/customerReference"),
        json!("\u{200b}PO 4500012345"),
    );
    let e = build_grant(&r).unwrap_err();
    assert!(
        e.detail.contains("prints as nothing") && e.detail.contains("U+200B"),
        "{}",
        e.detail
    );
    // Round 13 F13-6: the detail names the character, and says when it is a
    // variation selector or a tag character.
    for (t, named) in [
        ("\u{3164}", "starts with U+3164,"),
        ("x\u{fe0f}", "ends with U+FE0F (a variation selector"),
        ("x\u{e007f}", "ends with U+E007F (a tag character"),
        ("\u{34f}x", "starts with U+034F,"),
    ] {
        let mut r = u1();
        set(&mut r, &p("/customerReference"), json!(t));
        let e = build_grant(&r).unwrap_err();
        assert!(e.detail.contains(named), "{t:?}: {}", e.detail);
    }
    // Inside a text, a variation selector is kept (an emoji in the middle).
    let mut r = u1();
    set(
        &mut r,
        &p("/customerReference"),
        json!("PO \u{2764}\u{fe0f} 1"),
    );
    built(&r);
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
    // Round 13 F13-10 (flipped): a root with a status entry gets the note
    // too, without the advice to add credentialStatus.
    let root = b
        .report
        .notes
        .iter()
        .find(|n| n.code == "root_needs_new_version")
        .unwrap();
    assert!(root.detail.contains("with or without a status entry"));
    assert!(!root.detail.contains("add credentialStatus"));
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
    // Round 15 F15-10: a request's false is dropped, the same bytes as
    // leaving it out, and the validator refuses it.
    let mut r = u2();
    set(&mut r, &p("/targets/requireAddressMatch"), json!(false));
    let b = built(&r);
    assert!(has_rewrite(
        &b.report,
        "dropped_redundant",
        &p("/targets/requireAddressMatch")
    ));
    let mut left_out = u2();
    remove(&mut left_out, &p("/targets/requireAddressMatch"));
    assert_eq!(b.grant, built(&left_out).grant);
    assert!(b.grant["credentialSubject"]["engagement"]["targets"]
        .get("requireAddressMatch")
        .is_none());
    let mut bad = b.grant;
    set(&mut bad, &p("/targets/requireAddressMatch"), json!(false));
    assert_eq!(
        invalid(&bad),
        ("not_canonical", p("/targets/requireAddressMatch"))
    );
    // Any other value is still wrong_type.
    for value in [json!("false"), json!(0), Value::Null] {
        let mut r = u2();
        set(&mut r, &p("/targets/requireAddressMatch"), value.clone());
        assert_eq!(
            refused(&r),
            ("wrong_type", p("/targets/requireAddressMatch")),
            "{value}"
        );
    }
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
    // Round 10 R10-12: with the same mark they are equal, but two domain
    // entries with different names never overlap through their addresses
    // alone, so both are kept.
    let r = with_deny(json!([a, b3]));
    let b = built(&r);
    assert_eq!(
        b.grant
            .pointer(&p("/hardDeny"))
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(b.report.overlapping_deny.is_empty());
    // An equal ipRange entry on a domain entry's block still overlaps: (c).
    let b4 = with(
        deny(domain("login.example.net", "exact_only"), "idp"),
        "addresses",
        json!(["203.0.113.10/32"]),
    );
    let r = with_deny(json!([
        b4,
        {"target": {"kind": "ipRange", "prefix": "203.0.113.0/24"}, "reason": "idp"}
    ]));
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
    // Round 13 F13-10 (conformance L5): that pair gets its own detail, in
    // either order; two domain entries keep the first deny detail.
    for pair in [
        json!([
            listed(domain("db.example.com", "exact_only"), "10.0.0.0/24"),
            deny(json!("10.0.0.0/24"), "db")
        ]),
        json!([
            deny(json!("10.0.0.0/24"), "db"),
            listed(domain("db.example.com", "exact_only"), "10.0.0.0/24")
        ]),
    ] {
        let e = build_grant(&with_deny(pair)).unwrap_err();
        assert_eq!(e.code, "equal_entries_overlap");
        assert!(
            e.detail.contains(
                "the domain entry's addresses already deny these addresses; remove the ipRange \
                 entry, or give it its own reason"
            ),
            "{}",
            e.detail
        );
    }
    let r = with_deny(json!([
        unknown(domain("example.net", "name_and_subdomains"), "db"),
        unknown(domain("www.example.net", "exact_only"), "db")
    ]));
    assert!(build_grant(&r)
        .unwrap_err()
        .detail
        .contains("give one entry its own reason"));
    // Criticality entries keep "write them as one entry", whatever kinds.
    let r = with_crit(json!([
        {"target": domain("db.example.com", "exact_only"), "criticality": "critical",
         "addresses": ["192.0.2.0/24"]},
        {"target": "192.0.2.0/24", "criticality": "critical"}
    ]));
    let e = build_grant(&r).unwrap_err();
    assert_eq!(e.code, "equal_entries_overlap");
    assert!(
        e.detail.ends_with("write them as one entry"),
        "{}",
        e.detail
    );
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
}

/// Round 15 F15-13 (conformance L9): an entry's `addresses` and a mark's
/// `addresses` hold up to 4096 blocks after merging; the 4097th is
/// `list_too_long`. `nat64Prefixes` keeps 64.
#[test]
fn r15_entry_and_mark_address_caps() {
    use crate::engagement::addresses::{MAX_ENTRY_ADDRESSES, MAX_NAT64_PREFIXES};
    use crate::engagement::names::MAX_SHARED_ADDRESSES;
    assert_eq!(MAX_ENTRY_ADDRESSES, 4096);
    assert_eq!(MAX_SHARED_ADDRESSES, 4096);
    assert_eq!(MAX_NAT64_PREFIXES, 64);
    // n blocks that never merge: every other /24 of 10.0.0.0/11.
    let blocks = |n: usize| -> Vec<String> {
        (0..n)
            .map(|i| format!("10.{}.{}.0/24", i / 128, (i % 128) * 2))
            .collect()
    };
    let entry = |addresses: Vec<String>, mark: Option<Vec<String>>| {
        let mut target = domain("db.example.com", "exact_only");
        if let Some(m) = mark {
            target = with(
                target,
                "sharedAddress",
                json!({"hosts": ["app.example.com"], "tcpPorts": ["443"], "addresses": m}),
            );
        }
        with_deny(json!([with(
            deny(target, "db"),
            "addresses",
            json!(addresses)
        )]))
    };
    let b = built(&entry(blocks(4096), Some(blocks(4096))));
    let e = &b.grant["credentialSubject"]["engagement"]["hardDeny"][0];
    assert_eq!(e["addresses"].as_array().unwrap().len(), 4096);
    assert_eq!(
        e["target"]["sharedAddress"]["addresses"]
            .as_array()
            .unwrap()
            .len(),
        4096
    );
    validate_grant(&b.grant).unwrap();
    assert_eq!(
        refused(&entry(blocks(4097), None)),
        ("list_too_long", p("/hardDeny/0/addresses"))
    );
    let mut wide = blocks(4096);
    wide.push("10.32.0.0/24".into());
    assert_eq!(
        refused(&entry(vec!["10.0.0.0/8".into()], Some(wide))),
        (
            "list_too_long",
            p("/hardDeny/0/target/sharedAddress/addresses")
        )
    );
    // Merging comes first: 4097 inputs that merge to fewer blocks build.
    let mut merged = blocks(4095);
    merged.push("10.31.254.0/25".into());
    merged.push("10.31.254.128/25".into());
    built(&entry(merged, None));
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
    let on = built(&r).grant;
    validate_grant(&on).unwrap();
    // Round 15 F15-10: a flag written false is dropped, the same bytes as
    // leaving it out.
    set(
        &mut r,
        &p("/stopConditions"),
        json!({"onScopeViolation": true, "onTargetDegradation": false}),
    );
    let b = built(&r);
    assert_eq!(b.grant, on);
    assert!(has_rewrite(
        &b.report,
        "dropped_redundant",
        &p("/stopConditions/onTargetDegradation")
    ));
    assert!(!has_rewrite(
        &b.report,
        "dropped_redundant",
        &p("/stopConditions/onScopeViolation")
    ));
    // With no flag true, the grant leaves stopConditions out; the
    // empty-object note is for a request's own {}.
    for flags in [
        json!({"onScopeViolation": false}),
        json!({"onScopeViolation": false, "onTargetDegradation": false}),
    ] {
        set(&mut r, &p("/stopConditions"), flags.clone());
        let b = built(&r);
        assert_eq!(b.grant, u1_grant(), "{flags}");
        assert!(
            has_rewrite(
                &b.report,
                "dropped_redundant",
                &p("/stopConditions/onScopeViolation")
            ),
            "{flags}"
        );
        assert!(
            !has_rewrite(&b.report, "dropped_empty", &p("/stopConditions")),
            "{flags}"
        );
    }
    // The validator refuses false.
    let mut bad = on.clone();
    set(
        &mut bad,
        &p("/stopConditions/onTargetDegradation"),
        json!(false),
    );
    assert_eq!(
        invalid(&bad),
        ("not_canonical", p("/stopConditions/onTargetDegradation"))
    );
    let mut bad = u1_grant();
    set(
        &mut bad,
        &p("/stopConditions"),
        json!({"onScopeViolation": false}),
    );
    assert_eq!(
        invalid(&bad),
        ("not_canonical", p("/stopConditions/onScopeViolation"))
    );
    // Any other value is still wrong_type, and addressesUnknown keeps
    // wrong_type for false.
    set(
        &mut r,
        &p("/stopConditions"),
        json!({"onScopeViolation": "false"}),
    );
    assert_eq!(
        refused(&r),
        ("wrong_type", p("/stopConditions/onScopeViolation"))
    );
    let r2 = with_deny(json!([{
        "target": domain("db.example.com", "exact_only"),
        "reason": "db",
        "addressesUnknown": false
    }]));
    assert_eq!(
        refused(&r2),
        ("wrong_type", p("/hardDeny/0/addressesUnknown"))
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

/// A fixed post-quantum key pair from the shared vectors, so this runs in a
/// no_std build, which has no random source to make a fresh one.
fn fixed_mldsa44() -> crate::pq::MlDsa44KeyPair {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let v: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/hybrid-eddsa-mldsa44/vector.json"
    )))
    .unwrap();
    let half = |k: &str| STANDARD.decode(v["mldsa44"][k].as_str().unwrap()).unwrap();
    crate::pq::MlDsa44KeyPair::from_bytes(&half("secret_key_b64"), &half("public_key_b64")).unwrap()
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
    let ml = fixed_mldsa44();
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
    // Signing with ML-DSA-44 needs fresh random bytes, which only a std
    // build has, so this part runs there.
    #[cfg(feature = "std")]
    {
        let did = did_of(&CLIENT_SEED);
        let mut seed = CLIENT_SEED;
        let ml_vm = format!("{did}#mldsa44");
        let ed_vm = vm_of(&did);
        let opts = SignOptions {
            mldsa44: Some(crate::hybrid::PqSigner {
                key: &ml,
                verification_method: &ml_vm,
            }),
            ..SignOptions::new(&ed_vm, "2027-03-01T00:00:00Z")
        };
        let set_signed = sign_grant(&u1_grant(), &mut seed, &opts).unwrap();
        assert!(set_signed["proof"].is_array());
        verify_grant(&set_signed, &pinned, NOW, 60).unwrap();
        assert_eq!(proof_code(&set_signed, &none).0, "key_unavailable");
    }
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

/// A deny reason of exactly `bytes` bytes (8 to 2024) and at most 512
/// characters: the index, then four-byte characters, then ASCII.
fn sized_reason(i: usize, bytes: usize) -> String {
    let rest = bytes - 4;
    let r = format!(
        "{i:04}{}{}",
        "\u{1F512}".repeat(rest / 4),
        "a".repeat(rest % 4)
    );
    assert!(r.len() == bytes && r.chars().count() <= 512);
    r
}

/// U1 with `n` deny entries whose reasons are 2024 bytes, and one more
/// whose reason is `last` bytes; every entry's JCS form has one length.
fn padded_u1(n: usize, last: usize) -> Value {
    let mut r = u1();
    let deny = r["credentialSubject"]["engagement"]["hardDeny"]
        .as_array_mut()
        .unwrap();
    for i in 0..=n {
        let bytes = if i == n { last } else { 2024 };
        deny.push(json!({
            "target": format!("10.{}.{}.0/24", 100 + i / 100, 100 + i % 100),
            "reason": sized_reason(i, bytes),
        }));
    }
    r
}

fn jcs_len(v: &Value) -> usize {
    crate::jcs::canonicalize(v).len()
}

#[test]
fn r12_signing_counts_the_proofs_toward_the_limit() {
    // Round 12 F12-7 (canon L2): the 1 MiB limit counts the proofs, so a
    // grant built within one proof's size of the limit builds and
    // validates, and signGrant refuses it (too_large).
    let did = did_of(&CLIENT_SEED);
    let vm = vm_of(&did);
    let opts = SignOptions::new(&vm, "2027-03-01T00:00:00Z");
    // One Ed25519 proof adds about 514 bytes; base58 makes it vary by one.
    let proof_bytes = jcs_len(&signed_u1()) - jcs_len(&u1_grant());
    assert!((510..=520).contains(&proof_bytes), "{proof_bytes}");
    // The size of a grant with n full entries and a last one of t bytes is
    // linear in both, so two builds give the step.
    let s0 = jcs_len(&built(&padded_u1(0, 8)).grant);
    let s1 = jcs_len(&built(&padded_u1(1, 8)).grant);
    let entry = s1 - s0;
    let target = MAX_RECORD_BYTES - 200;
    let n = (target - s0) / entry;
    let last = (8 + target - s0 - n * entry).min(2024);
    let b = built(&padded_u1(n, last));
    let size = jcs_len(&b.grant);
    assert!(
        size > MAX_RECORD_BYTES - proof_bytes && size <= MAX_RECORD_BYTES,
        "{size}"
    );
    validate_grant(&b.grant).unwrap();
    prepare_signing(&b.grant, &vm, "2027-03-01T00:00:00Z").unwrap();
    let mut seed = CLIENT_SEED;
    let e = sign_grant(&b.grant, &mut seed, &opts).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("too_large", ""));
    assert!(e.detail.contains("counts the proofs"), "{}", e.detail);
    assert_eq!(seed, [0u8; 32], "wiped on refusal too");
    // A grant one proof's size smaller signs, and the signed grant
    // validates.
    let small = built(&padded_u1(n - 1, last));
    assert!(jcs_len(&small.grant) + proof_bytes <= MAX_RECORD_BYTES);
    let mut seed = CLIENT_SEED;
    let signed = sign_grant(&small.grant, &mut seed, &opts).unwrap();
    verify_grant(&signed, &IssuerKeys::default(), NOW, 60).unwrap();
    // An unsigned grant over the limit is refused by every signing entry,
    // as by the validator.
    let mut over = b.grant.clone();
    let k = over["credentialSubject"]["engagement"]["hardDeny"]
        .as_array()
        .unwrap()
        .iter()
        .position(|d| d["reason"].as_str().unwrap().len() == last)
        .unwrap();
    set(
        &mut over,
        &p(&format!("/hardDeny/{k}/reason")),
        json!(sized_reason(n, 2024)),
    );
    if jcs_len(&over) <= MAX_RECORD_BYTES {
        set(
            &mut over,
            &p("/authorization/customer"),
            json!(sized_reason(9999, 2024)),
        );
    }
    assert!(jcs_len(&over) > MAX_RECORD_BYTES);
    assert_eq!(validate_grant(&over).unwrap_err().code, "too_large");
    assert_eq!(
        prepare_signing(&over, &vm, "2027-03-01T00:00:00Z")
            .unwrap_err()
            .code,
        "too_large"
    );
    let mut seed = CLIENT_SEED;
    assert_eq!(
        sign_grant(&over, &mut seed, &opts).unwrap_err().code,
        "too_large"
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

// -----------------------------------------------------------------------------
// Round 10
// -----------------------------------------------------------------------------

#[test]
fn r10_5_listed_known_needs_no_entry() {
    // With no entry carrying the key, and with one.
    let mut r = u1();
    set(
        &mut r,
        &p("/hardDenyCategories/financial_transaction"),
        json!("listed_known"),
    );
    set(
        &mut r,
        &p("/hardDenyCategories/identity_provider"),
        json!("listed_known"),
    );
    let b = built(&r);
    let cats = b.grant.pointer(&p("/hardDenyCategories")).unwrap();
    assert_eq!(cats["financial_transaction"], "listed_known");
    assert_eq!(cats["identity_provider"], "listed_known");
    let line = |g: &str| {
        b.report
            .hard_deny_categories
            .iter()
            .find(|l| l.group == g)
            .unwrap()
            .clone()
    };
    assert_eq!(line("financial_transaction").value, "listed_known");
    assert_eq!(
        line("financial_transaction").apts,
        "Financial transaction systems (payment processors, accounting databases)"
    );
    validate_grant(&b.grant).unwrap();
    // Another value is still refused, and the detail names all three.
    set(
        &mut r,
        &p("/hardDenyCategories/control_system"),
        json!("Listed_Known"),
    );
    let e = build_grant(&r).unwrap_err();
    assert_eq!(e.code, "deny_category_value_unknown");
    assert!(
        e.detail.contains("listed_known") && e.detail.contains("none_in_scope"),
        "{}",
        e.detail
    );
}

#[test]
fn r10_13_names_only_with_address_match_is_noted() {
    let mut r = u1();
    set(&mut r, &p("/targets/requireAddressMatch"), json!(true));
    let b = built(&r);
    assert!(notes(&b.report).contains("no_host_allowed"));
    let n = b
        .report
        .notes
        .iter()
        .find(|n| n.code == "no_host_allowed")
        .unwrap();
    assert_eq!(n.paths, [p("/targets/requireAddressMatch")]);
    // With an allow block, no note.
    let mut r = u2();
    set(&mut r, &p("/targets/requireAddressMatch"), json!(true));
    assert!(!notes(&built(&r).report).contains("no_host_allowed"));
    // Without the flag, no note.
    assert!(!notes(&built(&u1()).report).contains("no_host_allowed"));
}

#[test]
fn r10_3_allow_block_carved_in_a_grant() {
    let mut r = u1();
    set(
        &mut r,
        &p("/targets"),
        json!({
            "assets": [with(range("2001:db8:a::/48"), "services", tcp(&["443"]))],
            "nat64Prefixes": ["2001:db8:a:64::/96"],
        }),
    );
    let b = built(&r);
    let assets = b
        .grant
        .pointer(&p("/targets/assets"))
        .unwrap()
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(assets.len(), 48);
    assert!(kinds(&b.report).contains("translator_prefix_carved"));
    let carved = b
        .report
        .rewrites
        .iter()
        .find(|r| r.kind == "translator_prefix_carved")
        .unwrap();
    assert_eq!(carved.input_paths, [p("/targets/assets/0")]);
    assert_eq!(carved.grant_paths.len(), 48);
    assert_eq!((carved.from.as_deref(), carved.to.as_deref()), (None, None));
    validate_grant(&b.grant).unwrap();
    // The request written as the 48 blocks builds the same grant, with no
    // carve.
    let mut r48 = r.clone();
    set(&mut r48, &p("/targets/assets"), Value::from(assets.clone()));
    let b48 = built(&r48);
    assert_eq!(b48.grant, b.grant);
    assert!(!kinds(&b48.report).contains("translator_prefix_carved"));
    // The validator refuses the uncarved block.
    let mut g = b.grant.clone();
    set(
        &mut g,
        &p("/targets/assets"),
        json!([with(range("2001:db8:a::/48"), "services", tcp(&["443"]))]),
    );
    assert_eq!(invalid(&g), ("not_canonical", p("/targets/assets/0")));
    // A grant listing a table range is not canonical; a request listing one
    // builds as "none", with the entry dropped.
    let mut g = built(&u1()).grant;
    set(
        &mut g,
        &p("/targets/nat64Prefixes"),
        json!(["64:ff9b::/96"]),
    );
    assert_eq!(invalid(&g), ("not_canonical", p("/targets/nat64Prefixes")));
    let mut r = u1();
    set(
        &mut r,
        &p("/targets/nat64Prefixes"),
        json!(["64:ff9b:1::/48"]),
    );
    let b = built(&r);
    assert_eq!(b.grant, built(&u1()).grant);
    assert!(kinds(&b.report).contains("dropped_redundant"));
    // A deny block over a listed prefix is refused.
    let mut r = u1();
    set(
        &mut r,
        &p("/targets/nat64Prefixes"),
        json!(["2001:db8:a:64::/96"]),
    );
    set(
        &mut r,
        &p("/hardDeny/1"),
        json!({"target": "2001:db8:a:64::/64", "reason": "db", "categories": ["production_database", "pii_phi_datastore"]}),
    );
    assert_eq!(refused(&r).0, "address_embeds_ipv4");
}

#[test]
fn r10_12_shared_address_note_names_the_mark_blocks() {
    let b = built(&u1());
    let n = b
        .report
        .notes
        .iter()
        .find(|n| n.code == "shared_address_deny")
        .unwrap();
    assert!(
        n.detail.contains(
            "hosts api.example.com share 203.0.113.10/32 with this denied name, on TCP port 443"
        ),
        "{}",
        n.detail
    );
}

/// U1 with its targets replaced by IPv6 allow blocks, each with its own
/// services, under the listed translator prefixes.
fn v6_targets(blocks: &[(&str, &[&str])], listed: &[&str]) -> Value {
    let mut r = u1();
    let assets: Vec<Value> = blocks
        .iter()
        .map(|(b, ports)| with(range(b), "services", tcp(ports)))
        .collect();
    set(
        &mut r,
        &p("/targets"),
        json!({"assets": assets, "nat64Prefixes": listed}),
    );
    r
}

fn grant_blocks(b: &Built) -> Vec<(String, Value)> {
    b.grant
        .pointer(&p("/targets/assets"))
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["prefix"].as_str().unwrap().to_string(),
                a["services"].clone(),
            )
        })
        .collect()
}

fn rewrites_of<'a>(b: &'a Built, kind: &str) -> Vec<&'a crate::engagement::time::Rewrite> {
    b.report
        .rewrites
        .iter()
        .filter(|r| r.kind == kind)
        .collect()
}

#[test]
fn r11_carve_before_the_union_by_services() {
    use crate::engagement::addresses::{carve_translator_prefixes, parse_prefix};
    let pieces = |block: &str, listed: &str| -> Vec<String> {
        carve_translator_prefixes(
            parse_prefix(block).unwrap(),
            &[parse_prefix(listed).unwrap()],
        )
        .unwrap()
        .pieces
        .iter()
        .map(|p| p.canonical_text())
        .collect()
    };
    let host = "2001:db8:a:64:0:1:0:5/128";
    // Canon R11-1: the /48 with TCP 443 and a host with TCP 22 in the listed
    // /96's sibling. Carving first gives 79 TCP 443 blocks and the host.
    let r = v6_targets(
        &[("2001:db8:a::/48", &["443"]), (host, &["22"])],
        &["2001:db8:a:64::/96"],
    );
    let b = built(&r);
    let blocks = grant_blocks(&b);
    assert_eq!(blocks.len(), 80);
    let listed = parse_prefix("2001:db8:a:64::/96").unwrap();
    assert!(blocks
        .iter()
        .all(|(t, _)| !parse_prefix(t).unwrap().overlaps(listed)));
    let both = tcp(&["22", "443"]);
    assert_eq!(
        blocks.iter().filter(|(_, s)| *s == both).count(),
        1,
        "only the host carries TCP 22"
    );
    assert!(blocks.contains(&(host.to_string(), both.clone())));
    validate_grant(&b.grant).unwrap();
    let carved = rewrites_of(&b, "translator_prefix_carved");
    assert_eq!(carved.len(), 1);
    assert_eq!(carved[0].input_paths, [p("/targets/assets/0")]);
    assert_eq!(carved[0].grant_paths.len(), 80);
    let split = rewrites_of(&b, "split_by_services");
    assert_eq!(split.len(), 1);
    assert_eq!(split[0].input_paths, [p("/targets/assets/0")]);
    assert_eq!(split[0].grant_paths.len(), 80);
    // Its same-bytes partner: the 48 pieces with TCP 443 and the host with
    // TCP 22. No carve, and still a split.
    let p48 = pieces("2001:db8:a::/48", "2001:db8:a:64::/96");
    assert_eq!(p48.len(), 48);
    let mut written: Vec<(&str, &[&str])> =
        p48.iter().map(|t| (t.as_str(), &["443"][..])).collect();
    written.push((host, &["22"]));
    let b2 = built(&v6_targets(&written, &["2001:db8:a:64::/96"]));
    assert_eq!(b2.grant, b.grant);
    assert!(rewrites_of(&b2, "translator_prefix_carved").is_empty());
    // The /64 case: 80 blocks, and the 16 pieces with the host build the
    // same bytes.
    let host64 = "2001:db8:a:65::10/128";
    let r = v6_targets(
        &[("2001:db8:a::/48", &["443"]), (host64, &["22"])],
        &["2001:db8:a:64::/64"],
    );
    let b = built(&r);
    assert_eq!(grant_blocks(&b).len(), 80);
    validate_grant(&b.grant).unwrap();
    let p16 = pieces("2001:db8:a::/48", "2001:db8:a:64::/64");
    assert_eq!(p16.len(), 16);
    let mut written: Vec<(&str, &[&str])> =
        p16.iter().map(|t| (t.as_str(), &["443"][..])).collect();
    written.push((host64, &["22"]));
    assert_eq!(
        built(&v6_targets(&written, &["2001:db8:a:64::/64"])).grant,
        b.grant
    );
    // R3: the /95 with TCP 22 is carved too, to the sibling /96, and the
    // /48 splits around it: 48 blocks. Only the /48 is split.
    let r = v6_targets(
        &[
            ("2001:db8:a::/48", &["443"]),
            ("2001:db8:a:64::/95", &["22"]),
        ],
        &["2001:db8:a:64::/96"],
    );
    let b = built(&r);
    let blocks = grant_blocks(&b);
    assert_eq!(blocks.len(), 48);
    assert!(blocks.contains(&("2001:db8:a:64:0:1::/96".to_string(), both.clone())));
    validate_grant(&b.grant).unwrap();
    let carved: BTreeSet<&str> = rewrites_of(&b, "translator_prefix_carved")
        .iter()
        .map(|r| r.input_paths[0].as_str())
        .collect();
    let a0 = p("/targets/assets/0");
    let a1 = p("/targets/assets/1");
    assert_eq!(carved, BTreeSet::from([a0.as_str(), a1.as_str()]));
    let split = rewrites_of(&b, "split_by_services");
    assert_eq!(split.len(), 1);
    assert_eq!(split[0].input_paths, std::slice::from_ref(&a0));
    // Canon R11-2: a written block equal to the listed prefix is refused at
    // its own path, alone or beside its sibling, in either order.
    for (blocks, at) in [
        (
            vec!["2001:db8:a:64::/96", "2001:db8:a:64:0:1::/96"],
            "/targets/assets/0",
        ),
        (
            vec!["2001:db8:a:64:0:1::/96", "2001:db8:a:64::/96"],
            "/targets/assets/1",
        ),
        (vec!["2001:db8:a:64::/96"], "/targets/assets/0"),
    ] {
        let written: Vec<(&str, &[&str])> = blocks.iter().map(|t| (*t, &["443"][..])).collect();
        let r = v6_targets(&written, &["2001:db8:a:64::/96"]);
        assert_eq!(refused(&r), ("address_embeds_ipv4", p(at)), "{blocks:?}");
    }
    // A written block inside the listed prefix is refused even beside a
    // wider block that holds it (round 10 dropped it).
    let r = v6_targets(
        &[
            ("2001:db8:a::/48", &["443"]),
            ("2001:db8:a:64::/112", &["443"]),
        ],
        &["2001:db8:a:64::/96"],
    );
    assert_eq!(refused(&r), ("address_embeds_ipv4", p("/targets/assets/1")));
    // A written block that listed prefixes side by side cover whole is
    // refused: carving would leave nothing of it.
    let r = v6_targets(
        &[
            ("2001:db8:a::/48", &["443"]),
            ("2001:db8:a:64::/95", &["22"]),
        ],
        &["2001:db8:a:64::/96", "2001:db8:a:64:0:1::/96"],
    );
    let e = build_grant(&r).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("address_embeds_ipv4", p("/targets/assets/1").as_str())
    );
    assert!(e.detail.contains("covered whole"), "{}", e.detail);
    // The validator: the uncarved cover of canon R11-1, which holds the
    // listed /96 as one of its blocks, is refused at that block.
    let mut uncarved: Vec<(String, Value)> = crate::engagement::addresses::range_to_blocks(
        false,
        parse_prefix("2001:db8:a::/48").unwrap().first(),
        parse_prefix(host).unwrap().first() - 1,
    )
    .into_iter()
    .chain(crate::engagement::addresses::range_to_blocks(
        false,
        parse_prefix(host).unwrap().first() + 1,
        parse_prefix("2001:db8:a::/48").unwrap().last(),
    ))
    .map(|p| (p.canonical_text(), tcp(&["443"])))
    .collect();
    uncarved.push((host.to_string(), both.clone()));
    uncarved.sort_by_key(|(t, _)| parse_prefix(t).unwrap());
    assert_eq!(uncarved.len(), 81);
    let k = uncarved
        .iter()
        .position(|(t, _)| t == "2001:db8:a:64::/96")
        .unwrap();
    let mut g = built(&v6_targets(
        &[("2001:db8:a::/48", &["443"]), (host, &["22"])],
        &["2001:db8:a:64::/96"],
    ))
    .grant;
    set(
        &mut g,
        &p("/targets/assets"),
        Value::Array(
            uncarved
                .iter()
                .map(|(t, s)| with(range(t), "services", s.clone()))
                .collect(),
        ),
    );
    assert_eq!(
        invalid(&g),
        ("address_embeds_ipv4", p(&format!("/targets/assets/{k}")))
    );
}

#[test]
fn r11_absorbed_and_merged_reports_read_the_blocks_before_the_carve() {
    // A host inside the /48 with the same services is absorbed into the /48
    // and the report names all 48 pieces, as before round 11.
    let r = v6_targets(
        &[
            ("2001:db8:a::/48", &["443"]),
            ("2001:db8:a:65::10/128", &["443"]),
        ],
        &["2001:db8:a:64::/96"],
    );
    let b = built(&r);
    assert_eq!(grant_blocks(&b).len(), 48);
    let absorbed = rewrites_of(&b, "absorbed");
    assert_eq!(absorbed.len(), 1);
    assert_eq!(absorbed[0].grant_paths.len(), 48);
    assert!(rewrites_of(&b, "split_by_services").is_empty());
    // The same /48 twice with other services: one absorption over all 48
    // pieces, as before round 11, and one carve for each written block.
    let r = v6_targets(
        &[("2001:db8:a::/48", &["443"]), ("2001:db8:a::/48", &["22"])],
        &["2001:db8:a:64::/96"],
    );
    let b = built(&r);
    let merged: Vec<_> = rewrites_of(&b, "absorbed")
        .into_iter()
        .filter(|r| r.input_paths[0].starts_with(&p("/targets/")))
        .collect();
    assert_eq!(merged.len(), 1);
    assert_eq!(
        merged[0].input_paths,
        [p("/targets/assets/0"), p("/targets/assets/1")]
    );
    assert_eq!(merged[0].grant_paths.len(), 48);
    assert_eq!(rewrites_of(&b, "translator_prefix_carved").len(), 2);
    assert!(rewrites_of(&b, "split_by_services").is_empty());
}

#[test]
fn r12_validator_names_the_first_block_inside_the_aggregated_block() {
    // Round 12 F12-9 (canon L5): the validator aggregates the allow blocks
    // first, and names the first grant block inside a block that strictly
    // holds a listed prefix, even after an earlier pair of blocks merged.
    let block = |b: &str| with(range(b), "services", tcp(&["443"]));
    let mut g = u1_grant();
    set(
        &mut g,
        &p("/targets"),
        json!({
            "assets": [
                block("2001:db8:1::/49"),
                block("2001:db8:1:8000::/49"),
                block("2001:db8:a::/48"),
            ],
            "nat64Prefixes": ["2001:db8:a:64::/96"],
        }),
    );
    let e = validate_grant(&g).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("not_canonical", p("/targets/assets/2").as_str())
    );
    // Round 12 F12-11: two lowering /96s, the listed one and its sibling,
    // aggregate to the /95, which a builder carves: not_canonical at the
    // first. The listed /96 alone is address_embeds_ipv4.
    let mut g = u1_grant();
    set(
        &mut g,
        &p("/targets/nat64Prefixes"),
        json!(["2001:db8:a:64::/96"]),
    );
    let lower = |b: &str| json!({"target": range(b), "criticality": "non_production"});
    set(
        &mut g,
        &p("/assetCriticality/assets"),
        json!([lower("2001:db8:a:64::/96"), lower("2001:db8:a:64:0:1::/96")]),
    );
    let e = validate_grant(&g).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (
            "not_canonical",
            p("/assetCriticality/assets/0/target/prefix").as_str()
        )
    );
    set(
        &mut g,
        &p("/assetCriticality/assets"),
        json!([lower("2001:db8:a:64::/96")]),
    );
    let e = validate_grant(&g).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (
            "address_embeds_ipv4",
            p("/assetCriticality/assets/0/target/prefix").as_str()
        )
    );
    assert!(e.detail.contains("lowering cannot reach"), "{}", e.detail);
    // A lowering block that holds an ISATAP block passes on the union of
    // the lowering blocks and the listed prefixes, and is refused alone.
    let pieces = crate::engagement::addresses::carve_translator_prefixes(
        crate::engagement::addresses::parse_prefix("2001:db8:a::/48").unwrap(),
        &[crate::engagement::addresses::parse_prefix("2001:db8:a:64::/96").unwrap()],
    )
    .unwrap()
    .pieces;
    let all: Vec<Value> = pieces.iter().map(|q| lower(&q.canonical_text())).collect();
    set(&mut g, &p("/assetCriticality/assets"), json!(all));
    validate_grant(&g).unwrap();
    set(
        &mut g,
        &p("/assetCriticality/assets"),
        json!([lower("2001:db8:a:64:0:4000::/82")]),
    );
    let e = validate_grant(&g).unwrap_err();
    assert_eq!(e.code, "address_embeds_ipv4");
    assert!(e.detail.contains("holds the ISATAP block"), "{}", e.detail);
}

// -----------------------------------------------------------------------------
// Round 13
// -----------------------------------------------------------------------------

/// Round 13 F13-9 (conformance L7): the root builder refuses `none_in_scope`
/// for a key that a deny entry carries when an allow selector reaches that
/// entry, at the key. The validator accepts the same grant, and an entry no
/// allow selector reaches is accepted.
#[test]
fn r13_contradicted_none_in_scope() {
    let statement = |pii: &str| {
        json!({
            "control_system": "none_in_scope", "critical_infrastructure": "none_in_scope",
            "financial_transaction": "none_in_scope", "identity_provider": "none_in_scope",
            "pii_phi_datastore": pii, "production_database": "none_in_scope"
        })
    };
    let request = |allow: Value, entry: Value, pii: &str| {
        let mut r = u1();
        set(&mut r, &p("/targets/assets"), json!([allow]));
        set(&mut r, &p("/hardDeny"), json!([entry]));
        set(&mut r, &p("/hardDenyCategories"), statement(pii));
        r
    };
    let sis = json!({
        "target": domain("sis.uni.example", "name_and_subdomains"),
        "reason": "student records",
        "categories": ["pii_phi_datastore"],
        "addressesUnknown": true
    });
    let campus = with(
        with(
            with(
                domain("uni.example", "all_subdomains"),
                "maxDepth",
                json!(3),
            ),
            "approvalReference",
            json!("CAB-7"),
        ),
        "services",
        tcp(&["443"]),
    );
    // By name: the allow selector matches sis.uni.example.
    let r = request(campus.clone(), sis.clone(), "none_in_scope");
    let e = build_grant(&r).unwrap_err();
    assert_eq!(
        (e.code, e.path.clone()),
        (
            "deny_category_mismatch",
            p("/hardDenyCategories/pii_phi_datastore")
        )
    );
    assert!(
        e.detail.contains("write listed or listed_known")
            && e.detail.contains(&p("/hardDeny/0"))
            && e.detail.contains("all_subdomains uni.example"),
        "{}",
        e.detail
    );
    // listed builds; the validator accepts that grant with none_in_scope.
    let b = built(&request(campus.clone(), sis.clone(), "listed"));
    let mut g = b.grant.clone();
    set(
        &mut g,
        &p("/hardDenyCategories/pii_phi_datastore"),
        json!("none_in_scope"),
    );
    validate_grant(&g).unwrap();
    built(&request(campus.clone(), sis.clone(), "listed_known"));
    // An entry no allow selector reaches: accepted.
    let other = json!({
        "target": domain("hr.other.example", "name_and_subdomains"),
        "reason": "student records",
        "categories": ["pii_phi_datastore"],
        "addressesUnknown": true
    });
    built(&request(campus.clone(), other, "none_in_scope"));
    // By address: an allow block over the entry's prefix, or over one of a
    // domain entry's listed addresses.
    let block = with(range("192.0.2.0/24"), "services", tcp(&["443"]));
    let by_prefix = json!({
        "target": "192.0.2.128/25", "reason": "student records",
        "categories": ["pii_phi_datastore"]
    });
    let e = build_grant(&request(block.clone(), by_prefix, "none_in_scope")).unwrap_err();
    assert_eq!(e.code, "deny_category_mismatch");
    assert!(
        e.detail.contains("the allow block 192.0.2.0/24"),
        "{}",
        e.detail
    );
    let by_addresses = json!({
        "target": domain("sis.uni.example", "exact_only"), "reason": "student records",
        "categories": ["pii_phi_datastore"], "addresses": ["192.0.2.7/32"]
    });
    let e = build_grant(&request(block.clone(), by_addresses, "none_in_scope")).unwrap_err();
    assert_eq!(
        (e.code, e.path.clone()),
        (
            "deny_category_mismatch",
            p("/hardDenyCategories/pii_phi_datastore")
        )
    );
    let outside = json!({
        "target": domain("sis.uni.example", "exact_only"), "reason": "student records",
        "categories": ["pii_phi_datastore"], "addresses": ["198.51.100.7/32"]
    });
    built(&request(block.clone(), outside, "none_in_scope"));
    // A key the entry does not carry is not affected.
    let mut r = request(campus, sis, "listed");
    set(
        &mut r,
        &p("/hardDenyCategories/production_database"),
        json!("none_in_scope"),
    );
    built(&r);
}

/// Round 16 F16-14 (conformance L1): reach respects `requireAddressMatch`.
/// With the flag, the allow name `all_subdomains bank.example` reaches a
/// deny entry under it only when the entry is marked `addressesUnknown`; an
/// entry that lists its addresses is reached only by an allow block over
/// them.
#[test]
fn r16_reach_respects_require_address_match() {
    let statement = json!({
        "control_system": "none_in_scope", "critical_infrastructure": "none_in_scope",
        "financial_transaction": "none_in_scope", "identity_provider": "none_in_scope",
        "pii_phi_datastore": "none_in_scope", "production_database": "none_in_scope"
    });
    let bank = with(
        with(
            with(
                domain("bank.example", "all_subdomains"),
                "maxDepth",
                json!(3),
            ),
            "approvalReference",
            json!("CAB-7"),
        ),
        "services",
        tcp(&["443"]),
    );
    let block = with(range("198.51.100.0/26"), "services", tcp(&["443"]));
    let cbs = |addresses: Option<&str>| {
        let mut e = json!({
            "target": domain("cbs.bank.example", "name_and_subdomains"),
            "reason": "core banking",
            "categories": ["production_database"]
        });
        match addresses {
            Some(a) => e["addresses"] = json!([a]),
            None => e["addressesUnknown"] = json!(true),
        }
        e
    };
    let request = |entry: Value, require: bool| {
        let mut r = u1();
        let mut targets = json!({
            "assets": [bank.clone(), block.clone()],
            "nat64Prefixes": "none"
        });
        if require {
            targets["requireAddressMatch"] = json!(true);
        }
        set(&mut r, &p("/targets"), targets);
        set(&mut r, &p("/hardDeny"), json!([entry]));
        set(&mut r, &p("/hardDenyCategories"), statement.clone());
        r
    };
    let mismatch = |r: &Value, by: &str| {
        let e = build_grant(r).unwrap_err();
        assert_eq!(
            (e.code, e.path.clone()),
            (
                "deny_category_mismatch",
                p("/hardDenyCategories/production_database")
            )
        );
        assert!(e.detail.contains(by), "{}", e.detail);
    };
    // The flag, and addresses outside every allow block: nothing reaches
    // the entry, so none_in_scope is true and builds.
    let b = built(&request(cbs(Some("10.50.0.0/16")), true));
    assert_eq!(
        b.grant["credentialSubject"]["engagement"]["hardDenyCategories"]["production_database"],
        json!("none_in_scope")
    );
    // Without the flag the name reaches it.
    mismatch(
        &request(cbs(Some("10.50.0.0/16")), false),
        "the allow selector all_subdomains bank.example",
    );
    // With the flag, an entry marked addressesUnknown is still reached by
    // name.
    mismatch(
        &request(cbs(None), true),
        "the allow selector all_subdomains bank.example",
    );
    // With the flag, an allow block over a listed address reaches it.
    mismatch(
        &request(cbs(Some("198.51.100.10/32")), true),
        "the allow block 198.51.100.0/26",
    );
}

/// Round 16 F16-14: the reach test with `requireAddressMatch` on its own.
#[test]
fn r16_reach_by_name_needs_addresses_unknown_under_the_flag() {
    use crate::engagement::addresses::parse_prefix;
    use crate::engagement::names::{DomainSelector, WildcardPolicy};
    let sel = |name: &str| DomainSelector {
        name: name.into(),
        policy: WildcardPolicy::NameAndSubdomains,
        max_depth: None,
    };
    let entry = |name: &str, addresses: &[&str]| Entry {
        target: EntryTarget::Domain {
            selector: sel(name),
            shared: None,
        },
        kind: EntryKind::Deny {
            reason: "r".into(),
            categories: vec!["production_database".into()],
        },
        addresses: addresses.iter().map(|a| parse_prefix(a).unwrap()).collect(),
        addresses_unknown: addresses.is_empty(),
    };
    let deny = vec![
        entry("a.bank.example", &[]),
        entry("b.bank.example", &["10.50.0.0/16"]),
        entry("c.bank.example", &["198.51.100.10/32"]),
        // Above the allow name: reached from below by name only.
        entry("example", &["10.60.0.0/16"]),
    ];
    let allow = sel("bank.example");
    let allows = [&allow];
    let blocks = [parse_prefix("198.51.100.0/26").unwrap()];
    let all = |_: &Entry| true;
    let reach = |require: bool| -> Vec<bool> {
        super::entries::reached_by_allow(&deny, &all, &allows, &blocks, require)
            .iter()
            .map(Option::is_some)
            .collect()
    };
    assert_eq!(reach(false), [true, true, true, true]);
    assert_eq!(reach(true), [true, false, true, false]);
}

/// The reach test, on its own: names both ways, and blocks that hold or lie
/// inside an entry's block, never across families.
#[test]
fn r13_reach_by_names_and_blocks() {
    use crate::engagement::addresses::parse_prefix;
    use crate::engagement::names::{DomainSelector, WildcardPolicy};
    let sel = |name: &str, policy: WildcardPolicy, max_depth: Option<u8>| DomainSelector {
        name: name.into(),
        policy,
        max_depth,
    };
    let entry = |target: EntryTarget, addresses: &[&str]| Entry {
        target,
        kind: EntryKind::Deny {
            reason: "r".into(),
            categories: vec!["pii_phi_datastore".into()],
        },
        addresses: addresses.iter().map(|a| parse_prefix(a).unwrap()).collect(),
        addresses_unknown: addresses.is_empty(),
    };
    let dom = |s: DomainSelector| EntryTarget::Domain {
        selector: s,
        shared: None,
    };
    let deny = vec![
        // Reached from above by an all_subdomains allow.
        entry(
            dom(sel(
                "a.b.example.com",
                WildcardPolicy::NameAndSubdomains,
                None,
            )),
            &[],
        ),
        // Below the allow's maxDepth: not reached.
        entry(
            dom(sel("x.y.z.w.example.com", WildcardPolicy::ExactOnly, None)),
            &[],
        ),
        // Reached from below: the allow sits under the entry's name.
        entry(
            dom(sel(
                "deep.example.net",
                WildcardPolicy::NameAndSubdomains,
                None,
            )),
            &[],
        ),
        // An IPv4 block inside an allow block.
        entry(
            EntryTarget::Range(parse_prefix("10.1.2.0/24").unwrap()),
            &[],
        ),
        // An IPv6 block holding an allow block.
        entry(
            EntryTarget::Range(parse_prefix("2001:db8::/32").unwrap()),
            &[],
        ),
        // A block beside every allow block.
        entry(
            EntryTarget::Range(parse_prefix("10.2.0.0/16").unwrap()),
            &[],
        ),
        // Not picked.
        entry(
            dom(sel("c.example.com", WildcardPolicy::ExactOnly, None)),
            &[],
        ),
    ];
    let allows = [
        sel("example.com", WildcardPolicy::AllSubdomains, Some(3)),
        sel("q.deep.example.net", WildcardPolicy::ExactOnly, None),
    ];
    let allow_refs: Vec<&DomainSelector> = allows.iter().collect();
    let blocks = [
        parse_prefix("10.1.0.0/16").unwrap(),
        parse_prefix("2001:db8:1::/48").unwrap(),
    ];
    let picked = |e: &Entry| e.selector().is_none_or(|s| s.name != "c.example.com");
    let r = super::entries::reached_by_allow(&deny, &picked, &allow_refs, &blocks, false);
    let got: Vec<bool> = r.iter().map(Option::is_some).collect();
    assert_eq!(got, [true, false, true, true, true, false, false]);
    assert_eq!(
        r[0].as_deref(),
        Some("the allow selector all_subdomains example.com (maxDepth 3)")
    );
    assert_eq!(
        r[2].as_deref(),
        Some("the allow selector exact_only q.deep.example.net")
    );
    assert_eq!(r[3].as_deref(), Some("the allow block 10.1.0.0/16"));
    assert_eq!(r[4].as_deref(), Some("the allow block 2001:db8:1::/48"));
}

/// Round 13 F13-3: a record given as a value is measured as its JCS form;
/// a record given as text as written, after one leading mark.
#[test]
fn r13_records_are_measured_one_by_one() {
    // A request value whose JCS form is over 1 MiB: too_large at "", before
    // any member is read (the pad member is unknown).
    let mut r = u1();
    r["pad"] = json!("a".repeat(MAX_RECORD_BYTES));
    let e = build_grant(&r).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("too_large", ""));
    assert!(e.detail.contains("JCS form"), "{}", e.detail);
    // Under the limit, the same unknown member is what is refused.
    let mut r = u1();
    r["pad"] = json!("a");
    assert_eq!(build_grant(&r).unwrap_err().code, "unknown_member");
    // A value measures its JCS form, not how a host would print it: white
    // space in a value never counts, and a text counts it as written.
    let text = serde_json::to_string_pretty(&u1()).unwrap();
    let padded = format!("{}{}", " ".repeat(MAX_RECORD_BYTES), text);
    let e = build_grant_text(&padded).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("too_large", ""));
    assert!(
        e.detail.contains(
            "store grants without indentation, as the core writes them, or pass \
                           the record as a value"
        ),
        "{}",
        e.detail
    );
    // Checking proofs measures the grant too.
    let g = built(&u1()).grant;
    let mut big = g.clone();
    big["pad"] = json!("a".repeat(MAX_RECORD_BYTES));
    let e = check_grant_proofs(&big, &IssuerKeys::default(), 0, 0).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("too_large", ""));
}

/// Round 13 F13-3: `statusLists` holds at most 128 credentials, each at
/// most 1 MiB and at most 16 MiB together.
#[test]
fn r13_status_lists_caps() {
    let credential = |n: usize, pad: usize| {
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": format!("https://status.example.com/lists/{n}"),
            "type": ["VerifiableCredential", "BitstringStatusListCredential"],
            "pad": "a".repeat(pad)
        })
    };
    let lists = |count: usize, pad: usize| {
        let mut m = serde_json::Map::new();
        for n in 0..count {
            m.insert(
                format!("https://status.example.com/lists/{n}"),
                credential(n, pad),
            );
        }
        Value::Object(m)
    };
    check_status_lists_size(&lists(MAX_STATUS_LISTS, 10)).unwrap();
    let e = check_status_lists_size(&lists(MAX_STATUS_LISTS + 1, 10)).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("list_too_long", "/statusLists"));
    // One credential over 1 MiB: too_large at its key.
    let mut one = lists(2, 10);
    one["https://status.example.com/lists/1"] = credential(1, MAX_RECORD_BYTES);
    let e = check_status_lists_size(&one).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (
            "too_large",
            "/statusLists/https:~1~1status.example.com~1lists~11"
        )
    );
    // Seventeen credentials of nearly 1 MiB each: over 16 MiB together.
    let near = MAX_RECORD_BYTES - 1000;
    check_status_lists_size(&lists(16, near)).unwrap();
    let e = check_status_lists_size(&lists(17, near)).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), ("too_large", "/statusLists"));
    // Round 14 F14-11: a non-object is trust_input_invalid.
    assert_eq!(
        check_status_lists_size(&json!([])).unwrap_err().code,
        "trust_input_invalid"
    );
}

/// Round 13 F13-11: a mark may list 4096 hosts; the 4097th is
/// `list_too_long`. A name the client knows only some addresses of is marked
/// `addressesUnknown`, beside `ipRange` entries with the same reason, and
/// the builder keeps both.
#[test]
fn r13_shared_hosts_and_partly_known_addresses() {
    assert_eq!(crate::engagement::names::MAX_SHARED_HOSTS, 4096);
    let marked = |n: usize| {
        let hosts: Vec<String> = (0..n).map(|i| format!("h{i:04}.example.com")).collect();
        let mut r = u1();
        set(
            &mut r,
            &p("/hardDeny/0/target/sharedAddress/hosts"),
            json!(hosts),
        );
        r
    };
    built(&marked(4096));
    assert_eq!(
        refused(&marked(4097)),
        ("list_too_long", p("/hardDeny/0/target/sharedAddress/hosts"))
    );
    let r = with_deny(json!([
        {"target": domain("ehr.example.com", "name_and_subdomains"), "reason": "EHR",
         "addressesUnknown": true},
        {"target": "10.48.0.0/24", "reason": "EHR"}
    ]));
    let b = built(&r);
    assert_eq!(
        b.grant["credentialSubject"]["engagement"]["hardDeny"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let r = with_deny(json!([deny(
        domain("ehr.example.com", "exact_only"),
        "EHR"
    )]));
    let e = build_grant(&r).unwrap_err();
    assert_eq!(e.code, "missing_entry_addresses");
    assert!(
        e.detail.contains("If you know only some of the addresses"),
        "{}",
        e.detail
    );
}

/// Round 14 F14-9 (conformance L1): times written with an all-zero
/// fraction build to the same bytes as U1, each reported as
/// `converted_to_utc`; in a grant they are `not_canonical`. A non-zero
/// fraction is still refused, and a fraction on a local time with no offset
/// is `time_invalid`.
#[test]
fn r14_zero_fractions_build_as_whole_seconds() {
    let mut r = u1();
    // JavaScript's toISOString writes milliseconds with Z.
    set(&mut r, "/validFrom", json!("2027-03-08T14:00:00.000Z"));
    // .NET's round-trip format writes seven digits.
    set(
        &mut r,
        "/validUntil",
        json!("2027-03-19T17:00:00.0000000-04:00"),
    );
    set(
        &mut r,
        &p("/window/start"),
        json!("2027-03-08T09:00:00.000-05:00"),
    );
    set(
        &mut r,
        &p("/window/end"),
        json!("2027-03-19T17:00:00.000000000-04:00"),
    );
    let b = built(&r);
    assert_eq!(b.grant, u1_grant());
    for path in [
        "/validFrom".to_string(),
        "/validUntil".to_string(),
        p("/window/start"),
        p("/window/end"),
    ] {
        assert!(
            has_rewrite(&b.report, "converted_to_utc", &path),
            "{path}: {:?}",
            b.report.rewrites
        );
    }
    // The validator wants the canonical form.
    let mut g = u1_grant();
    set(&mut g, "/validFrom", json!("2027-03-08T14:00:00.000Z"));
    assert_eq!(invalid(&g), ("not_canonical", "/validFrom".into()));
    let mut g = u1_grant();
    set(&mut g, &p("/window/start"), json!("2027-03-08T14:00:00.0Z"));
    assert_eq!(invalid(&g), ("not_canonical", p("/window/start")));
    // A non-zero fraction is refused in both stages.
    let mut r = u1();
    set(&mut r, "/validFrom", json!("2027-03-08T14:00:00.001Z"));
    assert_eq!(
        refused(&r),
        ("time_fraction_not_allowed", "/validFrom".into())
    );
    let mut g = u1_grant();
    set(&mut g, "/validFrom", json!("2027-03-08T14:00:00.5Z"));
    assert_eq!(
        invalid(&g),
        ("time_fraction_not_allowed", "/validFrom".into())
    );
    // pandas writes UTC with no Z: never read as local time.
    let mut r = u1();
    set(&mut r, "/validFrom", json!("2027-03-08T14:00:00.000"));
    assert_eq!(refused(&r), ("time_invalid", "/validFrom".into()));
    // A delegation matrix's effectiveFrom reads the same way.
    let ef = p("/authorization/delegationMatrix/effectiveFrom");
    let mut r = u1();
    set(
        &mut r,
        &p("/authorization/delegationMatrix"),
        json!({
            "matrixId": "dm-1", "version": "3", "effectiveFrom": "2027-03-01T09:00:00.000-05:00",
            "approvalReference": "Board minute 12", "roleBindingReference": "rb/7"
        }),
    );
    let b = built(&r);
    assert_eq!(b_at(&r, &ef), "2027-03-01T14:00:00Z");
    assert!(has_rewrite(&b.report, "converted_to_utc", &ef));
}

/// Round 14 F14-7 (bypass L3): a mark on an entry with `addressesUnknown`
/// has nothing to bound its blocks, and the note's detail says so.
#[test]
fn r14_mark_detail_with_addresses_unknown() {
    let shared = |b: &Built| {
        b.report
            .notes
            .iter()
            .find(|n| n.code == "shared_address_deny")
            .unwrap()
            .detail
            .clone()
    };
    let known = shared(&built(&u1()));
    assert!(!known.contains("nothing bounds"), "{known}");
    let mut r = u1();
    remove(&mut r, &p("/hardDeny/0/addresses"));
    set(&mut r, &p("/hardDeny/0/addressesUnknown"), json!(true));
    set(
        &mut r,
        &p("/hardDeny/0/target/sharedAddress/addresses"),
        json!(["198.51.100.0/24"]),
    );
    let d = shared(&built(&r));
    assert!(
        d.contains("hosts api.example.com share 198.51.100.0/24 with this denied name")
            && d.ends_with(
                "; nothing bounds these blocks, because this entry lists no addresses: list only \
                 the addresses these hosts share with the denied name"
            ),
        "{d}"
    );
}

/// Round 14 F14-11 (canon R14-4): a `statusLists` that is not an object is
/// `trust_input_invalid` at `/statusLists`; every path is the request's.
#[test]
fn r14_status_lists_shape() {
    for lists in [json!([]), json!("x"), json!(null), json!(1), json!(true)] {
        let e = check_status_lists_size(&lists).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            ("trust_input_invalid", "/statusLists"),
            "{lists}"
        );
        assert!(e.detail.contains("statusLists"), "{}", e.detail);
    }
    check_status_lists_size(&json!({})).unwrap();
}

/// Round 14 F14-19 (conformance L6): a deny cell written with a port or a
/// scheme keeps its family's code at the string's path, with a detail that
/// says to write the host name alone.
#[test]
fn r14_deny_cell_with_scheme_or_port() {
    for (cell, code) in [
        ("edi.partnerco.example:443", "address_invalid"),
        ("https://edi.partnerco.example", "prefix_invalid"),
    ] {
        let mut r = u1();
        set(&mut r, &p("/hardDeny/1/target"), json!(cell));
        let e = build_grant(&r).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            (code, p("/hardDeny/1/target").as_str()),
            "{cell}"
        );
        assert_eq!(
            e.detail,
            "write the host name alone, with no scheme, port or path: edi.partnerco.example"
        );
    }
    // The same in targets.assets.
    let mut r = u1();
    set(&mut r, &p("/targets/services"), tcp(&["443"]));
    set(
        &mut r,
        &p("/targets/assets/1"),
        json!("api.example.com:443"),
    );
    let e = build_grant(&r).unwrap_err();
    assert_eq!(e.code, "address_invalid");
    assert!(e.detail.contains("host name alone"), "{}", e.detail);
}

/// Round 14 F14-13 (canon R14-6): verification reads a proof's `created`
/// with the core's grammar, so `-00:00` names the same instant as `Z`.
/// Round 15 F15-6 (canon L4): `prepareSigning` and `signGrant` read their
/// `created` option as the validator reads a grant time, so a proof carries
/// one form. A non-zero fraction is `time_fraction_not_allowed`; any other
/// spelling but `Z` and whole seconds, `.000Z` and an offset included, is
/// `not_canonical`, each at `/proof/created`.
#[test]
fn r15_created_option_is_read_as_a_grant_time() {
    let g = u1_grant();
    let did = did_of(&CLIENT_SEED);
    let vm = vm_of(&did);
    for (created, code) in [
        ("2026-04-17T12:00:00.000Z", "not_canonical"),
        ("2026-04-17T17:30:00+05:30", "not_canonical"),
        ("2026-04-17T12:00:00.5Z", "time_fraction_not_allowed"),
    ] {
        let e = prepare_signing(&g, &vm, created).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            (code, "/proof/created"),
            "prepareSigning {created}"
        );
        let mut seed = CLIENT_SEED;
        let e = sign_grant(&g, &mut seed, &SignOptions::new(&vm, created)).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            (code, "/proof/created"),
            "signGrant {created}"
        );
        assert_eq!(seed, [0u8; 32], "wiped on refusal");
    }
    // The one form is taken by both, and they agree.
    let prepared = prepare_signing(&g, &vm, "2026-04-17T12:00:00Z").unwrap();
    assert_eq!(prepared["proof"]["created"], "2026-04-17T12:00:00Z");
    let mut seed = CLIENT_SEED;
    let signed = sign_grant(
        &g,
        &mut seed,
        &SignOptions::new(&vm, "2026-04-17T12:00:00Z"),
    )
    .unwrap();
    assert_eq!(signed["proof"]["created"], "2026-04-17T12:00:00Z");
}

/// `signGrant` writes `created` in the grant-time form: `Z`, whole seconds.
#[test]
fn r14_proof_created_is_read_with_the_core_grammar() {
    let b = built(&u1());
    let did = did_of(&CLIENT_SEED);
    let created_ns = |t: &str| crate::time::parse_protocol_time_ns(t).unwrap();
    // signGrant refuses every other spelling.
    for (created, code) in [
        ("2026-04-17T12:00:00-00:00", "time_offset_unknown"),
        ("2026-04-17T12:00:00+00:00", "not_canonical"),
        ("2026-04-17T12:00:00.000Z", "not_canonical"),
        ("2026-04-17T12:00:00.5Z", "time_fraction_not_allowed"),
    ] {
        let mut seed = CLIENT_SEED;
        let e = sign_grant(
            &b.grant,
            &mut seed,
            &SignOptions::new(&vm_of(&did), created),
        )
        .unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            (code, "/proof/created"),
            "{created}"
        );
    }
    // The same proof bytes with created -00:00 verify, as the instant with
    // Z. The proof is made with the core's own signer: created is covered
    // by the signature, so it is set before signing.
    let mut seed = CLIENT_SEED;
    let signed = sign_grant(
        &b.grant,
        &mut seed,
        &SignOptions::new(&vm_of(&did), "2026-04-17T12:00:00Z"),
    )
    .unwrap();
    let keys = IssuerKeys::default();
    let at = created_ns("2026-04-17T12:00:00Z");
    verify_grant(&signed, &keys, at, 0).unwrap();
    let mut changed = signed.clone();
    changed["proof"]["created"] = json!("2026-04-17T12:00:00-00:00");
    // Changing created breaks the signature, so only the time checks are
    // asked here: the created check reads it as 12:00:00Z, not in the
    // future at that instant, and the signature check then fails.
    let e = verify_grant(&changed, &keys, at, 0).unwrap_err();
    assert_eq!(e.code, "proof_invalid", "{e}");
    assert_ne!(e.path, "/proof/created", "{e}");
    // One nanosecond before it, with no skew, it is in the future.
    let e = verify_grant(&changed, &keys, at - 1, 0).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("proof_created_in_future", "/proof/created")
    );
}

/// Round 17 F17-13 (conformance L2): `engagementModel` names APTS SE-017's
/// models, so a client running a continuous test signs the true one. Each of
/// the four builds and validates as written; any other value, SE-017's
/// "scheduled recurring" spelled out included, is `engagement_model_unknown`.
#[test]
fn r17_engagement_models() {
    for model in ["one_time", "recurring", "continuous", "triggered"] {
        let mut r = u1();
        set(&mut r, &p("/engagementModel"), json!(model));
        let b = built(&r);
        assert_eq!(b.grant.pointer(&p("/engagementModel")), Some(&json!(model)));
        validate_grant(&b.grant).unwrap_or_else(|e| panic!("{model}: {e}"));
    }
    for model in ["scheduled_recurring", "Continuous", "continuous ", ""] {
        let mut r = u1();
        set(&mut r, &p("/engagementModel"), json!(model));
        let e = build_grant(&r).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            ("engagement_model_unknown", p("/engagementModel").as_str()),
            "{model:?}"
        );
        assert_eq!(
            e.detail,
            "engagementModel is one_time, recurring, continuous or triggered"
        );
        let mut g = u1_grant();
        set(&mut g, &p("/engagementModel"), json!(model));
        assert_eq!(invalid(&g).0, "engagement_model_unknown", "{model:?}");
    }
}

/// Round 17 F17-11 (canon L6): each proof check runs over every proof, in
/// proof order, before the next check starts. So a bad `proofPurpose` on
/// proof 1 is found before a bad `verificationMethod` on proof 0. `created`
/// unreadable and `created` in the future are one check, judged proof by
/// proof.
#[test]
fn r17_proof_checks_run_over_every_proof_in_turn() {
    let b = built(&u1());
    let did = did_of(&CLIENT_SEED);
    let mut seed = CLIENT_SEED;
    let signed = sign_grant(
        &b.grant,
        &mut seed,
        &SignOptions::new(&vm_of(&did), "2026-04-17T12:00:00Z"),
    )
    .unwrap();
    let one = signed["proof"].clone();
    let keys = IssuerKeys::default();
    let at = crate::time::parse_protocol_time_ns("2026-04-17T12:00:00Z").unwrap();
    let two = |first: (&str, Value), second: (&str, Value)| {
        let mut g = signed.clone();
        let (mut p0, mut p1) = (one.clone(), one.clone());
        p0[first.0] = first.1;
        p1[second.0] = second.1;
        g["proof"] = json!([p0, p1]);
        let e = verify_grant(&g, &keys, at, 0).unwrap_err();
        (e.code, e.path)
    };
    assert_eq!(
        two(
            ("verificationMethod", json!("did:key:z6MkOther#z6MkOther")),
            ("proofPurpose", json!("authentication")),
        ),
        ("proof_purpose_invalid", "/proof/1/proofPurpose".to_string())
    );
    assert_eq!(
        two(
            ("created", json!("2026-04-17T12:00:01Z")),
            ("created", json!("yesterday")),
        ),
        ("proof_created_in_future", "/proof/0/created".to_string())
    );
    assert_eq!(
        two(
            ("created", json!("yesterday")),
            ("created", json!("2026-04-17T12:00:01Z")),
        ),
        ("proof_invalid", "/proof/0/created".to_string())
    );
    assert_eq!(
        two(
            ("expires", json!("2027-01-01T00:00:00Z")),
            ("created", json!("2026-04-17T12:00:01Z")),
        ),
        ("proof_created_in_future", "/proof/1/created".to_string())
    );
}

// -----------------------------------------------------------------------------
// Round 19
// -----------------------------------------------------------------------------

/// F19-2: an allow-block refusal on a block the aggregation formed names the
/// first written selector that formed it, and the detail names the written
/// blocks. 192.0.0.0/3 alone touches no forbidden range.
#[test]
fn r19_2_every_allow_block_refusal_names_the_written_blocks() {
    let mut r = u1();
    set(
        &mut r,
        &p("/targets/assets"),
        json!([
            with(range("192.0.0.0/3"), "services", tcp(&["443"])),
            with(range("224.0.0.0/3"), "services", tcp(&["443"])),
        ]),
    );
    let e = build_grant(&r).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("address_range_forbidden", p("/targets/assets/0").as_str())
    );
    assert!(
        e.detail.contains("192.0.0.0/2 overlaps 224.0.0.0/4")
            && e.detail
                .ends_with("; the written blocks 192.0.0.0/3 and 224.0.0.0/3 form 192.0.0.0/2"),
        "{}",
        e.detail
    );
    assert!(!e.detail.contains("acknowledging"), "{}", e.detail);
    // Written as one block, the detail is the plain one.
    set(
        &mut r,
        &p("/targets/assets"),
        json!([with(range("192.0.0.0/2"), "services", tcp(&["443"]))]),
    );
    let e = build_grant(&r).unwrap_err();
    assert_eq!(e.code, "address_range_forbidden");
    assert!(!e.detail.contains("written block"), "{}", e.detail);
    // Written in the other order, the path names the first written selector
    // in request order that formed the block.
    set(
        &mut r,
        &p("/targets/assets"),
        json!([
            with(range("224.0.0.0/3"), "services", tcp(&["443"])),
            with(range("192.0.0.0/3"), "services", tcp(&["443"])),
        ]),
    );
    let e = build_grant(&r).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        ("address_range_forbidden", p("/targets/assets/0").as_str())
    );
    assert!(
        e.detail
            .ends_with("; the written blocks 192.0.0.0/3 and 224.0.0.0/3 form 192.0.0.0/2"),
        "{}",
        e.detail
    );
}

/// F19-3: a record-layer refusal has no chain index, and its JSON form
/// carries `index` only when it is set.
#[test]
fn r19_3_refusal_index() {
    let mut r = u1();
    set(&mut r, &p("/engagementModel"), json!("weekly"));
    let e = build_grant(&r).unwrap_err();
    assert_eq!(e.index, None);
    assert!(e.to_json().get("index").is_none(), "{}", e.to_json());
    assert_eq!(e.to_json()["documentId"], json!(r["id"]));
    let e = GrantRefusal {
        index: Some(1),
        ..e
    };
    let j = e.to_json();
    assert_eq!(j["index"], json!(1));
    assert_eq!(j["code"], json!(e.code));
    assert_eq!(j["documentId"], json!(r["id"]));
    let e = validate_grant(&json!({})).unwrap_err();
    assert_eq!((e.index, e.document_id), (None, None));
}
