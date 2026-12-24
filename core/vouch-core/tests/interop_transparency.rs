//! The public log: signed tree heads, inclusion and consistency, through the
//! accountability entry (`vouch_accountability_rules`) and the Rust calls.
//!
//! The reference is `vouch/accountability/transparency.py`. A head that
//! Python signed verifies here, and the core signs the same head byte for
//! byte. The tests then attack each check: another key, another issuer, a
//! changed head, a bad proof step, a place outside the log, a log that shrank
//! and two heads that disagree.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use vouch_core::accountability_json::rules_json;
use vouch_core::data_integrity::{self, BuildProofOptions};
use vouch_core::jcs::canonicalize_to_string;
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::merkle::{self, Hash};
use vouch_core::transparency::{
    self, REASON_CONSISTENCY_FAILED, REASON_INCLUSION_FAILED, REASON_INVALID_STH,
    REASON_STH_MISMATCH, REASON_TREE_SHRANK,
};
use vouch_core::verification_method::ed25519_method;

const CREATED: &str = "2026-12-24T10:00:00Z";

/// A log key: its seed, DID, verification method and public key in base64.
struct Key {
    seed: [u8; 32],
    did: String,
    method: String,
    public: String,
}

fn key(first: u8) -> Key {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = first + i as u8;
    }
    let pair = Ed25519KeyPair::from_seed(&seed);
    let did = pair.did_key();
    Key {
        seed,
        method: ed25519_method(&did),
        did,
        public: STANDARD.encode(pair.public_key()),
    }
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn call(request: Value) -> Value {
    rules_json(&request).unwrap_or_else(|e| panic!("{request}: {e}"))
}

fn refused(request: Value) {
    assert!(rules_json(&request).is_err(), "{request} was not refused");
}

/// `n` entry digests, one per entry "tag-i".
fn digests(n: usize, tag: &str) -> Vec<String> {
    (0..n)
        .map(|i| merkle::encode_multibase(&Sha256::digest(format!("{tag}-{i}").as_bytes())))
        .collect()
}

fn signer(k: &Key) -> Value {
    json!({"did": k.did, "verificationMethod": k.method, "created": CREATED, "seed": b64(&k.seed)})
}

/// A head over `digests`, signed by `k`, as text.
fn head(k: &Key, digests: &[String], log_id: &str) -> String {
    let answer = call(json!({
        "fn": "signTreeHead", "digests": digests, "logId": log_id, "signer": signer(k),
    }));
    assert_eq!(answer["signed"], true);
    answer["document"].as_str().unwrap().to_string()
}

/// A head with any issuer, size and root, signed with `seed` under `method`,
/// with no check that they belong together.
fn forged_head(seed: &[u8; 32], issuer: &str, method: &str, size: u64, root: &Hash) -> String {
    let unsigned = transparency::unsigned_tree_head(
        issuer,
        "log-a",
        size,
        root,
        CREATED,
        "urn:uuid:00000000-0000-4000-8000-000000000009",
    );
    let signed =
        data_integrity::sign(&unsigned, seed, &BuildProofOptions::new(method, CREATED)).unwrap();
    serde_json::to_string(&signed).unwrap()
}

/// A head text with one change made after it was signed.
fn changed(text: &str, change: impl FnOnce(&mut Value)) -> String {
    let mut value: Value = serde_json::from_str(text).unwrap();
    change(&mut value);
    serde_json::to_string(&value).unwrap()
}

fn inclusion(digest: &str, index: Value, head: &str, proof: Value, k: &Key) -> Value {
    call(json!({
        "fn": "checkInclusion", "digest": digest, "index": index, "treeHead": head,
        "proof": proof, "logPublicKey": k.public,
    }))["reason"]
        .clone()
}

fn proof_for(digests: &[String], index: usize, size: usize) -> Value {
    call(json!({"fn": "inclusionProof", "digests": digests, "index": index, "treeSize": size}))
        ["proof"]
        .clone()
}

fn consistency(old: &str, new: &str, proof: Value, k: &Key) -> Value {
    call(json!({
        "fn": "checkConsistency", "oldHead": old, "newHead": new, "proof": proof,
        "logPublicKey": k.public,
    }))["reason"]
        .clone()
}

fn consistency_proof(digests: &[String], old_size: usize) -> Value {
    call(json!({"fn": "consistencyProof", "digests": digests, "oldSize": old_size}))["proof"]
        .clone()
}

// ---------------------------------------------------------------------------
// The same answers as the reference
// ---------------------------------------------------------------------------

/// Made by `vouch/accountability/transparency.py` with the seed 0..31, a
/// fixed clock and a log of five records `{"action": "charge-i", "n": i}`.
const PYTHON_HEAD: &str = r#"{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1"],"type":["VerifiableCredential","SignedTreeHead"],"id":"urn:uuid:00000000-0000-4000-8000-000000000001","issuer":"did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd","validFrom":"2026-12-24T10:00:00Z","credentialSubject":{"logId":"log-a","treeSize":5,"rootHash":"ulJDoziv-JsI0VacDB9-Mse2wutNfZskAprPKK9AyugY"},"proof":{"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1"],"type":"DataIntegrityProof","cryptosuite":"eddsa-jcs-2022","created":"2026-12-24T10:00:00Z","verificationMethod":"did:key:z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd#z6MkehRgf7yJbgaGfYsdoAsKdBPE3dj2CYhowQdcjqSJgvVd","proofPurpose":"assertionMethod","proofValue":"z4xbPsT8W8LruVhEH4G4H5wVXCLVdDDo51G9pG3Ndb74xsXp2NH2nXCfPD2HGyWBW2S9euyg5jTQvUBjfPQwDQtP"}}"#;
const PYTHON_DIGESTS: [&str; 5] = [
    "uAxkjpw8DBV2vktkva7mWJDhHmWy0SXfoqhqrpIyUdFs",
    "uFze-Bh7vNMtNZgK3KnaqK0MvolNqccENwCvZ7O2OPSc",
    "u56V37fxKvXRMyJP0mly9NFlmHL7EuLCXdXgwk9jxqgA",
    "uf1hfgBM5XoFs3oDEHMfMVSX7QsNKFlWDDbSocchpFy0",
    "uuwFZxA7d_qUAN6s5l2sr1AX4q1QN2KxGm8z0G-zjLKY",
];
const PYTHON_PROOF_3: [&str; 3] = [
    "uZULu0HTNtp8XxSD3VhVc6WqXASOUxBbXyA-n70H99js",
    "uvDudJoLx9LhV6H-sKIFP5RrDhEGwuzeVuEcuotRS4Ok",
    "uBczvdY_GXqKa11CjA7M7kRaqtxRYb1xVm5oVeHy-WwA",
];
const PYTHON_CONSISTENCY_2: [&str; 2] = [
    "ujL1Xim1Oan05j_45SKF9lD207CvUO-mBpkGRWDcn9t4",
    "uBczvdY_GXqKa11CjA7M7kRaqtxRYb1xVm5oVeHy-WwA",
];

#[test]
fn a_head_python_signed_verifies_and_the_core_signs_the_same() {
    let k = key(0);
    for (i, record) in PYTHON_DIGESTS.iter().enumerate() {
        let entry = json!({"action": format!("charge-{i}"), "n": i}).to_string();
        assert_eq!(
            call(json!({"fn": "entryDigest", "entry": entry}))["digest"],
            *record
        );
    }
    let checked = call(
        json!({"fn": "verifyTreeHead", "treeHead": PYTHON_HEAD, "logPublicKey": k.public, "logId": "log-a"}),
    );
    assert_eq!(
        checked,
        json!({
            "ok": true, "reason": null, "issuer": k.did, "logId": "log-a", "treeSize": 5,
            "rootHash": "ulJDoziv-JsI0VacDB9-Mse2wutNfZskAprPKK9AyugY",
        })
    );
    assert_eq!(
        call(json!({"fn": "logRoot", "digests": PYTHON_DIGESTS}))["rootHash"],
        checked["rootHash"]
    );
    let ours = call(json!({
        "fn": "signTreeHead", "digests": PYTHON_DIGESTS, "logId": "log-a", "signer": signer(&k),
        "credentialId": "urn:uuid:00000000-0000-4000-8000-000000000001",
    }));
    assert_eq!(ours["document"], PYTHON_HEAD);
    assert_eq!(
        proof_for(&PYTHON_DIGESTS.map(String::from), 3, 5),
        json!(PYTHON_PROOF_3)
    );
    assert_eq!(
        consistency_proof(&PYTHON_DIGESTS.map(String::from), 2),
        json!(PYTHON_CONSISTENCY_2)
    );
    assert_eq!(
        inclusion(
            PYTHON_DIGESTS[3],
            json!(3),
            PYTHON_HEAD,
            json!(PYTHON_PROOF_3),
            &k
        ),
        Value::Null
    );
}

#[test]
fn every_entry_of_every_log_is_included_at_its_place_only() {
    let k = key(0);
    for n in 1..=17 {
        let all = digests(n, "e");
        let head = head(&k, &all, "log-a");
        let checked = transparency::verify_tree_head_text(
            &head,
            &STANDARD.decode(&k.public).unwrap(),
            Some("log-a"),
        )
        .unwrap();
        assert_eq!(checked.tree_size, n as u64);
        for i in 0..n {
            let proof = proof_for(&all, i, n);
            assert_eq!(
                inclusion(&all[i], json!(i), &head, proof.clone(), &k),
                Value::Null,
                "{i} of {n}"
            );
            let digest = |d: &str| merkle::decode_hash(d).unwrap();
            assert!(transparency::inclusion_holds(
                &checked,
                &digest(&all[i]),
                i as u64,
                &proof
            ));
            // The same proof at any other place, or for another entry.
            for j in 0..n as u64 + 2 {
                if j != i as u64 {
                    assert!(
                        !transparency::inclusion_holds(&checked, &digest(&all[i]), j, &proof),
                        "{i} as {j} of {n}"
                    );
                }
            }
            for other in 0..n {
                if other != i {
                    assert!(!transparency::inclusion_holds(
                        &checked,
                        &digest(&all[other]),
                        i as u64,
                        &proof
                    ));
                }
            }
        }
        // One place outside the log, through the entry as well.
        let last = proof_for(&all, n - 1, n);
        assert_eq!(
            inclusion(&all[n - 1], json!(n), &head, last, &k),
            json!(REASON_INCLUSION_FAILED)
        );
    }
}

#[test]
fn every_older_head_starts_every_newer_head() {
    let k = key(0);
    let all = digests(19, "c");
    let heads: Vec<String> = (1..=19).map(|n| head(&k, &all[..n], "log-a")).collect();
    for new in 1..=19 {
        for old in 1..=new {
            let proof = consistency_proof(&all[..new], old);
            assert_eq!(
                consistency(&heads[old - 1], &heads[new - 1], proof.clone(), &k),
                Value::Null,
                "{old} to {new}"
            );
            if old < new {
                // The other way round, the log shrank.
                assert_eq!(
                    consistency(&heads[new - 1], &heads[old - 1], proof, &k),
                    json!(REASON_TREE_SHRANK)
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The head
// ---------------------------------------------------------------------------

#[test]
fn a_head_of_another_key_or_issuer_is_refused() {
    let (a, b) = (key(0), key(1));
    let all = digests(6, "k");
    let root = merkle::tree_hash(
        &all.iter()
            .map(|d| merkle::decode_hash(d).unwrap())
            .collect::<Vec<_>>(),
    );
    let proof = proof_for(&all, 2, 6);
    let good = head(&a, &all, "log-a");
    assert_eq!(
        inclusion(&all[2], json!(2), &good, proof.clone(), &a),
        Value::Null
    );
    // The right head, the wrong key.
    assert_eq!(
        inclusion(&all[2], json!(2), &good, proof.clone(), &b),
        json!(REASON_INVALID_STH)
    );
    // Signed with A's key, but it says B issued it and names B's key.
    let as_b = forged_head(&a.seed, &b.did, &b.method, 6, &root);
    assert_eq!(
        inclusion(&all[2], json!(2), &as_b, proof.clone(), &a),
        json!(REASON_INVALID_STH)
    );
    assert_eq!(
        inclusion(&all[2], json!(2), &as_b, proof.clone(), &b),
        json!(REASON_INVALID_STH)
    );
    // Signed with A's key, says B issued it, names A's key.
    let named_a = forged_head(&a.seed, &b.did, &a.method, 6, &root);
    assert_eq!(
        inclusion(&all[2], json!(2), &named_a, proof.clone(), &a),
        json!(REASON_INVALID_STH)
    );
    // A did:web log names its key by the key-1 slot; the reader's key decides.
    let web = "did:web:log.example";
    let web_head = forged_head(&a.seed, web, &format!("{web}#key-1"), 6, &root);
    assert_eq!(
        inclusion(&all[2], json!(2), &web_head, proof.clone(), &a),
        Value::Null
    );
    assert_eq!(
        inclusion(&all[2], json!(2), &web_head, proof.clone(), &b),
        json!(REASON_INVALID_STH)
    );
    let web_other = forged_head(&a.seed, web, "did:web:other.example#key-1", 6, &root);
    assert_eq!(
        inclusion(&all[2], json!(2), &web_other, proof, &a),
        json!(REASON_INVALID_STH)
    );
}

#[test]
fn a_head_changed_after_signing_is_refused() {
    let k = key(0);
    let all = digests(5, "h");
    let good = head(&k, &all, "log-a");
    let proof = proof_for(&all, 1, 5);
    let changes: Vec<Box<dyn Fn(&mut Value)>> = vec![
        Box::new(|h| h["credentialSubject"]["treeSize"] = json!(6)),
        Box::new(|h| {
            h["credentialSubject"]["rootHash"] = json!(merkle::encode_multibase(&[7u8; 32]))
        }),
        Box::new(|h| h["credentialSubject"]["logId"] = json!("log-b")),
        Box::new(|h| h["validFrom"] = json!("2027-01-01T00:00:00Z")),
        Box::new(|h| h["id"] = json!("urn:uuid:other")),
        Box::new(|h| h["type"] = json!(["VerifiableCredential"])),
        Box::new(|h| h["type"] = json!({"SignedTreeHead": 1})),
        Box::new(|h| h["issuer"] = json!(key(1).did)),
        Box::new(|h| {
            h.as_object_mut().unwrap().remove("proof");
        }),
        Box::new(|h| h["proof"]["proofPurpose"] = json!("authentication")),
        Box::new(|h| h["proof"]["proofValue"] = json!("z1111")),
        Box::new(|h| h["proof"] = json!([h["proof"].clone()])),
        Box::new(|h| {
            h.as_object_mut().unwrap().remove("credentialSubject");
        }),
    ];
    for (n, change) in changes.iter().enumerate() {
        let bent = changed(&good, |h| change(h));
        assert_eq!(
            inclusion(&all[1], json!(1), &bent, proof.clone(), &k),
            json!(REASON_INVALID_STH),
            "change {n}"
        );
        assert_eq!(
            call(json!({"fn": "verifyTreeHead", "treeHead": bent, "logPublicKey": k.public}))["ok"],
            false
        );
    }
}

#[test]
fn a_head_that_cannot_be_read_is_refused() {
    let k = key(0);
    let ok_root = merkle::encode_multibase(&[1u8; 32]);
    let empty_root = merkle::encode_multibase(&merkle::empty_tree_hash());
    let with_subject = |subject: Value| {
        let unsigned = json!({
            "@context": [transparency::VC_CONTEXT_V2, transparency::VOUCH_CONTEXT_V1],
            "type": ["VerifiableCredential", "SignedTreeHead"],
            "id": "urn:uuid:1", "issuer": k.did, "validFrom": CREATED,
            "credentialSubject": subject,
        });
        let signed = data_integrity::sign(
            &unsigned,
            &k.seed,
            &BuildProofOptions::new(&k.method, CREATED),
        )
        .unwrap();
        serde_json::to_string(&signed).unwrap()
    };
    let good = with_subject(json!({"logId": "l", "treeSize": 3, "rootHash": ok_root}));
    assert_eq!(
        call(json!({"fn": "verifyTreeHead", "treeHead": good, "logPublicKey": k.public}))["ok"],
        true
    );
    let empty = with_subject(json!({"logId": "l", "treeSize": 0, "rootHash": empty_root}));
    assert_eq!(
        call(json!({"fn": "verifyTreeHead", "treeHead": empty, "logPublicKey": k.public}))["ok"],
        true
    );
    let mut bad: Vec<String> = [
        json!({"logId": "l", "treeSize": true, "rootHash": ok_root}),
        json!({"logId": "l", "treeSize": -1, "rootHash": ok_root}),
        json!({"logId": "l", "treeSize": 1.5, "rootHash": ok_root}),
        json!({"logId": "l", "treeSize": 3.0, "rootHash": ok_root}),
        json!({"logId": "l", "treeSize": "3", "rootHash": ok_root}),
        json!({"logId": "l", "treeSize": (1u64 << 53) + 1, "rootHash": ok_root}),
        json!({"logId": "l", "treeSize": 3}),
        json!({"logId": "l", "treeSize": 3, "rootHash": ""}),
        json!({"logId": "l", "treeSize": 3, "rootHash": merkle::encode_multibase(&[1u8; 31])}),
        json!({"logId": "l", "treeSize": 3, "rootHash": format!("{ok_root}=")}),
        json!({"logId": "l", "treeSize": 0, "rootHash": ok_root}),
        json!({"logId": "", "treeSize": 3, "rootHash": ok_root}),
        json!({"logId": 5, "treeSize": 3, "rootHash": ok_root}),
        json!({"logId": null, "treeSize": 3, "rootHash": ok_root}),
        json!([1, 2]),
    ]
    .into_iter()
    .map(with_subject)
    .collect();
    // A name twice, and a whole number past 64 bits, in signed text.
    bad.push(good.replacen("\"treeSize\":3", "\"treeSize\":3,\"treeSize\":4", 1));
    bad.push(good.replacen("\"treeSize\":3", "\"treeSize\":100000000000000000003", 1));
    bad.extend(["x", "", "[]", "null", "{}", "{\"type\":\"SignedTreeHead\"}"].map(String::from));
    for text in bad {
        let answer =
            call(json!({"fn": "verifyTreeHead", "treeHead": text, "logPublicKey": k.public}));
        assert_eq!(
            answer,
            json!({"ok": false, "reason": REASON_INVALID_STH}),
            "{text}"
        );
        assert_eq!(
            inclusion(&ok_root, json!(0), &text, json!([]), &k),
            json!(REASON_INVALID_STH)
        );
    }
}

#[test]
fn the_log_a_reader_names_must_be_the_log_signed() {
    let k = key(0);
    let all = digests(4, "n");
    let head_a = head(&k, &all, "log-a");
    let head_b = head(&k, &all, "log-b");
    let proof = proof_for(&all, 0, 4);
    let ask = |head: &str, log_id: Value| {
        call(json!({
            "fn": "checkInclusion", "digest": all[0], "index": 0, "treeHead": head,
            "proof": proof, "logPublicKey": k.public, "logId": log_id,
        }))["reason"]
            .clone()
    };
    assert_eq!(ask(&head_a, json!("log-a")), Value::Null);
    assert_eq!(ask(&head_a, json!(null)), Value::Null);
    assert_eq!(ask(&head_b, json!("log-a")), json!(REASON_STH_MISMATCH));
    let verified = call(
        json!({"fn": "verifyTreeHead", "treeHead": head_b, "logPublicKey": k.public, "logId": "log-a"}),
    );
    assert_eq!(
        verified,
        json!({"ok": false, "reason": REASON_STH_MISMATCH})
    );
    // Two heads of two logs are never compared, even with the same tree.
    assert_eq!(
        consistency(&head_a, &head_b, json!([]), &k),
        json!(REASON_STH_MISMATCH)
    );
    // A key never stands for a wrong head: the signature comes first.
    assert_eq!(
        ask(
            &changed(&head_b, |h| h["credentialSubject"]["treeSize"] = json!(5)),
            json!("log-a")
        ),
        json!(REASON_INVALID_STH)
    );
}

// ---------------------------------------------------------------------------
// The proofs
// ---------------------------------------------------------------------------

#[test]
fn a_bad_proof_step_is_a_reason_never_an_error() {
    let k = key(0);
    let all = digests(9, "p");
    let head = head(&k, &all, "log-a");
    let proof = proof_for(&all, 4, 9);
    let first = proof[0].as_str().unwrap().to_string();
    let raw = merkle::decode_hash(&first).unwrap();
    for step in [
        json!(merkle::encode_multibase(&raw[..31])),
        json!(merkle::encode_multibase(&[raw.as_slice(), &[0]].concat())),
        json!(format!("{first}=")),
        json!(format!("{}!", &first[..43])),
        json!(format!("z{}", &first[1..])),
        json!(b64(&raw)),
        json!(""),
        json!(null),
        json!(5),
        json!([first]),
    ] {
        let mut bent = proof.clone();
        bent[0] = step.clone();
        assert_eq!(
            inclusion(&all[4], json!(4), &head, bent, &k),
            json!(REASON_INCLUSION_FAILED),
            "{step}"
        );
    }
    // A step more, a step less, two steps swapped.
    let mut long = proof.clone();
    long.as_array_mut().unwrap().push(json!(first));
    let mut short = proof.clone();
    short.as_array_mut().unwrap().pop();
    let mut swapped = proof.clone();
    swapped.as_array_mut().unwrap().swap(0, 1);
    for bent in [long, short, swapped, json!([])] {
        assert_eq!(
            inclusion(&all[4], json!(4), &head, bent, &k),
            json!(REASON_INCLUSION_FAILED)
        );
    }
    // A proof that is not a list is a request the rule cannot read.
    refused(json!({
        "fn": "checkInclusion", "digest": all[4], "index": 4, "treeHead": head,
        "proof": first, "logPublicKey": k.public,
    }));
}

#[test]
fn a_place_outside_the_log_fails() {
    let k = key(0);
    let all = digests(5, "o");
    let head = head(&k, &all, "log-a");
    let proof = proof_for(&all, 4, 5);
    for index in [
        json!(-1),
        json!(5),
        json!(6),
        json!(1u64 << 53),
        json!((1u64 << 53) + 1),
        json!(u64::MAX),
        json!(i64::MIN),
    ] {
        assert_eq!(
            inclusion(&all[4], index.clone(), &head, proof.clone(), &k),
            json!(REASON_INCLUSION_FAILED),
            "{index}"
        );
    }
    for index in [json!(4.0), json!("4"), json!(true), json!(null), json!([4])] {
        refused(json!({
            "fn": "checkInclusion", "digest": all[4], "index": index, "treeHead": head,
            "proof": proof, "logPublicKey": k.public,
        }));
    }
}

/// Two heads of one size with different roots: the log showed two trees.
/// That pair of signed heads is the evidence.
#[test]
fn two_heads_of_one_size_with_different_roots_fail() {
    let k = key(0);
    let ours = digests(7, "ours");
    let mut theirs = ours.clone();
    theirs[3] = digests(1, "theirs")[0].clone();
    let head_ours = head(&k, &ours, "log-a");
    let head_theirs = head(&k, &theirs, "log-a");
    assert_eq!(
        consistency(&head_ours, &head_theirs, json!([]), &k),
        json!(REASON_CONSISTENCY_FAILED)
    );
    assert_eq!(
        consistency(&head_ours, &head_ours, json!([]), &k),
        Value::Null
    );
    // A proof made for the other tree does not help.
    let older = head(&k, &ours[..4], "log-a");
    let theirs_proof = consistency_proof(&theirs, 4);
    assert_eq!(
        consistency(&older, &head_theirs, theirs_proof, &k),
        json!(REASON_CONSISTENCY_FAILED)
    );
    assert_eq!(
        consistency(&older, &head_ours, consistency_proof(&ours, 4), &k),
        Value::Null
    );
}

#[test]
fn an_empty_older_head_has_one_root() {
    let k = key(0);
    let all = digests(6, "z");
    let newer = head(&k, &all, "log-a");
    let empty = head(&k, &[], "log-a");
    assert_eq!(consistency(&empty, &newer, json!([]), &k), Value::Null);
    assert_eq!(
        consistency(&empty, &newer, json!([all[0]]), &k),
        json!(REASON_CONSISTENCY_FAILED)
    );
    let root = merkle::decode_hash(&all[0]).unwrap();
    let wrong_empty = forged_head(&k.seed, &k.did, &k.method, 0, &root);
    assert_eq!(
        consistency(&wrong_empty, &newer, json!([]), &k),
        json!(REASON_INVALID_STH)
    );
    assert_eq!(
        inclusion(&all[0], json!(0), &empty, json!([]), &k),
        json!(REASON_INCLUSION_FAILED)
    );
}

#[test]
fn a_bad_consistency_proof_fails() {
    let k = key(0);
    let all = digests(11, "b");
    let old = head(&k, &all[..6], "log-a");
    let new = head(&k, &all, "log-a");
    let proof = consistency_proof(&all, 6);
    assert_eq!(consistency(&old, &new, proof.clone(), &k), Value::Null);
    let items = proof.as_array().unwrap().clone();
    for i in 0..items.len() {
        let mut bent = items.clone();
        let mut raw = merkle::decode_hash(bent[i].as_str().unwrap()).unwrap();
        raw[5] ^= 4;
        bent[i] = json!(merkle::encode_multibase(&raw));
        assert_eq!(
            consistency(&old, &new, json!(bent), &k),
            json!(REASON_CONSISTENCY_FAILED)
        );
        let mut short = items.clone();
        short.remove(i);
        assert_eq!(
            consistency(&old, &new, json!(short), &k),
            json!(REASON_CONSISTENCY_FAILED)
        );
        let mut odd = items.clone();
        odd[i] = json!("u");
        assert_eq!(
            consistency(&old, &new, json!(odd), &k),
            json!(REASON_CONSISTENCY_FAILED)
        );
    }
    // Each head is checked: the wrong key, or one head from another signer.
    assert_eq!(
        consistency(&old, &new, proof.clone(), &key(1)),
        json!(REASON_INVALID_STH)
    );
    let other_signer = head(&key(1), &all, "log-a");
    assert_eq!(
        consistency(&old, &other_signer, proof.clone(), &k),
        json!(REASON_INVALID_STH)
    );
    refused(json!({"fn": "checkConsistency", "oldHead": old, "newHead": new, "proof": proof}));
    refused(
        json!({"fn": "checkConsistency", "oldHead": old, "newHead": new, "proof": "x", "logPublicKey": k.public}),
    );
}

// ---------------------------------------------------------------------------
// Entries, signing and requests
// ---------------------------------------------------------------------------

#[test]
fn an_entry_has_one_digest_in_each_form() {
    let digest = |request: Value| call(request)["digest"].as_str().unwrap().to_string();
    let one = digest(json!({"fn": "entryDigest", "entry": "{\"b\": 1, \"a\": [2, \"\u{e9}\"]}"}));
    let two = digest(json!({"fn": "entryDigest", "entry": "{\"a\":[2,\"\\u00e9\"],\"b\":1}"}));
    assert_eq!(one, two);
    let canonical = canonicalize_to_string(&json!({"a": [2, "\u{e9}"], "b": 1}));
    assert_eq!(
        digest(json!({"fn": "entryDigest", "entryText": canonical})),
        one
    );
    assert_eq!(
        digest(json!({"fn": "entryDigest", "entryBytes": b64(canonical.as_bytes())})),
        one
    );
    assert_eq!(
        merkle::decode_hash(&one).unwrap(),
        transparency::entry_digest(canonical.as_bytes())
    );
    // The same entry by its digest.
    let k = key(0);
    let mut all = digests(3, "d");
    all.push(one.clone());
    let head = head(&k, &all, "log-a");
    let proof = proof_for(&all, 3, 4);
    for form in [
        json!({"entry": "{\"a\":[2,\"\u{e9}\"],\"b\":1}"}),
        json!({"entryText": canonical}),
        json!({"entryBytes": b64(canonical.as_bytes())}),
        json!({"digest": one}),
    ] {
        let mut request = json!({"fn": "checkInclusion", "index": 3, "treeHead": head, "proof": proof, "logPublicKey": k.public});
        request
            .as_object_mut()
            .unwrap()
            .extend(form.as_object().unwrap().clone());
        assert_eq!(call(request)["reason"], Value::Null, "{form}");
    }
    for bad in [
        json!({"fn": "entryDigest"}),
        json!({"fn": "entryDigest", "entry": "{\"a\":1}", "entryText": "x"}),
        json!({"fn": "entryDigest", "entry": "[1]"}),
        json!({"fn": "entryDigest", "entry": "\"text\""}),
        json!({"fn": "entryDigest", "entry": "{\"a\":1,\"a\":2}"}),
        json!({"fn": "entryDigest", "entry": "{\"amount\":100000000000000000001}"}),
        json!({"fn": "entryDigest", "entry": "{\"a\":NaN}"}),
        json!({"fn": "entryDigest", "entry": "{"}),
        json!({"fn": "entryDigest", "entry": {"a": 1}}),
        json!({"fn": "entryDigest", "entryText": 5}),
        json!({"fn": "entryDigest", "entryBytes": "@@"}),
        json!({"fn": "entryDigest", "digest": one}),
    ] {
        refused(bad);
    }
}

#[test]
fn signing_a_head_checks_who_signs() {
    let (a, b) = (key(0), key(1));
    let all = digests(3, "s");
    let base = |signer: Value| json!({"fn": "signTreeHead", "digests": all, "logId": "log-a", "signer": signer});
    // The method names another DID, or the seed is not the did:key's key.
    refused(base(
        json!({"did": a.did, "verificationMethod": b.method, "created": CREATED, "seed": b64(&a.seed)}),
    ));
    refused(base(
        json!({"did": a.did, "verificationMethod": a.method, "created": CREATED, "seed": b64(&b.seed)}),
    ));
    refused(base(
        json!({"did": a.did, "verificationMethod": a.method, "created": "yesterday", "seed": b64(&a.seed)}),
    ));
    refused(base(
        json!({"did": a.did, "verificationMethod": a.method, "created": CREATED, "seed": b64(&a.seed[..31])}),
    ));
    refused(base(
        json!({"did": a.did, "verificationMethod": a.method, "created": CREATED, "seed": 5}),
    ));
    refused(base(
        json!({"did": a.did, "verificationMethod": a.method, "created": CREATED, "seed": null, "x": 1}),
    ));
    refused(base(
        json!({"did": "", "verificationMethod": a.method, "created": CREATED}),
    ));
    refused(base(json!("signer")));
    refused(json!({"fn": "signTreeHead", "digests": all, "logId": "", "signer": signer(&a)}));
    refused(json!({"fn": "signTreeHead", "digests": all, "signer": signer(&a)}));
    refused(
        json!({"fn": "signTreeHead", "digests": all, "logId": "l", "signer": signer(&a), "validFrom": "soon"}),
    );
    refused(json!({"fn": "signTreeHead", "digests": ["uAAA"], "logId": "l", "signer": signer(&a)}));
    // With no seed the head comes back unsigned, for a key held elsewhere.
    let unsigned = call(base(
        json!({"did": a.did, "verificationMethod": a.method, "created": CREATED, "seed": null}),
    ));
    assert_eq!(unsigned["signed"], false);
    let document: Value = serde_json::from_str(unsigned["document"].as_str().unwrap()).unwrap();
    assert!(document.get("proof").is_none());
    assert!(document["id"].as_str().unwrap().starts_with("urn:uuid:"));
    assert_eq!(document["validFrom"], CREATED);
    assert_eq!(
        call(
            json!({"fn": "verifyTreeHead", "treeHead": unsigned["document"], "logPublicKey": a.public})
        )["ok"],
        false
    );
    // A signed head holds the key's public half only.
    let signed = head(&a, &all, "log-a");
    assert!(!signed.contains(&b64(&a.seed)));
    let later = call(
        json!({"fn": "signTreeHead", "digests": all, "logId": "l", "signer": signer(&a), "validFrom": "2026-12-25T00:00:00Z"}),
    );
    let later: Value = serde_json::from_str(later["document"].as_str().unwrap()).unwrap();
    assert_eq!(later["validFrom"], "2026-12-25T00:00:00Z");
    assert_eq!(later["proof"]["created"], CREATED);
}

#[test]
fn a_check_without_a_usable_key_never_says_yes() {
    let k = key(0);
    let all = digests(2, "q");
    let head = head(&k, &all, "log-a");
    let proof = proof_for(&all, 0, 2);
    let ask = |key: Option<Value>| {
        let mut request = json!({"fn": "checkInclusion", "digest": all[0], "index": 0, "treeHead": head, "proof": proof});
        let mut verify = json!({"fn": "verifyTreeHead", "treeHead": head});
        if let Some(key) = key {
            request["logPublicKey"] = key.clone();
            verify["logPublicKey"] = key;
        }
        (request, verify)
    };
    for key in [None, Some(json!(null))] {
        let (request, verify) = ask(key);
        refused(request);
        refused(verify);
    }
    // A key that cannot be used checks nothing: the answer is no.
    for key in [
        json!(""),
        json!(b64(&[1u8; 31])),
        json!(b64(&[0u8; 32])),
        json!(key(0).did),
        json!(5),
    ] {
        let (request, verify) = ask(Some(key.clone()));
        let included = call(request);
        assert_eq!(
            included,
            json!({"reason": "invalid_signed_tree_head"}),
            "{key}"
        );
        assert_eq!(call(verify)["ok"], json!(false), "{key}");
    }
}

#[test]
fn a_request_the_rule_cannot_read_is_an_error() {
    let k = key(0);
    let all = digests(4, "r");
    let head = head(&k, &all, "log-a");
    for bad in [
        json!({"fn": "logRoot"}),
        json!({"fn": "logRoot", "digests": "x"}),
        json!({"fn": "logRoot", "digests": ["u"]}),
        json!({"fn": "logRoot", "digests": all, "extra": 1}),
        json!({"fn": "inclusionProof", "digests": all}),
        json!({"fn": "inclusionProof", "digests": all, "index": 4}),
        json!({"fn": "inclusionProof", "digests": all, "index": 2, "treeSize": 2}),
        json!({"fn": "inclusionProof", "digests": all, "index": 0, "treeSize": 0}),
        json!({"fn": "inclusionProof", "digests": all, "index": 0, "treeSize": 5}),
        json!({"fn": "inclusionProof", "digests": [], "index": 0}),
        json!({"fn": "inclusionProof", "digests": all, "index": -1}),
        json!({"fn": "consistencyProof", "digests": all, "oldSize": 0}),
        json!({"fn": "consistencyProof", "digests": all, "oldSize": 5}),
        json!({"fn": "consistencyProof", "digests": all}),
        json!({"fn": "verifyTreeHead", "treeHead": serde_json::from_str::<Value>(&head).unwrap(), "logPublicKey": k.public}),
        json!({"fn": "verifyTreeHead", "treeHead": head, "logPublicKey": k.public, "logId": 5}),
        json!({"fn": "verifyTreeHead", "treeHead": head, "logPublicKey": k.public, "logId": ""}),
        json!({"fn": "checkInclusion", "index": 0, "treeHead": head, "proof": [], "logPublicKey": k.public}),
        json!({"fn": "checkInclusion", "digest": "uAAA", "index": 0, "treeHead": head, "proof": [], "logPublicKey": k.public}),
        json!({"fn": "checkInclusion", "digest": all[0], "entryText": "x", "index": 0, "treeHead": head, "proof": [], "logPublicKey": k.public}),
        json!({"fn": "checkConsistency", "oldHead": head, "proof": [], "logPublicKey": k.public}),
    ] {
        refused(bad);
    }
    assert_eq!(
        call(json!({"fn": "logRoot", "digests": []})),
        json!({"rootHash": merkle::encode_multibase(&merkle::empty_tree_hash()), "treeSize": 0})
    );
}

/// Whether an answer holds a yes a wrapper could act on.
fn says_yes(answer: &Value) -> bool {
    answer.get("ok") == Some(&json!(true)) || answer.get("reason") == Some(&Value::Null)
}

#[test]
fn a_rule_with_nothing_to_work_on_never_says_yes() {
    let rules: [(&str, &[&str]); 10] = [
        ("entryDigest", &["entry", "entryText", "entryBytes"]),
        ("logRoot", &["digests"]),
        ("inclusionProof", &["digests", "index", "treeSize"]),
        ("consistencyProof", &["digests", "oldSize"]),
        (
            "signTreeHead",
            &["digests", "logId", "signer", "validFrom", "credentialId"],
        ),
        ("verifyTreeHead", &["treeHead", "logPublicKey", "logId"]),
        (
            "checkInclusion",
            &[
                "digest",
                "index",
                "treeHead",
                "proof",
                "logPublicKey",
                "logId",
            ],
        ),
        (
            "checkConsistency",
            &["oldHead", "newHead", "proof", "logPublicKey", "logId"],
        ),
        ("merkleTree", &["leaves", "index"]),
        ("verifyMerkleProof", &["leaf", "proof", "root", "treeSize"]),
    ];
    let odd = [
        json!(null),
        json!(true),
        json!(0),
        json!(1),
        json!([]),
        json!({}),
        json!(""),
        json!("x"),
        json!(["x"]),
    ];
    for (name, members) in rules {
        assert!(rules_json(&json!({ "fn": name })).is_err(), "{name}");
        for value in &odd {
            let mut request = json!({ "fn": name });
            for member in members {
                request[*member] = value.clone();
            }
            if let Ok(answer) = rules_json(&request) {
                assert!(!says_yes(&answer), "{request} got {answer}");
            }
            let stray = json!({ "fn": name, "ok": value, "valid": value });
            assert!(rules_json(&stray).is_err(), "{stray}");
        }
    }
}

// ---------------------------------------------------------------------------
// The random match with the reference
// ---------------------------------------------------------------------------

/// Whether an answer says yes.
fn core_yes(kind: &str, answer: &Value) -> bool {
    match kind {
        "verifyMerkleProof" => answer["ok"] == json!(true),
        _ => answer.get("reason") == Some(&Value::Null),
    }
}

fn python_yes(kind: &str, python: &Value) -> bool {
    match kind {
        "verifyMerkleProof" => python.get("value") == Some(&json!(true)),
        _ => python.get("value") == Some(&Value::Null),
    }
}

/// Cases made by a script that runs the Python reference on random inputs:
/// the file named by `VOUCH_TRANSPARENCY_CASES`. Every root, proof, digest
/// and head must be the same. Every yes of the core must be a yes of Python
/// too, and every honest case must pass both.
#[test]
#[ignore = "needs VOUCH_TRANSPARENCY_CASES, a file of cases from the Python reference"]
fn the_core_matches_the_reference_on_random_cases() {
    let path = std::env::var("VOUCH_TRANSPARENCY_CASES").expect("VOUCH_TRANSPARENCY_CASES");
    let cases: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut stricter: std::collections::BTreeMap<String, usize> = Default::default();
    let mut same = 0usize;
    for case in &cases {
        let kind = case["kind"].as_str().unwrap();
        let request = &case["request"];
        let python = &case["python"];
        let answer = rules_json(request);
        match kind {
            "actionRoot" | "rootFromLeafHashes" | "merkleProof" | "logRoot" | "inclusionProof"
            | "consistencyProof" => {
                assert_eq!(&answer.unwrap(), python, "{kind}: {request}");
            }
            "entryDigest" => match python.get("value") {
                Some(digest) => assert_eq!(&answer.unwrap()["digest"], digest, "{request}"),
                None => assert!(answer.is_err(), "{request}"),
            },
            "entryDigestBig" => {
                assert!(answer.is_err(), "{request}");
                *stricter
                    .entry("entryDigest past 64 bits".into())
                    .or_default() += 1;
            }
            "signTreeHead" => {
                let ours: Value =
                    serde_json::from_str(answer.unwrap()["document"].as_str().unwrap()).unwrap();
                assert_eq!(
                    canonicalize_to_string(&ours),
                    canonicalize_to_string(&python["document"])
                );
                assert_eq!(
                    serde_json::to_string(&ours).unwrap(),
                    serde_json::to_string(&python["document"]).unwrap()
                );
            }
            _ => {
                let answer = answer.unwrap_or_else(|e| panic!("{kind}: {e}: {request}"));
                let (ours, theirs) = (core_yes(kind, &answer), python_yes(kind, python));
                assert!(
                    !ours || theirs,
                    "the core said yes where Python said no: {kind} {request} {python}"
                );
                if case["honest"] == json!(true) {
                    assert!(
                        ours && theirs,
                        "an honest case failed: {kind} {request} {answer} {python}"
                    );
                }
                if theirs && !ours {
                    let why = answer.get("reason").cloned().unwrap_or(json!("invalid"));
                    *stricter.entry(format!("{kind}: {why}")).or_default() += 1;
                } else {
                    same += 1;
                }
            }
        }
    }
    println!(
        "{} cases, {same} verdicts the same, stricter than Python: {stricter:?}",
        cases.len()
    );
    assert!(cases.len() > 1000);
}
