//! The kernel rule set and the key scan of the tool rules, against the
//! Python reference.
//!
//! `test-vectors/kernel-rules/vectors.json` pins the rule sets: every
//! language must give the same rule set, canonical text and digest, refuse
//! the same scopes, and answer the same on narrower rule sets.
//!
//! Two more tests compare this core with Python over many random inputs.
//! They are ignored by default. Run them with `--ignored` and name a file
//! of cases Python wrote; without the file they fail. The files are
//! `VOUCH_KERNEL_RULES_CASES` (one JSON object per line: `scope` or
//! `grant` text and Python's `answer`, with `chainBreaker` when the scope is
//! one grant of a chain whose breaker another grant turns on, or `child`, `parent` and Python's
//! `answer`) and
//! `VOUCH_KEY_SCAN_CASES` (one per line: `text`, the planted `keys`, and
//! Python's `findings` or its `error`).

#![cfg(feature = "std")]

use std::io::BufRead;

use serde_json::{json, Value};
use vouch_core::tool_rules::rules_json;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/kernel-rules/vectors.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn compile(scope: &Value) -> Value {
    rules_json(&json!({"fn": "kernelRules", "scope": scope})).unwrap()
}

/// A vector case compiled as the case says: alone, or as one grant of a
/// chain whose breaker another grant turns on (`chainBreaker`).
fn compile_case(case: &Value) -> Value {
    if case["chainBreaker"] == true {
        rules_json(&json!({"fn": "kernelRules", "scope": case["scope"], "chainBreaker": true}))
            .unwrap()
    } else {
        compile(&case["scope"])
    }
}

#[test]
fn compile_cases_give_the_same_rule_set_and_digest() {
    let v = vectors();
    let cases = v["compile"].as_array().unwrap();
    assert!(cases.len() >= 7);
    for case in cases {
        let out = compile_case(case);
        assert_eq!(out["ruleSet"], case["ruleSet"], "{}", case["name"]);
        assert_eq!(out["canonical"], case["canonical"], "{}", case["name"]);
        assert_eq!(out["digest"], case["digest"], "{}", case["name"]);
        assert_eq!(out["ruleSet"]["profile"], v["profile"]);
    }
}

#[test]
fn refuse_cases_are_refused() {
    let v = vectors();
    let cases = v["refuse"].as_array().unwrap();
    assert!(cases.len() >= 31);
    for case in cases {
        let out = compile_case(case);
        assert!(out["refused"].is_string(), "{}", case["name"]);
        assert!(out.get("ruleSet").is_none(), "{}", case["name"]);
    }
}

#[test]
fn narrower_cases_answer_the_same() {
    let v = vectors();
    let cases = v["narrower"].as_array().unwrap();
    assert!(cases.len() >= 17);
    for case in cases {
        let ok = case["ok"].as_bool().unwrap();
        // Both as scopes, and both as rule sets.
        let parent_set = compile(&case["parent"])["ruleSet"].clone();
        let child_set = compile(&case["child"])["ruleSet"].clone();
        for (child, parent) in [
            (case["child"].clone(), case["parent"].clone()),
            (child_set, parent_set),
        ] {
            let out =
                rules_json(&json!({"fn": "kernelNarrower", "child": child, "parent": parent}))
                    .unwrap();
            assert_eq!(out["narrower"], ok, "{}", case["name"]);
            assert_eq!(out["reason"].is_null(), ok, "{}", case["name"]);
        }
    }
}

#[test]
fn a_grant_gives_the_rule_set_of_its_scope() {
    let v = vectors();
    for case in v["compile"].as_array().unwrap() {
        let grant = json!({"credentialSubject": {"intent": {"kernelScope": case["scope"]}}});
        let out = rules_json(&json!({"fn": "kernelRules", "grant": grant.to_string()})).unwrap();
        assert_eq!(out["digest"], case["digest"], "{}", case["name"]);
    }
}

#[test]
fn every_answer_of_a_wrong_shape_is_an_error_or_a_refusal() {
    for request in [
        json!({"fn": "kernelRules", "scope": [], "grant": "{}"}),
        json!({"fn": "kernelRules"}),
        json!({"fn": "kernelRules", "grant": 7}),
        json!({"fn": "kernelNarrower", "child": []}),
        json!({"fn": "kernelNarrower", "child": [], "parent": [], "more": true}),
        json!({"fn": "scanText"}),
        json!({"fn": "scanText", "text": "x", "file": "a"}),
    ] {
        assert!(rules_json(&request).is_err(), "{request}");
    }
    let out = rules_json(&json!({"fn": "kernelNarrower", "child": "[]", "parent": []})).unwrap();
    assert!(out.get("narrower").is_none());
    assert!(out["refused"].is_string());
}

/// Texts made to be slow to scan, each near the largest size a call takes.
fn hard_texts() -> Vec<(&'static str, String)> {
    let size = vouch_core::key_scan::MAX_TEXT_BYTES - 64;
    let fill = |unit: &str| unit.repeat(size / unit.len());
    let words = "abandon ability able about above absent zoo wrong cat dog tree house ";
    vec![
        ("open brackets", fill("{")),
        (
            "names with long space",
            fill(&format!("d{}", " ".repeat(199))),
        ),
        (
            "curves and digests",
            fill("\"crv\": \"Ed25519\", \"d\": \"\\u0064\", "),
        ),
        (
            "one long share",
            format!("vouch-recovery-2:{}", "A".repeat(size - 20)),
        ),
        (
            "one long row",
            format!("private_key: \"{}", "A".repeat(size - 20)),
        ),
        (
            "one long PEM",
            format!("-----BEGIN PRIVATE KEY-----{}", "A".repeat(size - 40)),
        ),
        (
            "one long Multikey",
            format!("z3u2{}", "a".repeat(size - 10)),
        ),
        (
            "phrase lines",
            fill(&format!("{}\n", words.repeat(2).trim_end())),
        ),
        (
            "locked names",
            fill("algo: chacha20-poly1305 kdf public_key "),
        ),
        (
            "methods",
            fill("\"verificationMethod\": [\"privateKeyJwk\""),
        ),
        ("escaped space", fill("\\\\\\\\n")),
        ("many names", {
            let mut text = format!(r#"{{"crv":"Ed25519","d":"{}","#, letters(1));
            let mut i = 0;
            while text.len() < size - 40 {
                text.push_str(&format!(r#""k{i}":0,"#));
                i += 1;
            }
            text + r#""z":0}"#
        }),
        ("many keys outside brackets", {
            let mut parts = Vec::new();
            let mut used = 2;
            while used < size - 200 {
                let part = format!(
                    r#"{{"kid": "}}", "crv": "Ed25519", "d": "{}"}}"#,
                    letters(parts.len() as u64 + 2)
                );
                used += part.len() + 1;
                parts.push(part);
            }
            format!("[{}]", parts.join(","))
        }),
        ("one line of members", {
            let mut text = " ".repeat(1000);
            let mut i = 0;
            while text.len() < size - 80 {
                text.push_str(&format!("crv: Ed25519 d: {} ", letters(i + 1)));
                i += 1;
            }
            text
        }),
        (
            "quotes for a web address",
            fill("%2522crv%2522%253A%2522Ed25519%2522%252C%2522d%2522%253A%2522"),
        ),
        (
            "a share over many short lines",
            format!("vouch-recovery-2:{}", "AAAA\n".repeat((size - 20) / 5)),
        ),
        ("members on long lines", {
            let mut text = String::new();
            let mut i = 0;
            while text.len() < size - 400 {
                text.push_str(&format!(
                    "{}crv: Ed25519\n d: {}\n",
                    " ".repeat(300),
                    letters(i + 1)
                ));
                i += 1;
            }
            text
        }),
        ("strings that hide brackets", fill("\"a}b\" ")),
    ]
}

/// 43 base64url letters made from a number, for keys no one holds.
fn letters(seed: u64) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..43)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(ALPHABET[(x % 64) as usize])
        })
        .collect()
}

#[test]
#[ignore = "slow in a debug build: run with --release to see the times"]
fn hard_texts_are_scanned_in_time() {
    for (name, text) in hard_texts() {
        let started = std::time::Instant::now();
        let out = rules_json(&json!({"fn": "scanText", "text": text})).unwrap();
        let findings = out["findings"].as_array().unwrap().len();
        eprintln!("{name}: {findings} findings in {:.2?}", started.elapsed());
    }
}

/// Fails with the first few differences and their number.
fn report(differences: &[String]) {
    for difference in differences.iter().take(6) {
        eprintln!("difference: {difference}\n");
    }
    assert!(differences.is_empty(), "{} differences", differences.len());
}

fn cases(var: &str) -> Option<Vec<Value>> {
    let path = std::env::var(var).ok()?;
    let file = std::fs::File::open(path).unwrap();
    Some(
        std::io::BufReader::new(file)
            .lines()
            .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
            .collect(),
    )
}

#[test]
#[ignore = "needs VOUCH_KERNEL_RULES_CASES, a file of cases from Python"]
fn kernel_rules_match_python_on_random_scopes() {
    let cases = cases("VOUCH_KERNEL_RULES_CASES").expect("VOUCH_KERNEL_RULES_CASES");
    let (mut compared, mut stricter, mut differences) = (0, 0, Vec::new());
    for case in &cases {
        let out = if case.get("scope").is_some() {
            compile_case(case)
        } else if case.get("grant").is_some() {
            rules_json(&json!({"fn": "kernelRules", "grant": case["grant"]})).unwrap()
        } else {
            rules_json(&json!({
                "fn": "kernelNarrower",
                "child": case["child"],
                "parent": case["parent"],
            }))
            .unwrap()
        };
        if case["strict"] == true {
            // A grant with a whole number outside 64 bits: the core does not
            // read it at all, which is never looser than Python.
            if out != json!({"refused": "the grant is not valid JSON"}) {
                differences.push(format!("{case}\n  core: {out}"));
            }
            stricter += 1;
            continue;
        }
        if out != case["answer"] {
            differences.push(format!("{case}\n  core: {out}"));
        }
        compared += 1;
    }
    report(&differences);
    eprintln!(
        "kernel rules: {compared} cases, no difference; {stricter} grants refused as unreadable"
    );
}

#[test]
#[ignore = "needs VOUCH_KEY_SCAN_CASES, a file of cases from Python"]
fn key_scan_matches_python_on_random_texts() {
    let cases = cases("VOUCH_KEY_SCAN_CASES").expect("VOUCH_KEY_SCAN_CASES");
    let (mut compared, mut python_failed, mut found) = (0, 0, 0);
    let mut differences = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let out = rules_json(&json!({"fn": "scanText", "text": case["text"]})).unwrap();
        let findings = out["findings"].as_array().unwrap();
        // No run of 8 letters of a planted key is ever in the answer.
        let answer = out.to_string();
        for key in case["keys"].as_array().into_iter().flatten() {
            let key: Vec<char> = key.as_str().unwrap().chars().collect();
            for window in key.windows(8) {
                let part: String = window.iter().collect();
                assert!(
                    !answer.contains(&part),
                    "the answer holds part of a key: {case}"
                );
            }
        }
        if case.get("error").is_some() {
            // Python has no list of findings for this text: only the check
            // above applies.
            python_failed += 1;
            continue;
        }
        let mine: Vec<Value> = findings
            .iter()
            .map(|f| {
                json!([
                    f["kind"],
                    f["severity"],
                    f["line"],
                    f["column"],
                    f["snippet"],
                    f["matchedHash"]
                ])
            })
            .collect();
        let theirs: Vec<Value> = case["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                json!([
                    f["kind"],
                    f["severity"],
                    f["line"],
                    f["column"],
                    f["snippet"],
                    f["matched_hash"]
                ])
            })
            .collect();
        if mine != theirs {
            let text: String = case["text"].as_str().unwrap().chars().take(1500).collect();
            differences.push(format!(
                "line {}: {text:?}\n  core:   {mine:?}\n  python: {theirs:?}",
                index + 1
            ));
        }
        found += mine.len();
        compared += 1;
    }
    report(&differences);
    eprintln!(
        "key scan: {compared} texts, {found} findings, no difference; \
         {python_failed} with no Python list"
    );
}

/// One key has one hash, however the text writes it: with or without its
/// padding, in JSON, YAML, a CSV cell, a web address, settings lines or a
/// table. The hash is the one the Python reference gives.
#[test]
fn one_key_has_one_hash_in_every_form() {
    use base64::Engine as _;
    use sha2::Digest as _;
    // The key is made here, so no key is written in this file.
    let raw = sha2::Sha256::digest(b"vouch protocol scan vector one");
    let d = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    let quoted = |text: &str| -> String {
        text.bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect()
    };
    let forms = [
        (
            format!(r#"{{"crv": "Ed25519", "d": "{d}", "kty": "OKP"}}"#),
            2,
        ),
        (
            format!(r#"{{"crv": "Ed25519", "d": "{d}=", "kty": "OKP"}}"#),
            2,
        ),
        (format!("crv: Ed25519\nd: {d}\nkty: OKP\n"), 1),
        (format!(r#""{{""crv"":""Ed25519"",""d"":""{d}""}}""#), 4),
        (
            format!(
                "https://x.example/?k={}",
                quoted(&format!(r#"{{"crv": "Ed25519", "d": "{d}"}}"#))
            ),
            25,
        ),
        (format!("JWK_CRV=Ed25519\nJWK_D={d}\n"), 5),
        (format!("| crv | Ed25519 |\n| d | {d} |"), 3),
    ];
    for (text, column) in forms {
        let out = rules_json(&json!({"fn": "scanText", "text": text})).unwrap();
        let findings = out["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{out}");
        assert_eq!(findings[0]["column"], json!(column), "{text}");
        assert_eq!(
            findings[0]["matchedHash"],
            json!("sha256:74ac52dee8238d8a"),
            "{text}"
        );
        assert!(!out.to_string().contains(&d[..10]), "{out}");
    }
}

/// A member name may end a longer setting name only when that name says
/// "jwk": JWK_D is a key, build_id_d beside a curve is some other value.
#[test]
fn a_setting_that_ends_in_d_is_a_jwk_only_when_it_says_so() {
    use base64::Engine as _;
    use sha2::Digest as _;
    let raw = sha2::Sha256::digest(b"vouch protocol scan vector two");
    let d = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw);
    let count = |text: String| {
        rules_json(&json!({"fn": "scanText", "text": text})).unwrap()["findings"]
            .as_array()
            .unwrap()
            .len()
    };
    for name in ["JWK_D", "AGENT_JWK_D", "my_jwk_d", "d"] {
        assert_eq!(count(format!("JWK_CRV=Ed25519\n{name}={d}\n")), 1, "{name}");
    }
    for name in ["build_id_d", "X_D", "release_d"] {
        assert_eq!(count(format!("crv: Ed25519\n{name}: {d}\n")), 0, "{name}");
    }
}
