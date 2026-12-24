//! The payee rule of the core against Python's `_norm_cp`.
//!
//! A budget's cap on one payee holds only when every spelling of that payee
//! gives one key, and every language gives the same key. The names below, and
//! Python's answer for each, were made by Python
//! (`vouch/profiles/budgets`, `_norm_cp`).
//!
//! For a wider run, write random names with Python and point
//! `VOUCH_PAYEE_CASES` at the file:
//!
//! ```text
//! PYTHONPATH=. python scripts/gen_payee_letters.py --cases 100000 --out /tmp/payee.jsonl
//! VOUCH_PAYEE_CASES=/tmp/payee.jsonl cargo test --test interop_payee
//! ```

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use vouch_core::limits::rules_json;

fn answer(counterparty: Value) -> Value {
    rules_json(&json!({ "fn": "budget.payeeKey", "counterparty": counterparty }))
        .expect("budget.payeeKey answers")
}

fn digest(payee: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(payee.as_bytes()))
}

/// What the core makes of a name: the payee, checked against its key.
fn payee_of(name: &str) -> Option<String> {
    let out = answer(json!(name));
    match out["payee"].as_str() {
        Some(payee) => {
            assert_eq!(out["key"], json!(digest(payee)), "key of {name:?}");
            assert_eq!(out["reasons"], json!([]), "reasons of {name:?}");
            Some(payee.to_string())
        }
        None => {
            assert_eq!(out["key"], Value::Null, "key of {name:?}");
            assert_eq!(out["reasons"], json!(["counterparty_invalid"]), "{name:?}");
            None
        }
    }
}

/// A name and Python's payee for it (`None`: Python refuses it).
#[rustfmt::skip]
const CASES: &[(&str, Option<&str>)] = &[
    ("acme.com", Some("acme.com")),
    ("Acme.com", Some("acme.com")),
    ("ACME.COM", Some("acme.com")),
    ("\u{ff21}\u{ff23}\u{ff2d}\u{ff25}.com", Some("acme.com")),
    ("acme\u{3002}com", Some("acme.com")),
    ("acme\u{ff0e}com", Some("acme.com")),
    ("acme\u{ff61}com", Some("acme.com")),
    ("acme.com.", Some("acme.com")),
    ("acme.com..", Some("acme.com")),
    (" acme.com ", Some("acme.com")),
    ("\u{9}acme.com\u{a}", None),
    ("acme", Some("acme")),
    ("ACME", Some("acme")),
    ("\u{ff41}\u{ff43}\u{ff4d}\u{ff45}", Some("acme")),
    ("https://acme.com", Some("acme.com")),
    ("https://acme.com/", Some("acme.com")),
    ("https://acme.com:443/pay", Some("acme.com")),
    ("HTTP://ACME.COM", Some("acme.com")),
    ("http://acme.com:0", None),
    ("https://acme.com:99999", None),
    ("https://acme.com:8o", None),
    ("ftp://acme.com", None),
    ("https://user@acme.com", None),
    ("https://:443", None),
    ("https://", None),
    ("https:///acme.com", None),
    ("https://acme.com:", Some("acme.com")),
    ("https://ac%me.com", Some("ac%me.com")),
    ("1http://acme.com", None),
    ("acme.com:443", Some("acme.com")),
    ("acme.com:", None),
    ("acme.com:0", None),
    ("acme.com:65535", Some("acme.com")),
    ("acme.com:65536", None),
    ("acme.com/", Some("acme.com")),
    ("acme.com?x", Some("acme.com")),
    ("acme.com#x", Some("acme.com")),
    ("acme.com/a/b", Some("acme.com")),
    ("did:web:acme.com", Some("acme.com")),
    ("DID:WEB:ACME.COM", Some("acme.com")),
    ("did:web:acme.com:users:bob", Some("acme.com/users/bob")),
    ("did:web:acme.com%3a8443", Some("acme.com")),
    ("did:web:acme.com%3axx", None),
    ("did:web:acme%2ecom", Some("acme.com")),
    ("did:web:acme%2Ecom", Some("acme.com")),
    ("did:web:acme.com::x", None),
    ("did:web:", None),
    ("did:web:localhost", None),
    ("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", Some("did:key:z6mkhaxgbzdvotdkl5257faiztigic2qtklgpbnnegta2dok")),
    ("did:example:123", Some("did:example:123")),
    ("did:ex@mple", None),
    ("did:example:a/b", None),
    ("did:web:%e2%80%8bacme.com", Some("acme.com")),
    ("did:web:%ff.com", None),
    ("did:web:acme.com%3a%c2%b2", Some("acme.com")),
    ("did:web:%41CME.com", Some("acme.com")),
    ("did:web:acme.com:u%2fv", Some("acme.com/u%2fv")),
    ("alice@acme.com", Some("alice@acme.com")),
    ("Alice@ACME.com", Some("alice@acme.com")),
    ("@acme.com", None),
    ("alice@", None),
    ("alice@acme", None),
    ("a@b@acme.com", None),
    ("alice@acme.com:1", None),
    ("alice@b\u{fc}cher.example", Some("alice@xn--bcher-kva.example")),
    ("[acme.com]", None),
    ("acme.com\u{5c}", None),
    ("acme..com", None),
    (".acme.com", None),
    ("acme .com", None),
    ("acme\u{a0}.com", None),
    ("b\u{fc}cher.example", Some("xn--bcher-kva.example")),
    ("B\u{dc}CHER.example", Some("xn--bcher-kva.example")),
    ("xn--bcher-kva.example", Some("xn--bcher-kva.example")),
    ("XN--BCHER-KVA.example", Some("xn--bcher-kva.example")),
    ("xn--zz.com", None),
    ("xn--.com", None),
    ("xn--a.com", None),
    ("xn--abc-.com", None),
    ("xn--mnchen-3ya.de", Some("xn--mnchen-3ya.de")),
    ("m\u{fc}nchen.de", Some("xn--mnchen-3ya.de")),
    ("M\u{dc}NCHEN.DE", Some("xn--mnchen-3ya.de")),
    ("acme\u{301}", None),
    ("\u{301}acme", None),
    ("ac\u{200b}me.com", None),
    ("ac\u{ad}me.com", None),
    ("\u{2800}", None),
    ("\u{3164}", None),
    ("acme\u{2800}.com", None),
    ("\u{92d}\u{93e}\u{930}\u{924}", Some("\u{92d}\u{93e}\u{930}\u{924}")),
    ("\u{92d}\u{93e}\u{930}\u{924}.in", Some("xn--h2brj9c.in")),
    ("\u{e44}\u{e17}\u{e22}.th", Some("xn--o3cw4h.th")),
    ("\u{d55c}\u{ad6d}.kr", Some("xn--3e0b707e.kr")),
    ("\u{65e5}\u{672c}.jp", Some("xn--wgv71a.jp")),
    ("\u{645}\u{62b}\u{627}\u{644}.\u{625}\u{62e}\u{62a}\u{628}\u{627}\u{631}", Some("xn--mgbh0fb.xn--kgbechtv")),
    ("\u{5e9}\u{5dc}\u{5d5}\u{5dd}.com", Some("xn--9dbne9b.com")),
    ("a\u{5e9}\u{5dc}\u{5d5}\u{5dd}.com", None),
    ("\u{fb01}.com", Some("fi.com")),
    ("\u{216b}.com", Some("xii.com")),
    ("\u{df}.de", Some("ss.de")),
    ("\u{1e9e}.de", Some("ss.de")),
    ("\u{130}stanbul", None),
    ("Stra\u{df}e", Some("strasse")),
    ("\u{1f0}", Some("\u{1f0}")),
    ("\u{fdfa}", None),
    ("\u{337f}", Some("\u{682a}\u{5f0f}\u{4f1a}\u{793e}")),
    ("\u{ff76}\u{ff9e}", Some("\u{30ac}")),
    ("\u{ac00}", Some("\u{ac00}")),
    ("\u{1100}\u{1161}\u{11a8}", Some("\u{ac01}")),
    ("\u{2126}", Some("\u{3c9}")),
    ("\u{212a}elvin.com", Some("kelvin.com")),
    ("\u{24d0}cme.com", Some("acme.com")),
    ("\u{1f130}cme", Some("acme")),
    ("\u{1d400}cme.com", Some("acme.com")),
    ("", None),
    (" ", None),
    (".", None),
    ("\u{3002}", None),
    ("..", None),
    ("@", None),
    (":", None),
    ("/", None),
    ("acme\u{0}.com", None),
    ("acme\u{202e}.com", None),
    ("acme\u{feff}.com", None),
    ("acme\u{fffd}.com", None),
    ("a.b.c.d", Some("a.b.c.d")),
    ("1.2.3.4", Some("1.2.3.4")),
    ("localhost", Some("localhost")),
    ("a_b.com", Some("a_b.com")),
    ("a!b.com", Some("a!b.com")),
    ("-acme.com", Some("-acme.com")),
    ("acme-.com", Some("acme-.com")),
    ("\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}.com", Some("xn--tdaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.com")),
    ("\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}\u{fc}.com", None),
    ("\u{915}\u{94d}\u{937}", Some("\u{915}\u{94d}\u{937}")),
    ("\u{915}\u{301}", Some("\u{915}\u{301}")),
    ("\u{915}\u{93e}\u{93e}\u{93e}\u{93e}", None),
    ("e\u{301}.com", None),
    ("\u{e9}.com", Some("xn--9ca.com")),
    ("\u{435}.com", Some("xn--e1a.com")),
    ("\u{391}\u{392}.gr", Some("xn--mxac.gr")),
    ("\u{3a3}\u{3b1}.gr", Some("xn--mxa9a.gr")),
    ("\u{13a0}.com", Some("xn--kz9a.com")),
    ("\u{ab70}.com", Some("xn--kz9a.com")),
    ("xn--ls8h.la", Some("xn--ls8h.la")),
    ("\u{1f4a9}.la", Some("xn--ls8h.la")),
    ("\u{2024}acme", None),
    ("acme\u{2025}com", None),
    ("\u{33a1}", Some("m2")),
    ("\u{2474}.com", Some("(1).com")),
];

#[test]
fn every_name_gives_pythons_payee() {
    let mut wrong = Vec::new();
    for &(name, want) in CASES {
        let got = payee_of(name);
        if got.as_deref() != want {
            wrong.push(format!("{name:?}: core {got:?}, Python {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_length_limit_is_counted_in_characters() {
    assert_eq!(payee_of(&"a".repeat(1024)), Some("a".repeat(1024)));
    assert_eq!(payee_of(&"a".repeat(1025)), None);
    assert_eq!(
        payee_of(&"\u{e9}".repeat(1024)),
        Some("\u{e9}".repeat(1024))
    );
    assert_eq!(payee_of(&"\u{e9}".repeat(1025)), None);
    // A domain label may hold 63 letters, no more.
    let label = "a".repeat(63);
    assert_eq!(
        payee_of(&format!("{label}.com")),
        Some(format!("{label}.com"))
    );
    assert_eq!(payee_of(&format!("a{label}.com")), None);
}

#[test]
fn a_name_that_grows_a_lot_is_still_answered() {
    // NFKC writes U+FDFA as 18 letters with spaces; the space refuses it.
    assert_eq!(payee_of(&"\u{fdfa}".repeat(1024)), None);
    assert_eq!(
        payee_of(&"\u{337f}".repeat(1024)).map(|p| p.chars().count()),
        Some(4096)
    );
    // Many marks are refused before any work is done.
    assert_eq!(
        payee_of(&format!("\u{915}{}", "\u{93e}".repeat(1000))),
        None
    );
}

#[test]
fn a_name_that_is_not_text_is_refused() {
    for value in [
        json!(null),
        json!(7),
        json!(true),
        json!(["acme.com"]),
        json!({"id": "acme.com"}),
    ] {
        let out = answer(value.clone());
        assert_eq!(out["payee"], Value::Null, "{value}");
        assert_eq!(out["reasons"], json!(["counterparty_invalid"]), "{value}");
    }
}

#[test]
fn a_bad_request_is_an_error() {
    assert!(rules_json(&json!({ "fn": "budget.payeeKey" })).is_err());
    assert!(rules_json(
        &json!({ "fn": "budget.payeeKey", "counterparty": "acme.com", "payee": "x" })
    )
    .is_err());
    assert!(rules_json(&json!(["budget.payeeKey"])).is_err());
}

#[test]
fn the_reason_is_listed() {
    let out = rules_json(&json!({ "fn": "limits.reasons" })).expect("limits.reasons answers");
    let reasons = out["reasons"].as_array().expect("a list");
    assert!(reasons.contains(&json!("counterparty_invalid")));
}

#[test]
fn the_key_is_the_digest_python_writes() {
    // base64url of SHA-256("acme.com"), from Python's `_payee_key`.
    let out = answer(json!("https://ACME.com:443/pay"));
    assert_eq!(out["payee"], json!("acme.com"));
    assert_eq!(
        out["key"],
        json!("EZQijaj9ve79JhvXtllc_XClDXDGQHvPAT3pbU77F94")
    );
}

#[test]
fn lookalikes_in_other_scripts_stay_apart() {
    // A Latin "a" and a Cyrillic "а" are different letters, so they are
    // different payees. Caps that must hold across scripts are keyed by DID.
    let latin = payee_of("acme.com");
    let cyrillic = payee_of("\u{430}cme.com");
    assert!(latin.is_some() && cyrillic.is_some());
    assert_ne!(latin, cyrillic);
}

/// Every name in the file `VOUCH_PAYEE_CASES` names, when it is set.
#[test]
fn every_name_in_the_case_file_gives_pythons_payee() {
    let Ok(path) = std::env::var("VOUCH_PAYEE_CASES") else {
        return;
    };
    let text = std::fs::read_to_string(&path).expect("read the case file");
    let mut count = 0;
    let mut wrong = Vec::new();
    for line in text.lines() {
        let case: Value = serde_json::from_str(line).expect("a JSON line");
        let name = case["name"].as_str().expect("a name");
        let out = answer(json!(name));
        count += 1;
        if out["payee"] != case["payee"] || out["key"] != case["key"] {
            wrong.push(format!(
                "{name:?}: core {} {}, Python {} {}",
                out["payee"], out["key"], case["payee"], case["key"]
            ));
        }
    }
    assert!(count > 0, "the case file is empty");
    let shown: Vec<&String> = wrong.iter().take(40).collect();
    assert!(
        wrong.is_empty(),
        "{} of {count} names differ:\n{}",
        wrong.len(),
        shown
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
    eprintln!("{count} names, all the same as Python");
}
