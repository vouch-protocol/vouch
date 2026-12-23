//! Tests for names, A-labels, the Public Suffix List and domain selectors.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};
use serde_json::Value;

use super::public_suffix::{self as psl, bits};
use super::*;

fn code_of<T: core::fmt::Debug>(r: Result<T, Refusal>) -> &'static str {
    match r {
        Ok(v) => panic!("expected a refusal, got {v:?}"),
        Err(e) => e.code,
    }
}

fn fixed(seed: u64, cases: u32) -> Config {
    Config {
        cases,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        ..Config::default()
    }
}

fn a_label(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    format!("xn--{}", punycode::encode(&chars).unwrap())
}

// -----------------------------------------------------------------------------
// Codes and refusals
// -----------------------------------------------------------------------------

#[test]
fn codes_are_snake_case_unique_and_named_by_the_record() {
    let record = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/engagement/adr/001-engagement-grant.md"
    ));
    let start = record.find("## 4. Error codes").unwrap();
    let end = record.find("## 5. Narrowing").unwrap();
    let section = &record[start..end];
    let mut seen = BTreeSet::new();
    for code in codes::ALL {
        assert!(seen.insert(*code), "{code} listed twice");
        assert!(
            code.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                && !code.starts_with('_')
                && !code.ends_with('_'),
            "{code} is not snake_case"
        );
        assert!(
            section.contains(&format!("`{code}`"))
                || crate::engagement::PENDING_IN_RECORD.contains(code),
            "{code} is not named in section 4"
        );
    }
    for note in [
        codes::NOTE_METADATA_IN_SELECTOR,
        codes::NOTE_SPECIAL_RANGE_ACKNOWLEDGED,
        codes::NOTE_SHARED_ADDRESS_DENY,
        codes::NOTE_THIRD_PARTY_SELECTOR,
    ] {
        assert!(section.contains(&format!("`{note}`")), "{note}");
        assert!(!codes::ALL.contains(&note), "a note is never a refusal");
    }
    for rewrite in [
        codes::REWRITE_LOWERED,
        codes::REWRITE_WIDENED_DENY,
        codes::REWRITE_DROPPED_REDUNDANT,
        codes::REWRITE_MERGED,
        codes::REWRITE_SPLIT_BY_SERVICES,
        codes::REWRITE_SERVICES_REDUCED,
        codes::REWRITE_MAX_DEPTH_CAPPED,
        codes::REWRITE_WIDENED_CRITICALITY,
    ] {
        assert!(
            record.contains(&format!("`{rewrite}`"))
                || crate::engagement::PENDING_IN_RECORD.contains(&rewrite),
            "{rewrite}"
        );
        assert!(
            !codes::ALL.contains(&rewrite),
            "a rewrite is never a refusal"
        );
    }
    // Round 16 F16-2: router anycast is a target parse reason (3.8 step 1),
    // in section 4's target parse row, never among refusals.
    let reasons = section
        .lines()
        .find(|l| l.starts_with("| Target parse (decision reasons) |"))
        .unwrap();
    let reason = codes::REASON_ADDRESS_RESERVED_ANYCAST;
    assert!(reasons.contains(&format!("`{reason}`")), "{reason}");
    assert!(!codes::ALL.contains(&reason), "a reason is never a refusal");
}

#[test]
fn refusals_carry_code_path_and_detail() {
    let e = Refusal::new(codes::HOST_EMPTY, "empty")
        .at("/name")
        .at("/targets/assets/0");
    assert_eq!(e.path, "/targets/assets/0/name");
    assert_eq!(
        e.to_json(),
        serde_json::json!({"code": "host_empty", "path": "/targets/assets/0/name", "detail": "empty"})
    );
    assert_eq!(
        format!("{e}"),
        "host_empty at /targets/assets/0/name: empty"
    );
    assert_eq!(
        format!("{}", Refusal::new(codes::HOST_EMPTY, "x")),
        "host_empty: x"
    );
    assert_eq!(pointer_token("a/b~c"), "/a~1b~0c");
    assert_eq!(pointer_token(""), "/");
}

// -----------------------------------------------------------------------------
// Names (3.3.1)
// -----------------------------------------------------------------------------

#[test]
fn each_name_rule_gives_its_code() {
    let long_label = "a".repeat(64);
    let max_name = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(max_name.len(), 253);
    let too_long = format!("{max_name}e");
    let cases: Vec<(String, &str)> = vec![
        (String::new(), codes::HOST_EMPTY),
        (too_long, codes::HOST_TOO_LONG),
        ("example.com.".into(), codes::HOST_TRAILING_DOT),
        ("example.com..".into(), codes::HOST_TRAILING_DOT),
        (".".into(), codes::HOST_TRAILING_DOT),
        ("bücher.example".into(), codes::HOST_NOT_ASCII),
        ("example\u{3002}com".into(), codes::HOST_NOT_ASCII),
        ("::1".into(), codes::HOST_IS_ADDRESS),
        ("[2001:db8::1]".into(), codes::HOST_IS_ADDRESS),
        ("example.com:443".into(), codes::HOST_IS_ADDRESS),
        ("a..example.com".into(), codes::HOST_EMPTY_LABEL),
        (".example.com".into(), codes::HOST_EMPTY_LABEL),
        (
            format!("{long_label}.example.com"),
            codes::HOST_LABEL_TOO_LONG,
        ),
        ("-a.example.com".into(), codes::HOST_BAD_LABEL),
        ("a-.example.com".into(), codes::HOST_BAD_LABEL),
        ("a_b.example.com".into(), codes::HOST_BAD_LABEL),
        ("*.example.com".into(), codes::HOST_BAD_LABEL),
        ("exa mple.com".into(), codes::HOST_BAD_LABEL),
        ("192.0.2.1".into(), codes::HOST_IS_ADDRESS),
        ("0300.0.2.1".into(), codes::HOST_IS_ADDRESS),
        ("0xc0000201".into(), codes::HOST_IS_ADDRESS),
        ("127.1".into(), codes::HOST_IS_ADDRESS),
        ("3221225985".into(), codes::HOST_IS_ADDRESS),
        ("0x7f.1".into(), codes::HOST_IS_ADDRESS),
        ("example".into(), codes::HOST_SINGLE_LABEL),
        ("localhost".into(), codes::HOST_SINGLE_LABEL),
        ("1.2.3.4.5".into(), codes::HOST_NUMERIC_TLD),
        ("example.123".into(), codes::HOST_NUMERIC_TLD),
        ("example.0x1f".into(), codes::HOST_NUMERIC_TLD),
        ("example.0x".into(), codes::HOST_NUMERIC_TLD),
        ("localhost.123".into(), codes::HOST_NUMERIC_TLD),
        ("app.localhost".into(), codes::HOST_SPECIAL_USE),
        ("app.LOCALHOST".into(), codes::HOST_SPECIAL_USE),
        ("xn--0.example".into(), codes::HOST_BAD_A_LABEL),
        ("xn--abc-123.example".into(), codes::HOST_BAD_A_LABEL),
        (
            format!("{}.example", a_label("faß")),
            codes::HOST_DEVIATION_CHARACTER,
        ),
    ];
    for (text, code) in &cases {
        assert_eq!(code_of(build_name(text)), *code, "build {text:?}");
        assert_eq!(code_of(validate_name(text)), *code, "validate {text:?}");
        assert_eq!(code_of(check_target_host(text)), *code, "target {text:?}");
    }
    for ok in [
        max_name.as_str(),
        "example.com",
        "a.b.example.com",
        "example.0xg",
        "1x.example",
        "example.c0m",
        "xn--bcher-kva.example",
        "localhost.example.com",
    ] {
        assert_eq!(build_name(ok).unwrap().name, ok);
        assert!(!build_name(ok).unwrap().lowered);
        validate_name(ok).unwrap();
        check_target_host(ok).unwrap();
    }
}

#[test]
fn each_part_of_a_rule_runs_over_every_label_first() {
    // Rule 6: an empty label anywhere comes before a long label earlier on.
    let text = format!("{}.a..com", "x".repeat(64));
    assert_eq!(code_of(build_name(&text)), codes::HOST_EMPTY_LABEL);
    // ... and a long label before a bad one.
    let text = format!("a_b.{}.com", "x".repeat(64));
    assert_eq!(code_of(build_name(&text)), codes::HOST_LABEL_TOO_LONG);
    // Rule 11 runs on every label before rule 12.
    let text = format!("{}.xn--0.example", a_label("faß"));
    assert_eq!(code_of(build_name(&text)), codes::HOST_BAD_A_LABEL);
    // Rule 7 comes before rules 8 and 9.
    assert_eq!(code_of(build_name("4294967295")), codes::HOST_IS_ADDRESS);
    // did_web's reading of inet_aton takes "0x" alone as no number, so
    // these fall to rules 8 and 9; they are refused either way.
    assert_eq!(code_of(build_name("0x")), codes::HOST_SINGLE_LABEL);
    assert_eq!(code_of(build_name("0x.0x")), codes::HOST_NUMERIC_TLD);
    // Rule 4 comes before rule 6.
    assert_eq!(code_of(build_name("a..b:c")), codes::HOST_IS_ADDRESS);
    // Rule 2 comes before rule 3.
    assert_eq!(code_of(build_name("bücher.")), codes::HOST_TRAILING_DOT);
}

#[test]
fn builders_lower_the_validator_wants_lower_case_and_targets_keep_case() {
    let b = build_name("App.Example.COM").unwrap();
    assert_eq!(b.name, "app.example.com");
    assert!(b.lowered);
    let e = validate_name("App.Example.COM").unwrap_err();
    assert_eq!(e.code, codes::NOT_CANONICAL);
    assert!(e.detail.contains("app.example.com"));
    check_target_host("App.Example.COM").unwrap();
    // An A-label in upper case: the builder lowers it first, the target
    // compares the round trip without case.
    let b = build_name("XN--BCHER-KVA.Example").unwrap();
    assert_eq!(b.name, "xn--bcher-kva.example");
    assert_eq!(
        code_of(validate_name("XN--BCHER-KVA.example")),
        codes::NOT_CANONICAL
    );
    check_target_host("XN--BCHER-KVA.example").unwrap();
    check_target_host("xn--bcher-KVA.example").unwrap();
    // A refused name is refused with its rule's code, not not_canonical.
    assert_eq!(
        code_of(validate_name("APP.LOCALHOST")),
        codes::HOST_SPECIAL_USE
    );
}

#[test]
fn a_labels_must_decode_round_trip_and_hold_no_separator() {
    assert_eq!(
        check_a_label("xn--bcher-kva", false).unwrap(),
        "bücher".chars().collect::<Vec<_>>()
    );
    // Decodes to ASCII only.
    assert_eq!(
        code_of(check_a_label("xn--abc-", false)),
        codes::HOST_BAD_A_LABEL
    );
    // Not Punycode.
    assert_eq!(
        code_of(check_a_label("xn--0", false)),
        codes::HOST_BAD_A_LABEL
    );
    assert_eq!(
        code_of(check_a_label("xn--a_b", false)),
        codes::HOST_BAD_A_LABEL
    );
    // Does not start with xn--.
    assert_eq!(
        code_of(check_a_label("bcher-kva", false)),
        codes::HOST_BAD_A_LABEL
    );
    // Round trip: the digits' case only counts outside targets.
    assert_eq!(
        code_of(check_a_label("xn--bcher-KVA", false)),
        codes::HOST_BAD_A_LABEL
    );
    check_a_label("xn--bcher-KVA", true).unwrap();
    // Every separator in the generated set is refused, alone and inside a
    // label.
    let mut tested = 0;
    for (lo, hi) in separator_ranges() {
        for cp in *lo..=*hi {
            let c = char::from_u32(cp).unwrap();
            if c.is_ascii() {
                continue;
            }
            for text in [format!("a{c}b"), format!("{c}"), format!("é{c}")] {
                let label = a_label(&text);
                assert_eq!(
                    code_of(check_a_label(&label, false)),
                    codes::HOST_BAD_A_LABEL,
                    "U+{cp:04X}"
                );
                if label.len() <= 63 && is_ldh_label(&label) {
                    let name = format!("{label}.example");
                    assert_eq!(code_of(build_name(&name)), codes::HOST_BAD_A_LABEL);
                }
            }
            tested += 1;
        }
    }
    assert_eq!(
        tested + 1,
        SEPARATOR_COUNT,
        "every non-ASCII separator, plus the full stop"
    );
}

#[test]
fn the_separator_set_is_the_generated_one() {
    for c in [
        '.',
        '\u{3002}',
        '\u{FF0E}',
        '\u{FF61}',
        '\u{FE12}',
        '\u{2488}',
        '\u{2024}',
        '\u{1F100}',
    ] {
        assert!(holds_separator(c), "U+{:04X}", c as u32);
    }
    for c in [
        'a',
        '-',
        '\u{3001}',
        '\u{FE11}',
        '\u{2023}',
        '\u{1F101}',
        '\u{00B7}',
    ] {
        assert!(!holds_separator(c), "U+{:04X}", c as u32);
    }
    let count: u32 = separator_ranges().iter().map(|(lo, hi)| hi - lo + 1).sum();
    assert_eq!(count, SEPARATOR_COUNT);
    assert_eq!(SEPARATOR_UNICODE_VERSION, "15.1.0");
    let ranges = separator_ranges();
    assert!(
        ranges.windows(2).all(|w| w[0].1 + 1 < w[1].0),
        "sorted and apart"
    );
}

#[test]
fn deviation_characters_are_refused_in_any_label() {
    for s in ["faß", "ς", "aς", "a\u{200C}b", "a\u{200D}b", "ß"] {
        let label = a_label(s);
        let name = format!("www.{label}.example");
        assert_eq!(
            code_of(build_name(&name)),
            codes::HOST_DEVIATION_CHARACTER,
            "{s:?}"
        );
        assert_eq!(
            code_of(check_target_host(&name)),
            codes::HOST_DEVIATION_CHARACTER
        );
    }
    // The UTS 46 forms of the same names pass: "fass" and "σ".
    build_name(&format!("{}.example", a_label("σ"))).unwrap();
    build_name("fass.example").unwrap();
    for c in ['\u{00DF}', '\u{03C2}', '\u{200C}', '\u{200D}'] {
        assert!(is_deviation_character(c));
    }
    assert!(!is_deviation_character('\u{03C3}'));
}

#[test]
fn aliases_may_end_with_one_dot() {
    assert_eq!(
        check_target_alias("www.example.com.").unwrap(),
        "www.example.com"
    );
    assert_eq!(
        check_target_alias("www.example.com").unwrap(),
        "www.example.com"
    );
    assert_eq!(
        code_of(check_target_alias("www.example.com..")),
        codes::HOST_TRAILING_DOT
    );
    assert_eq!(code_of(check_target_alias(".")), codes::HOST_EMPTY);
    assert_eq!(
        trailing_dot_fallback("www.example.com."),
        Some("www.example.com")
    );
    assert_eq!(trailing_dot_fallback("www.example.com"), None);
    assert_eq!(trailing_dot_fallback("localhost."), None);
    assert!(names_equal("WWW.example.com", "www.EXAMPLE.com"));
    assert!(!names_equal("www.example.com", "www.example.co"));
}

// -----------------------------------------------------------------------------
// The Public Suffix List
// -----------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Rule {
    labels: Vec<String>,
    exception: bool,
    private: bool,
}

/// Every rule of the generated table, rebuilt from its keys and flags.
fn rules_from_table() -> Vec<Rule> {
    let mut rules = Vec::new();
    for i in 0..psl::key_count() {
        let key = psl::key(i);
        let f = psl::key_flags(i);
        let labels: Vec<String> = key.split('.').map(str::to_string).collect();
        if f & bits::NORMAL != 0 {
            rules.push(Rule {
                labels: labels.clone(),
                exception: false,
                private: f & bits::NORMAL_PRIVATE != 0,
            });
        }
        if f & bits::WILDCARD != 0 {
            let mut l = vec!["*".to_string()];
            l.extend(labels.iter().cloned());
            rules.push(Rule {
                labels: l,
                exception: false,
                private: f & bits::WILDCARD_PRIVATE != 0,
            });
        }
        if f & bits::EXCEPTION != 0 {
            rules.push(Rule {
                labels: labels.clone(),
                exception: true,
                private: f & bits::EXCEPTION_PRIVATE != 0,
            });
        }
        assert!(f & (bits::NORMAL_PRIVATE) == 0 || f & bits::NORMAL != 0);
        assert!(f & (bits::WILDCARD_PRIVATE) == 0 || f & bits::WILDCARD != 0);
        assert!(f & (bits::EXCEPTION_PRIVATE) == 0 || f & bits::EXCEPTION != 0);
    }
    rules
}

/// The rules grouped by their last label, so the slow reference only reads
/// the rules that could match.
fn by_tld(rules: &[Rule]) -> BTreeMap<String, Vec<Rule>> {
    let mut map: BTreeMap<String, Vec<Rule>> = BTreeMap::new();
    for r in rules {
        map.entry(r.labels.last().unwrap().clone())
            .or_default()
            .push(r.clone());
    }
    map
}

/// The list's algorithm as publicsuffix.org states it, rule by rule.
fn slow_prevailing(name: &str, index: &BTreeMap<String, Vec<Rule>>) -> (usize, Section) {
    let lower = name.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    let empty = Vec::new();
    let candidates = index.get(*labels.last().unwrap()).unwrap_or(&empty);
    let matching: Vec<&Rule> = candidates
        .iter()
        .filter(|r| {
            r.labels.len() <= labels.len()
                && r.labels
                    .iter()
                    .rev()
                    .zip(labels.iter().rev())
                    .all(|(a, b)| a == "*" || a == b)
        })
        .collect();
    let section = |p: bool| if p { Section::Private } else { Section::Icann };
    if let Some(e) = matching.iter().find(|r| r.exception) {
        return (e.labels.len() - 1, section(e.private));
    }
    let most = matching.iter().map(|r| r.labels.len()).max();
    match most {
        None => (1, Section::Implicit),
        Some(k) => (
            k,
            section(matching.iter().any(|r| r.labels.len() == k && r.private)),
        ),
    }
}

#[test]
fn public_suffix_lookups_agree_with_a_slow_reference_on_every_rule() {
    let rules = rules_from_table();
    assert!(rules.len() > 10_000);
    let index = by_tld(&rules);
    let mut names: BTreeSet<String> = BTreeSet::new();
    for r in &rules {
        let base: Vec<&str> = r
            .labels
            .iter()
            .map(|l| if l == "*" { "w" } else { l.as_str() })
            .collect();
        let base = base.join(".");
        names.insert(base.clone());
        names.insert(format!("x.{base}"));
        names.insert(format!("y.x.{base}"));
        if let Some((_, parent)) = base.split_once('.') {
            names.insert(parent.to_string());
        }
    }
    names.insert("example".into());
    names.insert("a.b.example".into());
    let mut checked = 0;
    for name in &names {
        let fast = psl::prevailing(name);
        let (k, section) = slow_prevailing(name, &index);
        assert_eq!((fast.suffix_labels, fast.section), (k, section), "{name}");
        let labels = name.split('.').count();
        assert_eq!(psl::is_public_suffix(name), k == labels, "{name}");
        // The same answer without case.
        let upper = name.to_ascii_uppercase();
        assert_eq!(psl::prevailing(&upper), fast, "{upper}");
        checked += 1;
    }
    assert!(checked > 30_000, "{checked}");
}

#[test]
fn rule_reach_flags_agree_with_the_rules() {
    let rules = rules_from_table();
    let mut one_below: BTreeSet<String> = BTreeSet::new();
    let mut any_below: BTreeSet<String> = BTreeSet::new();
    for r in &rules {
        for cut in 1..r.labels.len() {
            let ancestor = r.labels[cut..].join(".");
            if cut == 1 {
                one_below.insert(ancestor.clone());
            }
            any_below.insert(ancestor);
        }
    }
    let mut keys: BTreeSet<String> = (0..psl::key_count())
        .map(|i| psl::key(i).to_string())
        .collect();
    keys.extend(any_below.iter().cloned());
    for k in &keys {
        assert_eq!(psl::rule_one_label_below(k), one_below.contains(k), "{k}");
        assert_eq!(psl::rule_below(k), any_below.contains(k), "{k}");
        let x = format!("unlisted-label.{k}");
        assert!(
            !psl::rule_one_label_below(&x) && !psl::rule_below(&x),
            "{x}"
        );
    }
    // Keys are sorted bytewise, unique and lower case, for the binary search.
    for i in 1..psl::key_count() {
        assert!(psl::key(i - 1).as_bytes() < psl::key(i).as_bytes());
    }
    for i in 0..psl::key_count() {
        assert!(
            !psl::key(i).bytes().any(|b| b.is_ascii_uppercase()),
            "{}",
            psl::key(i)
        );
        assert!(psl::key(i).is_ascii());
    }
}

#[test]
fn third_party_names_agree_with_a_slow_reference() {
    let rules = rules_from_table();
    let index = by_tld(&rules);
    let mut tried = 0;
    for r in rules.iter().filter(|r| r.private).take(4000) {
        let base: Vec<&str> = r
            .labels
            .iter()
            .map(|l| if l == "*" { "w" } else { l.as_str() })
            .collect();
        let base = base.join(".");
        for name in [
            base.clone(),
            format!("x.{base}"),
            base.split_once('.')
                .map(|p| p.1.to_string())
                .unwrap_or_default(),
        ] {
            if name.is_empty() {
                continue;
            }
            let labels: Vec<&str> = name.split('.').collect();
            let slow = (0..labels.len()).any(|i| {
                let s = labels[i..].join(".");
                let (k, section) = slow_prevailing(&s, &index);
                k == labels.len() - i && section == Section::Private
            });
            assert_eq!(psl::at_or_under_private_suffix(&name), slow, "{name}");
            tried += 1;
        }
    }
    assert!(tried > 3000);
}

#[test]
fn public_suffix_vectors_agree() {
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/engagement-grant/public-suffix.json"
    ));
    let doc: Value = serde_json::from_str(text).unwrap();
    assert_eq!(doc["version"], psl::VERSION);
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() > 800);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        assert_eq!(
            psl::public_suffix(name),
            c["publicSuffix"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            psl::is_public_suffix(name),
            c["isPublicSuffix"].as_bool().unwrap(),
            "{name}"
        );
        let section = psl::public_suffix_section(name).map(Section::as_str);
        assert_eq!(section, c["section"].as_str(), "{name}");
        assert_eq!(
            psl::rule_one_label_below(name),
            c["ruleOneLabelBelow"].as_bool().unwrap(),
            "{name}"
        );
        assert_eq!(
            psl::rule_below(name),
            c["ruleBelow"].as_bool().unwrap(),
            "{name}"
        );
        assert_eq!(
            psl::at_or_under_private_suffix(name),
            c["atOrUnderPrivateSuffix"].as_bool().unwrap(),
            "{name}"
        );
    }
}

#[test]
fn versions_record_the_pinned_list_and_separators() {
    let text = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/engagement-grant/versions.json"
    ));
    let v: Value = serde_json::from_str(text).unwrap();
    let list = &v["publicSuffixList"];
    assert_eq!(list["version"], psl::VERSION);
    assert_eq!(list["commit"], psl::COMMIT);
    assert_eq!(list["sha256"], psl::SHA256);
    assert_eq!(list["keys"], psl::key_count() as u64);
    assert_eq!(list["rules"], rules_from_table().len() as u64);
    let sep = &v["separators"];
    assert_eq!(sep["unicodeVersion"], SEPARATOR_UNICODE_VERSION);
    assert_eq!(sep["count"], u64::from(SEPARATOR_COUNT));
    assert_eq!(sep["sha256"], SEPARATOR_SHA256);
    // The digest is SHA-256 over the set's JSON form, recomputed here.
    let ranges: Vec<Value> = separator_ranges()
        .iter()
        .map(|(lo, hi)| serde_json::json!([lo, hi]))
        .collect();
    let form = serde_json::json!({
        "count": SEPARATOR_COUNT,
        "ranges": ranges,
        "unicodeVersion": SEPARATOR_UNICODE_VERSION,
    });
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(crate::jcs::canonicalize(&form));
    assert_eq!(hex::encode(digest), SEPARATOR_SHA256);
}

// -----------------------------------------------------------------------------
// Domain selectors (3.3.2)
// -----------------------------------------------------------------------------

fn fields<'a>(name: &'a str, policy: &'a str) -> DomainSelectorFields<'a> {
    DomainSelectorFields {
        name,
        wildcard_policy: policy,
        max_depth: None,
        approval_reference: false,
        third_party_authorization: false,
        shared_address: false,
    }
}

fn refusal(f: &DomainSelectorFields<'_>, role: EntryRole, stage: Stage) -> (&'static str, String) {
    let e = check_domain_selector(f, role, stage).unwrap_err();
    (e.code, e.path)
}

const ROLES: [EntryRole; 4] = [
    EntryRole::Allow,
    EntryRole::Deny,
    EntryRole::CriticalityBelowDefault,
    EntryRole::CriticalityAtOrAboveDefault,
];

#[test]
fn kinds_outside_profile_one_are_refused() {
    assert_eq!(SelectorKind::parse("domain").unwrap(), SelectorKind::Domain);
    assert_eq!(
        SelectorKind::parse("ipRange").unwrap(),
        SelectorKind::IpRange
    );
    for k in [
        "cloudAccount",
        "cloudResource",
        "repository",
        "Domain",
        "url",
        "",
    ] {
        let e = SelectorKind::parse(k).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            (codes::KIND_NOT_IN_PROFILE, ""),
            "{k}"
        );
    }
    assert_eq!(SelectorKind::Domain.as_str(), "domain");
    assert_eq!(SelectorKind::IpRange.as_str(), "ipRange");
}

#[test]
fn policies_follow_the_role_table() {
    for p in WildcardPolicy::ALL {
        assert_eq!(WildcardPolicy::parse(p.as_str()).unwrap(), p);
    }
    for bad in ["exact", "EXACT_ONLY", "single-level", "", "subdomains"] {
        assert_eq!(
            code_of(WildcardPolicy::parse(bad)),
            codes::WILDCARD_POLICY_UNKNOWN
        );
    }
    use EntryRole::*;
    use WildcardPolicy::*;
    let table = [
        (ExactOnly, [true, true, true, true]),
        (SingleLevel, [true, false, true, true]),
        (AllSubdomains, [true, false, true, true]),
        (NameAndSubdomains, [false, true, true, true]),
    ];
    for (p, allowed) in table {
        for (role, ok) in ROLES.iter().zip(allowed) {
            assert_eq!(p.allowed_in(*role), ok, "{p:?} in {role:?}");
        }
    }
    let f = fields("example.com", "name_and_subdomains");
    assert_eq!(
        refusal(&f, Allow, Stage::Build),
        (codes::SELECTOR_FORM_NOT_ALLOWED, "/wildcardPolicy".into())
    );
    let f = fields("example.com", "single_level");
    assert_eq!(
        refusal(&f, Deny, Stage::Validate),
        (codes::SELECTOR_FORM_NOT_ALLOWED, "/wildcardPolicy".into())
    );
    let f = fields("example.com", "everything");
    assert_eq!(
        refusal(&f, Allow, Stage::Build),
        (codes::WILDCARD_POLICY_UNKNOWN, "/wildcardPolicy".into())
    );
    // The name is read first.
    let f = fields("Bad_Name.com", "everything");
    assert_eq!(
        refusal(&f, Allow, Stage::Build),
        (codes::HOST_BAD_LABEL, "/name".into())
    );
    let f = fields("Example.com", "exact_only");
    assert_eq!(
        refusal(&f, Allow, Stage::Validate),
        (codes::NOT_CANONICAL, "/name".into())
    );
    let ok = check_domain_selector(&f, Allow, Stage::Build).unwrap();
    assert!(ok.lowered);
    assert_eq!(ok.selector.name, "example.com");
}

#[test]
fn max_depth_and_approval_rules() {
    let mut f = fields("example.com", "all_subdomains");
    f.approval_reference = true;
    assert_eq!(
        refusal(&f, EntryRole::Allow, Stage::Build),
        (codes::MISSING_MAX_DEPTH, "/maxDepth".into())
    );
    for bad in [-1, 0, 1, 128, 1 << 40] {
        f.max_depth = Some(bad);
        assert_eq!(
            refusal(&f, EntryRole::Allow, Stage::Build),
            (codes::MAX_DEPTH_INVALID, "/maxDepth".into()),
            "{bad}"
        );
    }
    // Below example.com (11 bytes) at most 121 labels fit (round 6 V10).
    for good in [2, 64, 121] {
        f.max_depth = Some(good);
        let c = check_domain_selector(&f, EntryRole::Allow, Stage::Build).unwrap();
        assert_eq!(c.selector.max_depth, Some(good as u8));
    }
    for over in [122, 127] {
        f.max_depth = Some(over);
        let (code, path) = refusal(&f, EntryRole::Allow, Stage::Validate);
        assert_eq!((code, path.as_str()), (codes::NOT_CANONICAL, "/maxDepth"));
        // A builder writes 121 and reports it.
        let c = check_domain_selector(&f, EntryRole::Allow, Stage::Build).unwrap();
        assert_eq!(
            c.selector,
            sel("example.com", WildcardPolicy::AllSubdomains, Some(121))
        );
        assert_eq!(
            c.capped_from,
            Some(sel(
                "example.com",
                WildcardPolicy::AllSubdomains,
                Some(over as u8)
            ))
        );
    }
    // Without approval.
    f.approval_reference = false;
    f.max_depth = Some(3);
    assert_eq!(
        refusal(&f, EntryRole::Allow, Stage::Validate),
        (codes::WILDCARD_UNAPPROVED, "/approvalReference".into())
    );
    // maxDepth anywhere else.
    for (policy, role) in [
        ("single_level", EntryRole::Allow),
        ("exact_only", EntryRole::Allow),
        ("all_subdomains", EntryRole::CriticalityBelowDefault),
        ("name_and_subdomains", EntryRole::Deny),
    ] {
        let mut f = fields("example.com", policy);
        f.max_depth = Some(3);
        assert_eq!(
            refusal(&f, role, Stage::Build),
            (codes::MAX_DEPTH_INVALID, "/maxDepth".into())
        );
    }
    // approvalReference outside allow entries.
    for role in [
        EntryRole::Deny,
        EntryRole::CriticalityBelowDefault,
        EntryRole::CriticalityAtOrAboveDefault,
    ] {
        let mut f = fields("example.com", "exact_only");
        f.approval_reference = true;
        assert_eq!(
            refusal(&f, role, Stage::Build),
            (codes::APPROVAL_NOT_ALLOWED, "/approvalReference".into())
        );
    }
    // approvalReference on other allow forms is allowed.
    let mut f = fields("example.com", "single_level");
    f.approval_reference = true;
    check_domain_selector(&f, EntryRole::Allow, Stage::Build).unwrap();
}

#[test]
fn third_party_names_need_authorization_in_builders() {
    assert_eq!(
        psl::public_suffix_section("github.io"),
        Some(Section::Private)
    );
    for name in ["github.io", "foo.github.io", "a.b.github.io"] {
        let f = fields(name, "exact_only");
        assert_eq!(
            refusal(&f, EntryRole::Allow, Stage::Build),
            (
                codes::THIRD_PARTY_UNAPPROVED,
                "/thirdPartyAuthorization".into()
            ),
            "{name}"
        );
        // Builders only (section 4).
        check_domain_selector(&f, EntryRole::Allow, Stage::Validate).unwrap();
        // Other roles never ask.
        check_domain_selector(&f, EntryRole::Deny, Stage::Build).unwrap();
        let mut g = f;
        g.third_party_authorization = true;
        let c = check_domain_selector(&g, EntryRole::Allow, Stage::Build).unwrap();
        assert_eq!(c.notes, vec![codes::NOTE_THIRD_PARTY_SELECTOR]);
    }
    let mut f = fields("foo.github.io", "single_level");
    f.third_party_authorization = true;
    assert_eq!(
        refusal(&f, EntryRole::Allow, Stage::Build),
        (
            codes::THIRD_PARTY_NOT_EXACT,
            "/thirdPartyAuthorization".into()
        )
    );
    let mut f = fields("foo.github.io", "exact_only");
    f.third_party_authorization = true;
    assert_eq!(
        refusal(&f, EntryRole::Deny, Stage::Build),
        (
            codes::SELECTOR_FORM_NOT_ALLOWED,
            "/thirdPartyAuthorization".into()
        )
    );
    // An ICANN suffix is not a third party.
    check_domain_selector(
        &fields("example.co.uk", "exact_only"),
        EntryRole::Allow,
        Stage::Build,
    )
    .unwrap();
    check_domain_selector(
        &fields("co.uk", "exact_only"),
        EntryRole::Allow,
        Stage::Build,
    )
    .unwrap();
}

#[test]
fn public_suffix_rules_for_selectors() {
    // E6.
    let e = domain_shorthand("*.co.uk", ShorthandList::Assets).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::WILDCARD_PUBLIC_SUFFIX, "")
    );
    domain_shorthand("*.example.co.uk", ShorthandList::Assets).unwrap();
    // Every role refuses a wildcard on a public suffix.
    for role in ROLES {
        for policy in WildcardPolicy::ALL {
            if policy == WildcardPolicy::ExactOnly || !policy.allowed_in(role) {
                continue;
            }
            let mut f = fields("co.uk", policy.as_str());
            if policy == WildcardPolicy::AllSubdomains && role == EntryRole::Allow {
                f.max_depth = Some(2);
                f.approval_reference = true;
            }
            assert_eq!(
                refusal(&f, role, Stage::Build),
                (codes::WILDCARD_PUBLIC_SUFFIX, "/name".into())
            );
        }
    }
    // A rule below within reach: widening roles only.
    for name in ["kawasaki.jp", "amazonaws.com"] {
        let f = fields(name, "single_level");
        for role in [EntryRole::Allow, EntryRole::CriticalityBelowDefault] {
            assert_eq!(
                refusal(&f, role, Stage::Build),
                (codes::WILDCARD_SPANS_PUBLIC_SUFFIX, "/name".into()),
                "{name}"
            );
        }
        check_domain_selector(&f, EntryRole::CriticalityAtOrAboveDefault, Stage::Build).unwrap();
        check_domain_selector(
            &fields(name, "name_and_subdomains"),
            EntryRole::Deny,
            Stage::Build,
        )
        .unwrap();
        check_domain_selector(&fields(name, "exact_only"), EntryRole::Allow, Stage::Build).unwrap();
    }
    // single_level reaches one label; all_subdomains any depth.
    let deep = (0..psl::key_count())
        .map(psl::key)
        .find(|k| {
            psl::rule_below(k)
                && !psl::rule_one_label_below(k)
                && !psl::is_public_suffix(k)
                && !psl::at_or_under_private_suffix(k)
                && build_name(k).is_ok()
        })
        .expect("a name with a rule two labels below");
    check_domain_selector(
        &fields(deep, "single_level"),
        EntryRole::Allow,
        Stage::Build,
    )
    .unwrap();
    let mut f = fields(deep, "all_subdomains");
    f.max_depth = Some(2);
    f.approval_reference = true;
    assert_eq!(
        refusal(&f, EntryRole::Allow, Stage::Build),
        (codes::WILDCARD_SPANS_PUBLIC_SUFFIX, "/name".into()),
        "{deep}"
    );
    // exact_only may name a public suffix.
    check_domain_selector(
        &fields("co.uk", "exact_only"),
        EntryRole::Allow,
        Stage::Build,
    )
    .unwrap();
}

#[test]
fn shared_address_and_metadata_names() {
    let mut f = fields("cdn.example.com", "name_and_subdomains");
    f.shared_address = true;
    let c = check_domain_selector(&f, EntryRole::Deny, Stage::Build).unwrap();
    assert_eq!(c.notes, vec![codes::NOTE_SHARED_ADDRESS_DENY]);
    let mut f = fields("cdn.example.com", "exact_only");
    f.shared_address = true;
    for role in [EntryRole::Allow, EntryRole::CriticalityAtOrAboveDefault] {
        assert_eq!(
            refusal(&f, role, Stage::Build),
            (codes::SELECTOR_FORM_NOT_ALLOWED, "/sharedAddress".into())
        );
    }
    // An exact allow on a metadata name is refused; a wider one is noted.
    let f = fields("metadata.google.internal", "exact_only");
    assert_eq!(
        refusal(&f, EntryRole::Allow, Stage::Build),
        (codes::METADATA_ENDPOINT_IN_SCOPE, "/name".into())
    );
    assert_eq!(
        refusal(
            &fields("METADATA.google.internal", "exact_only"),
            EntryRole::Allow,
            Stage::Build
        ),
        (codes::METADATA_ENDPOINT_IN_SCOPE, "/name".into())
    );
    let c = check_domain_selector(
        &fields("google.internal", "single_level"),
        EntryRole::Allow,
        Stage::Build,
    )
    .unwrap();
    assert_eq!(c.notes, vec![codes::NOTE_METADATA_IN_SELECTOR]);
    let c = check_domain_selector(
        &fields("metadata.google.internal", "name_and_subdomains"),
        EntryRole::Deny,
        Stage::Build,
    )
    .unwrap();
    assert!(c.notes.is_empty());
    check_domain_selector(
        &fields("metadata.google.internal", "exact_only"),
        EntryRole::CriticalityAtOrAboveDefault,
        Stage::Build,
    )
    .unwrap();
    assert_eq!(
        code_of(domain_shorthand("*.internal", ShorthandList::Assets)),
        codes::HOST_SINGLE_LABEL
    );
}

#[test]
fn shorthand_strings() {
    assert_eq!(shorthand_family("203.0.113.0/24"), ShorthandFamily::Prefix);
    assert_eq!(shorthand_family("2001:db8::/32"), ShorthandFamily::Prefix);
    assert_eq!(shorthand_family("203.0.113.7"), ShorthandFamily::Address);
    assert_eq!(shorthand_family("2001:db8::7"), ShorthandFamily::Address);
    assert_eq!(shorthand_family("127.1"), ShorthandFamily::Address);
    assert_eq!(shorthand_family("example.com"), ShorthandFamily::Name);
    assert_eq!(shorthand_family("0x7f.1"), ShorthandFamily::Name);
    assert_eq!(shorthand_family(""), ShorthandFamily::Name);

    let s = domain_shorthand("App.Example.com", ShorthandList::Assets).unwrap();
    assert_eq!(s.checked.selector.policy, WildcardPolicy::ExactOnly);
    assert_eq!(s.checked.selector.name, "app.example.com");
    assert!(s.checked.lowered && !s.widened_deny);
    let s = domain_shorthand("*.example.com", ShorthandList::Assets).unwrap();
    assert_eq!(s.checked.selector.policy, WildcardPolicy::SingleLevel);
    assert_eq!(s.checked.selector.name, "example.com");
    for text in ["example.com", "*.example.com"] {
        let s = domain_shorthand(text, ShorthandList::HardDeny).unwrap();
        assert_eq!(s.checked.selector.policy, WildcardPolicy::NameAndSubdomains);
        assert_eq!(s.checked.selector.name, "example.com");
        assert!(s.widened_deny);
    }
    let hi = ShorthandList::Criticality {
        at_or_above_default: true,
    };
    let lo = ShorthandList::Criticality {
        at_or_above_default: false,
    };
    // Round 13 F13-7: at or above the default, a bare name widens too, and
    // is reported; below the default it stays exact.
    let bare = domain_shorthand("db.example.com", hi).unwrap();
    assert_eq!(
        bare.checked.selector.policy,
        WildcardPolicy::NameAndSubdomains
    );
    assert_eq!(bare.checked.selector.name, "db.example.com");
    assert!(bare.widened_criticality && !bare.widened_deny);
    let bare = domain_shorthand("db.example.com", lo).unwrap();
    assert_eq!(bare.checked.selector.policy, WildcardPolicy::ExactOnly);
    assert!(!bare.widened_criticality);
    assert_eq!(
        domain_shorthand("*.example.com", hi)
            .unwrap()
            .checked
            .selector
            .policy,
        WildcardPolicy::NameAndSubdomains
    );
    assert_eq!(
        domain_shorthand("*.example.com", lo)
            .unwrap()
            .checked
            .selector
            .policy,
        WildcardPolicy::SingleLevel
    );
    // Round 12 F12-12 and round 13 F13-7: a name at or above the default,
    // bare or `*.name`, reports widened_criticality; nothing else does.
    for (text, list, widened) in [
        ("*.example.com", hi, true),
        ("db.example.com", hi, true),
        ("*.example.com", lo, false),
        ("db.example.com", lo, false),
        ("*.example.com", ShorthandList::Assets, false),
        ("*.example.com", ShorthandList::HardDeny, false),
    ] {
        let s = domain_shorthand(text, list).unwrap();
        assert_eq!(s.widened_criticality, widened, "{text} {list:?}");
        assert!(!(s.widened_criticality && s.widened_deny));
    }
    for bad in [
        "*",
        "**.example.com",
        "a.*.example.com",
        "*.*.example.com",
        "*example.com",
        "example.*",
    ] {
        let e = domain_shorthand(bad, ShorthandList::Assets).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            (codes::WILDCARD_POSITION, ""),
            "{bad}"
        );
    }
    let e = domain_shorthand("*.foo.github.io", ShorthandList::Assets).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::THIRD_PARTY_UNAPPROVED, "")
    );
    assert_eq!(
        code_of(domain_shorthand("*.example.com.", ShorthandList::Assets)),
        codes::HOST_TRAILING_DOT
    );
}

// -----------------------------------------------------------------------------
// Matching and containment
// -----------------------------------------------------------------------------

fn sel(name: &str, policy: WildcardPolicy, max_depth: Option<u8>) -> DomainSelector {
    DomainSelector {
        name: name.into(),
        policy,
        max_depth,
    }
}

#[test]
fn matching_is_label_wise_without_case() {
    let s = sel("example.com", WildcardPolicy::SingleLevel, None);
    assert!(s.matches("a.example.com"));
    assert!(s.matches("A.EXAMPLE.com"));
    for no in [
        "example.com",
        "evil-example.com",
        "a.b.example.com",
        "a.b.example.com.evil",
        "aexample.com",
        ".example.com",
        "a.example.co",
    ] {
        assert!(!s.matches(no), "{no}");
    }
    let e = sel("example.com", WildcardPolicy::ExactOnly, None);
    assert!(e.matches("Example.Com") && !e.matches("a.example.com"));
    let a = sel("example.com", WildcardPolicy::AllSubdomains, Some(2));
    assert!(a.matches("a.example.com") && a.matches("a.b.example.com"));
    assert!(!a.matches("a.b.c.example.com") && !a.matches("example.com"));
    let n = sel("example.com", WildcardPolicy::NameAndSubdomains, None);
    assert!(
        n.matches("example.com") && n.matches("a.b.c.d.example.com") && !n.matches("xexample.com")
    );
}

#[test]
fn containment_follows_section_5() {
    use WildcardPolicy::*;
    let p = sel("example.com", AllSubdomains, Some(3));
    assert!(p.contains(&sel("a.example.com", ExactOnly, None)));
    assert!(p.contains(&sel("a.example.com", SingleLevel, None)));
    assert!(p.contains(&sel("a.example.com", AllSubdomains, Some(2))));
    assert!(!p.contains(&sel("a.example.com", AllSubdomains, Some(3))));
    assert!(!p.contains(&sel("example.com", ExactOnly, None)));
    assert!(p.contains(&sel("example.com", SingleLevel, None)));
    assert!(p.contains(&sel("example.com", AllSubdomains, Some(3))));
    assert!(!p.contains(&sel("example.com", AllSubdomains, Some(4))));
    let s = sel("example.com", SingleLevel, None);
    assert!(s.contains(&sel("a.example.com", ExactOnly, None)));
    assert!(!s.contains(&sel("a.example.com", SingleLevel, None)));
    assert!(!s.contains(&sel("example.com", AllSubdomains, Some(2))));
    let n = sel("example.com", NameAndSubdomains, None);
    assert!(n.contains(&sel("a.b.example.com", NameAndSubdomains, None)));
    assert!(n.contains(&sel("example.com", ExactOnly, None)));
    assert!(!n.contains(&sel("example.org", ExactOnly, None)));
}

fn label_strategy() -> impl Strategy<Value = String> {
    prop::sample::select(vec!["a", "b", "example", "com", "x-y", "xn--bcher-kva"])
        .prop_map(str::to_string)
}

fn name_strategy(min: usize, max: usize) -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(label_strategy(), min..=max)
}

fn policy_strategy() -> impl Strategy<Value = (WildcardPolicy, Option<u8>)> {
    prop_oneof![
        Just((WildcardPolicy::ExactOnly, None)),
        Just((WildcardPolicy::SingleLevel, None)),
        (2u8..=4).prop_map(|d| (WildcardPolicy::AllSubdomains, Some(d))),
        Just((WildcardPolicy::NameAndSubdomains, None)),
    ]
}

/// The slow reference: compare label lists.
fn slow_matches(s: &DomainSelector, host: &[String]) -> bool {
    let anchor: Vec<&str> = s.name.split('.').collect();
    if host.len() < anchor.len() {
        return false;
    }
    let depth = host.len() - anchor.len();
    let tail_equal = host[depth..]
        .iter()
        .zip(&anchor)
        .all(|(h, a)| h.eq_ignore_ascii_case(a));
    if !tail_equal {
        return false;
    }
    match s.policy {
        WildcardPolicy::ExactOnly => depth == 0,
        WildcardPolicy::SingleLevel => depth == 1,
        WildcardPolicy::AllSubdomains => depth >= 1 && depth <= usize::from(s.max_depth.unwrap()),
        WildcardPolicy::NameAndSubdomains => true,
    }
}

proptest! {
    #![proptest_config(fixed(0x6e61_6d65, 4000))]

    /// Selector matching agrees with a slow label-list reference.
    #[test]
    fn matching_agrees_with_the_slow_reference(
        anchor in name_strategy(1, 3),
        (policy, max_depth) in policy_strategy(),
        host in name_strategy(1, 7),
        upper in any::<u8>(),
    ) {
        let s = DomainSelector { name: anchor.join("."), policy, max_depth };
        let mut host_text = host.join(".");
        if upper % 3 == 0 {
            host_text = host_text.to_ascii_uppercase();
        }
        prop_assert_eq!(s.matches(&host_text), slow_matches(&s, &host));
        // Stray dots and lookalike suffixes never match.
        let trailing = format!("{host_text}.");
        prop_assert!(!s.matches(&trailing));
        let glued = format!("x{}", s.name);
        prop_assert!(!s.matches(&glued));
    }

    /// Containment is sound and complete for one parent.
    #[test]
    fn containment_agrees_with_matching(
        anchor in name_strategy(1, 3),
        (pp, pd) in policy_strategy(),
        extra in name_strategy(0, 2),
        (cp, cd) in policy_strategy(),
    ) {
        let parent = DomainSelector { name: anchor.join("."), policy: pp, max_depth: pd };
        let mut child_labels = extra.clone();
        child_labels.extend(anchor.iter().cloned());
        let child = DomainSelector { name: child_labels.join("."), policy: cp, max_depth: cd };
        let witnesses: Vec<String> = (0..=8)
            .map(|k| {
                let mut l = vec!["z".to_string(); k];
                l.extend(child_labels.iter().cloned());
                l.join(".")
            })
            .collect();
        let sound = witnesses.iter().all(|h| !child.matches(h) || parent.matches(h));
        prop_assert_eq!(parent.contains(&child), sound);
    }

    /// The builder's name is idempotent: building the canonical name again
    /// gives the same bytes, and the validator accepts it.
    #[test]
    fn building_a_name_is_idempotent(text in "[a-zA-Z0-9.\\-]{0,40}") {
        if let Ok(b) = build_name(&text) {
            let again = build_name(&b.name).unwrap();
            prop_assert_eq!(&again.name, &b.name);
            prop_assert!(!again.lowered);
            prop_assert!(validate_name(&b.name).is_ok());
            prop_assert!(check_target_host(&text).is_ok());
            // Inputs equal without case give the same bytes.
            let flipped: String = text.chars().map(|c| if c.is_ascii_lowercase() { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() }).collect();
            prop_assert_eq!(build_name(&flipped).unwrap().name, b.name);
        } else {
            let code = build_name(&text).unwrap_err().code;
            prop_assert_eq!(validate_name(&text).unwrap_err().code, code);
        }
    }

    /// A-labels: whatever decodes and encodes back passes, and passing
    /// labels round-trip through the decoder and encoder.
    #[test]
    fn a_labels_round_trip(points in prop::collection::vec(prop_oneof![0x61u32..0x7b, 0xa0u32..0x2fff, 0x3000u32..0xd7ff, 0x10000u32..0x10ffff], 1..8)) {
        let chars: Vec<char> = points.iter().filter_map(|p| char::from_u32(*p)).collect();
        prop_assume!(chars.iter().any(|c| !c.is_ascii()));
        let label = format!("xn--{}", punycode::encode(&chars).unwrap());
        match check_a_label(&label, false) {
            Ok(decoded) => {
                prop_assert_eq!(&decoded, &chars);
                prop_assert!(!chars.iter().any(|c| holds_separator(*c)));
            }
            Err(e) => {
                prop_assert_eq!(e.code, codes::HOST_BAD_A_LABEL);
                prop_assert!(chars.iter().any(|c| holds_separator(*c)));
            }
        }
    }
}

// -----------------------------------------------------------------------------
// The canonical form of allow domain selectors (3.3.7, Z6)
// -----------------------------------------------------------------------------

fn tcp(ports: &[&str]) -> ServiceSet {
    let list: Vec<Value> = ports
        .iter()
        .map(|p| Value::String((*p).to_string()))
        .collect();
    crate::engagement::addresses::services::build_services(
        &serde_json::json!([{"protocol": "tcp", "ports": list}]),
    )
    .unwrap()
    .services
}

fn allow(
    name: &str,
    policy: WildcardPolicy,
    max_depth: Option<u8>,
    services: ServiceSet,
) -> DomainAllow {
    DomainAllow {
        selector: sel(name, policy, max_depth),
        services,
        approval_reference: None,
        third_party_authorization: None,
    }
}

#[test]
fn larger_selectors_absorb_services() {
    use WildcardPolicy::*;
    // The record's example.
    let set = reduce_domain_allow(&[
        allow("example.com", SingleLevel, None, tcp(&["443"])),
        allow("www.example.com", ExactOnly, None, tcp(&["443", "22"])),
    ])
    .unwrap();
    assert!(set.dropped.is_empty());
    assert_eq!(set.entries.len(), 2);
    assert_eq!(set.entries[1].entry.selector.name, "www.example.com");
    assert_eq!(set.entries[1].entry.services, tcp(&["22"]));
    assert!(set.entries[1].reduced && !set.entries[0].reduced);
    // Fully held: dropped.
    let set = reduce_domain_allow(&[
        allow("www.example.com", ExactOnly, None, tcp(&["443"])),
        allow("example.com", AllSubdomains, Some(3), tcp(&["443", "80"])),
    ])
    .unwrap();
    assert_eq!(set.dropped, vec![0]);
    assert_eq!(set.entries.len(), 1);
    // Same shape merges.
    let set = reduce_domain_allow(&[
        allow("www.example.com", ExactOnly, None, tcp(&["22"])),
        allow("api.example.com", ExactOnly, None, tcp(&["443"])),
        allow("www.example.com", ExactOnly, None, tcp(&["443"])),
    ])
    .unwrap();
    assert_eq!(set.entries.len(), 2);
    assert_eq!(set.entries[0].entry.selector.name, "api.example.com");
    assert_eq!(set.entries[1].sources, vec![0, 2]);
    assert_eq!(set.entries[1].entry.services, tcp(&["22", "443"]));
    // Different depths are different shapes.
    let set = reduce_domain_allow(&[
        allow("example.com", AllSubdomains, Some(2), tcp(&["443"])),
        allow("example.com", AllSubdomains, Some(3), tcp(&["443"])),
    ])
    .unwrap();
    assert_eq!(set.dropped, vec![0]);
}

#[test]
fn same_shape_with_different_approval_or_authorization_is_a_duplicate() {
    use WildcardPolicy::*;
    let mut x = allow("example.com", AllSubdomains, Some(2), tcp(&["443"]));
    x.approval_reference = Some("CR-1".into());
    let mut y = x.clone();
    y.approval_reference = Some("CR-2".into());
    let e = reduce_domain_allow(&[x.clone(), y]).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), (codes::DUPLICATE_ENTRY, "/1"));
    let mut z = x.clone();
    z.approval_reference = None;
    assert_eq!(
        reduce_domain_allow(&[z, x.clone()]).unwrap_err().code,
        codes::DUPLICATE_ENTRY
    );
    assert_eq!(
        reduce_domain_allow(&[x.clone(), x]).unwrap().entries.len(),
        1
    );
    let mut t = allow("a.foo.github.io", ExactOnly, None, tcp(&["443"]));
    t.third_party_authorization = Some("sha256:aa".into());
    let mut u = t.clone();
    u.third_party_authorization = None;
    assert_eq!(
        reduce_domain_allow(&[t.clone(), u]).unwrap_err().code,
        codes::DUPLICATE_ENTRY
    );
    let mut v = t.clone();
    v.third_party_authorization = Some("sha256:bb".into());
    assert_eq!(
        reduce_domain_allow(&[t, v]).unwrap_err().code,
        codes::DUPLICATE_ENTRY
    );
}

#[test]
fn a_third_party_selector_is_never_reduced_or_dropped() {
    use WildcardPolicy::*;
    let mut t = allow("a.foo.github.io", ExactOnly, None, tcp(&["443"]));
    t.third_party_authorization = Some("sha256:aa".into());
    let set = reduce_domain_allow(&[
        allow("foo.github.io", SingleLevel, None, tcp(&["443", "22"])),
        t.clone(),
    ])
    .unwrap();
    assert!(set.dropped.is_empty());
    assert_eq!(set.entries[0].entry, t);
    assert!(!set.entries[0].reduced);
}

fn universe() -> Vec<String> {
    let labels = ["a", "b", "example", "com"];
    let mut out = vec![String::new()];
    let mut all = Vec::new();
    for _ in 0..5 {
        let mut next = Vec::new();
        for base in &out {
            for l in labels {
                let n = if base.is_empty() {
                    l.to_string()
                } else {
                    format!("{l}.{base}")
                };
                all.push(n.clone());
                next.push(n);
            }
        }
        out = next;
    }
    all
}

fn services_at(set: &[DomainAllow], host: &str) -> ServiceSet {
    set.iter()
        .filter(|e| e.selector.matches(host))
        .fold(ServiceSet::default(), |acc, e| acc.union(&e.services))
}

proptest! {
    #![proptest_config(fixed(0x7265_6475, 300))]

    /// Reduction never widens or narrows what any name may reach, and the
    /// input order does not matter.
    #[test]
    fn reduction_keeps_what_every_name_reaches(
        picks in prop::collection::vec((name_strategy(1, 3), policy_strategy(), prop::sample::subsequence(vec!["22", "80", "443"], 1..=3)), 1..8)
    ) {
        let input: Vec<DomainAllow> = picks
            .iter()
            .map(|(labels, (policy, depth), ports)| allow(&labels.join("."), *policy, *depth, tcp(ports)))
            .collect();
        let set = reduce_domain_allow(&input).unwrap();
        let out: Vec<DomainAllow> = set.entries.iter().map(|e| e.entry.clone()).collect();
        for host in universe() {
            prop_assert_eq!(services_at(&input, &host), services_at(&out, &host), "{}", host);
        }
        prop_assert!(out.windows(2).all(|w| w[0].selector < w[1].selector));
        let mut reversed = input.clone();
        reversed.reverse();
        let again: Vec<DomainAllow> = reduce_domain_allow(&reversed).unwrap().entries.into_iter().map(|e| e.entry).collect();
        prop_assert_eq!(&again, &out);
        // A fixed point.
        let twice: Vec<DomainAllow> = reduce_domain_allow(&out).unwrap().entries.into_iter().map(|e| e.entry).collect();
        prop_assert_eq!(twice, out);
    }
}

#[test]
fn recorded_list_versions() {
    assert!(is_public_suffix_list_version(PUBLIC_SUFFIX_LIST_VERSION));
    check_public_suffix_list_version(PUBLIC_SUFFIX_LIST_VERSION).unwrap();
    check_public_suffix_list_version("2026-12-01_09-15-31_UTC").unwrap();
    for newer in ["2026-12-21_22-43-23_UTC", "2027-01-01_00-00-00_UTC"] {
        assert_eq!(
            code_of(check_public_suffix_list_version(newer)),
            codes::PUBLIC_SUFFIX_LIST_OUTDATED
        );
    }
    for bad in [
        "",
        "2026-12-21",
        "2026-12-21_22-43-22_utc",
        "2026-12-21T22:43:22Z",
        "2026-13-01_00-00-00_UTC",
        "2026-12-00_00-00-00_UTC",
        "2026-12-21_24-00-00_UTC",
        "2026-12-21_22-60-00_UTC",
        "2026-12-21_22-43-22_UTC ",
        "\u{FF12}026-12-21_22-43-22_UTC",
    ] {
        assert_eq!(
            code_of(check_public_suffix_list_version(bad)),
            codes::DATA_VERSION_INVALID,
            "{bad:?}"
        );
    }
}

// =============================================================================
// Round 6: the depth bound, true-only flags and resolution names
// =============================================================================

/// A name of exactly `len` bytes ending in `.example`, built from labels of
/// at most 63 bytes.
fn name_of_len(len: usize) -> String {
    let tail = ".example";
    let mut head = len - tail.len();
    let mut labels = Vec::new();
    while head > 0 {
        // Leave room for a dot before the next label, and never a label of 0.
        let take = if head > 63 { 63.min(head - 2) } else { head };
        labels.push("a".repeat(take));
        // The label, then the dot before the next one, if any.
        head = (head - take).saturating_sub(1);
    }
    let name = format!("{}{tail}", labels.join("."));
    assert_eq!(name.len(), len, "{name}");
    build_name(&name).unwrap();
    name
}

#[test]
fn wildcard_depth_is_bounded_by_253_bytes() {
    use WildcardPolicy::*;
    assert_eq!(depth_bound("example.com"), 121);
    assert_eq!(depth_bound(&name_of_len(249)), 2);
    assert_eq!(depth_bound(&name_of_len(250)), 1);
    assert_eq!(depth_bound(&name_of_len(251)), 1);
    assert_eq!(depth_bound(&name_of_len(252)), 0);
    assert_eq!(depth_bound(&name_of_len(253)), 0);
    // 121 one-letter labels below example.com make 253 bytes; 122 make 255.
    let deepest: String = format!("{}example.com", "a.".repeat(121));
    assert_eq!(deepest.len(), 253);
    build_name(&deepest).unwrap();
    assert_eq!(
        code_of(build_name(&format!("{}example.com", "a.".repeat(122)))),
        codes::HOST_TOO_LONG
    );
    // B = 4: a builder lowers maxDepth 5 to 4; the validator refuses 5.
    let long = name_of_len(245);
    let mut f = fields(&long, "all_subdomains");
    f.approval_reference = true;
    f.max_depth = Some(4);
    let c = check_domain_selector(&f, EntryRole::Allow, Stage::Validate).unwrap();
    assert_eq!(c.capped_from, None);
    f.max_depth = Some(5);
    let c = check_domain_selector(&f, EntryRole::Allow, Stage::Build).unwrap();
    assert_eq!(c.selector, sel(&long, AllSubdomains, Some(4)));
    assert_eq!(c.capped_from, Some(sel(&long, AllSubdomains, Some(5))));
    let e = check_domain_selector(&f, EntryRole::Allow, Stage::Validate).unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::NOT_CANONICAL, "/maxDepth")
    );
    assert!(
        e.detail.contains("a builder writes maxDepth 4"),
        "{}",
        e.detail
    );
    // Capping never skips the other rules: approval is read on the request.
    f.approval_reference = false;
    assert_eq!(
        refusal(&f, EntryRole::Allow, Stage::Build),
        (codes::WILDCARD_UNAPPROVED, "/approvalReference".into())
    );
    // B = 1: one label fits, so all_subdomains is written as single_level.
    for n in [250, 251] {
        let one = name_of_len(n);
        let mut f = fields(&one, "all_subdomains");
        f.approval_reference = true;
        f.max_depth = Some(2);
        let c = check_domain_selector(&f, EntryRole::Allow, Stage::Build).unwrap();
        assert_eq!(c.selector, sel(&one, SingleLevel, None));
        assert_eq!(c.capped_from, Some(sel(&one, AllSubdomains, Some(2))));
        let e = check_domain_selector(&f, EntryRole::Allow, Stage::Validate).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            (codes::NOT_CANONICAL, "/wildcardPolicy")
        );
        assert!(e.detail.contains("single_level"), "{}", e.detail);
        // Still a missing maxDepth first.
        f.max_depth = None;
        assert_eq!(
            refusal(&f, EntryRole::Allow, Stage::Build),
            (codes::MISSING_MAX_DEPTH, "/maxDepth".into())
        );
        for role in [
            EntryRole::CriticalityBelowDefault,
            EntryRole::CriticalityAtOrAboveDefault,
        ] {
            let f = fields(&one, "all_subdomains");
            let c = check_domain_selector(&f, role, Stage::Build).unwrap();
            assert_eq!(c.selector, sel(&one, SingleLevel, None));
            assert_eq!(c.capped_from, Some(sel(&one, AllSubdomains, None)));
            assert_eq!(
                refusal(&f, role, Stage::Validate),
                (codes::NOT_CANONICAL, "/wildcardPolicy".into())
            );
        }
        for (policy, role) in [
            ("single_level", EntryRole::Allow),
            ("name_and_subdomains", EntryRole::Deny),
        ] {
            let c = check_domain_selector(&fields(&one, policy), role, Stage::Validate).unwrap();
            assert_eq!(c.capped_from, None);
        }
    }
    // B = 0: no name fits below, so every wildcard form is refused.
    for len in [252, 253] {
        let full = name_of_len(len);
        for (policy, role) in [
            ("single_level", EntryRole::Allow),
            ("all_subdomains", EntryRole::Allow),
            ("name_and_subdomains", EntryRole::Deny),
            (
                "name_and_subdomains",
                EntryRole::CriticalityAtOrAboveDefault,
            ),
            ("single_level", EntryRole::CriticalityBelowDefault),
        ] {
            let mut f = fields(&full, policy);
            f.approval_reference = role == EntryRole::Allow;
            f.max_depth = (policy == "all_subdomains").then_some(2);
            for stage in [Stage::Build, Stage::Validate] {
                assert_eq!(
                    refusal(&f, role, stage),
                    (codes::SELECTOR_FORM_NOT_ALLOWED, "/wildcardPolicy".into()),
                    "{len} {policy}"
                );
            }
        }
        check_domain_selector(&fields(&full, "exact_only"), EntryRole::Deny, Stage::Build).unwrap();
        // Deny shorthand widens to name_and_subdomains, so it is refused too.
        assert_eq!(
            code_of(domain_shorthand(&full, ShorthandList::HardDeny)),
            codes::SELECTOR_FORM_NOT_ALLOWED
        );
    }
}

proptest! {
    #![proptest_config(fixed(0x0253_0010, 256))]

    /// A builder's selector always fits: some name of at most 253 bytes
    /// matches it at its deepest, and the validator accepts it as written.
    /// The validator accepts a request exactly when no cap applies.
    #[test]
    fn built_depths_are_reachable(len in 11usize..=253, policy in 1usize..4, depth in 2i64..=127) {
        let name = name_of_len(len);
        let policy = WildcardPolicy::ALL[policy];
        let role = if policy == WildcardPolicy::NameAndSubdomains { EntryRole::Deny } else { EntryRole::Allow };
        let mut f = fields(&name, policy.as_str());
        f.approval_reference = role == EntryRole::Allow && policy == WildcardPolicy::AllSubdomains;
        f.max_depth = (policy == WildcardPolicy::AllSubdomains).then_some(depth);
        let room = depth_bound(&name);
        match check_domain_selector(&f, role, Stage::Build) {
            Ok(c) => {
                let deepest = match c.selector.policy {
                    WildcardPolicy::AllSubdomains => u32::from(c.selector.max_depth.unwrap()),
                    _ => 1,
                };
                prop_assert!(deepest <= room);
                let host = format!("{}{name}", "a.".repeat(deepest as usize));
                prop_assert!(host.len() <= MAX_NAME_BYTES, "{} bytes", host.len());
                prop_assert!(c.selector.matches(&host));
                // The built selector validates as written.
                let mut g = fields(&name, c.selector.policy.as_str());
                g.approval_reference = f.approval_reference;
                g.max_depth = c.selector.max_depth.map(i64::from);
                let v = check_domain_selector(&g, role, Stage::Validate);
                prop_assert!(v.is_ok(), "{:?}", v);
                prop_assert_eq!(v.unwrap().selector, c.selector.clone());
                // The request validates exactly when nothing was capped.
                let as_asked = check_domain_selector(&f, role, Stage::Validate);
                prop_assert_eq!(as_asked.is_ok(), c.capped_from.is_none());
                if let Some(from) = c.capped_from {
                    prop_assert_eq!(from.policy, policy);
                    prop_assert_eq!(from.max_depth.map(i64::from), f.max_depth);
                }
            }
            Err(e) => {
                prop_assert_eq!(room, 0);
                prop_assert_eq!(e.code, codes::SELECTOR_FORM_NOT_ALLOWED);
            }
        }
    }
}

#[test]
fn flags_are_true_or_left_out() {
    use serde_json::json;
    assert_eq!(read_true_flag("addressesUnknown", None), Ok(false));
    assert_eq!(
        read_true_flag("addressesUnknown", Some(&json!(true))),
        Ok(true)
    );
    for bad in [
        json!(false),
        json!("true"),
        json!(1),
        json!(null),
        json!([true]),
    ] {
        let e = read_true_flag("addressesUnknown", Some(&bad)).unwrap_err();
        assert_eq!((e.code, e.path.as_str()), (codes::WRONG_TYPE, ""), "{bad}");
        assert!(e.detail.contains("addressesUnknown"), "{}", e.detail);
    }
    let e = read_true_flag("addressesUnknown", Some(&json!(false))).unwrap_err();
    assert!(e.detail.contains("leave it out"), "{}", e.detail);
}

#[test]
fn shared_address_is_a_list_of_hosts_ports_and_addresses() {
    use crate::engagement::addresses::parse_address;
    use serde_json::json;
    let a = |hosts: Value, ports: Value| json!({"hosts": hosts, "tcpPorts": ports, "addresses": ["203.0.113.10/32"]});
    // Round 7 W5: the mark is an object; true is wrong_type now.
    for bad in [
        json!(true),
        json!(false),
        json!(1),
        json!(["a.example.com"]),
    ] {
        let e = read_shared_address(&bad, Stage::Build).unwrap_err();
        assert_eq!((e.code, e.path.as_str()), (codes::WRONG_TYPE, ""), "{bad}");
    }
    let got = read_shared_address(
        &json!({
            "hosts": ["B.example.com", "a.example.com", "b.example.com"],
            "tcpPorts": ["8443", "443"],
            "addresses": ["203.0.113.11/32", "203.0.113.10/32", "2001:db8::/48"]
        }),
        Stage::Build,
    )
    .unwrap();
    assert_eq!(got.value.hosts, ["a.example.com", "b.example.com"]);
    assert_eq!(got.lowered, [0]);
    assert_eq!(got.dropped, [2]);
    assert_eq!(got.host_sources, [1, 0]);
    assert!(got.addresses_merged);
    assert_eq!(got.address_sources, [0, 2]);
    assert_eq!(
        got.value.to_json(),
        json!({
            "hosts": ["a.example.com", "b.example.com"],
            "tcpPorts": ["443", "8443"],
            "addresses": ["203.0.113.10/31", "2001:db8::/48"]
        })
    );
    // Round 8 X1: the exception holds only at a listed address.
    let at = |s: &str| parse_address(s).unwrap();
    assert!(got.value.holds("A.EXAMPLE.COM", 443, at("203.0.113.11")));
    assert!(got.value.holds("b.example.com", 8443, at("2001:db8::5")));
    assert!(!got.value.holds("a.example.com", 443, at("203.0.113.12")));
    assert!(!got.value.holds("a.example.com", 444, at("203.0.113.10")));
    assert!(!got.value.holds("c.example.com", 443, at("203.0.113.10")));
    // A spelling change alone is not a merge.
    let got = read_shared_address(
        &json!({"hosts": ["a.example.com"], "tcpPorts": ["443"], "addresses": ["2001:DB8::/48"]}),
        Stage::Build,
    )
    .unwrap();
    assert!(!got.addresses_merged);
    // The validator refuses what a builder would change.
    for (v, path) in [
        (
            a(json!(["b.example.com", "a.example.com"]), json!(["443"])),
            "/hosts/0",
        ),
        (
            a(json!(["a.example.com", "a.example.com"]), json!(["443"])),
            "/hosts/1",
        ),
        (
            a(json!(["a.example.com"]), json!(["8443", "443"])),
            "/tcpPorts",
        ),
        (
            a(json!(["a.example.com"]), json!(["443", "444"])),
            "/tcpPorts",
        ),
        (
            json!({"hosts": ["a.example.com"], "tcpPorts": ["443"], "addresses": ["203.0.113.10/32", "203.0.113.11/32"]}),
            "/addresses",
        ),
        (
            json!({"hosts": ["a.example.com"], "tcpPorts": ["443"], "addresses": ["2001:DB8::/48"]}),
            "/addresses",
        ),
    ] {
        let e = read_shared_address(&v, Stage::Validate).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            (codes::NOT_CANONICAL, path),
            "{v}"
        );
    }
    // Round 8 X16: ["443", "444"] and ["443-444"] are one form.
    let one = read_shared_address(
        &a(json!(["a.example.com"]), json!(["443", "444"])),
        Stage::Build,
    )
    .unwrap();
    let two = read_shared_address(
        &a(json!(["a.example.com"]), json!(["443-444"])),
        Stage::Build,
    )
    .unwrap();
    assert_eq!(one.value, two.value);
    read_shared_address(
        &a(json!(["a.example.com"]), json!(["443-444"])),
        Stage::Validate,
    )
    .unwrap();
    // Missing or empty members.
    for (v, path) in [
        (
            json!({"tcpPorts": ["443"], "addresses": ["192.0.2.1/32"]}),
            "/hosts",
        ),
        (a(json!([]), json!(["443"])), "/hosts"),
        (
            json!({"hosts": ["a.example.com"], "addresses": ["192.0.2.1/32"]}),
            "/tcpPorts",
        ),
        (a(json!(["a.example.com"]), json!([])), "/tcpPorts"),
        (
            json!({"hosts": ["a.example.com"], "tcpPorts": ["443"]}),
            "/addresses",
        ),
        (
            json!({"hosts": ["a.example.com"], "tcpPorts": ["443"], "addresses": []}),
            "/addresses",
        ),
    ] {
        let e = read_shared_address(&v, Stage::Build).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            (codes::SELECTOR_FORM_NOT_ALLOWED, path),
            "{v}"
        );
    }
    let e = read_shared_address(
        &json!({"hosts": ["a.example.com"], "tcpPorts": ["443"], "addresses": ["192.0.2.1"]}),
        Stage::Build,
    )
    .unwrap_err();
    assert_eq!(e.path, "/addresses/0");
    let e = read_shared_address(
        &json!({"hosts": ["a.example.com"], "tcpPorts": ["443"], "addresses": ["192.0.2.1/32"], "z": 1, "b": 2}),
        Stage::Build,
    )
    .unwrap_err();
    assert_eq!((e.code, e.path.as_str()), (codes::UNKNOWN_MEMBER, "/b"));
    // Too many hosts, or address blocks, after canonicalization.
    let many: Vec<String> = (0..=MAX_SHARED_HOSTS)
        .map(|i| format!("h{i}.example.com"))
        .collect();
    let e = read_shared_address(&a(json!(many), json!(["443"])), Stage::Build).unwrap_err();
    assert_eq!((e.code, e.path.as_str()), (codes::LIST_TOO_LONG, "/hosts"));
    // Round 15 F15-13: 4096 blocks that never merge build; the 4097th is
    // refused.
    assert_eq!(MAX_SHARED_ADDRESSES, 4096);
    let blocks = |n: usize| -> Vec<String> {
        (0..n)
            .map(|i| format!("10.{}.{}.0/24", i / 128, (i % 128) * 2))
            .collect()
    };
    let e = read_shared_address(
        &json!({"hosts": ["a.example.com"], "tcpPorts": ["443"],
                "addresses": blocks(MAX_SHARED_ADDRESSES + 1)}),
        Stage::Build,
    )
    .unwrap_err();
    assert_eq!(
        (e.code, e.path.as_str()),
        (codes::LIST_TOO_LONG, "/addresses")
    );
    let most = json!({"hosts": ["a.example.com"], "tcpPorts": ["443"],
                      "addresses": blocks(MAX_SHARED_ADDRESSES)});
    read_shared_address(&most, Stage::Build).unwrap();
    read_shared_address(&most, Stage::Validate).unwrap();
}

#[test]
fn resolution_names_strict_loose_or_refused() {
    // A 3.3.1 name, written canonically.
    assert_eq!(
        parse_resolution_name("db.example.com"),
        Ok(ResolutionName::Name("db.example.com".into()))
    );
    // Names 3.3.1 refuses but the loose form keeps, with the rule that
    // refused them.
    for (text, refused) in [
        ("_dmarc.example.com", codes::HOST_BAD_LABEL),
        ("a_b.db.example.com", codes::HOST_BAD_LABEL),
        ("-a.db.example.com", codes::HOST_BAD_LABEL),
        ("a-.db.example.com", codes::HOST_BAD_LABEL),
        ("db", codes::HOST_SINGLE_LABEL),
        ("db.123", codes::HOST_NUMERIC_TLD),
        ("192.0.2.1", codes::HOST_IS_ADDRESS),
        ("db.localhost", codes::HOST_SPECIAL_USE),
        ("xn--0.example.com", codes::HOST_BAD_A_LABEL),
        ("xn--fa-hia.example.com", codes::HOST_DEVIATION_CHARACTER),
    ] {
        let got = parse_resolution_name(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(
            got,
            ResolutionName::Loose {
                name: text.into(),
                refused
            },
            "{text}"
        );
        assert!(got.is_loose());
        assert_eq!(got.as_str(), text);
    }
    // Refused outright.
    let long_label = format!("{}.example.com", "a".repeat(64));
    let long_name = format!("{}_", "a.".repeat(126));
    assert_eq!(long_name.len(), 253);
    let too_long = format!("{long_name}a");
    for text in [
        "",
        "Db.example.com",
        "DB_X.example.com",
        "XN--0.example.com",
        "db.example.com.",
        "db..example.com",
        ".db.example.com",
        "db example.com",
        "db.example.com:443",
        "*.example.com",
        "b\u{fc}cher.example",
        long_label.as_str(),
        too_long.as_str(),
    ] {
        let e = parse_resolution_name(text).unwrap_err();
        assert_eq!(
            (e.code, e.path.as_str()),
            (codes::RESOLUTIONS_INVALID, ""),
            "{text:?}"
        );
    }
    assert!(parse_resolution_name(&long_name).unwrap().is_loose());
    let e = parse_resolution_name("Db.example.com").unwrap_err();
    assert!(e.detail.contains("lower case"), "{}", e.detail);
}

#[test]
fn loose_names_match_deny_and_raising_entries_only() {
    let deny = sel("db.example.com", WildcardPolicy::NameAndSubdomains, None);
    let single = sel("example.com", WildcardPolicy::SingleLevel, None);
    let exact = sel("db.example.com", WildcardPolicy::ExactOnly, None);
    let loose = parse_resolution_name("a_b.db.example.com").unwrap();
    assert!(loose.matches(&deny));
    assert!(!loose.matches(&exact));
    assert!(!loose.matches(&single));
    assert!(parse_resolution_name("_x.example.com")
        .unwrap()
        .matches(&single));
    // No substring matching.
    assert!(!parse_resolution_name("a_bdb.example.com")
        .unwrap()
        .matches(&deny));
    assert!(!parse_resolution_name("db.example.com_x")
        .unwrap()
        .matches(&deny));
    // The roles a loose name may match.
    assert!(loose.may_match(EntryRole::Deny));
    assert!(loose.may_match(EntryRole::CriticalityAtOrAboveDefault));
    assert!(!loose.may_match(EntryRole::CriticalityBelowDefault));
    assert!(!loose.may_match(EntryRole::Allow));
    let strict = parse_resolution_name("x.db.example.com").unwrap();
    for role in [
        EntryRole::Allow,
        EntryRole::Deny,
        EntryRole::CriticalityBelowDefault,
        EntryRole::CriticalityAtOrAboveDefault,
    ] {
        assert!(strict.may_match(role));
    }
    assert!(strict.matches(&deny));
}

proptest! {
    #![proptest_config(fixed(0x1005_e004, 512))]

    /// The loose form's matching agrees with a label-list reference, and a
    /// name is never both a 3.3.1 name and a loose one.
    #[test]
    fn loose_matching_agrees_with_the_slow_reference(
        host in prop::collection::vec("[a-z0-9_-]{1,4}", 1..6),
        anchor in prop::collection::vec("[a-z0-9]{1,3}", 2..4),
        (policy, max_depth) in policy_strategy(),
    ) {
        let text = host.join(".");
        let parsed = parse_resolution_name(&text);
        prop_assert!(parsed.is_ok(), "{text}");
        let parsed = parsed.unwrap();
        prop_assert_eq!(parsed.is_loose(), validate_name(&text).is_err());
        let s = DomainSelector { name: anchor.join("."), policy, max_depth };
        prop_assert_eq!(parsed.matches(&s), slow_matches(&s, &host));
    }

    /// Any text gives a name, a loose name or resolutions_invalid, and the
    /// strict form is exactly the validator's.
    #[test]
    fn resolution_names_never_panic(text in "[a-zA-Z0-9_.*: -]{0,24}") {
        match parse_resolution_name(&text) {
            Ok(ResolutionName::Name(n)) => {
                prop_assert_eq!(&n, &text);
                prop_assert!(validate_name(&text).is_ok());
            }
            Ok(ResolutionName::Loose { name, refused }) => {
                prop_assert_eq!(&name, &text);
                prop_assert!(is_loose_name(&text));
                prop_assert_eq!(validate_name(&text).unwrap_err().code, refused);
            }
            Err(e) => {
                prop_assert_eq!(e.code, codes::RESOLUTIONS_INVALID);
                prop_assert!(validate_name(&text).is_err() && !is_loose_name(&text));
            }
        }
    }
}

// =============================================================================
// Value-level vectors (scripts/gen_engagement_value_vectors.py)
// =============================================================================

fn expect_refusal<T: core::fmt::Debug>(r: Result<T, Refusal>, expected: &Value, what: &str) {
    let e = r.expect_err(what);
    assert_eq!(e.code, expected["code"].as_str().unwrap(), "{what}: {e}");
    if let Some(path) = expected.get("path") {
        assert_eq!(e.path, path.as_str().unwrap(), "{what}: {e}");
    }
}

fn selector_json(s: &DomainSelector) -> Value {
    let mut out = serde_json::json!({"name": s.name, "wildcardPolicy": s.policy.as_str()});
    if let Some(d) = s.max_depth {
        out["maxDepth"] = d.into();
    }
    out
}

fn checked_json(c: &CheckedDomainSelector) -> Value {
    let mut out = serde_json::json!({"selector": selector_json(&c.selector), "lowered": c.lowered, "notes": c.notes});
    if let Some(from) = &c.capped_from {
        out["cappedFrom"] = selector_json(from);
    }
    out
}

fn role_of(token: &str) -> EntryRole {
    match token {
        "allow" => EntryRole::Allow,
        "deny" => EntryRole::Deny,
        "criticalityBelowDefault" => EntryRole::CriticalityBelowDefault,
        "criticalityAtOrAboveDefault" => EntryRole::CriticalityAtOrAboveDefault,
        other => panic!("unknown role {other}"),
    }
}

#[test]
fn name_vectors_agree() {
    let doc: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/engagement-grant/names.json"
    )))
    .unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() > 80);
    for c in cases {
        let input = c["input"].as_str().unwrap();
        let entry = &c["entry"];
        match entry.get("name") {
            Some(name) => {
                let b = build_name(input).unwrap_or_else(|e| panic!("{input:?}: {e}"));
                assert_eq!(b.name, name.as_str().unwrap(), "{input:?}");
                assert_eq!(b.lowered, entry["lowered"].as_bool().unwrap(), "{input:?}");
            }
            None => expect_refusal(build_name(input), entry, input),
        }
        if c["validate"].get("ok").is_some() {
            validate_name(input).unwrap_or_else(|e| panic!("{input:?}: {e}"));
        } else {
            expect_refusal(validate_name(input), &c["validate"], input);
        }
        if c["target"].get("ok").is_some() {
            check_target_host(input).unwrap_or_else(|e| panic!("{input:?}: {e}"));
        } else {
            expect_refusal(check_target_host(input), &c["target"], input);
        }
        match c["alias"].get("name") {
            Some(name) => assert_eq!(check_target_alias(input).ok(), name.as_str(), "{input:?}"),
            None => expect_refusal(check_target_alias(input), &c["alias"], input),
        }
    }
}

#[test]
fn selector_vectors_agree() {
    let doc: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/engagement-grant/selectors.json"
    )))
    .unwrap();
    assert_eq!(doc["publicSuffixList"], PUBLIC_SUFFIX_LIST_VERSION);
    for c in doc["cases"].as_array().unwrap() {
        let s = &c["selector"];
        let fields = DomainSelectorFields {
            name: s["name"].as_str().unwrap(),
            wildcard_policy: s["wildcardPolicy"].as_str().unwrap(),
            max_depth: s.get("maxDepth").and_then(Value::as_i64),
            approval_reference: s.get("approvalReference").is_some(),
            third_party_authorization: s.get("thirdPartyAuthorization").is_some(),
            shared_address: s.get("sharedAddress").is_some(),
        };
        let stage = match c["stage"].as_str().unwrap() {
            "build" => Stage::Build,
            _ => Stage::Validate,
        };
        let got = check_domain_selector(&fields, role_of(c["role"].as_str().unwrap()), stage);
        let what = c.to_string();
        if c["expected"].get("code").is_some() {
            expect_refusal(got, &c["expected"], &what);
        } else {
            let got = got.unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(checked_json(&got), c["expected"], "{what}");
        }
    }
    for c in doc["shorthand"].as_array().unwrap() {
        let list = match c["list"].as_str().unwrap() {
            "assets" => ShorthandList::Assets,
            "hardDeny" => ShorthandList::HardDeny,
            "criticalityAtOrAboveDefault" => ShorthandList::Criticality {
                at_or_above_default: true,
            },
            _ => ShorthandList::Criticality {
                at_or_above_default: false,
            },
        };
        let got = domain_shorthand(c["input"].as_str().unwrap(), list);
        let what = c.to_string();
        if c["expected"].get("code").is_some() {
            expect_refusal(got, &c["expected"], &what);
        } else {
            let got = got.unwrap_or_else(|e| panic!("{what}: {e}"));
            let mut json = checked_json(&got.checked);
            json["widenedDeny"] = got.widened_deny.into();
            assert_eq!(json, c["expected"], "{what}");
        }
    }
    for c in doc["kinds"].as_array().unwrap() {
        let got = SelectorKind::parse(c["kind"].as_str().unwrap());
        match c["expected"].get("kind") {
            Some(k) => assert_eq!(got.unwrap().as_str(), k.as_str().unwrap()),
            None => expect_refusal(got, &c["expected"], &c.to_string()),
        }
    }
    let matching = doc["matching"].as_array().unwrap();
    assert!(matching.iter().any(|c| c["matches"] == true));
    for c in matching {
        let s = &c["selector"];
        let selector = DomainSelector {
            name: s["name"].as_str().unwrap().to_string(),
            policy: WildcardPolicy::parse(s["wildcardPolicy"].as_str().unwrap()).unwrap(),
            max_depth: s.get("maxDepth").and_then(Value::as_u64).map(|d| d as u8),
        };
        let host = c["host"].as_str().unwrap();
        assert_eq!(
            selector.matches(host),
            c["matches"].as_bool().unwrap(),
            "{c}"
        );
    }
}

#[test]
fn resolution_name_and_flag_vectors_agree() {
    let doc: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/engagement-grant/selectors.json"
    )))
    .unwrap();
    let cases = doc["resolutionNames"].as_array().unwrap();
    assert!(cases.len() > 20);
    let roles = [
        ("allow", EntryRole::Allow),
        ("deny", EntryRole::Deny),
        (
            "criticalityBelowDefault",
            EntryRole::CriticalityBelowDefault,
        ),
        (
            "criticalityAtOrAboveDefault",
            EntryRole::CriticalityAtOrAboveDefault,
        ),
    ];
    for c in cases {
        let input = c["input"].as_str().unwrap();
        let e = &c["expected"];
        let got = parse_resolution_name(input);
        if e.get("code").is_some() {
            expect_refusal(got, e, input);
            continue;
        }
        let got = got.unwrap_or_else(|err| panic!("{input:?}: {err}"));
        match (&got, e.get("name"), e.get("loose")) {
            (ResolutionName::Name(n), Some(want), None) => assert_eq!(n, want.as_str().unwrap()),
            (ResolutionName::Loose { name, refused }, None, Some(want)) => {
                assert_eq!(name, want.as_str().unwrap());
                assert_eq!(*refused, e["refused"].as_str().unwrap(), "{input:?}");
            }
            other => panic!("{input:?}: {other:?}"),
        }
        let may: Vec<&str> = roles
            .iter()
            .filter(|(_, r)| got.may_match(*r))
            .map(|(t, _)| *t)
            .collect();
        let want: Vec<&str> = e["mayMatch"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(may, want, "{input:?}");
        for m in c["matching"].as_array().unwrap() {
            let s = &m["selector"];
            let selector = DomainSelector {
                name: s["name"].as_str().unwrap().to_string(),
                policy: WildcardPolicy::parse(s["wildcardPolicy"].as_str().unwrap()).unwrap(),
                max_depth: s.get("maxDepth").and_then(Value::as_u64).map(|d| d as u8),
            };
            assert_eq!(
                got.matches(&selector),
                m["matches"].as_bool().unwrap(),
                "{input:?} {m}"
            );
        }
    }
    for c in doc["flags"].as_array().unwrap() {
        let member = c["member"].as_str().unwrap();
        let got = read_true_flag(member, c.get("value"));
        match c["expected"].get("value") {
            Some(v) => assert_eq!(got, Ok(v.as_bool().unwrap()), "{c}"),
            None => expect_refusal(got, &c["expected"], &c.to_string()),
        }
    }
    let shared = doc["sharedAddress"].as_array().unwrap();
    assert!(shared.len() > 15);
    for c in shared {
        let c = &crate::engagement::expand_generated(c);
        let stage = match c["stage"].as_str().unwrap() {
            "build" => Stage::Build,
            _ => Stage::Validate,
        };
        let got = read_shared_address(&c["value"], stage);
        match c["expected"].get("value") {
            Some(v) => {
                let got = got.unwrap_or_else(|e| panic!("{c}: {e}"));
                assert_eq!(&got.value.to_json(), v, "{c}");
                let idx = |k: &str| -> Vec<usize> {
                    c["expected"][k]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x.as_u64().unwrap() as usize)
                        .collect()
                };
                assert_eq!(got.lowered, idx("lowered"), "{c}");
                assert_eq!(got.dropped, idx("dropped"), "{c}");
            }
            None => expect_refusal(got, &c["expected"], &c.to_string()),
        }
    }
}

#[test]
fn shorthand_and_allow_set_vectors_agree() {
    use crate::engagement::addresses::services::build_services;
    use crate::engagement::addresses::shorthand_prefix;
    let doc: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/engagement-grant/selectors.json"
    )))
    .unwrap();
    for c in doc["families"].as_array().unwrap() {
        let input = c["input"].as_str().unwrap();
        let expected = &c["expected"];
        let family = shorthand_family(input);
        let what = c.to_string();
        match c["family"].as_str().unwrap() {
            "prefix" => assert_eq!(family, ShorthandFamily::Prefix, "{what}"),
            "address" => assert_eq!(family, ShorthandFamily::Address, "{what}"),
            _ => assert_eq!(family, ShorthandFamily::Name, "{what}"),
        }
        if family == ShorthandFamily::Name {
            match expected.get("name") {
                Some(n) => assert_eq!(
                    domain_shorthand(input, ShorthandList::Assets)
                        .unwrap()
                        .checked
                        .selector
                        .name,
                    n.as_str().unwrap()
                ),
                None => expect_refusal(
                    domain_shorthand(input, ShorthandList::Assets),
                    expected,
                    &what,
                ),
            }
        } else {
            match expected.get("prefix") {
                Some(t) => assert_eq!(
                    shorthand_prefix(input).unwrap().canonical_text(),
                    t.as_str().unwrap()
                ),
                None => expect_refusal(shorthand_prefix(input), expected, &what),
            }
        }
    }
    for c in doc["domainAllow"].as_array().unwrap() {
        let entries: Vec<DomainAllow> = c["input"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| DomainAllow {
                selector: DomainSelector {
                    name: e["name"].as_str().unwrap().to_string(),
                    policy: WildcardPolicy::parse(e["wildcardPolicy"].as_str().unwrap()).unwrap(),
                    max_depth: e.get("maxDepth").and_then(Value::as_u64).map(|d| d as u8),
                },
                services: build_services(&e["services"]).unwrap().services,
                approval_reference: e
                    .get("approvalReference")
                    .map(|v| v.as_str().unwrap().to_string()),
                third_party_authorization: e
                    .get("thirdPartyAuthorization")
                    .map(|v| v.as_str().unwrap().to_string()),
            })
            .collect();
        let got = reduce_domain_allow(&entries);
        let what = c.to_string();
        if c["expected"].get("code").is_some() {
            expect_refusal(got, &c["expected"], &what);
            continue;
        }
        let got = got.unwrap_or_else(|e| panic!("{what}: {e}"));
        let kept: Vec<Value> = got
            .entries
            .iter()
            .map(|r| {
                let mut entry = selector_json(&r.entry.selector);
                if let Some(a) = &r.entry.approval_reference {
                    entry["approvalReference"] = a.as_str().into();
                }
                if let Some(t) = &r.entry.third_party_authorization {
                    entry["thirdPartyAuthorization"] = t.as_str().into();
                }
                entry["services"] = r.entry.services.to_json();
                serde_json::json!({"entry": entry, "sources": r.sources, "reduced": r.reduced})
            })
            .collect();
        assert_eq!(
            serde_json::json!({"entries": kept, "dropped": got.dropped}),
            c["expected"],
            "{what}"
        );
    }
}

/// Round 14 F14-14 (canon R14-7): on a name of 252 or 253 bytes a wildcard
/// is refused, and the detail asks for a selector object with
/// `exact_only`. In the deny list and a raising criticality entry it also
/// says that a bare name there is widened, so shorthand cannot say it.
#[test]
fn r14_room_rule_detail_asks_for_a_selector_object() {
    for len in [252, 253] {
        let full = name_of_len(len);
        for list in [
            ShorthandList::HardDeny,
            ShorthandList::Criticality {
                at_or_above_default: true,
            },
        ] {
            let e = domain_shorthand(&full, list).unwrap_err();
            assert_eq!(e.code, codes::SELECTOR_FORM_NOT_ALLOWED);
            assert!(
                e.detail.contains("matches only the name itself")
                    && e.detail
                        .contains("write a selector object with wildcardPolicy exact_only")
                    && e.detail.contains("a bare name in this list is widened")
                    && e.detail.contains("targetSelectors"),
                "{len}: {}",
                e.detail
            );
        }
        // In the allow list a bare name is exact_only, so no widening is
        // named.
        let e = domain_shorthand(&format!("*.{full}"), ShorthandList::Assets);
        if let Err(e) = e {
            if e.code == codes::SELECTOR_FORM_NOT_ALLOWED {
                assert!(!e.detail.contains("widened"), "{}", e.detail);
            }
        }
        let mut f = fields(&full, "single_level");
        f.approval_reference = true;
        let e = check_domain_selector(&f, EntryRole::Allow, Stage::Build).unwrap_err();
        assert!(
            e.detail
                .contains("write a selector object with wildcardPolicy exact_only")
                && !e.detail.contains("widened"),
            "{}",
            e.detail
        );
        // The way out works.
        check_domain_selector(&fields(&full, "exact_only"), EntryRole::Deny, Stage::Build).unwrap();
    }
}

/// Round 14 F14-19 (conformance L6): a host written with a scheme or a
/// port keeps its family's code, and the detail says to write the host name
/// alone.
#[test]
fn r14_host_with_scheme_or_port_gets_its_own_detail() {
    for (text, family, host) in [
        (
            "https://edi.partnerco.example",
            ShorthandFamily::Prefix,
            Some("edi.partnerco.example"),
        ),
        (
            "https://EDI.partnerco.example:8443/inbound?x=1",
            ShorthandFamily::Prefix,
            Some("edi.partnerco.example"),
        ),
        (
            "edi.partnerco.example:443",
            ShorthandFamily::Address,
            Some("edi.partnerco.example"),
        ),
        ("*.partnerco.example:443", ShorthandFamily::Address, None),
        ("ftp://[2001:db8::1]/", ShorthandFamily::Prefix, None),
    ] {
        assert_eq!(shorthand_family(text), family, "{text}");
        let e = super::super::addresses::shorthand_prefix(text).unwrap_err();
        let want = match family {
            ShorthandFamily::Prefix => super::super::addresses::parse_prefix(text),
            _ => super::super::addresses::parse_address(text)
                .map(super::super::addresses::Prefix::host),
        }
        .unwrap_err()
        .code;
        assert_eq!(e.code, want, "{text}");
        assert!(
            e.detail
                .starts_with("write the host name alone, with no scheme, port or path"),
            "{text}: {}",
            e.detail
        );
        match host {
            Some(h) => assert!(e.detail.ends_with(&format!(": {h}")), "{}", e.detail),
            None => assert!(!e.detail.contains(": "), "{}", e.detail),
        }
    }
    // Other strings keep their family's own detail.
    for text in [
        "203.0.113.7:443",
        "2001:db8::zz",
        "203.0.113.0/33",
        "edi.partnerco.example:",
        ":443",
        "a:b:443",
    ] {
        assert_eq!(host_with_scheme_or_port_detail(text), None, "{text}");
        let e = super::super::addresses::shorthand_prefix(text).unwrap_err();
        assert!(
            !e.detail.contains("host name alone"),
            "{text}: {}",
            e.detail
        );
    }
    // A valid address or prefix is read as before.
    super::super::addresses::shorthand_prefix("2001:db8::7").unwrap();
    super::super::addresses::shorthand_prefix("203.0.113.0/24").unwrap();
}
