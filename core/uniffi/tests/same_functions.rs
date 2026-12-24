//! The C interface and the UniFFI one (Swift, Kotlin) offer the same functions.
//!
//! A function in one and not in the other must be on a short list here, with a
//! reason. So a new function cannot reach some languages and miss the rest.
//! The checked-in header and bindings must also hold every function.

use std::collections::BTreeSet;

/// The same function under two names: C, then UniFFI. C also has a
/// `robotics_verify_passport`, which reads the passport as a URI.
const TWO_NAMES: &[(&str, &str)] = &[
    (
        "evaluate_authority_freshness",
        "evaluate_authority_freshness_json",
    ),
    ("slhdsa128_generate", "generate_slhdsa128"),
    ("robotics_verify_passport_json", "robotics_verify_passport"),
];

/// In the C interface only.
const C_ONLY: &[(&str, &str)] = &[(
    "string_free",
    "it frees text the C interface hands out, and UniFFI frees its own",
)];

/// In the UniFFI interface only.
const UNIFFI_ONLY: &[(&str, &str)] = &[
    (
        "decode_multikey",
        "C reads a key with vouch_proof_rules, multikeyDecode",
    ),
    (
        "encode_ed25519_multikey",
        "C writes a key with vouch_proof_rules, multikeyEncode",
    ),
    (
        "encode_slhdsa128_multikey",
        "C writes a key with vouch_proof_rules, multikeyEncode",
    ),
    (
        "did_key_from_ed25519",
        "a did:key is \"did:key:\" and the key from multikeyEncode",
    ),
    (
        "ed25519_from_did_key",
        "C reads the key in a did:key with vouch_proof_rules, multikeyDecode",
    ),
    (
        "ed25519_verify",
        "C checks a signature with vouch_proof_rules, ed25519Verify",
    ),
    (
        "ed25519_sign",
        "C signs a whole credential with vouch_sign and has no call for loose bytes",
    ),
];

fn read(path: &str) -> String {
    let full = format!("{}/{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{full}: {e}"))
}

fn is_name(text: &str) -> bool {
    !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Every `vouch_` function of the C interface, without the prefix.
fn c_functions() -> BTreeSet<String> {
    let source = read("src/c_api.rs");
    let mut out = BTreeSet::new();
    for (at, mark) in source.match_indices("extern \"C\" fn vouch_") {
        let rest = &source[at + mark.len()..];
        let name = rest.split('(').next().unwrap().trim();
        assert!(is_name(name), "cannot read the C function name {name:?}");
        assert!(
            source[..at].trim_end().ends_with("pub"),
            "vouch_{name} is not public"
        );
        out.insert(name.to_string());
    }
    out
}

/// Every function in the namespace of the UDL file.
fn uniffi_functions() -> BTreeSet<String> {
    let source = read("src/vouch_core.udl");
    let start = source.find("namespace vouch_core {").unwrap();
    let body = &source[start..start + source[start..].find("\n};").unwrap()];
    let mut out = BTreeSet::new();
    for line in body.lines().map(str::trim) {
        if line.starts_with("//") || !line.contains('(') {
            continue;
        }
        let name = line.split('(').next().unwrap().rsplit(' ').next().unwrap();
        assert!(
            is_name(name) && line.ends_with(");"),
            "cannot read this line of the UDL file: {line}"
        );
        out.insert(name.to_string());
    }
    out
}

/// The name UniFFI gives a function in Swift and Kotlin: `a_b1_c` is `aB1C`.
fn camel(name: &str) -> String {
    let mut words = name.split('_');
    let mut out = words.next().unwrap().to_string();
    for word in words {
        let (first, rest) = word.split_at(1);
        out += &first.to_ascii_uppercase();
        out += rest;
    }
    out
}

#[test]
fn every_function_is_in_both_interfaces() {
    let (c, uniffi) = (c_functions(), uniffi_functions());
    assert!(c.len() > 280 && uniffi.len() > 280);

    let mut c_left = c.clone();
    let mut uniffi_left = uniffi.clone();
    for (ours, theirs) in TWO_NAMES {
        assert!(
            c_left.remove(*ours),
            "vouch_{ours} is not in the C interface"
        );
        assert!(
            uniffi.contains(*theirs),
            "{theirs} is not in the UniFFI interface"
        );
        if !c.contains(*theirs) {
            uniffi_left.remove(*theirs);
        }
    }
    for (name, reason) in C_ONLY {
        assert!(reason.len() > 20, "{name} needs a reason");
        assert!(c_left.remove(*name), "{name} is on the C list for nothing");
    }
    for (name, reason) in UNIFFI_ONLY {
        assert!(reason.len() > 20, "{name} needs a reason");
        assert!(
            uniffi_left.remove(*name),
            "{name} is on the UniFFI list for nothing"
        );
    }
    let no_uniffi: Vec<_> = c_left.difference(&uniffi_left).collect();
    let no_c: Vec<_> = uniffi_left.difference(&c_left).collect();
    assert!(
        no_uniffi.is_empty(),
        "Swift and Kotlin miss these. Add them to vouch_core.udl and lib.rs: {no_uniffi:?}"
    );
    assert!(
        no_c.is_empty(),
        "The C interface misses these. Add them to c_api.rs: {no_c:?}"
    );
}

#[test]
fn the_checked_in_files_hold_every_function() {
    let header = read("../../sdks/cpp/include/vouch_core.h");
    for name in c_functions() {
        assert!(
            header.contains(&format!("vouch_{name}(")),
            "vouch_core.h misses vouch_{name}. Run cbindgen again"
        );
    }
    let swift = read("../../sdks/swift/Sources/VouchCore/vouch_core.swift");
    let kotlin = read("../../sdks/jvm/src/main/kotlin/vouch_core.kt");
    let ffi = read("../../sdks/swift/ffi/vouch_coreFFI.h");
    for name in uniffi_functions() {
        let call = camel(&name);
        assert!(
            swift.contains(&format!("public func {call}(")),
            "vouch_core.swift misses {call}. Run uniffi-bindgen again"
        );
        assert!(
            kotlin.contains(&format!("fun `{call}`(")),
            "vouch_core.kt misses {call}. Run uniffi-bindgen again"
        );
        assert!(
            ffi.contains(&format!("fn_func_{name}(")),
            "vouch_coreFFI.h misses {name}. Run uniffi-bindgen again"
        );
    }
}
