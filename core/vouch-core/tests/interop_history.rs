//! An agent's history: the files and answers of `test-vectors/agent-history`,
//! made by the Python reference, read through the rule every SDK calls.

#![cfg(feature = "trail-file")]

mod common;
use common::ed25519_only;
use serde_json::{json, Value};

const PATHS: [&str; 7] = [
    "auditTrails",
    "auditHeads",
    "flightRecorders",
    "transparency",
    "grants",
    "vitalsDirs",
    "livePasses",
];

/// The vector's arguments, in the names the rule takes, with its paths under
/// the vector's folder.
fn request(folder: &str, did: &Value, args: &Value) -> Value {
    let mut request = json!({"fn": "history", "did": did});
    for (name, value) in args.as_object().unwrap() {
        let name = match name.as_str() {
            "audit_trails" => "auditTrails",
            "audit_heads" => "auditHeads",
            "audit_head_key" => "auditHeadKey",
            "audit_head_signers" => "auditHeadSigners",
            "flight_recorders" => "flightRecorders",
            "vitals_dirs" => "vitalsDirs",
            "live_passes" => "livePasses",
            "log_public_key" => "logPublicKey",
            "mldsa_keys" => "mldsaKeys",
            other => other,
        };
        let value = if PATHS.contains(&name) {
            value
                .as_array()
                .unwrap()
                .iter()
                .map(|p| json!(format!("{folder}/{}", p.as_str().unwrap())))
                .collect()
        } else {
            value.clone()
        };
        request[name] = value;
    }
    request
}

#[test]
fn history_matches_the_reference() {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/agent-history"
    );
    let vector: Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{folder}/vector.json")).unwrap())
            .unwrap();
    for case in vector["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let request = request(folder, &vector["did"], &case["args"]);
        let mut got =
            vouch_core::trail_file::rules_json_text(ed25519_only(&request).to_string()).unwrap();
        // The refs hold the paths as given.
        let prefix = format!("{folder}/");
        let text = got.to_string().replace(&prefix, "");
        got = serde_json::from_str(&text).unwrap();
        // A file found inside a folder is named the way this system joins a
        // path, as Python's os.path.join does: with `\` on Windows. The
        // vector was made where it is `/`.
        if cfg!(windows) {
            for record in got["records"].as_array_mut().unwrap() {
                if let Some(at) = record["ref"].as_str() {
                    record["ref"] = at.replace('\\', "/").into();
                }
            }
        }
        assert_eq!(got, case["answer"], "{name}");

        let table = vouch_core::accountability_json::rules_json(
            &json!({"fn": "historyTable", "did": got["did"], "records": got["records"]}),
        )
        .unwrap();
        assert_eq!(table["table"], case["table"], "{name}");
    }
}

#[test]
fn history_refuses_a_bad_request() {
    for request in [
        json!({"fn": "history", "did": "not-a-did"}),
        json!({"fn": "history", "did": "did:key:z6Mk", "nope": 1}),
        json!({"fn": "history", "did": "did:key:z6Mk", "keys": {"did:key:z6Mk": "no"}}),
        json!({"fn": "history", "did": "did:key:z6Mk", "auditHeads": ["a"]}),
        json!({"fn": "history", "did": "did:key:z6Mk", "logPublicKey": "no"}),
    ] {
        assert!(
            vouch_core::trail_file::rules_json(&request).is_err(),
            "{request}"
        );
    }
}
