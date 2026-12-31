//! Verify a Vouch credential JSON file against a required trusted issuer DID.
//!
//! Usage (from `core/vouch-core`):
//!   cargo run --example verify_credential -- <credential.json> <trusted-issuer-did>

use std::env;
use std::fs;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

use vouch_core::decision::{decide, DecisionInput};
use vouch_core::serde_json;
use vouch_core::time::epoch_seconds_to_iso;

fn main() {
    let mut args = env::args().skip(1);
    let (Some(path), Some(issuer), None) = (args.next(), args.next(), args.next()) else {
        eprintln!("usage: verify_credential <credential.json> <trusted-issuer-did>");
        process::exit(2);
    };

    let raw = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading {path}: {e}");
            process::exit(2);
        }
    };

    let credential: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error parsing {path} as JSON: {e}");
            process::exit(2);
        }
    };

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before Unix epoch")
        .as_secs() as i64;
    let now = epoch_seconds_to_iso(now_secs);

    let mut input = DecisionInput::new(credential, now);
    // No policy here, so nobody is named one by one.
    input.callers_by_name = Some(Vec::new());
    input.allowed_issuers = Some(vec![issuer.clone()]);

    match decide(&input) {
        Ok(decision) => {
            println!("issuer: {issuer}");
            println!("valid:  {}", decision.valid);
            if let Some(reason) = &decision.reason {
                println!("reason: {reason}");
            }
            if !decision.valid {
                process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("verification error: {e}");
            process::exit(2);
        }
    }
}
