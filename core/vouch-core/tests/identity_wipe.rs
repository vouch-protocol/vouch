//! No private key is left behind in freed memory by the identity entry
//! point. Every block freed while a rule runs is searched for the keys of
//! the identity, written as they appear in a request or an answer. The
//! answer is written and wiped as the C entry does it.
//!
//! One test only: the allocator below is shared by the whole test binary.

#![cfg(feature = "std")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use vouch_core::identity::rules_json_text;
use zeroize::Zeroize;

const NEEDLES: usize = 12;
const NEEDLE_LEN: usize = 32;

/// The bytes searched for, set before the search is armed.
struct Needles(UnsafeCell<[[u8; NEEDLE_LEN]; NEEDLES]>, UnsafeCell<usize>);
unsafe impl Sync for Needles {}

static FIND: Needles = Needles(
    UnsafeCell::new([[0; NEEDLE_LEN]; NEEDLES]),
    UnsafeCell::new(0),
);
static ARMED: AtomicBool = AtomicBool::new(false);
#[allow(clippy::declare_interior_mutable_const)]
const NONE: AtomicUsize = AtomicUsize::new(0);
static FOUND: [AtomicUsize; NEEDLES] = [NONE; NEEDLES];

struct Searching;

unsafe impl GlobalAlloc for Searching {
    // Every block starts zeroed, so a block holds only what was written
    // while it was in use, never what an earlier one left in that memory.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.load(Ordering::SeqCst) {
            let block = std::slice::from_raw_parts(ptr, layout.size());
            let count = *FIND.1.get();
            let needles = &*FIND.0.get();
            for (i, needle) in needles.iter().take(count).enumerate() {
                if block.windows(NEEDLE_LEN).any(|w| w == needle) {
                    FOUND[i].fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOCATOR: Searching = Searching;

/// What is searched for: the first 32 bytes of each.
fn look_for(needles: &[(&str, &[u8])]) {
    assert!(needles.len() <= NEEDLES);
    unsafe {
        let slots = &mut *FIND.0.get();
        for (slot, (_, bytes)) in slots.iter_mut().zip(needles) {
            slot.copy_from_slice(&bytes[..NEEDLE_LEN]);
        }
        *FIND.1.get() = needles.len();
    }
}

fn call(request: &Value) -> Value {
    let text = rules_json_text(request.to_string()).unwrap_or_else(|e| panic!("{request}: {e}"));
    serde_json::from_str(&vouch_core::jcs::secret_json_text(text)).unwrap()
}

/// How many freed blocks still held each needle while `request` ran, its
/// answer was written as text, and that text was wiped.
fn left_behind(request: Value) -> Vec<usize> {
    let text = request.to_string();
    drop(request);
    for found in &FOUND {
        found.store(0, Ordering::SeqCst);
    }
    ARMED.store(true, Ordering::SeqCst);
    let answer = rules_json_text(text).map(vouch_core::jcs::secret_json_text);
    let mut answer = answer.expect("the rule answers");
    answer.zeroize();
    drop(answer);
    ARMED.store(false, Ordering::SeqCst);
    FOUND.iter().map(|f| f.load(Ordering::SeqCst)).collect()
}

fn decoded(b64: &str) -> Vec<u8> {
    STANDARD.decode(b64).unwrap()
}

#[test]
fn no_rule_leaves_a_key_in_freed_memory() {
    let made = call(&json!({
        "fn": "create",
        "domain": "agent.example",
        "postQuantumSuites": ["mldsa44-jcs-2024", "slhdsa128-jcs-2024"],
    }));
    let keys = made["keys"].clone();
    let text_of = |name: &str| keys[name].as_str().unwrap().to_string();
    let seed = text_of("ed25519Seed");
    let raw_seed = decoded(&seed);
    let url_seed = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw_seed);
    let ml = text_of("mldsa44SecretKey");
    let raw_ml = decoded(&ml);
    let slh = text_of("slhdsa128SecretKey");
    let raw_slh = decoded(&slh);
    let file = call(&json!({"fn": "writeKeyFile", "keys": keys}))["text"]
        .as_str()
        .unwrap()
        .to_string();
    let key_file: Value = serde_json::from_str(&file).unwrap();
    let multibase = |i: usize| {
        key_file["verificationMethod"][i]["secretKeyMultibase"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let (ed_multibase, ml_multibase) = (multibase(0), multibase(1));
    let passphrase = "a long passphrase that nobody else should ever read";
    // One letter again and again: its base64 reads the same at any of the
    // three places the token can start in the request bytes.
    let token = format!("TOKEN-{}", "x".repeat(60));
    let token_b64 = "eHh4".repeat(8);
    let locked = call(&json!({"fn": "sealFile", "keys": keys, "passphrase": passphrase}))["text"]
        .as_str()
        .unwrap()
        .to_string();
    let needles: [(&str, &[u8]); 12] = [
        ("the seed", seed.as_bytes()),
        ("the raw seed", &raw_seed),
        ("the base64url seed", url_seed.as_bytes()),
        ("the ML-DSA-44 key", &ml.as_bytes()[100..]),
        ("the raw ML-DSA-44 key", &raw_ml[100..]),
        ("the SLH-DSA key", slh.as_bytes()),
        ("the raw SLH-DSA key", &raw_slh),
        ("the Ed25519 key in a key file", ed_multibase.as_bytes()),
        (
            "the ML-DSA-44 key in a key file",
            &ml_multibase.as_bytes()[100..],
        ),
        ("the passphrase", passphrase.as_bytes()),
        ("the sidecar token", token.as_bytes()),
        ("the sidecar token in base64", token_b64.as_bytes()),
    ];
    look_for(&needles);

    let plain = json!({
        "did": keys["did"],
        "ed25519Seed": keys["ed25519Seed"],
        "ed25519PublicKey": keys["ed25519PublicKey"],
    });
    let now = "2026-05-01T12:00:00Z";
    let intent = json!({"action": "read", "target": "t", "resource": "r"});
    let sign = |keys: &Value, intent: &Value, post_quantum: Value| {
        json!({"fn": "sign", "keys": keys, "now": now, "sign": intent,
               "postQuantum": post_quantum})
    };
    let grant = json!({"action": "read", "target": "t", "resource": "r",
                       "delegatee": "did:web:b.example", "validSeconds": 600});
    let big = json!({"intent": {"a": "y".repeat(5000)}});
    let rules = [
        ("load", json!({"fn": "load", "keys": keys})),
        (
            "addKey",
            json!({"fn": "addKey", "keys": plain, "suite": "mldsa44-jcs-2024"}),
        ),
        ("sign", sign(&keys, &intent, json!(false))),
        ("sign post-quantum", sign(&keys, &intent, json!(true))),
        (
            "sign ML-DSA-44",
            sign(&keys, &intent, json!(["mldsa44-jcs-2024"])),
        ),
        (
            "sign SLH-DSA",
            sign(&keys, &intent, json!(["slhdsa128-jcs-2024"])),
        ),
        ("sign a grant", sign(&keys, &grant, json!(false))),
        (
            "sign with Ed25519 alone",
            sign(&plain, &intent, json!(false)),
        ),
        (
            "openFile",
            json!({"fn": "openFile", "textB64": STANDARD.encode(&locked), "did": keys["did"],
                   "passphrase": passphrase}),
        ),
        (
            "sealFile",
            json!({"fn": "sealFile", "keys": keys, "passphrase": passphrase}),
        ),
        (
            "readKeyFile",
            json!({"fn": "readKeyFile", "textB64": STANDARD.encode(&file)}),
        ),
        ("writeKeyFile", json!({"fn": "writeKeyFile", "keys": keys})),
        (
            "sidecarRequest",
            json!({"fn": "sidecarRequest", "url": "http://127.0.0.1:8877", "token": token,
                   "method": "POST", "path": "/sign", "body": big, "savedToken": false}),
        ),
    ];
    let found: Vec<String> = rules
        .into_iter()
        .flat_map(|(rule, request)| {
            let counts = left_behind(request);
            needles
                .iter()
                .zip(counts)
                .filter(|(_, n)| *n > 0)
                .map(move |((needle, _), n)| format!("{rule}: {n} blocks held {needle}"))
                .collect::<Vec<_>>()
        })
        .collect();
    assert!(found.is_empty(), "{found:#?}");
}
