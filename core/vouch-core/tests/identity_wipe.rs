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

const NEEDLES: usize = 4;
const NEEDLE_LEN: usize = 40;

/// The text searched for, set before the search is armed.
struct Needles(UnsafeCell<[[u8; NEEDLE_LEN]; NEEDLES]>, UnsafeCell<usize>);
unsafe impl Sync for Needles {}

static FIND: Needles = Needles(
    UnsafeCell::new([[0; NEEDLE_LEN]; NEEDLES]),
    UnsafeCell::new(0),
);
static ARMED: AtomicBool = AtomicBool::new(false);
static FOUND: AtomicUsize = AtomicUsize::new(0);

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
                    FOUND.fetch_add(1 << (8 * i), Ordering::SeqCst);
                }
            }
        }
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static ALLOCATOR: Searching = Searching;

fn look_for(texts: &[&str]) {
    assert!(texts.len() <= NEEDLES);
    unsafe {
        let needles = &mut *FIND.0.get();
        for (slot, text) in needles.iter_mut().zip(texts) {
            slot.copy_from_slice(&text.as_bytes()[..NEEDLE_LEN]);
        }
        *FIND.1.get() = texts.len();
    }
}

fn call(request: &Value) -> Value {
    let text = rules_json_text(request.to_string()).unwrap_or_else(|e| panic!("{request}: {e}"));
    serde_json::from_str(&vouch_core::jcs::secret_json_text(text)).unwrap()
}

/// How many freed blocks still held a key while `request` ran, its answer
/// was written as text, and that text was wiped. Each key has its own count,
/// 8 bits each: the seed in the lowest byte, then the ML-DSA-44 key, then
/// the two keys as a key file writes them.
fn left_behind(request: Value) -> usize {
    let text = request.to_string();
    drop(request);
    FOUND.store(0, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    let answer = rules_json_text(text).map(vouch_core::jcs::secret_json_text);
    let mut answer = answer.expect("the rule answers");
    answer.zeroize();
    drop(answer);
    ARMED.store(false, Ordering::SeqCst);
    FOUND.load(Ordering::SeqCst)
}

#[test]
fn no_rule_leaves_a_key_in_freed_memory() {
    let made = call(&json!({
        "fn": "create",
        "domain": "agent.example",
        "postQuantumSuites": ["mldsa44-jcs-2024"],
    }));
    let keys = made["keys"].clone();
    let seed = keys["ed25519Seed"].as_str().unwrap().to_string();
    let ml = keys["mldsa44SecretKey"].as_str().unwrap()[100..].to_string();
    let file = call(&json!({"fn": "writeKeyFile", "keys": keys}))["text"]
        .as_str()
        .unwrap()
        .to_string();
    let key_file: Value = serde_json::from_str(&file).unwrap();
    let ed_multibase = key_file["verificationMethod"][0]["secretKeyMultibase"]
        .as_str()
        .unwrap()
        .to_string();
    let ml_multibase = key_file["verificationMethod"][1]["secretKeyMultibase"]
        .as_str()
        .unwrap()[100..]
        .to_string();
    let locked = call(&json!({"fn": "sealFile", "keys": keys, "passphrase": "a long passphrase"}))
        ["text"]
        .as_str()
        .unwrap()
        .to_string();
    look_for(&[&seed, &ml, &ed_multibase, &ml_multibase]);

    let plain = json!({
        "did": keys["did"],
        "ed25519Seed": keys["ed25519Seed"],
        "ed25519PublicKey": keys["ed25519PublicKey"],
    });
    let rules = [
        ("load", json!({"fn": "load", "keys": keys})),
        (
            "addKey",
            json!({"fn": "addKey", "keys": plain, "suite": "mldsa44-jcs-2024"}),
        ),
        (
            "sign",
            json!({"fn": "sign", "keys": keys, "now": "2026-05-01T12:00:00Z",
                   "sign": {"action": "read", "target": "t", "resource": "r"},
                   "postQuantum": true}),
        ),
        (
            "openFile",
            json!({"fn": "openFile", "textB64": STANDARD.encode(&locked), "did": keys["did"],
                   "passphrase": "a long passphrase"}),
        ),
        (
            "sealFile",
            json!({"fn": "sealFile", "keys": keys, "passphrase": "a long passphrase"}),
        ),
        (
            "readKeyFile",
            json!({"fn": "readKeyFile", "textB64": STANDARD.encode(&file)}),
        ),
        ("writeKeyFile", json!({"fn": "writeKeyFile", "keys": keys})),
    ];
    let found: Vec<(&str, usize)> = rules
        .into_iter()
        .map(|(name, request)| (name, left_behind(request)))
        .collect();
    assert!(
        found.iter().all(|(_, n)| *n == 0),
        "blocks that kept a key: {found:?}"
    );
}
