//! A lineage registry whose room is full of heads that must be kept: each
//! newcomer is answered without asking about every kept head again, and the
//! head let go to make room is the same one as before.

#![cfg(feature = "std")]

use serde_json::{Map, Value};
use vouch_core::heartbeat_lineage::{LineageDecision, LineageRegistry, DEFAULT_MAX_HEADS};

fn head_for(
    registry: &mut LineageRegistry,
    did: &str,
    kept: &mut dyn FnMut(&str, &Map<String, Value>) -> bool,
) {
    let decision = LineageDecision {
        new_head: Some((format!("urn:uuid:{did}"), None)),
        ..LineageDecision::default()
    };
    registry.apply(did, None, &decision, None, kept);
}

#[test]
fn a_full_room_answers_each_newcomer_without_asking_about_every_head() {
    let mut registry = LineageRegistry::new(&[]);
    let mut keep_all = |_: &str, _: &Map<String, Value>| true;
    for n in 0..DEFAULT_MAX_HEADS {
        head_for(&mut registry, &format!("did:example:{n}"), &mut keep_all);
    }
    let mut asked = 0usize;
    for n in 0..2_000 {
        let mut count = |_: &str, _: &Map<String, Value>| {
            asked += 1;
            true
        };
        assert!(!registry.room_for(&format!("did:example:new-{n}"), None, &mut count));
    }
    // The first newcomer asks about each kept head once; the rest ask nothing.
    assert_eq!(asked, DEFAULT_MAX_HEADS);
}

#[test]
fn the_oldest_head_not_kept_is_the_one_let_go() {
    let mut registry = LineageRegistry::new(&[]);
    let mut keep_none = |_: &str, _: &Map<String, Value>| false;
    for n in 0..DEFAULT_MAX_HEADS {
        head_for(&mut registry, &format!("did:example:{n}"), &mut keep_none);
    }
    // Heads 0 to 9 are kept (lapsed); head 10 is the oldest still beating.
    let mut keep_first_ten = |did: &str, _: &Map<String, Value>| {
        did.trim_start_matches("did:example:")
            .parse::<usize>()
            .is_ok_and(|n| n < 10)
    };
    assert!(registry.room_for("did:example:new-0", None, &mut keep_first_ten));
    head_for(&mut registry, "did:example:new-0", &mut keep_first_ten);
    assert!(registry.head("did:example:10").is_none());
    for n in (0..10).chain(11..20) {
        assert!(registry.head(&format!("did:example:{n}")).is_some());
    }
    // The next newcomer lets go of head 11, without asking about 0 to 9 again.
    let mut asked = Vec::new();
    let mut record = |did: &str, _: &Map<String, Value>| {
        asked.push(did.to_string());
        false
    };
    head_for(&mut registry, "did:example:new-1", &mut record);
    assert_eq!(asked, vec!["did:example:11".to_string()]);
    assert!(registry.head("did:example:11").is_none());
    // Head 0 changes and moves to the back: 12 is asked about first now.
    head_for(&mut registry, "did:example:0", &mut keep_none);
    let mut asked = Vec::new();
    let mut record = |did: &str, _: &Map<String, Value>| {
        asked.push(did.to_string());
        did == "did:example:12"
    };
    head_for(&mut registry, "did:example:new-2", &mut record);
    assert_eq!(
        asked,
        vec!["did:example:12".to_string(), "did:example:13".to_string()]
    );
    assert!(registry.head("did:example:12").is_some());
    assert!(registry.head("did:example:13").is_none());
}
