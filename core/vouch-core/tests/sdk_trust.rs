//! The status list against the shared answers, and its refusals.
#![cfg(feature = "sdk")]

use serde_json::Value;
use vouch_core::sdk::trust::{build_status_list_credential, build_status_list_entry, StatusList};

fn vector() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../test-vectors/trust-wrappers/vector.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn a_list_gives_the_reference_answers() {
    let v = &vector()["status_list"];
    let id = v["id"].as_str().unwrap();
    let mut list = StatusList::new(id, "revocation").unwrap();
    for index in v["set"].as_array().unwrap() {
        list.revoke(index.as_i64().unwrap()).unwrap();
    }
    for index in v["allocated"].as_array().unwrap() {
        assert_eq!(
            list.allocate_index().unwrap() as u64,
            index.as_u64().unwrap()
        );
    }
    assert_eq!(list.to_state_dict().unwrap(), v["state"]);
    let issuer = v["credential"]["issuer"].as_str().unwrap();
    let from = v["validFrom"].as_str().unwrap();
    assert_eq!(
        build_status_list_credential(issuer, &list, None, 30 * 24 * 60 * 60, from).unwrap(),
        v["credential"]
    );
    assert_eq!(
        build_status_list_entry(id, 7, "revocation", None).unwrap(),
        v["entry"]
    );
    let mut again = StatusList::from_state_dict(&v["state"]).unwrap();
    assert!(again.is_set(131071).unwrap() && !again.is_set(131070).unwrap());
    assert_eq!(again.allocate_index().unwrap(), 3);
    again.reinstate(0).unwrap();
    assert!(!again.get_status(0).unwrap());
}

#[test]
fn a_list_refuses_in_the_reference_words() {
    let v = &vector()["status_list"];
    let id = v["id"].as_str().unwrap();
    let want = |name: &str| v["errors"][name].as_str().unwrap().to_string();
    let mut list = StatusList::new(id, "revocation").unwrap();
    let said = |e: vouch_core::sdk::trust::StatusListError| e.to_string();
    assert_eq!(
        said(StatusList::new(id, "other").unwrap_err()),
        want("purpose")
    );
    assert_eq!(
        said(StatusList::with_length(id, "revocation", 8).unwrap_err()),
        want("short")
    );
    assert_eq!(
        said(StatusList::with_length(id, "revocation", 131073).unwrap_err()),
        want("odd")
    );
    assert_eq!(
        said(StatusList::new("", "revocation").unwrap_err()),
        want("noId")
    );
    assert_eq!(said(list.revoke(131072).unwrap_err()), want("index"));
    assert_eq!(said(list.revoke(-1).unwrap_err()), want("negative"));
    assert_eq!(
        said(build_status_list_entry(id, -1, "revocation", None).unwrap_err()),
        want("entryIndex")
    );
    assert_eq!(
        said(build_status_list_entry("", 1, "revocation", None).unwrap_err()),
        want("entryUrl")
    );
    assert_eq!(
        said(
            build_status_list_credential("did:x:y", &list, None, 0, "2026-07-01T00:00:00Z")
                .unwrap_err()
        ),
        want("validSeconds")
    );
    assert!(StatusList::decode("not a list", id, "revocation").is_err());
    let mut state = v["state"].clone();
    state["next_index"] = "3".into();
    assert!(StatusList::from_state_dict(&state).is_err());
    state.as_object_mut().unwrap().remove("length");
    assert_eq!(
        said(StatusList::from_state_dict(&state).unwrap_err()),
        "state dict missing required keys: ['length']"
    );
}
