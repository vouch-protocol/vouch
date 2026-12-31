//! What a pacing check tells the caller's log.
//!
//! The rules answer with reasons, and this crate writes no log. A caller that
//! has one puts `noted.` before the rule's name, and the answer then has a
//! `notes` member with the lines to log, when there are any. The Python
//! reference logs the same lines.

use std::cell::RefCell;
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Mutex, PoisonError};

use serde_json::{json, Value};

use crate::decision::{showable_did, DID_NOT_SHOWN};
use crate::error::Result;

/// Put before a rule's name to get its notes.
pub(crate) const PREFIX: &str = "noted.";

/// How many signers [`one_signature`] remembers.
const LIMIT: usize = 1024;

/// What a check left open, with the DID as the log shows it.
#[derive(Clone, PartialEq)]
enum Note {
    /// One signature of the DID's record was checked.
    OneSignature(String),
    /// The DID's record has two signatures, and its ML-DSA key is not known.
    KeyMissing(String),
}

thread_local! {
    /// The notes of the call under way, when it asked for them.
    static NOTES: RefCell<Option<Vec<Note>>> = const { RefCell::new(None) };
}

/// The signers the log already has the first line for, oldest first.
#[derive(Default)]
struct Known {
    order: VecDeque<String>,
    dids: BTreeSet<String>,
}

static KNOWN: Mutex<Option<Known>> = Mutex::new(None);

impl Known {
    /// True the first time `did` is given, while it is remembered.
    fn is_new(&mut self, did: &str) -> bool {
        if !self.dids.insert(did.to_string()) {
            return false;
        }
        self.order.push_back(did.to_string());
        if self.order.len() > LIMIT {
            if let Some(oldest) = self.order.pop_front() {
                self.dids.remove(&oldest);
            }
        }
        true
    }
}

impl Note {
    /// The line for the log. `None` when the log already has it: the first
    /// kind is said once for each signer, the second once for each check.
    fn line(self) -> Option<String> {
        match self {
            Note::OneSignature(did) => {
                let mut known = KNOWN.lock().unwrap_or_else(PoisonError::into_inner);
                if !known.get_or_insert_with(Known::default).is_new(&did) {
                    return None;
                }
                Some(format!(
                    "Vouch Protocol: only the Ed25519 signature of a record from {did} was \
                     checked. Give the ML-DSA key of that DID to check both signatures."
                ))
            }
            Note::KeyMissing(did) => Some(format!(
                "Vouch Protocol: a record from {did} has two signatures, and no ML-DSA key was \
                 given for that DID, so the record is refused. Give its ML-DSA key to check both \
                 signatures."
            )),
        }
    }
}

fn shown(did: Option<&str>) -> String {
    did.filter(|did| showable_did(did))
        .unwrap_or(DID_NOT_SHOWN)
        .to_string()
}

fn note(new: Note) {
    NOTES.with(|notes| {
        if let Some(notes) = notes.borrow_mut().as_mut() {
            if !notes.contains(&new) {
                notes.push(new);
            }
        }
    });
}

/// One signature of `did`'s record was checked.
pub(crate) fn one_signature(did: Option<&str>) {
    note(Note::OneSignature(shown(did)));
}

/// `did`'s record has two signatures and its ML-DSA key is not known.
pub(crate) fn mldsa_key_missing(did: Option<&str>) {
    note(Note::KeyMissing(shown(did)));
}

/// The answer of `rule`, with its notes when it has any. An error keeps its
/// own words and says nothing for the log, so a later answer still does.
pub(crate) fn with_notes(rule: impl FnOnce() -> Result<Value>) -> Result<Value> {
    NOTES.with(|notes| *notes.borrow_mut() = Some(Vec::new()));
    let answer = rule();
    let notes = NOTES.with(|notes| notes.borrow_mut().take());
    let mut answer = answer?;
    let lines: Vec<String> = notes.into_iter().flatten().filter_map(Note::line).collect();
    if let (false, Some(members)) = (lines.is_empty(), answer.as_object_mut()) {
        members.insert("notes".into(), json!(lines));
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signer_is_new_once_while_it_is_remembered() {
        let mut known = Known::default();
        assert!(known.is_new("did:web:first.example"));
        assert!(!known.is_new("did:web:first.example"));
        for i in 0..LIMIT {
            assert!(known.is_new(&format!("did:web:{i}.example")));
        }
        assert_eq!(known.order.len(), LIMIT);
        assert_eq!(known.dids.len(), LIMIT);
        assert!(known.is_new("did:web:first.example"));
    }

    #[test]
    fn a_call_that_fails_leaves_the_line_for_the_next() {
        let did = "did:web:kept-line.example";
        let failed = with_notes(|| {
            one_signature(Some(did));
            Err(crate::error::CoreError::Json("no".into()))
        });
        assert!(failed.is_err());
        let checked = || {
            with_notes(|| {
                one_signature(Some(did));
                one_signature(Some(did));
                Ok(json!({"reasons": []}))
            })
            .unwrap()
        };
        assert!(checked()["notes"][0].as_str().unwrap().contains(did));
        assert_eq!(checked(), json!({"reasons": []}));
    }
}
