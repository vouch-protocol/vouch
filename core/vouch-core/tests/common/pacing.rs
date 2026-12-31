//! Plays the pacing vector files through the Rust SDK.

use std::cell::RefCell;
use std::collections::HashSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::{Map, Value};
use vouch_core::keys::Ed25519KeyPair;
use vouch_core::sdk::{unseal_concern, BoxError, PostQuantumCheck, RecordSigner};

pub type Played = Result<Value, BoxError>;

/// A signer of the name a case gives, with a key of its own. Its
/// signature is not looked at.
pub struct Signer(String, Ed25519KeyPair);

impl RecordSigner for Signer {
    fn did(&self) -> &str {
        &self.0
    }

    fn public_key(&self) -> [u8; 32] {
        self.1.public_key()
    }

    fn sign_bytes(&self, input: &[u8]) -> Result<Vec<u8>, BoxError> {
        Ok(self.1.sign(input).to_vec())
    }
}

/// The members of a case's request. An error when one cannot be given to a
/// wrapper in the type it takes.
pub struct Args<'a> {
    members: &'a Map<String, Value>,
    read: RefCell<HashSet<String>>,
}

/// How a case reads the proofs of its records.
pub struct PostQuantum {
    keys: Option<Value>,
    require: Option<bool>,
}

impl PostQuantum {
    pub fn check(&self) -> PostQuantumCheck<'_> {
        PostQuantumCheck {
            mldsa_keys: self.keys.as_ref(),
            require_post_quantum: self.require,
        }
    }
}

fn cannot(name: &str) -> BoxError {
    format!("\"{name}\" cannot be given to the wrapper").into()
}

fn moment(value: &Value, name: &str) -> Result<SystemTime, BoxError> {
    let text = value.as_str().ok_or_else(|| cannot(name))?;
    let ns = vouch_core::time::parse_protocol_time_ns(text).map_err(|_| cannot(name))?;
    let span = Duration::from_nanos(u64::try_from(ns.unsigned_abs())?);
    Ok(match ns < 0 {
        true => UNIX_EPOCH - span,
        false => UNIX_EPOCH + span,
    })
}

impl Args<'_> {
    fn get(&self, name: &str) -> Option<&Value> {
        self.read.borrow_mut().insert(name.to_owned());
        self.members.get(name)
    }

    pub fn signer(&self, name: &str) -> Result<Signer, BoxError> {
        let key = Ed25519KeyPair::from_seed(&[7; 32]);
        Ok(Signer(self.text(name)?, key))
    }

    pub fn value(&self, name: &str) -> Result<Value, BoxError> {
        Ok(self.get(name).cloned().unwrap_or(Value::Null))
    }

    pub fn opt_value(&self, name: &str) -> Result<Option<Value>, BoxError> {
        Ok(self.get(name).filter(|v| !v.is_null()).cloned())
    }

    pub fn text(&self, name: &str) -> Result<String, BoxError> {
        let text = self.get(name).and_then(Value::as_str);
        Ok(text.ok_or_else(|| cannot(name))?.to_owned())
    }

    pub fn opt_text(&self, name: &str) -> Result<Option<String>, BoxError> {
        match self.opt_value(name)? {
            None => Ok(None),
            Some(_) => self.text(name).map(Some),
        }
    }

    pub fn list(&self, name: &str) -> Result<Vec<Value>, BoxError> {
        let list = self.get(name).and_then(Value::as_array);
        Ok(list.ok_or_else(|| cannot(name))?.clone())
    }

    pub fn opt_list(&self, name: &str) -> Result<Option<Vec<Value>>, BoxError> {
        match self.opt_value(name)? {
            None => Ok(None),
            Some(_) => self.list(name).map(Some),
        }
    }

    pub fn texts(&self, name: &str) -> Result<Vec<String>, BoxError> {
        let text = |v: &Value| v.as_str().map(str::to_owned).ok_or_else(|| cannot(name));
        self.list(name)?.iter().map(text).collect()
    }

    /// Python takes any value here for its truth.
    pub fn opt_flag(&self, name: &str) -> Result<Option<bool>, BoxError> {
        Ok(match self.opt_value(name)? {
            None => None,
            Some(Value::Bool(flag)) => Some(flag),
            Some(Value::Number(n)) => Some(n.as_f64() != Some(0.0)),
            Some(_) => return Err(cannot(name)),
        })
    }

    pub fn time(&self, name: &str) -> Result<SystemTime, BoxError> {
        moment(self.get(name).ok_or_else(|| cannot(name))?, name)
    }

    pub fn opt_time(&self, name: &str) -> Result<Option<SystemTime>, BoxError> {
        match self.opt_value(name)? {
            None => Ok(None),
            Some(value) => moment(&value, name).map(Some),
        }
    }

    /// The case's `mldsaKeys` and `requirePostQuantum`.
    pub fn post_quantum(&self) -> Result<PostQuantum, BoxError> {
        Ok(PostQuantum {
            keys: self.get("mldsaKeys").cloned(),
            require: match self.get("requirePostQuantum") {
                None => None,
                Some(Value::Bool(flag)) => Some(*flag),
                Some(_) => return Err(cannot("requirePostQuantum")),
            },
        })
    }

    /// Nothing the case gives may be left out of the call.
    pub fn all_read(&self) -> Result<(), BoxError> {
        let read = self.read.borrow();
        match self
            .members
            .keys()
            .find(|k| *k != "fn" && !read.contains(*k))
        {
            Some(name) => Err(cannot(name)),
            None => Ok(()),
        }
    }
}

pub fn strs(all: &[String]) -> Vec<&str> {
    all.iter().map(String::as_str).collect()
}

/// A signed record without its proof, as a builder rule answers it.
pub fn unsigned(mut credential: Value) -> Played {
    let proof = credential
        .as_object_mut()
        .and_then(|members| members.remove("proof"));
    match proof {
        Some(_) => Ok(credential),
        None => Err("the record was not signed".into()),
    }
}

pub fn unsigned_member(mut answer: Value, member: &str) -> Played {
    if !answer[member].is_null() {
        answer[member] = unsigned(answer[member].take())?;
    }
    Ok(answer)
}

pub fn play(part: &str, vectors: &str, call: fn(&str, &Args) -> Played) {
    // Some cases nest deeper than the reader's default allows.
    let mut reader = serde_json::Deserializer::from_str(vectors);
    reader.disable_recursion_limit();
    let vectors = Value::deserialize(&mut reader).unwrap();
    let cases = vectors["cases"].as_array().unwrap();
    let mut failures = Vec::new();
    let mut answered = HashSet::new();
    let mut rules = HashSet::new();
    let mut turned_away = 0;
    for case in cases {
        let name = &case["name"];
        let members = case["request"].as_object().unwrap();
        let function = members["fn"].as_str().unwrap();
        let rule = function.rsplit('.').next().unwrap();
        rules.insert(rule);
        let args = Args {
            members,
            read: RefCell::default(),
        };
        let expected = case.get("answer");
        let outcome = call(rule, &args);
        if matches!(&outcome, Err(e) if e.to_string().contains("cannot be given")) {
            turned_away += 1;
        }
        match (outcome, expected) {
            (Err(_), None) => {}
            (Ok(mut got), Some(expected)) => {
                answered.insert(rule);
                let mut expected = expected.clone();
                if let Some(opens) = case.get("opens") {
                    // A sealed object is new each time, so it is opened.
                    let key = vectors["escrowPrivateKey"].as_str().unwrap();
                    let inside = unseal_concern(&got["sealed"], key).unwrap();
                    assert_eq!(&inside, opens, "{function} {name}");
                    for answer in [&mut got, &mut expected] {
                        let members = answer.as_object_mut().unwrap();
                        members.remove("sealed");
                        members.remove("entryDigest");
                    }
                }
                if got != expected {
                    failures.push(format!("{function} {name}: {got} is not {expected}"));
                }
            }
            (got, _) => failures.push(format!("{function} {name}: {got:?}")),
        }
    }
    println!(
        "{part}: {} cases, {turned_away} refused by their types",
        cases.len()
    );
    failures.truncate(12);
    assert!(failures.is_empty(), "{part}: {failures:#?}");
    // Every wrapper was called with a case and answered.
    let silent: Vec<_> = rules.difference(&answered).collect();
    assert!(silent.is_empty(), "{part}: never answered: {silent:?}");
}
