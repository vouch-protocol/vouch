//! Where a guard counts calls under a job card.
//!
//! A job card's limits hold for the whole family of agents, so every guard
//! counts in one place. The store sits behind one small interface, the same
//! in every language: `take` for a limited or ask-first call and `free` for a
//! free one. The core decides every count; a store only keeps what the core
//! says to keep.
//!
//! - [`MemoryJobStore`]: the counts in this program, for one guard or for
//!   several guards in one program.
//! - Without a store of its own, a guard counts in the folder store the card
//!   names, under `$VOUCH_DIR/jobs` (default `~/.vouch/jobs`), which every
//!   guard on the computer shares, in any language. That needs the
//!   `revoked-file` feature; without it, a guard with no store refuses every
//!   call under a card.

use std::sync::Mutex;

use serde_json::{json, Value};

use crate::job_counter::Counter;

/// A job store: where the counts of a job card are kept.
///
/// Both methods answer as the core's store rules do: `{"answer": ...}`. A
/// store that cannot answer gives `Err`, and the guard refuses the call.
pub trait JobStore: Send + Sync {
    /// The store id the card names (`st_` and 16 bytes in base58).
    fn store_id(&self) -> String;
    /// One take of a limited or ask-first call: `{answer, full?, request?}`.
    fn take(&self, check: &Value, arguments: &Value, now: &str) -> Result<Value, String>;
    /// A free call: `{answer: "allowed" | "stopped" | "wrong_store"}`.
    fn free(&self, check: &Value) -> Result<Value, String>;
}

/// The counts of one store, in this program's memory.
///
/// ```
/// use vouch_core::sdk::{JobStore, MemoryJobStore};
///
/// let store = MemoryJobStore::new().unwrap();
/// assert!(store.store_id().starts_with("st_"));
/// ```
pub struct MemoryJobStore {
    counter: Mutex<Counter>,
    id: String,
}

impl MemoryJobStore {
    /// A new, empty store with a new store id. Name it in the card.
    pub fn new() -> Result<Self, String> {
        let ids = crate::job::new_ids().map_err(|e| e.to_string())?;
        let id = ids["storeId"].as_str().unwrap_or_default().to_string();
        Self::with_id(&id)
    }

    /// A new, empty store for the store id a card already names.
    pub fn with_id(store_id: &str) -> Result<Self, String> {
        // This start's own text: counts kept in memory begin again with it.
        let boot = crate::job::new_ids().map_err(|e| e.to_string())?;
        let boot = boot["cardId"].as_str().unwrap_or_default().to_string();
        let counter = Counter::new(store_id, &boot).map_err(|e| e.to_string())?;
        Ok(MemoryJobStore {
            counter: Mutex::new(counter),
            id: store_id.into(),
        })
    }

    fn counter(&self) -> Result<std::sync::MutexGuard<'_, Counter>, String> {
        self.counter
            .lock()
            .map_err(|_| "the job store is not usable after a panic".to_string())
    }

    /// The owner's signed stop of `card`: no call under it runs here again.
    pub fn stop(&self, stop: &Value, card: &Value, now: &str) -> Result<(), String> {
        self.counter()?
            .stop_with(stop, card, now)
            .map_err(|e| e.to_string())
    }

    /// The owner's signed yes to the waiting request number `n` of `card`.
    pub fn approve(&self, n: u64, approval: &Value, card: &Value, now: &str) -> Result<(), String> {
        self.counter()?
            .approve(n, approval, card, now)
            .map_err(|e| e.to_string())
    }

    /// What is counted here: the lines, the waiting requests and the family.
    pub fn read(&self) -> Result<Value, String> {
        Ok(self.counter()?.read())
    }
}

impl JobStore for MemoryJobStore {
    fn store_id(&self) -> String {
        self.id.clone()
    }

    fn take(&self, check: &Value, arguments: &Value, now: &str) -> Result<Value, String> {
        self.counter()?
            .take(check, arguments, now)
            .map_err(|e| e.to_string())
    }

    fn free(&self, check: &Value) -> Result<Value, String> {
        Ok(self.counter()?.free(check))
    }
}

/// Where job counters live on this computer: `$VOUCH_DIR/jobs`, by default
/// `~/.vouch/jobs`, read each time so that a test's `VOUCH_DIR` counts.
pub fn jobs_folder() -> Result<std::path::PathBuf, String> {
    let base = std::env::var("VOUCH_DIR").unwrap_or_default();
    let base = base.trim();
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty());
    let home = || {
        home.clone().map(std::path::PathBuf::from).ok_or_else(|| {
            "there is no home folder to keep job counters in. Set VOUCH_DIR to a folder".to_string()
        })
    };
    let base = if base.is_empty() {
        home()?.join(".vouch")
    } else if base == "~" {
        home()?
    } else if let Some(rest) = base.strip_prefix("~/").or_else(|| base.strip_prefix("~\\")) {
        home()?.join(rest)
    } else {
        std::path::PathBuf::from(base)
    };
    Ok(base.join("jobs"))
}

/// Ask the folder store the card names, under [`jobs_folder`]. The core
/// opens it, counts and answers. A folder that is not there cannot answer.
#[cfg(feature = "revoked-file")]
pub(super) fn folder_take(take: &Value, arguments: &Value, now: &str) -> Result<Value, String> {
    let store = take["storeId"]
        .as_str()
        .filter(|s| crate::job::store_id_ok(s))
        .ok_or("the card names no store this guard can open")?;
    let folder = jobs_folder()?.join(store);
    let folder = folder.display().to_string();
    let request = if take["store"] == "free" {
        json!({"fn": "job.storeFree", "folder": folder, "check": take["check"]})
    } else {
        json!({"fn": "job.storeTake", "folder": folder, "check": take["check"],
               "arguments": arguments, "now": now})
    };
    crate::job::rules_json(&request).map_err(|e| e.to_string())
}

/// Without the folder store, a guard with no store of its own cannot count.
#[cfg(not(feature = "revoked-file"))]
pub(super) fn folder_take(_take: &Value, _arguments: &Value, _now: &str) -> Result<Value, String> {
    Err("this build has no folder job store: give the guard a JobStore".into())
}

/// What a store said, or `unavailable` when it could not answer. The core
/// refuses a call its store could not count.
pub(super) fn answered(said: Result<Value, String>) -> Value {
    match said {
        Ok(value) if value.is_object() => value,
        _ => json!({"answer": "unavailable"}),
    }
}
