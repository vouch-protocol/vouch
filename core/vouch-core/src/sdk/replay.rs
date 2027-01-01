//! `ReplayStore`: remembers which credentials were used. And the record of the
//! did:webvh versions that were seen.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::SystemTime;

use super::{guarded, seconds, BoxError};

/// How many used credentials a [`MemoryReplayStore`] holds at once.
pub const DEFAULT_REPLAY_CAPACITY: usize = 1_000_000;

/// Remembers which credentials were used, so each one is good for one call.
///
/// Several servers that answer the same calls need one store between them. For
/// Redis that is one command: `SET key 1 NX EX <seconds until expires_at>`.
///
/// ```
/// use std::collections::HashSet;
/// use std::sync::Mutex;
/// use vouch_core::sdk::{AgentIdentity, BoxError, ReplayStore};
///
/// /// Yours would write to Redis or a database.
/// #[derive(Default)]
/// struct Used(Mutex<HashSet<String>>);
///
/// impl ReplayStore for Used {
///     fn check_and_mark(&self, key: &str, _expires_at: f64, _now: f64) -> Result<bool, BoxError> {
///         Ok(self.0.lock().map_err(|_| "poisoned")?.insert(key.into()))
///     }
/// }
///
/// # fn main() -> vouch_core::Result<()> {
/// let agent = AgentIdentity::create()?.replay_store(Used::default());
/// let credential = agent.sign("read", "crm", "customers/7")?;
/// assert!(agent.verify(&credential).valid);
/// assert!(!agent.verify(&credential).valid);
/// # Ok(())
/// # }
/// ```
pub trait ReplayStore: Send + Sync {
    /// Mark `key` as used until `expires_at`, in one step. `true` for the
    /// first use, `false` when it was used before, and an error when the store
    /// cannot say. An error refuses the call.
    ///
    /// Both times are seconds since 1970.
    fn check_and_mark(&self, key: &str, expires_at: f64, now: f64) -> Result<bool, BoxError>;

    /// Which store this is: its address, compared and never read.
    #[doc(hidden)]
    fn place(&self) -> *const () {
        std::ptr::from_ref(self).cast()
    }
}

impl<S: ReplayStore + ?Sized> ReplayStore for Arc<S> {
    fn place(&self) -> *const () {
        (**self).place()
    }

    fn check_and_mark(&self, key: &str, expires_at: f64, now: f64) -> Result<bool, BoxError> {
        (**self).check_and_mark(key, expires_at, now)
    }
}

/// The store is full of credentials that have not run out yet. It refuses a
/// new one, and never forgets one that still counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayStoreFullError;

impl std::fmt::Display for ReplayStoreFullError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the replay store is full")
    }
}

impl std::error::Error for ReplayStoreFullError {}

/// A [`ReplayStore`] in this program's memory. It is empty again after a
/// restart, and no other program sees it.
///
/// ```
/// use vouch_core::sdk::{MemoryReplayStore, ReplayStore};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
/// let store = MemoryReplayStore::new();
/// assert!(store.check_and_mark("a credential", 1_300.0, 1_000.0)?); // the first use
/// assert!(!store.check_and_mark("a credential", 1_300.0, 1_001.0)?); // used before
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct MemoryReplayStore {
    capacity: usize,
    held: Mutex<Held>,
}

/// Times are whole microseconds, so that they have an order.
#[derive(Debug, Default)]
struct Held {
    until: HashMap<Arc<str>, i64>,
    by_time: BTreeSet<(i64, Arc<str>)>,
    /// The latest time at which something that had ended was dropped.
    dropped_at: Option<i64>,
}

impl MemoryReplayStore {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_REPLAY_CAPACITY)
    }

    /// A store that holds at most `capacity` credentials at once.
    pub fn with_capacity(capacity: usize) -> Self {
        MemoryReplayStore {
            capacity,
            held: Mutex::default(),
        }
    }
}

impl Default for MemoryReplayStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayStore for MemoryReplayStore {
    fn check_and_mark(&self, key: &str, expires_at: f64, now: f64) -> Result<bool, BoxError> {
        if key.is_empty() || !expires_at.is_finite() || !now.is_finite() {
            return Err("a replay store needs a key and two times".into());
        }
        let until = (expires_at * 1e6).ceil() as i64;
        let now = (now * 1e6).floor() as i64;
        let mut held = self
            .held
            .lock()
            .map_err(|_| "the replay store stopped halfway")?;
        while held.by_time.first().is_some_and(|(until, _)| *until < now) {
            if let Some((_, old)) = held.by_time.pop_first() {
                held.until.remove(&old);
                held.dropped_at = held.dropped_at.max(Some(now));
            }
        }
        if held.until.contains_key(key) {
            return Ok(false);
        }
        if held
            .dropped_at
            .is_some_and(|dropped| now < dropped && until < dropped)
        {
            return Err("the clock went back, so an earlier use may have been dropped".into());
        }
        if held.until.len() >= self.capacity {
            return Err(ReplayStoreFullError.into());
        }
        let key: Arc<str> = key.into();
        held.until.insert(key.clone(), until);
        held.by_time.insert((until, key));
        Ok(true)
    }
}

/// The store every guard and identity in this program shares, unless it is
/// given one of its own.
pub fn default_replay_store() -> Arc<MemoryReplayStore> {
    static SHARED: OnceLock<Arc<MemoryReplayStore>> = OnceLock::new();
    SHARED.get_or_init(Arc::default).clone()
}

/// What a store said of one credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Marked {
    First,
    Used,
    Failed,
    /// It ran out while it was checked.
    Ended,
}

/// Mark a credential used, as the last step before a yes. `First` only when
/// the store clearly says so.
///
/// Past `expires_at` a store may have forgotten an earlier use. So the time is
/// read before the store is asked, and once more after its "first use".
pub(super) fn mark(
    store: &dyn ReplayStore,
    key: &str,
    expires_at: f64,
    clock: &dyn Fn() -> SystemTime,
) -> Marked {
    if key.is_empty() || !expires_at.is_finite() {
        return Marked::Failed;
    }
    let read = || guarded(|| seconds(clock()));
    let Some(now) = read() else {
        return Marked::Failed;
    };
    if now > expires_at {
        return Marked::Ended;
    }
    match guarded(|| store.check_and_mark(key, expires_at, now)) {
        Some(Ok(true)) => match read() {
            Some(now) if now <= expires_at => Marked::First,
            _ => Marked::Ended,
        },
        Some(Ok(false)) => Marked::Used,
        _ => Marked::Failed,
    }
}

/// The newest version seen of each did:webvh DID. The core refuses a log that
/// no longer holds it, so a key that was replaced never comes back.
pub(super) struct SeenVersions {
    held: Mutex<SeenHeld>,
    /// How many DIDs are remembered, trusted roots apart. The one that was used
    /// longest ago is forgotten first.
    most: usize,
}

struct SeenHeld {
    uses: u64,
    /// By DID: its version, and when it was last used.
    dids: BTreeMap<String, (String, u64)>,
    /// Never forgotten.
    roots: BTreeMap<String, Option<String>>,
}

/// The record that every guard in this program shares.
pub(super) static SEEN_VERSIONS: SeenVersions = SeenVersions::holding(65_536);

const NO_RECORD: &str = "the record of seen versions cannot be used";

impl SeenVersions {
    pub(super) const fn holding(most: usize) -> Self {
        let held = Mutex::new(SeenHeld {
            uses: 0,
            dids: BTreeMap::new(),
            roots: BTreeMap::new(),
        });
        SeenVersions { held, most }
    }

    fn held(&self) -> Result<MutexGuard<'_, SeenHeld>, &'static str> {
        self.held.lock().map_err(|_| NO_RECORD)
    }

    /// Never forget this DID: it is a trusted root.
    pub(super) fn root(&self, did: &str) -> Result<(), &'static str> {
        let mut held = self.held()?;
        if !held.roots.contains_key(did) {
            let version = held.dids.remove(did).map(|(version, _)| version);
            held.roots.insert(did.into(), version);
        }
        Ok(())
    }

    /// The newest version seen of this DID.
    pub(super) fn get(&self, did: &str) -> Result<Option<String>, &'static str> {
        let held = &mut *self.held()?;
        if let Some(version) = held.roots.get(did) {
            return Ok(version.clone());
        }
        held.uses += 1;
        Ok(held.dids.get_mut(did).map(|(version, used)| {
            *used = held.uses;
            version.clone()
        }))
    }

    /// Remember a version. It is an error when another call has seen a newer
    /// one since this one began, or another one with the same number.
    pub(super) fn keep(&self, did: &str, version: &str) -> Result<(), &'static str> {
        // The number a versionId starts with: 3 in "3-QmYx...".
        let number = |v: &str| v.split_once('-').and_then(|(n, _)| n.parse::<u64>().ok());
        let new = number(version).ok_or(NO_RECORD)?;
        let held = &mut *self.held()?;
        let root = held.roots.contains_key(did);
        let known = match held.roots.get(did) {
            Some(version) => version.as_deref(),
            None => held.dids.get(did).map(|(version, _)| version.as_str()),
        };
        if known.is_some_and(|known| known != version && Some(new) <= number(known)) {
            return Err("another version of the DID was seen meanwhile");
        }
        if root {
            held.roots.insert(did.into(), Some(version.into()));
            return Ok(());
        }
        held.uses += 1;
        held.dids.insert(did.into(), (version.into(), held.uses));
        if held.dids.len() > self.most {
            let oldest = held.dids.iter().min_by_key(|(_, (_, used))| *used);
            if let Some(did) = oldest.map(|(did, _)| did.clone()) {
                held.dids.remove(&did);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, UNIX_EPOCH};

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn a_key_counts_until_it_runs_out() {
        let store = MemoryReplayStore::new();
        assert!(store.check_and_mark("k", 100.0, 50.0).unwrap());
        assert!(!store.check_and_mark("k", 100.0, 50.0).unwrap());
        assert!(!store.check_and_mark("k", 900.0, 100.0).unwrap());
        assert!(store.check_and_mark("k", 200.0, 100.5).unwrap());
        assert!(!store.check_and_mark("k", 200.0, 200.0).unwrap());
    }

    #[test]
    fn a_full_store_refuses_and_forgets_nothing_that_counts() {
        let store = MemoryReplayStore::with_capacity(2);
        assert!(store.check_and_mark("a", 100.0, 1.0).unwrap());
        assert!(store.check_and_mark("b", 300.0, 1.0).unwrap());
        let full = store.check_and_mark("c", 300.0, 1.0).unwrap_err();
        assert!(full.is::<ReplayStoreFullError>());
        assert!(!store.check_and_mark("a", 100.0, 1.0).unwrap());
        // "a" runs out, and its place is free.
        assert!(store.check_and_mark("c", 300.0, 101.0).unwrap());
        assert!(!store.check_and_mark("b", 300.0, 101.0).unwrap());
        assert!(MemoryReplayStore::with_capacity(0)
            .check_and_mark("a", 2.0, 1.0)
            .is_err());
    }

    #[test]
    fn a_clock_that_goes_back_never_gives_a_second_yes() {
        let store = MemoryReplayStore::new();
        assert!(store.check_and_mark("old", 100.0, 50.0).unwrap());
        assert!(store.check_and_mark("long", 900.0, 50.0).unwrap());
        // Nothing has ended yet, so the store can still tell.
        assert!(store.check_and_mark("new", 300.0, 40.0).unwrap());
        assert!(!store.check_and_mark("old", 100.0, 40.0).unwrap());
        // "old" ends and is dropped. Then the clock goes back.
        assert!(!store.check_and_mark("long", 900.0, 101.0).unwrap());
        assert!(store.check_and_mark("old", 100.0, 60.0).is_err());
        assert!(!store.check_and_mark("long", 900.0, 60.0).unwrap());
        // One that lasts longer was never dropped.
        assert!(store.check_and_mark("next", 300.0, 60.0).unwrap());
    }

    #[test]
    fn a_time_that_is_no_time_is_an_error() {
        let store = MemoryReplayStore::new();
        for (key, until, now) in [
            ("", 2.0, 1.0),
            ("k", f64::NAN, 1.0),
            ("k", f64::INFINITY, 1.0),
            ("k", 2.0, f64::NAN),
        ] {
            assert!(store.check_and_mark(key, until, now).is_err());
        }
    }

    #[test]
    fn one_of_many_at_once_is_the_first() {
        let store = MemoryReplayStore::new();
        let firsts = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..100 {
                scope.spawn(|| {
                    if store.check_and_mark("k", 2.0, 1.0).unwrap() {
                        firsts.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        });
        assert_eq!(firsts.load(Ordering::SeqCst), 1);
    }

    struct Says(fn() -> Result<bool, BoxError>);
    impl ReplayStore for Says {
        fn check_and_mark(&self, _: &str, _: f64, _: f64) -> Result<bool, BoxError> {
            (self.0)()
        }
    }

    #[test]
    fn only_a_clear_first_use_is_one() {
        let clock = || at(50);
        let ask = |store: &dyn ReplayStore| mark(store, "k", 100.0, &clock);
        assert_eq!(ask(&Says(|| Ok(true))), Marked::First);
        assert_eq!(ask(&Says(|| Ok(false))), Marked::Used);
        assert_eq!(ask(&Says(|| Err("no answer".into()))), Marked::Failed);
        assert_eq!(ask(&Says(|| panic!("no answer"))), Marked::Failed);
        let store = Says(|| Ok(true));
        assert_eq!(mark(&store, "", 100.0, &clock), Marked::Failed);
        assert_eq!(mark(&store, "k", f64::NAN, &clock), Marked::Failed);
        assert_eq!(mark(&store, "k", 49.0, &clock), Marked::Ended);
        assert_eq!(
            mark(&store, "k", 100.0, &|| panic!("no clock")),
            Marked::Failed
        );
    }

    #[test]
    fn a_credential_that_ended_is_never_handed_to_the_store() {
        let store = MemoryReplayStore::new();
        assert_eq!(mark(&store, "k", 100.0, &|| at(90)), Marked::First);
        // Another call, later, makes the store drop "k".
        assert_eq!(mark(&store, "other", 200.0, &|| at(101)), Marked::First);
        // The second use of "k" began before it ran out and arrives now.
        assert_eq!(mark(&store, "k", 100.0, &|| at(101)), Marked::Ended);
        assert!(!store.held.lock().unwrap().until.contains_key("k"));
        // Or it runs out while the store is asked.
        let times = Mutex::new([at(99), at(101)].into_iter());
        let clock = || times.lock().unwrap().next().unwrap();
        assert_eq!(mark(&Says(|| Ok(true)), "k", 100.0, &clock), Marked::Ended);
    }

    #[test]
    fn a_seen_version_never_goes_back() {
        let seen = SeenVersions::holding(9);
        assert_eq!(seen.get("a"), Ok(None));
        seen.keep("a", "2-two").unwrap();
        for older in ["1-one", "2-another"] {
            assert!(seen.keep("a", older).is_err());
        }
        seen.keep("a", "2-two").unwrap();
        assert_eq!(seen.get("a"), Ok(Some("2-two".into())));
        seen.keep("a", "10-ten").unwrap();
        assert_eq!(seen.get("a"), Ok(Some("10-ten".into())));
        for version in ["", "11", "x-y", "-1-y"] {
            assert!(seen.keep("a", version).is_err());
        }
        // The same for a root, which keeps what was known of it before.
        seen.root("a").unwrap();
        assert!(seen.keep("a", "9-nine").is_err());
        assert_eq!(seen.get("a"), Ok(Some("10-ten".into())));
    }

    #[test]
    fn a_full_record_forgets_the_one_used_longest_ago_and_never_a_root() {
        let seen = SeenVersions::holding(2);
        seen.root("root").unwrap();
        for did in ["root", "a", "b"] {
            seen.keep(did, "1-one").unwrap();
        }
        seen.get("a").unwrap();
        seen.keep("c", "1-one").unwrap();
        let known = |did| seen.get(did).unwrap().is_some();
        assert!(known("root") && known("a") && known("c"));
        assert!(!known("b"));
    }

    #[test]
    fn the_store_answers_as_the_shared_vectors_say() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/replay-store/cases.json"
        );
        let all = std::fs::read_to_string(path).unwrap();
        let all: serde_json::Value = serde_json::from_str(&all).unwrap();
        assert_eq!(all["defaultEntries"], DEFAULT_REPLAY_CAPACITY);
        let store = |case: &serde_json::Value| {
            MemoryReplayStore::with_capacity(case["entries"].as_u64().unwrap() as usize)
        };
        let ask = |store: &MemoryReplayStore, key: &str, asked: &serde_json::Value| {
            let time = |name: &str| asked[name].as_f64().unwrap();
            match store.check_and_mark(key, time("expiresAt"), time("now")) {
                Ok(true) => "first",
                Ok(false) => "used",
                Err(_) => "error",
            }
        };
        let cases = all["cases"].as_array().unwrap();
        assert!(cases.len() > 10);
        for case in cases {
            let store = store(case);
            for (n, step) in case["steps"].as_array().unwrap().iter().enumerate() {
                let says = ask(&store, step["key"].as_str().unwrap(), step);
                assert_eq!(says, step["says"], "{}, step {n}", case["name"]);
            }
        }
        for case in all["together"].as_array().unwrap() {
            let store = &store(case);
            let keys = case["keys"].as_u64().unwrap();
            let says: Vec<&str> = std::thread::scope(|scope| {
                let callers = 0..case["callers"].as_u64().unwrap();
                let callers: Vec<_> = callers
                    .map(|n| scope.spawn(move || ask(store, &format!("key {}", n % keys), case)))
                    .collect();
                callers.into_iter().map(|c| c.join().unwrap()).collect()
            });
            for (what, count) in case["says"].as_object().unwrap() {
                let got = says.iter().filter(|says| *says == what).count();
                assert_eq!(
                    got,
                    count.as_u64().unwrap() as usize,
                    "{}: {what}",
                    case["name"]
                );
            }
        }
    }
}
