//! The store a limit keeps its totals in, and the loop that uses it.
//!
//! A limit that adds up over time (what an agent spent this month, the newest
//! epoch a governor signed) is one small text record in a [`LimitStore`]. The
//! core works out every total and every reason. The store only reads and swaps
//! text.
//!
//! [`MemoryLimitStore`] is the default, shared by everything in the process.
//! [`FileLimitStore`] survives a restart. For several computers, write your
//! own over the database you have: in SQL the swap is
//! `UPDATE limits SET record = :new WHERE key = :key AND record = :old`, and
//! one changed row means `true`.
//!
//! New in 5.0.0.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime};

use serde_json::{json, Map, Value};

use super::{guarded, seconds, AgentIdentity, BoxError};
use crate::error::{CoreError, Result};
use crate::keys::Ed25519KeyPair;
use crate::pq::MlDsaKeyPair;

/// How many records a [`MemoryLimitStore`] holds at once.
pub const DEFAULT_LIMIT_CAPACITY: usize = 100_000;
/// The most text it holds, keys and records together (256 MiB).
const MAX_HELD_BYTES: usize = 256 * 1024 * 1024;
/// How many swaps may say `false` before a limit gives up.
pub(super) const MAX_SWAPS: u32 = 20;

/// Keeps one text record under each key.
///
/// What a store must promise:
///
/// 1. `swap` writes `new` only when the stored text is exactly `old` (`old`
///    is `None`: no record may exist). One step for every process that shares
///    the store.
/// 2. It says `true` only once the write would survive a restart (the memory
///    store cannot promise this).
/// 3. It fails when it cannot tell. It never guesses.
/// 4. It keeps a record until `keep_until`, or for good. When full it fails.
///    It never drops a live record.
/// 5. It never reads or changes the text.
///
/// A missing record means "nothing spent yet", so never put a cache that
/// drops entries behind this.
pub trait LimitStore: Send + Sync {
    /// The text stored under `key`, or `None`. An error when the store cannot
    /// say.
    fn read(&self, key: &str) -> std::result::Result<Option<String>, BoxError>;

    /// Write `new` under `key` if the stored text is still `old`. `true` only
    /// when it was written, `false` when someone else wrote first. `keep_until`
    /// is in seconds since 1970; `None` keeps the record for good.
    fn swap(
        &self,
        key: &str,
        old: Option<&str>,
        new: &str,
        keep_until: Option<f64>,
    ) -> std::result::Result<bool, BoxError>;
}

impl<S: LimitStore + ?Sized> LimitStore for Arc<S> {
    fn read(&self, key: &str) -> std::result::Result<Option<String>, BoxError> {
        (**self).read(key)
    }

    fn swap(
        &self,
        key: &str,
        old: Option<&str>,
        new: &str,
        keep_until: Option<f64>,
    ) -> std::result::Result<bool, BoxError> {
        (**self).swap(key, old, new, keep_until)
    }
}

/// A [`LimitStore`] in this program's memory. It is empty again after a
/// restart, and no other program sees it.
#[derive(Debug)]
pub struct MemoryLimitStore {
    capacity: usize,
    held: Mutex<Held>,
}

#[derive(Debug, Default)]
struct Held {
    records: HashMap<String, Record>,
    bytes: usize,
}

#[derive(Debug)]
struct Record {
    text: String,
    keep_until: Option<f64>,
    /// The clock when it was written, and the running time at that moment, so
    /// a clock set ahead never makes a record go early.
    written: (f64, Instant),
}

impl Record {
    /// The clock, but never later than the time it was written plus the
    /// time run since.
    fn now(&self, now: f64) -> f64 {
        now.min(self.written.0 + self.written.1.elapsed().as_secs_f64())
    }

    fn ended(&self, now: f64) -> bool {
        self.keep_until.is_some_and(|end| end < self.now(now))
    }
}

impl MemoryLimitStore {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_LIMIT_CAPACITY)
    }

    /// A store that holds at most `capacity` records at once.
    pub fn with_capacity(capacity: usize) -> Self {
        MemoryLimitStore {
            capacity,
            held: Mutex::default(),
        }
    }
}

impl Default for MemoryLimitStore {
    fn default() -> Self {
        Self::new()
    }
}

const STOPPED: &str = "the limit store stopped halfway";

impl LimitStore for MemoryLimitStore {
    fn read(&self, key: &str) -> std::result::Result<Option<String>, BoxError> {
        let held = self.held.lock().map_err(|_| STOPPED)?;
        Ok(held.records.get(key).map(|record| record.text.clone()))
    }

    fn swap(
        &self,
        key: &str,
        old: Option<&str>,
        new: &str,
        keep_until: Option<f64>,
    ) -> std::result::Result<bool, BoxError> {
        let mut held = self.held.lock().map_err(|_| STOPPED)?;
        let found = held.records.get(key);
        if found.map(|record| record.text.as_str()) != old {
            return Ok(false);
        }
        let is_new = found.is_none();
        let before = found.map_or(0, |record| key.len() + record.text.len());
        let full = |held: &Held| {
            (is_new && held.records.len() >= self.capacity)
                || (held.bytes - before).saturating_add(key.len() + new.len()) > MAX_HELD_BYTES
        };
        let now = seconds(SystemTime::now());
        if full(&held) {
            let mut freed = 0;
            held.records.retain(|k, record| {
                let keep = k == key || !record.ended(now);
                if !keep {
                    freed += k.len() + record.text.len();
                }
                keep
            });
            held.bytes -= freed;
            if full(&held) {
                return Err("the limit store is full of live records".into());
            }
        }
        // A rewrite carries the time on, so a clock set ahead since never
        // ends it early.
        let at = held.records.get(key).map_or(now, |record| record.now(now));
        held.bytes = held.bytes - before + key.len() + new.len();
        held.records.insert(
            key.to_owned(),
            Record {
                text: new.to_owned(),
                keep_until,
                written: (at, Instant::now()),
            },
        );
        Ok(true)
    }
}

/// The store every limit in this program shares, unless it is given its own.
pub fn default_limit_store() -> Arc<MemoryLimitStore> {
    static SHARED: OnceLock<Arc<MemoryLimitStore>> = OnceLock::new();
    SHARED.get_or_init(Arc::default).clone()
}

/// The records in one file, so they survive a restart. Several programs on one
/// computer can share it. Give its full path. It keeps every record.
/// A program keeps to the file it used: one that went away, another file or
/// folder put in its place, or one in which a count is missing or went back,
/// is refused. On Windows the owner and
/// access list are checked, and a new file is for your user alone.
/// A change waits up to ten seconds for another program that is changing the
/// file (see [`FileLimitStore::with_wait_seconds`]), and then fails, writing
/// nothing, which a limit answers with a refusal.
#[derive(Debug, Clone)]
pub struct FileLimitStore {
    path: PathBuf,
    wait_seconds: Option<f64>,
}

impl FileLimitStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        FileLimitStore {
            path: path.into(),
            wait_seconds: None,
        }
    }

    /// The same store, with changes that wait up to `seconds` (from 0 to
    /// 86400) for another program. A wait outside that makes every change
    /// fail. New in 5.1.0.
    pub fn with_wait_seconds(mut self, seconds: f64) -> Self {
        self.wait_seconds = Some(seconds);
        self
    }

    fn path(&self) -> std::result::Result<&str, BoxError> {
        self.path
            .to_str()
            .ok_or_else(|| "the limit file's path is not text".into())
    }
}

impl LimitStore for FileLimitStore {
    fn read(&self, key: &str) -> std::result::Result<Option<String>, BoxError> {
        let answer = rule(&json!({"fn": "limits.fileRead", "path": self.path()?, "key": key}))?;
        match &answer["stored"] {
            Value::Null => Ok(None),
            Value::String(text) => Ok(Some(text.clone())),
            _ => Err("the limit file gave no answer".into()),
        }
    }

    fn swap(
        &self,
        key: &str,
        old: Option<&str>,
        new: &str,
        _keep_until: Option<f64>,
    ) -> std::result::Result<bool, BoxError> {
        let mut request = json!({
            "fn": "limits.fileSwap", "path": self.path()?, "key": key, "old": old, "new": new,
        });
        if let Some(seconds) = self.wait_seconds {
            request["waitSeconds"] = json!(seconds);
        }
        let answer = rule(&request)?;
        answer["swapped"]
            .as_bool()
            .ok_or_else(|| "the limit file gave no answer".into())
    }
}

// ---------------------------------------------------------------------------
// The loop
// ---------------------------------------------------------------------------

/// One request to the core.
pub(super) fn rule(request: &Value) -> Result<Value> {
    crate::limits::rules_json(request)
}

pub(super) fn refused(message: impl Into<String>) -> CoreError {
    CoreError::Json(message.into())
}

const NO_STEP: &str = "the core gave no answer";

/// A request object with the rule's name in `fn`, from `params`.
pub(super) fn named(name: &str, params: &Value) -> Result<Map<String, Value>> {
    let Some(params) = params.as_object() else {
        return Err(refused("the request must be an object"));
    };
    if params.contains_key("fn") {
        return Err(refused("the request holds a member \"fn\""));
    }
    let mut request = params.clone();
    request.insert("fn".into(), json!(name));
    Ok(request)
}

/// A member of a core answer.
pub(super) fn taken(mut answer: Value, name: &str) -> Result<Value> {
    match answer.get_mut(name) {
        Some(value) => Ok(value.take()),
        None => Err(refused(NO_STEP)),
    }
}

/// The record under `key`, as the request's `stored` member. An error when
/// the store cannot say.
pub(super) fn read_stored(store: &dyn LimitStore, key: &Value) -> Option<Value> {
    let key = key.as_str()?;
    let text = guarded(|| store.read(key))?.ok()?;
    Some(json!({ key: text }))
}

/// What the store said of a swap. `None` when it could not say, or the step
/// does not say what to write.
pub(super) fn swap_step(store: &dyn LimitStore, step: &Value) -> Option<bool> {
    let key = step["key"].as_str()?;
    let new = step["new"].as_str()?;
    let old = match &step["old"] {
        Value::Null => None,
        Value::String(text) => Some(text.as_str()),
        _ => return None,
    };
    let keep_until = match &step["keepUntil"] {
        Value::Null => None,
        Value::String(time) => Some(crate::time::parse_protocol_time_ns(time).ok()? as f64 / 1e9),
        _ => return None,
    };
    guarded(|| store.swap(key, old, new, keep_until))?.ok()
}

/// Run a rule that keeps a record, and give its finished answer. A store that
/// cannot answer gets the refusal the core made ready.
pub(super) fn run(store: &dyn LimitStore, request: Value) -> Result<Value> {
    let mut request = request;
    let mut swaps = 0;
    loop {
        let mut step = rule(&request)?;
        match step["next"].as_str() {
            Some("done") => return taken(step, "answer"),
            Some("read") if request.get("stored").is_none() => {
                match read_stored(store, &step["key"]) {
                    Some(stored) => request["stored"] = stored,
                    None => return taken(step, "ifFailed"),
                }
            }
            Some("swap") => match swap_step(store, &step) {
                Some(true) => return taken(step, "ifSwapped"),
                None => return taken(step, "ifFailed"),
                Some(false) => {
                    swaps += 1;
                    if swaps >= MAX_SWAPS {
                        return Ok(step["ifBusy"].take());
                    }
                    if let Some(members) = request.as_object_mut() {
                        members.remove("stored");
                    }
                }
            },
            _ => return Err(refused(NO_STEP)),
        }
    }
}

/// The reason codes of an answer. An error when the answer has none to give.
pub(super) fn reasons_of(answer: &Value) -> Result<Vec<String>> {
    answer["reasons"]
        .as_array()
        .and_then(|all| all.iter().map(|r| r.as_str().map(str::to_owned)).collect())
        .ok_or_else(|| refused(NO_STEP))
}

/// Whether an answer allows: only a plain `true` with no reason does.
pub(super) fn allowed(answer: &Value) -> bool {
    answer["allowed"] == Value::Bool(true)
}

/// An error holding the reason codes, unless the answer allows.
pub(super) fn must_allow(answer: &Value) -> Result<()> {
    if allowed(answer) {
        return Ok(());
    }
    Err(refused(reasons_of(answer)?.join(", ")))
}

/// A path for a test's limit file, in a new folder of this user's own (the
/// file store refuses a folder other users may change, such as /tmp).
#[cfg(test)]
pub(crate) fn test_limit_file(name: &str) -> PathBuf {
    let mut random = [0u8; 8];
    getrandom::getrandom(&mut random).expect("random bytes");
    let folder =
        std::env::temp_dir().join(format!("vouch-{name}-{:x}", u64::from_le_bytes(random)));
    std::fs::create_dir_all(&folder).expect("a test folder");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700))
            .expect("a private test folder");
    }
    folder.join("limits.json")
}

/// `time` as a rule takes it, to the microsecond.
pub(super) fn time_text(time: Option<SystemTime>) -> Result<String> {
    let time = time.unwrap_or_else(SystemTime::now);
    let ns = (seconds(time) * 1e6).floor() as i128 * 1_000;
    crate::decision::format_time_micros(ns)
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/// Who signs a record a limit makes. [`AgentIdentity`] is one, when it holds
/// its own key. For a key held elsewhere, implement this for your signer.
pub trait RecordSigner {
    fn did(&self) -> &str;
    fn public_key(&self) -> [u8; 32];
    /// The 64-byte Ed25519 signature of `input`.
    fn sign_bytes(&self, input: &[u8]) -> std::result::Result<Vec<u8>, BoxError>;
    /// The signer's ML-DSA key pair as standard base64 `(secret, public)`,
    /// when it holds one in this process. The records a governor makes and
    /// checks carry the ML-DSA proof beside the Ed25519 one when it does.
    /// None is the default.
    fn mldsa_keys(&self) -> Option<(String, String)> {
        None
    }
    /// Whether every record this signs carries both proofs, Ed25519 and
    /// ML-DSA. True unless you say otherwise. A signer that then gives no
    /// [`mldsa_keys`](Self::mldsa_keys) is refused. [`OneSignature`] turns it
    /// off for one record.
    fn post_quantum(&self) -> bool {
        true
    }
}

/// A signer whose records carry the Ed25519 proof alone, for a key held
/// elsewhere or a reader on 5.0.0. A checker then has to ask for the one
/// proof ([`SecondSignature::ed25519_alone`]).
///
/// [`SecondSignature::ed25519_alone`]: super::SecondSignature::ed25519_alone
pub struct OneSignature<'a>(pub &'a dyn RecordSigner);

impl RecordSigner for OneSignature<'_> {
    fn did(&self) -> &str {
        self.0.did()
    }

    fn public_key(&self) -> [u8; 32] {
        self.0.public_key()
    }

    fn sign_bytes(&self, input: &[u8]) -> std::result::Result<Vec<u8>, BoxError> {
        self.0.sign_bytes(input)
    }

    fn mldsa_keys(&self) -> Option<(String, String)> {
        self.0.mldsa_keys()
    }

    fn post_quantum(&self) -> bool {
        false
    }
}

impl RecordSigner for AgentIdentity {
    fn did(&self) -> &str {
        AgentIdentity::did(self)
    }

    fn public_key(&self) -> [u8; 32] {
        AgentIdentity::public_key(self)
    }

    fn sign_bytes(&self, input: &[u8]) -> std::result::Result<Vec<u8>, BoxError> {
        let seed = zeroize::Zeroizing::new(self.seed()?);
        Ok(Ed25519KeyPair::from_seed_slice(&seed[..])?
            .sign(input)
            .to_vec())
    }

    fn mldsa_keys(&self) -> Option<(String, String)> {
        AgentIdentity::mldsa_key_texts(self)
    }
}

pub(super) fn signature(signer: &dyn RecordSigner, signing_input: &Value) -> Result<String> {
    let input = crate::identity::decode_b64(
        signing_input.as_str().ok_or_else(|| refused(NO_STEP))?,
        "signingInput",
    )?;
    let signature = guarded(|| signer.sign_bytes(&input))
        .and_then(std::result::Result::ok)
        .ok_or_else(|| refused("the signing key did not sign"))?;
    Ok(crate::identity::b64(&signature))
}

/// `document` with the `eddsa-jcs-2022` proof of `signer`.
pub(super) fn with_proof(
    signer: &dyn RecordSigner,
    mut document: Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    if !document.is_object() {
        return Err(refused(NO_STEP));
    }
    let method = crate::verification_method::ed25519_method(signer.did());
    let prepared = crate::proof_json::rules_json(&json!({
        "op": "prepare",
        "document": document,
        "verificationMethod": method,
        "created": super::protocol_time(now.unwrap_or_else(SystemTime::now)),
    }))?;
    let attached = crate::proof_json::rules_json(&json!({
        "op": "attach",
        "proof": prepared["proof"],
        "signature": signature(signer, &prepared["signingInput"])?,
    }))?;
    document["proof"] = taken(attached, "proof")?;
    Ok(document)
}

/// The ML-DSA key pair of a signer whose records carry both proofs, or None
/// for one that signs with the Ed25519 key alone.
pub(super) fn second_key(signer: &dyn RecordSigner) -> Result<Option<MlDsaKeyPair>> {
    if !signer.post_quantum() {
        return Ok(None);
    }
    let (secret, public) = signer.mldsa_keys().ok_or_else(|| {
        refused(format!(
            "{} holds no ML-DSA key here, and a record is signed with both keys. Add one with \
             vouch init --add-post-quantum-key, or sign with OneSignature(&signer) for the \
             Ed25519 key alone",
            signer.did()
        ))
    })?;
    let request = json!({"mldsaSecretKey": secret, "mldsaPublicKey": public});
    crate::hybrid::record_signer(&request, true)
}

/// `document` signed by `signer`: with the Ed25519 proof, and with the ML-DSA
/// one beside it when the signer asks for both.
pub(super) fn with_proofs(
    signer: &dyn RecordSigner,
    document: Value,
    now: Option<SystemTime>,
) -> Result<Value> {
    let Some(key) = second_key(signer)? else {
        return with_proof(signer, document, now);
    };
    let now = now.unwrap_or_else(SystemTime::now);
    let mut signed = with_proof(signer, document, Some(now))?;
    let first = signed.as_object_mut().and_then(|s| s.remove("proof"));
    let (method, _) = crate::proof_json::paired_methods(
        &crate::verification_method::ed25519_method(signer.did()),
    );
    let prepared = crate::proof_json::rules_json(&json!({
        "op": "prepare",
        "document": signed,
        "verificationMethod": method,
        "created": super::protocol_time(now),
        "cryptosuite": crate::hybrid::Suite::of_mldsa_level(key.level()).id(),
    }))?;
    let input = crate::identity::decode_b64(
        prepared["signingInput"]
            .as_str()
            .ok_or_else(|| refused(NO_STEP))?,
        "signingInput",
    )?;
    let attached = crate::proof_json::rules_json(&json!({
        "op": "attach",
        "proof": prepared["proof"],
        "signature": crate::identity::b64(&key.sign(&input)?),
    }))?;
    signed["proof"] = json!([first, taken(attached, "proof")?]);
    Ok(signed)
}

/// The credential of a step, with the proofs the signer's records carry.
pub(super) fn attach_proofs(signer: &dyn RecordSigner, step: &Value) -> Result<Value> {
    match second_key(signer)? {
        Some(_) => attach_both(signer, step),
        None => attach(signer, step),
    }
}

/// [`attach`] with the signer's ML-DSA proof beside the Ed25519 one when the
/// signer holds an ML-DSA key: the governor's records, checked under the
/// default rule that both proofs are there.
pub(super) fn attach_both(signer: &dyn RecordSigner, step: &Value) -> Result<Value> {
    let mut request = json!({
        "fn": "attach",
        "prepared": step["prepared"],
        "publicKey": crate::identity::b64(&signer.public_key()),
        "signature": signature(signer, &step["signingInput"])?,
    });
    if let Some((secret, public)) = signer.mldsa_keys() {
        request["mldsaSecretKey"] = json!(secret);
        request["mldsaPublicKey"] = json!(public);
    }
    taken(crate::identity::rules_json(&request)?, "credential")
}

/// The credential of a step that answered `prepared` and `signingInput`.
fn attach(signer: &dyn RecordSigner, step: &Value) -> Result<Value> {
    let answer = crate::identity::rules_json(&json!({
        "fn": "attach",
        "prepared": step["prepared"],
        "publicKey": crate::identity::b64(&signer.public_key()),
        "signature": signature(signer, &step["signingInput"])?,
    }))?;
    taken(answer, "credential")
}
