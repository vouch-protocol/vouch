//! The post-quantum keys a grant names for the agent it is for.
//!
//! A `did:key` carries an Ed25519 key and nothing else, so a server cannot
//! learn its holder's ML-DSA key from the DID. The grant says it instead, in
//! `credentialSubject.intent.delegateeKeys`:
//!
//! ```json
//! {"delegatee": "did:key:z6Mk...", "delegateeKeys": {"mldsa": "uZg..."}}
//! ```
//!
//! What such a key is worth:
//!
//! * It is read from the signed grant alone (`parentCredential` of a link),
//!   never from the copy of an intent that a link carries.
//! * It counts only once the grant has verified with a post-quantum proof
//!   whose key this server had before it read the grant: one it was given,
//!   one a document publishes, or one the grant above named. A key that a
//!   job card names for its own signer is no such key.
//! * A key the server was given for the same DID stands first. When the two
//!   differ, the chain is refused ([`REASON_KEY_MISMATCH`]).
//! * It makes that proof required of its holder, as a given key does. Under a
//!   card from a pinned owner, where a grant may count on its Ed25519 proof
//!   alone, the key such a grant names does this and no more
//!   ([`DelegateeKeys::only_asked`]).
//! * It is good inside this one chain: for the holder's next grant or call,
//!   and for the holder's own status lists. Nothing else is told of it.

use crate::prelude::*;

use alloc::collections::BTreeMap;

use serde_json::{json, Map, Value};

use crate::error::{CoreError, Result};
use crate::hybrid;
use crate::multikey;
use crate::pq::MlDsaLevel;

/// The member of a grant's intent that names its delegatee's keys.
pub const DELEGATEE_KEYS: &str = "delegateeKeys";

/// Why a chain is refused whose grant names another key for an agent than the
/// one this server was given for it.
pub const REASON_KEY_MISMATCH: &str = "delegation_key_mismatch";

/// The keys one grant names for its delegatee.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DelegateeKeys {
    /// The ML-DSA key (44 or 65), raw.
    pub mldsa: Option<Vec<u8>>,
    /// The SLH-DSA-SHA2-128s key, raw.
    pub slhdsa128: Option<Vec<u8>>,
    /// Who named them: the DID that signed the grant.
    pub by: String,
    /// The grant that names them counts on its Ed25519 proof alone. The
    /// holder's proofs under them are then asked for, and vouch for nothing:
    /// not for the keys its own grants name, nor for who the holder is.
    pub only_asked: bool,
}

/// The keys the grants of one chain name, by the DID each is for. No DID
/// comes twice in a chain.
pub type NamedKeys = BTreeMap<String, DelegateeKeys>;

/// What a walk down a delegation chain learned, beside its verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainWalk {
    /// For the host's log: which proof or key a refused grant lacked.
    pub cause: Option<&'static str>,
    /// The keys the verified grants name.
    pub named: NamedKeys,
}

const SHAPE: &str = "intent.delegateeKeys must hold the delegatee's \"mldsa\" key, its \
     \"slhdsa128\" key, or both, as Multikey text (u...)";

/// The rule of `delegateeKeys` that `intent` breaks, or None (also when the
/// intent has no such member): it is an object with an ML-DSA-44 or
/// ML-DSA-65 key in `mldsa`, an SLH-DSA-SHA2-128s key in `slhdsa128`, or
/// both, and nothing else, in a grant to a `did:key`. Any other DID publishes
/// its own keys.
pub fn shape_problem(intent: &Value) -> Option<&'static str> {
    crate::nesting::deep_guard!(Some(crate::nesting::TOO_DEEP); intent);
    intent.get(DELEGATEE_KEYS)?;
    let own = intent.get("delegatee").and_then(Value::as_str);
    if !own.is_some_and(|did| crate::keys::did_key_to_ed25519(did).is_ok()) {
        return Some("intent.delegateeKeys is for a grant to a did:key");
    }
    match read(intent) {
        Some(_) => None,
        None => Some(SHAPE),
    }
}

/// The keys in an intent's `delegateeKeys`, or None when it has none that can
/// be read. [`shape_problem`] says what is wrong.
fn read(intent: &Value) -> Option<DelegateeKeys> {
    let members = intent.get(DELEGATEE_KEYS)?.as_object()?;
    let mut keys = DelegateeKeys::default();
    for (name, text) in members {
        let key = multikey::decode(text.as_str().filter(|t| t.starts_with('u'))?).ok()?;
        match name.as_str() {
            "mldsa" => match multikey::mldsa_level_of(&key.algorithm)? {
                MlDsaLevel::L44 | MlDsaLevel::L65 => keys.mldsa = Some(key.raw_key),
                MlDsaLevel::L87 => return None,
            },
            "slhdsa128" if key.algorithm == multikey::SLHDSA128 => {
                keys.slhdsa128 = Some(key.raw_key)
            }
            _ => return None,
        }
    }
    (keys.mldsa.is_some() || keys.slhdsa128.is_some()).then_some(keys)
}

/// The keys that `members` names for `did`, by the rules of
/// `delegateeKeys` ([`shape_problem`]). None when it breaks one of them.
pub(crate) fn keys_for(did: &str, members: &Value) -> Option<DelegateeKeys> {
    let intent = json!({ "delegatee": did, DELEGATEE_KEYS: members });
    match shape_problem(&intent) {
        None => read(&intent),
        Some(_) => None,
    }
}

/// Keys a host was given for a DID of any kind: `{mldsa?, slhdsa128?}`, as
/// Multikey text.
pub(crate) fn given_keys(members: &Value) -> Option<DelegateeKeys> {
    read(&json!({ DELEGATEE_KEYS: members }))
}

/// `keys` as `delegateeKeys` writes them, without who named them.
pub(crate) fn members_of(keys: &DelegateeKeys) -> Result<Value> {
    let mut out = Map::new();
    if let Some(key) = &keys.mldsa {
        out.insert("mldsa".into(), json!(multikey::encode_mldsa_public(key)?));
    }
    if let Some(key) = &keys.slhdsa128 {
        let key = multikey::encode_slhdsa128_public(key)?;
        out.insert("slhdsa128".into(), json!(key));
    }
    Ok(Value::Object(out))
}

/// The raw ML-DSA key a grant's `intent` names for its delegatee, if any.
pub(crate) fn named_mldsa(intent: &Value) -> Option<Vec<u8>> {
    read(intent)?.mldsa
}

/// Whether two sources differ over one key. An empty given key is one that
/// cannot be used: it stands as it is, and the check it fails says so.
pub(crate) fn differ(given: Option<&Vec<u8>>, named: &Option<Vec<u8>>) -> bool {
    match (given, named) {
        (Some(given), Some(named)) => !given.is_empty() && given != named,
        _ => false,
    }
}

/// Read the keys a grant names, once the grant has verified, into `named`.
/// `post_quantum` says that a post-quantum proof of the grant verified with a
/// key that was known before the grant was read; without it the grant names
/// nothing, unless `ask_anyway` is set: then what it names is asked for and no
/// more ([`DelegateeKeys::only_asked`]). `Err` when a key given for the same
/// agent is another one.
pub(crate) fn note(
    named: &mut NamedKeys,
    grant: &Value,
    post_quantum: bool,
    ask_anyway: bool,
    given_mldsa: Option<&BTreeMap<String, Vec<u8>>>,
    given_slhdsa128: Option<&BTreeMap<String, Vec<u8>>>,
) -> core::result::Result<(), &'static str> {
    let intent = &grant["credentialSubject"]["intent"];
    let Some(delegatee) = intent.get("delegatee").and_then(Value::as_str) else {
        return Ok(());
    };
    if !(post_quantum || ask_anyway) || shape_problem(intent).is_some() {
        return Ok(());
    }
    let Some(mut keys) = read(intent) else {
        return Ok(());
    };
    if differ(given_mldsa.and_then(|m| m.get(delegatee)), &keys.mldsa)
        || differ(
            given_slhdsa128.and_then(|m| m.get(delegatee)),
            &keys.slhdsa128,
        )
    {
        return Err(REASON_KEY_MISMATCH);
    }
    keys.by = crate::credentials::issuer_did(grant)
        .unwrap_or_default()
        .into();
    keys.only_asked = !post_quantum;
    named.insert(delegatee.into(), keys);
    Ok(())
}

/// [`note`] for a walk that has each grant checked on its own: a fleet's
/// chain, and the grants above one to revoke. `grant` has verified with
/// `require_post_quantum`. It names nothing when it carries no post-quantum
/// proof, or when it is a job card and nobody but the card itself says which
/// post-quantum key its owner has. `by_name` says that the server names the
/// agent the grant is for, further down than the root's own grant: then only
/// a key given for that agent counts.
pub(crate) fn note_verified(
    named: &mut NamedKeys,
    grant: &Value,
    require_post_quantum: bool,
    by_name: bool,
    given_mldsa: Option<&BTreeMap<String, Vec<u8>>>,
    given_slhdsa128: Option<&BTreeMap<String, Vec<u8>>>,
) -> core::result::Result<(), &'static str> {
    let suites = hybrid::proof_suites(grant);
    let held = suites.iter().any(|s| *s != hybrid::Suite::Eddsa);
    let issuer = crate::credentials::issuer_did(grant).unwrap_or_default();
    let elsewhere = given_mldsa.is_some_and(|keys| keys.contains_key(issuer))
        || given_slhdsa128.is_some_and(|keys| keys.contains_key(issuer))
        || named.contains_key(issuer);
    let known = require_post_quantum || elsewhere || crate::job::root_card_mldsa(grant).is_none();
    let mut found = named.clone();
    note(
        &mut found,
        grant,
        held && known,
        false,
        given_mldsa,
        given_slhdsa128,
    )?;
    if !by_name {
        *named = found;
    }
    Ok(())
}

/// `named` as JSON: `{did: {"mldsa", "slhdsa128", "by"}}`, keys as Multikey
/// text.
pub(crate) fn named_to_json(named: &NamedKeys) -> Result<Value> {
    let mut out = Map::new();
    for (did, keys) in named {
        let mut entry = members_of(keys)?;
        entry["by"] = json!(keys.by);
        out.insert(did.clone(), entry);
    }
    Ok(Value::Object(out))
}

/// `{"grant", "requirePostQuantum", "byName", "named", "given"}` to
/// `{"named"}` or `{"problem"}`: [`note_verified`] for a host that checks the
/// grants of a chain itself, root first. `named` is what the last answer gave
/// (`{}` at first) and `given` holds the keys the host has itself, both as
/// `{did: {"mldsa", "slhdsa128"}}`. The host says that the grant verified.
pub fn note_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let bad = |why: &str| CoreError::Json(why.into());
    let flag = |name: &str| {
        let value = request.get(name).and_then(Value::as_bool);
        value.ok_or_else(|| bad(&format!("\"{name}\" must be true or false")))
    };
    let table = |name: &str| -> Result<NamedKeys> {
        let members = request.get(name).and_then(Value::as_object);
        let members = members.ok_or_else(|| bad(&format!("\"{name}\" must be an object")))?;
        let mut out = NamedKeys::new();
        for (did, entry) in members {
            let raw = |suite: &str| match entry.get(suite) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(key)) => Ok(Some(multikey::decode(key)?.raw_key)),
                Some(_) => Err(bad(&format!("\"{name}\" holds a key that is not text"))),
            };
            let keys = DelegateeKeys {
                mldsa: raw("mldsa")?,
                slhdsa128: raw("slhdsa128")?,
                by: entry["by"].as_str().unwrap_or_default().into(),
                only_asked: false,
            };
            out.insert(did.clone(), keys);
        }
        Ok(out)
    };
    let mut named = table("named")?;
    let given = table("given")?;
    let of = |key: fn(&DelegateeKeys) -> &Option<Vec<u8>>| -> BTreeMap<String, Vec<u8>> {
        let held = given.iter();
        held.filter_map(|(did, keys)| Some((did.clone(), key(keys).clone()?)))
            .collect()
    };
    let noted = note_verified(
        &mut named,
        request.get("grant").unwrap_or(&Value::Null),
        flag("requirePostQuantum")?,
        flag("byName")?,
        Some(&of(|keys| &keys.mldsa)),
        Some(&of(|keys| &keys.slhdsa128)),
    );
    Ok(match noted {
        Ok(()) => json!({ "named": named_to_json(&named)? }),
        Err(problem) => json!({ "problem": problem }),
    })
}

/// The proofs the keys named for `did` make required.
pub(crate) fn required(named: &NamedKeys, did: &str) -> hybrid::Required {
    let keys = named.get(did);
    hybrid::Required {
        post_quantum: false,
        mldsa: keys.is_some_and(|k| k.mldsa.is_some()),
        mldsa_levels: 0,
        slhdsa128: keys.is_some_and(|k| k.slhdsa128.is_some()),
    }
}

/// Which of `did`'s keys the server has from a grant that only asks for the
/// proof ([`DelegateeKeys::only_asked`]), with none given for `did`.
pub(crate) fn only_asked(
    named: &NamedKeys,
    did: &str,
    given_mldsa: Option<&BTreeMap<String, Vec<u8>>>,
    given_slhdsa128: Option<&BTreeMap<String, Vec<u8>>>,
) -> hybrid::Required {
    let asked = named.get(did).is_some_and(|keys| keys.only_asked);
    let given = |keys: Option<&BTreeMap<_, _>>| keys.is_some_and(|k| k.contains_key(did));
    hybrid::Required {
        post_quantum: false,
        mldsa: asked && !given(given_mldsa),
        mldsa_levels: 0,
        slhdsa128: asked && !given(given_slhdsa128),
    }
}

/// The key of a DID: the one given for it, also when it cannot be used, else
/// the one its grant names.
pub(crate) fn given_or_named(given: Option<&Vec<u8>>, named: Option<&Vec<u8>>) -> Option<Vec<u8>> {
    given.or(named).filter(|k| !k.is_empty()).cloned()
}

/// `intent` as a link repeats it: without `delegateeKeys`, which is read from
/// the grant itself. An ML-DSA key is almost 2 KB, and a call goes in a
/// header.
pub(crate) fn link_copy(intent: &Value) -> Value {
    let mut copy = intent.clone();
    if let Some(members) = copy.as_object_mut() {
        members.remove(DELEGATEE_KEYS);
    }
    copy
}

/// What an agent's line says: its DID, and the keys to name in a grant to it
/// (the value of `delegateeKeys`), or None for a DID alone.
pub type Line = (String, Option<Value>);

/// Read the line an agent hands to whoever gives it permission: its DID, `=`,
/// and its post-quantum keys as Multikey text, with a comma between two
/// (`did:key:z6Mk...=uZg...`). A DID alone is a line too.
pub fn read_line(text: &str) -> Result<Line> {
    let refused = |why: &str| Err(CoreError::Json(why.into()));
    let Some((did, keys)) = text.trim().split_once('=') else {
        let did = text.trim();
        return match crate::credentials::is_did_text(did) {
            true => Ok((did.into(), None)),
            false => refused("this is not a DID, or a line from vouch whoami --keys"),
        };
    };
    if !crate::credentials::is_did_text(did) {
        return refused("this is not a line from vouch whoami --keys: no DID stands before the =");
    }
    if crate::keys::did_key_to_ed25519(did).is_err() {
        return refused("only a did:key takes its keys in the line: any other DID publishes them");
    }
    let mut members = Map::new();
    for key in keys.split(',') {
        let name = match multikey::decode(key).map(|k| k.algorithm) {
            Ok(algorithm) if algorithm == multikey::SLHDSA128 => "slhdsa128",
            Ok(algorithm) if multikey::mldsa_level_of(&algorithm).is_some() => "mldsa",
            _ => return refused("a key in the line is not a post-quantum key (u...)"),
        };
        if members.insert(name.into(), Value::from(key)).is_some() {
            return refused("the line holds two keys of one kind");
        }
    }
    let intent = json!({ "delegatee": did, DELEGATEE_KEYS: members });
    match shape_problem(&intent) {
        None => Ok((did.into(), Some(intent[DELEGATEE_KEYS].clone()))),
        Some(problem) => refused(problem),
    }
}

/// The DID and the keys of `agent`: its line ([`read_line`]), or its DID alone.
pub(crate) fn read_agent(agent: &str) -> Result<Line> {
    match agent.contains('=') {
        true => read_line(agent),
        false => Ok((agent.into(), None)),
    }
}

/// Put in a grant's `intent` whom it is for: an agent's line ([`read_line`])
/// becomes its DID and the keys to name. A DID stays as it is.
#[cfg(feature = "std")]
pub(crate) fn split_delegatee(intent: &mut Map<String, Value>) -> Result<()> {
    let line = intent.get("delegatee").and_then(Value::as_str);
    let Some(line) = line.filter(|text| text.contains('=')) else {
        return Ok(());
    };
    let (did, keys) = read_line(line)?;
    intent.insert("delegatee".into(), json!(did));
    if let Some(keys) = keys {
        intent.insert(DELEGATEE_KEYS.into(), keys);
    }
    Ok(())
}

/// The line of an identity ([`read_line`]): its DID and every post-quantum key
/// it signs with. A DID that is no `did:key` publishes its keys, so its line
/// is the DID alone.
pub fn write_line(did: &str, mldsa: Option<&[u8]>, slhdsa128: Option<&[u8]>) -> Result<String> {
    let mut keys: Vec<String> = Vec::new();
    if crate::keys::did_key_to_ed25519(did).is_ok() {
        if let Some(key) = mldsa {
            keys.push(multikey::encode_mldsa_public(key)?);
        }
        if let Some(key) = slhdsa128 {
            keys.push(multikey::encode_slhdsa128_public(key)?);
        }
    }
    let line = match keys.is_empty() {
        true => String::from(did),
        false => format!("{did}={}", keys.join(",")),
    };
    // What cannot be read back is not handed out.
    read_line(&line).map(|_| line)
}
