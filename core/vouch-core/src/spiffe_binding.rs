//! Which workload may use which agent: the check of a `VouchSpiffeBinding`.
//!
//! A binding is a credential an agent signs about itself: "I run in the
//! workload `spiffe://example.org/agent`". The guard checks that the caller's
//! mTLS SPIFFE ID, which the server read from its certificate, is one that
//! the verified signer bound itself to. This mirrors `SpiffeBindings` in the
//! Python reference (`vouch/identity/spiffe.py`).

#[allow(unused_imports)]
use crate::prelude::*;

use serde_json::{Map, Value};

use crate::authority_state::did_key_ed25519;
use crate::credentials::proof_bound_to_issuer;
use crate::multikey;
use crate::time::parse_protocol_time_ns;

pub const DETAIL_NO_PEER: &str = "no SPIFFE ID from the mTLS peer";
pub const DETAIL_PEER_MALFORMED: &str = "the mTLS peer SPIFFE ID is malformed";
pub const DETAIL_TRUST_DOMAIN: &str = "the mTLS peer trust domain is not accepted";
pub const DETAIL_NO_BINDING: &str = "no SPIFFE binding for this issuer";
pub const DETAIL_BINDING_INVALID: &str = "the SPIFFE binding did not verify";
pub const DETAIL_MISMATCH: &str = "the mTLS peer SPIFFE ID does not match the binding";

const BINDING_TYPE: &str = "VouchSpiffeBinding";
const MAX_BINDING_SECONDS: u64 = 30 * 24 * 3600;
const MAX_ID_BYTES: usize = 2048;
const NS: i128 = 1_000_000_000;

/// The bindings a guard accepts, as the host hands them over:
/// `{"bindings": [...], "trustDomains": [...] | null, "acceptPresented":
/// bool, "clockSkewSeconds": n, "maxLifetimeSeconds": n}`. All but
/// `bindings` may be left out.
pub struct Workspace<'a> {
    bindings: Vec<&'a Value>,
    trust_domains: Option<Vec<&'a str>>,
    accept_presented: bool,
    skew: u64,
    max_lifetime: u64,
}

fn trust_domain_ok(domain: &str) -> bool {
    (1..=255).contains(&domain.len())
        && domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}

/// The trust domain of a SPIFFE ID that names a workload, or None.
pub(crate) fn workload_domain(id: &str) -> Option<&str> {
    if id.len() > MAX_ID_BYTES {
        return None;
    }
    let (domain, path) = id.strip_prefix("spiffe://")?.split_once('/')?;
    let segment = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    (trust_domain_ok(domain) && path.split('/').all(segment)).then_some(domain)
}

/// What a binding says, once its shape is right. Nothing is checked yet that
/// takes a key.
struct Fields<'a> {
    did: &'a str,
    spiffe_id: &'a str,
    from: i128,
    until: i128,
}

fn fields(binding: &Value) -> Option<Fields<'_>> {
    let types = binding.get("type")?.as_array()?;
    let has = |name: &str| types.iter().any(|t| t.as_str() == Some(name));
    if !has(BINDING_TYPE) || !has("VerifiableCredential") {
        return None;
    }
    let did = match binding.get("issuer")? {
        Value::Object(issuer) => issuer.get("id")?,
        other => other,
    }
    .as_str()?;
    let subject = binding.get("credentialSubject")?.as_object()?;
    if !did.starts_with("did:") || subject.get("id")?.as_str() != Some(did) {
        return None;
    }
    let spiffe_id = subject.get("spiffeId")?.as_str()?;
    let domain = workload_domain(spiffe_id)?;
    if subject.get("trustDomain")?.as_str() != Some(domain) {
        return None;
    }
    let time = |name: &str| parse_protocol_time_ns(binding.get(name)?.as_str()?).ok();
    let (from, until) = (time("validFrom")?, time("validUntil")?);
    // One Ed25519 proof, or a set of it and an ML-DSA proof, by the issuer.
    let bound = match binding.get("proof")? {
        proof @ Value::Object(_) => proof_bound_to_issuer(proof, did),
        Value::Array(set) => {
            crate::hybrid::set_members(set).is_some()
                && set.iter().all(|p| proof_bound_to_issuer(p, did))
        }
        _ => false,
    };
    bound.then_some(Fields {
        did,
        spiffe_id,
        from,
        until,
    })
}

/// The Ed25519 key `did` signs with: `issuer_key`, the key the call of that
/// agent was checked with. A did:key carries its own, and no other may speak
/// for it.
fn ed25519_key(did: &str, issuer_key: Option<&[u8]>) -> Option<Vec<u8>> {
    match (
        did.starts_with("did:key:"),
        did_key_ed25519(did),
        issuer_key,
    ) {
        (true, Some(own), Some(given)) if own[..] == *given => Some(given.to_vec()),
        (true, Some(own), None) => Some(own),
        (false, _, Some(given)) => Some(given.to_vec()),
        _ => None,
    }
}

/// Whether the Ed25519 proof of `binding` is by `did`'s key, alone or in a
/// set. The ML-DSA proof of a set is checked at the call, with the key that
/// call was checked with ([`signed`]).
fn ed25519_signed(binding: &Value, did: &str, issuer_key: Option<&[u8]>) -> bool {
    let Some(key) = ed25519_key(did, issuer_key) else {
        return false;
    };
    match binding.get("proof") {
        Some(Value::Array(_)) => {
            crate::hybrid::verify_set_known_keys(binding, &key, None, None) == Ok(true)
        }
        _ => crate::data_integrity::verify_proof(binding, &key) == Ok(true),
    }
}

/// Whether `binding` is signed by `did` at a call. With `mldsa_key`, the
/// ML-DSA key the agent's call was checked with, it takes both proofs, the
/// ML-DSA one under that key. Without it, it takes the Ed25519 proof, alone
/// or in a set, only when post-quantum is not asked of this agent: the rule
/// its call was checked under.
fn signed(
    binding: &Value,
    did: &str,
    issuer_key: Option<&[u8]>,
    post_quantum: bool,
    mldsa_key: Option<&[u8]>,
) -> bool {
    let Some(key) = ed25519_key(did, issuer_key) else {
        return false;
    };
    match mldsa_key {
        Some(_) => {
            let rule = crate::hybrid::RecordRule {
                require_post_quantum: true,
                mldsa_public: mldsa_key,
            };
            crate::hybrid::verify_record(binding, &key, rule) == Ok(true)
        }
        None => !post_quantum && ed25519_signed(binding, did, Some(&key)),
    }
}

impl<'a> Workspace<'a> {
    pub fn read(value: &'a Value) -> core::result::Result<Self, &'static str> {
        const WRONG: &str = "the SPIFFE bindings cannot be read";
        let members: &Map<String, Value> = value.as_object().ok_or(WRONG)?;
        let known = [
            "bindings",
            "trustDomains",
            "acceptPresented",
            "clockSkewSeconds",
            "maxLifetimeSeconds",
        ];
        if !members.keys().all(|k| known.contains(&k.as_str())) {
            return Err(WRONG);
        }
        let bindings = match members.get("bindings") {
            Some(Value::Array(list)) => list.iter().collect(),
            Some(one @ Value::Object(_)) => vec![one],
            None => Vec::new(),
            Some(_) => return Err("the file of SPIFFE bindings holds no list of bindings"),
        };
        const DOMAINS: &str =
            "trust_domains must be SPIFFE trust domain names, such as example.org";
        let trust_domains = match members.get("trustDomains") {
            None | Some(Value::Null) => None,
            Some(Value::Array(all)) => Some(
                all.iter()
                    .map(|d| d.as_str().filter(|d| trust_domain_ok(d)).ok_or(DOMAINS))
                    .collect::<core::result::Result<Vec<_>, _>>()?,
            ),
            Some(_) => return Err(DOMAINS),
        };
        let number = |name: &str, otherwise: u64, most: u64| match members.get(name) {
            None | Some(Value::Null) => Ok(otherwise),
            Some(n) => n.as_u64().filter(|n| *n <= most).ok_or(WRONG),
        };
        Ok(Workspace {
            bindings,
            trust_domains,
            accept_presented: match members.get("acceptPresented") {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err(WRONG),
            },
            skew: number(
                "clockSkewSeconds",
                30,
                crate::time::MAX_CLOCK_SKEW_SECONDS as u64,
            )?,
            max_lifetime: number("maxLifetimeSeconds", MAX_BINDING_SECONDS, u32::MAX as u64)?,
        })
    }

    /// The agents the bindings this guard keeps are for.
    pub(crate) fn dids(&self) -> Vec<String> {
        let kept = self.bindings.iter();
        kept.filter_map(|binding| crate::decision::issuer_did(binding))
            .map(String::from)
            .collect()
    }

    fn domain_accepted(&self, id: &str) -> bool {
        match (&self.trust_domains, workload_domain(id)) {
            (None, Some(_)) => true,
            (Some(all), Some(domain)) => all.contains(&domain),
            (_, None) => false,
        }
    }

    fn lifetime_ok(&self, f: &Fields) -> bool {
        let lasts = f.until - f.from;
        lasts > 0 && lasts <= i128::from(self.max_lifetime) * NS
    }

    /// The bindings that may count: the right shape, lifetime and trust
    /// domain, and for a did:key, signed by it.
    fn kept(&self, did: &str) -> Vec<(&'a Value, Fields<'a>)> {
        self.bindings
            .iter()
            .filter_map(|b| Some((*b, fields(b)?)))
            .filter(|(b, f)| {
                f.did == did
                    && self.lifetime_ok(f)
                    && self.domain_accepted(f.spiffe_id)
                    && (!did.starts_with("did:key:") || ed25519_signed(b, did, None))
            })
            .collect()
    }

    /// Why a binding given to the guard can never count, one line for each.
    pub fn problems(&self) -> Vec<String> {
        self.bindings
            .iter()
            .enumerate()
            .filter(|(_, b)| match fields(b) {
                None => true,
                Some(f) => {
                    !self.lifetime_ok(&f)
                        || !self.domain_accepted(f.spiffe_id)
                        || (f.did.starts_with("did:key:") && !ed25519_signed(b, f.did, None))
                }
            })
            .map(|(i, _)| format!("SPIFFE binding number {} does not verify", i + 1))
            .collect()
    }

    /// The last moment (nanoseconds) at which `peer` is still bound to `did`,
    /// or why it is not. `issuer_key` is the Multikey the call was checked
    /// with, and `mldsa_key` the ML-DSA key (raw) it was checked with too.
    /// `post_quantum`: post-quantum is asked of this agent, so a binding
    /// counts only with both proofs, the ML-DSA one under `mldsa_key`. So
    /// does a binding of an agent whose ML-DSA key is known.
    #[allow(clippy::too_many_arguments)]
    pub fn check(
        &self,
        did: &str,
        peer: Option<&str>,
        presented: Option<&Value>,
        post_quantum: bool,
        issuer_key: Option<&str>,
        mldsa_key: Option<&[u8]>,
        now_ns: i128,
    ) -> core::result::Result<i128, &'static str> {
        let peer = peer.filter(|p| !p.is_empty()).ok_or(DETAIL_NO_PEER)?;
        workload_domain(peer).ok_or(DETAIL_PEER_MALFORMED)?;
        if !self.domain_accepted(peer) {
            return Err(DETAIL_TRUST_DOMAIN);
        }
        let key = issuer_key
            .and_then(|k| multikey::decode(k).ok())
            .filter(|k| k.algorithm == "Ed25519");
        let key = key.as_ref().map(|k| k.raw_key.as_slice());
        let skew = i128::from(self.skew) * NS;
        let now_is_in = |f: &Fields| now_ns >= f.from - skew && now_ns <= f.until + skew;

        let kept = self.kept(did);
        let mut bound = false;
        for (binding, f) in kept.iter().filter(|(_, f)| now_is_in(f)) {
            if !signed(binding, did, key, post_quantum, mldsa_key) {
                continue;
            }
            if f.spiffe_id == peer {
                return Ok(f.until + skew);
            }
            bound = true;
        }
        let mut stale = !kept.is_empty() && !bound;
        if let (Some(presented), true) = (presented, self.accept_presented) {
            let good = fields(presented).filter(|f| {
                f.did == did
                    && signed(presented, did, key, post_quantum, mldsa_key)
                    && self.lifetime_ok(f)
                    && now_is_in(f)
                    && self.domain_accepted(f.spiffe_id)
            });
            match good {
                Some(f) if f.spiffe_id == peer => return Ok(f.until + skew),
                Some(_) => bound = true,
                None => stale = true,
            }
        }
        Err(match (bound, stale) {
            (true, _) => DETAIL_MISMATCH,
            (false, true) => DETAIL_BINDING_INVALID,
            (false, false) => DETAIL_NO_BINDING,
        })
    }
}
