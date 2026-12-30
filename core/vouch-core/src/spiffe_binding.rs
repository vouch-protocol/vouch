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
    let proof = binding.get("proof")?;
    (proof.is_object() && proof_bound_to_issuer(proof, did)).then_some(Fields {
        did,
        spiffe_id,
        from,
        until,
    })
}

/// Whether `binding` is signed by `did`. `issuer_key` is the key the call of
/// that agent was checked with. A did:key carries its own, and no other may
/// speak for it.
fn signed(binding: &Value, did: &str, issuer_key: Option<&[u8]>) -> bool {
    let own = did_key_ed25519(did);
    let key: Vec<u8> = match (did.starts_with("did:key:"), own, issuer_key) {
        (true, Some(own), Some(given)) if own[..] == *given => given.to_vec(),
        (true, Some(own), None) => own,
        (false, _, Some(given)) => given.to_vec(),
        _ => return false,
    };
    crate::data_integrity::verify_proof(binding, &key) == Ok(true)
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
                    && (!did.starts_with("did:key:") || signed(b, did, None))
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
                        || (f.did.starts_with("did:key:") && !signed(b, f.did, None))
                }
            })
            .map(|(i, _)| format!("SPIFFE binding number {} does not verify", i + 1))
            .collect()
    }

    /// The last moment (nanoseconds) at which `peer` is still bound to `did`,
    /// or why it is not. `issuer_key` is the Multikey the call was checked
    /// with. `post_quantum`: the agent signs with a post-quantum key too, so
    /// only a binding kept by this server counts.
    pub fn check(
        &self,
        did: &str,
        peer: Option<&str>,
        presented: Option<&Value>,
        post_quantum: bool,
        issuer_key: Option<&str>,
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
            if !signed(binding, did, key) {
                continue;
            }
            if f.spiffe_id == peer {
                return Ok(f.until + skew);
            }
            bound = true;
        }
        let mut stale = !kept.is_empty() && !bound;
        if let (Some(presented), true) = (presented, self.accept_presented) {
            let good = (!post_quantum)
                .then(|| fields(presented))
                .flatten()
                .filter(|f| {
                    f.did == did
                        && signed(presented, did, key)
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
