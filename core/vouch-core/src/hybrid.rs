//! Post-quantum credentials as a Data Integrity proof set.
//!
//! The credential carries a `proof` ARRAY of independent proofs: exactly one
//! `eddsa-jcs-2022` proof, at most one ML-DSA proof (FIPS 204) of the level
//! the issuer's key has (`mldsa44-jcs-2024` by default, or `mldsa65-jcs-2024`),
//! and at most one `slhdsa128-jcs-2024` proof (SLH-DSA-SHA2-128s, FIPS 205). Each proof is computed
//! over the same unsecured document with only its own proof configuration,
//! and each verifies on its own, so a verifier that understands only some of
//! the cryptosuites can still check those proofs. Every member a verifier
//! knows must verify for the set to verify ([`verify_set`]); the Ed25519
//! member is always required.
//!
//! The level of an ML-DSA proof is its cryptosuite, and it must be the level
//! of the key that checks it: a 44 proof is never checked with a 65 key, nor
//! the other way round. ML-DSA-87 (`mldsa87-jcs-2024`) is built but switched
//! off: the W3C draft does not define that suite yet, so every proof of it is
//! refused ([`REASON_SUITE_NOT_DEFINED`]) unless the core is built with the
//! `mldsa87-draft` feature.
//!
//! The pre-alignment identifier `mldsa44-jcs-2026` and the pre-alignment
//! signing input are refused since 5.0. The v1.6.x composite proof
//! (`hybrid-eddsa-mldsa44-jcs-2026`, one proofValue holding both signatures)
//! is refused by every verifier as of 4.0; such credentials are issued again
//! as a proof set.

#[allow(unused_imports)]
use crate::prelude::*;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{Map, Value};

use crate::data_integrity::{self, BuildProofOptions, DiHash, PROOF_TYPE};
use crate::error::{CoreError, Result};
use crate::keys::Ed25519KeyPair;
use crate::pq::{self, MlDsaKeyPair, MlDsaLevel};
use crate::slh::{self, SlhDsa128KeyPair, SLHDSA128_SIG_LEN};

pub const EDDSA_CRYPTOSUITE_ID: &str = "eddsa-jcs-2022";
/// The W3C Quantum-Resistant Cryptosuites identifier for ML-DSA-44 over JCS.
pub const MLDSA44_CRYPTOSUITE_ID: &str = "mldsa44-jcs-2024";
/// The W3C Quantum-Resistant Cryptosuites identifier for ML-DSA-65 over JCS
/// (editor's draft, added 2026-12-04; hashes with SHA-384).
pub const MLDSA65_CRYPTOSUITE_ID: &str = "mldsa65-jcs-2024";
/// The identifier the W3C draft reserves for ML-DSA-87 over JCS. The draft does
/// not define it yet (open PR #69 adds it, hashing with SHA-512), so it is
/// refused unless the core is built with the `mldsa87-draft` feature.
pub const MLDSA87_CRYPTOSUITE_ID: &str = "mldsa87-jcs-2024";

/// Whether this build accepts and makes `mldsa87-jcs-2024` proofs. Off until
/// the W3C draft defines the suite.
pub const MLDSA87_ON: bool = cfg!(feature = "mldsa87-draft");

/// Why a proof of a suite the W3C draft has not defined yet is refused.
pub const REASON_SUITE_NOT_DEFINED: &str =
    "a proof uses mldsa87-jcs-2024, which the W3C draft does not define yet";
/// The W3C Quantum-Resistant Cryptosuites identifier for SLH-DSA-SHA2-128s
/// over JCS.
pub const SLHDSA128_CRYPTOSUITE_ID: &str = "slhdsa128-jcs-2024";

/// Why a proof whose cryptosuite no verifier accepts is refused. The v1.6.x
/// composite `hybrid-eddsa-mldsa44-jcs-2026` proof gets this answer.
pub const REASON_UNSUPPORTED_CRYPTOSUITE: &str = "a proof uses an unsupported cryptosuite";

/// The signature a cryptosuite identifier names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Suite {
    Eddsa,
    Mldsa44,
    Mldsa65,
    Mldsa87,
    Slhdsa128,
}

impl Suite {
    /// The identifier a new proof of this suite carries.
    pub fn id(self) -> &'static str {
        match self {
            Suite::Eddsa => EDDSA_CRYPTOSUITE_ID,
            Suite::Mldsa44 => MLDSA44_CRYPTOSUITE_ID,
            Suite::Mldsa65 => MLDSA65_CRYPTOSUITE_ID,
            Suite::Mldsa87 => MLDSA87_CRYPTOSUITE_ID,
            Suite::Slhdsa128 => SLHDSA128_CRYPTOSUITE_ID,
        }
    }

    /// The ML-DSA level of an ML-DSA suite, None for the others.
    pub fn mldsa_level(self) -> Option<MlDsaLevel> {
        match self {
            Suite::Mldsa44 => Some(MlDsaLevel::L44),
            Suite::Mldsa65 => Some(MlDsaLevel::L65),
            Suite::Mldsa87 => Some(MlDsaLevel::L87),
            Suite::Eddsa | Suite::Slhdsa128 => None,
        }
    }

    /// The ML-DSA suite of a level.
    pub fn of_mldsa_level(level: MlDsaLevel) -> Suite {
        match level {
            MlDsaLevel::L44 => Suite::Mldsa44,
            MlDsaLevel::L65 => Suite::Mldsa65,
            MlDsaLevel::L87 => Suite::Mldsa87,
        }
    }

    /// The hash this suite's signing input uses. The one place a suite's hash
    /// is chosen. ML-DSA-65 uses SHA-384 (W3C draft). ML-DSA-87 is not defined
    /// by the draft yet; its reserved rows and open PR #69 give SHA-512, the
    /// draft's hash for security category 5. Change this line if the draft
    /// writes down something else.
    pub fn hash(self) -> DiHash {
        match self {
            Suite::Eddsa | Suite::Mldsa44 | Suite::Slhdsa128 => DiHash::Sha256,
            Suite::Mldsa65 => DiHash::Sha384,
            Suite::Mldsa87 => DiHash::Sha512,
        }
    }

    /// The suite a cryptosuite identifier names, matched exactly. None for
    /// every other identifier: the v1.6.x composite, the pre-alignment
    /// `mldsa44-jcs-2026` (refused since 5.0), and `mldsa87-jcs-2024` while
    /// it is switched off ([`MLDSA87_ON`]).
    pub fn of(id: &str) -> Option<Suite> {
        match id {
            EDDSA_CRYPTOSUITE_ID => Some(Suite::Eddsa),
            MLDSA44_CRYPTOSUITE_ID => Some(Suite::Mldsa44),
            MLDSA65_CRYPTOSUITE_ID => Some(Suite::Mldsa65),
            MLDSA87_CRYPTOSUITE_ID if MLDSA87_ON => Some(Suite::Mldsa87),
            SLHDSA128_CRYPTOSUITE_ID => Some(Suite::Slhdsa128),
            _ => None,
        }
    }

    /// The suite of one proof, from its `cryptosuite` member.
    pub fn of_proof(proof: &Value) -> Option<Suite> {
        crate::nesting::deep_guard!(None; proof);
        proof
            .get("cryptosuite")
            .and_then(Value::as_str)
            .and_then(Suite::of)
    }
}

/// The members of a well-formed proof set, by suite.
#[derive(Debug, Clone, Copy)]
pub struct SetMembers<'a> {
    pub eddsa: &'a Value,
    /// The ML-DSA proof, of whichever level.
    pub mldsa: Option<&'a Value>,
    pub slhdsa128: Option<&'a Value>,
}

impl SetMembers<'_> {
    /// The suites of the set, in a fixed order.
    pub fn suites(&self) -> Vec<Suite> {
        crate::nesting::deep_guard!(Vec::new(); self);
        let mut out = vec![Suite::Eddsa];
        if let Some(suite) = self.mldsa.and_then(Suite::of_proof) {
            out.push(suite);
        }
        if self.slhdsa128.is_some() {
            out.push(Suite::Slhdsa128);
        }
        out
    }
}

/// Sort the members of a `proof` array by suite. A proof set is exactly one
/// `eddsa-jcs-2022` proof and at least one post-quantum proof, with at most
/// one ML-DSA proof (of any one level), at most one SLH-DSA proof, and no
/// proof of any other suite. None for every other array.
pub fn set_members(items: &[Value]) -> Option<SetMembers<'_>> {
    crate::nesting::deep_guard!(None; items);
    let (mut eddsa, mut mldsa, mut slhdsa128) = (None, None, None);
    for p in items {
        let slot = match Suite::of_proof(p)? {
            Suite::Eddsa => &mut eddsa,
            Suite::Mldsa44 | Suite::Mldsa65 | Suite::Mldsa87 => &mut mldsa,
            Suite::Slhdsa128 => &mut slhdsa128,
        };
        if slot.replace(p).is_some() {
            return None; // two proofs of one suite, or two ML-DSA proofs
        }
    }
    if mldsa.is_none() && slhdsa128.is_none() {
        return None; // no post-quantum member
    }
    Some(SetMembers {
        eddsa: eddsa?,
        mldsa,
        slhdsa128,
    })
}

/// Whether a `proof` (an object or an array) has a member whose cryptosuite
/// is one the W3C draft does not define yet and this build does not accept,
/// so its refusal can say so ([`REASON_SUITE_NOT_DEFINED`]).
pub fn names_undefined_suite(proof: &Value) -> bool {
    crate::nesting::deep_guard!(false; proof);
    if MLDSA87_ON {
        return false;
    }
    let undefined =
        |p: &Value| p.get("cryptosuite").and_then(Value::as_str) == Some(MLDSA87_CRYPTOSUITE_ID);
    match proof {
        Value::Array(items) => items.iter().any(undefined),
        other => undefined(other),
    }
}

/// The suites of a credential's (or a grant's) proof as a verifier counts
/// them: one `eddsa-jcs-2022` proof object is that one suite, a well-formed
/// proof set is its members' suites, anything else is none.
pub fn proof_suites(credential: &Value) -> Vec<Suite> {
    crate::nesting::deep_guard!(Vec::new(); credential);
    match credential.get("proof") {
        Some(p @ Value::Object(_)) if Suite::of_proof(p) == Some(Suite::Eddsa) => {
            vec![Suite::Eddsa]
        }
        Some(Value::Array(items)) => set_members(items).map(|m| m.suites()).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Why a credential whose proofs lack a cryptosuite the verifier requires is
/// refused: a suite named by the verifier's `requireSuites` setting, or a
/// post-quantum suite whose key the caller handed over or the issuer's DID
/// document publishes for assertions.
pub const REASON_REQUIRED_SUITE_MISSING: &str =
    "the credential's proofs do not include a required cryptosuite";

/// The cause a host logs beside a grant's or a status list's refusal: one of
/// its proofs names a key nobody handed over, pinned or published.
pub const CAUSE_KEY_NOT_KNOWN: &str = "a proof whose key is not known";
/// The cause a host logs beside a grant's or a status list's refusal: it lacks
/// a post-quantum proof the verifier requires of its issuer.
pub const CAUSE_PROOF_MISSING: &str = "a post-quantum proof is missing";

/// What a verifier requires of a credential's proofs beyond the Ed25519
/// proof, which is always required.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Required {
    /// Some post-quantum proof: a single classical proof is refused.
    pub post_quantum: bool,
    /// An ML-DSA proof, of any level (the key that checks it decides which).
    pub mldsa: bool,
    /// The ML-DSA levels named by suite (`requireSuites`), one bit each: the
    /// ML-DSA proof must be of every level named, so naming two can never be
    /// met.
    pub mldsa_levels: u8,
    /// The SLH-DSA-SHA2-128s proof.
    pub slhdsa128: bool,
}

/// The bit of an ML-DSA level in [`Required::mldsa_levels`].
const fn level_bit(level: MlDsaLevel) -> u8 {
    match level {
        MlDsaLevel::L44 => 1,
        MlDsaLevel::L65 => 2,
        MlDsaLevel::L87 => 4,
    }
}

impl Required {
    /// True when anything post-quantum is required, so a single classical
    /// proof cannot meet it.
    pub fn any(&self) -> bool {
        self.post_quantum || self.mldsa || self.mldsa_levels != 0 || self.slhdsa128
    }

    /// Require a suite by name (`eddsa-jcs-2022` adds nothing: it is always
    /// required). An ML-DSA suite requires the ML-DSA proof at that level.
    pub fn with(mut self, suite: Suite) -> Self {
        match suite {
            Suite::Eddsa => {}
            Suite::Mldsa44 | Suite::Mldsa65 | Suite::Mldsa87 => {
                self.mldsa = true;
                if let Some(level) = suite.mldsa_level() {
                    self.mldsa_levels |= level_bit(level);
                }
            }
            Suite::Slhdsa128 => self.slhdsa128 = true,
        }
        self
    }

    /// True when a proof with these suites meets the requirement.
    pub fn met_by(&self, suites: &[Suite]) -> bool {
        let has = |s: Suite| suites.contains(&s);
        let mldsa: Vec<MlDsaLevel> = suites.iter().filter_map(|s| s.mldsa_level()).collect();
        let levels_met = MlDsaLevel::ALL
            .into_iter()
            .filter(|l| self.mldsa_levels & level_bit(*l) != 0)
            .all(|l| mldsa.contains(&l));
        has(Suite::Eddsa)
            && (!self.post_quantum || !mldsa.is_empty() || has(Suite::Slhdsa128))
            && (!self.mldsa || !mldsa.is_empty())
            && levels_met
            && (!self.slhdsa128 || has(Suite::Slhdsa128))
    }
}

/// Read a verifier's `requireSuites` setting: a list of cryptosuite
/// identifiers (`eddsa-jcs-2022`, `mldsa44-jcs-2024`, `slhdsa128-jcs-2024`),
/// each at most once. Anything else is an error.
pub fn required_suites_from_json(v: &Value) -> Result<Vec<Suite>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); v);
    let bad = || {
        CoreError::Json(
            "requireSuites must be a list of eddsa-jcs-2022, mldsa44-jcs-2024, mldsa65-jcs-2024 or slhdsa128-jcs-2024, each at most once"
                .into(),
        )
    };
    let items = v.as_array().ok_or_else(bad)?;
    let mut out = Vec::new();
    for item in items {
        let suite = match item.as_str() {
            Some(EDDSA_CRYPTOSUITE_ID) => Suite::Eddsa,
            Some(MLDSA44_CRYPTOSUITE_ID) => Suite::Mldsa44,
            Some(MLDSA65_CRYPTOSUITE_ID) => Suite::Mldsa65,
            Some(MLDSA87_CRYPTOSUITE_ID) if MLDSA87_ON => Suite::Mldsa87,
            Some(MLDSA87_CRYPTOSUITE_ID) => {
                return Err(CoreError::Json(REASON_SUITE_NOT_DEFINED.into()))
            }
            Some(SLHDSA128_CRYPTOSUITE_ID) => Suite::Slhdsa128,
            _ => return Err(bad()),
        };
        if out.contains(&suite) {
            return Err(bad());
        }
        out.push(suite);
    }
    Ok(out)
}

fn strip_proof(credential: &Value) -> Result<Value> {
    let mut base = credential.clone();
    base.as_object_mut()
        .ok_or_else(|| CoreError::Json("credential must be an object".into()))?
        .remove("proof");
    Ok(base)
}

fn unsigned_proof(
    cryptosuite: &str,
    verification_method: &str,
    created: &str,
) -> Map<String, Value> {
    let mut p = Map::new();
    p.insert("type".into(), Value::String(PROOF_TYPE.into()));
    p.insert("cryptosuite".into(), Value::String(cryptosuite.into()));
    p.insert("created".into(), Value::String(created.into()));
    p.insert(
        "verificationMethod".into(),
        Value::String(verification_method.into()),
    );
    p.insert(
        "proofPurpose".into(),
        Value::String("assertionMethod".into()),
    );
    p
}

/// A post-quantum key and the verificationMethod its proof names.
pub struct PqSigner<'a, K> {
    pub key: &'a K,
    pub verification_method: &'a str,
}

// Two references: copied whatever the key type is.
impl<K> Clone for PqSigner<'_, K> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<K> Copy for PqSigner<'_, K> {}

/// Build a proof set for `credential`: the `eddsa-jcs-2022` proof first, then
/// an ML-DSA proof of the ML-DSA key's level and an `slhdsa128-jcs-2024` proof
/// for each post-quantum key given, all over the same unsecured document with the same
/// `created`. At least one post-quantum key is required.
pub fn build_proof_set(
    credential: &Value,
    ed25519_seed: &[u8],
    ed25519_verification_method: &str,
    mldsa: Option<PqSigner<'_, MlDsaKeyPair>>,
    slhdsa: Option<PqSigner<'_, SlhDsa128KeyPair>>,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    let ed25519 = crate::keys::Ed25519KeyPair::from_seed_slice(ed25519_seed)?;
    build_proof_set_with(
        credential,
        &ed25519,
        ed25519_verification_method,
        mldsa,
        slhdsa,
        created,
    )
}

/// [`build_proof_set`] with the Ed25519 key pair already made, so its seed
/// is not copied out of it again.
pub(crate) fn build_proof_set_with(
    credential: &Value,
    ed25519: &crate::keys::Ed25519KeyPair,
    ed25519_verification_method: &str,
    mldsa: Option<PqSigner<'_, MlDsaKeyPair>>,
    slhdsa: Option<PqSigner<'_, SlhDsa128KeyPair>>,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    if mldsa.is_none() && slhdsa.is_none() {
        return Err(CoreError::Crypto(
            "a proof set needs at least one post-quantum key".into(),
        ));
    }
    let base = strip_proof(credential)?;
    let mut proofs = vec![data_integrity::build_proof_with(
        &base,
        ed25519,
        &BuildProofOptions::new(ed25519_verification_method, created),
    )?];
    // The Quantum-Resistant Cryptosuites specification encodes proofValue as a
    // base64url-nopad Multibase value ("u"). The classical eddsa-jcs-2022 suite
    // is specified separately and keeps base58btc ("z").
    if let Some(ml) = mldsa {
        proofs.push(mldsa_member(
            &base,
            ml.key,
            ml.verification_method,
            created,
        )?);
    }
    if let Some(slh) = slhdsa {
        let mut proof = unsigned_proof(SLHDSA128_CRYPTOSUITE_ID, slh.verification_method, created);
        data_integrity::add_document_context(&base, &mut proof);
        let sig = slh.key.sign(&data_integrity::hash_data(&base, &proof)?)?;
        proof.insert(
            "proofValue".into(),
            Value::String(format!("u{}", URL_SAFE_NO_PAD.encode(sig))),
        );
        proofs.push(Value::Object(proof));
    }
    Ok(Value::Array(proofs))
}

/// The ML-DSA member of a proof set for `base` (the document with no
/// proof): the suite of the key's level, under `verification_method`.
pub(crate) fn mldsa_member(
    base: &Value,
    key: &MlDsaKeyPair,
    verification_method: &str,
    created: &str,
) -> Result<Value> {
    let (proof, input) = mldsa_to_sign(base, key.level(), verification_method, created)?;
    attach_mldsa(proof, key.level(), &key.sign(&input)?)
}

/// The ML-DSA member of a proof set without its value, and the bytes the
/// holder of the key signs for it.
pub(crate) fn mldsa_to_sign(
    base: &Value,
    level: MlDsaLevel,
    verification_method: &str,
    created: &str,
) -> Result<(Map<String, Value>, Vec<u8>)> {
    let suite = Suite::of_mldsa_level(level);
    if suite == Suite::Mldsa87 && !MLDSA87_ON {
        return Err(CoreError::Crypto(REASON_SUITE_NOT_DEFINED.into()));
    }
    let mut proof = unsigned_proof(suite.id(), verification_method, created);
    data_integrity::add_document_context(base, &mut proof);
    let input = data_integrity::hash_data_with(base, &proof, suite.hash())?.to_vec();
    Ok((proof, input))
}

/// [`mldsa_to_sign`]'s member with its value.
pub(crate) fn attach_mldsa(
    mut proof: Map<String, Value>,
    level: MlDsaLevel,
    signature: &[u8],
) -> Result<Value> {
    if signature.len() != level.signature_len() {
        return Err(CoreError::InvalidSignatureLength {
            expected: level.signature_len(),
            got: signature.len(),
        });
    }
    proof.insert(
        "proofValue".into(),
        Value::String(format!("u{}", URL_SAFE_NO_PAD.encode(signature))),
    );
    Ok(Value::Object(proof))
}

/// Build a proof set ([`build_proof_set`]) and attach it to the credential
/// under `proof`, replacing any existing proof.
pub fn sign_set(
    credential: &Value,
    ed25519_seed: &[u8],
    ed25519_verification_method: &str,
    mldsa: Option<PqSigner<'_, MlDsaKeyPair>>,
    slhdsa: Option<PqSigner<'_, SlhDsa128KeyPair>>,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    let ed25519 = crate::keys::Ed25519KeyPair::from_seed_slice(ed25519_seed)?;
    sign_set_with(
        credential,
        &ed25519,
        ed25519_verification_method,
        mldsa,
        slhdsa,
        created,
    )
}

/// [`sign_set`] with the Ed25519 key pair already made.
pub(crate) fn sign_set_with(
    credential: &Value,
    ed25519: &crate::keys::Ed25519KeyPair,
    ed25519_verification_method: &str,
    mldsa: Option<PqSigner<'_, MlDsaKeyPair>>,
    slhdsa: Option<PqSigner<'_, SlhDsa128KeyPair>>,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    let proof = build_proof_set_with(
        credential,
        ed25519,
        ed25519_verification_method,
        mldsa,
        slhdsa,
        created,
    )?;
    let mut signed = strip_proof(credential)?;
    signed
        .as_object_mut()
        .unwrap()
        .insert("proof".into(), proof);
    Ok(signed)
}

/// Build a dual proof (an array of two proofs, Ed25519 and ML-DSA-44) for
/// `credential`.
pub fn build_dual_proof(
    credential: &Value,
    ed25519_seed: &[u8],
    mldsa: &MlDsaKeyPair,
    ed25519_verification_method: &str,
    mldsa_verification_method: &str,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    build_proof_set(
        credential,
        ed25519_seed,
        ed25519_verification_method,
        Some(PqSigner {
            key: mldsa,
            verification_method: mldsa_verification_method,
        }),
        None,
        created,
    )
}

/// Build a dual proof and attach it to the credential under `proof`.
pub fn sign_dual(
    credential: &Value,
    ed25519_seed: &[u8],
    mldsa: &MlDsaKeyPair,
    ed25519_verification_method: &str,
    mldsa_verification_method: &str,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    sign_set(
        credential,
        ed25519_seed,
        ed25519_verification_method,
        Some(PqSigner {
            key: mldsa,
            verification_method: mldsa_verification_method,
        }),
        None,
        created,
    )
}

/// Decode a multibase base64url ("u") proofValue strictly: no padding,
/// canonical trailing bits, exactly `expected` bytes.
fn decode_b64u_proof_value(proof_value: &str, expected: usize, name: &str) -> Result<Vec<u8>> {
    let body = proof_value.strip_prefix('u').ok_or_else(|| {
        CoreError::Json(format!("{name} proofValue must be multibase base64url (u)"))
    })?;
    // The longest value read is one that could hold the signature: nothing
    // longer is decoded.
    if body.len() > expected.div_ceil(3) * 4 {
        return Err(CoreError::InvalidSignatureLength {
            expected,
            got: body.len() / 4 * 3,
        });
    }
    // URL_SAFE_NO_PAD refuses padding and non-canonical trailing bits.
    let sig = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|e| CoreError::Json(format!("bad base64url proofValue: {e}")))?;
    if sig.len() != expected {
        return Err(CoreError::InvalidSignatureLength {
            expected,
            got: sig.len(),
        });
    }
    Ok(sig)
}

/// Decode an ML-DSA proofValue of `level` strictly: multibase base64url
/// without padding ('u'), canonical trailing bits, exactly the level's
/// signature length (2420, 3309 or 4627 bytes).
pub fn decode_mldsa_proof_value(level: MlDsaLevel, proof_value: &str) -> Result<Vec<u8>> {
    decode_b64u_proof_value(proof_value, level.signature_len(), level.name())
}

/// Decode an SLH-DSA-SHA2-128s proofValue strictly: multibase base64url
/// without padding ('u'), canonical trailing bits, exactly 7856 bytes.
pub fn decode_slhdsa128_proof_value(proof_value: &str) -> Result<Vec<u8>> {
    decode_b64u_proof_value(proof_value, SLHDSA128_SIG_LEN, "SLH-DSA")
}

/// Check one post-quantum member of a set against `base` (the document
/// without its proof): type "DataIntegrityProof", a strict proofValue, the
/// document's @context, and the signature over the suite's hashData. An ML-DSA
/// member must be checked with a key of its own level: a key of another level
/// is a failure, never an error. An ML-DSA-44 member also verifies over the
/// pre-alignment signing input.
fn verify_pq_member(base: &Value, proof: &Value, suite: Suite, public: &[u8]) -> Result<bool> {
    let level = suite.mldsa_level();
    if let Some(level) = level {
        if public.len() != level.public_len() {
            return Ok(false);
        }
    }
    let name = if level.is_some() { "ml-dsa" } else { "slh-dsa" };
    let proof_obj = proof
        .as_object()
        .ok_or_else(|| CoreError::Json(format!("{name} proof must be an object")))?;
    if proof_obj.get("type").and_then(|v| v.as_str()) != Some(PROOF_TYPE) {
        return Ok(false);
    }
    let pv = proof_obj
        .get("proofValue")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::Json(format!("{name} proof missing proofValue")))?;
    let sig = match level {
        Some(level) => decode_mldsa_proof_value(level, pv)?,
        None => decode_slhdsa128_proof_value(pv)?,
    };
    if !data_integrity::proof_context_matches(base, proof_obj) {
        return Ok(false);
    }
    let mut unsigned = proof_obj.clone();
    unsigned.remove("proofValue");
    let signing_input = data_integrity::hash_data_with(base, &unsigned, suite.hash())?;
    let Some(level) = level else {
        return slh::verify(public, &signing_input, &sig);
    };
    pq::verify(level, public, &signing_input, &sig)
}

/// Which members of a set verified, or None when one did not.
struct Seen {
    eddsa: bool,
    mldsa: bool,
    slhdsa128: bool,
}

fn verify_members(
    credential: &Value,
    signer: Option<&str>,
    ed25519_public: &[u8],
    mldsa_public: Option<&[u8]>,
    slhdsa_public: Option<&[u8]>,
    skip_unkeyed: bool,
) -> Result<Option<Seen>> {
    let proofs = credential
        .as_object()
        .and_then(|o| o.get("proof"))
        .and_then(|p| p.as_array())
        .ok_or_else(|| CoreError::Json("dual proof requires a proof array".into()))?;
    // The array must be a proof set and nothing else: exactly one
    // `eddsa-jcs-2022` proof, at least one post-quantum proof, at most one of
    // each post-quantum suite, and no member of any other suite (the v1.6.x
    // composite included). Anything else is refused before a signature is
    // checked, so no member is ever left out of the answer.
    if set_members(proofs).is_none() {
        return Ok(None);
    }
    // Every proof is for "assertionMethod" and names a key of the signer:
    // the credential's issuer, or the DID the caller names (a robot
    // handshake message is signed by the DID in its `from`).
    let bound = match signer {
        None => crate::credentials::proofs_bound_to_issuer(credential, proofs),
        Some(did) => proofs
            .iter()
            .all(|p| crate::credentials::proof_bound_to_issuer(p, did)),
    };
    if !bound {
        return Ok(None);
    }
    let base = strip_proof(credential)?;

    // Every proof present in the set must verify. A proof that fails fails the
    // whole set immediately, so a later proof of the same cryptosuite can never
    // overwrite an earlier failure.
    let mut seen = Seen {
        eddsa: false,
        mldsa: false,
        slhdsa128: false,
    };
    for p in proofs {
        match Suite::of_proof(p) {
            Some(Suite::Eddsa) => {
                let mut c = base.clone();
                c.as_object_mut().unwrap().insert("proof".into(), p.clone());
                if !data_integrity::verify_proof_current(&c, ed25519_public)? {
                    return Ok(None);
                }
                seen.eddsa = true;
            }
            Some(suite) => {
                // A post-quantum member with no key to check it with fails
                // the set: a proof this verifier knows is never skipped.
                let key = if suite.mldsa_level().is_some() {
                    mldsa_public
                } else {
                    slhdsa_public
                };
                let Some(key) = key else {
                    if skip_unkeyed {
                        continue;
                    }
                    return Ok(None);
                };
                if !verify_pq_member(&base, p, suite, key)? {
                    return Ok(None);
                }
                if suite.mldsa_level().is_some() {
                    seen.mldsa = true;
                } else {
                    seen.slhdsa128 = true;
                }
            }
            // set_members let no other suite through.
            None => return Ok(None),
        }
    }
    Ok(Some(seen))
}

/// Verify a proof set with the issuer's keys: the Ed25519 proof and every
/// post-quantum proof in the array MUST validate. Returns Ok(true) only when
/// the array is a proof set ([`set_members`]) and every proof in it verified.
/// A post-quantum proof whose key is not given fails the set. So does an
/// array that is not a proof set: a member of another cryptosuite (the
/// v1.6.x composite included), no `eddsa-jcs-2022` proof or more than one,
/// or two proofs of one post-quantum suite.
///
/// Every member of the set must be bound to the credential's issuer
/// (proofPurpose "assertionMethod" and a verificationMethod of the issuer's
/// DID). A
/// post-quantum member must have type "DataIntegrityProof", its cryptosuite
/// identifier exactly (`mldsa44-jcs-2024`, `mldsa65-jcs-2024`, or
/// `slhdsa128-jcs-2024`), and a
/// strict proofValue ([`decode_mldsa_proof_value`],
/// [`decode_slhdsa128_proof_value`]). An ML-DSA member's key must be of the
/// member's level.
pub fn verify_set(
    credential: &Value,
    ed25519_public: &[u8],
    mldsa_public: Option<&[u8]>,
    slhdsa_public: Option<&[u8]>,
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    Ok(verify_members(
        credential,
        None,
        ed25519_public,
        mldsa_public,
        slhdsa_public,
        false,
    )?
    .is_some_and(|seen| seen.eddsa && (seen.mldsa || seen.slhdsa128)))
}

/// Verify the members of a proof set a verifier holds keys for: the Ed25519
/// proof must verify, and so must every post-quantum proof whose key is
/// given. A post-quantum proof whose key is not given is left unchecked. For
/// a grant in a delegation chain when post-quantum is not required; a
/// verifier that requires post-quantum uses [`verify_set`].
pub fn verify_set_known_keys(
    credential: &Value,
    ed25519_public: &[u8],
    mldsa_public: Option<&[u8]>,
    slhdsa_public: Option<&[u8]>,
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    Ok(verify_members(
        credential,
        None,
        ed25519_public,
        mldsa_public,
        slhdsa_public,
        true,
    )?
    .is_some_and(|seen| seen.eddsa))
}

/// Verify a dual proof: both the Ed25519 and the ML-DSA-44 proofs in the array
/// MUST validate. Returns Ok(true) only if both are present and valid. A set
/// that also carries an SLH-DSA proof fails here, because this call has no
/// key to check it with; use [`verify_set`] for such a set.
pub fn verify_dual(credential: &Value, ed25519_public: &[u8], mldsa_public: &[u8]) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    // Both members of the set must be present, so a credential cannot drop the
    // post-quantum proof and still be accepted as a proof set.
    Ok(verify_members(
        credential,
        None,
        ed25519_public,
        Some(mldsa_public),
        None,
        false,
    )?
    .is_some_and(|seen| seen.eddsa && seen.mldsa))
}

/// [`verify_dual`] for a record signed by `signer`, a DID named by the caller
/// rather than read from the record's `issuer` (a robot HELLO, ACCEPT or
/// CONFIRM is signed by the DID in its `from`). Both proofs must name a key
/// of `signer`.
pub fn verify_dual_signed_by(
    credential: &Value,
    signer: &str,
    ed25519_public: &[u8],
    mldsa_public: &[u8],
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    Ok(verify_members(
        credential,
        Some(signer),
        ed25519_public,
        Some(mldsa_public),
        None,
        false,
    )?
    .is_some_and(|seen| seen.eddsa && seen.mldsa))
}

/// Convenience: derive the Ed25519 public key for a dual self-check.
pub fn ed25519_public_from_seed(seed: &[u8]) -> Result<[u8; 32]> {
    Ok(Ed25519KeyPair::from_seed_slice(seed)?.public_key())
}

// ---------------------------------------------------------------------------
// One signer's record: signed with both keys, checked under the 5.0 rule
// ---------------------------------------------------------------------------

/// What a verifier asks of the proofs of a record one issuer signs (a
/// reasoned action, an escrow receipt, a SPIFFE binding).
#[derive(Debug, Clone, Copy)]
pub struct RecordRule<'a> {
    /// Refuse a record with the Ed25519 proof alone. On by default.
    pub require_post_quantum: bool,
    /// The issuer's ML-DSA public key (raw), when the verifier knows it. A
    /// record of an issuer whose ML-DSA key is known must carry its proof,
    /// even with `require_post_quantum` off.
    pub mldsa_public: Option<&'a [u8]>,
}

impl Default for RecordRule<'_> {
    fn default() -> Self {
        RecordRule {
            require_post_quantum: true,
            mldsa_public: None,
        }
    }
}

/// Verify a record's proofs under `rule`. It passes with a proof set of the
/// Ed25519 proof and one ML-DSA proof, both valid, the ML-DSA one under the
/// known ML-DSA key. One Ed25519 proof passes only when the verifier opted
/// out and knows no ML-DSA key for the issuer. Anything else is false: a
/// proof set without an ML-DSA key to check it, a set with any other member,
/// a missing proof.
pub fn verify_record(
    credential: &Value,
    ed25519_public: &[u8],
    rule: RecordRule<'_>,
) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    match credential.get("proof") {
        Some(Value::Object(_)) => {
            if rule.require_post_quantum || rule.mldsa_public.is_some() {
                return Ok(false);
            }
            data_integrity::verify_proof(credential, ed25519_public)
        }
        Some(Value::Array(items)) => {
            let Some(members) = set_members(items) else {
                return Ok(false);
            };
            if members.mldsa.is_none() || members.slhdsa128.is_some() {
                return Ok(false);
            }
            match rule.mldsa_public {
                Some(ml) => verify_dual(credential, ed25519_public, ml),
                None => Ok(false),
            }
        }
        _ => Ok(false),
    }
}

/// Sign `credential` as one signer's record: the `eddsa-jcs-2022` proof
/// under `verification_method`, and with `mldsa` the ML-DSA proof beside it
/// (the `#key-2` method of the same DID). A proof already there is replaced.
pub fn sign_record(
    credential: &Value,
    ed25519_seed: &[u8],
    verification_method: &str,
    mldsa: Option<&MlDsaKeyPair>,
    created: &str,
) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential);
    match mldsa {
        None => data_integrity::sign(
            credential,
            ed25519_seed,
            &BuildProofOptions::new(verification_method, created),
        ),
        Some(key) => {
            let ml_vm = crate::issuance::mldsa_verification_method(verification_method);
            sign_set(
                credential,
                ed25519_seed,
                verification_method,
                Some(PqSigner {
                    key,
                    verification_method: &ml_vm,
                }),
                None,
                created,
            )
        }
    }
}

/// Why a signer with no ML-DSA key is refused when it signs by default.
/// The refusal of a function of 5.0.0 that has no place for an ML-DSA key.
pub(crate) fn needs_both_keys(name: &str) -> CoreError {
    CoreError::Json(format!(
        "{name} takes no ML-DSA key, and a record is signed with both: call {name}_with and give \
         it the ML-DSA key pair, or None to sign with the Ed25519 key alone"
    ))
}

pub const NO_POST_QUANTUM_KEY: &str = "this signer holds no post-quantum key: give its \
     mldsaSecretKey and mldsaPublicKey, or postQuantum false to sign with the Ed25519 key alone";

/// The ML-DSA key pair a signing request gives (`mldsaSecretKey` and
/// `mldsaPublicKey`, standard base64, as an identity's keys hold them) and
/// whether it signs post-quantum (`postQuantum`, true when absent). With
/// `signs` (the request carries the Ed25519 seed) and post-quantum on, the
/// key pair is required. With `postQuantum` false the record gets the
/// Ed25519 proof alone. Keys given with no seed to sign with are refused, so
/// they are never dropped without a word.
pub fn record_signer(request: &Value, signs: bool) -> Result<Option<MlDsaKeyPair>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    signer_keys(request, ["mldsaSecretKey", "mldsaPublicKey"], signs)
}

/// [`record_signer`] for a request that names the key pair's two members
/// itself (a request with the keys of two signers).
pub(crate) fn signer_keys(
    request: &Value,
    [secret_name, public_name]: [&str; 2],
    signs: bool,
) -> Result<Option<MlDsaKeyPair>> {
    use base64::engine::general_purpose::STANDARD;
    let post_quantum = match request.get("postQuantum") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(CoreError::Json("postQuantum must be true or false".into())),
    };
    let read = |name: &str| -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        match request.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => STANDARD
                .decode(text)
                .map(|b| Some(zeroize::Zeroizing::new(b)))
                .map_err(|_| CoreError::Json(format!("{name} must be standard base64"))),
            Some(_) => Err(CoreError::Json(format!(
                "{name} must be standard base64 text"
            ))),
        }
    };
    let pair = match (read(secret_name)?, read(public_name)?) {
        (None, None) => None,
        (Some(secret), Some(public)) => {
            Some(MlDsaKeyPair::from_bytes(&secret, &public).map_err(|_| {
                CoreError::Json(format!(
                    "{secret_name} and {public_name} are not one ML-DSA key"
                ))
            })?)
        }
        _ => {
            return Err(CoreError::Json(format!(
                "give {secret_name} and {public_name} together"
            )))
        }
    };
    if !signs {
        if pair.is_some() {
            return Err(CoreError::Json(
                "an ML-DSA key was given with no seed: the host signs this record, with both keys"
                    .into(),
            ));
        }
        return Ok(None);
    }
    match (post_quantum, pair) {
        (false, _) => Ok(None),
        (true, Some(pair)) => Ok(Some(pair)),
        (true, None) => Err(CoreError::Json(
            NO_POST_QUANTUM_KEY
                .replace("mldsaSecretKey", secret_name)
                .replace("mldsaPublicKey", public_name),
        )),
    }
}

/// `requirePostQuantum` of a checking request: true when absent.
pub fn require_post_quantum_of(request: &Value) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    match request.get("requirePostQuantum") {
        None | Some(Value::Null) => Ok(true),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(CoreError::Json(
            "requirePostQuantum must be true or false".into(),
        )),
    }
}

/// The ML-DSA public key a checking request names under `name`: an ML-DSA
/// Multikey ("u", base64url), as a pin is written. None when absent.
pub fn mldsa_public_of(request: &Value, name: &str) -> Result<Option<Vec<u8>>> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    mldsa_public_member(request.get(name), name)
}

/// [`mldsa_public_of`] for the member itself.
pub(crate) fn mldsa_public_member(value: Option<&Value>, name: &str) -> Result<Option<Vec<u8>>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(v) => crate::decision::mldsa_key_from_json(v)
            .map(Some)
            .ok_or_else(|| {
                CoreError::Json(format!(
                    "{name} must be an ML-DSA Multikey (\"u\", base64url)"
                ))
            }),
    }
}

/// The v1.6.x composite proof (one proof whose proofValue is
/// base58btc(ed25519_sig || mldsa44_sig) over the pre-alignment digest), for
/// tests that check every verifier refuses it. Built only in test builds:
/// the core has no way to emit this proof.
#[cfg(test)]
pub(crate) fn composite_for_tests(
    credential: &Value,
    ed25519_seed: &[u8],
    mldsa: &MlDsaKeyPair,
    verification_method: &str,
    created: &str,
) -> Value {
    let base = strip_proof(credential).unwrap();
    let mut proof = unsigned_proof(
        "hybrid-eddsa-mldsa44-jcs-2026",
        verification_method,
        created,
    );
    let digest = data_integrity::legacy_proof_digest(&base, &proof).unwrap();
    let mut combined = Ed25519KeyPair::from_seed_slice(ed25519_seed)
        .unwrap()
        .sign(&digest)
        .to_vec();
    combined.extend_from_slice(&mldsa.sign(&digest).unwrap());
    proof.insert(
        "proofValue".into(),
        Value::String(format!("z{}", bs58::encode(combined).into_string())),
    );
    let mut signed = base;
    signed["proof"] = Value::Object(proof);
    signed
}

// What the no_std depth guard checks in the JSON these types carry.
crate::nesting::nested_fields!(SetMembers<'_>; eddsa, mldsa, slhdsa128);

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cred() -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/credentials/v2", "https://vouch-protocol.com/contexts/v1"],
            "type": ["VerifiableCredential", "VouchCredential"],
            "issuer": "did:web:agent.example.com",
            "validFrom": "2026-04-26T10:00:00Z",
            "validUntil": "2026-04-26T10:05:00Z",
            "credentialSubject": { "id": "did:web:agent.example.com", "vouchVersion": "1.0",
                "intent": { "action": "read", "target": "t", "resource": "https://api/x" } }
        })
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn dual_proof_roundtrip() {
        let seed = [4u8; 32];
        let ml = MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let signed = sign_dual(
            &cred(),
            &seed,
            &ml,
            "did:web:agent.example.com#key-1",
            "did:web:agent.example.com#key-2",
            "2026-04-26T10:00:00Z",
        )
        .unwrap();
        assert!(signed["proof"].is_array());
        let ed_pub = ed25519_public_from_seed(&seed).unwrap();
        assert!(verify_dual(&signed, &ed_pub, &ml.public_key()).unwrap());
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn dual_proof_tamper_fails() {
        let seed = [4u8; 32];
        let ml = MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let mut signed = sign_dual(
            &cred(),
            &seed,
            &ml,
            "did:web:agent.example.com#key-1",
            "did:web:agent.example.com#key-2",
            "2026-04-26T10:00:00Z",
        )
        .unwrap();
        signed["credentialSubject"]["intent"]["action"] = json!("delete");
        let ed_pub = ed25519_public_from_seed(&seed).unwrap();
        assert!(!verify_dual(&signed, &ed_pub, &ml.public_key()).unwrap());
    }

    /// A did:key signer's proof set: the Ed25519 member names the key by its
    /// value, the ML-DSA-44 member keeps `#key-2`, and every member carries
    /// the document's @context. Tampering any member's @context fails the set.
    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn did_key_proof_set_carries_context_in_every_member() {
        let seed = [4u8; 32];
        let ml = MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let did = crate::keys::Ed25519KeyPair::from_seed(&seed).did_key();
        let mut doc = cred();
        doc["issuer"] = json!(did);
        let ed_vm = crate::verification_method::ed25519_method(&did);
        let (ml_vm, _) = crate::proof_json::paired_methods(&ed_vm);
        assert_eq!(ml_vm, format!("{did}#key-2"));
        let signed = sign_dual(&doc, &seed, &ml, &ed_vm, &ml_vm, "2026-04-26T10:00:00Z").unwrap();
        let proofs = signed["proof"].as_array().unwrap();
        assert_eq!(proofs[0]["verificationMethod"], json!(ed_vm));
        for p in proofs {
            assert_eq!(p["@context"], doc["@context"]);
        }
        let ed_pub = ed25519_public_from_seed(&seed).unwrap();
        assert!(verify_dual(&signed, &ed_pub, &ml.public_key()).unwrap());
        for i in 0..2 {
            let mut bad = signed.clone();
            bad["proof"][i]["@context"] = json!(["https://other.example"]);
            assert!(!verify_dual(&bad, &ed_pub, &ml.public_key()).unwrap_or(false));
        }
        // Without any proof @context (the earlier form) the set verifies.
        let mut older = signed.clone();
        for p in older["proof"].as_array_mut().unwrap() {
            p.as_object_mut().unwrap().remove("@context");
        }
        assert!(verify_dual(&older, &ed_pub, &ml.public_key()).unwrap());
    }

    /// A failing proof cannot be masked by appending a second, valid proof of
    /// the same cryptosuite after it.
    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn appended_valid_proof_cannot_mask_a_failing_one() {
        let seed = [4u8; 32];
        let ml = MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let signed = sign_dual(
            &cred(),
            &seed,
            &ml,
            "did:web:agent.example.com#key-1",
            "did:web:agent.example.com#key-2",
            "2026-04-26T10:00:00Z",
        )
        .unwrap();
        let ed_pub = ed25519_public_from_seed(&seed).unwrap();
        let proofs = signed["proof"].as_array().unwrap().clone();

        // Corrupt the classical proof, then append the untouched valid one.
        let mut broken = proofs[0].clone();
        broken["proofValue"] = json!("z2SkKQBFXKcxxHbEnDaZjXPRWzHnbe1ZgArebQmqQ1Rf6H3nJa4vp3rzYaC5nnrFVFTL6wPMuJUAQGf7oEENy4vX");

        let mut attacked = signed.clone();
        attacked["proof"] = json!([broken, proofs[0].clone(), proofs[1].clone()]);
        assert!(
            !verify_dual(&attacked, &ed_pub, &ml.public_key()).unwrap(),
            "a failing proof must fail the set even when a valid proof follows it"
        );
    }

    /// The set primitives refuse an array that is not a proof set, whatever
    /// its good members say: a member of another cryptosuite, the v1.6.x
    /// composite, no `eddsa-jcs-2022` proof or two of them, or two proofs of
    /// one post-quantum suite.
    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn an_array_that_is_not_a_proof_set_is_refused() {
        let seed = [4u8; 32];
        let ml = MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let vm = "did:web:agent.example.com#key-1";
        let created = "2026-04-26T10:00:00Z";
        let signed = sign_dual(
            &cred(),
            &seed,
            &ml,
            vm,
            "did:web:agent.example.com#key-2",
            created,
        )
        .unwrap();
        let ed_pub = ed25519_public_from_seed(&seed).unwrap();
        let ml_pub = ml.public_key();
        let proofs = signed["proof"].as_array().unwrap().clone();
        let (ed_proof, ml_proof) = (proofs[0].clone(), proofs[1].clone());
        assert!(verify_dual(&signed, &ed_pub, &ml_pub).unwrap());

        let mut future = ed_proof.clone();
        future["cryptosuite"] = json!("some-unregistered-suite-2030");
        // A composite proof with two valid signatures inside.
        let composite = composite_for_tests(&cred(), &seed, &ml, vm, created)["proof"].clone();
        // The pre-alignment identifier is refused since 5.0, as an unknown
        // suite is.
        let mut legacy_ml = ml_proof.clone();
        legacy_ml["cryptosuite"] = json!("mldsa44-jcs-2026");

        let cases: Vec<(&str, Value)> = vec![
            (
                "a member of an unknown suite",
                json!([ed_proof, ml_proof, future]),
            ),
            (
                "an unknown suite in place of the post-quantum proof",
                json!([ed_proof, future]),
            ),
            ("a composite member", json!([ed_proof, ml_proof, composite])),
            (
                "a composite member first",
                json!([composite, ed_proof, ml_proof]),
            ),
            ("no eddsa-jcs-2022 proof", json!([ml_proof])),
            (
                "two eddsa-jcs-2022 proofs",
                json!([ed_proof, ed_proof, ml_proof]),
            ),
            (
                "two ML-DSA-44 proofs",
                json!([ed_proof, ml_proof, ml_proof]),
            ),
            (
                "a member under the pre-alignment identifier",
                json!([ed_proof, ml_proof, legacy_ml]),
            ),
            (
                "the pre-alignment identifier in place of the ML-DSA proof",
                json!([ed_proof, legacy_ml]),
            ),
            (
                "a member that is not an object",
                json!([ed_proof, ml_proof, "x"]),
            ),
            ("an empty array", json!([])),
        ];
        for (name, proof) in cases {
            let mut c = signed.clone();
            c["proof"] = proof;
            assert!(!verify_dual(&c, &ed_pub, &ml_pub).unwrap(), "{name}");
            assert!(
                !verify_set(&c, &ed_pub, Some(&ml_pub), None).unwrap(),
                "{name}"
            );
            assert!(
                !verify_set_known_keys(&c, &ed_pub, Some(&ml_pub), None).unwrap(),
                "{name}"
            );
            // With no post-quantum key the lenient form checks the Ed25519
            // proof alone, and still refuses the array.
            assert!(
                !verify_set_known_keys(&c, &ed_pub, None, None).unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn proof_set_without_the_post_quantum_member_fails() {
        let seed = [4u8; 32];
        let ml = MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let signed = sign_dual(
            &cred(),
            &seed,
            &ml,
            "did:web:agent.example.com#key-1",
            "did:web:agent.example.com#key-2",
            "2026-04-26T10:00:00Z",
        )
        .unwrap();
        let ed_pub = ed25519_public_from_seed(&seed).unwrap();
        let classical_only = signed["proof"].as_array().unwrap()[0].clone();

        let mut stripped = signed.clone();
        stripped["proof"] = json!([classical_only]);
        assert!(!verify_dual(&stripped, &ed_pub, &ml.public_key()).unwrap());
    }

    fn signed(vm_ed: &str, vm_ml: &str) -> (Value, [u8; 32], MlDsaKeyPair) {
        let seed = [4u8; 32];
        let ml = MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let signed = sign_dual(&cred(), &seed, &ml, vm_ed, vm_ml, "2026-04-26T10:00:00Z").unwrap();
        (signed, ed25519_public_from_seed(&seed).unwrap(), ml)
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn every_member_must_be_bound_to_the_issuer() {
        let (s, ed, ml) = signed(
            "did:web:agent.example.com#key-1",
            "did:web:other.example.com#key-2",
        );
        assert!(!verify_dual(&s, &ed, &ml.public_key()).unwrap());
        // An unknown extra member that names another DID also fails the set.
        let (s, ed, ml) = signed(
            "did:web:agent.example.com#key-1",
            "did:web:agent.example.com#key-2",
        );
        let mut extra = s["proof"][0].clone();
        extra["cryptosuite"] = json!("some-unregistered-suite-2030");
        extra["verificationMethod"] = json!("did:web:someone-else.example#key-1");
        let mut set = s.clone();
        set["proof"].as_array_mut().unwrap().push(extra);
        assert!(!verify_dual(&set, &ed, &ml.public_key()).unwrap());
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn mldsa_member_type_and_proof_value_are_strict() {
        let (s, ed, ml) = signed(
            "did:web:agent.example.com#key-1",
            "did:web:agent.example.com#key-2",
        );
        let pk = ml.public_key();
        assert!(verify_dual(&s, &ed, &pk).unwrap());
        let mut t = s.clone();
        t["proof"][1]["type"] = json!("Ed25519Signature2020");
        assert!(!verify_dual(&t, &ed, &pk).unwrap());
        let mut t = s.clone();
        t["proof"][1]["cryptosuite"] = json!("MLDSA44-JCS-2024");
        assert!(
            !verify_dual(&t, &ed, &pk).unwrap(),
            "case-changed suite is not ML-DSA"
        );
        let pv = s["proof"][1]["proofValue"].as_str().unwrap().to_string();
        let raw = URL_SAFE_NO_PAD.decode(&pv[1..]).unwrap();
        // base58btc instead of base64url, padding, a short signature.
        for bad in [
            format!("z{}", bs58::encode(&raw).into_string()),
            format!("{pv}=="),
            format!("u{}", URL_SAFE_NO_PAD.encode(&raw[..2419])),
        ] {
            let mut t = s.clone();
            t["proof"][1]["proofValue"] = json!(bad);
            assert!(verify_dual(&t, &ed, &pk).is_err());
        }
        assert!(decode_mldsa_proof_value(MlDsaLevel::L44, &pv).is_ok());
    }

    fn three(vm: &str) -> (Value, [u8; 32], MlDsaKeyPair, SlhDsa128KeyPair) {
        let seed = [4u8; 32];
        let ml = MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let slh_key = SlhDsa128KeyPair::generate().unwrap();
        let signed = sign_set(
            &cred(),
            &seed,
            &format!("{vm}#key-1"),
            Some(PqSigner {
                key: &ml,
                verification_method: &format!("{vm}#key-2"),
            }),
            Some(PqSigner {
                key: &slh_key,
                verification_method: &format!("{vm}#key-3"),
            }),
            "2026-04-26T10:00:00Z",
        )
        .unwrap();
        (
            signed,
            ed25519_public_from_seed(&seed).unwrap(),
            ml,
            slh_key,
        )
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn a_set_of_three_needs_every_key_and_every_proof() {
        let (s, ed, ml, slh_key) = three("did:web:agent.example.com");
        let (mlp, slhp) = (ml.public_key(), slh_key.public_key());
        assert_eq!(
            proof_suites(&s),
            [Suite::Eddsa, Suite::Mldsa44, Suite::Slhdsa128]
        );
        assert!(verify_set(&s, &ed, Some(&mlp), Some(&slhp)).unwrap());
        // A post-quantum proof with no key to check it fails the set.
        assert!(!verify_set(&s, &ed, Some(&mlp), None).unwrap());
        assert!(!verify_set(&s, &ed, None, Some(&slhp)).unwrap());
        assert!(!verify_dual(&s, &ed, &mlp).unwrap());
        // Another key pair's SLH-DSA key, and a changed document.
        let other = SlhDsa128KeyPair::generate().unwrap().public_key();
        assert!(!verify_set(&s, &ed, Some(&mlp), Some(&other)).unwrap());
        let mut t = s.clone();
        t["credentialSubject"]["intent"]["action"] = json!("delete");
        assert!(!verify_set(&t, &ed, Some(&mlp), Some(&slhp)).unwrap());
        // The SLH-DSA member's type, suite spelling and proofValue are strict.
        let mut t = s.clone();
        t["proof"][2]["type"] = json!("Ed25519Signature2020");
        assert!(!verify_set(&t, &ed, Some(&mlp), Some(&slhp)).unwrap());
        let pv = s["proof"][2]["proofValue"].as_str().unwrap().to_string();
        let raw = URL_SAFE_NO_PAD.decode(&pv[1..]).unwrap();
        for bad in [
            format!("{pv}="),
            format!("u{}", URL_SAFE_NO_PAD.encode(&raw[..raw.len() - 1])),
            format!("z{}", bs58::encode(&raw[..64]).into_string()),
            format!("u{}", "A".repeat(20_000)),
        ] {
            let mut t = s.clone();
            t["proof"][2]["proofValue"] = json!(bad);
            assert!(verify_set(&t, &ed, Some(&mlp), Some(&slhp)).is_err());
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn set_shape_and_required_suites() {
        let (s, _, _, _) = three("did:web:agent.example.com");
        let p = s["proof"].as_array().unwrap().clone();
        let shape = |items: Vec<Value>| set_members(&items).map(|m| m.suites());
        assert_eq!(
            shape(vec![p[0].clone(), p[2].clone()]),
            Some(vec![Suite::Eddsa, Suite::Slhdsa128])
        );
        assert_eq!(
            shape(vec![p[2].clone(), p[1].clone(), p[0].clone()]).map(|v| v.len()),
            Some(3)
        );
        // No Ed25519 proof, no post-quantum proof, two of one suite, and an
        // unknown suite are not proof sets.
        assert!(shape(vec![p[1].clone(), p[2].clone()]).is_none());
        assert!(shape(vec![p[0].clone()]).is_none());
        assert!(shape(vec![p[0].clone(), p[2].clone(), p[2].clone()]).is_none());
        let mut composite = p[0].clone();
        composite["cryptosuite"] = json!("hybrid-eddsa-mldsa44-jcs-2026");
        assert!(shape(vec![p[0].clone(), p[1].clone(), composite.clone()]).is_none());
        assert_eq!(Suite::of("hybrid-eddsa-mldsa44-jcs-2026"), None);
        assert!(proof_suites(&json!({ "proof": composite })).is_empty());

        let need = |post_quantum, mldsa, slhdsa128| Required {
            post_quantum,
            mldsa,
            mldsa_levels: 0,
            slhdsa128,
        };
        let (e, m, sl) = (Suite::Eddsa, Suite::Mldsa44, Suite::Slhdsa128);
        assert!(need(false, false, false).met_by(&[e]));
        assert!(!need(true, false, false).met_by(&[e]));
        assert!(need(true, false, false).met_by(&[e, sl]));
        assert!(!need(false, true, false).met_by(&[e, sl]));
        assert!(!need(false, false, true).met_by(&[e, m]));
        assert!(need(true, true, true).met_by(&[e, m, sl]));
        // The Ed25519 proof is always required.
        assert!(!need(false, false, false).met_by(&[m, sl]));
        assert_eq!(
            Required::default().with(sl).with(e),
            need(false, false, true)
        );

        assert_eq!(
            required_suites_from_json(&json!(["slhdsa128-jcs-2024", "eddsa-jcs-2022"])).unwrap(),
            vec![sl, e]
        );
        for bad in [
            json!("mldsa44-jcs-2024"),
            json!(["mldsa44-jcs-2026"]),
            json!(["hybrid-eddsa-mldsa44-jcs-2026"]),
            json!(["mldsa44-jcs-2024", "mldsa44-jcs-2024"]),
            json!([7]),
        ] {
            assert!(required_suites_from_json(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn a_valid_composite_credential_is_refused() {
        // Both signatures in the composite proof are valid; no verifier here
        // reads it.
        let seed = [4u8; 32];
        let ml = MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let ed = ed25519_public_from_seed(&seed).unwrap();
        let composite = composite_for_tests(
            &cred(),
            &seed,
            &ml,
            "did:web:agent.example.com#key-1",
            "2026-04-26T10:00:00Z",
        );
        assert!(verify_dual(&composite, &ed, &ml.public_key()).is_err());
        assert!(verify_set(&composite, &ed, Some(&ml.public_key()), None).is_err());
        assert!(data_integrity::verify_proof(&composite, &ed).is_err());
        let opts = crate::delegation::ChainOptions::default();
        for key in [Some(&ml.public_key()[..]), None] {
            let (r, _) = crate::credentials::verify_with_keys(
                &composite,
                &ed,
                key,
                "2026-04-26T10:01:00Z",
                30,
                &opts,
            )
            .unwrap();
            assert!(!r.proof_valid && r.time_valid);
        }
        assert_eq!(
            crate::decision::read_proofs(&composite, "did:web:agent.example.com", 0, 0).err(),
            Some(REASON_UNSUPPORTED_CRYPTOSUITE)
        );
    }
}
