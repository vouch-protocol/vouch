//! Post-quantum ML-DSA (FIPS 204) keygen, sign, and verify, at the three
//! security levels FIPS 204 defines: ML-DSA-44, ML-DSA-65 and ML-DSA-87.
//!
//! An identity holds one ML-DSA key, of the level chosen when it was made.
//! The level travels with the key: its Multikey header (or, for raw bytes, its
//! length) says which one it is, and a proof of one level is never checked
//! with a key of another.
//!
//! The wire sizes are those of FIPS 204 Table 2, and signing is "pure" ML-DSA
//! with an empty context, as `@noble/post-quantum` signs, so a signature made
//! by any SDK verifies here and the other way round. ML-DSA signing is
//! randomized (hedged), so signatures are not byte-reproducible across runs;
//! interop is asserted by cross-verification, not by signature equality.

#[allow(unused_imports)]
use crate::prelude::*;

use fips204::traits::{SerDes, Signer, Verifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};

pub const MLDSA44_PUBLIC_LEN: usize = ml_dsa_44::PK_LEN;
pub const MLDSA44_SECRET_LEN: usize = ml_dsa_44::SK_LEN;
pub const MLDSA44_SIG_LEN: usize = ml_dsa_44::SIG_LEN;
pub const MLDSA65_PUBLIC_LEN: usize = ml_dsa_65::PK_LEN;
pub const MLDSA65_SECRET_LEN: usize = ml_dsa_65::SK_LEN;
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;
pub const MLDSA87_PUBLIC_LEN: usize = ml_dsa_87::PK_LEN;
pub const MLDSA87_SECRET_LEN: usize = ml_dsa_87::SK_LEN;
pub const MLDSA87_SIG_LEN: usize = ml_dsa_87::SIG_LEN;

/// One of the three ML-DSA parameter sets of FIPS 204.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlDsaLevel {
    /// ML-DSA-44, NIST security category 2. The default.
    L44,
    /// ML-DSA-65, NIST security category 3.
    L65,
    /// ML-DSA-87, NIST security category 5 (the level NSA CNSA 2.0 names).
    L87,
}

impl MlDsaLevel {
    /// Every level, lowest first.
    pub const ALL: [MlDsaLevel; 3] = [MlDsaLevel::L44, MlDsaLevel::L65, MlDsaLevel::L87];

    /// The FIPS 204 name: `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`.
    pub const fn name(self) -> &'static str {
        match self {
            MlDsaLevel::L44 => "ML-DSA-44",
            MlDsaLevel::L65 => "ML-DSA-65",
            MlDsaLevel::L87 => "ML-DSA-87",
        }
    }

    /// The level a FIPS 204 name names, matched exactly.
    pub fn of_name(name: &str) -> Option<MlDsaLevel> {
        MlDsaLevel::ALL.into_iter().find(|l| l.name() == name)
    }

    /// The length of a public key of this level.
    pub const fn public_len(self) -> usize {
        match self {
            MlDsaLevel::L44 => MLDSA44_PUBLIC_LEN,
            MlDsaLevel::L65 => MLDSA65_PUBLIC_LEN,
            MlDsaLevel::L87 => MLDSA87_PUBLIC_LEN,
        }
    }

    /// The length of a secret key of this level.
    pub const fn secret_len(self) -> usize {
        match self {
            MlDsaLevel::L44 => MLDSA44_SECRET_LEN,
            MlDsaLevel::L65 => MLDSA65_SECRET_LEN,
            MlDsaLevel::L87 => MLDSA87_SECRET_LEN,
        }
    }

    /// The length of a signature of this level.
    pub const fn signature_len(self) -> usize {
        match self {
            MlDsaLevel::L44 => MLDSA44_SIG_LEN,
            MlDsaLevel::L65 => MLDSA65_SIG_LEN,
            MlDsaLevel::L87 => MLDSA87_SIG_LEN,
        }
    }

    /// The level of a raw public key, from its length. The three lengths
    /// differ, so a raw key has exactly one level.
    pub fn of_public_len(len: usize) -> Option<MlDsaLevel> {
        MlDsaLevel::ALL.into_iter().find(|l| l.public_len() == len)
    }

    /// The level of a raw secret key, from its length.
    pub fn of_secret_len(len: usize) -> Option<MlDsaLevel> {
        MlDsaLevel::ALL.into_iter().find(|l| l.secret_len() == len)
    }
}

/// An ML-DSA key pair of one level, stored as raw key bytes so both the secret
/// and public material can be exported (the WASM/FFI wrappers need the secret
/// to sign). The secret is wiped when the pair goes away.
#[derive(Clone)]
pub struct MlDsaKeyPair {
    level: MlDsaLevel,
    secret_bytes: Zeroizing<Vec<u8>>,
    public_bytes: Vec<u8>,
}

macro_rules! keygen {
    ($m:ident) => {{
        let (pk, sk) = $m::try_keygen_with_rng(&mut crate::random::rng()?)
            .map_err(|e| CoreError::Crypto(format!("ml-dsa keygen: {e}")))?;
        let mut sk = sk.into_bytes();
        let secret = Zeroizing::new(sk.to_vec());
        zeroize::Zeroize::zeroize(&mut sk);
        (secret, pk.into_bytes().to_vec())
    }};
}

macro_rules! parse_keys {
    ($m:ident, $secret:expr, $public:expr) => {{
        let sk: [u8; $m::SK_LEN] = $secret
            .try_into()
            .map_err(|_| CoreError::InvalidKeyLength {
                expected: $m::SK_LEN,
                got: $secret.len(),
            })?;
        let sk = Zeroizing::new(sk);
        let pk: [u8; $m::PK_LEN] = $public
            .try_into()
            .map_err(|_| CoreError::InvalidKeyLength {
                expected: $m::PK_LEN,
                got: $public.len(),
            })?;
        $m::PrivateKey::try_from_bytes(*sk)
            .map_err(|e| CoreError::Crypto(format!("bad ml-dsa secret key: {e}")))?;
        $m::PublicKey::try_from_bytes(pk)
            .map_err(|e| CoreError::Crypto(format!("bad ml-dsa public key: {e}")))?;
    }};
}

macro_rules! sign_with {
    ($m:ident, $secret:expr, $message:expr, $ctx:expr) => {{
        let sk: [u8; $m::SK_LEN] = $secret
            .as_slice()
            .try_into()
            .map_err(|_| CoreError::Crypto("bad ml-dsa secret key".into()))?;
        let sk = Zeroizing::new(sk);
        let key = $m::PrivateKey::try_from_bytes(*sk)
            .map_err(|e| CoreError::Crypto(format!("bad ml-dsa secret key: {e}")))?;
        key.try_sign_with_rng(&mut crate::random::rng()?, $message, $ctx)
            .map_err(|e| CoreError::Crypto(format!("ml-dsa sign: {e}")))?
            .to_vec()
    }};
}

impl MlDsaKeyPair {
    /// Generate a fresh key pair of `level` using the platform CSPRNG.
    pub fn generate(level: MlDsaLevel) -> Result<Self> {
        let (secret_bytes, public_bytes) = match level {
            MlDsaLevel::L44 => keygen!(ml_dsa_44),
            MlDsaLevel::L65 => keygen!(ml_dsa_65),
            MlDsaLevel::L87 => keygen!(ml_dsa_87),
        };
        Ok(Self {
            level,
            secret_bytes,
            public_bytes,
        })
    }

    /// Import a key pair from raw secret + public key bytes. The level is read
    /// from the public key's length, and the secret key must be of the same
    /// level. Both must parse, and the secret key must be exactly the one key
    /// generation makes for the public key (see [`crate::mldsa_check`]); a pair
    /// whose halves do not belong together is refused.
    pub fn from_bytes(secret: &[u8], public: &[u8]) -> Result<Self> {
        let level = MlDsaLevel::of_public_len(public.len()).ok_or(CoreError::InvalidKeyLength {
            expected: MLDSA44_PUBLIC_LEN,
            got: public.len(),
        })?;
        match level {
            MlDsaLevel::L44 => parse_keys!(ml_dsa_44, secret, public),
            MlDsaLevel::L65 => parse_keys!(ml_dsa_65, secret, public),
            MlDsaLevel::L87 => parse_keys!(ml_dsa_87, secret, public),
        }
        if !crate::mldsa_check::mldsa_keys_match(public, secret) {
            return Err(CoreError::Crypto(format!(
                "the {} public key does not match its private key",
                level.name()
            )));
        }
        Ok(Self {
            level,
            secret_bytes: Zeroizing::new(secret.to_vec()),
            public_bytes: public.to_vec(),
        })
    }

    /// The level of this key pair.
    pub fn level(&self) -> MlDsaLevel {
        self.level
    }

    /// The public key, of [`MlDsaLevel::public_len`] bytes.
    pub fn public_key(&self) -> Vec<u8> {
        self.public_bytes.clone()
    }

    /// The secret key, of [`MlDsaLevel::secret_len`] bytes.
    pub fn secret_key(&self) -> Zeroizing<Vec<u8>> {
        self.secret_bytes.clone()
    }

    /// Sign a message (pure ML-DSA, empty context), returning a signature of
    /// [`MlDsaLevel::signature_len`] bytes. This is the form a credential
    /// proof signs, as the W3C draft says: use it only for a proof's signing
    /// input. Bytes from anyone else go through [`MlDsaKeyPair::sign_raw`].
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.sign_in(message, &[])
    }

    /// Sign caller bytes with the fixed context [`RAW_CONTEXT`]. A signature
    /// made here never checks as a credential proof, which signs with an
    /// empty context, so a key that signs bytes for others cannot be made to
    /// sign a credential. [`verify_raw`] checks it.
    pub fn sign_raw(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.sign_in(message, RAW_CONTEXT)
    }

    fn sign_in(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        Ok(match self.level {
            MlDsaLevel::L44 => sign_with!(ml_dsa_44, self.secret_bytes, message, ctx),
            MlDsaLevel::L65 => sign_with!(ml_dsa_65, self.secret_bytes, message, ctx),
            MlDsaLevel::L87 => sign_with!(ml_dsa_87, self.secret_bytes, message, ctx),
        })
    }
}

/// The FIPS 204 context of a raw ML-DSA signature ([`MlDsaKeyPair::sign_raw`]
/// and [`verify_raw`]). Credential proofs sign with an empty context, so the
/// two uses of one key never share a signature.
pub const RAW_CONTEXT: &[u8] = b"vouch-raw-v1";

macro_rules! verify_with {
    ($m:ident, $public:expr, $message:expr, $signature:expr, $ctx:expr) => {{
        let pk: [u8; $m::PK_LEN] = $public
            .try_into()
            .map_err(|_| CoreError::InvalidKeyLength {
                expected: $m::PK_LEN,
                got: $public.len(),
            })?;
        let sig: [u8; $m::SIG_LEN] =
            $signature
                .try_into()
                .map_err(|_| CoreError::InvalidSignatureLength {
                    expected: $m::SIG_LEN,
                    got: $signature.len(),
                })?;
        let pk = $m::PublicKey::try_from_bytes(pk)
            .map_err(|e| CoreError::Crypto(format!("bad ml-dsa public key: {e}")))?;
        pk.verify($message, &sig, $ctx)
    }};
}

/// Verify an ML-DSA signature of `level` over a message (pure ML-DSA, empty
/// context). A key or a signature whose length is not that level's is an
/// error, never read as another level.
pub fn verify(
    level: MlDsaLevel,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool> {
    verify_in(level, public_key, message, signature, &[])
}

/// Verify a raw ML-DSA signature made by [`MlDsaKeyPair::sign_raw`] (the
/// context [`RAW_CONTEXT`]). A credential proof's signature never checks here.
pub fn verify_raw(
    level: MlDsaLevel,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool> {
    verify_in(level, public_key, message, signature, RAW_CONTEXT)
}

fn verify_in(
    level: MlDsaLevel,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    ctx: &[u8],
) -> Result<bool> {
    Ok(match level {
        MlDsaLevel::L44 => verify_with!(ml_dsa_44, public_key, message, signature, ctx),
        MlDsaLevel::L65 => verify_with!(ml_dsa_65, public_key, message, signature, ctx),
        MlDsaLevel::L87 => verify_with!(ml_dsa_87, public_key, message, signature, ctx),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn a_raw_signature_never_checks_as_a_proof_signature() {
        // A key that signs bytes for others must never hand out a signature
        // that also checks as a credential proof (empty context), and the
        // other way round.
        for level in [MlDsaLevel::L44, MlDsaLevel::L65] {
            let kp = MlDsaKeyPair::generate(level).unwrap();
            let msg = [7u8; 64];
            let raw = kp.sign_raw(&msg).unwrap();
            assert!(verify_raw(level, &kp.public_key(), &msg, &raw).unwrap());
            assert!(!verify(level, &kp.public_key(), &msg, &raw).unwrap());
            let proof = kp.sign(&msg).unwrap();
            assert!(verify(level, &kp.public_key(), &msg, &proof).unwrap());
            assert!(!verify_raw(level, &kp.public_key(), &msg, &proof).unwrap());
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn keygen_sign_verify_roundtrip() {
        let kp = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        let msg = b"vouch pq";
        let sig = kp.sign(msg).unwrap();
        assert_eq!(sig.len(), MLDSA44_SIG_LEN);
        assert!(verify(MlDsaLevel::L44, &kp.public_key(), msg, &sig).unwrap());
        assert!(!verify(MlDsaLevel::L44, &kp.public_key(), b"other", &sig).unwrap());
    }

    fn assert_mismatch(result: Result<MlDsaKeyPair>) {
        let err = result.err().expect("a mismatched pair must be refused");
        assert!(
            err.to_string()
                .contains("the ML-DSA-44 public key does not match its private key"),
            "unexpected error: {err}"
        );
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn every_level_signs_and_verifies_and_never_crosses() {
        let pairs: Vec<MlDsaKeyPair> = MlDsaLevel::ALL
            .into_iter()
            .map(|l| MlDsaKeyPair::generate(l).unwrap())
            .collect();
        for kp in &pairs {
            let level = kp.level();
            assert_eq!(kp.public_key().len(), level.public_len());
            assert_eq!(kp.secret_key().len(), level.secret_len());
            assert_eq!(MlDsaLevel::of_public_len(level.public_len()), Some(level));
            let sig = kp.sign(b"m").unwrap();
            assert_eq!(sig.len(), level.signature_len());
            assert!(verify(level, &kp.public_key(), b"m", &sig).unwrap());
            let back = MlDsaKeyPair::from_bytes(&kp.secret_key(), &kp.public_key()).unwrap();
            assert_eq!(back.level(), level);
            for other in MlDsaLevel::ALL.into_iter().filter(|o| *o != level) {
                // A key or a signature of one level is never read as another.
                assert!(verify(other, &kp.public_key(), b"m", &sig).is_err());
            }
        }
        // The halves of two levels never make a pair.
        assert!(MlDsaKeyPair::from_bytes(&pairs[1].secret_key(), &pairs[0].public_key()).is_err());
        assert!(MlDsaKeyPair::from_bytes(&pairs[0].secret_key(), &pairs[2].public_key()).is_err());
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn from_bytes_accepts_a_matching_pair() {
        let kp = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        let back = MlDsaKeyPair::from_bytes(&kp.secret_key(), &kp.public_key()).unwrap();
        assert_eq!(back.public_key(), kp.public_key());
        assert_eq!(back.secret_key(), kp.secret_key());
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn from_bytes_refuses_halves_of_two_different_keys() {
        let a = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        let b = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        assert_mismatch(MlDsaKeyPair::from_bytes(&a.secret_key(), &b.public_key()));
        assert_mismatch(MlDsaKeyPair::from_bytes(&b.secret_key(), &a.public_key()));
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn from_bytes_refuses_a_damaged_t0() {
        // t0 starts at byte 128 + 8 * 96 = 896 and runs to the end.
        let kp = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        for at in [896, 2000, MLDSA44_SECRET_LEN - 1] {
            let mut sk = kp.secret_key().to_vec();
            sk[at] ^= 0x01;
            assert_mismatch(MlDsaKeyPair::from_bytes(&sk, &kp.public_key()));
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn from_bytes_refuses_a_damaged_public_key() {
        let kp = MlDsaKeyPair::generate(MlDsaLevel::L44).unwrap();
        let mut pk = kp.public_key();
        pk[700] ^= 0x01;
        assert_mismatch(MlDsaKeyPair::from_bytes(&kp.secret_key(), &pk));
    }
}
