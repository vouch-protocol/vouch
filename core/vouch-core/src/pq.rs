//! Post-quantum ML-DSA-44 (FIPS 204) keygen, sign, and verify.
//!
//! The wire sizes (public 1312, secret 2560, signature 2420 bytes) and the
//! "pure" empty-context signing match `@noble/post-quantum`'s `ml_dsa44`, so a
//! signature produced by the SDK verifies here and vice versa. ML-DSA signing is
//! randomized (hedged), so signatures are not byte-reproducible across runs;
//! interop is asserted by cross-verification, not by signature equality.

#[allow(unused_imports)]
use crate::prelude::*;

use fips204::ml_dsa_44;
use fips204::traits::{SerDes, Signer, Verifier};

use crate::error::{CoreError, Result};

pub const MLDSA44_PUBLIC_LEN: usize = 1312;
pub const MLDSA44_SECRET_LEN: usize = 2560;
pub const MLDSA44_SIG_LEN: usize = 2420;

/// An ML-DSA-44 key pair, stored as raw key bytes so both the secret and public
/// material can be exported (the WASM/FFI wrappers need the secret to sign).
pub struct MlDsa44KeyPair {
    secret_bytes: [u8; MLDSA44_SECRET_LEN],
    public_bytes: [u8; MLDSA44_PUBLIC_LEN],
}

impl MlDsa44KeyPair {
    /// Generate a fresh key pair using the platform CSPRNG.
    pub fn generate() -> Result<Self> {
        let (pk, sk) = ml_dsa_44::try_keygen_with_rng(&mut crate::random::rng()?)
            .map_err(|e| CoreError::Crypto(format!("ml-dsa keygen: {e}")))?;
        Ok(Self {
            secret_bytes: sk.into_bytes(),
            public_bytes: pk.into_bytes(),
        })
    }

    /// Import a key pair from raw secret + public key bytes. Both must parse,
    /// and the secret key must be exactly the one key generation makes for the
    /// public key (see [`crate::mldsa_check`]); a pair whose halves do not
    /// belong together is refused.
    pub fn from_bytes(secret: &[u8], public: &[u8]) -> Result<Self> {
        let sk_arr: [u8; MLDSA44_SECRET_LEN] =
            secret.try_into().map_err(|_| CoreError::InvalidKeyLength {
                expected: MLDSA44_SECRET_LEN,
                got: secret.len(),
            })?;
        let pk_arr: [u8; MLDSA44_PUBLIC_LEN] =
            public.try_into().map_err(|_| CoreError::InvalidKeyLength {
                expected: MLDSA44_PUBLIC_LEN,
                got: public.len(),
            })?;
        ml_dsa_44::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| CoreError::Crypto(format!("bad ml-dsa secret key: {e}")))?;
        ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
            .map_err(|e| CoreError::Crypto(format!("bad ml-dsa public key: {e}")))?;
        if !crate::mldsa_check::mldsa44_keys_match(&pk_arr, &sk_arr) {
            return Err(CoreError::Crypto(
                "the ML-DSA-44 public key does not match its private key".into(),
            ));
        }
        let pair = Self {
            secret_bytes: sk_arr,
            public_bytes: pk_arr,
        };
        // The stack copy of the secret is wiped; the pair wipes its own on drop.
        let mut sk_arr = sk_arr;
        zeroize::Zeroize::zeroize(&mut sk_arr);
        Ok(pair)
    }

    /// The 1312-byte public key.
    pub fn public_key(&self) -> [u8; MLDSA44_PUBLIC_LEN] {
        self.public_bytes
    }

    /// The 2560-byte secret key.
    pub fn secret_key(&self) -> [u8; MLDSA44_SECRET_LEN] {
        self.secret_bytes
    }

    /// Sign a message (pure ML-DSA, empty context), returning the 2420-byte
    /// signature.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let sk = ml_dsa_44::PrivateKey::try_from_bytes(self.secret_bytes)
            .map_err(|e| CoreError::Crypto(format!("bad ml-dsa secret key: {e}")))?;
        let sig = sk
            .try_sign_with_rng(&mut crate::random::rng()?, message, &[])
            .map_err(|e| CoreError::Crypto(format!("ml-dsa sign: {e}")))?;
        Ok(sig.to_vec())
    }
}

impl Drop for MlDsa44KeyPair {
    /// Wipe the secret key from memory when the pair goes away.
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret_bytes);
    }
}

/// Verify a 2420-byte ML-DSA-44 signature over a message against a 1312-byte
/// public key (pure ML-DSA, empty context).
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool> {
    let pk_arr: [u8; MLDSA44_PUBLIC_LEN] =
        public_key
            .try_into()
            .map_err(|_| CoreError::InvalidKeyLength {
                expected: MLDSA44_PUBLIC_LEN,
                got: public_key.len(),
            })?;
    let sig_arr: [u8; MLDSA44_SIG_LEN] =
        signature
            .try_into()
            .map_err(|_| CoreError::InvalidSignatureLength {
                expected: MLDSA44_SIG_LEN,
                got: signature.len(),
            })?;
    let pk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| CoreError::Crypto(format!("bad ml-dsa public key: {e}")))?;
    Ok(pk.verify(message, &sig_arr, &[]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn keygen_sign_verify_roundtrip() {
        let kp = MlDsa44KeyPair::generate().unwrap();
        let msg = b"vouch pq";
        let sig = kp.sign(msg).unwrap();
        assert_eq!(sig.len(), MLDSA44_SIG_LEN);
        assert!(verify(&kp.public_key(), msg, &sig).unwrap());
        assert!(!verify(&kp.public_key(), b"other", &sig).unwrap());
    }

    fn assert_mismatch(result: Result<MlDsa44KeyPair>) {
        let err = result.err().expect("a mismatched pair must be refused");
        assert!(
            err.to_string()
                .contains("the ML-DSA-44 public key does not match its private key"),
            "unexpected error: {err}"
        );
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn from_bytes_accepts_a_matching_pair() {
        let kp = MlDsa44KeyPair::generate().unwrap();
        let back = MlDsa44KeyPair::from_bytes(&kp.secret_key(), &kp.public_key()).unwrap();
        assert_eq!(back.public_key(), kp.public_key());
        assert_eq!(back.secret_key(), kp.secret_key());
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn from_bytes_refuses_halves_of_two_different_keys() {
        let a = MlDsa44KeyPair::generate().unwrap();
        let b = MlDsa44KeyPair::generate().unwrap();
        assert_mismatch(MlDsa44KeyPair::from_bytes(&a.secret_key(), &b.public_key()));
        assert_mismatch(MlDsa44KeyPair::from_bytes(&b.secret_key(), &a.public_key()));
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn from_bytes_refuses_a_damaged_t0() {
        // t0 starts at byte 128 + 8 * 96 = 896 and runs to the end.
        let kp = MlDsa44KeyPair::generate().unwrap();
        for at in [896, 2000, MLDSA44_SECRET_LEN - 1] {
            let mut sk = kp.secret_key();
            sk[at] ^= 0x01;
            assert_mismatch(MlDsa44KeyPair::from_bytes(&sk, &kp.public_key()));
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn from_bytes_refuses_a_damaged_public_key() {
        let kp = MlDsa44KeyPair::generate().unwrap();
        let mut pk = kp.public_key();
        pk[700] ^= 0x01;
        assert_mismatch(MlDsa44KeyPair::from_bytes(&kp.secret_key(), &pk));
    }
}
