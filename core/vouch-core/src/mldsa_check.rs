//! Check that an ML-DSA private key belongs to a public key (FIPS 204), at
//! any of the three levels (ML-DSA-44, ML-DSA-65, ML-DSA-87).
//!
//! A saved ML-DSA key pair is two byte strings, a public key and a private
//! key, whose lengths say the level. This module answers one question about
//! them, the same way every time: is this exactly the private key that key
//! generation makes for this public key?
//!
//! It recomputes what key generation would have made from the private key's
//! own parts and compares byte for byte:
//!
//! 1. The private key starts with rho, K and tr, then holds s1, s2 and t0.
//! 2. Every s1 and s2 coefficient must be in range: a field of at most
//!    2 * eta (eta is 2 for ML-DSA-44 and -87, packed in 3 bits; 4 for
//!    ML-DSA-65, packed in 4 bits).
//! 3. t = A·s1 + s2, with A expanded from rho (FIPS 204 Algorithms 30, 32, 41, 42).
//! 4. t splits into t1 and t0 (Power2Round, Algorithm 35).
//! 5. rho and t1 must give the public key exactly, tr must be SHAKE256 of that
//!    public key, and the computed t0 must be the saved t0.
//!
//! K is the private key's signing seed. Any K makes a working key, so it is
//! not checked. No signature is made, so the answer never changes between
//! runs. This is a line-for-line port of the Python reference
//! (`vouch/mldsa_check.py`); Go and TypeScript follow the same steps.

#[allow(unused_imports)]
use crate::prelude::*;

use sha3::digest::{ExtendableOutput, Update, XofReader};
use zeroize::{Zeroize, Zeroizing};

use crate::pq::MlDsaLevel;

const Q: u32 = 8_380_417;
const N: usize = 256;
const D: u32 = 13;

/// The FIPS 204 parameters of one level that the check needs (Table 1).
#[derive(Clone, Copy)]
struct Params {
    /// k: rows of A, the length of s2, t1 and t0.
    k: usize,
    /// l: columns of A, the length of s1.
    l: usize,
    /// eta: the range of the s1 and s2 coefficients.
    eta: u32,
    /// The bits each packed s1 or s2 coefficient takes.
    eta_bits: u32,
}

impl Params {
    const fn of(level: MlDsaLevel) -> Params {
        match level {
            MlDsaLevel::L44 => Params {
                k: 4,
                l: 4,
                eta: 2,
                eta_bits: 3,
            },
            MlDsaLevel::L65 => Params {
                k: 6,
                l: 5,
                eta: 4,
                eta_bits: 4,
            },
            MlDsaLevel::L87 => Params {
                k: 8,
                l: 7,
                eta: 2,
                eta_bits: 3,
            },
        }
    }

    /// The bytes of one packed s1 or s2 polynomial.
    const fn eta_bytes(self) -> usize {
        N * self.eta_bits as usize / 8
    }

    /// Size of a public key: rho, then t1 packed at 10 bits.
    const fn public_bytes(self) -> usize {
        32 + self.k * 320
    }

    /// Size of a private key: rho, K, tr, s1, s2 and t0.
    const fn secret_bytes(self) -> usize {
        32 + 32 + 64 + (self.l + self.k) * self.eta_bytes() + self.k * 416
    }
}

type Poly = [u32; N];

fn mul_mod(a: u32, b: u32) -> u32 {
    ((a as u64 * b as u64) % Q as u64) as u32
}

fn pow_mod(base: u32, mut exp: u32) -> u32 {
    let mut result = 1u32;
    let mut b = base % Q;
    while exp > 0 {
        if exp & 1 == 1 {
            result = mul_mod(result, b);
        }
        b = mul_mod(b, b);
        exp >>= 1;
    }
    result
}

fn bit_reverse_8(mut m: u32) -> u32 {
    let mut out = 0;
    for _ in 0..8 {
        out = (out << 1) | (m & 1);
        m >>= 1;
    }
    out
}

/// zetas[m] = 1753^brv8(m) mod q, where 1753 is the 512th root of unity FIPS 204 uses.
fn compute_zetas() -> Poly {
    let mut z = [0u32; N];
    for (m, slot) in z.iter_mut().enumerate() {
        *slot = pow_mod(1753, bit_reverse_8(m as u32));
    }
    z
}

/// Computed once per process with `std`.
#[cfg(feature = "std")]
fn zetas() -> &'static Poly {
    use std::sync::OnceLock;
    static ZETAS: OnceLock<Poly> = OnceLock::new();
    ZETAS.get_or_init(compute_zetas)
}

/// Without `std` there is no once-cell that works on every board (the
/// Cortex-M0+ has no atomic compare-and-swap), so the table is computed per call.
#[cfg(not(feature = "std"))]
fn zetas() -> Poly {
    compute_zetas()
}

fn n_inverse() -> u32 {
    pow_mod(N as u32, Q - 2)
}

fn ntt(w: &mut Poly) {
    let zetas = zetas();
    let mut m = 0;
    let mut length = 128;
    while length >= 1 {
        let mut start = 0;
        while start < N {
            m += 1;
            let z = zetas[m];
            for j in start..start + length {
                let t = mul_mod(z, w[j + length]);
                w[j + length] = (w[j] + Q - t) % Q;
                w[j] = (w[j] + t) % Q;
            }
            start += 2 * length;
        }
        length /= 2;
    }
}

fn ntt_inverse(w: &mut Poly) {
    let zetas = zetas();
    let mut m = N;
    let mut length = 1;
    while length < N {
        let mut start = 0;
        while start < N {
            m -= 1;
            let z = (Q - zetas[m]) % Q;
            for j in start..start + length {
                let t = w[j];
                w[j] = (t + w[j + length]) % Q;
                w[j + length] = mul_mod(z, (t + Q - w[j + length]) % Q);
            }
            start += 2 * length;
        }
        length *= 2;
    }
    let n_inv = n_inverse();
    for x in w.iter_mut() {
        *x = mul_mod(n_inv, *x);
    }
}

/// RejNTTPoly: 256 coefficients below q, read 3 bytes at a time from SHAKE128.
///
/// The Python reference squeezes a fixed-size digest and doubles it when it
/// runs short; SHAKE128 output is one stream, so reading it 3 bytes at a time
/// gives the same coefficients.
fn rej_ntt_poly(seed: &[u8]) -> Poly {
    let mut hasher = sha3::Shake128::default();
    hasher.update(seed);
    let mut reader = hasher.finalize_xof();
    let mut out = [0u32; N];
    let mut count = 0;
    let mut triple = [0u8; 3];
    while count < N {
        reader.read(&mut triple);
        let z = triple[0] as u32 | (triple[1] as u32) << 8 | ((triple[2] & 0x7F) as u32) << 16;
        if z < Q {
            out[count] = z;
            count += 1;
        }
    }
    out
}

/// Reads `out.len()` little-endian fields of `bits` bits each from `data`.
fn unpack(data: &[u8], bits: u32, out: &mut [u32]) {
    let mask = (1u64 << bits) - 1;
    let mut acc: u64 = 0;
    let mut have = 0u32;
    let mut bytes = data.iter();
    for slot in out.iter_mut() {
        while have < bits {
            acc |= (*bytes.next().unwrap_or(&0) as u64) << have;
            have += 8;
        }
        *slot = (acc & mask) as u32;
        acc >>= bits;
        have -= bits;
    }
    acc.zeroize();
}

/// Writes each value as a little-endian field of `bits` bits, appending to `out`.
fn pack(values: &[u32], bits: u32, out: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut have = 0u32;
    for &v in values {
        acc |= (v as u64) << have;
        have += bits;
        while have >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            have -= 8;
        }
    }
    if have > 0 {
        out.push(acc as u8);
    }
    acc.zeroize();
}

/// Compares two byte strings without stopping at the first difference.
fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The public key and the packed t0 a secret key's parts give, or None when
/// a coefficient is out of range. The secret parts unpacked here are wiped.
#[allow(clippy::type_complexity)]
fn derive(p: Params, secret_key: &[u8]) -> Option<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let rho = &secret_key[0..32];
    let mut offset = 128;
    let eta_bytes = p.eta_bytes();
    let mut s_polys: Zeroizing<Vec<Poly>> = Zeroizing::new(vec![[0u32; N]; p.l + p.k]);
    let mut fields: Zeroizing<Poly> = Zeroizing::new([0u32; N]);
    for poly in s_polys.iter_mut() {
        unpack(
            &secret_key[offset..offset + eta_bytes],
            p.eta_bits,
            &mut fields[..],
        );
        if fields.iter().any(|&f| f > 2 * p.eta) {
            return None;
        }
        for (coefficient, &f) in poly.iter_mut().zip(fields.iter()) {
            *coefficient = (p.eta + Q - f) % Q;
        }
        offset += eta_bytes;
    }
    let (s1, s2) = s_polys.split_at(p.l);

    let mut s1_hat: Zeroizing<Vec<Poly>> = Zeroizing::new(s1.to_vec());
    for p in s1_hat.iter_mut() {
        ntt(p);
    }
    let mut t1_bytes: Vec<u8> = Vec::with_capacity(p.k * 320);
    let mut t0_bytes: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(p.k * 416));
    let mut acc: Zeroizing<Poly> = Zeroizing::new([0u32; N]);
    let mut t1: Poly = [0u32; N];
    let mut t0_fields: Zeroizing<Poly> = Zeroizing::new([0u32; N]);
    let mut seed = [0u8; 34];
    seed[..32].copy_from_slice(rho);
    for (r, s2_row) in s2.iter().enumerate() {
        acc.fill(0);
        for (s, b_hat) in s1_hat.iter().enumerate() {
            seed[32] = s as u8;
            seed[33] = r as u8;
            let a_hat = rej_ntt_poly(&seed);
            for i in 0..N {
                acc[i] = (acc[i] + mul_mod(a_hat[i], b_hat[i])) % Q;
            }
        }
        ntt_inverse(&mut acc);
        for i in 0..N {
            let value = ((acc[i] + s2_row[i]) % Q) as i64;
            let mut low = value % (1 << D);
            if low > 1 << (D - 1) {
                low -= 1 << D;
            }
            t1[i] = ((value - low) >> D) as u32;
            t0_fields[i] = ((1i64 << (D - 1)) - low) as u32;
        }
        pack(&t1, 10, &mut t1_bytes);
        pack(&t0_fields[..], 13, &mut t0_bytes);
    }

    let mut public = Vec::with_capacity(p.public_bytes());
    public.extend_from_slice(rho);
    public.extend_from_slice(&t1_bytes);
    Some((public, t0_bytes))
}

/// Whether `secret_key` is the ML-DSA private key of `public_key`, at the
/// level the public key's length names.
///
/// Both are the raw FIPS 204 encodings. Returns false for any length, range or
/// value that key generation could not have produced, and for a secret key of
/// another level; never panics for bad bytes. The secret parts it unpacks are
/// wiped from memory before it returns.
pub fn mldsa_keys_match(public_key: &[u8], secret_key: &[u8]) -> bool {
    let Some(level) = MlDsaLevel::of_public_len(public_key.len()) else {
        return false;
    };
    let p = Params::of(level);
    if public_key.len() != p.public_bytes() || secret_key.len() != p.secret_bytes() {
        return false;
    }
    let Some((computed, t0_bytes)) = derive(p, secret_key) else {
        return false;
    };
    if computed != public_key {
        return false;
    }
    let tr = &secret_key[64..128];
    let mut computed_tr = [0u8; 64];
    let mut hasher = sha3::Shake256::default();
    hasher.update(public_key);
    hasher.finalize_xof().read(&mut computed_tr);
    if computed_tr[..] != *tr {
        return false;
    }
    same_bytes(&t0_bytes, &secret_key[128 + p.eta_bytes() * (p.l + p.k)..])
}

/// The ML-DSA public key that belongs to `secret_key`, at the level its length
/// names, recomputed as [`mldsa_keys_match`] checks it, or None when the bytes
/// are not a secret key generation could have produced.
pub fn mldsa_public_from_secret(secret_key: &[u8]) -> Option<Vec<u8>> {
    let level = MlDsaLevel::of_secret_len(secret_key.len())?;
    let (public, _) = derive(Params::of(level), secret_key)?;
    mldsa_keys_match(&public, secret_key).then_some(public)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::MlDsaKeyPair;

    const PUBLIC_KEY_BYTES: usize = crate::pq::MLDSA44_PUBLIC_LEN;
    const SECRET_KEY_BYTES: usize = crate::pq::MLDSA44_SECRET_LEN;

    fn pair_of(level: MlDsaLevel) -> (Vec<u8>, Vec<u8>) {
        let kp = MlDsaKeyPair::generate(level).unwrap();
        (kp.public_key().to_vec(), kp.secret_key().to_vec())
    }

    fn pair() -> (Vec<u8>, Vec<u8>) {
        pair_of(MlDsaLevel::L44)
    }

    fn flip(data: &[u8], at: usize, mask: u8) -> Vec<u8> {
        let mut out = data.to_vec();
        out[at] ^= mask;
        out
    }

    #[test]
    fn sizes_are_the_fips_204_sizes() {
        for level in MlDsaLevel::ALL {
            assert_eq!(Params::of(level).public_bytes(), level.public_len());
            assert_eq!(Params::of(level).secret_bytes(), level.secret_len());
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn every_level_matches_its_own_and_refuses_damage() {
        for level in [MlDsaLevel::L65, MlDsaLevel::L87] {
            let p = Params::of(level);
            let (pk, sk) = pair_of(level);
            assert!(mldsa_keys_match(&pk, &sk));
            assert_eq!(mldsa_public_from_secret(&sk), Some(pk.clone()));
            let (other_pk, other_sk) = pair_of(level);
            assert!(!mldsa_keys_match(&pk, &other_sk));
            assert!(!mldsa_keys_match(&other_pk, &sk));
            // One flipped bit in rho, tr, s1, s2 and t0, and in the public key.
            let s_end = 128 + p.eta_bytes() * (p.l + p.k);
            for where_ in [0, 31, 64, 127, 128, s_end - 1, s_end, sk.len() - 1] {
                assert!(
                    !mldsa_keys_match(&pk, &flip(&sk, where_, 1)),
                    "{level:?} byte {where_}"
                );
            }
            for where_ in [0, 32, pk.len() - 1] {
                assert!(
                    !mldsa_keys_match(&flip(&pk, where_, 1), &sk),
                    "{level:?} pk {where_}"
                );
            }
            // An s1 field above 2 * eta.
            let mut damaged = sk.clone();
            damaged[128] |= ((1u16 << p.eta_bits) - 1) as u8;
            assert!(!mldsa_keys_match(&pk, &damaged));
        }
        // A secret of one level never matches a public key of another.
        let (pk44, _) = pair_of(MlDsaLevel::L44);
        let (_, sk65) = pair_of(MlDsaLevel::L65);
        assert!(!mldsa_keys_match(&pk44, &sk65));
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn fresh_keys_match() {
        for _ in 0..10 {
            let (pk, sk) = pair();
            assert!(mldsa_keys_match(&pk, &sk));
        }
    }

    #[test]
    fn vector_key_matches() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test-vectors/hybrid-eddsa-mldsa44/vector.json"
        );
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let pk = STANDARD
            .decode(v["mldsa"]["public_key_b64"].as_str().unwrap())
            .unwrap();
        let sk = STANDARD
            .decode(v["mldsa"]["secret_key_b64"].as_str().unwrap())
            .unwrap();
        assert!(mldsa_keys_match(&pk, &sk));
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn another_keys_private_half_is_refused() {
        let (pk, sk) = pair();
        let (other_pk, other_sk) = pair();
        assert!(!mldsa_keys_match(&pk, &other_sk));
        assert!(!mldsa_keys_match(&other_pk, &sk));
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn damage_anywhere_but_k_is_refused_every_time() {
        let (pk, sk) = pair();
        // rho, rho end, tr, tr end, s1, s1 end, s2, s2 end, t0, t0 middle, t0 end.
        for where_ in [0, 31, 64, 127, 128, 511, 512, 895, 896, 2000, 2559] {
            for bit in 0..8 {
                let damaged = flip(&sk, where_, 1 << bit);
                for _ in 0..3 {
                    assert!(
                        !mldsa_keys_match(&pk, &damaged),
                        "byte {where_}, bit {bit} was not caught"
                    );
                }
            }
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn every_byte_but_k_is_checked() {
        // One flipped bit in each byte of rho, tr, s1, s2 and t0.
        let (pk, sk) = pair();
        for where_ in (0..32).chain(64..SECRET_KEY_BYTES) {
            let damaged = flip(&sk, where_, 1 << (where_ % 8));
            assert!(
                !mldsa_keys_match(&pk, &damaged),
                "byte {where_} was not caught"
            );
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn k_is_the_signing_seed_and_any_k_is_a_working_key() {
        let (pk, sk) = pair();
        assert!(mldsa_keys_match(&pk, &flip(&sk, 40, 0xFF)));
        let mut other_k = sk.clone();
        other_k[32..64].fill(0);
        assert!(mldsa_keys_match(&pk, &other_k));
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn public_key_damage_is_refused() {
        let (pk, sk) = pair();
        for where_ in [0, 31, 32, 700, PUBLIC_KEY_BYTES - 1] {
            assert!(!mldsa_keys_match(&flip(&pk, where_, 1), &sk));
        }
        for where_ in 0..PUBLIC_KEY_BYTES {
            let damaged = flip(&pk, where_, 1 << (where_ % 8));
            assert!(!mldsa_keys_match(&damaged, &sk), "byte {where_}");
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs a random source (std)")]
    fn out_of_range_secret_coefficient_is_refused() {
        let (pk, sk) = pair();
        let mut damaged = sk.clone();
        damaged[512] |= 0x07; // first s2 coefficient field becomes 7, above 2 * eta
        assert!(!mldsa_keys_match(&pk, &damaged));
        let mut damaged = sk;
        damaged[128] |= 0x07; // first s1 coefficient field
        assert!(!mldsa_keys_match(&pk, &damaged));
    }

    #[test]
    fn wrong_lengths_are_refused() {
        for (pk_len, sk_len) in [
            (0, SECRET_KEY_BYTES),
            (PUBLIC_KEY_BYTES - 1, SECRET_KEY_BYTES),
            (PUBLIC_KEY_BYTES, 4032),
            (PUBLIC_KEY_BYTES, SECRET_KEY_BYTES - 1),
        ] {
            assert!(!mldsa_keys_match(&vec![0u8; pk_len], &vec![0u8; sk_len]));
        }
    }

    #[test]
    fn pack_and_unpack_are_inverse() {
        let values: Vec<u32> = (0..N as u32).map(|i| (i * 37) & 0x1FFF).collect();
        let mut bytes = Vec::new();
        pack(&values, 13, &mut bytes);
        assert_eq!(bytes.len(), 416);
        let mut back = [0u32; N];
        unpack(&bytes, 13, &mut back);
        assert_eq!(back.to_vec(), values);
    }

    #[test]
    fn ntt_round_trips() {
        let mut w = [0u32; N];
        for (i, x) in w.iter_mut().enumerate() {
            *x = (i as u32 * 7919) % Q;
        }
        let original = w;
        ntt(&mut w);
        assert_ne!(w, original);
        ntt_inverse(&mut w);
        assert_eq!(w, original);
    }
}
