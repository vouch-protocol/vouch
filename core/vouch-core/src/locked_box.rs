//! The two tools a saved identity is locked with: scrypt, which makes a key
//! from a passphrase, and ChaCha20-Poly1305, which seals bytes under that
//! key.
//!
//! Nothing else is here, and nothing else in the core uses the two packages.
//! The settings a file asks for are judged by `identity_file.rs` before a key
//! is made here. This file still refuses settings it cannot run, so a slip
//! there is an error, never a crash.

#[allow(unused_imports)]
use crate::prelude::*;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use zeroize::Zeroizing;

/// The size of the key both tools use: 32 bytes.
pub(crate) const KEY_LEN: usize = 32;

/// The size of a ChaCha20-Poly1305 nonce: 12 bytes.
pub(crate) const NONCE_LEN: usize = 12;

/// The most memory scrypt may use for its table and for its blocks
/// (256 MiB), and the most work, N times r times p (2^24). Every reader of
/// identity files uses the same limits.
pub(crate) const MAX_MEMORY: u128 = 256 << 20;
pub(crate) const MAX_WORK: u128 = 1 << 24;

/// scrypt (RFC 7914): the 32-byte key for `passphrase` under `salt`, with
/// cost `n` (a power of two), block size `r` and parallel count `p`. None
/// when the settings are outside what scrypt allows or above the limits.
pub(crate) fn passphrase_key(
    passphrase: &[u8],
    salt: &[u8],
    n: u64,
    r: u64,
    p: u64,
) -> Option<Zeroizing<[u8; KEY_LEN]>> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    scrypt_into(passphrase, salt, n, r, p, &mut key[..])?;
    Some(key)
}

/// scrypt into `out`, whatever its length. The tests use it for the RFC's
/// own 64-byte answers.
fn scrypt_into(
    passphrase: &[u8],
    salt: &[u8],
    n: u64,
    r: u64,
    p: u64,
    out: &mut [u8],
) -> Option<()> {
    if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 {
        return None;
    }
    // A product too large for 128 bits is above every limit too.
    let product = |values: [u64; 3]| {
        values
            .iter()
            .try_fold(1u128, |total, v| total.checked_mul(u128::from(*v)))
            .unwrap_or(u128::MAX)
    };
    if product([128, n, r]) > MAX_MEMORY
        || product([128, r, p]) > MAX_MEMORY
        || product([n, r, p]) > MAX_WORK
    {
        return None;
    }
    let log_n = n.trailing_zeros() as u8;
    let r = u32::try_from(r).ok()?;
    let p = u32::try_from(p).ok()?;
    let params = scrypt::Params::new(log_n, r, p, KEY_LEN).ok()?;
    scrypt::scrypt(passphrase, salt, &params, out).ok()
}

/// Seal `plain` under `key` and `nonce`, bound to `bound` (the associated
/// data, empty for none). The answer is the ciphertext with its 16-byte tag.
/// The caller makes the nonce fresh for every seal.
pub(crate) fn seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plain: &[u8],
    bound: &[u8],
) -> Option<Vec<u8>> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plain,
                aad: bound,
            },
        )
        .ok()
}

/// Open what [`seal`] made. None when the nonce is not 12 bytes, or when the
/// key, the nonce, the bound data or a single byte of `sealed` is not what
/// it was sealed with.
pub(crate) fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8],
    sealed: &[u8],
    bound: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    if nonce.len() != NONCE_LEN {
        return None;
    }
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: bound,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 7914, section 12. The fourth case needs 1 GiB, which the limits
    // refuse, so it is left out.
    #[test]
    fn scrypt_rfc_7914_cases() {
        let cases: [(&str, &str, u64, u64, u64, &str); 3] = [
            (
                "",
                "",
                16,
                1,
                1,
                "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442
                 fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906",
            ),
            (
                "password",
                "NaCl",
                1024,
                8,
                16,
                "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162
                 2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
            ),
            (
                "pleaseletmein",
                "SodiumChloride",
                16384,
                8,
                1,
                "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2
                 d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887",
            ),
        ];
        for (password, salt, n, r, p, expected) in cases {
            let expected = unhex(expected);
            let mut out = vec![0u8; expected.len()];
            scrypt_into(password.as_bytes(), salt.as_bytes(), n, r, p, &mut out).unwrap();
            assert_eq!(
                out, expected,
                "scrypt({password:?}, {salt:?}, {n}, {r}, {p})"
            );
            // The 32-byte key is the first half of the same answer.
            let key = passphrase_key(password.as_bytes(), salt.as_bytes(), n, r, p).unwrap();
            assert_eq!(&key[..], &expected[..32]);
        }
    }

    #[test]
    fn scrypt_refuses_settings_it_cannot_run() {
        let refused: [(u64, u64, u64); 10] = [
            (0, 8, 1),
            (1, 8, 1),
            (1000, 8, 1),
            (16384, 0, 1),
            (16384, 8, 0),
            // N must be below 2^(16 r).
            (1 << 16, 1, 1),
            // 128 N r above 256 MiB.
            (1 << 20, 8, 1),
            // N r p above 2^24.
            (16384, 8, 1 << 20),
            // 128 r p above 256 MiB.
            (2, 1 << 16, 128),
            (u64::MAX / 2 + 1, u64::MAX, u64::MAX),
        ];
        for (n, r, p) in refused {
            assert!(
                passphrase_key(b"x", b"salt", n, r, p).is_none(),
                "{n} {r} {p}"
            );
        }
    }

    // RFC 8439, section 2.8.2.
    #[test]
    fn chacha20_poly1305_rfc_8439_case() {
        let key: [u8; 32] =
            unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = unhex("070000004041424344454647").try_into().unwrap();
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let plain: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected = unhex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc
             3ff4def08e4b7a9de576d26586cec64b6116
             1ae10b594f09e26a7e902ecbd0600691",
        );
        let sealed = seal(&key, &nonce, plain, &aad).unwrap();
        assert_eq!(sealed, expected);
        let opened = open(&key, &nonce, &sealed, &aad).unwrap();
        assert_eq!(&opened[..], plain);
    }

    #[test]
    fn chacha20_poly1305_refuses_any_change() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let sealed = seal(&key, &nonce, b"a private key", b"bound").unwrap();
        assert_eq!(sealed.len(), 13 + 16);
        assert_eq!(
            &open(&key, &nonce, &sealed, b"bound").unwrap()[..],
            b"a private key"
        );
        // Every byte of the sealed text, the tag included.
        for at in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(
                open(&key, &nonce, &changed, b"bound").is_none(),
                "byte {at}"
            );
        }
        // Another key, nonce or bound data; a cut tag; a short nonce.
        assert!(open(&[8u8; 32], &nonce, &sealed, b"bound").is_none());
        assert!(open(&key, &[1u8; 12], &sealed, b"bound").is_none());
        assert!(open(&key, &nonce, &sealed, b"other").is_none());
        assert!(open(&key, &nonce, &sealed, b"").is_none());
        assert!(open(&key, &nonce, &sealed[..sealed.len() - 1], b"bound").is_none());
        assert!(open(&key, &nonce, &sealed[..15], b"bound").is_none());
        assert!(open(&key, &nonce[..11], &sealed, b"bound").is_none());
        assert!(open(&key, &[], &[], b"").is_none());
    }
}
