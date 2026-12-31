//! Multikey encoding for verification methods.
//!
//! Byte-exact port of the TypeScript SDK `multikey.ts` and `vouch/multikey.py`.
//! A public key is encoded as `publicKeyMultibase = base58btc(multicodec_prefix
//! || raw_public_key_bytes)`, with a leading 'z' marking base58btc. Cross-
//! implementation interop with the other SDKs is REQUIRED.
//!
//! Supported algorithms (multicodec table codes; the prefix on the wire is the
//! code as an unsigned varint):
//!   Ed25519            ed25519-pub        0xed    (32-byte public key)
//!   ML-DSA-44          mldsa-44-pub       0x1210  (1312-byte public key)
//!   ML-DSA-65          mldsa-65-pub       0x1211  (1952-byte public key)
//!   ML-DSA-87          mldsa-87-pub       0x1212  (2592-byte public key)
//!   SLH-DSA-SHA2-128s  slhdsa-sha2-128s-pub 0x1220  (32-byte public key)
//!
//! The post-quantum keys (ML-DSA at all three levels, and SLH-DSA-SHA2-128s)
//! are written the way the W3C Quantum-Resistant Cryptosuites draft writes
//! them: base64url without padding, with a leading 'u'. An Ed25519 key is
//! base58btc under 'z', as its own specification says. Each algorithm has
//! exactly one spelling: an Ed25519 key under 'u', or a post-quantum key under
//! 'z', is refused. The header names an ML-DSA key's level, and the key's
//! length must be that level's: a header of one level on a key of another is
//! refused.
//!
//! Only public-key codes decode as keys. The private-key codes (ed25519-priv
//! 0x1300, mldsa-44-priv 0x1317, mldsa-65-priv 0x1318, mldsa-87-priv 0x1319,
//! slhdsa-sha2-128s-priv 0x131d; multicodec table, status draft) are recognised
//! only so they can be refused.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::error::{CoreError, Result};

/// Multicodec table codes.
pub const ED25519_PUB_CODEC: u16 = 0xed;
pub const ED25519_PRIV_CODEC: u16 = 0x1300;
pub const MLDSA44_PUB_CODEC: u16 = 0x1210;
pub const MLDSA44_PRIV_CODEC: u16 = 0x1317;
pub const MLDSA65_PUB_CODEC: u16 = 0x1211;
pub const MLDSA65_PRIV_CODEC: u16 = 0x1318;
pub const MLDSA87_PUB_CODEC: u16 = 0x1212;
pub const MLDSA87_PRIV_CODEC: u16 = 0x1319;
pub const SLHDSA128_PUB_CODEC: u16 = 0x1220;
pub const SLHDSA128_PRIV_CODEC: u16 = 0x131d;

/// The unsigned-varint encoding of a multicodec code in 0x80..0x3fff (two
/// bytes: the low 7 bits with the continuation bit set, then the rest).
const fn varint2(code: u16) -> [u8; 2] {
    [((code & 0x7f) as u8) | 0x80, (code >> 7) as u8]
}

/// Multicodec 2-byte varint prefixes.
pub const ED25519_PUB_PREFIX: [u8; 2] = varint2(ED25519_PUB_CODEC);
pub const ED25519_PRIV_PREFIX: [u8; 2] = varint2(ED25519_PRIV_CODEC);
pub const MLDSA44_PUB_PREFIX: [u8; 2] = varint2(MLDSA44_PUB_CODEC);
pub const MLDSA44_PRIV_PREFIX: [u8; 2] = varint2(MLDSA44_PRIV_CODEC);
pub const MLDSA65_PUB_PREFIX: [u8; 2] = varint2(MLDSA65_PUB_CODEC);
pub const MLDSA65_PRIV_PREFIX: [u8; 2] = varint2(MLDSA65_PRIV_CODEC);
pub const MLDSA87_PUB_PREFIX: [u8; 2] = varint2(MLDSA87_PUB_CODEC);
pub const MLDSA87_PRIV_PREFIX: [u8; 2] = varint2(MLDSA87_PRIV_CODEC);

/// The public-key prefix of an ML-DSA level.
pub const fn mldsa_pub_prefix(level: crate::pq::MlDsaLevel) -> [u8; 2] {
    match level {
        crate::pq::MlDsaLevel::L44 => MLDSA44_PUB_PREFIX,
        crate::pq::MlDsaLevel::L65 => MLDSA65_PUB_PREFIX,
        crate::pq::MlDsaLevel::L87 => MLDSA87_PUB_PREFIX,
    }
}

/// The ML-DSA level an algorithm name from [`decode`] names, or None for any
/// other algorithm.
pub fn mldsa_level_of(algorithm: &str) -> Option<crate::pq::MlDsaLevel> {
    crate::pq::MlDsaLevel::of_name(algorithm)
}
pub const SLHDSA128_PUB_PREFIX: [u8; 2] = varint2(SLHDSA128_PUB_CODEC);
pub const SLHDSA128_PRIV_PREFIX: [u8; 2] = varint2(SLHDSA128_PRIV_CODEC);

/// The algorithm name of an SLH-DSA-SHA2-128s key, as [`decode`] reports it.
pub const SLHDSA128: &str = "SLH-DSA-SHA2-128s";

const ED25519_PUBLIC_LEN: usize = 32;
const SLHDSA128_PUBLIC_LEN: usize = 32;
/// Why a post-quantum key written in base58btc is refused.
pub const REASON_PQ_KEY_NOT_BASE64URL: &str =
    "ML-DSA and SLH-DSA keys are now written in base64url (u), as in the W3C draft";

/// The longest base64url Multikey body read: an ML-DSA-87 key (2-byte prefix,
/// 2592-byte key). Nothing longer is decoded.
const MAX_BASE64URL_BODY_LEN: usize = (2 + crate::pq::MLDSA87_PUBLIC_LEN).div_ceil(3) * 4;

/// Maximum base58btc input length accepted by [`decode_base58_bounded`]. base58
/// decoding is O(n^2), so an unbounded input is a denial-of-service vector. The
/// largest legitimate value is a hybrid composite proofValue (about 3400 chars);
/// 8192 is a safe ceiling well above every real key, signature, and proofValue.
pub const MAX_BASE58_LEN: usize = 8192;

/// Decode base58btc with a length cap to bound the O(n^2) decode cost. Use this
/// for any externally-supplied base58 (proofValues, multikeys) instead of
/// calling `bs58::decode` directly.
pub fn decode_base58_bounded(s: &str) -> Result<Vec<u8>> {
    if s.len() > MAX_BASE58_LEN {
        return Err(CoreError::InvalidMultikey(format!(
            "base58 input too long: {} > {MAX_BASE58_LEN}",
            s.len()
        )));
    }
    bs58::decode(s)
        .into_vec()
        .map_err(|e| CoreError::InvalidMultikey(format!("bad base58: {e}")))
}

/// A multikey decoded into its algorithm name and raw key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedKey {
    pub algorithm: String,
    pub raw_key: Vec<u8>,
}

fn encode_with_prefix(prefix: [u8; 2], raw: &[u8]) -> String {
    let mut buf = Vec::with_capacity(2 + raw.len());
    buf.extend_from_slice(&prefix);
    buf.extend_from_slice(raw);
    format!("z{}", bs58::encode(buf).into_string())
}

/// Encode a 32-byte Ed25519 public key as a Multikey string (z-prefixed base58btc).
pub fn encode_ed25519_public(raw: &[u8]) -> Result<String> {
    if raw.len() != ED25519_PUBLIC_LEN {
        return Err(CoreError::InvalidKeyLength {
            expected: ED25519_PUBLIC_LEN,
            got: raw.len(),
        });
    }
    Ok(encode_with_prefix(ED25519_PUB_PREFIX, raw))
}

/// The u-prefixed base64url (no padding) Multikey of a key, the W3C draft's
/// spelling for post-quantum keys.
fn encode_base64url_with_prefix(prefix: [u8; 2], raw: &[u8]) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let mut buf = Vec::with_capacity(2 + raw.len());
    buf.extend_from_slice(&prefix);
    buf.extend_from_slice(raw);
    format!("u{}", URL_SAFE_NO_PAD.encode(buf))
}

/// Encode an ML-DSA public key as a Multikey string: u-prefixed base64url
/// without padding, as the W3C Quantum-Resistant Cryptosuites draft writes it.
/// The level comes from the key's length (1312, 1952 or 2592 bytes) and is
/// written in the header.
pub fn encode_mldsa_public(raw: &[u8]) -> Result<String> {
    let level =
        crate::pq::MlDsaLevel::of_public_len(raw.len()).ok_or(CoreError::InvalidKeyLength {
            expected: crate::pq::MLDSA44_PUBLIC_LEN,
            got: raw.len(),
        })?;
    Ok(encode_base64url_with_prefix(mldsa_pub_prefix(level), raw))
}

/// Encode a 32-byte SLH-DSA-SHA2-128s public key as a Multikey string
/// (u-prefixed base64url without padding, as the W3C Quantum-Resistant
/// Cryptosuites draft writes it).
pub fn encode_slhdsa128_public(raw: &[u8]) -> Result<String> {
    if raw.len() != SLHDSA128_PUBLIC_LEN {
        return Err(CoreError::InvalidKeyLength {
            expected: SLHDSA128_PUBLIC_LEN,
            got: raw.len(),
        });
    }
    Ok(encode_base64url_with_prefix(SLHDSA128_PUB_PREFIX, raw))
}

/// Decode a u-prefixed (base64url, no padding) Multikey body: a
/// post-quantum public key (ML-DSA at any level, or SLH-DSA-SHA2-128s).
fn decode_base64url(body: &str) -> Result<DecodedKey> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let not_pq = || {
        CoreError::InvalidMultikey("a base64url Multikey must be a post-quantum public key".into())
    };
    if body.len() > MAX_BASE64URL_BODY_LEN {
        return Err(not_pq());
    }
    // URL_SAFE_NO_PAD refuses padding and non-canonical trailing bits, so a
    // key has one spelling.
    let decoded = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|e| CoreError::InvalidMultikey(format!("bad base64url: {e}")))?;
    if decoded.len() < 2 {
        return Err(CoreError::InvalidMultikey("too short".into()));
    }
    let prefix = [decoded[0], decoded[1]];
    let (algorithm, expected_len) = match prefix {
        SLHDSA128_PUB_PREFIX => (SLHDSA128, SLHDSA128_PUBLIC_LEN),
        MLDSA44_PUB_PREFIX => ("ML-DSA-44", crate::pq::MLDSA44_PUBLIC_LEN),
        MLDSA65_PUB_PREFIX => ("ML-DSA-65", crate::pq::MLDSA65_PUBLIC_LEN),
        MLDSA87_PUB_PREFIX => ("ML-DSA-87", crate::pq::MLDSA87_PUBLIC_LEN),
        ED25519_PRIV_PREFIX
        | MLDSA44_PRIV_PREFIX
        | MLDSA65_PRIV_PREFIX
        | MLDSA87_PRIV_PREFIX
        | SLHDSA128_PRIV_PREFIX => {
            return Err(CoreError::InvalidMultikey(
                "a private-key codec is not a public key".into(),
            ))
        }
        ED25519_PUB_PREFIX => {
            return Err(CoreError::InvalidMultikey(
                "an Ed25519 Multikey is base58btc (z-prefix)".into(),
            ))
        }
        _ => return Err(not_pq()),
    };
    let raw_key = &decoded[2..];
    if raw_key.len() != expected_len {
        return Err(CoreError::InvalidKeyLength {
            expected: expected_len,
            got: raw_key.len(),
        });
    }
    Ok(DecodedKey {
        algorithm: algorithm.to_string(),
        raw_key: raw_key.to_vec(),
    })
}

/// Decode a Multikey string into algorithm name plus raw key bytes.
pub fn decode(multikey: &str) -> Result<DecodedKey> {
    if let Some(body) = multikey.strip_prefix('u') {
        return decode_base64url(body);
    }
    let body = multikey.strip_prefix('z').ok_or_else(|| {
        CoreError::InvalidMultikey(
            "must use base58btc encoding (z-prefix) for Ed25519, or base64url (u-prefix) for a post-quantum key".into(),
        )
    })?;
    let decoded = decode_base58_bounded(body)?;
    if decoded.len() < 2 {
        return Err(CoreError::InvalidMultikey("too short".into()));
    }
    let prefix = [decoded[0], decoded[1]];
    // Only public-key codecs decode as keys: a private-key codec in a DID or a
    // verification method is refused, never read as if it were a public key.
    let (algorithm, expected_len) = match prefix {
        ED25519_PUB_PREFIX => ("Ed25519", ED25519_PUBLIC_LEN),
        MLDSA44_PUB_PREFIX | MLDSA65_PUB_PREFIX | MLDSA87_PUB_PREFIX | SLHDSA128_PUB_PREFIX => {
            return Err(CoreError::InvalidMultikey(
                REASON_PQ_KEY_NOT_BASE64URL.into(),
            ))
        }
        ED25519_PRIV_PREFIX
        | MLDSA44_PRIV_PREFIX
        | MLDSA65_PRIV_PREFIX
        | MLDSA87_PRIV_PREFIX
        | SLHDSA128_PRIV_PREFIX => {
            return Err(CoreError::InvalidMultikey(
                "a private-key codec is not a public key".into(),
            ))
        }
        _ => {
            return Err(CoreError::UnknownMulticodec(format!(
                "{:02x}{:02x}",
                prefix[0], prefix[1]
            )))
        }
    };
    let raw_key = &decoded[2..];
    if raw_key.len() != expected_len {
        return Err(CoreError::InvalidKeyLength {
            expected: expected_len,
            got: raw_key.len(),
        });
    }
    if algorithm == "Ed25519" {
        // Refuse non-canonical and small-order (weak) keys at decode time.
        crate::keys::strict_verifying_key(raw_key)?;
    }
    Ok(DecodedKey {
        algorithm: algorithm.to_string(),
        raw_key: raw_key.to_vec(),
    })
}

/// Return the algorithm name encoded in a Multikey without exposing raw bytes.
pub fn algorithm_of(multikey: &str) -> Result<String> {
    Ok(decode(multikey)?.algorithm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_roundtrip() {
        let raw = crate::keys::Ed25519KeyPair::from_seed(&[7u8; 32]).public_key();
        let mk = encode_ed25519_public(&raw).unwrap();
        assert!(mk.starts_with("z6Mk"));
        let decoded = decode(&mk).unwrap();
        assert_eq!(decoded.algorithm, "Ed25519");
        assert_eq!(decoded.raw_key, raw);
    }

    #[test]
    fn varint_prefixes_match_the_multicodec_codes() {
        // Decode each prefix back as an unsigned varint and compare with the
        // table code, so the constants cannot drift from the codes.
        for (prefix, code) in [
            (ED25519_PUB_PREFIX, ED25519_PUB_CODEC),
            (ED25519_PRIV_PREFIX, ED25519_PRIV_CODEC),
            (MLDSA44_PUB_PREFIX, MLDSA44_PUB_CODEC),
            (MLDSA44_PRIV_PREFIX, MLDSA44_PRIV_CODEC),
            (MLDSA65_PUB_PREFIX, MLDSA65_PUB_CODEC),
            (MLDSA65_PRIV_PREFIX, MLDSA65_PRIV_CODEC),
            (MLDSA87_PUB_PREFIX, MLDSA87_PUB_CODEC),
            (MLDSA87_PRIV_PREFIX, MLDSA87_PRIV_CODEC),
            (SLHDSA128_PUB_PREFIX, SLHDSA128_PUB_CODEC),
            (SLHDSA128_PRIV_PREFIX, SLHDSA128_PRIV_CODEC),
        ] {
            assert!(prefix[0] & 0x80 != 0 && prefix[1] & 0x80 == 0);
            let back = u16::from(prefix[0] & 0x7f) | (u16::from(prefix[1]) << 7);
            assert_eq!(back, code);
        }
    }

    fn with_prefix(prefix: [u8; 2], raw: &[u8]) -> String {
        encode_with_prefix(prefix, raw)
    }

    fn with_u_prefix(prefix: [u8; 2], raw: &[u8]) -> String {
        encode_base64url_with_prefix(prefix, raw)
    }

    #[test]
    fn private_key_codecs_never_decode_as_keys() {
        let ed = crate::keys::Ed25519KeyPair::from_seed(&[1u8; 32]);
        assert!(decode(&with_prefix(ED25519_PRIV_PREFIX, &ed.seed())).is_err());
        assert!(decode(&with_prefix(MLDSA44_PRIV_PREFIX, &[0u8; 2560])).is_err());
        // The codes that were used before the multicodec table assigned
        // mldsa-44-pub (0x1207 public, 0x1208 private) are no longer read.
        assert!(decode(&with_prefix(
            varint2(0x1207),
            &[0u8; crate::pq::MLDSA44_PUBLIC_LEN]
        ))
        .is_err());
        assert!(decode(&with_prefix(varint2(0x1208), &[0u8; 2560])).is_err());
    }

    #[test]
    fn exact_key_lengths() {
        let ed = crate::keys::Ed25519KeyPair::from_seed(&[1u8; 32]).public_key();
        let mut long = ed.to_vec();
        long.push(0);
        assert!(decode(&with_prefix(ED25519_PUB_PREFIX, &long)).is_err());
        assert!(decode(&with_prefix(ED25519_PUB_PREFIX, &ed[..31])).is_err());
        assert!(decode(&with_u_prefix(MLDSA44_PUB_PREFIX, &[0u8; 1311])).is_err());
        assert!(decode(&with_u_prefix(MLDSA44_PUB_PREFIX, &[0u8; 1313])).is_err());
        assert!(decode(&with_u_prefix(
            MLDSA44_PUB_PREFIX,
            &[0u8; crate::pq::MLDSA44_PUBLIC_LEN]
        ))
        .is_ok());
    }

    #[test]
    fn every_mldsa_level_round_trips_and_a_header_never_names_another_length() {
        use crate::pq::MlDsaLevel;
        for level in MlDsaLevel::ALL {
            let raw = vec![7u8; level.public_len()];
            let mk = encode_mldsa_public(&raw).unwrap();
            assert!(mk.starts_with('u'));
            // The base58btc spelling of the same key is refused, in plain words.
            let old = with_prefix(mldsa_pub_prefix(level), &raw);
            let err = decode(&old).unwrap_err().to_string();
            assert!(err.contains("now written in base64url"), "{err}");
            let decoded = decode(&mk).unwrap();
            assert_eq!(decoded.algorithm, level.name());
            assert_eq!(mldsa_level_of(&decoded.algorithm), Some(level));
            assert_eq!(decoded.raw_key, raw);
            for other in MlDsaLevel::ALL.into_iter().filter(|o| *o != level) {
                // The header of one level on a key of another length.
                let wrong = with_u_prefix(mldsa_pub_prefix(other), &raw);
                assert!(
                    decode(&wrong).is_err(),
                    "{other:?} header on a {level:?} key"
                );
            }
        }
        assert!(encode_mldsa_public(&[0u8; 1313]).is_err());
        assert!(decode(&with_u_prefix(MLDSA65_PRIV_PREFIX, &[0u8; 4032])).is_err());
        assert!(decode(&with_u_prefix(MLDSA87_PRIV_PREFIX, &[0u8; 4896])).is_err());
        // The draft's header bytes for the three ML-DSA levels.
        assert_eq!(MLDSA44_PUB_PREFIX, [0x90, 0x24]);
        assert_eq!(MLDSA65_PUB_PREFIX, [0x91, 0x24]);
        assert_eq!(MLDSA87_PUB_PREFIX, [0x92, 0x24]);
    }

    #[test]
    fn weak_ed25519_keys_refused_at_decode() {
        for hex in crate::keys::tests::SMALL_ORDER_ENCODINGS
            .iter()
            .chain(crate::keys::tests::NON_CANONICAL_ENCODINGS.iter())
        {
            let raw = crate::keys::tests::unhex32(hex);
            let mk = with_prefix(ED25519_PUB_PREFIX, &raw);
            assert!(decode(&mk).is_err(), "{hex} must be refused");
            assert!(crate::keys::did_key_to_ed25519(&format!("did:key:{mk}")).is_err());
        }
    }

    #[test]
    fn slhdsa128_keys_have_one_spelling() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        // The two prefix bytes are the ones the Quantum-Resistant
        // Cryptosuites draft tabulates for SLH-DSA-SHA2-128s.
        assert_eq!(SLHDSA128_PUB_PREFIX, [0xa0, 0x24]);
        assert_eq!(SLHDSA128_PRIV_PREFIX, [0x9d, 0x26]);
        let raw = [7u8; 32];
        let mk = encode_slhdsa128_public(&raw).unwrap();
        assert!(mk.starts_with('u') && mk.len() == 47);
        let decoded = decode(&mk).unwrap();
        assert_eq!(decoded.algorithm, SLHDSA128);
        assert_eq!(decoded.raw_key, raw);
        assert!(encode_slhdsa128_public(&raw[..31]).is_err());
        let u = |prefix: [u8; 2], raw: &[u8]| {
            let mut buf = prefix.to_vec();
            buf.extend_from_slice(raw);
            format!("u{}", URL_SAFE_NO_PAD.encode(buf))
        };
        // The same key under base58btc, a private-key codec, another
        // algorithm under base64url, a wrong length, padding, and a changed
        // trailing bit are all refused.
        assert!(decode(&with_prefix(SLHDSA128_PUB_PREFIX, &raw)).is_err());
        assert!(decode(&u(SLHDSA128_PRIV_PREFIX, &raw)).is_err());
        assert!(decode(&u(SLHDSA128_PRIV_PREFIX, &[0u8; 64])).is_err());
        assert!(decode(&u(ED25519_PUB_PREFIX, &raw)).is_err());
        assert!(decode(&u(SLHDSA128_PUB_PREFIX, &raw[..31])).is_err());
        assert!(decode(&u(SLHDSA128_PUB_PREFIX, &[0u8; 33])).is_err());
        assert!(decode(&format!("{mk}=")).is_err());
        let mut bits = mk.clone().into_bytes();
        let last = bits.len() - 1;
        bits[last] = if bits[last] == b'A' { b'B' } else { b'A' };
        let changed = String::from_utf8(bits).unwrap();
        assert!(decode(&changed).map(|d| d.raw_key != raw).unwrap_or(true));
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(encode_ed25519_public(&[0u8; 31]).is_err());
    }

    #[test]
    fn rejects_non_z_prefix() {
        assert!(decode("Qabc").is_err());
    }

    #[test]
    fn rejects_overlong_base58() {
        // Guards the O(n^2) base58 decode DoS.
        let overlong = "1".repeat(MAX_BASE58_LEN + 1);
        assert!(decode_base58_bounded(&overlong).is_err());
        assert!(decode(&format!("z{overlong}")).is_err());
    }
}
