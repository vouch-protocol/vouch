//! A small reader for certificates (DER), and for the PEM text they come in.
//!
//! It reads only what a C2PA identity needs: the certificate's serial number
//! and its public key. Everything is strict. A length is written in its
//! shortest form, a number has no extra leading byte, and nothing may follow
//! the certificate. Anything else is refused, and the certificate counts as
//! unknown.

#[allow(unused_imports)]
use crate::prelude::*;

use sha2::{Digest, Sha256};

/// One DER element: its tag and its content.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) content: &'a [u8],
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;
const NULL: u8 = 0x05;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;

/// Reads one element from the start of `input`. Gives the element and what
/// comes after it.
pub(crate) fn element(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    // The long tag form (low five bits all set) never appears in a certificate.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        // 0x80 is the open length, which DER does not allow.
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (bytes, rest) = rest.split_at(count);
        if bytes[0] == 0 {
            return None;
        }
        let len = bytes
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        // The short form must be used when it fits.
        if len < 0x80 {
            return None;
        }
        (len, rest)
    };
    if rest.len() < len {
        return None;
    }
    let (content, rest) = rest.split_at(len);
    Some((Tlv { tag, content }, rest))
}

/// The elements laid end to end in `input`, every byte used.
fn elements(mut input: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (tlv, rest) = element(input)?;
        out.push(tlv);
        input = rest;
    }
    Some(out)
}

/// The one element that fills `input` exactly, with tag `tag`.
fn only(input: &[u8], tag: u8) -> Option<Tlv<'_>> {
    match element(input)? {
        (tlv, []) if tlv.tag == tag => Some(tlv),
        _ => None,
    }
}

/// A positive INTEGER in its shortest form.
fn positive_integer(tlv: &Tlv<'_>) -> Option<()> {
    let c = tlv.content;
    if tlv.tag != INTEGER || c.is_empty() || c[0] & 0x80 != 0 {
        return None;
    }
    if c.len() > 1 && c[0] == 0 && c[1] & 0x80 == 0 {
        return None;
    }
    Some(())
}

/// The kind of key a certificate carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PublicKey {
    /// An Ed25519 key, 32 bytes.
    Ed25519(Vec<u8>),
    /// An elliptic curve key on a named curve: P-256, P-384 or P-521, told
    /// apart by the size of one coordinate in bytes (32, 48 or 66).
    Ec { coordinate: usize },
    /// An RSA key, with the size of its modulus in bits.
    Rsa { bits: usize },
    /// Any other key.
    Other,
}

/// What a certificate says that a C2PA identity uses.
#[derive(Debug, Clone)]
pub(crate) struct Certificate {
    /// The serial number, as a decimal number.
    pub(crate) serial: String,
    /// The public key.
    pub(crate) key: PublicKey,
}

const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

/// Reads an X.509 certificate. None when it is not one, in strict DER.
pub(crate) fn certificate(der: &[u8]) -> Option<Certificate> {
    let outer = only(der, SEQUENCE)?;
    let parts = elements(outer.content)?;
    let [tbs, algorithm, signature] = parts.as_slice() else {
        return None;
    };
    if tbs.tag != SEQUENCE || algorithm.tag != SEQUENCE || signature.tag != BIT_STRING {
        return None;
    }
    algorithm_identifier(algorithm)?;
    bit_string(signature)?;

    let fields = elements(tbs.content)?;
    let mut fields = fields.iter().peekable();
    // The version: left out for version 1, else written as 2 (version 3).
    if let Some(version) = fields.next_if(|f| f.tag == 0xa0) {
        let number = only(version.content, INTEGER)?;
        if number.content != [2] {
            return None;
        }
    }
    let serial = fields.next()?;
    positive_integer(serial)?;
    let signed_with = fields.next()?;
    if signed_with.tag != SEQUENCE {
        return None;
    }
    algorithm_identifier(signed_with)?;
    let issuer = fields.next()?;
    let validity = fields.next()?;
    let subject = fields.next()?;
    let key_info = fields.next()?;
    if issuer.tag != SEQUENCE || subject.tag != SEQUENCE || validity.tag != SEQUENCE {
        return None;
    }
    let times = elements(validity.content)?;
    let time = |t: &Tlv<'_>| t.tag == UTC_TIME || t.tag == GENERALIZED_TIME;
    if times.len() != 2 || !times.iter().all(time) {
        return None;
    }
    // The optional parts, each at most once and in this order.
    let mut last = 0u8;
    for field in fields {
        let order = match field.tag {
            0x81 => 1,
            0x82 => 2,
            0xa3 => 3,
            _ => return None,
        };
        if order <= last {
            return None;
        }
        last = order;
    }
    Some(Certificate {
        serial: decimal(serial.content),
        key: public_key(key_info)?,
    })
}

/// An AlgorithmIdentifier: an OID, then at most one more element.
fn algorithm_identifier<'a>(tlv: &Tlv<'a>) -> Option<(&'a [u8], Option<Tlv<'a>>)> {
    let parts = elements(tlv.content)?;
    match parts.as_slice() {
        [oid] if oid.tag == OID && !oid.content.is_empty() => Some((oid.content, None)),
        [oid, params] if oid.tag == OID && !oid.content.is_empty() => {
            Some((oid.content, Some(*params)))
        }
        _ => None,
    }
}

/// The bytes of a BIT STRING that uses whole bytes.
fn bit_string<'a>(tlv: &Tlv<'a>) -> Option<&'a [u8]> {
    match tlv.content.split_first() {
        Some((0, bits)) if tlv.tag == BIT_STRING => Some(bits),
        _ => None,
    }
}

fn public_key(info: &Tlv<'_>) -> Option<PublicKey> {
    if info.tag != SEQUENCE {
        return None;
    }
    let parts = elements(info.content)?;
    let [algorithm, key] = parts.as_slice() else {
        return None;
    };
    if algorithm.tag != SEQUENCE {
        return None;
    }
    let (oid, params) = algorithm_identifier(algorithm)?;
    let key = bit_string(key)?;
    if oid == OID_ED25519 {
        return match (params, key.len()) {
            (None, 32) => Some(PublicKey::Ed25519(key.to_vec())),
            _ => None,
        };
    }
    if oid == OID_EC_PUBLIC_KEY {
        let curve = params.filter(|p| p.tag == OID)?;
        let coordinate = match curve.content {
            c if c == OID_P256 => 32,
            c if c == OID_P384 => 48,
            c if c == OID_P521 => 66,
            _ => return Some(PublicKey::Other),
        };
        let fits = match key.first() {
            Some(4) => key.len() == 1 + 2 * coordinate,
            Some(2 | 3) => key.len() == 1 + coordinate,
            _ => false,
        };
        return fits.then_some(PublicKey::Ec { coordinate });
    }
    if oid == OID_RSA {
        if params.is_some_and(|p| p.tag != NULL || !p.content.is_empty()) {
            return None;
        }
        let rsa = only(key, SEQUENCE)?;
        let numbers = elements(rsa.content)?;
        let [modulus, exponent] = numbers.as_slice() else {
            return None;
        };
        positive_integer(modulus)?;
        positive_integer(exponent)?;
        let m = modulus.content;
        let m = if m[0] == 0 { &m[1..] } else { m };
        let bits = match m.first() {
            Some(top) => (m.len() - 1) * 8 + (8 - top.leading_zeros() as usize),
            None => 0,
        };
        return Some(PublicKey::Rsa { bits });
    }
    Some(PublicKey::Other)
}

/// A positive big-endian number written in decimal digits.
fn decimal(bytes: &[u8]) -> String {
    let mut number: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
    let mut digits = Vec::new();
    while !number.is_empty() {
        let mut rest = 0u32;
        for byte in number.iter_mut() {
            let value = (rest << 8) | u32::from(*byte);
            *byte = (value / 10) as u8;
            rest = value % 10;
        }
        digits.push(b'0' + rest as u8);
        let zeros = number.iter().take_while(|b| **b == 0).count();
        number.drain(..zeros);
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

/// `"sha256:<hex>"` of a certificate's DER bytes.
pub(crate) fn fingerprint(der: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(der)))
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

/// The certificates in PEM text, in order, as DER. Text around the blocks is
/// allowed and left alone. Each block must be well formed, and each
/// certificate must read; one that does not makes the whole text refused.
///
/// Errors: the reason, in plain words.
pub(crate) fn pem_certificates(text: &[u8]) -> core::result::Result<Vec<Vec<u8>>, String> {
    use base64::{engine::general_purpose::STANDARD, Engine};

    const BEGIN: &[u8] = b"-----BEGIN ";
    const END: &[u8] = b"-----END ";
    const DASHES: &[u8] = b"-----";
    let find = |hay: &[u8], needle: &[u8], from: usize| {
        hay.get(from..)?
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|at| at + from)
    };
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(start) = find(text, BEGIN, pos) {
        let label_at = start + BEGIN.len();
        let label_end = find(text, DASHES, label_at).ok_or("a PEM block is not closed")?;
        let label = &text[label_at..label_end];
        let body_at = label_end + DASHES.len();
        let end_at = find(text, END, body_at).ok_or("a PEM block is not closed")?;
        let end_label_at = end_at + END.len();
        let end_label_end = find(text, DASHES, end_label_at).ok_or("a PEM block is not closed")?;
        if &text[end_label_at..end_label_end] != label {
            return Err("a PEM block ends with another label than it starts with".into());
        }
        let body: Vec<u8> = text[body_at..end_at]
            .iter()
            .copied()
            .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .collect();
        let der = STANDARD
            .decode(&body)
            .map_err(|_| String::from("a PEM block is not base64"))?;
        if label == b"CERTIFICATE" || label == b"X509 CERTIFICATE" {
            if certificate(&der).is_none() {
                return Err("a PEM certificate cannot be read".into());
            }
            out.push(der);
        }
        pos = end_label_end + DASHES.len();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_matches_hand_values() {
        assert_eq!(decimal(&[0]), "0");
        assert_eq!(decimal(&[1]), "1");
        assert_eq!(decimal(&[0x01, 0x00]), "256");
        assert_eq!(decimal(&[0x00, 0xff]), "255");
        assert_eq!(decimal(&[0xff; 8]), "18446744073709551615");
    }

    #[test]
    fn lengths_must_be_shortest() {
        assert!(element(&[0x04, 0x81, 0x01, 0x00]).is_none());
        assert!(element(&[0x04, 0x80]).is_none());
        assert!(element(&[0x04, 0x82, 0x00, 0x80]).is_none());
        assert!(element(&[0x04, 0x01]).is_none());
        assert!(element(&[0x04, 0x01, 0x07]).is_some());
    }

    #[test]
    fn integers_must_be_shortest_and_positive() {
        let int = |c: &'static [u8]| Tlv {
            tag: INTEGER,
            content: c,
        };
        assert!(positive_integer(&int(&[0x01])).is_some());
        assert!(positive_integer(&int(&[0x00, 0x80])).is_some());
        assert!(positive_integer(&int(&[0x00, 0x01])).is_none());
        assert!(positive_integer(&int(&[0x80])).is_none());
        assert!(positive_integer(&int(&[])).is_none());
    }
}
