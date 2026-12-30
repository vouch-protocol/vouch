//! A small reader for certificates (DER), and for the PEM text they come in.
//!
//! It gives what a C2PA identity needs: the certificate's serial number and
//! its public key. It checks every other part too. Everything is strict. A
//! length is written in its shortest form, a number has no extra leading
//! byte, and nothing may follow the certificate. Anything else is refused,
//! and the certificate counts as unknown.

#[allow(unused_imports)]
use crate::prelude::*;

use sha2::{Digest, Sha256};

use crate::rule_text::hex;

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

/// The kind of key a certificate carries. These are the keys a C2PA
/// signature can use; a certificate with any other key is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PublicKey {
    /// An Ed25519 key, 32 bytes.
    Ed25519(Vec<u8>),
    /// An elliptic curve key on a named curve: P-256, P-384 or P-521, told
    /// apart by the size of one coordinate in bytes (32, 48 or 66).
    Ec { coordinate: usize },
    /// An RSA key, with the size of its modulus in bits.
    Rsa { bits: usize },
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

const OID_ED448: &[u8] = &[0x2b, 0x65, 0x71];
/// ecdsa-with-SHA256, -SHA384 and -SHA512 end with 2, 3 and 4.
const OID_ECDSA_WITH: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03];
/// The PKCS #1 numbers: sha256WithRSAEncryption and the others end here.
const OID_PKCS1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
const OID_SHA2: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
const SET: u8 = 0x31;
const BOOLEAN: u8 = 0x01;
const OCTET_STRING: u8 = 0x04;

/// Reads an X.509 certificate. None when it is not one, in strict DER.
///
/// Every part is read, also the parts this code does not use: the names, the
/// dates, the extensions and the signature algorithm. A certificate that a
/// careful reader would refuse is refused here too.
pub(crate) fn certificate(der: &[u8]) -> Option<Certificate> {
    certificate_with(der, false)
}

/// Whether `der` is a certificate in strict DER, signed with any well-formed
/// algorithm and holding a key of any kind, for a caller that has its own list
/// of accepted ones and names what it refuses.
pub(crate) fn well_formed(der: &[u8]) -> bool {
    certificate_with(der, true).is_some()
}

fn certificate_with(der: &[u8], any_kind: bool) -> Option<Certificate> {
    let outer = only(der, SEQUENCE)?;
    let parts = elements(outer.content)?;
    let [tbs, algorithm, signature] = parts.as_slice() else {
        return None;
    };
    if tbs.tag != SEQUENCE || algorithm.tag != SEQUENCE || signature.tag != BIT_STRING {
        return None;
    }
    let accepted = if any_kind {
        algorithm_identifier(algorithm).is_some_and(|(oid, _)| oid_ok(oid))
    } else {
        signature_algorithm_ok(algorithm)
    };
    if !accepted {
        return None;
    }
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
    // The serial number: above zero, and at most 20 bytes.
    let serial = fields.next()?;
    positive_integer(serial)?;
    let size = serial.content.len() - usize::from(serial.content[0] == 0);
    if serial.content == [0] || size > 20 {
        return None;
    }
    // The algorithm inside must be the one outside, byte for byte.
    let signed_with = fields.next()?;
    if signed_with.tag != SEQUENCE || signed_with.content != algorithm.content {
        return None;
    }
    let issuer = fields.next()?;
    let validity = fields.next()?;
    let subject = fields.next()?;
    let key_info = fields.next()?;
    if !name_ok(issuer) || !name_ok(subject) || validity.tag != SEQUENCE {
        return None;
    }
    let times = elements(validity.content)?;
    if times.len() != 2 || !times.iter().all(time_ok) {
        return None;
    }
    // The optional parts, each at most once and in this order.
    let mut last = 0u8;
    for field in fields {
        let (order, ok) = match field.tag {
            0x81 => (1, bit_string_ok(field.content)),
            0x82 => (2, bit_string_ok(field.content)),
            0xa3 => (3, extensions_ok(field)),
            _ => return None,
        };
        if order <= last || !ok {
            return None;
        }
        last = order;
    }
    Some(Certificate {
        serial: decimal(serial.content),
        key: match public_key(key_info) {
            Some(key) => key,
            // Only `well_formed` gets here, and it gives no key to anyone.
            None if any_kind && any_key_info(key_info) => PublicKey::Rsa { bits: 0 },
            None => return None,
        },
    })
}

/// An object identifier written the DER way: each number in base 128, with
/// no empty leading byte, and the last byte ending a number. A number of
/// more than 63 bits, or more than 63 bytes in all, is refused.
fn oid_ok(content: &[u8]) -> bool {
    if content.is_empty() || content.len() > 63 {
        return false;
    }
    let mut at_start = true;
    let mut length = 0;
    for &byte in content {
        if at_start && byte == 0x80 {
            return false;
        }
        length += 1;
        if length > 9 {
            return false;
        }
        at_start = byte & 0x80 == 0;
        if at_start {
            length = 0;
        }
    }
    at_start
}

/// The signature algorithms a certificate may be signed with here, each with
/// its parameters written the one usual way.
fn signature_algorithm_ok(tlv: &Tlv<'_>) -> bool {
    let Some((oid, params)) = algorithm_identifier(tlv) else {
        return false;
    };
    if !oid_ok(oid) {
        return false;
    }
    let is_null = |p: Option<Tlv<'_>>| p.is_some_and(|p| p.tag == NULL && p.content.is_empty());
    if oid == OID_ED25519 || oid == OID_ED448 {
        return params.is_none();
    }
    if let Some(last) = oid.strip_prefix(OID_ECDSA_WITH) {
        return matches!(last, [2..=4]) && params.is_none();
    }
    match oid.strip_prefix(OID_PKCS1) {
        // sha256WithRSAEncryption, sha384... and sha512...
        Some([0x0b..=0x0d]) => is_null(params),
        // RSASSA-PSS
        Some([0x0a]) => params.is_some_and(|p| pss_params_ok(&p)),
        _ => false,
    }
}

/// The parameters of an RSASSA-PSS signature, in the one form for SHA-256,
/// SHA-384 or SHA-512: that hash, MGF1 with the same hash, and a salt as long
/// as the hash.
pub(crate) fn pss_params_ok(params: &Tlv<'_>) -> bool {
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, content.len() as u8];
        out.extend_from_slice(content);
        out
    }
    if params.tag != SEQUENCE {
        return false;
    }
    [(1u8, 32u8), (2, 48), (3, 64)]
        .iter()
        .any(|&(number, salt)| {
            let mut hash_oid = OID_SHA2.to_vec();
            hash_oid.push(number);
            let hash = tlv(SEQUENCE, &[tlv(OID, &hash_oid), tlv(NULL, &[])].concat());
            let mut mgf1 = OID_PKCS1.to_vec();
            mgf1.push(0x08);
            let mask = tlv(SEQUENCE, &[tlv(OID, &mgf1), hash.clone()].concat());
            let expected = [
                tlv(0xa0, &hash),
                tlv(0xa1, &mask),
                tlv(0xa2, &tlv(INTEGER, &[salt])),
            ]
            .concat();
            params.content == expected.as_slice()
        })
}

/// The bytes of one element, as they were written.
fn encoded(tlv: &Tlv<'_>) -> Vec<u8> {
    let n = tlv.content.len();
    let mut out = vec![tlv.tag];
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes = (n as u32).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (4 - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(tlv.content);
    out
}

/// A name: a list of sets, each with one or more pairs of a type and a text,
/// in DER order.
fn name_ok(tlv: &Tlv<'_>) -> bool {
    if tlv.tag != SEQUENCE {
        return false;
    }
    let Some(sets) = elements(tlv.content) else {
        return false;
    };
    sets.iter().all(|set| {
        let Some(pairs) = elements(set.content) else {
            return false;
        };
        set.tag == SET
            && !pairs.is_empty()
            && pairs.iter().all(pair_ok)
            && pairs.windows(2).all(|w| encoded(&w[0]) < encoded(&w[1]))
    })
}

fn pair_ok(pair: &Tlv<'_>) -> bool {
    if pair.tag != SEQUENCE {
        return false;
    }
    match elements(pair.content).as_deref() {
        Some([oid, value]) => oid.tag == OID && oid_ok(oid.content) && text_ok(value),
        _ => false,
    }
}

/// A text value of a name, in one of the string types, with only the
/// characters that type allows.
fn text_ok(value: &Tlv<'_>) -> bool {
    let c = value.content;
    match value.tag {
        // UTF8String
        0x0c => core::str::from_utf8(c).is_ok(),
        // PrintableString
        0x13 => c
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b" '()+,-./:=?".contains(b)),
        // NumericString
        0x12 => c.iter().all(|b| b.is_ascii_digit() || *b == b' '),
        // TeletexString
        0x14 => true,
        // IA5String
        0x16 => c.is_ascii(),
        // VisibleString
        0x1a => c.iter().all(|b| (0x20..0x7f).contains(b)),
        // UniversalString: UTF-32, big end first
        0x1c => {
            c.len().is_multiple_of(4)
                && c.chunks(4)
                    .all(|q| char::from_u32(u32::from_be_bytes([q[0], q[1], q[2], q[3]])).is_some())
        }
        // BMPString: UTF-16, big end first
        0x1e => {
            c.len().is_multiple_of(2)
                && char::decode_utf16(c.chunks(2).map(|p| u16::from_be_bytes([p[0], p[1]])))
                    .all(|r| r.is_ok())
        }
        _ => false,
    }
}

/// A date: UTCTime as YYMMDDHHMMSSZ or GeneralizedTime as YYYYMMDDHHMMSSZ,
/// with a real month, day, hour, minute and second.
fn time_ok(tlv: &Tlv<'_>) -> bool {
    let number = |s: &[u8]| {
        s.iter().try_fold(0u32, |acc, b| {
            b.is_ascii_digit().then(|| acc * 10 + u32::from(b - b'0'))
        })
    };
    let c = tlv.content;
    let (year, rest) = match (tlv.tag, c.len()) {
        (UTC_TIME, 13) => match number(&c[..2]) {
            Some(y) if y >= 50 => (1900 + y, &c[2..]),
            Some(y) => (2000 + y, &c[2..]),
            None => return false,
        },
        (GENERALIZED_TIME, 15) => match number(&c[..4]) {
            Some(y) => (y, &c[4..]),
            None => return false,
        },
        _ => return false,
    };
    if rest[10] != b'Z' {
        return false;
    }
    let two = |at: usize| number(&rest[at..at + 2]);
    let (Some(month), Some(day), Some(hour), Some(minute), Some(second)) =
        (two(0), two(2), two(4), two(6), two(8))
    else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&day) && hour < 24 && minute < 60 && second < 60
}

/// A BIT STRING's content: the count of unused bits (0 to 7), then the
/// bits, with the unused ones zero.
fn bit_string_ok(content: &[u8]) -> bool {
    match content.split_first() {
        Some((0, _)) => true,
        Some((&unused, bits)) if unused < 8 => bits
            .last()
            .is_some_and(|last| last & ((1u8 << unused) - 1) == 0),
        _ => false,
    }
}

/// The extensions: one list, not empty, each extension an identifier, a
/// "critical" flag written only when it is true, and the value. No
/// identifier twice.
fn extensions_ok(wrapper: &Tlv<'_>) -> bool {
    let Some(list) = only(wrapper.content, SEQUENCE) else {
        return false;
    };
    let Some(items) = elements(list.content) else {
        return false;
    };
    let mut seen: Vec<&[u8]> = Vec::new();
    for item in &items {
        let Some(parts) = (item.tag == SEQUENCE)
            .then(|| elements(item.content))
            .flatten()
        else {
            return false;
        };
        let (oid, value) = match parts.as_slice() {
            [oid, value] => (oid, value),
            [oid, critical, value] if critical.tag == BOOLEAN && critical.content == [0xff] => {
                (oid, value)
            }
            _ => return false,
        };
        if oid.tag != OID || !oid_ok(oid.content) || value.tag != OCTET_STRING {
            return false;
        }
        if seen.contains(&oid.content) {
            return false;
        }
        seen.push(oid.content);
    }
    !items.is_empty()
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

/// A SubjectPublicKeyInfo of any kind: an algorithm and a whole number of bytes.
fn any_key_info(info: &Tlv<'_>) -> bool {
    info.tag == SEQUENCE
        && matches!(elements(info.content).as_deref(), Some([algorithm, key])
            if algorithm.tag == SEQUENCE
                && algorithm_identifier(algorithm).is_some()
                && bit_string(key).is_some())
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
            _ => return None,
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
    None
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

/// The certificates in PEM text, in order, as DER. Text around the blocks is
/// allowed and left alone, and so are blocks of other kinds, which are never
/// decoded. Each block must be well formed, and each certificate must read;
/// one that does not makes the whole text refused. A private key block is
/// refused too: a chain is for certificates.
///
/// Errors: the reason, in plain words.
pub(crate) fn pem_certificates(text: &[u8]) -> core::result::Result<Vec<Vec<u8>>, String> {
    pem_certificates_with(text, |der| certificate(der).is_some())
}

/// [`pem_certificates`] for a caller with its own list of accepted algorithms:
/// each certificate only has to be [`well_formed`].
pub(crate) fn pem_certificates_any_kind(text: &[u8]) -> core::result::Result<Vec<Vec<u8>>, String> {
    pem_certificates_with(text, well_formed)
}

fn pem_certificates_with(
    text: &[u8],
    reads: fn(&[u8]) -> bool,
) -> core::result::Result<Vec<Vec<u8>>, String> {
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
        if label
            .windows(b"PRIVATE KEY".len())
            .any(|w| w == b"PRIVATE KEY")
        {
            return Err(
                "the certificate chain holds a private key; give the certificates only".into(),
            );
        }
        pos = end_label_end + DASHES.len();
        if label != b"CERTIFICATE" && label != b"X509 CERTIFICATE" {
            // Any other block is left alone, and never decoded.
            continue;
        }
        let body: Vec<u8> = text[body_at..end_at]
            .iter()
            .copied()
            .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .collect();
        let der = STANDARD
            .decode(&body)
            .map_err(|_| String::from("a PEM block is not base64"))?;
        if !reads(&der) {
            return Err("a PEM certificate cannot be read".into());
        }
        out.push(der);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_chain_with_a_private_key_is_refused() {
        for label in ["PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY"] {
            let text = format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n");
            let refused = pem_certificates(text.as_bytes()).unwrap_err();
            assert!(refused.contains("private key"), "{label}: {refused}");
        }
        // Other blocks are left alone and never decoded, even when they are
        // not base64.
        let text = "-----BEGIN PUBLIC KEY-----\n!!!\n-----END PUBLIC KEY-----\n";
        assert_eq!(
            pem_certificates(text.as_bytes()).unwrap(),
            Vec::<Vec<u8>>::new()
        );
    }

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

    fn tlv(tag: u8, content: &[u8]) -> Tlv<'_> {
        Tlv { tag, content }
    }

    #[test]
    fn dates_must_be_real() {
        assert!(time_ok(&tlv(UTC_TIME, b"260101000000Z")));
        assert!(time_ok(&tlv(UTC_TIME, b"240229235959Z")));
        assert!(!time_ok(&tlv(UTC_TIME, b"250229000000Z")));
        assert!(!time_ok(&tlv(UTC_TIME, b"261301000000Z")));
        assert!(!time_ok(&tlv(UTC_TIME, b"260100000000Z")));
        assert!(!time_ok(&tlv(UTC_TIME, b"260101240000Z")));
        assert!(!time_ok(&tlv(UTC_TIME, b"26010100000aZ")));
        assert!(!time_ok(&tlv(UTC_TIME, b"260101000000+")));
        assert!(!time_ok(&tlv(UTC_TIME, b"2601010000Z")));
        assert!(time_ok(&tlv(GENERALIZED_TIME, b"20500101000000Z")));
        assert!(!time_ok(&tlv(GENERALIZED_TIME, b"19000229000000Z")));
        assert!(!time_ok(&tlv(GENERALIZED_TIME, b"20500101000000.5Z")));
    }

    #[test]
    fn identifiers_and_bits_are_strict() {
        assert!(oid_ok(OID_ED25519));
        assert!(!oid_ok(&[]));
        assert!(!oid_ok(&[0x2b, 0x80, 0x01]));
        assert!(!oid_ok(&[0x2b, 0x81]));
        assert!(!oid_ok(&[0xff; 10]));
        assert!(bit_string_ok(&[0, 1, 2]));
        assert!(bit_string_ok(&[3, 0xf8]));
        assert!(!bit_string_ok(&[3, 0xf9]));
        assert!(!bit_string_ok(&[1]));
        assert!(!bit_string_ok(&[8, 0]));
        assert!(!bit_string_ok(&[]));
    }

    #[test]
    fn names_keep_der_order_and_real_text() {
        let pair = |text: &[u8]| {
            let mut v = vec![
                0x30,
                (text.len() + 7) as u8,
                0x06,
                0x03,
                0x55,
                0x04,
                0x03,
                0x13,
            ];
            v.push(text.len() as u8);
            v.extend_from_slice(text);
            v
        };
        let set = |pairs: &[Vec<u8>]| {
            let body = pairs.concat();
            [vec![0x31, body.len() as u8], body].concat()
        };
        let name = |sets: &[Vec<u8>]| sets.concat();
        assert!(name_ok(&tlv(SEQUENCE, &name(&[set(&[pair(b"a")])]))));
        assert!(name_ok(&tlv(
            SEQUENCE,
            &name(&[set(&[pair(b"a"), pair(b"b")])])
        )));
        assert!(!name_ok(&tlv(
            SEQUENCE,
            &name(&[set(&[pair(b"b"), pair(b"a")])])
        )));
        assert!(!name_ok(&tlv(SEQUENCE, &name(&[set(&[pair(b"a*")])]))));
        assert!(!name_ok(&tlv(SEQUENCE, &name(&[set(&[])]))));
        assert!(name_ok(&tlv(SEQUENCE, &[])));
    }

    #[test]
    fn extensions_are_strict() {
        let wrap = |items: &[u8]| {
            let list = [vec![0x30, items.len() as u8], items.to_vec()].concat();
            [vec![0xa3, list.len() as u8], list].concat()
        };
        let ext = |critical: &[u8], value: &[u8]| {
            let body = [&[0x06, 0x03, 0x55, 0x1d, 0x13][..], critical, value].concat();
            [vec![0x30, body.len() as u8], body].concat()
        };
        let ok = |bytes: Vec<u8>| extensions_ok(&element(&bytes).unwrap().0);
        assert!(ok(wrap(&ext(&[], &[0x04, 0x00]))));
        assert!(ok(wrap(&ext(&[0x01, 0x01, 0xff], &[0x04, 0x00]))));
        assert!(!ok(wrap(&ext(&[0x01, 0x01, 0x00], &[0x04, 0x00]))));
        assert!(!ok(wrap(&ext(&[], &[0x05, 0x00]))));
        assert!(!ok(wrap(
            &[ext(&[], &[0x04, 0x00]), ext(&[], &[0x04, 0x00])].concat()
        )));
        assert!(!ok(wrap(&[])));
    }
}
