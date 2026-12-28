//! The caller's workspace (SPIFFE ID), read from the TLS client certificate it
//! showed. This mirrors `PeerCertificate` in the Python reference
//! (`vouch/identity/spiffe.py`).
//!
//! The rules, all of them refusals:
//!
//! - The certificate comes from the TLS connection, never from a header.
//! - It has exactly one URI subject alternative name, a SPIFFE ID with a path.
//! - It is no CA, its key may sign, and it may sign no certificates.
//! - It is inside its validity window.
//! - It chains to a certificate authority of the trust domain its own SPIFFE
//!   ID names. So the authority of another trust domain cannot mint IDs for
//!   this one.
//! - Every certificate on the way, the leaf and the authorities alike, has an
//!   ECDSA P-256 or P-384 key or an RSA key of 2048 to 16384 bits, and is
//!   signed with ECDSA and SHA-256 or SHA-384, or with RSA (PKCS #1 v1.5 or
//!   PSS) and SHA-256, SHA-384 or SHA-512. ML-DSA-44, -65 and -87 count too, as
//!   RFC 9881 writes them in a certificate. Anything else is named and refused.
//!
//! This module reads no file, clock or network. The host hands over the time
//! and answers "did this key sign these bytes". A host with no crypto library
//! of its own asks for the built-in check instead, and is then asked nothing.
//! ML-DSA signatures are always checked here, since few hosts can. Every round starts again from the certificates
//! with all the answers so far, so the last round decides alone. Each answer
//! names the question it answers, so an answer that lands on another question
//! refuses the certificate.

#[allow(unused_imports)]
use crate::prelude::*;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::der::{self, element, Tlv};
use crate::error::{CoreError, Result};
use crate::rule_request::object;
use crate::spiffe_binding::workload_domain;

const REASON_UNAVAILABLE: &str = "svid_unavailable";
const REASON_MALFORMED: &str = "svid_malformed";
const REASON_EXPIRED: &str = "svid_expired";
const REASON_NOT_YET_VALID: &str = "svid_not_yet_valid";
const REASON_UNTRUSTED: &str = "svid_untrusted";
const REASON_TRUST_DOMAIN: &str = "trust_domain_not_accepted";

/// The most intermediates one path may hold.
const MAX_DEPTH: usize = 8;
/// The most certificates kept for one trust domain for a resumed connection.
const MAX_BETWEEN: usize = 32;
/// The most signature checks one search may cost.
const MAX_SIGNATURE_CHECKS: usize = 64;
/// The most certificates a chain or a bundle may hold.
const MAX_CERTIFICATES: usize = 64;

/// Key types, curves and signature algorithms, by object identifier.
const OID_EC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
const OID_ED448: &[u8] = &[0x2b, 0x65, 0x71];
const OID_ECDSA: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04];
const OID_PKCS1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];
/// id-ml-dsa-44, -65 and -87 and their pre-hashed (HashML-DSA) forms are
/// numbers 17 to 19 and 32 to 34 under NIST's sigAlgs, 2.16.840.1.101.3.4.3.
const OID_NIST_SIG: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03];
/// NIST's hash algorithms, 2.16.840.1.101.3.4.2: SHA-256 is 1, SHA-384 2,
/// SHA-512 3 and SHA-224 4.
const OID_SHA2: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02];
/// SHA-1, 1.3.14.3.2.26.
const OID_SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];
/// The smallest and largest RSA keys accepted, in bits.
const RSA_BITS: core::ops::RangeInclusive<usize> = 2048..=16384;

const SEQUENCE: u8 = 0x30;
const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;
const NULL: u8 = 0x05;
const UTC_TIME: u8 = 0x17;

const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x1e];
const OID_AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 0x23];
const OID_SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];

// GeneralName tags.
const NAME_EMAIL: u8 = 0x81;
const NAME_DNS: u8 = 0x82;
const NAME_URI: u8 = 0x86;
const NAME_IP: u8 = 0x87;

const DIGITAL_SIGNATURE: u16 = 1 << 0;
const KEY_CERT_SIGN: u16 = 1 << 5;
const CRL_SIGN: u16 = 1 << 6;
/// keyEncipherment, dataEncipherment, keyAgreement, encipherOnly and
/// decipherOnly: RFC 9881 says an ML-DSA certificate must not have them.
const ENCRYPTION_USAGES: u16 = 1 << 2 | 1 << 3 | 1 << 4 | 1 << 7 | 1 << 8;

/// One name of a subject alternative name list or a subtree.
struct Name {
    tag: u8,
    value: Vec<u8>,
}

#[derive(Default)]
struct Subtrees {
    permitted: Vec<Name>,
    excluded: Vec<Name>,
}

struct Cert {
    raw: Vec<u8>,
    tbs: Vec<u8>,
    /// The signature algorithm as the host names it, or in plain words the
    /// one that is not accepted.
    algorithm: core::result::Result<&'static str, String>,
    signature: Vec<u8>,
    issuer: Vec<u8>,
    subject: Vec<u8>,
    spki: Vec<u8>,
    not_before: i64,
    not_after: i64,
    names: Vec<Name>,
    has_san: bool,
    /// (is a CA, path length), when BasicConstraints is there.
    basic: Option<(bool, Option<u64>)>,
    usage: Option<u16>,
    constraints: Option<(Subtrees, bool)>,
    unhandled_critical: bool,
}

/// The whole encoding of the next element, the element itself, and the rest.
fn take<'a>(input: &'a [u8]) -> Option<(&'a [u8], Tlv<'a>, &'a [u8])> {
    let (tlv, rest) = element(input)?;
    Some((&input[..input.len() - rest.len()], tlv, rest))
}

fn parts(mut input: &[u8]) -> Option<Vec<(&[u8], Tlv<'_>)>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (raw, tlv, rest) = take(input)?;
        out.push((raw, tlv));
        input = rest;
    }
    Some(out)
}

fn only(input: &[u8], tag: u8) -> Option<Tlv<'_>> {
    match element(input)? {
        (tlv, []) if tlv.tag == tag => Some(tlv),
        _ => None,
    }
}

/// Days from 1970-01-01 of a date in the proleptic Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let of_era = year - era * 400;
    let of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Seconds since 1970 of a certificate date. [`der::certificate`] already
/// refused a date that is not written the DER way.
fn seconds(tlv: &Tlv<'_>) -> Option<i64> {
    let c = tlv.content;
    let digits = |s: &[u8]| {
        s.iter().try_fold(0i64, |n, b| {
            b.is_ascii_digit().then(|| n * 10 + i64::from(b - b'0'))
        })
    };
    let (year, rest) = if tlv.tag == UTC_TIME {
        let y = digits(c.get(..2)?)?;
        (if y >= 50 { 1900 + y } else { 2000 + y }, c.get(2..)?)
    } else {
        (digits(c.get(..4)?)?, c.get(4..)?)
    };
    let two = |at: usize| digits(rest.get(at..at + 2)?);
    Some(days_from_civil(year, two(0)?, two(2)?) * 86_400 + two(4)? * 3600 + two(6)? * 60 + two(8)?)
}

/// An object identifier in its dotted form.
fn dotted(oid: &[u8]) -> String {
    let mut numbers = Vec::new();
    let mut value = 0u64;
    for &byte in oid {
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            if numbers.is_empty() {
                let first = (value / 40).min(2);
                numbers.push(first);
                value -= first * 40;
            }
            numbers.push(value);
            value = 0;
        }
    }
    numbers
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// The signature algorithm a certificate is signed with, as the host names it.
/// `Err` names one that is not accepted. None when it cannot be read.
fn algorithm_name(algorithm: &Tlv<'_>) -> Option<core::result::Result<&'static str, String>> {
    let items = parts(algorithm.content)?;
    let oid = items.first()?.1;
    if oid.tag != OID {
        return None;
    }
    let oid = oid.content;
    if let Some(&[number @ (17..=19 | 32..=34)]) = oid.strip_prefix(OID_NIST_SIG) {
        // RFC 9881: pure ML-DSA only, with no parameters.
        return Some(match number {
            _ if number > 19 => Err("a pre-hashed ML-DSA (HashML-DSA) signature".to_string()),
            _ if items.len() != 1 => Err("an ML-DSA signature with parameters".to_string()),
            17 => Ok("ml-dsa-44"),
            18 => Ok("ml-dsa-65"),
            _ => Ok("ml-dsa-87"),
        });
    }
    if oid == OID_ED25519 {
        return Some(Err("an Ed25519 signature".to_string()));
    }
    if oid == OID_ED448 {
        return Some(Err("an Ed448 signature".to_string()));
    }
    // ECDSA and PKCS #1 v1.5 take no parameters, or NULL. Anything else is
    // not a certificate, as other readers say too.
    let is_ecdsa = oid.strip_prefix(OID_ECDSA).is_some();
    let pkcs1 = oid.strip_prefix(OID_PKCS1);
    if is_ecdsa || pkcs1.is_some_and(|last| last != [0x0a]) {
        match items.as_slice() {
            [_] => {}
            [_, (_, p)] if p.tag == NULL && p.content.is_empty() => {}
            _ => return None,
        }
    }
    if let Some(rest) = oid.strip_prefix(OID_ECDSA) {
        match rest {
            [3, 2] => return Some(Ok("ecdsa-sha256")),
            [3, 3] => return Some(Ok("ecdsa-sha384")),
            [3, 4] => return Some(Err("an ECDSA signature with SHA-512".to_string())),
            [3, 1] => return Some(Err("a SHA-224 signature".to_string())),
            [1] => return Some(Err("a SHA-1 signature".to_string())),
            _ => {}
        }
    }
    match pkcs1 {
        Some([0x0b]) => return Some(Ok("rsa-sha256")),
        Some([0x0c]) => return Some(Ok("rsa-sha384")),
        Some([0x0d]) => return Some(Ok("rsa-sha512")),
        Some([0x0e]) => return Some(Err("a SHA-224 signature".to_string())),
        Some([0x05]) => return Some(Err("a SHA-1 signature".to_string())),
        Some([0x04]) => return Some(Err("an MD5 signature".to_string())),
        Some([0x0a]) if items.len() <= 2 => return pss_algorithm(items.get(1).map(|p| &p.1)),
        Some([0x0a]) => return None,
        _ => {}
    }
    Some(Err(format!("a signature of type {}", dotted(oid))))
}

/// RSASSA-PSS (RFC 4055), named by the hash in its parameters. Accepted only
/// in the one usual form: SHA-256, SHA-384 or SHA-512, MGF1 with that same
/// hash, and a salt as long as the hash. These are the settings every TLS
/// library uses, so every host checks the signature the same way. A hash
/// left out is SHA-1. None when the parameters cannot be read.
fn pss_algorithm(params: Option<&Tlv<'_>>) -> Option<core::result::Result<&'static str, String>> {
    // No parameters at all means every default, so SHA-1 too.
    let empty = Tlv {
        tag: SEQUENCE,
        content: &[],
    };
    let params = params.unwrap_or(&empty);
    if params.tag != SEQUENCE {
        return None;
    }
    // hashAlgorithm [0], maskGenAlgorithm [1], saltLength [2] and
    // trailerField [3]: each at most once, in order, each one element.
    // DER never writes a default out, so SHA-1, MGF1 with SHA-1, a salt of 20
    // and a trailer of 1 written out are not a certificate.
    const DEFAULTS: [&[u8]; 4] = [
        &[
            0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
        ],
        &[
            0x30, 0x16, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08, 0x30,
            0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
        ],
        &[0x02, 0x01, 0x14],
        &[0x02, 0x01, 0x01],
    ];
    let fields = parts(params.content)?;
    let mut last: Option<u8> = None;
    for (_, field) in &fields {
        let number = field.tag.checked_sub(0xa0).filter(|n| *n <= 3)?;
        if last.is_some_and(|l| number <= l)
            || parts(field.content)?.len() != 1
            || field.content == DEFAULTS[usize::from(number)]
        {
            return None;
        }
        last = Some(number);
    }
    let hash = match fields.first() {
        Some((_, field)) if field.tag == 0xa0 => {
            let algorithm = only(field.content, SEQUENCE)?;
            let items = parts(algorithm.content)?;
            let oid = items.first()?.1;
            if oid.tag != OID {
                return None;
            }
            oid.content
        }
        _ => OID_SHA1,
    };
    let name = match hash.strip_prefix(OID_SHA2) {
        _ if hash == OID_SHA1 => return Some(Err("a SHA-1 signature".to_string())),
        Some([4]) => return Some(Err("a SHA-224 signature".to_string())),
        Some([1]) => "rsa-pss-sha256",
        Some([2]) => "rsa-pss-sha384",
        Some([3]) => "rsa-pss-sha512",
        _ => {
            return Some(Err(
                "an RSA-PSS signature without SHA-256, SHA-384 or SHA-512".to_string(),
            ))
        }
    };
    Some(if der::pss_params_ok(params) {
        Ok(name)
    } else {
        Err(
            "an RSA-PSS signature that is not in the usual form (MGF1 with the same hash, and a \
             salt as long as the hash)"
                .to_string(),
        )
    })
}

fn general_name(tlv: &Tlv<'_>) -> Name {
    Name {
        tag: tlv.tag,
        value: tlv.content.to_vec(),
    }
}

/// `GeneralSubtrees`: each a name with no minimum or maximum.
fn subtrees(content: &[u8]) -> Option<Vec<Name>> {
    let items = parts(content)?;
    if items.is_empty() {
        return None;
    }
    items
        .iter()
        .map(|(_, tree)| {
            if tree.tag != SEQUENCE {
                return None;
            }
            match parts(tree.content)?.as_slice() {
                [(_, name)] => Some(general_name(name)),
                _ => None,
            }
        })
        .collect()
}

fn name_constraints(value: &[u8]) -> Option<Subtrees> {
    let list = only(value, SEQUENCE)?;
    let mut out = Subtrees::default();
    for (_, item) in parts(list.content)? {
        match item.tag {
            0xa0 if out.permitted.is_empty() && out.excluded.is_empty() => {
                out.permitted = subtrees(item.content)?
            }
            0xa1 if out.excluded.is_empty() => out.excluded = subtrees(item.content)?,
            _ => return None,
        }
    }
    (!out.permitted.is_empty() || !out.excluded.is_empty()).then_some(out)
}

fn basic_constraints(value: &[u8]) -> Option<(bool, Option<u64>)> {
    let list = only(value, SEQUENCE)?;
    let mut items = parts(list.content)?.into_iter().map(|(_, t)| t).peekable();
    let ca = match items.next_if(|t| t.tag == BOOLEAN) {
        None => false,
        Some(t) => match t.content {
            [0xff] => true,
            [0x00] => false,
            _ => return None,
        },
    };
    let length = match items.next_if(|t| t.tag == INTEGER) {
        None => None,
        Some(t) => {
            let c = t.content;
            if c.is_empty() || c[0] & 0x80 != 0 || c.len() > 8 {
                return None;
            }
            Some(c.iter().fold(0u64, |n, b| (n << 8) | u64::from(*b)))
        }
    };
    items.next().is_none().then_some((ca, length))
}

/// The bits of KeyUsage, bit 0 (digitalSignature) as the lowest.
fn key_usage(value: &[u8]) -> Option<u16> {
    let bits = only(value, BIT_STRING)?;
    let (&unused, data) = bits.content.split_first()?;
    if unused > 7 || data.len() > 2 {
        return None;
    }
    let mut out = 0u16;
    for (i, byte) in data.iter().enumerate() {
        for bit in 0..8 {
            if byte & (0x80 >> bit) != 0 {
                out |= 1 << (i * 8 + bit);
            }
        }
    }
    Some(out)
}

/// Reads one certificate. None when it is not one.
fn parse(raw: &[u8]) -> Option<Cert> {
    // The strict reader checks every part of the form first. Which signature
    // algorithms count is decided here, so that a refusal can name one.
    if !der::well_formed(raw) {
        return None;
    }
    let outer = only(raw, SEQUENCE)?;
    let top = parts(outer.content)?;
    let [(tbs_raw, tbs), (_, algorithm), (_, signature)] = top.as_slice() else {
        return None;
    };
    let mut fields = parts(tbs.content)?.into_iter().peekable();
    fields.next_if(|f| f.1.tag == 0xa0);
    fields.next()?; // serial
    fields.next()?; // signature algorithm
    let issuer = fields.next()?.0.to_vec();
    let validity = fields.next()?.1;
    let subject = fields.next()?.0.to_vec();
    let spki = fields.next()?.0.to_vec();
    let times = parts(validity.content)?;
    let [(_, from), (_, until)] = times.as_slice() else {
        return None;
    };
    let mut cert = Cert {
        raw: raw.to_vec(),
        tbs: tbs_raw.to_vec(),
        algorithm: algorithm_name(algorithm)?,
        signature: signature.content.get(1..)?.to_vec(),
        issuer,
        subject,
        spki,
        not_before: seconds(from)?,
        not_after: seconds(until)?,
        names: Vec::new(),
        has_san: false,
        basic: None,
        usage: None,
        constraints: None,
        unhandled_critical: false,
    };
    for (_, field) in fields {
        if field.tag != 0xa3 {
            continue;
        }
        let list = only(field.content, SEQUENCE)?;
        for (_, item) in parts(list.content)? {
            let pieces = parts(item.content)?;
            let (oid, critical, value) = match pieces.as_slice() {
                [(_, oid), (_, value)] => (oid, false, value),
                [(_, oid), (_, _), (_, value)] => (oid, true, value),
                _ => return None,
            };
            let value = value.content;
            match oid.content {
                OID_SAN => {
                    let names = only(value, SEQUENCE)?;
                    cert.names = parts(names.content)?
                        .iter()
                        .map(|(_, t)| general_name(t))
                        .collect();
                    cert.has_san = true;
                }
                OID_BASIC_CONSTRAINTS => cert.basic = Some(basic_constraints(value)?),
                OID_KEY_USAGE => cert.usage = Some(key_usage(value)?),
                OID_NAME_CONSTRAINTS => {
                    cert.constraints = Some((name_constraints(value)?, critical))
                }
                OID_EXT_KEY_USAGE | OID_AUTHORITY_KEY_ID | OID_SUBJECT_KEY_ID => {}
                _ => cert.unhandled_critical |= critical,
            }
        }
    }
    Some(cert)
}

impl Cert {
    fn inside(&self, now_ms: i64) -> bool {
        self.not_before * 1000 <= now_ms && now_ms <= self.not_after * 1000
    }

    fn uris(&self) -> impl Iterator<Item = &[u8]> {
        self.names
            .iter()
            .filter(|n| n.tag == NAME_URI)
            .map(|n| n.value.as_slice())
    }

    fn has_name(&self, tag: u8) -> bool {
        self.names.iter().any(|n| n.tag == tag)
    }
}

/// The one SPIFFE ID in a leaf certificate's URI SAN, with its trust domain.
fn leaf_id(leaf: &Cert) -> Option<(&str, &str)> {
    let uris: Vec<&[u8]> = leaf.uris().collect();
    let [uri] = uris.as_slice() else {
        return None;
    };
    if !leaf.has_san || matches!(leaf.basic, Some((true, _))) {
        return None;
    }
    // Its key signs the TLS handshake.
    if leaf.usage.is_none_or(|u| u & DIGITAL_SIGNATURE == 0) {
        return None;
    }
    let id = core::str::from_utf8(uri).ok()?;
    Some((id, workload_domain(id)?))
}

/// RFC 5280 domain matching: `example.org` covers itself and its subdomains,
/// `.example.org` only its subdomains.
fn domain_fits(host: &str, constraint: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    let constraint = constraint.to_ascii_lowercase();
    if constraint.is_empty() {
        return true;
    }
    if constraint.starts_with('.') {
        return host.ends_with(&constraint) && host.len() > constraint.len();
    }
    host == constraint || host.ends_with(&format!(".{constraint}"))
}

/// The host of a URI, as a URI parser reads it, in lower case.
fn uri_host(uri: &str) -> String {
    let Some((_, rest)) = uri.split_once("//") else {
        return String::new();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match host.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default(),
        None => host.split(':').next().unwrap_or_default(),
    };
    host.to_ascii_lowercase()
}

/// Whether the leaf's URI and DNS names fit a signer's name constraints.
fn fits_name_constraints(leaf: &Cert, trees: &Subtrees, critical: bool) -> bool {
    let hosts = |tag: u8| -> Vec<String> {
        leaf.names
            .iter()
            .filter(|n| n.tag == tag)
            .map(|n| {
                let text = String::from_utf8_lossy(&n.value).into_owned();
                if tag == NAME_URI {
                    uri_host(&text)
                } else {
                    text
                }
            })
            .collect()
    };
    for (list, permitted) in [(&trees.permitted, true), (&trees.excluded, false)] {
        if list.is_empty() {
            continue;
        }
        for name in list {
            match name.tag {
                NAME_URI | NAME_DNS => {}
                NAME_IP | NAME_EMAIL => {
                    if leaf.has_name(name.tag) {
                        return false;
                    }
                }
                _ if critical => return false,
                _ => {}
            }
        }
        for tag in [NAME_URI, NAME_DNS] {
            let wanted: Vec<String> = list
                .iter()
                .filter(|n| n.tag == tag)
                .map(|n| String::from_utf8_lossy(&n.value).into_owned())
                .collect();
            if wanted.is_empty() {
                continue;
            }
            for host in hosts(tag) {
                // An empty name, or one with a trailing dot, cannot be placed
                // inside a subtree.
                if host.is_empty() || host.ends_with('.') {
                    return false;
                }
                if wanted.iter().any(|c| domain_fits(&host, c)) != permitted {
                    return false;
                }
            }
        }
    }
    true
}

/// Whether every certificate in `path` (the signers above `leaf`, nearest
/// first, ending at the trust anchor) may sign the chain below it.
fn may_sign_for(path: &[&Cert], leaf: &Cert) -> bool {
    path.iter().enumerate().all(|(below, signer)| {
        let Some((true, length)) = signer.basic else {
            return false;
        };
        if length.is_some_and(|max| below as u64 > max) {
            return false;
        }
        if signer.usage.is_some_and(|u| u & KEY_CERT_SIGN == 0) || signer.unhandled_critical {
            return false;
        }
        match &signer.constraints {
            Some((trees, critical)) => fits_name_constraints(leaf, trees, *critical),
            None => true,
        }
    })
}

/// A question only the host can answer: did this key sign these bytes?
struct Ask {
    algorithm: &'static str,
    public_key: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
}

impl Ask {
    /// The name of this question: SHA-256 over each part, each after its
    /// length.
    fn name(&self) -> String {
        let mut hash = Sha256::new();
        for part in [
            self.algorithm.as_bytes(),
            &self.public_key,
            &self.message,
            &self.signature,
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// One answer of the host: the question it answers, and whether the key
/// signed.
struct Answer {
    question: String,
    yes: bool,
}

enum Stop {
    /// The search goes no further until the host answers.
    Ask(Box<Ask>),
    /// No path.
    None,
    /// An answer is for another question.
    Mismatch,
}

/// A certificate's public key, when it is one that is accepted.
enum Key<'a> {
    P256(&'a [u8]),
    P384(&'a [u8]),
    Rsa {
        n: &'a [u8],
        e: &'a [u8],
    },
    /// The algorithm it signs with, and its bytes.
    MlDsa(&'static str, &'a [u8]),
}

/// The bits of an unsigned big-endian number.
fn bits(number: &[u8]) -> usize {
    let start = number.iter().position(|b| *b != 0).unwrap_or(number.len());
    let number = &number[start..];
    number
        .first()
        .map_or(0, |first| number.len() * 8 - first.leading_zeros() as usize)
}

/// The key of a SubjectPublicKeyInfo. `Err` names one that is not accepted.
fn key_of(spki: &[u8]) -> core::result::Result<Key<'_>, String> {
    let unreadable = || "a key that cannot be read".to_string();
    let info = only(spki, SEQUENCE).ok_or_else(unreadable)?;
    let items = parts(info.content).ok_or_else(unreadable)?;
    let [(_, algorithm), (_, key)] = items.as_slice() else {
        return Err(unreadable());
    };
    let algorithm = parts(algorithm.content).ok_or_else(unreadable)?;
    let kind = algorithm.first().ok_or_else(unreadable)?.1.content;
    let data = match key.content.split_first() {
        Some((0, data)) if key.tag == BIT_STRING => data,
        _ => return Err(unreadable()),
    };
    if kind == OID_EC_KEY {
        let (curve, size) = match algorithm.get(1).map(|p| p.1.content) {
            Some(curve) if curve == OID_P256 => ("P-256", 32),
            Some(curve) if curve == OID_P384 => ("P-384", 48),
            Some(curve) if curve == OID_P521 => return Err("a P-521 key".to_string()),
            _ => return Err("a key on a curve other than P-256 and P-384".to_string()),
        };
        // The point written out in full (0x04, x, y). Some TLS libraries
        // cannot read the short (compressed) form, so no SDK takes it.
        return match data.split_first() {
            Some((0x04, xy)) if xy.len() == 2 * size => Ok(if size == 32 {
                Key::P256(data)
            } else {
                Key::P384(data)
            }),
            Some((0x02 | 0x03, x)) if x.len() == size => Err(format!("a compressed {curve} key")),
            _ => Err(unreadable()),
        };
    }
    if let Some(&[number @ (17..=19 | 32..=34)]) = kind.strip_prefix(OID_NIST_SIG) {
        if number > 19 {
            return Err("a pre-hashed ML-DSA (HashML-DSA) key".to_string());
        }
        if algorithm.len() != 1 {
            return Err("an ML-DSA key with parameters".to_string());
        }
        let (name, size) = match number {
            17 => ("ml-dsa-44", fips204::ml_dsa_44::PK_LEN),
            18 => ("ml-dsa-65", fips204::ml_dsa_65::PK_LEN),
            _ => ("ml-dsa-87", fips204::ml_dsa_87::PK_LEN),
        };
        return if data.len() == size {
            Ok(Key::MlDsa(name, data))
        } else {
            Err("an ML-DSA key of the wrong length".to_string())
        };
    }
    match kind.strip_prefix(OID_PKCS1) {
        Some([0x01]) => {
            let pair = only(data, SEQUENCE).ok_or_else(unreadable)?;
            let numbers = parts(pair.content).ok_or_else(unreadable)?;
            let [(_, n), (_, e)] = numbers.as_slice() else {
                return Err(unreadable());
            };
            let size = bits(n.content);
            if !RSA_BITS.contains(&size) {
                return Err(format!("a {size}-bit RSA key"));
            }
            // An odd public exponent from 3 to 2^33 - 1, the range every
            // TLS library takes.
            let exponent = match e.content {
                [0, rest @ ..] => rest,
                all => all,
            };
            let positive = e.content.first().is_some_and(|b| b & 0x80 == 0);
            let value = (positive && exponent.len() <= 5)
                .then(|| exponent.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b)));
            match value {
                Some(value) if value % 2 == 1 && (3..1 << 33).contains(&value) => Ok(Key::Rsa {
                    n: n.content,
                    e: e.content,
                }),
                _ => Err("an RSA key with an unusual public exponent".to_string()),
            }
        }
        Some([0x0a]) => Err("an RSA-PSS key".to_string()),
        _ if kind == OID_ED25519 => Err("an Ed25519 key".to_string()),
        _ if kind == OID_ED448 => Err("an Ed448 key".to_string()),
        _ => Err(format!("a key of type {}", dotted(kind))),
    }
}

/// A certificate's own key, when it is accepted: [`key_of`], and an ML-DSA
/// certificate must not be marked for encryption.
fn key_in(cert: &Cert) -> core::result::Result<Key<'_>, String> {
    let key = key_of(&cert.spki)?;
    let encrypts = cert.usage.is_some_and(|u| u & ENCRYPTION_USAGES != 0);
    if matches!(key, Key::MlDsa(..)) && encrypts {
        return Err("an ML-DSA key marked for encryption".to_string());
    }
    Ok(key)
}

/// The built-in check of one accepted signature algorithm. It only verifies.
fn built_in_check(algorithm: &str, spki: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use p256::ecdsa::signature::{hazmat::PrehashVerifier, Verifier};
    use sha2::{Sha384, Sha512};

    let Ok(key) = key_of(spki) else {
        return false;
    };
    let digest = || match algorithm {
        "ecdsa-sha256" => Some(Sha256::digest(message).to_vec()),
        "ecdsa-sha384" => Some(Sha384::digest(message).to_vec()),
        _ => None,
    };
    match key {
        // Pure ML-DSA with the empty context string (RFC 9881).
        Key::MlDsa(name, public) => {
            macro_rules! ml_dsa {
                ($set:ident) => {
                    match (public.try_into(), signature.try_into()) {
                        (Ok(public), Ok(signature)) => {
                            fips204::$set::PublicKey::try_from_bytes(public)
                                .is_ok_and(|key| key.verify(message, &signature, &[]))
                        }
                        _ => false,
                    }
                };
            }
            use fips204::traits::{SerDes, Verifier as _};
            match algorithm {
                _ if algorithm != name => false,
                "ml-dsa-44" => ml_dsa!(ml_dsa_44),
                "ml-dsa-65" => ml_dsa!(ml_dsa_65),
                _ => ml_dsa!(ml_dsa_87),
            }
        }
        Key::P256(point) => {
            use p256::ecdsa::{Signature, VerifyingKey};
            match (
                digest(),
                VerifyingKey::from_sec1_bytes(point),
                Signature::from_der(signature),
            ) {
                (Some(digest), Ok(key), Ok(signature)) => {
                    key.verify_prehash(&digest, &signature).is_ok()
                }
                _ => false,
            }
        }
        Key::P384(point) => {
            use p384::ecdsa::{Signature, VerifyingKey};
            match (
                digest(),
                VerifyingKey::from_sec1_bytes(point),
                Signature::from_der(signature),
            ) {
                (Some(digest), Ok(key), Ok(signature)) => {
                    key.verify_prehash(&digest, &signature).is_ok()
                }
                _ => false,
            }
        }
        Key::Rsa { n, e } => {
            use rsa::{pkcs1v15, pss, BigUint, RsaPublicKey};
            let Ok(key) = RsaPublicKey::new_with_max_size(
                BigUint::from_bytes_be(n),
                BigUint::from_bytes_be(e),
                *RSA_BITS.end(),
            ) else {
                return false;
            };
            macro_rules! rsa_check {
                ($scheme:ident, $hash:ty) => {
                    $scheme::Signature::try_from(signature).is_ok_and(|signature| {
                        $scheme::VerifyingKey::<$hash>::new(key)
                            .verify(message, &signature)
                            .is_ok()
                    })
                };
            }
            match algorithm {
                "rsa-sha256" => rsa_check!(pkcs1v15, Sha256),
                "rsa-sha384" => rsa_check!(pkcs1v15, Sha384),
                "rsa-sha512" => rsa_check!(pkcs1v15, Sha512),
                "rsa-pss-sha256" => rsa_check!(pss, Sha256),
                "rsa-pss-sha384" => rsa_check!(pss, Sha384),
                "rsa-pss-sha512" => rsa_check!(pss, Sha512),
                _ => false,
            }
        }
    }
}

struct Search<'a> {
    certs: &'a [Cert],
    roots: &'a [Cert],
    answers: &'a [Answer],
    /// Answers used, in the order the questions came up.
    used: usize,
    /// What was answered for each (signed, signer) pair of this run.
    known: Vec<(*const Cert, *const Cert, bool)>,
    budget: usize,
    /// Check signatures here, and ask the host nothing.
    built_in: bool,
    /// The first algorithm or key met that is not accepted.
    not_accepted: Option<String>,
}

impl<'a> Search<'a> {
    fn issued_by(&mut self, below: &Cert, signer: &Cert) -> core::result::Result<bool, Stop> {
        if below.issuer != signer.subject {
            return Ok(false);
        }
        // Signature checks are the cost of the search: stop after a fixed
        // number.
        if self.budget == 0 {
            return Err(Stop::None);
        }
        self.budget -= 1;
        let pair = (below as *const Cert, signer as *const Cert);
        if let Some(&(_, _, yes)) = self.known.iter().find(|k| (k.0, k.1) == pair) {
            return Ok(yes);
        }
        let algorithm = match (&below.algorithm, key_in(signer)) {
            (Ok(algorithm), Ok(_)) => *algorithm,
            (Err(what), _) => {
                self.not_accepted.get_or_insert_with(|| what.clone());
                return Ok(false);
            }
            (_, Err(what)) => {
                self.not_accepted.get_or_insert(what);
                return Ok(false);
            }
        };
        let yes = if self.built_in || algorithm.starts_with("ml-dsa-") {
            built_in_check(algorithm, &signer.spki, &below.tbs, &below.signature)
        } else {
            let ask = Ask {
                algorithm,
                public_key: signer.spki.clone(),
                message: below.tbs.clone(),
                signature: below.signature.clone(),
            };
            match self.answers.get(self.used) {
                Some(answer) if answer.question == ask.name() => {
                    self.used += 1;
                    answer.yes
                }
                Some(_) => return Err(Stop::Mismatch),
                None => return Err(Stop::Ask(Box::new(ask))),
            }
        };
        self.known.push((pair.0, pair.1, yes));
        Ok(yes)
    }

    /// The signers from the leaf up to an anchor, nearest first and the
    /// anchor last. The indexes point into `certs`.
    fn path(&mut self, now_ms: i64) -> core::result::Result<Vec<usize>, Stop> {
        let certs = self.certs;
        let leaf = &certs[0];
        if leaf
            .usage
            .is_some_and(|u| u & (KEY_CERT_SIGN | CRL_SIGN) != 0)
            || leaf.unhandled_critical
        {
            return Err(Stop::None);
        }
        // Each certificate once: a copy adds no new path.
        let sent: Vec<usize> = (1..certs.len())
            .filter(|&i| certs[1..i].iter().all(|c| c.raw != certs[i].raw))
            .collect();
        let mut on_path = vec![0usize];
        let mut signers: Vec<&Cert> = Vec::new();
        match self.walk(leaf, &sent, &mut on_path, &mut signers, now_ms)? {
            true => Ok(on_path),
            false => Err(Stop::None),
        }
    }

    fn walk(
        &mut self,
        current: &'a Cert,
        sent: &[usize],
        on_path: &mut Vec<usize>,
        signers: &mut Vec<&'a Cert>,
        now_ms: i64,
    ) -> core::result::Result<bool, Stop> {
        let certs = self.certs;
        let roots = self.roots;
        for root in roots {
            if root.inside(now_ms) && self.issued_by(current, root)? {
                signers.push(root);
                let fits = may_sign_for(signers, &certs[0]);
                signers.pop();
                if fits {
                    return Ok(true);
                }
            }
        }
        if signers.len() >= MAX_DEPTH {
            return Ok(false);
        }
        for &i in sent {
            let candidate = &certs[i];
            if on_path.contains(&i) || !candidate.inside(now_ms) {
                continue;
            }
            if !self.issued_by(current, candidate)? {
                continue;
            }
            on_path.push(i);
            signers.push(candidate);
            if self.walk(candidate, sent, on_path, signers, now_ms)? {
                return Ok(true);
            }
            signers.pop();
            on_path.pop();
        }
        Ok(false)
    }
}

/// The certificates one piece of text holds: PEM (one or more), or one DER
/// certificate in base64.
fn certificates_in(text: &str) -> Option<Vec<Vec<u8>>> {
    if text.trim_start().starts_with("-----BEGIN") {
        let found = der::pem_certificates_any_kind(text.as_bytes()).ok()?;
        return (!found.is_empty()).then_some(found);
    }
    Some(vec![STANDARD.decode(text.trim()).ok()?])
}

/// A chain or a bundle: text, or a list of texts.
fn read_certificates(value: &Value) -> Option<Vec<Cert>> {
    let texts: Vec<&str> = match value {
        Value::String(text) => vec![text.as_str()],
        Value::Array(items) => items.iter().map(Value::as_str).collect::<Option<_>>()?,
        _ => return None,
    };
    let mut out = Vec::new();
    for text in texts {
        for der in certificates_in(text)? {
            if out.len() >= MAX_CERTIFICATES {
                return None;
            }
            out.push(parse(&der)?);
        }
    }
    (!out.is_empty()).then_some(out)
}

fn bad(text: &str) -> CoreError {
    CoreError::Json(text.into())
}

/// The bundles of each accepted trust domain. An unusable one is a setup
/// mistake, not a refusal of a call.
fn read_bundles(value: Option<&Value>) -> Result<Vec<(String, Vec<Cert>)>> {
    let map: &Map<String, Value> = value
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())
        .ok_or_else(|| bad("bundles must map each accepted trust domain to its trust bundle"))?;
    map.iter()
        .map(|(domain, bundle)| {
            if workload_domain(&format!("spiffe://{domain}/x")) != Some(domain.as_str()) {
                return Err(bad(
                    "trust_domains must be SPIFFE trust domain names, such as example.org",
                ));
            }
            match read_certificates(bundle) {
                Some(certs) => Ok((domain.clone(), certs)),
                None => Err(bad(&format!("the bundle for {domain} cannot be read"))),
            }
        })
        .collect()
}

fn refused(reason: &str) -> Value {
    json!({ "next": "done", "spiffeId": null, "reason": reason })
}

/// What [`peer_id_json`] adds to a refusal over an algorithm or a key that is
/// not accepted. Every Vouch Protocol SDK says it in these words.
fn not_accepted_detail(what: &str) -> String {
    format!(
        "a certificate uses {what}, which is not accepted. Use ECDSA P-256 or P-384 with \
         SHA-256 or SHA-384, RSA of 2048 to 16384 bits with SHA-256, SHA-384 or SHA-512, or \
         ML-DSA-44, ML-DSA-65 or ML-DSA-87"
    )
}

fn refused_over(what: &str) -> Value {
    let mut reply = refused(REASON_UNTRUSTED);
    reply["detail"] = json!(not_accepted_detail(what));
    reply
}

/// `{"fn": "certificateUse", "certificate": base64 DER, "issuer"?: base64
/// DER}`: what one certificate is signed with and what key it holds, for a host
/// that builds the chain itself (the Python reference).
///
/// To `{"key": null | words, "signature": null | words}`, the plain words for
/// one that is not accepted. A key that is not accepted also brings `"detail"`,
/// the whole sentence a refusal gives. With `"issuer"`, and an ML-DSA signature, also
/// `"signed"`: whether the issuer's key signed the certificate.
pub(crate) fn certificate_use_json(request: &Value) -> Result<Value> {
    let members = object(request, &["fn", "certificate", "issuer"])?;
    // The outer three parts and the fields up to the key. The host's own reader
    // judges the rest of the form.
    type Read = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);
    fn read(der: &[u8]) -> Option<Read> {
        let outer = only(der, SEQUENCE)?;
        let top = parts(outer.content)?;
        let [(tbs_raw, tbs), (algorithm_raw, _), (_, signature)] = top.as_slice() else {
            return None;
        };
        let mut fields = parts(tbs.content)?.into_iter().peekable();
        fields.next_if(|f| f.1.tag == 0xa0);
        // serial, signature algorithm, issuer, validity, subject, key
        let spki = fields.nth(5)?.0.to_vec();
        Some((
            tbs_raw.to_vec(),
            algorithm_raw.to_vec(),
            signature.content.get(1..)?.to_vec(),
            spki,
        ))
    }
    let bytes = |name: &str| {
        members
            .get(name)
            .and_then(Value::as_str)
            .and_then(|text| STANDARD.decode(text).ok())
    };
    let certificate = |name: &str| bytes(name).and_then(|der| read(&der));
    let unreadable = json!({"key": "a certificate that cannot be read", "signature": null});
    let Some((tbs, algorithm, signature, spki)) = certificate("certificate") else {
        return Ok(unreadable);
    };
    let name = only(&algorithm, SEQUENCE).and_then(|a| algorithm_name(&a));
    let key = match key_of(&spki) {
        // Its key usage counts too, so the whole certificate is read.
        Ok(Key::MlDsa(..)) => match bytes("certificate").and_then(|der| parse(&der)) {
            Some(cert) => key_in(&cert).err(),
            None => Some("a certificate that cannot be read".to_string()),
        },
        other => other.err(),
    };
    let mut reply = json!({
        "key": key,
        "signature": match &name {
            Some(Ok(_)) => None,
            Some(Err(what)) => Some(what.clone()),
            None => Some("a signature that cannot be read".to_string()),
        },
    });
    if let (Some(Ok(name)), true) = (name, members.contains_key("issuer")) {
        if name.starts_with("ml-dsa-") {
            reply["signed"] = json!(certificate("issuer")
                .is_some_and(|issuer| built_in_check(name, &issuer.3, &tbs, &signature)));
        }
    }
    if let Some(what) = reply["key"].as_str() {
        reply["detail"] = json!(not_accepted_detail(what));
    }
    Ok(reply)
}

/// `{"fn": "peerId", "chain": the client's certificates, leaf first,
/// "bundles": {trust domain: certificates}, "nowMs": milliseconds since 1970,
/// "kept": {trust domain: certificates seen on an earlier checked path}, "answers":
/// [{"question": ..., "yes": true | false}, ...]}`. Certificates are PEM text
/// or base64 DER.
///
/// To `{"next": "done", "spiffeId": "spiffe://...", "kept": [...]}`, or
/// `{"next": "done", "spiffeId": null, "reason": "svid_..."}`, or
/// `{"next": "verify", "question": name, "algorithm": "ecdsa-sha256",
/// "publicKey": base64 SPKI, "message": base64, "signature": base64}`: the host
/// checks the signature and asks again with every answer so far, each with the
/// `question` it answers. An answer for another question refuses.
///
/// With `"builtIn": true` nothing is ever asked: signatures are checked here.
/// Either way, a chain that needs an algorithm or a key that is not accepted
/// is refused with a `"detail"` that names it.
///
/// With only `"bundles"` it checks them and says `{"next": "done", "ok":
/// true}`, so a broken bundle stops a server at start.
pub(crate) fn peer_id_json(request: &Value) -> Result<Value> {
    let members = object(
        request,
        &[
            "fn", "chain", "bundles", "nowMs", "kept", "answers", "builtIn",
        ],
    )?;
    let built_in = match members.get("builtIn") {
        None => false,
        Some(value) => value
            .as_bool()
            .ok_or_else(|| bad("\"builtIn\" must be true or false"))?,
    };
    let bundles = read_bundles(members.get("bundles"))?;
    let chain = match members.get("chain") {
        None => return Ok(json!({ "next": "done", "ok": true })),
        Some(Value::Null) => return Ok(refused(REASON_UNAVAILABLE)),
        Some(Value::Array(items)) if items.is_empty() => return Ok(refused(REASON_UNAVAILABLE)),
        Some(value) => value,
    };
    let now_ms = members
        .get("nowMs")
        .and_then(Value::as_i64)
        .ok_or_else(|| bad("\"nowMs\" must be a whole number"))?;
    let answers: Vec<Answer> = match members.get("answers") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                let members = item.as_object().filter(|m| m.len() == 2)?;
                Some(Answer {
                    question: members.get("question")?.as_str()?.to_string(),
                    yes: members.get("yes")?.as_bool()?,
                })
            })
            .collect::<Option<_>>()
            .ok_or_else(|| bad("each answer must be {\"question\", \"yes\": true or false}"))?,
        Some(_) => return Err(bad("\"answers\" must be a list")),
    };
    let Some(mut certs) = read_certificates(chain) else {
        return Ok(refused(REASON_MALFORMED));
    };
    let leaf = &certs[0];
    let Some((id, domain)) = leaf_id(leaf) else {
        return Ok(refused(REASON_MALFORMED));
    };
    let (id, domain) = (id.to_string(), domain.to_string());
    if now_ms < leaf.not_before * 1000 {
        return Ok(refused(REASON_NOT_YET_VALID));
    }
    if now_ms > leaf.not_after * 1000 {
        return Ok(refused(REASON_EXPIRED));
    }
    if let Err(what) = key_in(leaf) {
        return Ok(refused_over(&what));
    }
    let Some((_, roots)) = bundles.iter().find(|(name, _)| *name == domain) else {
        return Ok(refused(REASON_TRUST_DOMAIN));
    };
    // Only the leaf's own trust domain counts, and only for a leaf alone.
    let kept: &[Value] = match members.get("kept") {
        None | Some(Value::Null) => &[],
        Some(Value::Object(by_domain)) if certs.len() == 1 => by_domain
            .get(&domain)
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice),
        Some(Value::Object(_)) => &[],
        Some(_) => {
            return Err(bad(
                "\"kept\" must map each trust domain to its certificates",
            ))
        }
    };
    // A first search with the chain as sent; a resumed TLS session shows the
    // leaf alone, so a second one adds what was on a path before.
    let mut answered = 0;
    let mut tries = 1;
    let mut not_accepted: Option<String> = None;
    loop {
        let mut search = Search {
            certs: &certs,
            roots,
            answers: &answers[answered..],
            used: 0,
            known: Vec::new(),
            budget: MAX_SIGNATURE_CHECKS,
            built_in,
            not_accepted: None,
        };
        let found = search.path(now_ms);
        answered += search.used;
        not_accepted = not_accepted.or(search.not_accepted);
        match found {
            Ok(path) => {
                // An answer nobody asked for is a mistake somewhere: refuse.
                if answered != answers.len() {
                    return Ok(refused(REASON_UNTRUSTED));
                }
                let kept: Vec<String> = path[1..]
                    .iter()
                    .take(MAX_BETWEEN)
                    .map(|&i| STANDARD.encode(&certs[i].raw))
                    .collect();
                return Ok(json!({ "next": "done", "spiffeId": id, "kept": kept }));
            }
            Err(Stop::Ask(ask)) => {
                return Ok(json!({
                    "next": "verify",
                    "question": ask.name(),
                    "algorithm": ask.algorithm,
                    "publicKey": STANDARD.encode(&ask.public_key),
                    "message": STANDARD.encode(&ask.message),
                    "signature": STANDARD.encode(&ask.signature),
                }));
            }
            Err(Stop::Mismatch) => return Ok(refused(REASON_UNTRUSTED)),
            Err(Stop::None) => {
                if tries == 1 {
                    tries += 1;
                    // Each remembered certificate on its own: one that cannot
                    // be read, or one past the limit, is left out and the
                    // others still count.
                    let before = certs.len();
                    certs.extend(
                        kept.iter()
                            .take(MAX_BETWEEN)
                            .filter_map(Value::as_str)
                            .filter_map(|text| STANDARD.decode(text.trim()).ok())
                            .filter_map(|der| parse(&der)),
                    );
                    if certs.len() > before {
                        continue;
                    }
                }
                return Ok(match &not_accepted {
                    Some(what) => refused_over(what),
                    None => refused(REASON_UNTRUSTED),
                });
            }
        }
    }
}
