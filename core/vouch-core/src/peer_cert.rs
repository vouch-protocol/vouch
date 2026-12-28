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
//!
//! This module reads no file, clock or network, and it does no RSA. The host
//! hands over the time and answers "did this key sign these bytes" (Ed25519 is
//! checked here). A host with no crypto library of its own asks for the
//! built-in check instead: ECDSA P-256 with SHA-256 is then checked here too,
//! and any other signature is refused and named. Every round starts again from the certificates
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
/// The most remembered certificates one read looks at.
const MAX_KEPT: usize = 256;

/// id-ecPublicKey, and the curves a certificate key may name.
const OID_EC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_P521: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];

const SEQUENCE: u8 = 0x30;
const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;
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
    algorithm: &'static str,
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

/// The signature algorithm a certificate is signed with, as the host names it.
fn algorithm_name(algorithm: &Tlv<'_>) -> Option<&'static str> {
    let items = parts(algorithm.content)?;
    let oid = items.first()?.1;
    if oid.tag != OID {
        return None;
    }
    let oid = oid.content;
    Some(match oid {
        [0x2b, 0x65, 0x70] => "ed25519",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 2] => "ecdsa-sha256",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 3] => "ecdsa-sha384",
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 4] => "ecdsa-sha512",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b] => "rsa-sha256",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c] => "rsa-sha384",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d] => "rsa-sha512",
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a] => {
            // The hash of RSASSA-PSS is the last number of its hash OID, and
            // the certificate reader already pinned the parameters to it.
            let params = items.get(1)?.1;
            let hash = params.content;
            let at = hash
                .windows(8)
                .position(|w| w == [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02])?;
            match hash.get(at + 8)? {
                1 => "rsa-pss-sha256",
                2 => "rsa-pss-sha384",
                3 => "rsa-pss-sha512",
                _ => return None,
            }
        }
        _ => return None,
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
    // The strict reader checks every part of the form first.
    der::certificate(raw)?;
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

/// The raw key inside an Ed25519 SubjectPublicKeyInfo.
fn ed25519_key(spki: &[u8]) -> Option<[u8; 32]> {
    let info = only(spki, SEQUENCE)?;
    let items = parts(info.content)?;
    let [(_, algorithm), (_, key)] = items.as_slice() else {
        return None;
    };
    let oid = parts(algorithm.content)?;
    if oid.len() != 1 || oid[0].1.content != [0x2b, 0x65, 0x70] {
        return None;
    }
    key.content.get(1..)?.try_into().ok()
}

/// The curve and the point of an elliptic curve SubjectPublicKeyInfo.
fn ec_key(spki: &[u8]) -> Option<(&[u8], &[u8])> {
    let info = only(spki, SEQUENCE)?;
    let items = parts(info.content)?;
    let [(_, algorithm), (_, key)] = items.as_slice() else {
        return None;
    };
    let oids = parts(algorithm.content)?;
    let [(_, kind), (_, curve)] = oids.as_slice() else {
        return None;
    };
    if kind.content != OID_EC_KEY || curve.tag != OID || key.tag != BIT_STRING {
        return None;
    }
    match key.content.split_first()? {
        (0, point) => Some((curve.content, point)),
        _ => None,
    }
}

/// The built-in check: ECDSA P-256 with SHA-256, and nothing else. `Err` says
/// what was found instead, in plain words.
fn built_in_check(
    algorithm: &str,
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> core::result::Result<bool, String> {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};

    if algorithm.starts_with("rsa-") {
        return Err(format!("RSA ({algorithm})"));
    }
    if algorithm != "ecdsa-sha256" {
        return Err(algorithm.to_string());
    }
    let point = match ec_key(spki) {
        Some((OID_P256, point)) => point,
        Some((OID_P384, _)) => return Err("a P-384 key (ecdsa-sha256)".to_string()),
        Some((OID_P521, _)) => return Err("a P-521 key (ecdsa-sha256)".to_string()),
        Some(_) => return Err("a key on a curve other than P-256 (ecdsa-sha256)".to_string()),
        None => return Ok(false),
    };
    Ok(
        match (
            VerifyingKey::from_sec1_bytes(point),
            Signature::from_der(signature),
        ) {
            (Ok(key), Ok(signature)) => key.verify(message, &signature).is_ok(),
            _ => false,
        },
    )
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
    /// Check ECDSA P-256 here, and ask the host nothing.
    built_in: bool,
    /// The first signature the built-in check does not take.
    not_taken: Option<String>,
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
        let yes = if below.algorithm == "ed25519" {
            let signature: Option<[u8; 64]> = below.signature.as_slice().try_into().ok();
            match (ed25519_key(&signer.spki), signature) {
                (Some(key), Some(signature)) => ed25519_dalek::VerifyingKey::from_bytes(&key)
                    .is_ok_and(|key| {
                        key.verify_strict(&below.tbs, &ed25519_dalek::Signature::from(signature))
                            .is_ok()
                    }),
                _ => false,
            }
        } else if self.built_in {
            match built_in_check(
                below.algorithm,
                &signer.spki,
                &below.tbs,
                &below.signature,
            ) {
                Ok(yes) => yes,
                Err(what) => {
                    self.not_taken.get_or_insert(what);
                    false
                }
            }
        } else {
            let ask = Ask {
                algorithm: below.algorithm,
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
        let found = der::pem_certificates(text.as_bytes()).ok()?;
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

/// What [`peer_id_json`] adds to a refusal when the built-in check met a
/// signature it does not take.
fn not_taken_detail(what: &str) -> String {
    format!(
        "a certificate is signed with {what}. The built-in check takes ECDSA P-256 with \
         SHA-256, and Ed25519. To accept this one, give PeerCertificate your own signature check"
    )
}

/// `{"fn": "peerId", "chain": the client's certificates, leaf first,
/// "bundles": {trust domain: certificates}, "nowMs": milliseconds since 1970,
/// "kept": certificates seen on an earlier checked path, "answers":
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
/// With `"builtIn": true` nothing is ever asked: ECDSA P-256 with SHA-256 is
/// checked here, and a chain that needs anything else is refused with a
/// `"detail"` that names it.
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
    let Some((_, roots)) = bundles.iter().find(|(name, _)| *name == domain) else {
        return Ok(refused(REASON_TRUST_DOMAIN));
    };
    let alone = certs.len() == 1;
    // Each remembered certificate on its own: one that cannot be read, or
    // one past the limit, is left out and the others still count.
    let kept: Vec<Cert> = match members.get("kept") {
        Some(Value::Array(items)) if alone => items
            .iter()
            .take(MAX_KEPT)
            .filter_map(Value::as_str)
            .filter_map(|text| STANDARD.decode(text.trim()).ok())
            .filter_map(|der| parse(&der))
            .collect(),
        _ => Vec::new(),
    };
    // A first search with the chain as sent; a resumed TLS session shows the
    // leaf alone, so a second one adds what was on a path before.
    let mut answered = 0;
    let mut tries = 1;
    let mut not_taken: Option<String> = None;
    loop {
        let mut search = Search {
            certs: &certs,
            roots,
            answers: &answers[answered..],
            used: 0,
            known: Vec::new(),
            budget: MAX_SIGNATURE_CHECKS,
            built_in,
            not_taken: None,
        };
        let found = search.path(now_ms);
        answered += search.used;
        not_taken = not_taken.or(search.not_taken);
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
                if tries == 1 && !kept.is_empty() {
                    tries += 1;
                    certs.extend(kept.iter().map(|c| parse(&c.raw).expect("read before")));
                    continue;
                }
                let mut reply = refused(REASON_UNTRUSTED);
                if let Some(what) = &not_taken {
                    reply["detail"] = json!(not_taken_detail(what));
                }
                return Ok(reply);
            }
        }
    }
}
