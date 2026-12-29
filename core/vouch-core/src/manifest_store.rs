//! Finds the C2PA store in the bytes of a PNG, JPEG, WAV or WebP file, and
//! reads the certificate that signed a manifest in it.
//!
//! A manifest store is a tree of JUMBF boxes. Each box starts with a 4-byte
//! size and a 4-byte type. A superbox (type `jumb`) holds a description box
//! (`jumd`) with a 16-byte type and a label, then its content boxes. The
//! store is labelled `c2pa`. Each manifest in it is labelled with its URN and
//! holds a claim superbox (`c2pa.claim` or `c2pa.claim.v2`) and a superbox
//! labelled `c2pa.signature`, whose `cbor` box is a COSE_Sign1 signature over
//! the claim. The signing certificate chain sits in the signed header of that
//! signature under label 33 (`x5chain`), the signing certificate first.
//!
//! Everything here is strict. Anything unexpected is refused, and the
//! certificate then counts as unknown.

#[allow(unused_imports)]
use crate::prelude::*;

use alloc::collections::BTreeSet;
use serde_json::{json, Value};

use crate::der::{self, PublicKey};
use crate::error::{CoreError, Result};
use crate::rule_request::object;

const JUMB: &[u8] = b"jumb";
const JUMD: &[u8] = b"jumd";
const CBOR: &[u8] = b"cbor";
const STORE_LABEL: &str = "c2pa";
const SIGNATURE_LABEL: &str = "c2pa.signature";
const CLAIM_LABELS: &[&str] = &["c2pa.claim", "c2pa.claim.v2"];
const COSE_SIGN1_TAG: u64 = 18;
const X5CHAIN: i128 = 33;
const COSE_ALG: i128 = 1;
const MAX_CBOR_DEPTH: usize = 16;

/// The fixed tail of every JUMBF type: a four-letter code comes before it.
const UUID_TAIL: [u8; 12] = [
    0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];

fn uuid(code: &[u8; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(code);
    out[4..].copy_from_slice(&UUID_TAIL);
    out
}

/// Text labels C2PA itself puts in the unsigned COSE header: padding, time
/// stamps and certificate status. No other text label is taken, and the
/// certificate chain never comes from there.
const UNPROTECTED_TEXT_LABELS: &[&str] = &["pad", "pad2", "sigTst", "sigTst2", "rVals"];

/// The answer of a file whose store is not in it.
pub(crate) const NO_STORE: &str = "the file has no embedded C2PA manifest store";

// ---------------------------------------------------------------------------
// CBOR
// ---------------------------------------------------------------------------

/// One CBOR item, as far as a COSE signature needs it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Cbor<'a> {
    /// A whole number, negative ones too.
    Int(i128),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Cbor<'a>>),
    /// The pairs in the order they were written. No key is there twice.
    Map(Vec<(Cbor<'a>, Cbor<'a>)>),
    Tag(u64, Box<Cbor<'a>>),
    Bool(bool),
    /// Null, and also "undefined".
    Null,
    Float,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Key<'a> {
    Int(i128),
    Text(&'a str),
    Bytes(&'a [u8]),
}

type Why = String;

fn why(text: &str) -> Why {
    text.into()
}

/// Reads one CBOR item that fills `data` exactly. Only definite lengths are
/// taken. A map key must be a whole number, text or bytes, and may not
/// repeat.
pub(crate) fn cbor_decode(data: &[u8]) -> core::result::Result<Cbor<'_>, Why> {
    let (value, pos) = cbor_item(data, 0, 0)?;
    if pos != data.len() {
        return Err(why("CBOR data has trailing bytes"));
    }
    Ok(value)
}

fn truncated() -> Why {
    why("CBOR data is truncated")
}

fn cbor_item(
    data: &[u8],
    mut pos: usize,
    depth: usize,
) -> core::result::Result<(Cbor<'_>, usize), Why> {
    if depth > MAX_CBOR_DEPTH {
        return Err(why("CBOR data is nested too deeply"));
    }
    let initial = *data.get(pos).ok_or_else(truncated)?;
    pos += 1;
    let (major, info) = (initial >> 5, initial & 0x1f);
    if major == 7 {
        return cbor_simple(data, pos, info);
    }
    let arg: u64 = if info < 24 {
        u64::from(info)
    } else if info <= 27 {
        let width = 1usize << (info - 24);
        if data.len() - pos < width {
            return Err(truncated());
        }
        let arg = data[pos..pos + width]
            .iter()
            .fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
        pos += width;
        arg
    } else {
        return Err(why("CBOR indefinite or reserved lengths are not accepted"));
    };
    let left = (data.len() - pos) as u64;
    match major {
        0 => Ok((Cbor::Int(i128::from(arg)), pos)),
        1 => Ok((Cbor::Int(-1 - i128::from(arg)), pos)),
        2 | 3 => {
            if arg > left {
                return Err(truncated());
            }
            let end = pos + arg as usize;
            let raw = &data[pos..end];
            let item = if major == 2 {
                Cbor::Bytes(raw)
            } else {
                Cbor::Text(core::str::from_utf8(raw).map_err(|_| why("CBOR text is not UTF-8"))?)
            };
            Ok((item, end))
        }
        4 => {
            if arg > left {
                return Err(truncated());
            }
            let mut items = Vec::new();
            for _ in 0..arg {
                let (item, next) = cbor_item(data, pos, depth + 1)?;
                items.push(item);
                pos = next;
            }
            Ok((Cbor::Array(items), pos))
        }
        5 => {
            if arg.saturating_mul(2) > left {
                return Err(truncated());
            }
            let mut pairs = Vec::new();
            let mut seen = BTreeSet::new();
            for _ in 0..arg {
                let (key, next) = cbor_item(data, pos, depth + 1)?;
                let id = match &key {
                    Cbor::Int(n) => Key::Int(*n),
                    Cbor::Text(t) => Key::Text(t),
                    Cbor::Bytes(b) => Key::Bytes(b),
                    _ => return Err(why("a CBOR map key is not an integer, text or bytes")),
                };
                if !seen.insert(id) {
                    return Err(why("a CBOR map key repeats"));
                }
                let (value, next) = cbor_item(data, next, depth + 1)?;
                pairs.push((key, value));
                pos = next;
            }
            Ok((Cbor::Map(pairs), pos))
        }
        _ => {
            let (value, next) = cbor_item(data, pos, depth + 1)?;
            Ok((Cbor::Tag(arg, Box::new(value)), next))
        }
    }
}

fn cbor_simple(data: &[u8], pos: usize, info: u8) -> core::result::Result<(Cbor<'_>, usize), Why> {
    match info {
        20 => Ok((Cbor::Bool(false), pos)),
        21 => Ok((Cbor::Bool(true), pos)),
        22 | 23 => Ok((Cbor::Null, pos)),
        25..=27 => {
            let width = 1usize << (info - 24);
            if data.len() - pos < width {
                return Err(truncated());
            }
            Ok((Cbor::Float, pos + width))
        }
        _ => Err(why("a CBOR simple value is not accepted")),
    }
}

fn cbor_head(out: &mut Vec<u8>, major: u8, value: u64) {
    if value < 24 {
        out.push(major << 5 | value as u8);
        return;
    }
    let (info, width) = match value {
        v if v < 1 << 8 => (24u8, 1usize),
        v if v < 1 << 16 => (25, 2),
        v if v < 1 << 32 => (26, 4),
        _ => (27, 8),
    };
    out.push(major << 5 | info);
    out.extend_from_slice(&value.to_be_bytes()[8 - width..]);
}

fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_head(out, 2, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// The bytes a COSE_Sign1 signature signs: the array
/// `["Signature1", protected, b"", payload]`.
fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(protected.len() + payload.len() + 32);
    cbor_head(&mut out, 4, 4);
    cbor_head(&mut out, 3, 10);
    out.extend_from_slice(b"Signature1");
    cbor_bytes(&mut out, protected);
    cbor_bytes(&mut out, b"");
    cbor_bytes(&mut out, payload);
    out
}

// ---------------------------------------------------------------------------
// JUMBF
// ---------------------------------------------------------------------------

/// A box: its type, and where its content starts and the box ends.
#[derive(Clone, Copy)]
struct JBox<'a> {
    kind: &'a [u8],
    start: usize,
    end: usize,
}

/// The boxes laid end to end in `buf[start..end]`.
fn boxes(buf: &[u8], start: usize, end: usize) -> core::result::Result<Vec<JBox<'_>>, Why> {
    let mut out = Vec::new();
    let mut pos = start;
    while pos < end {
        if end - pos < 8 {
            return Err(why("a JUMBF box is truncated"));
        }
        let mut size = u64::from(u32::from_be_bytes([
            buf[pos],
            buf[pos + 1],
            buf[pos + 2],
            buf[pos + 3],
        ]));
        let kind = &buf[pos + 4..pos + 8];
        let mut header = 8u64;
        if size == 1 {
            if end - pos < 16 {
                return Err(why("a JUMBF box is truncated"));
            }
            let mut wide = [0u8; 8];
            wide.copy_from_slice(&buf[pos + 8..pos + 16]);
            size = u64::from_be_bytes(wide);
            header = 16;
        } else if size == 0 {
            size = (end - pos) as u64;
        }
        if size < header || size > (end - pos) as u64 {
            return Err(why("a JUMBF box has a bad size"));
        }
        let size = size as usize;
        out.push(JBox {
            kind,
            start: pos + header as usize,
            end: pos + size,
        });
        pos += size;
    }
    Ok(out)
}

/// The type and label of a `jumb` superbox.
fn description<'a>(
    buf: &'a [u8],
    b: &JBox<'a>,
) -> core::result::Result<(&'a [u8], Option<&'a str>), Why> {
    if b.kind != JUMB {
        return Err(why("expected a JUMBF superbox"));
    }
    let children = boxes(buf, b.start, b.end)?;
    let first = match children.first() {
        Some(first) if first.kind == JUMD => first,
        _ => return Err(why("a JUMBF superbox has no description box")),
    };
    let d = &buf[first.start..first.end];
    // A 16-byte type, one byte of flags, then the label when bit 1 is set.
    if d.len() < 17 {
        return Err(why("a JUMBF description box is truncated"));
    }
    let mut label = None;
    if d[16] & 0x02 != 0 {
        let nul = d[17..]
            .iter()
            .position(|c| *c == 0)
            .ok_or_else(|| why("a JUMBF label is not terminated"))?;
        let text = core::str::from_utf8(&d[17..17 + nul])
            .map_err(|_| why("a JUMBF label is not UTF-8"))?;
        label = Some(text);
    }
    Ok((&d[..16], label))
}

/// The label of a `jumb` superbox and its content boxes.
fn superbox<'a>(buf: &'a [u8], b: &JBox<'a>) -> core::result::Result<Vec<JBox<'a>>, Why> {
    description(buf, b)?;
    let mut all = boxes(buf, b.start, b.end)?;
    all.remove(0);
    Ok(all)
}

fn label_of<'a>(buf: &'a [u8], b: &JBox<'a>) -> core::result::Result<Option<&'a str>, Why> {
    if b.kind != JUMB {
        return Ok(None);
    }
    Ok(description(buf, b)?.1)
}

/// The content of the single `cbor` box inside the one superbox of `parts`
/// labelled with one of `labels`, which must be of type `kind`.
fn only_cbor_content<'a>(
    store: &'a [u8],
    parts: &[JBox<'a>],
    labels: &[&str],
    kind: &[u8; 16],
    what: &str,
) -> core::result::Result<&'a [u8], Why> {
    let mut found = Vec::new();
    for part in parts {
        if label_of(store, part)?.is_some_and(|l| labels.contains(&l)) {
            found.push(*part);
        }
    }
    let [only] = found.as_slice() else {
        return Err(format!("the manifest does not have exactly one {what}"));
    };
    if description(store, only)?.0 != kind {
        return Err(format!("the manifest {what} box has the wrong type"));
    }
    let content = superbox(store, only)?;
    match content.as_slice() {
        [single] if single.kind == CBOR => Ok(&store[single.start..single.end]),
        _ => Err(format!("the manifest {what} is not a single CBOR box")),
    }
}

// ---------------------------------------------------------------------------
// The signature over the claim
// ---------------------------------------------------------------------------

/// The C2PA signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Alg {
    Ed25519,
    Es256,
    Es384,
    Es512,
    Ps256,
    Ps384,
    Ps512,
}

impl Alg {
    fn from_cose(alg: i128) -> Option<Self> {
        Some(match alg {
            -8 => Alg::Ed25519,
            -7 => Alg::Es256,
            -35 => Alg::Es384,
            -36 => Alg::Es512,
            -37 => Alg::Ps256,
            -38 => Alg::Ps384,
            -39 => Alg::Ps512,
            _ => return None,
        })
    }

    /// The name a host checks it under.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Alg::Ed25519 => "Ed25519",
            Alg::Es256 => "ES256",
            Alg::Es384 => "ES384",
            Alg::Es512 => "ES512",
            Alg::Ps256 => "PS256",
            Alg::Ps384 => "PS384",
            Alg::Ps512 => "PS512",
        }
    }
}

/// The signature over a manifest's claim, with what it is checked with.
#[derive(Debug, Clone)]
pub(crate) struct ClaimSignature {
    /// The signing certificate, DER, exactly as it sits in the signature.
    pub(crate) leaf: Vec<u8>,
    /// The COSE algorithm number the signed header names.
    pub(crate) alg: i128,
    /// The bytes that were signed.
    pub(crate) data: Vec<u8>,
    pub(crate) signature: Vec<u8>,
}

/// What is left to check of a claim signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SignatureCheck {
    /// Checked here, and it holds.
    Holds,
    /// The host checks it with this algorithm.
    Host(Alg),
}

const DOES_NOT_CHECK_OUT: &str =
    "the manifest signature does not check out with the certificate it carries";

/// The signature over the claim of the manifest labelled `label`, with its
/// signing certificate. Nothing is checked with a key yet: see
/// [`check_claim_signature`].
pub(crate) fn claim_signature(
    store: &[u8],
    label: &str,
) -> core::result::Result<ClaimSignature, Why> {
    let top = boxes(store, 0, store.len())?;
    let root = match top.as_slice() {
        [root] if root.kind == JUMB => *root,
        _ => return Err(why("the manifest store is not a single JUMBF superbox")),
    };
    if description(store, &root)? != (&uuid(b"c2pa")[..], Some(STORE_LABEL)) {
        return Err(why("the manifest store is not a c2pa manifest store"));
    }
    let manifests = superbox(store, &root)?;
    let mut found = Vec::new();
    for m in &manifests {
        if label_of(store, m)? == Some(label) {
            found.push(*m);
        }
    }
    let [manifest] = found.as_slice() else {
        return Err(why("the manifest is not in the store exactly once"));
    };
    if description(store, manifest)?.0 != uuid(b"c2ma") {
        return Err(why("the manifest is not a standard C2PA manifest"));
    }
    let parts = superbox(store, manifest)?;
    let claim = only_cbor_content(store, &parts, CLAIM_LABELS, &uuid(b"c2cl"), "claim")?;
    let signature = only_cbor_content(
        store,
        &parts,
        &[SIGNATURE_LABEL],
        &uuid(b"c2cs"),
        "signature",
    )?;
    signed_leaf(&cbor_decode(signature)?, claim)
}

fn not_cose() -> Why {
    why("the manifest signature is not a COSE_Sign1 signature")
}

fn malformed_headers() -> Why {
    why("the manifest signature headers are malformed")
}

fn map_get<'a, 'b>(map: &'b [(Cbor<'a>, Cbor<'a>)], key: i128) -> Option<&'b Cbor<'a>> {
    map.iter()
        .find(|(k, _)| *k == Cbor::Int(key))
        .map(|(_, v)| v)
}

fn signed_leaf(cose: &Cbor<'_>, claim: &[u8]) -> core::result::Result<ClaimSignature, Why> {
    let cose = match cose {
        Cbor::Tag(COSE_SIGN1_TAG, inner) => inner.as_ref(),
        Cbor::Tag(..) => return Err(not_cose()),
        other => other,
    };
    let Cbor::Array(items) = cose else {
        return Err(not_cose());
    };
    let [protected_raw, unprotected, payload, signature] = items.as_slice() else {
        return Err(not_cose());
    };
    let (Cbor::Bytes(protected_raw), Cbor::Map(unprotected)) = (protected_raw, unprotected) else {
        return Err(malformed_headers());
    };
    if *payload != Cbor::Null {
        return Err(why(
            "the manifest signature does not have a detached payload",
        ));
    }
    let signature = match signature {
        Cbor::Bytes(s) if !s.is_empty() => *s,
        _ => return Err(why("the manifest signature is malformed")),
    };
    let protected = if protected_raw.is_empty() {
        Vec::new()
    } else {
        match cbor_decode(protected_raw)? {
            Cbor::Map(pairs) => pairs,
            _ => return Err(malformed_headers()),
        }
    };
    if protected.iter().any(|(k, _)| !matches!(k, Cbor::Int(_))) {
        return Err(why(
            "the manifest signature's signed header has a label that is not a number",
        ));
    }
    for (key, _) in unprotected {
        match key {
            Cbor::Int(X5CHAIN) | Cbor::Text("x5chain") => {
                return Err(why(
                    "the manifest signature carries a certificate chain outside its signed header",
                ))
            }
            Cbor::Int(_) => {}
            Cbor::Text(t) if UNPROTECTED_TEXT_LABELS.contains(t) => {}
            _ => {
                return Err(why(
                    "the manifest signature's unsigned header has an unexpected label",
                ))
            }
        }
    }
    let leaf = match map_get(&protected, X5CHAIN) {
        Some(Cbor::Bytes(cert)) if !cert.is_empty() => *cert,
        Some(Cbor::Array(chain))
            if !chain.is_empty()
                && chain
                    .iter()
                    .all(|c| matches!(c, Cbor::Bytes(b) if !b.is_empty())) =>
        {
            match &chain[0] {
                Cbor::Bytes(cert) => *cert,
                _ => {
                    return Err(why(
                        "the manifest signature has no certificate chain in its signed header",
                    ))
                }
            }
        }
        _ => {
            return Err(why(
                "the manifest signature has no certificate chain in its signed header",
            ))
        }
    };
    let alg = match map_get(&protected, COSE_ALG) {
        Some(Cbor::Int(alg)) => *alg,
        _ => return Err(why("the manifest signature does not name its algorithm")),
    };
    Ok(ClaimSignature {
        leaf: leaf.to_vec(),
        alg,
        data: sig_structure(protected_raw, claim),
        signature: signature.to_vec(),
    })
}

/// Checks that the signing certificate's key fits the algorithm, and checks
/// an Ed25519 signature here. For the other algorithms the host checks the
/// signature with its own platform's code.
pub(crate) fn check_claim_signature(
    signed: &ClaimSignature,
) -> core::result::Result<SignatureCheck, Why> {
    let alg = Alg::from_cose(signed.alg).ok_or_else(|| {
        why("the manifest signature uses an algorithm this verifier does not support")
    })?;
    let certificate = der::certificate(&signed.leaf)
        .ok_or_else(|| why("the signing certificate could not be read"))?;
    let fits = match (alg, &certificate.key) {
        (Alg::Ed25519, PublicKey::Ed25519(_)) => signed.signature.len() == 64,
        (Alg::Es256, PublicKey::Ec { coordinate: 32 }) => signed.signature.len() == 64,
        (Alg::Es384, PublicKey::Ec { coordinate: 48 }) => signed.signature.len() == 96,
        (Alg::Es512, PublicKey::Ec { coordinate: 66 }) => signed.signature.len() == 132,
        (Alg::Ps256 | Alg::Ps384 | Alg::Ps512, PublicKey::Rsa { bits }) => *bits >= 2048,
        _ => false,
    };
    if !fits {
        return Err(why(
            "the signing certificate's key does not fit the algorithm",
        ));
    }
    match &certificate.key {
        PublicKey::Ed25519(key) => {
            match crate::keys::verify(key, &signed.data, &signed.signature) {
                Ok(true) => Ok(SignatureCheck::Holds),
                _ => Err(why(DOES_NOT_CHECK_OUT)),
            }
        }
        _ => Ok(SignatureCheck::Host(alg)),
    }
}

/// The refusal for a signature the host found not to hold.
pub(crate) fn signature_refused() -> Why {
    why(DOES_NOT_CHECK_OUT)
}

// ---------------------------------------------------------------------------
// Finding the store in a file
// ---------------------------------------------------------------------------

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

/// The media types whose store is looked for here.
pub(crate) fn reads_type(mime: &str) -> bool {
    matches!(
        mime,
        "image/png"
            | "image/jpeg"
            | "audio/wav"
            | "audio/wave"
            | "audio/x-wav"
            | "audio/vnd.wave"
            | "image/webp"
    )
}

/// The C2PA store embedded in a PNG, JPEG, WAV or WebP file. None when files
/// of this type are not read here. A JPEG's store is joined from several
/// pieces, so the store is always a copy.
pub(crate) fn extract(data: &[u8], mime: &str) -> Option<core::result::Result<Vec<u8>, Why>> {
    match mime {
        "image/png" => Some(png_store(data).map(<[u8]>::to_vec)),
        "image/jpeg" => Some(jpeg_store(data)),
        _ if reads_type(mime) => Some(riff_store(data).map(<[u8]>::to_vec)),
        _ => None,
    }
}

fn one_store<T>(mut found: Vec<T>) -> core::result::Result<T, Why> {
    match found.len() {
        0 => Err(why(NO_STORE)),
        1 => Ok(found.remove(0)),
        _ => Err(why("the file has more than one C2PA manifest store")),
    }
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn png_store(data: &[u8]) -> core::result::Result<&[u8], Why> {
    if !data.starts_with(PNG_SIGNATURE) {
        return Err(why("the file is not a PNG image"));
    }
    let mut pos = PNG_SIGNATURE.len();
    let mut found = Vec::new();
    while pos < data.len() {
        if data.len() - pos < 12 {
            return Err(why("a PNG chunk is truncated"));
        }
        let length = be32(&data[pos..]) as usize;
        let kind = &data[pos + 4..pos + 8];
        if length > data.len() - pos - 12 {
            return Err(why("a PNG chunk is truncated"));
        }
        if kind == b"caBX" {
            found.push(&data[pos + 8..pos + 8 + length]);
        }
        pos += 12 + length;
        if kind == b"IEND" {
            break;
        }
    }
    one_store(found)
}

fn riff_store(data: &[u8]) -> core::result::Result<&[u8], Why> {
    if data.len() < 12 || &data[..4] != b"RIFF" {
        return Err(why("the file is not a RIFF file"));
    }
    let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let end = data.len().min(8usize.saturating_add(size));
    let mut pos = 12;
    let mut found = Vec::new();
    while pos < end {
        if end - pos < 8 {
            return Err(why("a RIFF chunk is truncated"));
        }
        let kind = &data[pos..pos + 4];
        let length =
            u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]])
                as usize;
        if length > end - pos - 8 {
            return Err(why("a RIFF chunk is truncated"));
        }
        if kind == b"C2PA" {
            found.push(&data[pos + 8..pos + 8 + length]);
        }
        pos += 8 + length + (length & 1);
    }
    one_store(found)
}

/// The store joined from a JPEG's APP11 segments. Each carries "JP", a
/// 2-byte box number, a 4-byte piece number (from 1), then the box. Later
/// pieces repeat the box header, which is dropped when they are joined.
fn jpeg_store(data: &[u8]) -> core::result::Result<Vec<u8>, Why> {
    if !data.starts_with(b"\xff\xd8") {
        return Err(why("the file is not a JPEG image"));
    }
    let mut pos = 2;
    // By box number, in the order first seen: the pieces with their numbers.
    #[allow(clippy::type_complexity)]
    let mut packets: Vec<(&[u8], Vec<(u32, &[u8])>)> = Vec::new();
    while pos < data.len() {
        if data[pos] != 0xff {
            return Err(why("a JPEG marker is malformed"));
        }
        while pos < data.len() && data[pos] == 0xff {
            pos += 1;
        }
        if pos >= data.len() {
            return Err(why("a JPEG marker is truncated"));
        }
        let marker = data[pos];
        pos += 1;
        if marker == 0xd9 || marker == 0xda {
            break;
        }
        if marker == 0x01 || (0xd0..=0xd7).contains(&marker) {
            continue;
        }
        if data.len() - pos < 2 {
            return Err(why("a JPEG segment is truncated"));
        }
        let length = usize::from(u16::from_be_bytes([data[pos], data[pos + 1]]));
        if length < 2 || length > data.len() - pos {
            return Err(why("a JPEG segment is truncated"));
        }
        let segment = &data[pos + 2..pos + length];
        pos += length;
        if marker == 0xeb && segment.len() >= 8 && &segment[..2] == b"JP" {
            let instance = &segment[2..4];
            let sequence = be32(&segment[4..8]);
            let piece = (sequence, &segment[8..]);
            match packets.iter_mut().find(|(i, _)| *i == instance) {
                Some((_, parts)) => parts.push(piece),
                None => packets.push((instance, vec![piece])),
            }
        }
    }
    let store_uuid = uuid(b"c2pa");
    let mut found = Vec::new();
    for (_, parts) in &packets {
        let first = parts[0].1;
        if first.len() < 40 || &first[4..8] != JUMB || &first[12..16] != JUMD {
            continue;
        }
        if first[16..32] != store_uuid {
            continue;
        }
        let in_order = parts
            .iter()
            .enumerate()
            .all(|(i, (sequence, _))| u64::from(*sequence) == i as u64 + 1);
        if !in_order {
            return Err(why("the JPEG C2PA segments are out of order"));
        }
        let size = be32(first) as usize;
        let mut joined = first.to_vec();
        for (_, part) in &parts[1..] {
            if part.get(..8) != Some(&first[..8]) {
                return Err(why("a JPEG C2PA segment does not continue the store"));
            }
            joined.extend_from_slice(&part[8..]);
        }
        if joined.len() != size {
            return Err(why("the JPEG C2PA segments do not add up to the store"));
        }
        found.push(joined);
    }
    one_store(found)
}

/// The first bytes of every C2PA manifest store (the type of its JUMBF box),
/// the label of a covenant, and how a file's XMP names a manifest stored at
/// a web address. Bytes that hold any of them may hold a manifest, whatever
/// a reader says.
const MANIFEST_MARKERS: [&[u8]; 3] = [
    b"c2pa\x00\x11\x00\x10\x80\x00\x00\xaa\x00\x38\x9b\x71",
    crate::covenant::COVENANT_LABEL.as_bytes(),
    b"dcterms:provenance",
];

/// Whether the bytes show that a manifest may be there.
pub(crate) fn may_hold_manifest(data: &[u8]) -> bool {
    MANIFEST_MARKERS
        .iter()
        .any(|marker| data.windows(marker.len()).any(|w| w == *marker))
}

/// The media type the bytes show, for the kinds of recording C2PA readers
/// read (WAV, MP3, FLAC, MP4 audio), or None for any other bytes.
pub(crate) fn audio_type_of(data: &[u8]) -> Option<&'static str> {
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        return Some("audio/wav");
    }
    if data.starts_with(b"fLaC") {
        return Some("audio/flac");
    }
    if data.len() >= 8 && &data[4..8] == b"ftyp" {
        return Some("audio/mp4");
    }
    // An ID3 tag, or an MPEG audio frame: eleven sync bits, and a layer that
    // is not 0 (layer 0 is an AAC stream).
    let frame = data.len() > 1 && data[0] == 0xFF && data[1] & 0xE0 == 0xE0 && data[1] & 0x06 != 0;
    if data.starts_with(b"ID3") || frame {
        return Some("audio/mpeg");
    }
    None
}

/// The one name `audio_type_of` uses for a sound media type: the other
/// names of WAV become `audio/wav`.
pub(crate) fn plain_audio_type(mime: &str) -> &str {
    match mime {
        "audio/wave" | "audio/x-wav" | "audio/vnd.wave" => "audio/wav",
        other => other,
    }
}

/// The words for a file type whose store is not looked for here.
pub(crate) const TYPE_NOT_READ: &str = "the manifest store of this file type is not read here";

/// The store in a file, exactly one of it.
///
/// The request is `{"fn": "manifestStore", "mime"}`, with the file's bytes
/// beside it. The answer is `{"storeB64", "storeReason", "readsType",
/// "mayHoldManifest", "audioType"}`: the store in standard base64 and no
/// reason, or no store and the reason. `readsType` says whether files of
/// this type are read here at all (PNG, JPEG, WAV and WebP).
/// `mayHoldManifest` says whether the bytes show that a manifest may be
/// there, and `audioType` is the kind of recording the bytes are, or null.
/// Hand `storeB64`, `storeReason`, `mayHoldManifest` and `audioType` to
/// `c2paStep` as they are.
pub(crate) fn manifest_store_bytes(request: &Value, data: &[u8]) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    use base64::{engine::general_purpose::STANDARD, Engine};
    let members = object(request, &["fn", "mime"])?;
    let mime = members
        .get("mime")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("\"mime\" must be a string".into()))?;
    let mut answer = match extract(data, mime) {
        None => json!({"storeB64": null, "storeReason": TYPE_NOT_READ, "readsType": false}),
        Some(Ok(store)) => {
            json!({"storeB64": STANDARD.encode(store), "storeReason": null, "readsType": true})
        }
        Some(Err(reason)) => json!({"storeB64": null, "storeReason": reason, "readsType": true}),
    };
    answer["mayHoldManifest"] = json!(may_hold_manifest(data));
    answer["audioType"] = json!(audio_type_of(data));
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbor_reads_what_python_reads() {
        assert_eq!(cbor_decode(&[0x18, 0x05]), Ok(Cbor::Int(5)));
        assert_eq!(cbor_decode(&[0x20]), Ok(Cbor::Int(-1)));
        assert_eq!(
            cbor_decode(&[0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
            Ok(Cbor::Int(-18446744073709551616))
        );
        assert!(cbor_decode(&[0x5f]).is_err());
        assert!(cbor_decode(&[0xf8, 0x20]).is_err());
        assert!(cbor_decode(&[0xa2, 0x01, 0x01, 0x01, 0x02]).is_err());
        assert!(cbor_decode(&[0xa1, 0xf6, 0x01]).is_err());
        assert!(cbor_decode(&[0x01, 0x01]).is_err());
        let mut deep = vec![0x81u8; 17];
        deep.push(0x01);
        assert_eq!(
            cbor_decode(&deep).unwrap_err(),
            "CBOR data is nested too deeply"
        );
        assert!(cbor_decode(&deep[1..]).is_ok());
    }

    #[test]
    fn sig_structure_is_cbor() {
        let s = sig_structure(&[0xa1, 0x01, 0x27], b"claim");
        assert_eq!(
            cbor_decode(&s),
            Ok(Cbor::Array(vec![
                Cbor::Text("Signature1"),
                Cbor::Bytes(&[0xa1, 0x01, 0x27]),
                Cbor::Bytes(b""),
                Cbor::Bytes(b"claim"),
            ]))
        );
    }
}
