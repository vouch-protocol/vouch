//! BitstringStatusList revocation/suspension checks.
//!
//! Port of the TypeScript `status-list.ts` (W3C VC-BITSTRING-STATUS-LIST). The
//! bitstring is GZIP-compressed and multibase base64url-no-pad encoded (prefix
//! 'u'). Bit `i` lives at byte `i >> 3`, position `7 - (i % 8)` (MSB first).
//!
//! The core's job is verification. [`check_credential_status`] is the check a
//! verifier must run for a credential that carries `credentialStatus`: it
//! verifies each list's proof with the issuer's key, the list's issuer and
//! validity window, applies the strict profile (shared with every language in
//! `test-vectors/bitstring-status-list/strict-profile.json`) and reads the bit.
//! Encoding is provided for issuers; decoding (gunzip) is deterministic
//! regardless of the compressor, so verification interoperates with lists
//! produced by any SDK.

#[allow(unused_imports)]
use crate::prelude::*;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
#[cfg(feature = "std")]
use flate2::{Crc, Decompress, FlushDecompress, Status};
use serde_json::{Map, Value};

use crate::error::{CoreError, Result};
use crate::time::{check_clock_skew, parse_protocol_time_ns, window_state_ns, WindowState};

pub const DEFAULT_BITSTRING_LENGTH: usize = 131_072;
pub const MULTIBASE_BASE64URL_PREFIX: char = 'u';

/// Maximum decompressed bitstring size. The protocol minimum is 16 KiB (131072
/// bits); this 16 MiB ceiling (over 134 million entries) is far above any real
/// list while preventing a gzip-bomb denial of service from an attacker-supplied
/// `encodedList` that expands to gigabytes.
pub const MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

pub const STATUS_PURPOSE_REVOCATION: &str = "revocation";
pub const STATUS_PURPOSE_SUSPENSION: &str = "suspension";
pub const STATUS_PURPOSE_MESSAGE: &str = "message";
/// The status purposes a list and an entry may name.
pub const VALID_STATUS_PURPOSES: [&str; 3] = [
    STATUS_PURPOSE_REVOCATION,
    STATUS_PURPOSE_SUSPENSION,
    STATUS_PURPOSE_MESSAGE,
];
pub const BITSTRING_STATUS_LIST_CREDENTIAL_TYPE: &str = "BitstringStatusListCredential";
pub const BITSTRING_STATUS_LIST_SUBJECT_TYPE: &str = "BitstringStatusList";
pub const BITSTRING_STATUS_LIST_ENTRY_TYPE: &str = "BitstringStatusListEntry";

fn err(msg: &str) -> CoreError {
    CoreError::Json(msg.to_string())
}

// gzip header flags (RFC 1952).
#[cfg(feature = "std")]
const FHCRC: u8 = 0x02;
#[cfg(feature = "std")]
const FEXTRA: u8 = 0x04;
#[cfg(feature = "std")]
const FNAME: u8 = 0x08;
#[cfg(feature = "std")]
const FCOMMENT: u8 = 0x10;
#[cfg(feature = "std")]
const FRESERVED: u8 = 0xe0;

#[cfg(feature = "std")]
fn crc32(data: &[u8]) -> u32 {
    let mut c = Crc::new();
    c.update(data);
    c.sum()
}

/// CRC-32 (the gzip trailer's checksum, reflected polynomial 0xEDB88320) for
/// the `no_std` build, which has no flate2. Bit by bit: the same value as
/// flate2's table-driven one, with no table to keep in a small flash.
#[cfg(not(feature = "std"))]
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn too_large() -> CoreError {
    CoreError::Json(format!(
        "decompressed status list exceeds the {MAX_DECOMPRESSED_BYTES}-byte limit"
    ))
}

/// Decompress exactly one gzip member (RFC 1952) with nothing after it:
/// compression method 8, no reserved flag bits, a correct header CRC when one
/// is present, a complete deflate stream, and a correct CRC-32 and size. The
/// output is capped at [`MAX_DECOMPRESSED_BYTES`].
#[cfg(feature = "std")]
fn gunzip_one_member(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b {
        return Err(err("encodedList is not a gzip member"));
    }
    if data[2] != 8 {
        return Err(err("gzip compression method is not deflate"));
    }
    let flags = data[3];
    if flags & FRESERVED != 0 {
        return Err(err("gzip header sets reserved flag bits"));
    }
    let truncated = || err("gzip header is truncated");
    let mut pos = 10usize;
    if flags & FEXTRA != 0 {
        let x = data.get(pos..pos + 2).ok_or_else(truncated)?;
        pos += 2 + usize::from(u16::from_le_bytes([x[0], x[1]]));
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            let nul = data
                .get(pos..)
                .and_then(|rest| rest.iter().position(|&b| b == 0))
                .ok_or_else(truncated)?;
            pos += nul + 1;
        }
    }
    if flags & FHCRC != 0 {
        let h = data.get(pos..pos + 2).ok_or_else(truncated)?;
        let want = u16::from_le_bytes([h[0], h[1]]);
        if (crc32(&data[..pos]) & 0xffff) as u16 != want {
            return Err(err("gzip header CRC does not match"));
        }
        pos += 2;
    }
    let body = data.get(pos..).ok_or_else(truncated)?;

    let mut inflater = Decompress::new(false);
    let mut out: Vec<u8> = Vec::new();
    loop {
        if out.len() > MAX_DECOMPRESSED_BYTES {
            return Err(too_large());
        }
        let room = (MAX_DECOMPRESSED_BYTES + 1 - out.len()).min(1 << 16);
        out.reserve(room);
        let in_before = inflater.total_in();
        let out_before = out.len();
        let status = inflater
            .decompress_vec(&body[in_before as usize..], &mut out, FlushDecompress::None)
            .map_err(|_| err("encodedList is not a valid gzip member"))?;
        if status == Status::StreamEnd {
            break;
        }
        if inflater.total_in() == in_before && out.len() == out_before {
            // No progress and no end of stream: the member is truncated.
            return Err(err("encodedList gzip member is truncated"));
        }
    }
    if out.len() > MAX_DECOMPRESSED_BYTES {
        return Err(too_large());
    }
    let trailer = &body[inflater.total_in() as usize..];
    if trailer.len() < 8 {
        return Err(err("encodedList gzip member is truncated"));
    }
    if trailer.len() > 8 {
        return Err(err("encodedList has data after its gzip member"));
    }
    let crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    if crc != crc32(&out) || size != out.len() as u32 {
        return Err(err("gzip CRC-32 or size does not match"));
    }
    Ok(out)
}

/// The refusal for reading a status list in a `no_std` build. Bitstring
/// status lists are gzip-compressed, and the gzip reader (flate2) is part of
/// the `std` build only. Writing one ([`encode_bitstring`]) is pure Rust and
/// works in both builds.
#[cfg(not(feature = "std"))]
fn no_gzip() -> CoreError {
    CoreError::Json("reading gzip status lists needs the std feature of vouch-core".into())
}

#[cfg(not(feature = "std"))]
fn gunzip_one_member(_data: &[u8]) -> Result<Vec<u8>> {
    Err(no_gzip())
}

/// Decode an `encodedList` under the strict profile: the multibase prefix 'u'
/// followed by base64url with no padding and canonical trailing bits, holding
/// exactly one gzip member and nothing after it, which decompresses to at most
/// 16 MiB and to at least 131,072 bits.
pub fn decode_bitstring(encoded: &str) -> Result<Vec<u8>> {
    let body = encoded
        .strip_prefix(MULTIBASE_BASE64URL_PREFIX)
        .ok_or_else(|| CoreError::Json("encodedList must use multibase prefix 'u'".into()))?;
    // URL_SAFE_NO_PAD refuses padding, other alphabets and non-canonical
    // trailing bits.
    let compressed = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|e| CoreError::Json(format!("bad base64url: {e}")))?;
    let out = gunzip_one_member(&compressed)?;
    if out.len() * 8 < DEFAULT_BITSTRING_LENGTH {
        return Err(CoreError::Json(format!(
            "decoded bitstring length {} is below the protocol minimum ({DEFAULT_BITSTRING_LENGTH})",
            out.len() * 8
        )));
    }
    Ok(out)
}

/// The fixed gzip header (RFC 1952): magic, CM=8, FLG=0, MTIME=0, XFL=2
/// (maximum compression), OS=255 (unknown).
const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x02, 0xff];

/// Encode a raw bitstring to the multibase GZIP form (issuer side): one gzip
/// member with the fixed header above, a level-9 deflate body written exactly
/// as zlib writes it (see [`crate::zdeflate`]), and the CRC-32 and size. Every
/// SDK encodes through this function, so the same bits always give the same
/// `encodedList`, the one the shared vector pins.
pub fn encode_bitstring(bits: &[u8]) -> Result<String> {
    if bits.len() > MAX_DECOMPRESSED_BYTES {
        return Err(too_large());
    }
    let body = crate::zdeflate::deflate_raw(bits);
    let mut member = Vec::with_capacity(GZIP_HEADER.len() + body.len() + 8);
    member.extend_from_slice(&GZIP_HEADER);
    member.extend_from_slice(&body);
    member.extend_from_slice(&crc32(bits).to_le_bytes());
    member.extend_from_slice(&(bits.len() as u32).to_le_bytes());
    Ok(format!(
        "{}{}",
        MULTIBASE_BASE64URL_PREFIX,
        URL_SAFE_NO_PAD.encode(member)
    ))
}

/// Read bit `index` from a raw bitstring.
pub fn get_status(bits: &[u8], index: usize) -> Result<bool> {
    let byte = index >> 3;
    if byte >= bits.len() {
        return Err(CoreError::Json(format!(
            "index {index} out of range for {}-bit list",
            bits.len() * 8
        )));
    }
    let pos = 7 - (index % 8);
    Ok(bits[byte] & (1 << pos) != 0)
}

/// Set bit `index` in a raw bitstring (issuer side).
pub fn set_status(bits: &mut [u8], index: usize, value: bool) -> Result<()> {
    let byte = index >> 3;
    if byte >= bits.len() {
        return Err(CoreError::Json(format!("index {index} out of range")));
    }
    let pos = 7 - (index % 8);
    if value {
        bits[byte] |= 1 << pos;
    } else {
        bits[byte] &= !(1 << pos);
    }
    Ok(())
}

/// The index a status entry names: "0" or a decimal number with no sign,
/// spaces or leading zeros, at most 10 digits (far past any list this module
/// decodes).
fn parse_index(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 10 || !b.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    s.parse::<usize>().ok()
}

/// Read a credential's bit from a fetched BitstringStatusListCredential under
/// the strict profile. Returns Ok(true) if the referenced bit is set.
///
/// This applies the profile and reads the bit only: it does NOT check the
/// list's signature, its issuer or its validity window. A verifier MUST call
/// [`check_credential_status`], which does all of that, rather than this.
///
/// The strict profile: `statusSize`, when present on the entry or the list, is
/// a number equal to 1; `statusListIndex` is
/// a string matching `^(0|[1-9][0-9]*)$` inside the bitstring; `statusPurpose` is one of
/// "revocation", "suspension" or "message" on both sides and the two match;
/// the list's `type` is an array containing "BitstringStatusListCredential";
/// its `id` equals the entry's `statusListCredential`; and `encodedList`
/// follows [`decode_bitstring`].
pub fn verify_status(credential_status: &Value, status_list_credential: &Value) -> Result<bool> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential_status, status_list_credential);
    let cs = credential_status
        .as_object()
        .ok_or_else(|| CoreError::Json("credentialStatus must be an object".into()))?;
    let sl = status_list_credential
        .as_object()
        .ok_or_else(|| CoreError::Json("statusListCredential must be an object".into()))?;

    if cs.get("type").and_then(|v| v.as_str()) != Some(BITSTRING_STATUS_LIST_ENTRY_TYPE) {
        return Err(CoreError::Json(format!(
            "credentialStatus.type must be {BITSTRING_STATUS_LIST_ENTRY_TYPE}"
        )));
    }
    let referenced = cs
        .get("statusListCredential")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CoreError::Json("credentialStatus.statusListCredential is required".into())
        })?;
    if sl.get("id").and_then(|v| v.as_str()) != Some(referenced) {
        return Err(err(
            "status list credential id does not match the credential's statusListCredential",
        ));
    }
    let has_type = sl
        .get("type")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .any(|t| t.as_str() == Some(BITSTRING_STATUS_LIST_CREDENTIAL_TYPE))
        })
        .unwrap_or(false);
    if !has_type {
        return Err(CoreError::Json(format!(
            "status list type must be an array containing {BITSTRING_STATUS_LIST_CREDENTIAL_TYPE}"
        )));
    }
    let subject = sl
        .get("credentialSubject")
        .and_then(|v| v.as_object())
        .ok_or_else(|| CoreError::Json("status list has no credentialSubject".into()))?;
    if subject.get("type").and_then(|v| v.as_str()) != Some(BITSTRING_STATUS_LIST_SUBJECT_TYPE) {
        return Err(CoreError::Json(format!(
            "credentialSubject.type must be {BITSTRING_STATUS_LIST_SUBJECT_TYPE}"
        )));
    }
    let declared = cs.get("statusPurpose").and_then(|v| v.as_str());
    match declared {
        Some(p) if VALID_STATUS_PURPOSES.contains(&p) => {}
        _ => {
            return Err(err(
                "credentialStatus.statusPurpose must be revocation, suspension or message",
            ))
        }
    }
    if declared != subject.get("statusPurpose").and_then(|v| v.as_str()) {
        return Err(CoreError::Json("statusPurpose mismatch".into()));
    }
    // statusSize defaults to 1 on the entry and on the list. Any JSON number
    // equal to 1 is accepted (1 and 1.0 are one number in JavaScript); any
    // other value (2, 1.5, "1", true, null) is not a one-bit list.
    for holder in [cs, subject] {
        if let Some(size) = holder.get("statusSize") {
            let one = matches!(size, Value::Number(n) if n.as_f64() == Some(1.0));
            if !one {
                return Err(err("statusSize must be 1 (one bit per credential)"));
            }
        }
    }
    let index = match cs.get("statusListIndex") {
        Some(Value::String(s)) => parse_index(s).ok_or_else(|| {
            err("statusListIndex must be a decimal string with no sign, spaces or leading zeros")
        })?,
        _ => return Err(err("credentialStatus.statusListIndex must be a string")),
    };
    let encoded = subject
        .get("encodedList")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CoreError::Json("credentialSubject.encodedList is required".into()))?;

    let bits = decode_bitstring(encoded)?;
    get_status(&bits, index)
}

// ---------------------------------------------------------------------------
// The full status check a verifier must run
// ---------------------------------------------------------------------------

pub const STATUS_OK: &str = "status_ok";
pub const STATUS_NONE: &str = "no_status";
pub const STATUS_REVOKED: &str = "revoked";
pub const STATUS_SUSPENDED: &str = "suspended";
pub const STATUS_UNAVAILABLE: &str = "status_unavailable";

/// A credential may list several status entries; more than this is refused
/// rather than checked.
pub const MAX_STATUS_ENTRIES: usize = 8;

/// The outcome of [`check_credential_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusCheck {
    /// True when the credential may be accepted on status grounds: it has no
    /// status entry, or every entry was checked and none is set.
    pub ok: bool,
    /// One of [`STATUS_OK`], [`STATUS_NONE`], [`STATUS_REVOKED`],
    /// [`STATUS_SUSPENDED`] or [`STATUS_UNAVAILABLE`].
    pub reason: &'static str,
    /// A short fixed explanation for logs (never a fetched body).
    pub detail: &'static str,
}

const DETAIL_NO_KEY: &str = "no key to check the status list signature with";
const DETAIL_KEY_NOT_KNOWN: &str = "status list carries a proof whose key is not known";
const DETAIL_PROOF_MISSING: &str =
    "status list proof does not carry the post-quantum proof the verifier requires";

impl StatusCheck {
    /// The cause a host logs when the list was refused over which proofs it
    /// carries ([`crate::hybrid::CAUSE_KEY_NOT_KNOWN`],
    /// [`crate::hybrid::CAUSE_PROOF_MISSING`]).
    pub fn proof_cause(&self) -> Option<&'static str> {
        match self.detail {
            DETAIL_NO_KEY | DETAIL_KEY_NOT_KNOWN => Some(crate::hybrid::CAUSE_KEY_NOT_KNOWN),
            DETAIL_PROOF_MISSING => Some(crate::hybrid::CAUSE_PROOF_MISSING),
            _ => None,
        }
    }

    fn unavailable(detail: &'static str) -> Self {
        StatusCheck {
            ok: false,
            reason: STATUS_UNAVAILABLE,
            detail,
        }
    }
}

fn issuer_id(v: Option<&Value>) -> Option<&str> {
    match v {
        Some(Value::String(s)) if !s.is_empty() => Some(s),
        Some(Value::Object(o)) => o
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty()),
        _ => None,
    }
}

/// Check the list's proof: one `eddsa-jcs-2022` proof, or a proof set
/// ([`crate::hybrid::set_members`]: one Ed25519 proof and at most one proof
/// of each post-quantum suite). Every proof needs proofPurpose
/// "assertionMethod" and a verificationMethod of the issuer's DID.
///
/// `required` is what the verifier requires of the credential the list
/// speaks for (its `requirePostQuantum` and `requireSuites` settings, and the
/// post-quantum keys known for the issuer). When it asks for anything
/// post-quantum, a list with the Ed25519 proof alone is refused, every suite
/// it names must be in the set, and every member must verify with its key,
/// so a forged Ed25519 signature cannot serve a clean list. Required or not,
/// every proof present must verify with its key, as a credential's proof set
/// does: a post-quantum proof whose key is not known (its method is not
/// listed under the issuer's assertionMethod) fails the list.
#[allow(clippy::too_many_arguments)]
fn list_proof_ok(
    list: &Value,
    issuer: &str,
    ed25519_key: &[u8],
    mldsa_key: Option<&[u8]>,
    slhdsa128_key: Option<&[u8]>,
    now: i128,
    skew: i128,
    required: crate::hybrid::Required,
) -> core::result::Result<(), &'static str> {
    let proofs: Vec<&Value> = match list.get("proof") {
        Some(p @ Value::Object(_)) => vec![p],
        Some(Value::Array(a)) => a.iter().collect(),
        _ => Vec::new(),
    };
    if proofs.is_empty() || proofs.len() > 3 {
        return Err("status list has no usable proof");
    }
    for p in &proofs {
        if !p.is_object() {
            return Err("status list proof is malformed");
        }
        if !crate::credentials::proof_bound_to_issuer(p, issuer) {
            return Err("status list proof is not made by the credential issuer");
        }
        // The proof's own rules: type, cryptosuite, a valid created, and an
        // expires (when present) that has not passed.
        if !crate::credentials::proof_member_ok(p, issuer, now, skew) {
            return Err("status list proof is malformed or expired");
        }
        // A list's proof made later than now (plus skew) is not yet valid, and
        // one that expires before it is created is never valid.
        let time = |key: &str| {
            p.get(key)
                .and_then(|v| v.as_str())
                .and_then(|t| parse_protocol_time_ns(t).ok())
        };
        match window_state_ns(now, time("created"), time("expires"), skew) {
            WindowState::Ok => {}
            WindowState::NotYetValid => return Err("status list proof is created in the future"),
            WindowState::Expired => return Err("status list proof has expired"),
            WindowState::Inverted => return Err("status list proof expires before it is created"),
        }
    }
    let Some(Value::Array(items)) = list.get("proof") else {
        if required.any() {
            return Err(DETAIL_PROOF_MISSING);
        }
        if crate::hybrid::Suite::of_proof(proofs[0]) != Some(crate::hybrid::Suite::Eddsa) {
            return Err("status list has no usable proof");
        }
        return match crate::data_integrity::verify_proof(list, ed25519_key) {
            Ok(true) => Ok(()),
            _ => Err("status list signature does not verify"),
        };
    };
    let Some(members) = crate::hybrid::set_members(items) else {
        return Err("status list proof set is not one Ed25519 proof and its post-quantum proofs");
    };
    if !required.met_by(&members.suites()) {
        return Err(DETAIL_PROOF_MISSING);
    }
    // The rule a credential's proof set follows: every proof present names
    // a key of the issuer's (listed under assertionMethod, so the host has
    // its key) and verifies with it. A post-quantum proof whose key is not
    // known fails the list, required or not.
    if members.mldsa.is_some() && mldsa_key.is_none()
        || members.slhdsa128.is_some() && slhdsa128_key.is_none()
    {
        return Err(DETAIL_KEY_NOT_KNOWN);
    }
    let verdict = crate::hybrid::verify_set(list, ed25519_key, mldsa_key, slhdsa128_key);
    match verdict {
        Ok(true) => Ok(()),
        _ => Err("status list signature does not verify"),
    }
}

/// Check one fetched list: an object, issued by the credential's issuer,
/// inside its validity window, with a proof by the issuer.
#[allow(clippy::too_many_arguments)]
fn list_ok(
    list: &Value,
    issuer: &str,
    ed25519_key: &[u8],
    mldsa_key: Option<&[u8]>,
    slhdsa128_key: Option<&[u8]>,
    now: i128,
    skew: i128,
    required: crate::hybrid::Required,
) -> core::result::Result<(), &'static str> {
    if !list.is_object() {
        return Err("status list is not a JSON object");
    }
    if issuer_id(list.get("issuer")) != Some(issuer) {
        return Err("status list issuer is not the credential issuer");
    }
    let bound = |key: &str| -> core::result::Result<Option<i128>, &'static str> {
        match list.get(key) {
            None => Ok(None),
            Some(Value::String(s)) => parse_protocol_time_ns(s)
                .map(Some)
                .map_err(|_| "status list validity window is malformed"),
            Some(_) => Err("status list validity window is malformed"),
        }
    };
    match window_state_ns(now, bound("validFrom")?, bound("validUntil")?, skew) {
        WindowState::Ok => {}
        WindowState::Expired => return Err("status list is expired"),
        WindowState::NotYetValid => return Err("status list is not yet valid"),
        WindowState::Inverted => return Err("status list window is inverted"),
    }
    list_proof_ok(
        list,
        issuer,
        ed25519_key,
        mldsa_key,
        slhdsa128_key,
        now,
        skew,
        required,
    )
}

/// Check every status entry a credential carries, failing closed. A verifier
/// built on this core MUST call it for any credential that carries
/// `credentialStatus` (the Python and TypeScript verifiers do so by default).
///
/// `status_lists` maps each `statusListCredential` URL to the list the caller
/// fetched from it (a URL missing from the map counts as a failed fetch).
/// `issuer_ed25519_key` is the issuer's assertionMethod key; pass `None` for a
/// `did:key` issuer to take the key from the DID. `issuer_mldsa_key` is
/// needed only when a list carries a dual proof.
///
/// For each entry (one object, or an array of at most
/// [`MAX_STATUS_ENTRIES`]): the entry must be a `BitstringStatusListEntry`;
/// the list's `issuer` must equal the credential's issuer; `now` must fall
/// inside the list's validity window (a null bound refuses); every proof on
/// the list must use proofPurpose "assertionMethod" with a verificationMethod
/// of the issuer's DID, carry a `created` no later than now and an `expires`
/// that has not passed (both valid times, never null), and verify with the
/// issuer's key; then the strict profile of
/// [`verify_status`] is applied and the bit read. A set revocation bit gives
/// [`STATUS_REVOKED`], a set suspension bit [`STATUS_SUSPENDED`]; a message bit
/// does not refuse. Any failure gives [`STATUS_UNAVAILABLE`].
///
/// Errors (a caller mistake, not a status result) on a malformed `now` or a
/// skew outside 0..120 seconds.
///
/// Nothing post-quantum is required of the lists here; a verifier that
/// requires post-quantum proofs calls [`check_credential_status_required`].
pub fn check_credential_status(
    credential: &Value,
    status_lists: &Map<String, Value>,
    issuer_ed25519_key: Option<&[u8]>,
    issuer_mldsa_key: Option<&[u8]>,
    now_iso: &str,
    clock_skew_seconds: i64,
) -> Result<StatusCheck> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential, status_lists);
    check_credential_status_required(
        credential,
        status_lists,
        issuer_ed25519_key,
        issuer_mldsa_key,
        None,
        now_iso,
        clock_skew_seconds,
        crate::hybrid::Required::default(),
    )
}

/// [`check_credential_status`] for a verifier that requires post-quantum
/// proofs: `required` is what it requires of the credential (or grant) the
/// lists speak for, and every list's proof must meet it (see the list proof
/// rules above). A list that does not is [`STATUS_UNAVAILABLE`].
#[allow(clippy::too_many_arguments)]
pub fn check_credential_status_required(
    credential: &Value,
    status_lists: &Map<String, Value>,
    issuer_ed25519_key: Option<&[u8]>,
    issuer_mldsa_key: Option<&[u8]>,
    issuer_slhdsa128_key: Option<&[u8]>,
    now_iso: &str,
    clock_skew_seconds: i64,
    required: crate::hybrid::Required,
) -> Result<StatusCheck> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); credential, status_lists);
    let skew = check_clock_skew(clock_skew_seconds)?;
    let now = parse_protocol_time_ns(now_iso)?;
    let Some(obj) = credential.as_object() else {
        return Ok(StatusCheck::unavailable("credential is not an object"));
    };
    let Some(raw) = obj.get("credentialStatus") else {
        return Ok(StatusCheck {
            ok: true,
            reason: STATUS_NONE,
            detail: "credential carries no status entry",
        });
    };
    let entries: Vec<&Value> = match raw {
        Value::Object(_) => vec![raw],
        Value::Array(a) => a.iter().collect(),
        _ => Vec::new(),
    };
    if entries.is_empty() {
        return Ok(StatusCheck::unavailable("credentialStatus is malformed"));
    }
    if entries.len() > MAX_STATUS_ENTRIES {
        return Ok(StatusCheck::unavailable(
            "too many credentialStatus entries",
        ));
    }
    let Some(issuer) = issuer_id(obj.get("issuer")) else {
        return Ok(StatusCheck::unavailable("credential has no issuer"));
    };
    let did_key = if issuer.starts_with("did:key:") {
        crate::keys::did_key_to_ed25519(issuer).ok()
    } else {
        None
    };
    let key: Vec<u8> = match (issuer_ed25519_key, did_key) {
        (Some(k), Some(d)) if k != d.as_slice() => {
            return Ok(StatusCheck::unavailable(
                "the key given is not the did:key issuer's key",
            ))
        }
        (Some(k), _) => k.to_vec(),
        (None, Some(d)) => d,
        (None, None) => return Ok(StatusCheck::unavailable(DETAIL_NO_KEY)),
    };

    let mut checked: Vec<&str> = Vec::new();
    for entry in entries {
        if entry.get("type").and_then(|v| v.as_str()) != Some(BITSTRING_STATUS_LIST_ENTRY_TYPE) {
            return Ok(StatusCheck::unavailable(
                "credentialStatus entry type is not supported",
            ));
        }
        let Some(url) = entry
            .get("statusListCredential")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            return Ok(StatusCheck::unavailable("credentialStatus is malformed"));
        };
        let Some(list) = status_lists.get(url) else {
            return Ok(StatusCheck::unavailable("status list could not be fetched"));
        };
        if !checked.contains(&url) {
            if let Err(detail) = list_ok(
                list,
                issuer,
                &key,
                issuer_mldsa_key,
                issuer_slhdsa128_key,
                now,
                skew,
                required,
            ) {
                return Ok(StatusCheck::unavailable(detail));
            }
            checked.push(url);
        }
        let set = match verify_status(entry, list) {
            Ok(b) => b,
            Err(_) => {
                return Ok(StatusCheck::unavailable(
                    "status list does not match the strict profile",
                ))
            }
        };
        if set {
            match entry.get("statusPurpose").and_then(|v| v.as_str()) {
                Some(STATUS_PURPOSE_REVOCATION) => {
                    return Ok(StatusCheck {
                        ok: false,
                        reason: STATUS_REVOKED,
                        detail: "credential is revoked",
                    })
                }
                Some(STATUS_PURPOSE_SUSPENSION) => {
                    return Ok(StatusCheck {
                        ok: false,
                        reason: STATUS_SUSPENDED,
                        detail: "credential is suspended",
                    })
                }
                _ => {}
            }
        }
    }
    Ok(StatusCheck {
        ok: true,
        reason: STATUS_OK,
        detail: "every status entry checked",
    })
}

// ---------------------------------------------------------------------------
// One list at a time, for hosts that fetch and cache lists themselves
// ---------------------------------------------------------------------------

/// The shape a status list credential must have before its bits are read:
/// `type` is an array holding BitstringStatusListCredential, the subject is a
/// BitstringStatusList with a defined `statusPurpose` (equal to `purpose`
/// when one is given), `statusSize` (when present) is 1, and `encodedList`
/// decodes under the strict profile.
fn list_shape_ok(list: &Value, purpose: Option<&str>) -> core::result::Result<String, String> {
    let has_type = list
        .get("type")
        .and_then(|v| v.as_array())
        .is_some_and(|a| {
            a.iter()
                .any(|t| t.as_str() == Some(BITSTRING_STATUS_LIST_CREDENTIAL_TYPE))
        });
    if !has_type {
        return Err(format!(
            "status list type must be an array containing {BITSTRING_STATUS_LIST_CREDENTIAL_TYPE}"
        ));
    }
    let subject = list
        .get("credentialSubject")
        .and_then(|v| v.as_object())
        .ok_or("status list has no credentialSubject")?;
    if subject.get("type").and_then(|v| v.as_str()) != Some(BITSTRING_STATUS_LIST_SUBJECT_TYPE) {
        return Err(format!(
            "credentialSubject.type must be {BITSTRING_STATUS_LIST_SUBJECT_TYPE}"
        ));
    }
    let declared = match subject.get("statusPurpose").and_then(|v| v.as_str()) {
        Some(p) if VALID_STATUS_PURPOSES.contains(&p) => p,
        _ => return Err("statusPurpose must be revocation, suspension or message".into()),
    };
    if purpose.is_some_and(|want| want != declared) {
        return Err("statusPurpose mismatch".into());
    }
    if let Some(size) = subject.get("statusSize") {
        if !matches!(size, Value::Number(n) if n.as_f64() == Some(1.0)) {
            return Err("statusSize must be 1 (one bit per credential)".into());
        }
    }
    let encoded = subject
        .get("encodedList")
        .and_then(|v| v.as_str())
        .ok_or("credentialSubject.encodedList is required")?;
    decode_bitstring(encoded).map_err(|e| e.to_string())?;
    Ok(declared.to_string())
}

/// The post-quantum proofs a list must carry, as a request says: those its
/// `requirePostQuantum` and `requireSuites` ask for, and those of the keys it
/// hands over (the issuer publishes them, or they are pinned for it).
fn required_of(request: &Value, mldsa: bool, slhdsa128: bool) -> Result<crate::hybrid::Required> {
    let mut required = crate::hybrid::Required {
        post_quantum: match request.get("requirePostQuantum") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                return Err(CoreError::Json(
                    "requirePostQuantum must be true or false".into(),
                ))
            }
        },
        mldsa,
        mldsa_levels: 0,
        slhdsa128,
    };
    if let Some(v) = request.get("requireSuites").filter(|v| !v.is_null()) {
        for suite in crate::hybrid::required_suites_from_json(v)? {
            required = required.with(suite);
        }
    }
    Ok(required)
}

fn b64_key(request: &Value, name: &str) -> Result<Option<Vec<u8>>> {
    use base64::engine::general_purpose::STANDARD;
    match request.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => STANDARD
            .decode(s)
            .map(Some)
            .map_err(|_| CoreError::Json(format!("{name} must be standard base64"))),
        Some(_) => Err(CoreError::Json(format!("{name} must be a base64 string"))),
    }
}

/// The status list rules a host needs when it fetches, caches and checks
/// lists itself, one JSON request at a time (`op` picks the rule):
///
/// * `keysNeeded` `{list}` -> `{issuer, proofs: [{cryptosuite,
///   verificationMethod}]}`: the keys to look up before `validate`.
/// * `validate` `{list, issuer, ed25519Key?, mldsaKey?, slhdsa128Key?, purpose?, now,
///   clockSkewSeconds?, requirePostQuantum?, requireSuites?}` -> `{ok, reason, purpose}`: one
///   list is usable for `issuer` at `now` (issued by it, inside its window, proof by it, keys in
///   standard base64) and has the shape whose bits can be read. A post-quantum key given
///   (`mldsaKey`, `slhdsa128Key`: hand over every key the issuer publishes) makes that
///   suite's proof required, and it must verify; `requireSuites` (cryptosuite identifiers,
///   as the verifier's setting) and `requirePostQuantum` add to that. A host's cache keeps
///   only lists that pass.
/// * `bit` `{credentialStatus, list}` -> `{set}`: the strict profile and the
///   bit (an error says why the entry and list do not fit).
/// * `decode` `{encodedList}` -> `{bits}`: the raw bitstring, standard base64.
/// * `encode` `{bits}` -> `{encodedList}`: the issuer side (at least 131,072
///   bits), the same text in every SDK.
/// * `signature` `{list, ed25519Key?, mldsaKey?, slhdsa128Key?, now, clockSkewSeconds?,
///   requirePostQuantum?, requireSuites?}` -> `{ok, reason}`: the list is signed by the
///   issuer it names (type, DID issuer, no null bound, every proof, and the proofs required
///   as in `validate`); its validity window is not judged.
pub fn rules_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    use serde_json::json;
    let op = request
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| CoreError::Json("op is required".into()))?;
    let list = request.get("list").unwrap_or(&Value::Null);
    match op {
        "keysNeeded" => {
            let proofs: Vec<&Value> = match list.get("proof") {
                Some(p @ Value::Object(_)) => vec![p],
                Some(Value::Array(a)) => a.iter().take(3).collect(),
                _ => Vec::new(),
            };
            let wanted: Vec<Value> = proofs
                .iter()
                .filter_map(|p| {
                    Some(json!({
                        "cryptosuite": p.get("cryptosuite")?.as_str()?,
                        "verificationMethod": p.get("verificationMethod")?.as_str()?,
                    }))
                })
                .collect();
            Ok(json!({"issuer": issuer_id(list.get("issuer")), "proofs": wanted}))
        }
        "validate" => {
            let issuer = request
                .get("issuer")
                .and_then(Value::as_str)
                .ok_or_else(|| CoreError::Json("issuer is required".into()))?;
            let now = parse_protocol_time_ns(
                request
                    .get("now")
                    .and_then(Value::as_str)
                    .ok_or_else(|| CoreError::Json("now is required".into()))?,
            )?;
            let skew = match request.get("clockSkewSeconds") {
                None | Some(Value::Null) => 0,
                Some(v) => check_clock_skew(crate::time::clock_skew_from_json(v)?)?,
            };
            let ed = b64_key(request, "ed25519Key")?;
            let ml = b64_key(request, "mldsaKey")?;
            let slh = b64_key(request, "slhdsa128Key")?;
            let purpose = request.get("purpose").and_then(Value::as_str);
            let required = required_of(request, ml.is_some(), slh.is_some())?;
            if crate::attenuation::json_nesting_exceeds(list, 128) {
                return Ok(
                    json!({"ok": false, "reason": "status list is nested too deeply", "purpose": null}),
                );
            }
            let checked = list_ok(
                list,
                issuer,
                ed.as_deref().unwrap_or(&[]),
                ml.as_deref(),
                slh.as_deref(),
                now,
                skew,
                required,
            )
            .map_err(String::from)
            .and_then(|()| list_shape_ok(list, purpose));
            Ok(match checked {
                Ok(p) => json!({"ok": true, "reason": null, "purpose": p}),
                Err(why) => json!({"ok": false, "reason": why, "purpose": null}),
            })
        }
        "bit" => {
            let entry = request.get("credentialStatus").unwrap_or(&Value::Null);
            Ok(json!({"set": verify_status(entry, list)?}))
        }
        "signature" => {
            // A list signed by the issuer it names, its validity window not
            // judged (a host that weighs a snapshot's age does that itself):
            // the type, a DID issuer (string or {id}), no null validity
            // bound, and every proof as "validate" checks it.
            let now = parse_protocol_time_ns(
                request
                    .get("now")
                    .and_then(Value::as_str)
                    .ok_or_else(|| CoreError::Json("now is required".into()))?,
            )?;
            let skew = match request.get("clockSkewSeconds") {
                None | Some(Value::Null) => 0,
                Some(v) => check_clock_skew(crate::time::clock_skew_from_json(v)?)?,
            };
            let ed = b64_key(request, "ed25519Key")?;
            let ml = b64_key(request, "mldsaKey")?;
            let slh = b64_key(request, "slhdsa128Key")?;
            let refuse = |why: &str| Ok(json!({"ok": false, "reason": why}));
            if !list.is_object() || crate::attenuation::json_nesting_exceeds(list, 128) {
                return refuse("status list is not a JSON object");
            }
            let typed = list.get("type").and_then(Value::as_array).is_some_and(|t| {
                t.iter()
                    .any(|v| v.as_str() == Some(BITSTRING_STATUS_LIST_CREDENTIAL_TYPE))
            });
            if !typed {
                return refuse("status list type is not BitstringStatusListCredential");
            }
            let Some(issuer) = issuer_id(list.get("issuer")) else {
                return refuse("status list names no issuer");
            };
            if ["validFrom", "validUntil"]
                .iter()
                .any(|k| list.get(*k).is_some_and(Value::is_null))
            {
                return refuse("status list validity window is malformed");
            }
            let required = required_of(request, ml.is_some(), slh.is_some())?;
            let checked = list_proof_ok(
                list,
                issuer,
                ed.as_deref().unwrap_or(&[]),
                ml.as_deref(),
                slh.as_deref(),
                now,
                skew,
                required,
            );
            Ok(match checked {
                Ok(()) => json!({"ok": true, "reason": null}),
                Err(why) => json!({"ok": false, "reason": why}),
            })
        }
        "encode" => {
            // The issuer side: raw bitstring bytes (standard base64) to the
            // encodedList every SDK writes for them.
            let bits = b64_key(request, "bits")?
                .ok_or_else(|| CoreError::Json("bits is required".into()))?;
            if bits.len() < DEFAULT_BITSTRING_LENGTH / 8 {
                return Err(CoreError::Json(format!(
                    "bitstring length must be at least {DEFAULT_BITSTRING_LENGTH} bits"
                )));
            }
            Ok(json!({"encodedList": encode_bitstring(&bits)?}))
        }
        "decode" => {
            use base64::engine::general_purpose::STANDARD;
            let encoded = request
                .get("encodedList")
                .and_then(Value::as_str)
                .ok_or_else(|| CoreError::Json("encodedList must be a non-empty string".into()))?;
            Ok(json!({"bits": STANDARD.encode(decode_bitstring(encoded)?)}))
        }
        other => Err(CoreError::Json(format!("unknown status list op {other:?}"))),
    }
}

#[cfg(test)]
mod rules_tests {
    use super::*;
    use crate::data_integrity::{self, BuildProofOptions};
    use crate::keys::Ed25519KeyPair;
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;

    const NOW: &str = "2026-06-01T00:00:00Z";

    fn signed_list(kp: &Ed25519KeyPair, bit: Option<usize>) -> Value {
        let mut bits = vec![0u8; DEFAULT_BITSTRING_LENGTH / 8];
        if let Some(i) = bit {
            set_status(&mut bits, i, true).unwrap();
        }
        let did = kp.did_key();
        let list = json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": "https://example.com/status/1",
            "type": ["VerifiableCredential", "BitstringStatusListCredential"],
            "issuer": did,
            "validFrom": "2026-01-01T00:00:00Z",
            "credentialSubject": {
                "id": "https://example.com/status/1#list",
                "type": "BitstringStatusList",
                "statusPurpose": "revocation",
                "encodedList": encode_bitstring(&bits).unwrap(),
            }
        });
        let opts = BuildProofOptions::new(format!("{did}#{}", &did[8..]), "2026-01-01T00:00:00Z");
        data_integrity::sign(&list, &kp.seed(), &opts).unwrap()
    }

    /// Validate an Ed25519-only list, as a verifier that opted out of the
    /// post-quantum default does.
    fn validate(list: &Value, issuer: &str, key: &[u8]) -> Value {
        rules_json(&json!({
            "op": "validate", "list": list, "issuer": issuer,
            "ed25519Key": STANDARD.encode(key), "now": NOW, "clockSkewSeconds": 30,
            "requirePostQuantum": false,
        }))
        .unwrap()
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs gunzip (std)")]
    fn a_signed_list_passes_and_a_tampered_one_does_not() {
        let kp = Ed25519KeyPair::from_seed(&[11u8; 32]);
        let list = signed_list(&kp, Some(5));
        let ok = validate(&list, &kp.did_key(), &kp.public_key());
        assert_eq!(ok["ok"], json!(true), "{ok}");
        assert_eq!(ok["purpose"], json!("revocation"));

        let mut tampered = list.clone();
        tampered["credentialSubject"]["statusPurpose"] = json!("suspension");
        assert_eq!(
            validate(&tampered, &kp.did_key(), &kp.public_key())["ok"],
            json!(false)
        );

        let other = Ed25519KeyPair::from_seed(&[12u8; 32]);
        assert_eq!(
            validate(&list, &other.did_key(), &kp.public_key())["ok"],
            json!(false)
        );
        assert_eq!(
            validate(&list, &kp.did_key(), &other.public_key())["ok"],
            json!(false)
        );

        let wrong_purpose = rules_json(&json!({
            "op": "validate", "list": list, "issuer": kp.did_key(), "purpose": "suspension",
            "ed25519Key": STANDARD.encode(kp.public_key()), "now": NOW,
        }))
        .unwrap();
        assert_eq!(wrong_purpose["ok"], json!(false));

        let expired = rules_json(&json!({
            "op": "validate", "list": list, "issuer": kp.did_key(),
            "ed25519Key": STANDARD.encode(kp.public_key()), "now": "2025-01-01T00:00:00Z",
        }))
        .unwrap();
        assert_eq!(expired["ok"], json!(false));
    }

    #[test]
    #[cfg_attr(
        not(feature = "std"),
        ignore = "needs gunzip and a random source (std)"
    )]
    fn a_post_quantum_key_given_makes_its_proof_required_and_checked() {
        use crate::hybrid::{sign_set, PqSigner};
        use crate::slh::SlhDsa128KeyPair;
        let kp = Ed25519KeyPair::from_seed(&[13u8; 32]);
        let did = kp.did_key();
        let unsigned = {
            let mut l = signed_list(&kp, None);
            l.as_object_mut().unwrap().remove("proof");
            l
        };
        let slh = SlhDsa128KeyPair::generate().unwrap();
        let slh_vm = format!("{did}#slh");
        let set = sign_set(
            &unsigned,
            &kp.seed(),
            &format!("{did}#{}", &did[8..]),
            None,
            Some(PqSigner {
                key: &slh,
                verification_method: &slh_vm,
            }),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        let ask = |list: &Value, extra: Value| {
            let mut req = json!({
                "op": "validate", "list": list, "issuer": did,
                "ed25519Key": STANDARD.encode(kp.public_key()), "now": NOW,
            });
            for (k, v) in extra.as_object().unwrap() {
                req[k] = v.clone();
            }
            rules_json(&req).unwrap()
        };
        let slh_key = json!({"slhdsa128Key": STANDARD.encode(slh.public_key())});
        assert_eq!(ask(&set, slh_key.clone())["ok"], json!(true));
        // With no SLH-DSA key known (none given or published), the member
        // cannot be checked, so the list is refused, as a credential is.
        assert_eq!(ask(&set, json!({}))["ok"], json!(false));
        // A changed SLH-DSA proofValue is refused once the key is known.
        let mut forged = set.clone();
        let pv = forged["proof"][1]["proofValue"]
            .as_str()
            .unwrap()
            .to_string();
        let flipped = if pv.ends_with('A') { "B" } else { "A" };
        forged["proof"][1]["proofValue"] = json!(format!("{}{flipped}", &pv[..pv.len() - 1]));
        assert_eq!(ask(&forged, slh_key.clone())["ok"], json!(false));
        // With the key known, a list without the SLH-DSA proof is refused.
        let ed_only = signed_list(&kp, None);
        assert_eq!(ask(&ed_only, slh_key.clone())["ok"], json!(false));
        // An Ed25519-only list is refused by default, and taken on opt-out
        // when no post-quantum key of its issuer is known.
        assert_eq!(ask(&ed_only, json!({}))["ok"], json!(false));
        let opt_out = json!({"requirePostQuantum": false});
        assert_eq!(ask(&ed_only, opt_out)["ok"], json!(true));
        // requireSuites names the suite the list must carry.
        let wants = json!({"requireSuites": ["slhdsa128-jcs-2024"]});
        assert_eq!(ask(&ed_only, wants.clone())["ok"], json!(false));
        let mut both = wants.as_object().unwrap().clone();
        both.insert("slhdsa128Key".into(), slh_key["slhdsa128Key"].clone());
        assert_eq!(ask(&set, Value::Object(both))["ok"], json!(true));
        // requireSuites naming SLH-DSA with no key to check it is refused.
        assert_eq!(ask(&set, wants)["ok"], json!(false));
        assert!(rules_json(&json!({
            "op": "validate", "list": set, "issuer": did, "now": NOW,
            "ed25519Key": STANDARD.encode(kp.public_key()), "requireSuites": ["rsa"],
        }))
        .is_err());
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs gunzip (std)")]
    fn keys_needed_bit_and_decode() {
        let kp = Ed25519KeyPair::from_seed(&[11u8; 32]);
        let list = signed_list(&kp, Some(5));
        let need = rules_json(&json!({"op": "keysNeeded", "list": list})).unwrap();
        assert_eq!(need["issuer"], json!(kp.did_key()));
        assert_eq!(need["proofs"].as_array().unwrap().len(), 1);
        let entry = |i: &str| {
            json!({"type": "BitstringStatusListEntry", "statusPurpose": "revocation",
                   "statusListIndex": i, "statusListCredential": "https://example.com/status/1"})
        };
        let set = rules_json(&json!({"op": "bit", "credentialStatus": entry("5"), "list": list}))
            .unwrap();
        assert_eq!(set["set"], json!(true));
        let clear = rules_json(&json!({"op": "bit", "credentialStatus": entry("6"), "list": list}))
            .unwrap();
        assert_eq!(clear["set"], json!(false));
        assert!(
            rules_json(&json!({"op": "bit", "credentialStatus": entry("05"), "list": list}))
                .is_err()
        );
        let enc = list["credentialSubject"]["encodedList"].clone();
        let bits = rules_json(&json!({"op": "decode", "encodedList": enc})).unwrap();
        assert_eq!(
            STANDARD
                .decode(bits["bits"].as_str().unwrap())
                .unwrap()
                .len(),
            DEFAULT_BITSTRING_LENGTH / 8
        );
        assert!(rules_json(&json!({"op": "nope"})).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_encoded_list_errors_gracefully() {
        assert!(decode_bitstring("not-multibase").is_err()); // missing 'u' prefix
        assert!(decode_bitstring("uNotValidGzipData").is_err()); // bad gzip stream
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs gunzip (std)")]
    fn encode_decode_roundtrip_preserves_bits() {
        let mut bits = vec![0u8; DEFAULT_BITSTRING_LENGTH / 8];
        for &i in &[0usize, 1, 7, 8, 15, 100, 1023, 65535, 131070, 131071] {
            set_status(&mut bits, i, true).unwrap();
        }
        let encoded = encode_bitstring(&bits).unwrap();
        let decoded = decode_bitstring(&encoded).unwrap();
        assert_eq!(decoded, bits);
        assert!(get_status(&decoded, 100).unwrap());
        assert!(!get_status(&decoded, 99).unwrap());
    }

    fn list_with(subject_purpose: &str) -> serde_json::Value {
        let bits = vec![0u8; DEFAULT_BITSTRING_LENGTH / 8];
        serde_json::json!({
            "id": "https://issuer.example/status/1",
            "type": ["VerifiableCredential", "BitstringStatusListCredential"],
            "credentialSubject": {"type": "BitstringStatusList", "statusPurpose": subject_purpose,
                                  "encodedList": encode_bitstring(&bits).unwrap()}
        })
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs gunzip (std)")]
    fn status_size_other_than_one_refuses() {
        let list = list_with("revocation");
        let mut entry = serde_json::json!({"type": "BitstringStatusListEntry", "statusPurpose": "revocation",
            "statusListIndex": "5", "statusListCredential": "https://issuer.example/status/1"});
        assert!(!verify_status(&entry, &list).unwrap());
        entry["statusSize"] = serde_json::json!(1);
        assert!(!verify_status(&entry, &list).unwrap());
        // 1.0 is the same number as 1.
        entry["statusSize"] = serde_json::json!(1.0);
        assert!(!verify_status(&entry, &list).unwrap());
        for bad in [
            serde_json::json!(2),
            serde_json::json!(0),
            serde_json::json!("1"),
            serde_json::json!(true),
            serde_json::json!(1.5),
            serde_json::Value::Null,
        ] {
            entry["statusSize"] = bad.clone();
            assert!(verify_status(&entry, &list).is_err(), "{bad}");
        }
    }

    #[test]
    #[cfg_attr(not(feature = "std"), ignore = "needs gunzip (std)")]
    fn status_list_proof_created_and_expires_are_checked() {
        use crate::data_integrity::{sign, BuildProofOptions};
        let seed = [3u8; 32];
        let did = crate::keys::Ed25519KeyPair::from_seed(&seed).did_key();
        let vm = format!("{did}#{}", did.trim_start_matches("did:key:"));
        let mut list = list_with("revocation");
        list["@context"] = serde_json::json!(["https://www.w3.org/ns/credentials/v2"]);
        list["issuer"] = serde_json::json!(did);
        let cred = serde_json::json!({"issuer": did, "credentialStatus": {
            "type": "BitstringStatusListEntry", "statusPurpose": "revocation",
            "statusListIndex": "5", "statusListCredential": "https://issuer.example/status/1"}});
        let run = |proof_tweak: &dyn Fn(&mut serde_json::Value)| {
            let mut opts = BuildProofOptions::new(vm.clone(), "2026-01-01T00:00:00Z");
            opts.proof_purpose = "assertionMethod".into();
            let mut unsigned = list.clone();
            proof_tweak(&mut unsigned);
            let signed = sign(&unsigned, &seed, &opts).unwrap();
            let mut lists = serde_json::Map::new();
            lists.insert("https://issuer.example/status/1".into(), signed);
            check_credential_status(&cred, &lists, None, None, "2026-01-15T00:00:00Z", 0)
                .unwrap()
                .reason
        };
        assert_eq!(run(&|_| {}), STATUS_OK);
        // A null bound is never "absent".
        assert_eq!(
            run(&|l| l["validUntil"] = serde_json::Value::Null),
            STATUS_UNAVAILABLE
        );
        // A proof that has expired, or whose created is not a time (both signed).
        let expired = |expires: serde_json::Value| {
            let mut opts = BuildProofOptions::new(vm.clone(), "2026-01-01T00:00:00Z");
            opts.proof_purpose = "assertionMethod".into();
            let mut proof = crate::data_integrity::build_proof(&list, &seed, &opts).unwrap();
            proof["expires"] = expires;
            let mut signed = list.clone();
            signed["proof"] = proof;
            let mut lists = serde_json::Map::new();
            lists.insert("https://issuer.example/status/1".into(), signed);
            check_credential_status(&cred, &lists, None, None, "2026-01-15T00:00:00Z", 0)
                .unwrap()
                .reason
        };
        assert_eq!(
            expired(serde_json::json!("2026-01-10T00:00:00Z")),
            STATUS_UNAVAILABLE
        );
        assert_eq!(expired(serde_json::Value::Null), STATUS_UNAVAILABLE);
        let mut opts = BuildProofOptions::new(vm.clone(), "yesterday");
        opts.proof_purpose = "assertionMethod".into();
        let signed = sign(&list, &seed, &opts).unwrap();
        let mut lists = serde_json::Map::new();
        lists.insert("https://issuer.example/status/1".into(), signed);
        assert_eq!(
            check_credential_status(&cred, &lists, None, None, "2026-01-15T00:00:00Z", 0)
                .unwrap()
                .reason,
            STATUS_UNAVAILABLE
        );
    }
}
