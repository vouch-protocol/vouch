//! Whether a Git commit is signed by the DID it names.
//!
//! A commit made with `vouch git` carries two things. Its message ends with a
//! trailer line, `Vouch-DID: did:key:z6Mk...`, the DID of the signing key. And
//! Git stores an SSH signature over the commit in its `gpgsig` header. This
//! check reads the raw commit object (what `git cat-file commit` prints), with
//! no Git and no ssh-keygen. The signature must verify with the Ed25519 key it
//! carries, and the trailer must be exactly that key's did:key.
//!
//! An older short trailer (`did:vouch:` and a hash) is a hash of a key, not
//! the key, so it can never be tied to the signing key. Such a commit is
//! reported as legacy and never as valid.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

use crate::error::{CoreError, Result};
use crate::rule_request::object;
use crate::signed_tool::text_member;

/// The start of the older short trailer.
pub const LEGACY_TRAILER_PREFIX: &str = "did:vouch:";

const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";
const MAGIC: &[u8] = b"SSHSIG";
const NAMESPACE: &[u8] = b"git";
const ED25519: &[u8] = b"ssh-ed25519";

const NOT_A_COMMIT: &str = "Not a commit";
const CANNOT_READ: &str = "Cannot read the commit";
const NO_TRAILER: &str = "No Vouch-DID trailer found in commit";
const DOES_NOT_VERIFY: &str = "The commit's SSH signature does not verify";
const WRONG_ID: &str = "The commit bytes do not match the commit id";

/// What the check found about one commit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitCheck {
    /// True only when the signature verifies and the trailer is the signing
    /// key's did:key.
    pub valid: bool,
    /// Why not, in the reference's words. None when valid.
    pub reason: Option<String>,
    /// The DID the trailer names (only claimed until `valid`).
    pub trailer_did: Option<String>,
    /// The did:key of the key that made the signature, once it verified.
    pub derived_did: Option<String>,
    /// Whether the SSH signature verified.
    pub signature_valid: bool,
    /// The trailer is the older short form, which names no key.
    pub legacy: bool,
    /// OpenSSH's fingerprint of the signing key (`SHA256:...`), once the
    /// signature verified.
    pub fingerprint: Option<String>,
}

impl CommitCheck {
    fn refused(mut self, reason: impl Into<String>) -> Self {
        self.valid = false;
        self.reason = Some(reason.into());
        self
    }
}

/// Check a raw commit object. When `oid` is given (40 or 64 lowercase hex
/// letters), the bytes must be that commit: SHA-1 or SHA-256 of
/// `commit <size>\0` and the bytes.
pub fn check_commit(commit: &[u8], oid: Option<&str>) -> CommitCheck {
    let result = CommitCheck::default();
    if let Some(oid) = oid {
        if !object_id_matches(commit, oid) {
            return result.refused(WRONG_ID);
        }
    }
    let Some(text) = readable(commit) else {
        return result.refused(CANNOT_READ);
    };
    if !starts_like_a_commit(text) {
        return result.refused(NOT_A_COMMIT);
    }

    // The message: everything after the first empty line, as `git log
    // --format=%B` gives it, with line ends read as the reference reads them.
    let message = text.split_once("\n\n").map_or("", |(_, m)| m);
    let mut result = CommitCheck {
        trailer_did: trailer(&universal_newlines(message)),
        ..result
    };
    let Some(trailer_did) = result.trailer_did.clone() else {
        return result.refused(NO_TRAILER);
    };

    let armored = gpgsig_text(&universal_newlines(text)).unwrap_or_default();
    let read = match read_signature(&armored) {
        Ok(read) => read,
        Err(e) => {
            return result.refused(format!("Cannot bind the Vouch-DID to the signing key: {e}"))
        }
    };
    if !ssh_signature_verifies(&armored, &read, commit) {
        return result.refused(DOES_NOT_VERIFY);
    }
    result.signature_valid = true;

    let Ok(derived) = crate::keys::ed25519_to_did_key(&read.raw_key) else {
        return result.refused(DOES_NOT_VERIFY);
    };
    result.derived_did = Some(derived.clone());
    result.fingerprint = Some(format!(
        "SHA256:{}",
        STANDARD_NO_PAD.encode(Sha256::digest(&read.key_blob))
    ));
    if trailer_did.starts_with(LEGACY_TRAILER_PREFIX) {
        result.legacy = true;
        return result.refused(format!(
            "Legacy short Vouch-DID trailer: it is not bound to the signing key (the key's DID is {derived})"
        ));
    }
    if trailer_did != derived {
        return result.refused(format!(
            "DID mismatch: trailer={trailer_did}, key={derived}"
        ));
    }
    result.valid = true;
    result
}

/// The commit as text: UTF-8 with no NUL, and no `encoding` header that names
/// another character set. Anything else is not read.
fn readable(commit: &[u8]) -> Option<&str> {
    let text = core::str::from_utf8(commit).ok()?;
    if text.contains('\0') {
        return None;
    }
    let headers = text.split_once("\n\n").map_or(text, |(h, _)| h);
    for line in headers.split('\n') {
        if let Some(name) = line.strip_prefix("encoding ") {
            if !name.eq_ignore_ascii_case("utf-8") && !name.eq_ignore_ascii_case("utf8") {
                return None;
            }
        }
    }
    Some(text)
}

/// The first line is `tree` and an object id.
fn starts_like_a_commit(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("tree ") else {
        return false;
    };
    let id = rest.split('\n').next().unwrap_or("");
    (id.len() == 40 || id.len() == 64) && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Line ends as Python reads text: `\r\n` and a lone `\r` both become `\n`.
fn universal_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// The characters Python's `str.isspace()` (and so its regular expressions)
/// count as white space.
fn py_isspace(c: char) -> bool {
    matches!(c,
        '\t'..='\r' | '\u{1c}'..='\u{1f}' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}'
        | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}

/// The DID of the `Vouch-DID:` trailer: a line of its own, the name, spaces or
/// tabs, one word with no white space, spaces or tabs. Two trailers that
/// differ name nobody.
pub fn trailer(message: &str) -> Option<String> {
    let mut found: Option<&str> = None;
    for line in message.split('\n') {
        let Some(rest) = line.strip_prefix("Vouch-DID:") else {
            continue;
        };
        let value = rest
            .trim_start_matches([' ', '\t'])
            .trim_end_matches([' ', '\t']);
        if value.is_empty() || value.chars().any(py_isspace) {
            continue;
        }
        match found {
            None => found = Some(value),
            Some(seen) if seen == value => {}
            Some(_) => return None,
        }
    }
    found.map(str::to_string)
}

/// The text of the first `gpgsig` header: its first line, then each line after
/// it that starts with a space, without that space, joined with `\n`. None
/// when the headers have no `gpgsig`.
fn gpgsig_text(text: &str) -> Option<String> {
    let mut lines = text.split('\n');
    while let Some(line) = lines.next() {
        if line.is_empty() {
            return None;
        }
        if let Some(first) = line.strip_prefix("gpgsig ") {
            let mut parts = vec![first];
            parts.extend(lines.by_ref().map_while(|l| l.strip_prefix(' ')));
            return Some(parts.join("\n"));
        }
    }
    None
}

/// The bytes Git signs: the commit without its `gpgsig` headers.
fn signed_payload(commit: &[u8]) -> Vec<u8> {
    let mut out: Vec<&[u8]> = Vec::new();
    let mut lines = commit.split(|b| *b == b'\n').peekable();
    let mut in_headers = true;
    while let Some(line) = lines.next() {
        if in_headers && line.is_empty() {
            in_headers = false;
        }
        if in_headers && line.starts_with(b"gpgsig ") {
            while lines.peek().is_some_and(|l| l.starts_with(b" ")) {
                lines.next();
            }
            continue;
        }
        out.push(line);
    }
    out.join(&b'\n')
}

/// How many `gpgsig` headers the raw commit holds.
fn gpgsig_headers(commit: &[u8]) -> usize {
    commit
        .split(|b| *b == b'\n')
        .take_while(|l| !l.is_empty())
        .filter(|l| l.starts_with(b"gpgsig "))
        .count()
}

/// What the first reading of an armored SSH signature gives.
struct ReadSignature {
    /// The SSH public key blob.
    key_blob: Vec<u8>,
    /// The 32 bytes of the Ed25519 key.
    raw_key: Vec<u8>,
}

/// One SSH string (a 32-bit big-endian length, then the bytes) at `at`.
fn ssh_string(blob: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let size = blob.get(at..at.checked_add(4)?)?;
    let size = u32::from_be_bytes(size.try_into().ok()?) as usize;
    let start = at + 4;
    let end = start.checked_add(size)?;
    Some((blob.get(start..end)?, end))
}

/// Base64 as Python's `b64decode(..., validate=True)` reads it: only the 64
/// letters, padding only at the end and only as much as needed. The unused
/// bits of the last letter are not checked.
fn py_strict_base64(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let data = bytes.iter().take_while(|b| **b != b'=').count();
    let pad = bytes.len() - data;
    let fits = match data % 4 {
        0 => pad == 0,
        2 => pad == 2,
        3 => pad == 1,
        _ => false,
    };
    if !fits || bytes[data..].iter().any(|b| *b != b'=') {
        return None;
    }
    let mut out = Vec::with_capacity(data * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for b in &bytes[..data] {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// The first reading, the reference's: one armored block whose body is
/// base64, the `SSHSIG` magic, and an Ed25519 public key. The errors are the
/// reference's words.
fn read_signature(armored: &str) -> core::result::Result<ReadSignature, &'static str> {
    if armored.matches(BEGIN).count() != 1 || armored.matches(END).count() != 1 {
        return Err("not an SSH signature");
    }
    let after = armored.split_once(BEGIN).map_or("", |(_, a)| a);
    let body = after.split_once(END).map_or(after, |(b, _)| b);
    let letters: String = body.chars().filter(|c| !py_isspace(*c)).collect();
    let blob = py_strict_base64(&letters).ok_or("the SSH signature is not base64")?;
    if !blob.starts_with(MAGIC) {
        return Err("not an SSH signature");
    }
    let (key_blob, _) = ssh_string(&blob, 10).ok_or("truncated SSH string")?;
    let (kind, at) = ssh_string(key_blob, 0).ok_or("truncated SSH string")?;
    if kind != ED25519 {
        return Err("the signing key is not an Ed25519 SSH key");
    }
    let (raw, end) = ssh_string(key_blob, at).ok_or("truncated SSH string")?;
    if raw.len() != 32 || end != key_blob.len() {
        return Err("malformed ssh-ed25519 key");
    }
    Ok(ReadSignature {
        key_blob: key_blob.to_vec(),
        raw_key: raw.to_vec(),
    })
}

/// The second reading, ssh-keygen's `-Y check-novalidate -n git`, held to the
/// strictest of the two readers: ASCII text that starts with the armor line;
/// base64 with exact padding and no stray bits; version 1; namespace `git`;
/// SHA-256 or SHA-512; nothing left over; an Ed25519 signature that verifies
/// under the strict rules. The commit must hold exactly one `gpgsig` header,
/// and it must read the same with Git's line ends as with the reference's.
fn ssh_signature_verifies(armored: &str, read: &ReadSignature, commit: &[u8]) -> bool {
    if gpgsig_headers(commit) != 1 {
        return false;
    }
    let raw_text = core::str::from_utf8(commit).unwrap_or("");
    if gpgsig_text(raw_text).as_deref() != Some(armored) || !armored.is_ascii() {
        return false;
    }
    let Some(rest) = armored
        .strip_prefix(BEGIN)
        .and_then(|r| r.strip_prefix('\n'))
    else {
        return false;
    };
    let Some((body, _)) = rest.split_once(&format!("\n{END}")) else {
        return false;
    };
    let letters: String = body
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r'))
        .collect();
    let Ok(blob) = STANDARD.decode(letters) else {
        return false;
    };
    let Some(rest) = blob.strip_prefix(MAGIC) else {
        return false;
    };
    if rest.get(..4) != Some(&[0, 0, 0, 1][..]) {
        return false;
    }
    let at = MAGIC.len() + 4;
    let Some((key_blob, at)) = ssh_string(&blob, at) else {
        return false;
    };
    let Some((namespace, at)) = ssh_string(&blob, at) else {
        return false;
    };
    let Some((_reserved, at)) = ssh_string(&blob, at) else {
        return false;
    };
    let Some((hash_name, at)) = ssh_string(&blob, at) else {
        return false;
    };
    let Some((signature, end)) = ssh_string(&blob, at) else {
        return false;
    };
    if end != blob.len() || key_blob != read.key_blob.as_slice() || namespace != NAMESPACE {
        return false;
    }
    let payload = signed_payload(commit);
    let digest: Vec<u8> = match hash_name {
        b"sha256" => Sha256::digest(&payload).to_vec(),
        b"sha512" => Sha512::digest(&payload).to_vec(),
        _ => return false,
    };
    let Some((kind, at)) = ssh_string(signature, 0) else {
        return false;
    };
    let Some((sig, end)) = ssh_string(signature, at) else {
        return false;
    };
    if kind != ED25519 || end != signature.len() || sig.len() != 64 {
        return false;
    }
    let mut signed = Vec::with_capacity(64 + digest.len());
    signed.extend_from_slice(MAGIC);
    for part in [NAMESPACE, b"".as_slice(), hash_name, digest.as_slice()] {
        signed.extend_from_slice(&(part.len() as u32).to_be_bytes());
        signed.extend_from_slice(part);
    }
    crate::keys::verify(&read.raw_key, &signed, sig).unwrap_or(false)
}

/// Whether `oid` is the id Git gives these bytes as a commit: SHA-1 for 40 hex
/// letters, SHA-256 for 64.
fn object_id_matches(commit: &[u8], oid: &str) -> bool {
    let mut object = format!("commit {}\0", commit.len()).into_bytes();
    object.extend_from_slice(commit);
    let id = match oid.len() {
        40 => crate::signed_tool::hex(&sha1(&object)),
        64 => crate::signed_tool::hex(&Sha256::digest(&object)),
        _ => return false,
    };
    id == oid
}

/// SHA-1 (FIPS 180-4), used here only to name a Git object.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for block in message.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (chunk, word) in out.chunks_exact_mut(4).zip(h) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// `{"commitB64", "oid"?}` to `{"valid", "reason", "trailerDid",
/// "derivedDid", "signatureValid", "legacy", "fingerprint"}`
/// ([`check_commit`]). `commitB64` is the raw commit object in standard
/// base64.
pub(crate) fn commit_check_json(request: &Value) -> Result<Value> {
    crate::nesting::deep_guard!(Err(crate::nesting::too_deep()); request);
    let obj = object(request, &["fn", "commitB64", "oid"])?;
    let commit = STANDARD
        .decode(text_member(obj, "commitB64")?)
        .map_err(|_| CoreError::Json("\"commitB64\" must be standard base64".into()))?;
    let oid = match obj.get("oid") {
        None | Some(Value::Null) => None,
        Some(Value::String(oid))
            if (oid.len() == 40 || oid.len() == 64)
                && oid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) =>
        {
            Some(oid.as_str())
        }
        Some(_) => {
            return Err(CoreError::Json(
                "\"oid\" must be 40 or 64 lowercase hex letters".into(),
            ))
        }
    };
    let check = check_commit(&commit, oid);
    Ok(json!({
        "valid": check.valid,
        "reason": check.reason,
        "trailerDid": check.trailer_did,
        "derivedDid": check.derived_did,
        "signatureValid": check.signature_valid,
        "legacy": check.legacy,
        "fingerprint": check.fingerprint,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_the_standard_answers() {
        assert_eq!(
            crate::signed_tool::hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            crate::signed_tool::hex(&sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        let long = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            crate::signed_tool::hex(&sha1(long)),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn a_trailer_is_a_line_of_its_own_and_only_one_name() {
        assert_eq!(
            trailer("x\n\nVouch-DID: did:vouch:aaa\n").as_deref(),
            Some("did:vouch:aaa")
        );
        assert_eq!(trailer("see Vouch-DID: did:vouch:aaa"), None);
        assert_eq!(
            trailer("x\n\nVouch-DID: did:vouch:aaa\nVouch-DID: did:vouch:bbb\n"),
            None
        );
        assert_eq!(trailer("Vouch-DID: a\u{a0}b"), None);
        assert_eq!(trailer("Vouch-DID:\t a \t").as_deref(), Some("a"));
    }

    #[test]
    fn python_base64_rules() {
        assert_eq!(py_strict_base64("AAAA"), Some(vec![0, 0, 0]));
        assert_eq!(py_strict_base64("AB=="), Some(vec![0]));
        assert_eq!(py_strict_base64(""), Some(vec![]));
        for bad in [
            "A===", "=AAA", "AA=A", "AAAA====", "AA==AA==", "AA", "AAAAA", "AA=",
        ] {
            assert_eq!(py_strict_base64(bad), None, "{bad}");
        }
    }
}
