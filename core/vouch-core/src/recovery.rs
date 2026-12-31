//! Root-identity recovery by Shamir secret sharing.
//!
//! Splits a root identity's Ed25519 seed into `shares` pieces so that any
//! `threshold` of them reconstruct it, and fewer reveal nothing. Distribute
//! shares to separate guardians or locations; gather `threshold` only during
//! a deliberate recovery.
//!
//! This is the recovery / escrow primitive, distinct from [`crate::threshold`]
//! (FROST), where the key is never reassembled: here the seed IS reconstructed
//! at recovery time, so do it on a trusted device and re-seal afterwards. Use
//! it for cold recovery of a root, not for hot signing.
//!
//! The arithmetic is textbook Shamir over GF(2^8) (the AES field, reducing
//! polynomial 0x11B). [`split_backup`] and [`recover_backup`] carry the whole
//! identity (its DID, its Ed25519 seed and further keys such as the ML-DSA-44
//! key) with a check value that catches a wrong, damaged or missing share.
//! [`split_identity`] and [`recover_identity`] handle the earlier seed-only
//! shares, which carry no check value and do not hold the DID, so recovering
//! them needs the DID from the caller.

#[allow(unused_imports)]
use crate::prelude::*;

use crate::error::{CoreError, Result};
use crate::keys::{Ed25519KeyPair, ED25519_SEED_LEN};

fn recovery_err(msg: impl Into<String>) -> CoreError {
    CoreError::Crypto(msg.into())
}

// ---------------------------------------------------------------------------
// GF(2^8) arithmetic (AES field, reducing polynomial 0x11B)
// ---------------------------------------------------------------------------

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

fn gf_tables() -> &'static GfTables {
    use std::sync::OnceLock;
    static TABLES: OnceLock<GfTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        // 3 (not 2) is a primitive element of GF(2^8) under 0x11B, so powers of
        // 3 cycle through all 255 non-zero elements. Multiply by 3 = (x*2) XOR x.
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        #[allow(clippy::needless_range_loop)] // log is indexed by x, not by i
        for i in 0..255usize {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            let mut x2 = x << 1;
            if x2 & 0x100 != 0 {
                x2 ^= 0x11B;
            }
            x ^= x2;
        }
        // exp[255..512) mirrors exp[0..257) (period 255); each entry depends on
        // one already computed earlier in this same range, so this must stay a
        // sequential loop rather than a single bulk copy.
        #[allow(clippy::needless_range_loop)]
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        GfTables { exp, log }
    })
}

fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = gf_tables();
    t.exp[t.log[a as usize] as usize + t.log[b as usize] as usize]
}

fn gf_inv(a: u8) -> Result<u8> {
    if a == 0 {
        return Err(recovery_err("no inverse for 0 in GF(2^8)"));
    }
    let t = gf_tables();
    Ok(t.exp[255 - t.log[a as usize] as usize])
}

/// Evaluates a polynomial (coefficients low-order first) at `x` in GF(2^8).
fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
    let mut result = 0u8;
    for &c in coeffs.iter().rev() {
        result = gf_mul(result, x) ^ c;
    }
    result
}

/// Lagrange-interpolates the points and returns the value at x = 0.
fn interpolate_at_zero(xs: &[u8], ys: &[u8]) -> Result<u8> {
    let mut result = 0u8;
    for i in 0..xs.len() {
        let mut num = 1u8;
        let mut den = 1u8;
        for j in 0..xs.len() {
            if i == j {
                continue;
            }
            num = gf_mul(num, xs[j]); // (0 - xj) == xj in GF(2^8)
            den = gf_mul(den, xs[i] ^ xs[j]); // (xi - xj) == xi ^ xj
        }
        let inv = gf_inv(den)?;
        result ^= gf_mul(ys[i], gf_mul(num, inv));
    }
    Ok(result)
}

// ---------------------------------------------------------------------------
// Byte-level split / combine
// ---------------------------------------------------------------------------

/// Splits `secret` into `shares` pieces; any `threshold` of them reconstruct
/// it. Each returned share is a leading index byte (1..=shares) followed by
/// the share body, the same length as `secret`.
pub fn split_secret(secret: &[u8], threshold: u16, shares: u16) -> Result<Vec<Vec<u8>>> {
    if secret.is_empty() {
        return Err(recovery_err("secret must be non-empty bytes"));
    }
    if threshold < 2 || threshold > shares || shares > 255 {
        return Err(recovery_err("require 2 <= threshold <= shares <= 255"));
    }

    let mut out: Vec<Vec<u8>> = (1..=shares).map(|i| vec![i as u8]).collect();

    for &b in secret {
        // The polynomial's coefficients hold the secret byte: wiped when dropped.
        let mut coeffs = zeroize::Zeroizing::new(vec![0u8; threshold as usize]);
        coeffs[0] = b;
        if threshold > 1 {
            crate::random::fill(&mut coeffs[1..]).map_err(|e| recovery_err(format!("rng: {e}")))?;
        }
        for (i, out_share) in out.iter_mut().enumerate() {
            out_share.push(eval_poly(&coeffs, (i + 1) as u8));
        }
    }
    Ok(out)
}

/// Reconstructs a secret from `threshold` (or more) shares. Supplying fewer
/// than the original threshold returns a wrong value, not an error.
pub fn combine_shares(shares: &[Vec<u8>]) -> Result<Vec<u8>> {
    if shares.len() < 2 {
        return Err(recovery_err("need at least 2 shares"));
    }
    let mut xs = Vec::with_capacity(shares.len());
    let mut bodies = Vec::with_capacity(shares.len());
    let mut seen = crate::collections::HashSet::new();
    for s in shares {
        if s.len() < 2 {
            return Err(recovery_err("malformed share"));
        }
        if s[0] == 0 {
            // x = 0 is where the secret sits: a share there would be taken as
            // the secret itself, whatever the other shares say.
            return Err(recovery_err("malformed share: index 0 is not a share"));
        }
        if !seen.insert(s[0]) {
            return Err(recovery_err("shares must have distinct indices"));
        }
        xs.push(s[0]);
        bodies.push(&s[1..]);
    }
    let length = bodies[0].len();
    if bodies.iter().any(|b| b.len() != length) {
        return Err(recovery_err("shares have inconsistent length"));
    }

    let mut secret = vec![0u8; length];
    for j in 0..length {
        let ys: Vec<u8> = bodies.iter().map(|b| b[j]).collect();
        secret[j] = interpolate_at_zero(&xs, &ys)?;
    }
    Ok(secret)
}

// ---------------------------------------------------------------------------
// Vouch identity recovery
// ---------------------------------------------------------------------------

/// Splits a root identity's Ed25519 seed into shares in the earlier,
/// seed-only format. Any threshold of them recover the identity via
/// [`recover_identity`]. Prefer [`split_backup`], which also carries the DID and
/// further keys and catches a damaged share.
pub fn split_identity(seed: &[u8], threshold: u16, shares: u16) -> Result<Vec<Vec<u8>>> {
    if seed.len() != ED25519_SEED_LEN {
        return Err(CoreError::InvalidKeyLength {
            expected: ED25519_SEED_LEN,
            got: seed.len(),
        });
    }
    split_secret(seed, threshold, shares)
}

/// The answer when shares in the earlier seed-only format come with no DID.
pub const OLD_SHARES_NEED_DID: &str =
    "these shares come from an older backup that does not hold the DID; pass the DID to recover them";

/// A root identity rebuilt from recovery shares.
pub struct RecoveredIdentity {
    pub did: String,
    pub seed: [u8; ED25519_SEED_LEN],
    pub public_key: [u8; 32],
}

impl Drop for RecoveredIdentity {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.seed.zeroize();
    }
}

/// A did:key names its own key: refuse one that is not the did:key of the
/// recovered public key (shares in the earlier format carry no check value of
/// their own, so this is their only check).
pub fn check_did_key(did: &str, public_key: &[u8; 32]) -> Result<()> {
    if did.starts_with("did:key:") && crate::keys::ed25519_to_did_key(public_key)? != did {
        return Err(recovery_err(format!(
            "the recovered key is not the key of {did}: wrong, damaged or too few shares"
        )));
    }
    Ok(())
}

/// Recovers a root identity from threshold shares in the earlier seed-only
/// format. The recovered seed is deterministic, so the rebuilt key is
/// identical to the original. These shares do not say which DID they belong
/// to, so `did` must name it (the DID the shares were split under); `None` or
/// an empty DID is an error.
pub fn recover_identity(shares: &[Vec<u8>], did: Option<&str>) -> Result<RecoveredIdentity> {
    let did = match did {
        Some(d) if !d.is_empty() => d.to_string(),
        _ => return Err(recovery_err(OLD_SHARES_NEED_DID)),
    };
    let seed_vec = combine_shares(shares)?;
    if seed_vec.len() != ED25519_SEED_LEN {
        return Err(recovery_err(format!(
            "recovered seed is not {ED25519_SEED_LEN} bytes; wrong or too few shares"
        )));
    }
    let seed: [u8; ED25519_SEED_LEN] = seed_vec
        .try_into()
        .map_err(|_| recovery_err("recovered seed had unexpected length"))?;

    let keypair = Ed25519KeyPair::from_seed(&seed);
    let public_key = keypair.public_key();
    check_did_key(&did, &public_key)?;

    Ok(RecoveredIdentity {
        did,
        seed,
        public_key,
    })
}

// ---------------------------------------------------------------------------
// Identity backups (the "vouch-recovery-2:" share format)
// ---------------------------------------------------------------------------
//
// A recovery share is the text "vouch-recovery-2:" followed by the standard
// base64 of `set_id (8 bytes) | threshold (1 byte) | index (1 byte) | body`.
// All shares of one split carry the same random set_id. The bodies are the
// Shamir split of `SHA-256(J) | J`, where J is the UTF-8 JSON object
// `{"v":2,"did"?:string,"seed":b64,"keys":[{"id","alg","public_key","private_key":b64}]}`.
// One set of shares brings back every key of the identity, and the check value
// tells a wrong, damaged or missing share apart from a good recovery. The
// format is defined by the Python reference (vouch.recovery) and pinned by
// test-vectors/recovery/vector.json.

/// The text every share in the backup format starts with.
pub const SHARE_PREFIX: &str = "vouch-recovery-2:";
const SET_ID_LEN: usize = 8;
const BACKUP_VERSION: u64 = 2;
const MLDSA_KEY_ID: &str = "#key-2";
/// The deepest nesting a backup's JSON may have (the reference's limit for
/// every saved-identity text).
const MAX_BACKUP_DEPTH: usize = 64;

/// A further key of an identity carried in a backup, such as its ML-DSA
/// key in the "#key-2" slot. The private key is wiped from memory on drop.
#[derive(Clone)]
pub struct BackupKey {
    pub id: String,
    pub alg: String,
    /// The public key as a Multikey string.
    pub public_key: String,
    /// The raw private key bytes.
    pub private_key: Vec<u8>,
}

impl Drop for BackupKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.private_key.zeroize();
    }
}

impl core::fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BackupKey")
            .field("id", &self.id)
            .field("alg", &self.alg)
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

/// An identity rebuilt from backup shares.
pub struct RecoveredBackup {
    /// The DID the shares were made for, when they carry one.
    pub did: Option<String>,
    pub seed: [u8; ED25519_SEED_LEN],
    pub public_key: [u8; 32],
    pub keys: Vec<BackupKey>,
}

impl Drop for RecoveredBackup {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.seed.zeroize();
    }
}

/// Checks one further key as the reference does: every field present, slot
/// and algorithm agree, and a post-quantum key's halves belong together (an
/// ML-DSA private half (of any level) is exactly the one key generation makes for its
/// public half, see [`crate::mldsa_check`]; an SLH-DSA-SHA2-128s public key is
/// the one its secret key makes). The texts are the reference's.
fn check_backup_key(key: &BackupKey) -> core::result::Result<(), String> {
    if key.id.is_empty()
        || key.alg.is_empty()
        || key.public_key.is_empty()
        || key.private_key.is_empty()
    {
        return Err("a key entry is malformed".into());
    }
    let level = crate::pq::MlDsaLevel::of_name(&key.alg);
    if level.is_some() != (key.id == MLDSA_KEY_ID) {
        return Err("a key entry is malformed".into());
    }
    let (want_alg, public_len, private_len) = match key.alg.as_str() {
        _ if level.is_some() => {
            let level = level.unwrap_or(crate::pq::MlDsaLevel::L44);
            (level.name(), level.public_len(), level.secret_len())
        }
        crate::multikey::SLHDSA128 => (
            crate::multikey::SLHDSA128,
            crate::slh::SLHDSA128_PUBLIC_LEN,
            crate::slh::SLHDSA128_SECRET_LEN,
        ),
        _ => return Ok(()),
    };
    let alg = &key.alg;
    let (decoded_alg, public) =
        crate::proof_json::multikey_decode(&key.public_key).map_err(|e| match e {
            CoreError::Json(t) if t == crate::multikey::REASON_PQ_KEY_NOT_BASE64URL => {
                format!("saved {alg} public key: {t}")
            }
            _ => format!("saved {alg} public key is not a Multikey"),
        })?;
    if decoded_alg != want_alg || public.len() != public_len {
        return Err(format!("saved {alg} public key is not an {want_alg} key"));
    }
    if key.private_key.len() != private_len {
        return Err(format!("saved {alg} private key is the wrong size"));
    }
    let matches = if level.is_some() {
        crate::mldsa_check::mldsa_keys_match(&public, &key.private_key)
    } else {
        crate::slh::SlhDsa128KeyPair::from_secret(&key.private_key)
            .is_ok_and(|pair| pair.public_key()[..] == public[..])
    };
    if !matches {
        return Err(format!(
            "saved {alg} public key does not match its private key"
        ));
    }
    Ok(())
}

/// The rules every set of further keys follows, on split and on recovery.
fn check_backup_keys(keys: &[BackupKey]) -> core::result::Result<(), String> {
    // Every key is checked before repeats are looked for, as the reference
    // does.
    for key in keys {
        check_backup_key(key)?;
    }
    for (i, key) in keys.iter().enumerate() {
        if keys[..i].iter().any(|k| k.id == key.id || k.alg == key.alg) {
            return Err("it repeats a key: one key per slot and per algorithm".into());
        }
    }
    Ok(())
}

/// Splits an identity into backup shares, any `threshold` of which bring it
/// back with [`recover_backup`]: its Ed25519 seed, its DID when given, and its
/// further keys, such as the ML-DSA-44 key in "#key-2". Keys are checked with
/// the same rules recovery uses, so a backup that splits also recovers.
pub fn split_backup(
    seed: &[u8],
    did: Option<&str>,
    keys: &[BackupKey],
    threshold: u16,
    shares: u16,
) -> Result<Vec<String>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    if seed.len() != ED25519_SEED_LEN {
        return Err(CoreError::InvalidKeyLength {
            expected: ED25519_SEED_LEN,
            got: seed.len(),
        });
    }
    check_backup_keys(keys).map_err(recovery_err)?;
    let mut backup = serde_json::Map::new();
    backup.insert("v".into(), serde_json::json!(BACKUP_VERSION));
    if let Some(d) = did.filter(|d| !d.is_empty()) {
        backup.insert("did".into(), serde_json::json!(d));
    }
    backup.insert("seed".into(), serde_json::json!(STANDARD.encode(seed)));
    let rows: Vec<serde_json::Value> = keys
        .iter()
        .map(|k| {
            serde_json::json!({
                "id": k.id,
                "alg": k.alg,
                "public_key": k.public_key,
                "private_key": STANDARD.encode(&k.private_key),
            })
        })
        .collect();
    backup.insert("keys".into(), serde_json::Value::Array(rows));
    let body = Zeroizing::new(crate::jcs::canonicalize(&serde_json::Value::Object(backup)));
    let mut data = Zeroizing::new(Sha256::digest(&*body).to_vec());
    data.extend_from_slice(&body);

    let pieces = split_secret(&data, threshold, shares)?;
    let mut set_id = [0u8; SET_ID_LEN];
    crate::random::fill(&mut set_id).map_err(|e| recovery_err(format!("rng: {e}")))?;
    Ok(pieces
        .into_iter()
        .map(|piece| {
            let mut raw = set_id.to_vec();
            raw.push(threshold as u8);
            raw.extend_from_slice(&piece);
            format!("{SHARE_PREFIX}{}", STANDARD.encode(raw))
        })
        .collect())
}

/// Spaces, tabs and line breaks around a share are not part of it.
pub fn trim_share(share: &str) -> &str {
    share.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'))
}

/// True when `share` is in the backup format rather than the earlier one.
pub fn is_backup_share(share: &str) -> bool {
    trim_share(share).starts_with(SHARE_PREFIX)
}

/// Standard, padded base64 written the one canonical way.
pub fn strict_base64(text: &str) -> Option<Vec<u8>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let raw = STANDARD.decode(text).ok()?;
    (STANDARD.encode(&raw) == text).then_some(raw)
}

fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Reads J, which must be exactly its own canonical JSON with the known members.
fn parse_backup(body: &[u8]) -> core::result::Result<RecoveredBackup, String> {
    // Depth first, by the scan every reader shares, so the answer never
    // depends on a parser's recursion limit.
    if crate::did_webvh::json_too_deep(body, MAX_BACKUP_DEPTH) {
        return Err(format!(
            "it is nested too deeply (more than {MAX_BACKUP_DEPTH} levels)"
        ));
    }
    let backup: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "it is not valid JSON text".to_string())?;
    if crate::jcs::canonicalize(&backup) != body {
        return Err("it is not in canonical form".into());
    }
    let object = backup.as_object().ok_or("it has unexpected members")?;
    let allowed = ["v", "seed", "keys", "did"];
    if !object.keys().all(|k| allowed.contains(&k.as_str()))
        || !["v", "seed", "keys"]
            .iter()
            .all(|k| object.contains_key(*k))
    {
        return Err("it has unexpected members".into());
    }
    if object["v"].as_u64() != Some(BACKUP_VERSION) {
        return Err("unknown backup version".into());
    }
    let seed_vec = object["seed"]
        .as_str()
        .and_then(strict_base64)
        .ok_or("the seed is not canonical base64")?;
    let seed: [u8; ED25519_SEED_LEN] = seed_vec
        .try_into()
        .map_err(|_| "the seed is not 32 bytes".to_string())?;
    let did = match object.get("did") {
        None => None,
        Some(serde_json::Value::String(d)) if !d.is_empty() => Some(d.clone()),
        Some(_) => return Err("its DID is not a DID".into()),
    };
    let rows = object["keys"]
        .as_array()
        .ok_or("its key list is not a list")?;
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let fields = row.as_object().ok_or("a key entry is malformed")?;
        let names = ["id", "alg", "public_key", "private_key"];
        if fields.len() != names.len()
            || !names
                .iter()
                .all(|n| fields.get(*n).is_some_and(|v| v.is_string()))
        {
            return Err("a key entry is malformed".into());
        }
        let text = |n: &str| fields[n].as_str().unwrap_or_default().to_string();
        let private_key = strict_base64(&text("private_key")).ok_or("a key entry is malformed")?;
        keys.push(BackupKey {
            id: text("id"),
            alg: text("alg"),
            public_key: text("public_key"),
            private_key,
        });
    }
    check_backup_keys(&keys)?;
    let public_key = Ed25519KeyPair::from_seed(&seed).public_key();
    Ok(RecoveredBackup {
        did,
        seed,
        public_key,
        keys,
    })
}

/// Rebuilds an identity from backup shares.
///
/// Errors on too few shares, shares from different backups, the same share
/// twice, a share at index 0, or a damaged or altered share.
pub fn recover_backup(shares: &[String]) -> Result<RecoveredBackup> {
    use sha2::{Digest, Sha256};
    use zeroize::Zeroizing;

    if shares.is_empty() {
        return Err(recovery_err("no recovery shares were given"));
    }
    // Every share is read first (the first damaged one is the answer), and
    // only then are the shares compared, as the reference does.
    let mut decoded: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(shares.len());
    for share in shares {
        let text = trim_share(share)
            .strip_prefix(SHARE_PREFIX)
            .ok_or_else(|| {
                recovery_err("these shares come from different backups; use shares from one backup")
            })?;
        let raw = Zeroizing::new(strict_base64(text).ok_or_else(|| {
            recovery_err("a recovery share is damaged: it is not canonical base64")
        })?);
        if raw.len() < SET_ID_LEN + 3 {
            return Err(recovery_err("a recovery share is damaged: it is too short"));
        }
        if raw[SET_ID_LEN] < 2 {
            return Err(recovery_err(
                "a recovery share is damaged: its threshold is below 2",
            ));
        }
        if raw[SET_ID_LEN + 1] == 0 {
            return Err(recovery_err(
                "a recovery share is damaged: index 0 is not a share",
            ));
        }
        decoded.push(raw);
    }
    let (first_id, first_threshold) = (&decoded[0][..SET_ID_LEN], decoded[0][SET_ID_LEN]);
    if decoded
        .iter()
        .any(|raw| &raw[..SET_ID_LEN] != first_id || raw[SET_ID_LEN] != first_threshold)
    {
        return Err(recovery_err(
            "these shares come from different backups, or one of them is damaged; \
             use shares from one backup",
        ));
    }
    let pieces: Vec<Zeroizing<Vec<u8>>> = decoded
        .iter()
        .map(|raw| Zeroizing::new(raw[SET_ID_LEN + 1..].to_vec()))
        .collect();
    let mut indices = crate::collections::HashSet::new();
    if !pieces.iter().all(|p| indices.insert(p[0])) {
        return Err(recovery_err("the same share was given twice"));
    }
    let needed = first_threshold as usize;
    if pieces.len() < needed {
        return Err(recovery_err(format!(
            "this backup needs {needed} shares to recover, and {} were given",
            pieces.len()
        )));
    }
    let plain: Vec<Vec<u8>> = pieces.iter().map(|p| p.to_vec()).collect();
    let combined = combine_shares(&plain);
    for mut p in plain {
        use zeroize::Zeroize;
        p.zeroize();
    }
    let data = Zeroizing::new(combined?);
    if data.len() < 33 || !same_bytes(Sha256::digest(&data[32..]).as_slice(), &data[..32]) {
        return Err(recovery_err(
            "the shares do not recover a backup: one of them is damaged or altered",
        ));
    }
    parse_backup(&data[32..])
        .map_err(|why| recovery_err(format!("the recovered backup cannot be read: {why}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::ed25519_to_did_key;

    #[test]
    fn split_and_combine_roundtrips() {
        let secret = [7u8; 32];
        let shares = split_secret(&secret, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        let combined = combine_shares(&shares[0..3]).unwrap();
        assert_eq!(combined, secret.to_vec());

        let alt = vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];
        let combined2 = combine_shares(&alt).unwrap();
        assert_eq!(combined2, secret.to_vec());
    }

    #[test]
    fn below_threshold_does_not_reveal_secret() {
        let secret = [9u8; 16];
        let shares = split_secret(&secret, 3, 5).unwrap();
        let combined = combine_shares(&shares[0..2]).unwrap();
        assert_ne!(combined, secret.to_vec());
    }

    #[test]
    fn split_secret_rejects_bad_parameters() {
        assert!(split_secret(&[], 2, 3).is_err());
        assert!(split_secret(&[1], 1, 3).is_err());
        assert!(split_secret(&[1], 4, 3).is_err());
    }

    #[test]
    fn combine_shares_rejects_inconsistent_input() {
        let secret = [1u8; 16];
        let shares = split_secret(&secret, 2, 3).unwrap();
        let dup = vec![shares[0].clone(), shares[0].clone()];
        assert!(combine_shares(&dup).is_err());

        let mut short = shares[1].clone();
        short.truncate(6);
        let mismatched = vec![shares[0].clone(), short];
        assert!(combine_shares(&mismatched).is_err());
    }

    #[test]
    fn split_and_recover_identity_signs_identically() {
        let keypair = Ed25519KeyPair::generate().unwrap();
        let seed = keypair.seed();
        let did = ed25519_to_did_key(&keypair.public_key()).unwrap();

        let shares = split_identity(&seed, 2, 3).unwrap();
        assert_eq!(shares.len(), 3);

        let recovered = recover_identity(&shares[0..2], Some(&did)).unwrap();
        assert_eq!(recovered.did, did);
        assert_eq!(recovered.public_key, keypair.public_key());

        let message = b"charge api.bank invoices/42";
        let sig = Ed25519KeyPair::from_seed(&recovered.seed).sign(message);
        assert!(crate::keys::verify(&keypair.public_key(), message, &sig).unwrap());
    }

    #[test]
    fn earlier_shares_need_the_did() {
        let keypair = Ed25519KeyPair::generate().unwrap();
        let shares = split_identity(&keypair.seed(), 2, 3).unwrap();
        for did in [None, Some("")] {
            let err = recover_identity(&shares[1..3], did)
                .err()
                .expect("earlier shares with no DID must be refused");
            assert!(
                err.to_string().contains(OLD_SHARES_NEED_DID),
                "unexpected error: {err}"
            );
        }
        // The DID is asked for before the shares are read, so damaged
        // shares with no DID get the same answer.
        let err = recover_identity(&[vec![0, 1], vec![1]], None)
            .err()
            .unwrap();
        assert!(err.to_string().contains(OLD_SHARES_NEED_DID));
    }

    fn mldsa_backup_key(private_key: Vec<u8>, public_key: &[u8]) -> BackupKey {
        BackupKey {
            id: MLDSA_KEY_ID.into(),
            alg: "ML-DSA-44".into(),
            public_key: crate::multikey::encode_mldsa_public(public_key).unwrap(),
            private_key,
        }
    }

    #[test]
    fn backup_keys_are_checked_by_recomputing_the_key() {
        let pair = crate::pq::MlDsaKeyPair::generate(crate::pq::MlDsaLevel::L44).unwrap();
        let (pk, sk) = (pair.public_key(), pair.secret_key());
        let seed = [4u8; ED25519_SEED_LEN];
        let good = mldsa_backup_key(sk.to_vec(), &pk);
        let shares = split_backup(&seed, None, &[good], 2, 3).unwrap();
        let back = recover_backup(&shares[..2]).unwrap();
        assert_eq!(back.keys[0].private_key, sk.to_vec());

        // K (bytes 32..64) is the signing seed: any K is a working key.
        let mut other_k = sk.to_vec();
        other_k[32..64].fill(0xA5);
        assert!(split_backup(&seed, None, &[mldsa_backup_key(other_k, &pk)], 2, 3).is_ok());

        // A flipped bit in rho, tr, s1, s2 or t0 is refused.
        for at in [0, 64, 128, 512, 896, 2559] {
            let mut damaged = sk.to_vec();
            damaged[at] ^= 0x01;
            let err = split_backup(&seed, None, &[mldsa_backup_key(damaged, &pk)], 2, 3)
                .expect_err("damaged key must be refused");
            assert!(
                err.to_string().contains("does not match its private key"),
                "byte {at}: {err}"
            );
        }
    }

    #[test]
    fn too_few_shares_gives_a_wrong_key_not_an_error() {
        let keypair = Ed25519KeyPair::generate().unwrap();
        let seed = keypair.seed();
        let did = ed25519_to_did_key(&keypair.public_key()).unwrap();

        let shares = split_identity(&seed, 3, 5).unwrap();
        // Two shares when three are required: under a did:web, which has
        // nothing to compare with, recover_identity still returns
        // structurally, but the seed (and therefore the public key) will not
        // match the original, since interpolation with too few points gives
        // the wrong value.
        let recovered = recover_identity(&shares[0..2], Some("did:web:root.example")).unwrap();
        assert_ne!(recovered.public_key, keypair.public_key());
        assert_ne!(recovered.seed, seed);
        // Under the did:key it was split for, the wrong key is caught.
        assert!(recover_identity(&shares[0..2], Some(&did)).is_err());
    }

    #[test]
    fn a_did_key_must_be_the_recovered_keys() {
        let seed = [7u8; ED25519_SEED_LEN];
        let shares = split_secret(&seed, 2, 3).unwrap();
        let mine = crate::keys::ed25519_to_did_key(&Ed25519KeyPair::from_seed(&seed).public_key())
            .unwrap();
        let other =
            crate::keys::ed25519_to_did_key(&Ed25519KeyPair::from_seed(&[8u8; 32]).public_key())
                .unwrap();
        assert!(recover_identity(&shares[..2], Some(&mine)).is_ok());
        assert!(recover_identity(&shares[..2], Some(&other)).is_err());
        // A did:web has nothing to compare with.
        assert!(recover_identity(&shares[..2], Some("did:web:root.example")).is_ok());
    }
}
