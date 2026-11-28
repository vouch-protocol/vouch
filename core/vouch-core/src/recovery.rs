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
//! shares, which carry no check value.

use crate::error::{CoreError, Result};
use crate::keys::{ed25519_to_did_key, Ed25519KeyPair, ED25519_SEED_LEN};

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
        let mut coeffs = vec![0u8; threshold as usize];
        coeffs[0] = b;
        if threshold > 1 {
            getrandom::getrandom(&mut coeffs[1..])
                .map_err(|e| recovery_err(format!("rng: {e}")))?;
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
    let mut seen = std::collections::HashSet::new();
    for s in shares {
        if s.len() < 2 {
            return Err(recovery_err("malformed share"));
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

/// A root identity rebuilt from recovery shares.
pub struct RecoveredIdentity {
    pub did: String,
    pub seed: [u8; ED25519_SEED_LEN],
    pub public_key: [u8; 32],
}

/// Recovers a root identity from threshold recovery shares. The recovered
/// seed is deterministic, so the rebuilt key is identical to the original.
/// Pass `did` to set it on the result (for example the DID the shares were
/// split under); pass `None` to derive a did:key from the recovered public
/// key instead.
pub fn recover_identity(shares: &[Vec<u8>], did: Option<&str>) -> Result<RecoveredIdentity> {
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

    let did = match did {
        Some(d) if !d.is_empty() => d.to_string(),
        _ => ed25519_to_did_key(&public_key)?,
    };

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
const MLDSA44: &str = "ML-DSA-44";
const MLDSA44_KEY_ID: &str = "#key-2";

/// A further key of an identity carried in a backup, such as its ML-DSA-44
/// key in the "#key-2" slot.
#[derive(Clone, PartialEq, Eq)]
pub struct BackupKey {
    pub id: String,
    pub alg: String,
    /// The public key as a Multikey string.
    pub public_key: String,
    /// The raw private key bytes.
    pub private_key: Vec<u8>,
}

impl std::fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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

/// Checks that a further key is whole and that its halves belong together.
fn check_backup_key(key: &BackupKey) -> Result<()> {
    if (key.alg == MLDSA44) != (key.id == MLDSA44_KEY_ID) {
        return Err(recovery_err("a key entry is malformed"));
    }
    if key.alg != MLDSA44 {
        return Ok(());
    }
    let decoded = crate::multikey::decode(&key.public_key)
        .map_err(|_| recovery_err("the ML-DSA-44 public key is not a Multikey"))?;
    if decoded.algorithm != MLDSA44 || decoded.raw_key.len() != crate::pq::MLDSA44_PUBLIC_LEN {
        return Err(recovery_err(
            "the ML-DSA-44 public key is not an ML-DSA-44 key",
        ));
    }
    let pair = crate::pq::MlDsa44KeyPair::from_bytes(&key.private_key, &decoded.raw_key)
        .map_err(|_| recovery_err("the ML-DSA-44 private key is damaged"))?;
    let probe = b"vouch-protocol key check";
    let signature = pair.sign(probe)?;
    if !crate::pq::verify(&decoded.raw_key, probe, &signature)? {
        return Err(recovery_err(
            "the ML-DSA-44 public key does not match its private key",
        ));
    }
    Ok(())
}

/// Splits an identity into backup shares, any `threshold` of which bring it
/// back with [`recover_backup`]: its Ed25519 seed, its DID when given, and its
/// further keys, such as the ML-DSA-44 key in "#key-2".
pub fn split_backup(
    seed: &[u8],
    did: Option<&str>,
    keys: &[BackupKey],
    threshold: u16,
    shares: u16,
) -> Result<Vec<String>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sha2::{Digest, Sha256};

    if seed.len() != ED25519_SEED_LEN {
        return Err(CoreError::InvalidKeyLength {
            expected: ED25519_SEED_LEN,
            got: seed.len(),
        });
    }
    for key in keys {
        check_backup_key(key)?;
    }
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
    let body = crate::jcs::canonicalize(&serde_json::Value::Object(backup));
    let mut data = Sha256::digest(&body).to_vec();
    data.extend_from_slice(&body);

    let pieces = split_secret(&data, threshold, shares)?;
    let mut set_id = [0u8; SET_ID_LEN];
    getrandom::getrandom(&mut set_id).map_err(|e| recovery_err(format!("rng: {e}")))?;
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

/// True when `share` is in the backup format rather than the earlier one.
pub fn is_backup_share(share: &str) -> bool {
    share.starts_with(SHARE_PREFIX)
}

/// Rebuilds an identity from backup shares.
///
/// Errors on too few shares, shares from different backups, the same share
/// twice, or a damaged or altered share.
pub fn recover_backup(shares: &[String]) -> Result<RecoveredBackup> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sha2::{Digest, Sha256};

    if shares.is_empty() {
        return Err(recovery_err("no recovery shares were given"));
    }
    let mut set_id: Option<Vec<u8>> = None;
    let mut threshold: Option<u8> = None;
    let mut pieces = Vec::with_capacity(shares.len());
    for share in shares {
        let text = share.strip_prefix(SHARE_PREFIX).ok_or_else(|| {
            recovery_err("these shares come from different backups; use shares from one backup")
        })?;
        let raw = STANDARD
            .decode(text.trim())
            .map_err(|_| recovery_err("a recovery share is damaged: it is not base64"))?;
        if raw.len() < SET_ID_LEN + 3 {
            return Err(recovery_err("a recovery share is damaged: it is too short"));
        }
        let (id, rest) = raw.split_at(SET_ID_LEN);
        if set_id.get_or_insert_with(|| id.to_vec()) != id
            || *threshold.get_or_insert(rest[0]) != rest[0]
        {
            return Err(recovery_err(
                "these shares come from different backups; use shares from one backup",
            ));
        }
        pieces.push(rest[1..].to_vec());
    }
    let mut indices = std::collections::HashSet::new();
    if !pieces.iter().all(|p| indices.insert(p[0])) {
        return Err(recovery_err("the same share was given twice"));
    }
    let needed = threshold.unwrap_or(0) as usize;
    if pieces.len() < needed {
        return Err(recovery_err(format!(
            "this backup needs {needed} shares to recover, and {} were given",
            pieces.len()
        )));
    }
    let data = combine_shares(&pieces)?;
    if data.len() < 33 || Sha256::digest(&data[32..]).as_slice() != &data[..32] {
        return Err(recovery_err(
            "the shares do not recover a backup: one of them is damaged or altered",
        ));
    }
    let unreadable =
        |why: &str| recovery_err(format!("the recovered backup cannot be read: {why}"));
    let backup: serde_json::Value =
        serde_json::from_slice(&data[32..]).map_err(|_| unreadable("it is not JSON"))?;
    if backup.get("v").and_then(|v| v.as_u64()) != Some(BACKUP_VERSION) {
        return Err(unreadable("unknown backup version"));
    }
    let seed_vec = backup
        .get("seed")
        .and_then(|v| v.as_str())
        .and_then(|s| STANDARD.decode(s).ok())
        .ok_or_else(|| unreadable("it has no seed"))?;
    let seed: [u8; ED25519_SEED_LEN] = seed_vec
        .try_into()
        .map_err(|_| unreadable("the seed is not 32 bytes"))?;
    let did = match backup.get("did") {
        None => None,
        Some(serde_json::Value::String(d)) => Some(d.clone()),
        Some(_) => return Err(unreadable("its DID is not a string")),
    };
    let rows = backup
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or_else(|| unreadable("it has no key list"))?;
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let text = |name: &str| row.get(name).and_then(|v| v.as_str()).map(str::to_string);
        let (Some(id), Some(alg), Some(public_key), Some(private)) = (
            text("id"),
            text("alg"),
            text("public_key"),
            text("private_key"),
        ) else {
            return Err(unreadable("a key entry is malformed"));
        };
        let private_key = STANDARD
            .decode(private)
            .map_err(|_| unreadable("a key entry is malformed"))?;
        let key = BackupKey {
            id,
            alg,
            public_key,
            private_key,
        };
        check_backup_key(&key).map_err(|e| unreadable(&e.to_string()))?;
        if keys
            .iter()
            .any(|k: &BackupKey| k.id == key.id || k.alg == key.alg)
        {
            return Err(unreadable("it repeats a key"));
        }
        keys.push(key);
    }
    let public_key = Ed25519KeyPair::from_seed(&seed).public_key();
    Ok(RecoveredBackup {
        did,
        seed,
        public_key,
        keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_combine_roundtrips() {
        let secret = [7u8; 32];
        let shares = split_secret(&secret, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        let combined = combine_shares(&shares[0..3].to_vec()).unwrap();
        assert_eq!(combined, secret.to_vec());

        let alt = vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];
        let combined2 = combine_shares(&alt).unwrap();
        assert_eq!(combined2, secret.to_vec());
    }

    #[test]
    fn below_threshold_does_not_reveal_secret() {
        let secret = [9u8; 16];
        let shares = split_secret(&secret, 3, 5).unwrap();
        let combined = combine_shares(&shares[0..2].to_vec()).unwrap();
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

        let recovered = recover_identity(&shares[0..2].to_vec(), Some(&did)).unwrap();
        assert_eq!(recovered.did, did);
        assert_eq!(recovered.public_key, keypair.public_key());

        let message = b"charge api.bank invoices/42";
        let sig = Ed25519KeyPair::from_seed(&recovered.seed).sign(message);
        assert!(crate::keys::verify(&keypair.public_key(), message, &sig).unwrap());
    }

    #[test]
    fn recover_identity_without_explicit_did() {
        let keypair = Ed25519KeyPair::generate().unwrap();
        let seed = keypair.seed();
        let did = ed25519_to_did_key(&keypair.public_key()).unwrap();

        let shares = split_identity(&seed, 2, 3).unwrap();
        let recovered = recover_identity(&shares[1..3].to_vec(), None).unwrap();
        assert_eq!(recovered.did, did);
    }

    #[test]
    fn too_few_shares_gives_wrong_did_not_an_error() {
        let keypair = Ed25519KeyPair::generate().unwrap();
        let seed = keypair.seed();
        let did = ed25519_to_did_key(&keypair.public_key()).unwrap();

        let shares = split_identity(&seed, 3, 5).unwrap();
        // Two shares when three are required: recover_identity still returns
        // structurally, but the seed (and therefore the DID) will not match
        // the original, since interpolation with too few points gives the
        // wrong value.
        let recovered = recover_identity(&shares[0..2].to_vec(), None).unwrap();
        assert_ne!(recovered.did, did);
    }
}
