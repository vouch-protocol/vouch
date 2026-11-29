/**
 * Root-identity recovery by Shamir secret sharing (the OSS recovery path).
 *
 * Splits a root identity into n shares so any threshold reconstruct it and
 * fewer reveal nothing. The shares carry the DID, the Ed25519 key and further
 * keys such as the ML-DSA-44 key, with a check value that catches a bad share.
 * Hand the shares to guardians or separate locations, and gather a threshold
 * only during a deliberate recovery. This is the recovery and escrow primitive
 * (the seed is reconstructed at recovery time); it is distinct from threshold
 * signing, where the key is never reassembled.
 *
 * Mirrors the Python vouch.recovery module, rule for rule. Textbook Shamir
 * over GF(2^8).
 */

import * as crypto from 'crypto';

import { canonicalize } from './jcs';
import { checkStoredKey, IdentityError, loadJsonText, MAX_FILE_DEPTH, TOO_DEEP_TEXT } from './keystore';
import { encodeEd25519Public } from './multikey';
import { isJsonObject, nestingTooDeep, pyB64Decode, pyB64Encode, PyFloat } from './pycompat';

// ---------------------------------------------------------------------------
// GF(2^8) arithmetic (AES field, reducing polynomial 0x11b)
// ---------------------------------------------------------------------------

const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);

(function initTables() {
  // 3 (not 2) is a primitive element of GF(2^8) under 0x11b, so powers of 3
  // cycle through all 255 non-zero elements. Multiply by 3 = (x*2) XOR x.
  let x = 1;
  for (let i = 0; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    let x2 = x << 1;
    if (x2 & 0x100) x2 ^= 0x11b;
    x = x2 ^ x;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return EXP[LOG[a] + LOG[b]];
}

function gfInv(a: number): number {
  if (a === 0) throw new Error('no inverse for 0 in GF(2^8)');
  return EXP[255 - LOG[a]];
}

function evalPoly(coeffs: number[], x: number): number {
  let result = 0;
  for (let i = coeffs.length - 1; i >= 0; i--) {
    result = gfMul(result, x) ^ coeffs[i];
  }
  return result;
}

function interpolateAtZero(points: Array<[number, number]>): number {
  let result = 0;
  for (let i = 0; i < points.length; i++) {
    const [xi, yi] = points[i];
    let num = 1;
    let den = 1;
    for (let j = 0; j < points.length; j++) {
      if (i === j) continue;
      const xj = points[j][0];
      num = gfMul(num, xj); // (0 - xj) == xj in GF(2^8)
      den = gfMul(den, xi ^ xj); // (xi - xj) == xi ^ xj
    }
    result ^= gfMul(yi, gfMul(num, gfInv(den)));
  }
  return result;
}

// ---------------------------------------------------------------------------
// Byte-level split / combine
// ---------------------------------------------------------------------------

export interface SplitOptions {
  threshold: number;
  shares: number;
}

/**
 * Split `secret` into `shares` pieces; any `threshold` reconstruct it. Each
 * piece is its index (1..shares) followed by its body. Fewer than `threshold`
 * pieces reveal nothing about the secret.
 */
export function splitSecret(secret: Uint8Array, opts: SplitOptions): Uint8Array[] {
  if (!(secret instanceof Uint8Array) || secret.length === 0) {
    throw new Error('secret must be non-empty bytes');
  }
  const { threshold, shares } = opts ?? ({} as SplitOptions);
  if (!Number.isInteger(threshold) || !Number.isInteger(shares)) {
    throw new Error('threshold and shares must be whole numbers');
  }
  if (!(2 <= threshold && threshold <= shares && shares <= 255)) {
    throw new Error('require 2 <= threshold <= shares <= 255');
  }
  const out: number[][] = [];
  for (let x = 1; x <= shares; x++) out.push([x]);
  for (const byte of secret) {
    const coeffs = [byte];
    for (let k = 1; k < threshold; k++) coeffs.push(crypto.randomInt(256));
    for (let i = 0; i < shares; i++) {
      out[i].push(evalPoly(coeffs, i + 1));
    }
  }
  return out.map((s) => Uint8Array.from(s));
}

/**
 * Reconstruct a secret from `threshold` (or more) pieces made by
 * `splitSecret`. Fewer than the original threshold gives a wrong value, not
 * an error.
 */
export function combineShares(shares: Uint8Array[]): Uint8Array {
  if (!Array.isArray(shares) || shares.length < 2) throw new Error('need at least 2 shares');
  const xs: number[] = [];
  const bodies: Uint8Array[] = [];
  for (const s of shares) {
    if (!(s instanceof Uint8Array) || s.length < 2) throw new Error('malformed share');
    if (s[0] === 0) {
      // x = 0 is where the secret sits: a share there would be taken as the
      // secret itself, whatever the other shares say.
      throw new Error('malformed share: index 0 is not a share');
    }
    xs.push(s[0]);
    bodies.push(s.subarray(1));
  }
  if (new Set(xs).size !== xs.length) throw new Error('shares must have distinct indices');
  const length = bodies[0].length;
  if (bodies.some((b) => b.length !== length)) {
    throw new Error('shares have inconsistent length');
  }
  const secret = new Uint8Array(length);
  for (let j = 0; j < length; j++) {
    const points: Array<[number, number]> = xs.map((x, k) => [x, bodies[k][j]]);
    secret[j] = interpolateAtZero(points);
  }
  return secret;
}

// ---------------------------------------------------------------------------
// Vouch identity recovery
// ---------------------------------------------------------------------------
//
// A recovery share is the text "vouch-recovery-2:" followed by the standard
// base64 of set_id (8 bytes) | threshold (1 byte) | index (1 byte) | body. All
// shares of one split carry the same random set_id. The bodies are the Shamir
// split of SHA-256(J) | J, where J is the UTF-8 JSON object, in its JCS form,
// {"v":2,"did"?:string,"seed":b64,"keys":[{"id","alg","public_key","private_key":b64}]}.
// One set of shares brings back every key of the identity, and the check value
// tells a wrong, damaged or missing share apart from a good recovery. Shares
// made before this format (plain base64 of index | 32-byte seed) still recover
// the Ed25519 key. The format is pinned by test-vectors/recovery/vector.json.

const OLD_SHARES_NEED_DID =
  'these shares come from an older backup that does not hold the DID; pass the DID to recover them';

/** The text every share in the backup format starts with. */
export const SHARE_PREFIX = 'vouch-recovery-2:';
const SET_ID_BYTES = 8;
const HEADER_BYTES = SET_ID_BYTES + 2; // set_id, threshold, index
const BACKUP_VERSION = 2;
const MLDSA44 = 'ML-DSA-44';
const MLDSA44_KEY_ID = '#key-2';
const ROW_MEMBERS = ['alg', 'id', 'private_key', 'public_key'];
const BACKUP_MEMBERS = new Set(['v', 'seed', 'keys', 'did']);

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const UTF8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** A further key of an identity, such as its ML-DSA-44 key in "#key-2". */
export interface RecoveryKey {
  id: string;
  alg: string;
  /** The public key as a Multikey string. */
  publicKey: string;
  /** The raw private key bytes. */
  privateKey: Uint8Array;
}

/** What `splitIdentity` accepts: a private JWK string, or an identity. */
export type SplittableIdentity =
  | string
  | {
      privateKeyJwk: string;
      did?: string | null;
      additionalKeys?: RecoveryKey[];
      /** Rows of key types this release does not know (a stored identity may carry them). */
      otherKeys?: Record<string, unknown>[];
    };

/** Python's `str.strip(" \t\r\n")`. */
function trimShare(text: string): string {
  return text.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, '');
}

/** Standard, padded base64 written the one canonical way, or an error. */
function strictBase64(text: unknown, what: string): Uint8Array {
  if (typeof text !== 'string') throw new Error(what);
  let raw: Uint8Array;
  try {
    raw = pyB64Decode(text, true);
  } catch {
    throw new Error(what);
  }
  if (pyB64Encode(raw) !== text) throw new Error(what);
  return raw;
}

/** Floats as plain numbers; integers beyond the safe range stay exact bigints. */
function withDoubles(value: unknown): unknown {
  if (value instanceof PyFloat) return value.value;
  if (Array.isArray(value)) return value.map(withDoubles);
  if (isJsonObject(value)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      Object.defineProperty(out, k, { value: withDoubles(v), writable: true, enumerable: true, configurable: true });
    }
    return out;
  }
  return value;
}

function seedFromPrivateJwk(privateKeyJwk: string): Uint8Array {
  const data = JSON.parse(privateKeyJwk) as { kty?: unknown; crv?: unknown; d?: unknown };
  if (!isJsonObject(data) || data.kty !== 'OKP' || data.crv !== 'Ed25519' || typeof data.d !== 'string' || !data.d) {
    throw new Error("expected an Ed25519 private JWK with a 'd' seed");
  }
  return new Uint8Array(Buffer.from(data.d, 'base64url'));
}

/**
 * The rules every further key of a backup follows, on split and on recovery.
 * An ML-DSA-44 key gets the full, deterministic check (no package needed).
 */
function checkRows(keys: RecoveryKey[]): void {
  for (const key of keys) {
    if (![key.id, key.alg, key.publicKey].every((v) => typeof v === 'string' && v)) {
      throw new Error('a key entry is malformed');
    }
    if (!(key.privateKey instanceof Uint8Array) || key.privateKey.length === 0) {
      throw new Error('a key entry is malformed');
    }
    if ((key.alg === MLDSA44) !== (key.id === MLDSA44_KEY_ID)) {
      throw new Error('a key entry is malformed');
    }
    try {
      checkStoredKey(key);
    } catch (e) {
      if (e instanceof IdentityError) throw new Error(e.message);
      throw e;
    }
  }
  if (
    new Set(keys.map((k) => k.id)).size !== keys.length ||
    new Set(keys.map((k) => k.alg)).size !== keys.length
  ) {
    throw new Error('it repeats a key: one key per slot and per algorithm');
  }
}

function backupBytes(seed: Uint8Array, did: string | null, keys: RecoveryKey[]): Buffer {
  const backup: Record<string, unknown> = {
    v: BACKUP_VERSION,
    seed: pyB64Encode(seed),
    keys: keys.map((k) => ({
      id: k.id,
      alg: k.alg,
      public_key: k.publicKey,
      private_key: pyB64Encode(k.privateKey),
    })),
  };
  if (did) backup.did = did;
  const body = Buffer.from(canonicalize(backup));
  return Buffer.concat([crypto.createHash('sha256').update(body).digest(), body]);
}

/**
 * Split an identity into recovery shares, any `threshold` of which bring it
 * back. An identity object's DID and further keys (such as the ML-DSA-44 key
 * in "#key-2") go into the shares too, so a recovered identity keeps the
 * post-quantum key its DID document publishes. Returns strings that start
 * with "vouch-recovery-2:".
 *
 * @throws Error bad parameters, a key that cannot be checked or does not
 *   check out, or an identity holding a key type this release does not know
 *   (it would be left out of the backup).
 */
export function splitIdentity(keypair: SplittableIdentity, opts: SplitOptions): string[] {
  let privateKeyJwk: string;
  let did: string | null = null;
  let keys: RecoveryKey[] = [];
  if (typeof keypair === 'string') {
    privateKeyJwk = keypair;
  } else {
    if (!keypair || typeof keypair.privateKeyJwk !== 'string') {
      throw new TypeError('splitIdentity needs an identity or a private JWK string');
    }
    privateKeyJwk = keypair.privateKeyJwk;
    did = keypair.did || null;
    keys = [...(keypair.additionalKeys ?? [])];
    if ((keypair.otherKeys ?? []).length > 0) {
      throw new Error(
        'this identity holds a key type this release does not know, which a backup would ' +
        'leave out. Upgrade @vouch-protocol-official/sdk before backing it up'
      );
    }
  }
  const seed = seedFromPrivateJwk(privateKeyJwk);
  if (seed.length !== 32) throw new Error('expected a 32-byte Ed25519 seed');
  checkRows(keys);
  const pieces = splitSecret(new Uint8Array(backupBytes(seed, did, keys)), opts);
  const setId = crypto.randomBytes(SET_ID_BYTES);
  return pieces.map(
    (piece) =>
      SHARE_PREFIX + pyB64Encode(Buffer.concat([setId, Buffer.from([opts.threshold]), Buffer.from(piece)]))
  );
}

export interface RecoveredIdentity {
  privateKeyJwk: string;
  publicKeyJwk: string;
  /**
   * The DID the shares were made for, or the one the caller named. With
   * neither, the did:key of the Ed25519 key.
   */
  did: string;
  /** Further keys the shares carried, such as the ML-DSA-44 key in "#key-2". */
  additionalKeys: RecoveryKey[];
}

/** (set_id, threshold, index | body) of a "vouch-recovery-2:" share. */
function decodeShare(share: string): { setId: Buffer; threshold: number; piece: Uint8Array } {
  const raw = strictBase64(
    trimShare(share).slice(SHARE_PREFIX.length),
    'a recovery share is damaged: it is not canonical base64'
  );
  if (raw.length < HEADER_BYTES + 1) throw new Error('a recovery share is damaged: it is too short');
  if (raw[SET_ID_BYTES] < 2) throw new Error('a recovery share is damaged: its threshold is below 2');
  if (raw[SET_ID_BYTES + 1] === 0) throw new Error('a recovery share is damaged: index 0 is not a share');
  return {
    setId: Buffer.from(raw.subarray(0, SET_ID_BYTES)),
    threshold: raw[SET_ID_BYTES],
    piece: raw.slice(SET_ID_BYTES + 1),
  };
}

/**
 * Read J, which must be exactly its own canonical JSON with the known members
 * (Python's `_parse_backup`). The reasons are fixed texts, as in the Python,
 * Go and Rust readers: what a parser says about broken text is never passed on.
 */
function parseBackup(body: Uint8Array): { seed: Uint8Array; did: string | null; keys: RecoveryKey[] } {
  // Depth first, by the scan every reader shares.
  if (nestingTooDeep(body, MAX_FILE_DEPTH)) throw new Error(TOO_DEEP_TEXT);
  let backup: unknown;
  let canonical: Uint8Array;
  try {
    // NaN, Infinity and integers over 4300 digits are not JSON text here,
    // and neither is text with a lone surrogate (canonicalize refuses it).
    backup = withDoubles(loadJsonText(UTF8.decode(body)));
    canonical = canonicalize(backup);
  } catch {
    throw new Error('it is not valid JSON text');
  }
  if (!Buffer.from(canonical).equals(Buffer.from(body))) {
    throw new Error('it is not in canonical form');
  }
  if (
    !isJsonObject(backup) ||
    !['v', 'seed', 'keys'].every((m) => Object.prototype.hasOwnProperty.call(backup, m)) ||
    !Object.keys(backup).every((m) => BACKUP_MEMBERS.has(m))
  ) {
    throw new Error('it has unexpected members');
  }
  if (typeof backup.v !== 'number' || !Number.isInteger(backup.v) || backup.v !== BACKUP_VERSION) {
    throw new Error('unknown backup version');
  }
  const seed = strictBase64(backup.seed, 'the seed is not canonical base64');
  if (seed.length !== 32) throw new Error('the seed is not 32 bytes');
  const hasDid = Object.prototype.hasOwnProperty.call(backup, 'did');
  if (hasDid && (typeof backup.did !== 'string' || !backup.did)) {
    throw new Error('its DID is not a DID');
  }
  const rows = backup.keys;
  if (!Array.isArray(rows)) throw new Error('its key list is not a list');
  const keys: RecoveryKey[] = [];
  for (const row of rows) {
    if (!isJsonObject(row) || Object.keys(row).sort().join(',') !== ROW_MEMBERS.join(',')) {
      throw new Error('a key entry is malformed');
    }
    if (!ROW_MEMBERS.every((m) => typeof row[m] === 'string')) {
      throw new Error('a key entry is malformed');
    }
    keys.push({
      id: row.id as string,
      alg: row.alg as string,
      publicKey: row.public_key as string,
      privateKey: strictBase64(row.private_key, 'a key entry is malformed'),
    });
  }
  checkRows(keys);
  return { seed, did: hasDid ? (backup.did as string) : null, keys };
}

function recoverBackup(shares: string[]): { seed: Uint8Array; did: string | null; keys: RecoveryKey[] } {
  const decoded = shares.map(decodeShare);
  const setIds = new Set(decoded.map((d) => d.setId.toString('hex')));
  const thresholds = new Set(decoded.map((d) => d.threshold));
  if (setIds.size !== 1 || thresholds.size !== 1) {
    throw new Error(
      'these shares come from different backups, or one of them is damaged; ' +
      'use shares from one backup'
    );
  }
  const threshold = decoded[0].threshold;
  if (new Set(decoded.map((d) => d.piece[0])).size !== decoded.length) {
    throw new Error('the same share was given twice');
  }
  if (decoded.length < threshold) {
    throw new Error(`this backup needs ${threshold} shares to recover, and ${decoded.length} were given`);
  }
  const data = Buffer.from(combineShares(decoded.map((d) => d.piece)));
  const body = data.subarray(32);
  if (
    data.length < 33 ||
    !crypto.timingSafeEqual(data.subarray(0, 32), crypto.createHash('sha256').update(body).digest())
  ) {
    throw new Error('the shares do not recover a backup: one of them is damaged or altered');
  }
  try {
    return parseBackup(body);
  } catch (e) {
    throw new Error(`the recovered backup cannot be read: ${(e as Error).message}`);
  }
}

/** The did:key of an Ed25519 seed's public key. */
function didKeyOf(seed: Uint8Array): string {
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seed)]),
    format: 'der',
    type: 'pkcs8',
  });
  const x = crypto.createPublicKey(priv).export({ format: 'jwk' }).x as string;
  return 'did:key:' + encodeEd25519Public(new Uint8Array(Buffer.from(x, 'base64url')));
}

function identityFromSeed(seed: Uint8Array, did: string, keys: RecoveryKey[]): RecoveredIdentity {
  const der = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seed)]);
  const priv = crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
  const pub = crypto.createPublicKey(priv);
  return {
    privateKeyJwk: JSON.stringify(priv.export({ format: 'jwk' })),
    publicKeyJwk: JSON.stringify(pub.export({ format: 'jwk' })),
    did,
    additionalKeys: keys,
  };
}

/**
 * Recover an identity from `threshold` recovery shares. Returns the original
 * Ed25519 key, the DID the shares were made for, and any further keys they
 * carry. Pass `did` to name the identity when the shares do not; when they do,
 * it must match. With no DID from either, the identity is named by the did:key
 * of its Ed25519 key. Spaces, tabs and line breaks around a share are ignored.
 *
 * @throws Error too few shares, shares from different backups, a damaged or
 *   altered share, or a `did` that does not match the shares.
 */
export function recoverIdentity(shares: string[], opts?: { did?: string }): RecoveredIdentity {
  if (!Array.isArray(shares) || shares.length === 0) throw new Error('no recovery shares were given');
  if (!shares.every((s) => typeof s === 'string')) throw new Error('each recovery share must be text');
  const did = opts?.did || null;
  const newFormat = shares.map((s) => trimShare(s).startsWith(SHARE_PREFIX));
  if (newFormat.some(Boolean) && !newFormat.every(Boolean)) {
    throw new Error('these shares come from different backups; use shares from one backup');
  }
  if (newFormat.every(Boolean)) {
    const backup = recoverBackup(shares);
    if (did && backup.did && did !== backup.did) {
      throw new Error(`these shares are for ${backup.did}, not ${did}`);
    }
    return identityFromSeed(backup.seed, backup.did || did || didKeyOf(backup.seed), backup.keys);
  }
  // Shares made before the backup format carry the Ed25519 seed only, with
  // no check value: too few or wrong shares give a different key. They do
  // not say which DID they belong to, so the caller must.
  if (!did) throw new Error(OLD_SHARES_NEED_DID);
  const raw = shares.map((s) =>
    strictBase64(trimShare(s), 'a recovery share is damaged: it is not canonical base64')
  );
  const seed = combineShares(raw);
  if (seed.length !== 32) {
    throw new Error('recovered seed is not 32 bytes; wrong or too few shares');
  }
  return identityFromSeed(seed, did, []);
}
