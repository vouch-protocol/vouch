/**
 * Root-identity recovery by Shamir secret sharing (the OSS recovery path).
 *
 * Splits a root identity into n shares so any threshold reconstruct it and
 * fewer reveal nothing. The shares carry the DID, the Ed25519 key and further
 * keys such as the ML-DSA-44 key, with a check value that catches a bad share. Hand the shares to guardians or separate locations, and
 * gather a threshold only during a deliberate recovery. This is the recovery and
 * escrow primitive (the seed is reconstructed at recovery time); it is distinct
 * from threshold signing, where the key is never reassembled.
 *
 * Mirrors the Python vouch.recovery module. Textbook Shamir over GF(2^8).
 */

import * as crypto from 'crypto';
import { createRequire } from 'module';

import { canonicalize } from './jcs';
import { decode as decodeMultikey } from './multikey';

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

/** Split `secret` into `shares` pieces; any `threshold` reconstruct it. */
export function splitSecret(secret: Uint8Array, opts: SplitOptions): Uint8Array[] {
  if (!secret || secret.length === 0) throw new Error('secret must be non-empty bytes');
  const { threshold, shares } = opts;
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

/** Reconstruct a secret from `threshold` (or more) shares. */
export function combineShares(shares: Uint8Array[]): Uint8Array {
  if (!shares || shares.length < 2) throw new Error('need at least 2 shares');
  const xs: number[] = [];
  const bodies: Uint8Array[] = [];
  for (const s of shares) {
    if (s.length < 2) throw new Error('malformed share');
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
// split of SHA-256(J) | J, where J is the UTF-8 JSON object
// {"v":2,"did"?:string,"seed":b64,"keys":[{"id","alg","public_key","private_key":b64}]}.
// One set of shares brings back every key of the identity, and the check value
// tells a wrong, damaged or missing share apart from a good recovery. Shares
// made before this format (plain base64 of index | 32-byte seed) still recover
// the Ed25519 key. The format is pinned by test-vectors/recovery/vector.json.

/** The text every share in the backup format starts with. */
export const SHARE_PREFIX = 'vouch-recovery-2:';
const SET_ID_BYTES = 8;
const BACKUP_VERSION = 2;
const MLDSA44 = 'ML-DSA-44';
const MLDSA44_KEY_ID = '#key-2';
const MLDSA44_PUBLIC_SIZE = 1312;
const MLDSA44_SECRET_SIZE = 2560;

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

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
  | { privateKeyJwk: string; did?: string | null; additionalKeys?: RecoveryKey[] };

function seedFromPrivateJwk(privateKeyJwk: string): Uint8Array {
  const data = JSON.parse(privateKeyJwk) as { kty?: string; crv?: string; d?: string };
  if (data.kty !== 'OKP' || data.crv !== 'Ed25519' || !data.d) {
    throw new Error("expected an Ed25519 private JWK with a 'd' seed");
  }
  return base64UrlDecode(data.d);
}

type MlDsa44 = {
  sign(secretKey: Uint8Array, msg: Uint8Array): Uint8Array;
  verify(publicKey: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean;
};

/** The optional ML-DSA-44 implementation, or null when it is not installed. */
function optionalMlDsa44(): MlDsa44 | null {
  try {
    const req = createRequire(import.meta.url);
    const mod = req('@noble/post-quantum/ml-dsa') as {
      ml_dsa44?: MlDsa44;
      default?: { ml_dsa44?: MlDsa44 };
    };
    return mod.ml_dsa44 ?? mod.default?.ml_dsa44 ?? null;
  } catch {
    return null;
  }
}

/**
 * Check that a further key is whole and that its halves belong together, by
 * signing a probe and verifying it, as the Python reference does. Without
 * `@noble/post-quantum` only the sizes and the Multikey are checked.
 */
function checkKey(key: RecoveryKey): void {
  if ((key.alg === MLDSA44) !== (key.id === MLDSA44_KEY_ID)) {
    throw new Error('a key entry is malformed');
  }
  if (key.alg !== MLDSA44) return;
  let decoded: { algorithm: string; rawKey: Uint8Array };
  try {
    decoded = decodeMultikey(key.publicKey);
  } catch {
    throw new Error('the ML-DSA-44 public key is not a Multikey');
  }
  if (decoded.algorithm !== MLDSA44 || decoded.rawKey.length !== MLDSA44_PUBLIC_SIZE) {
    throw new Error('the ML-DSA-44 public key is not an ML-DSA-44 key');
  }
  if (key.privateKey.length !== MLDSA44_SECRET_SIZE) {
    throw new Error('the ML-DSA-44 private key is the wrong size');
  }
  const impl = optionalMlDsa44();
  if (!impl) return;
  const probe = new TextEncoder().encode('vouch-protocol key check');
  let ok = false;
  try {
    ok = impl.verify(decoded.rawKey, probe, impl.sign(key.privateKey, probe));
  } catch {
    ok = false;
  }
  if (!ok) throw new Error('the ML-DSA-44 public key does not match its private key');
}

/**
 * Split an identity into recovery shares, any `threshold` of which bring it
 * back. An identity object's DID and further keys (such as the ML-DSA-44 key
 * in "#key-2") go into the shares too, so a recovered identity keeps the
 * post-quantum key its DID document publishes. Returns strings that start
 * with "vouch-recovery-2:".
 */
export function splitIdentity(keypair: SplittableIdentity, opts: SplitOptions): string[] {
  const privateKeyJwk = typeof keypair === 'string' ? keypair : keypair.privateKeyJwk;
  const did = typeof keypair === 'string' ? null : keypair.did ?? null;
  const keys = typeof keypair === 'string' ? [] : keypair.additionalKeys ?? [];
  const seed = seedFromPrivateJwk(privateKeyJwk);
  if (seed.length !== 32) throw new Error('expected a 32-byte Ed25519 seed');
  for (const key of keys) checkKey(key);
  const backup: Record<string, unknown> = {
    v: BACKUP_VERSION,
    seed: Buffer.from(seed).toString('base64'),
    keys: keys.map((k) => ({
      id: k.id,
      alg: k.alg,
      public_key: k.publicKey,
      private_key: Buffer.from(k.privateKey).toString('base64'),
    })),
  };
  if (did) backup.did = did;
  const body = canonicalize(backup);
  const digest = crypto.createHash('sha256').update(body).digest();
  const pieces = splitSecret(Buffer.concat([digest, Buffer.from(body)]), opts);
  const setId = crypto.randomBytes(SET_ID_BYTES);
  return pieces.map(
    (piece) =>
      SHARE_PREFIX +
      Buffer.concat([setId, Buffer.from([opts.threshold]), Buffer.from(piece)]).toString('base64')
  );
}

export interface RecoveredIdentity {
  privateKeyJwk: string;
  publicKeyJwk: string;
  did: string | null;
  /** Further keys the shares carried, such as the ML-DSA-44 key in "#key-2". */
  additionalKeys: RecoveryKey[];
}

function strictBase64(text: unknown, what: string): Buffer {
  if (typeof text !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) {
    throw new Error(what);
  }
  return Buffer.from(text, 'base64');
}

function recoverBackup(shares: string[]): { seed: Uint8Array; did: string | null; keys: RecoveryKey[] } {
  let setId: Buffer | null = null;
  let threshold = -1;
  const pieces: Uint8Array[] = [];
  const seen = new Set<number>();
  for (const share of shares) {
    const raw = strictBase64(
      share.slice(SHARE_PREFIX.length).trim(),
      'a recovery share is damaged: it is not base64'
    );
    if (raw.length < SET_ID_BYTES + 3) throw new Error('a recovery share is damaged: it is too short');
    const id = raw.subarray(0, SET_ID_BYTES);
    if (setId === null) {
      setId = id;
      threshold = raw[SET_ID_BYTES];
    } else if (!setId.equals(id) || threshold !== raw[SET_ID_BYTES]) {
      throw new Error('these shares come from different backups; use shares from one backup');
    }
    const piece = new Uint8Array(raw.subarray(SET_ID_BYTES + 1));
    if (seen.has(piece[0])) throw new Error('the same share was given twice');
    seen.add(piece[0]);
    pieces.push(piece);
  }
  if (pieces.length < threshold) {
    throw new Error(`this backup needs ${threshold} shares to recover, and ${pieces.length} were given`);
  }
  const data = Buffer.from(combineShares(pieces));
  const body = data.subarray(32);
  if (
    data.length < 33 ||
    !crypto.timingSafeEqual(data.subarray(0, 32), crypto.createHash('sha256').update(body).digest())
  ) {
    throw new Error('the shares do not recover a backup: one of them is damaged or altered');
  }
  const unreadable = (why: string): Error => new Error(`the recovered backup cannot be read: ${why}`);
  let backup: Record<string, unknown>;
  try {
    backup = JSON.parse(body.toString('utf8')) as Record<string, unknown>;
  } catch {
    throw unreadable('it is not JSON');
  }
  if (!backup || typeof backup !== 'object' || backup.v !== BACKUP_VERSION) {
    throw unreadable('unknown backup version');
  }
  const seed = strictBase64(backup.seed, 'the recovered backup cannot be read: it has no seed');
  if (seed.length !== 32) throw unreadable('the seed is not 32 bytes');
  if (backup.did !== undefined && typeof backup.did !== 'string') throw unreadable('its DID is not a string');
  if (!Array.isArray(backup.keys)) throw unreadable('it has no key list');
  const keys: RecoveryKey[] = [];
  for (const row of backup.keys as Array<Record<string, unknown>>) {
    if (
      !row ||
      typeof row.id !== 'string' ||
      typeof row.alg !== 'string' ||
      typeof row.public_key !== 'string'
    ) {
      throw unreadable('a key entry is malformed');
    }
    const key: RecoveryKey = {
      id: row.id,
      alg: row.alg,
      publicKey: row.public_key,
      privateKey: new Uint8Array(strictBase64(row.private_key, 'the recovered backup cannot be read: a key entry is malformed')),
    };
    try {
      checkKey(key);
    } catch (e) {
      throw unreadable((e as Error).message);
    }
    if (keys.some((k) => k.id === key.id || k.alg === key.alg)) throw unreadable('it repeats a key');
    keys.push(key);
  }
  return { seed: new Uint8Array(seed), did: (backup.did as string | undefined) ?? null, keys };
}

function identityFromSeed(seed: Uint8Array, did: string | null, keys: RecoveryKey[]): RecoveredIdentity {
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
 * it must match. Throws on too few shares, shares from different backups, a
 * damaged or altered share, or a mismatched DID.
 */
export function recoverIdentity(shares: string[], opts?: { did?: string }): RecoveredIdentity {
  if (!shares || shares.length === 0) throw new Error('no recovery shares were given');
  const newFormat = shares.map((s) => typeof s === 'string' && s.startsWith(SHARE_PREFIX));
  if (newFormat.some(Boolean) && !newFormat.every(Boolean)) {
    throw new Error('these shares come from different backups; use shares from one backup');
  }
  if (newFormat.every(Boolean)) {
    const { seed, did, keys } = recoverBackup(shares);
    if (opts?.did && did && opts.did !== did) {
      throw new Error(`these shares are for ${did}, not ${opts.did}`);
    }
    return identityFromSeed(seed, did ?? opts?.did ?? null, keys);
  }
  // Shares made before the backup format carry the Ed25519 seed only, with
  // no check value: too few or wrong shares give a different key.
  const raw = shares.map((s) => new Uint8Array(Buffer.from(s, 'base64')));
  const seed = combineShares(raw);
  if (seed.length !== 32) {
    throw new Error('recovered seed is not 32 bytes; wrong or too few shares');
  }
  return identityFromSeed(seed, opts?.did ?? null, []);
}

function base64UrlDecode(s: string): Uint8Array {
  const padded = s.replace(/-/g, '+').replace(/_/g, '/').padEnd(s.length + ((4 - (s.length % 4)) % 4), '=');
  return new Uint8Array(Buffer.from(padded, 'base64'));
}
