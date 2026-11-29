/**
 * Multikey encoding for verification methods.
 *
 * Mirrors `vouch/multikey.py`. Per the Controlled Identifiers
 * specification, public keys in DID Documents are encoded as a Multikey:
 *
 *   publicKeyMultibase = base58btc( multicodec_prefix || raw_public_key_bytes )
 *
 * The leading 'z' character indicates base58btc encoding. Cross-implementation
 * interop with the Python module is REQUIRED.
 *
 * Supported algorithms (Specification §13.5), by multicodec code:
 *   Ed25519     ed25519-pub    0xed    (32-byte key)
 *   ML-DSA-44   mldsa-44-pub   0x1210  (1312-byte key)
 * and the private-key codes ed25519-priv 0x1300 and mldsa-44-priv 0x1317.
 * Each code is written as an unsigned varint in front of the key bytes.
 *
 * {@link decode} reads public keys only. A private-key codec, a key of the
 * wrong length, or an Ed25519 key that is not canonical or has small order is
 * refused, and base58 input longer than {@link MAX_BASE58_LEN} characters is
 * refused before any decoding work (the same limit as the Rust core).
 */

import { checkEd25519PublicKey } from './ed25519-strict';

/** The unsigned varint (LEB128) form of a multicodec code. */
export function multicodecVarint(code: number): Uint8Array {
  const out: number[] = [];
  let n = code;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n) b |= 0x80;
    out.push(b);
  } while (n);
  return new Uint8Array(out);
}

// Multicodec codes (https://github.com/multiformats/multicodec, table.csv).
export const ED25519_PUB_CODE = 0xed;
export const ED25519_PRIV_CODE = 0x1300;
export const MLDSA44_PUB_CODE = 0x1210;
export const MLDSA44_PRIV_CODE = 0x1317;

// Multicodec prefixes: each code as a varint (two bytes for these codes).
export const ED25519_PUB_PREFIX = multicodecVarint(ED25519_PUB_CODE);
export const ED25519_PRIV_PREFIX = multicodecVarint(ED25519_PRIV_CODE);
export const MLDSA44_PUB_PREFIX = multicodecVarint(MLDSA44_PUB_CODE);
export const MLDSA44_PRIV_PREFIX = multicodecVarint(MLDSA44_PRIV_CODE);

/** Public-key codecs and the exact raw key length each one carries. */
const PUBLIC_KEY_CODECS: Array<[Uint8Array, string, number]> = [
  [ED25519_PUB_PREFIX, 'Ed25519', 32],
  [MLDSA44_PUB_PREFIX, 'ML-DSA-44', 1312],
];

/** The longest base58 string decoded anywhere (the Rust core's MAX_BASE58_LEN). */
export const MAX_BASE58_LEN = 8192;

const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

/**
 * Encode a 32-byte Ed25519 public key as a Multikey string (z-prefixed
 * base58btc).
 */
export function encodeEd25519Public(rawKey: Uint8Array): string {
  if (rawKey.length !== 32) {
    throw new Error(`Ed25519 public key must be 32 bytes, got ${rawKey.length}`);
  }
  const buf = concat(ED25519_PUB_PREFIX, rawKey);
  return 'z' + b58encode(buf);
}

/**
 * Encode a 1312-byte ML-DSA-44 public key as a Multikey string. Used in
 * the hybrid post-quantum profile (Specification §13.2).
 */
export function encodeMLDSA44Public(rawKey: Uint8Array): string {
  if (rawKey.length !== 1312) {
    throw new Error(`ML-DSA-44 public key must be 1312 bytes, got ${rawKey.length}`);
  }
  const buf = concat(MLDSA44_PUB_PREFIX, rawKey);
  return 'z' + b58encode(buf);
}

/**
 * Decode a Multikey string into algorithm + raw key bytes.
 */
export function decode(multikey: string): { algorithm: string; rawKey: Uint8Array } {
  if (typeof multikey !== 'string' || !multikey.startsWith('z')) {
    throw new Error('Multikey must use base58btc encoding (z-prefix)');
  }
  const decoded = b58decode(multikey.slice(1));
  if (decoded.length < 2) throw new Error('Multikey too short');
  const prefix = decoded.slice(0, 2);

  for (const [pat, alg, size] of PUBLIC_KEY_CODECS) {
    if (prefix[0] === pat[0] && prefix[1] === pat[1]) {
      const rawKey = decoded.slice(2);
      if (rawKey.length !== size) {
        throw new Error(`${alg} public key must be ${size} bytes, got ${rawKey.length}`);
      }
      if (alg === 'Ed25519') checkEd25519PublicKey(rawKey);
      return { algorithm: alg, rawKey };
    }
  }
  const hex = [...prefix].map(b => b.toString(16).padStart(2, '0')).join('');
  if (
    (prefix[0] === ED25519_PRIV_PREFIX[0] && prefix[1] === ED25519_PRIV_PREFIX[1]) ||
    (prefix[0] === MLDSA44_PRIV_PREFIX[0] && prefix[1] === MLDSA44_PRIV_PREFIX[1])
  ) {
    throw new Error(`multicodec ${hex} is a private-key codec, not a public key`);
  }
  throw new Error(`Unknown multicodec prefix: ${hex}`);
}

/**
 * Return the algorithm name encoded in a Multikey without exposing raw bytes.
 */
export function algorithmOf(multikey: string): string {
  return decode(multikey).algorithm;
}

// ---------------------------------------------------------------------------
// base58btc primitive (vendored to avoid dependencies)
// ---------------------------------------------------------------------------

export function b58encode(data: Uint8Array): string {
  if (data.length === 0) return '';

  let nZero = 0;
  for (const b of data) {
    if (b === 0) nZero++;
    else break;
  }

  // Convert bytes to a big integer
  let num = 0n;
  for (const b of data) {
    num = (num << 8n) + BigInt(b);
  }

  let encoded = '';
  while (num > 0n) {
    const rem = Number(num % 58n);
    num = num / 58n;
    encoded = B58_ALPHABET[rem] + encoded;
  }

  return '1'.repeat(nZero) + encoded;
}

/**
 * Decode base58btc. Input longer than {@link MAX_BASE58_LEN} characters is
 * refused before any work, since the conversion costs grow with the square of
 * the length.
 */
export function b58decode(s: string): Uint8Array {
  if (typeof s !== 'string') throw new Error('base58 input must be a string');
  if (s.length > MAX_BASE58_LEN) {
    throw new Error(`base58 input too long: ${s.length} > ${MAX_BASE58_LEN}`);
  }
  if (s.length === 0) return new Uint8Array();

  let nZero = 0;
  for (const ch of s) {
    if (ch === '1') nZero++;
    else break;
  }

  let num = 0n;
  for (const ch of s) {
    const idx = B58_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error(`Invalid base58 character: ${ch}`);
    num = num * 58n + BigInt(idx);
  }

  const bytes: number[] = [];
  while (num > 0n) {
    bytes.unshift(Number(num & 0xffn));
    num = num >> 8n;
  }

  const out = new Uint8Array(nZero + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[nZero + i] = bytes[i];
  return out;
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}
