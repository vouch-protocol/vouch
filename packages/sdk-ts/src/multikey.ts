/**
 * Multikey encoding for verification methods.
 *
 * Mirrors `vouch/multikey.py`. Per the Controlled Identifiers
 * specification, public keys in DID Documents are encoded as a Multikey:
 *
 *   publicKeyMultibase = multibase( multicodec_prefix || raw_public_key_bytes )
 *
 * Cross-implementation interop with the Python module is REQUIRED.
 *
 * Supported algorithms (Specification §13.5), by multicodec code:
 *   Ed25519            ed25519-pub           0xed    (32-byte key)
 *   ML-DSA-44          mldsa-44-pub          0x1210  (1312-byte key)
 *   ML-DSA-65          mldsa-65-pub          0x1211  (1952-byte key)
 *   ML-DSA-87          mldsa-87-pub          0x1212  (2592-byte key)
 *   SLH-DSA-SHA2-128s  slhdsa-sha2-128s-pub  0x1220  (32-byte key)
 * and the private-key codes ed25519-priv 0x1300, mldsa-44-priv 0x1317,
 * mldsa-65-priv 0x1318, mldsa-87-priv 0x1319 and slhdsa-sha2-128s-priv
 * 0x131d. Each code is written as an unsigned varint in front of the key
 * bytes.
 *
 * An Ed25519 key is written in base58btc, with a leading 'z'. A post-quantum
 * key (ML-DSA at any level, SLH-DSA-SHA2-128s) is written the way the W3C
 * Quantum-Resistant Cryptosuites draft writes it: base64url without padding,
 * with a leading 'u'. Each algorithm has one spelling: an Ed25519 key under
 * 'u' is refused, and an ML-DSA or SLH-DSA key under 'z' is refused with
 * {@link REASON_PQ_KEY_NOT_BASE64URL}.
 *
 * {@link decode} reads public keys only. A private-key codec, a key of the
 * wrong length, or an Ed25519 key that is not canonical or has small order is
 * refused, and base58 input longer than {@link MAX_BASE58_LEN} characters is
 * refused before any decoding work (the same limit as the Rust core).
 */

import { b64, ruleCall, unb64 } from './core';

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
export const MLDSA65_PUB_CODE = 0x1211;
export const MLDSA65_PRIV_CODE = 0x1318;
export const MLDSA87_PUB_CODE = 0x1212;
export const MLDSA87_PRIV_CODE = 0x1319;
export const SLHDSA128_PUB_CODE = 0x1220;
export const SLHDSA128_PRIV_CODE = 0x131d;

// Multicodec prefixes: each code as a varint (two bytes for these codes).
export const ED25519_PUB_PREFIX = multicodecVarint(ED25519_PUB_CODE);
export const ED25519_PRIV_PREFIX = multicodecVarint(ED25519_PRIV_CODE);
export const MLDSA44_PUB_PREFIX = multicodecVarint(MLDSA44_PUB_CODE);
export const MLDSA44_PRIV_PREFIX = multicodecVarint(MLDSA44_PRIV_CODE);
export const MLDSA65_PUB_PREFIX = multicodecVarint(MLDSA65_PUB_CODE);
export const MLDSA65_PRIV_PREFIX = multicodecVarint(MLDSA65_PRIV_CODE);
export const MLDSA87_PUB_PREFIX = multicodecVarint(MLDSA87_PUB_CODE);
export const MLDSA87_PRIV_PREFIX = multicodecVarint(MLDSA87_PRIV_CODE);
export const SLHDSA128_PUB_PREFIX = multicodecVarint(SLHDSA128_PUB_CODE);
export const SLHDSA128_PRIV_PREFIX = multicodecVarint(SLHDSA128_PRIV_CODE);

/** The algorithm name of an SLH-DSA-SHA2-128s key, as {@link decode} reports it. */
export const SLHDSA128 = 'SLH-DSA-SHA2-128s';

/** The ML-DSA algorithm names, one per level, as {@link decode} reports them. */
export const MLDSA_ALGORITHMS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const;

/** The public key length of each ML-DSA algorithm, in bytes. */
const MLDSA_PUBLIC_LENGTHS: Readonly<Record<string, number>> = {
  'ML-DSA-44': 1312,
  'ML-DSA-65': 1952,
  'ML-DSA-87': 2592,
};

/**
 * Why an ML-DSA or SLH-DSA key written in base58btc ("z") is refused (the Rust
 * core's `multikey::REASON_PQ_KEY_NOT_BASE64URL`).
 */
export const REASON_PQ_KEY_NOT_BASE64URL =
  'ML-DSA and SLH-DSA keys are now written in base64url (u), as in the W3C draft';

/** The ML-DSA algorithm whose public key is `length` bytes, or undefined. */
export function mldsaAlgorithmOfLength(length: number): string | undefined {
  return MLDSA_ALGORITHMS.find((name) => MLDSA_PUBLIC_LENGTHS[name] === length);
}

/** The longest base58 string decoded anywhere (the Rust core's MAX_BASE58_LEN). */
export const MAX_BASE58_LEN = 8192;


/** A raw public key as a Multikey, written by the core. */
function encodeWith(algorithm: string, rawKey: Uint8Array): string {
  return ruleCall<{ multikey: string }>('proofRules', {
    op: 'multikeyEncode',
    algorithm,
    publicKey: b64(rawKey),
  }).multikey;
}

/**
 * Encode a 32-byte Ed25519 public key as a Multikey string (z-prefixed
 * base58btc).
 */
export function encodeEd25519Public(rawKey: Uint8Array): string {
  return encodeWith('Ed25519', rawKey);
}

/**
 * Encode an ML-DSA public key as a Multikey string: "u" plus base64url
 * without padding, as the W3C Quantum-Resistant Cryptosuites draft writes it.
 * The level comes from the key's length (1312 bytes for ML-DSA-44, 1952 for
 * ML-DSA-65, 2592 for ML-DSA-87). The DID document publishes it next to the
 * Ed25519 key, in the `#key-2` slot.
 *
 * @throws Error the key is not of an ML-DSA length.
 *
 * @example
 * ```ts
 * import { encodeMLDSAPublic, generateMLDSAKeyPair } from '@vouch-protocol-official/sdk';
 *
 * const multikey = encodeMLDSAPublic(generateMLDSAKeyPair().publicKey);
 * console.log(multikey.startsWith('u')); // true
 * ```
 */
export function encodeMLDSAPublic(rawKey: Uint8Array): string {
  const algorithm = rawKey instanceof Uint8Array ? mldsaAlgorithmOfLength(rawKey.length) : undefined;
  if (algorithm === undefined) {
    throw new Error('the ML-DSA public key given is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key');
  }
  return encodeWith(algorithm, rawKey);
}

/**
 * Encode a 32-byte SLH-DSA-SHA2-128s public key as a Multikey string: "u"
 * plus base64url without padding, as the W3C Quantum-Resistant Cryptosuites
 * draft writes it.
 *
 * @example
 * ```ts
 * import { encodeSLHDSA128Public, generateSLHDSA128KeyPair } from '@vouch-protocol-official/sdk';
 *
 * const multikey = encodeSLHDSA128Public(generateSLHDSA128KeyPair().publicKey);
 * console.log(multikey.startsWith('u')); // true
 * ```
 */
export function encodeSLHDSA128Public(rawKey: Uint8Array): string {
  return encodeWith(SLHDSA128, rawKey);
}

/**
 * Decode a public-key Multikey string into algorithm + raw key bytes (in the
 * core, with the reference's refusals). An Ed25519 key is base58btc ("z"); a
 * post-quantum key (ML-DSA at any level, SLH-DSA-SHA2-128s) is base64url
 * ("u"). An ML-DSA or SLH-DSA key under "z" is refused with
 * {@link REASON_PQ_KEY_NOT_BASE64URL}.
 */
export function decode(multikey: string): { algorithm: string; rawKey: Uint8Array } {
  const out = ruleCall<{ algorithm: string; publicKey: string }>('proofRules', {
    op: 'multikeyDecode',
    multikey: typeof multikey === 'string' ? multikey : null,
  });
  return { algorithm: out.algorithm, rawKey: unb64(out.publicKey) };
}

/**
 * Return the algorithm name encoded in a Multikey without exposing raw bytes.
 */
export function algorithmOf(multikey: string): string {
  return decode(multikey).algorithm;
}

// ---------------------------------------------------------------------------
// base58btc (in the core, with the reference's refusals)
// ---------------------------------------------------------------------------

export function b58encode(data: Uint8Array): string {
  return ruleCall<{ text: string }>('proofRules', { op: 'base58Encode', bytes: b64(data) }).text;
}

/**
 * Decode base58btc. Input longer than {@link MAX_BASE58_LEN} characters is
 * refused before any work, since the conversion costs grow with the square of
 * the length.
 */
export function b58decode(s: string): Uint8Array {
  if (typeof s !== 'string') throw new Error('base58 value must be text');
  return unb64(ruleCall<{ bytes: string }>('proofRules', { op: 'base58Decode', text: s }).bytes);
}
