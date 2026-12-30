/**
 * The ML-DSA keys a verifier pins, by DID, in the form the core reads.
 *
 * This module is internal: the package does not export it. It is kept apart
 * from `pq-defaults.ts`, which imports nothing, so that the test setup can
 * read the defaults without loading the core.
 */

import { MLDSA_ALGORITHMS, decode, encodeMLDSAPublic, mldsaAlgorithmOfLength } from './multikey';

/** What a pinned ML-DSA key map may hold. */
export type MldsaKeyMap = Record<string, Uint8Array | string> | Map<string, Uint8Array | string>;

const MLDSA_KEYS_SHAPE = 'mldsaKeys must map each DID to its ML-DSA public key (raw bytes or a "u" Multikey)';

/**
 * The ML-DSA keys a verifier pinned, by DID, as the core reads them: each
 * key a "u" Multikey. A did:key names only its Ed25519 key, so its ML-DSA
 * key comes from here. Left out (or null): none.
 *
 * @throws TypeError the map is not a map, a DID is not text, or a key is not
 *   an ML-DSA public key.
 */
export function pinnedMldsaKeys(value: unknown): Record<string, string> | undefined {
  if (value === undefined || value === null) return undefined;
  let entries: Array<[unknown, unknown]>;
  if (value instanceof Map) entries = Array.from(value.entries());
  else if (typeof value === 'object' && !Array.isArray(value) && !(value instanceof Uint8Array)) {
    entries = Object.entries(value as Record<string, unknown>);
  } else {
    throw new TypeError(MLDSA_KEYS_SHAPE);
  }
  const out: Record<string, string> = {};
  for (const [did, key] of entries) {
    if (typeof did !== 'string' || !did) throw new TypeError(MLDSA_KEYS_SHAPE);
    let text: string;
    if (key instanceof Uint8Array) {
      if (mldsaAlgorithmOfLength(key.length) === undefined) throw new TypeError(`${MLDSA_KEYS_SHAPE}: ${did}`);
      text = encodeMLDSAPublic(key);
    } else if (typeof key === 'string' && key.startsWith('u')) {
      let algorithm = '';
      try {
        algorithm = decode(key).algorithm;
      } catch {
        // Not a key at all: refused below.
      }
      if (!(MLDSA_ALGORITHMS as readonly string[]).includes(algorithm)) {
        throw new TypeError(`${MLDSA_KEYS_SHAPE}: ${did}`);
      }
      text = key;
    } else {
      throw new TypeError(`${MLDSA_KEYS_SHAPE}: ${did}`);
    }
    Object.defineProperty(out, did, { value: text, enumerable: true, writable: true, configurable: true });
  }
  return out;
}
