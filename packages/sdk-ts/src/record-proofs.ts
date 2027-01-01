/**
 * The two proofs of a signed record, Ed25519 and ML-DSA: how a helper signs
 * with both, and what a check is told. This module is internal: the package
 * exports only its option types.
 */

import { b64 } from './core';
import { decode, encodeMLDSAPublic, MLDSA_ALGORITHMS } from './multikey';
import { requiresPostQuantum, signsPostQuantum } from './pq-defaults';
import type { Signer } from './signer';

type Members = Record<string, unknown>;

/** How a record is signed (new in 5.1.0 of Vouch Protocol). */
export interface RecordSigning {
  /**
   * Sign with both keys, Ed25519 and ML-DSA (default true). A signer with no
   * ML-DSA key is refused: `vouch init --add-post-quantum-key` adds one.
   * `false` signs with the Ed25519 key alone.
   */
  postQuantum?: boolean;
}

/** How a record's second signature is checked (new in 5.1.0 of Vouch Protocol). */
export interface RecordChecking {
  /**
   * The signer's ML-DSA public key, from a place you trust: raw bytes or a
   * "u" Multikey, as `vouch whoami --mldsa-key` prints it. Without it a
   * record with two signatures is refused as `mldsa_key_missing`.
   */
  mldsaPublicKey?: Uint8Array | string;
  /**
   * Ask for both signatures (default true). A record with one is refused as
   * `post_quantum_required`. To read records made with 5.0.0 or older, give
   * `requirePostQuantum: false`: then a record with the Ed25519 signature alone
   * is taken. A second signature that is there must still hold under
   * `mldsaPublicKey` when you give it.
   */
  requirePostQuantum?: boolean;
}

/** `value` with nothing given (undefined or null) read as the default. */
const orDefault = (value: unknown): unknown => value ?? undefined;

/** An ML-DSA public key as the core's checks read it: a Multikey. */
export function mldsaCheckKey(key: unknown): unknown {
  return key instanceof Uint8Array ? encodeMLDSAPublic(key) : key;
}

/** Both keys of one signer, as in a policy's `trust.keys` (new in 5.1.0 of Vouch Protocol). */
export interface RecordKeys {
  /** The Ed25519 key, a Multikey. A did:key may leave it out. */
  ed25519?: string | null;
  /** The ML-DSA key: raw bytes or a "u" Multikey. */
  mldsa?: Uint8Array | string | null;
}

/** A signer's key, or both its keys, as the core reads them. */
export function pinMember(pin: unknown): unknown {
  const mldsa = typeof pin === 'object' && pin !== null ? (pin as RecordKeys).mldsa : undefined;
  return mldsa instanceof Uint8Array ? { ...(pin as RecordKeys), mldsa: encodeMLDSAPublic(mldsa) } : pin;
}

/** The members a check's request carries for its second signature. */
export function checkMembers(options: RecordChecking = {}, keyName = 'mldsaPublicKey'): Members {
  return {
    [keyName]: mldsaCheckKey(options.mldsaPublicKey),
    requirePostQuantum: requiresPostQuantum(orDefault(options.requirePostQuantum)),
  };
}

/** A signer's ML-DSA public key as standard base64: raw bytes, a "u" Multikey, or that already. */
function rawPublic(key: unknown): unknown {
  if (key instanceof Uint8Array) return b64(key);
  if (typeof key !== 'string' || !key.startsWith('u')) return key;
  try {
    const { algorithm, rawKey } = decode(key);
    return (MLDSA_ALGORITHMS as readonly string[]).includes(algorithm) ? b64(rawKey) : key;
  } catch {
    return key; // base64 that starts with a "u", or no key: the core says which
  }
}

/**
 * The signing members of a request, with the ML-DSA key pair in the form the
 * core reads. `names` are the pair's two members. With no pair and nothing said,
 * the core refuses and names what to give.
 */
export function signMembers(request: Members, names: [string, string] = ['mldsaSecretKey', 'mldsaPublicKey']): Members {
  const [secret, open] = names;
  const out: Members = { ...request };
  if (out[secret] instanceof Uint8Array) out[secret] = b64(out[secret] as Uint8Array);
  if (open in out) out[open] = rawPublic(out[open]);
  // Anything that is not true or false goes on, and the core refuses it in its own words.
  if (orDefault(out.postQuantum) === undefined && !signsPostQuantum(undefined)) out.postQuantum = false;
  return out;
}

/**
 * The request of a media or tool rule with its keys in the core's form, and
 * the default for what is left out.
 */
export function withSecondKeys(request: Members, signs: readonly string[], checks: readonly string[]): Members {
  const fn = request.fn as string;
  if (signs.includes(fn)) {
    const human: [string, string] = ['humanMldsaSecretKey', 'humanMldsaPublicKey'];
    const out = signMembers(request, 'humanSeedB64' in request ? human : undefined);
    if ('aiMldsaKey' in out) out.aiMldsaKey = mldsaCheckKey(out.aiMldsaKey);
    return out;
  }
  if (fn === 'recordFinish') {
    const out = signMembers(request);
    out.mldsaPublicKey = mldsaCheckKey(request.mldsaPublicKey);
    return out;
  }
  if (!checks.includes(fn)) return request;
  const out: Members = { ...request };
  for (const name of ['mldsaPublicKey', 'humanMldsaKey', 'aiMldsaKey']) if (name in out) out[name] = mldsaCheckKey(out[name]);
  const { publishers } = out;
  if (typeof publishers === 'object' && publishers !== null) {
    out.publishers = Object.fromEntries(Object.entries(publishers).map(([did, pin]) => [did, pinMember(pin)]));
  }
  out.requirePostQuantum ??= requiresPostQuantum(undefined);
  return out;
}

/**
 * `record` signed by `signer` with both its keys, or with its Ed25519 key
 * alone when `postQuantum` is false. Never quietly with one.
 *
 * @throws Error two proofs are asked for, and the signer holds no ML-DSA key
 *   or its key is held elsewhere. The message says what to do.
 */
export async function signRecord(
  signer: Signer,
  record: Members,
  options: RecordSigning & { created?: Date } = {},
): Promise<Members> {
  const { created } = options;
  if (!signsPostQuantum(orDefault(options.postQuantum))) return signer.attachProof(record, { created });
  // The ML-DSA proof alone beside the Ed25519 one, also for a signer with an SLH-DSA key.
  const suites = signer.hasMLDSAKey() ? [signer['mldsaSuite']()] : undefined;
  return signer.attachProofSet(record, { created, suites });
}
