/**
 * How robot credentials are signed and checked with two proofs.
 *
 * Every robot credential carries two proofs by default: the Ed25519 proof
 * (`eddsa-jcs-2022`) and an ML-DSA proof beside it (`mldsa44-jcs-2024`), in
 * a `proof` array. The ML-DSA proof names the `#key-2` method of the signer's
 * DID.
 *
 * Signing: a robot builder takes the ML-DSA key pair from its Signer. A
 * Signer with no ML-DSA key is refused, unless the call says
 * `postQuantum: false`, which signs with the Ed25519 key alone.
 *
 * Checking: every robot check that checks a signature takes `mldsaKeys`
 * (the ML-DSA public keys you know, `{ [did]: key }`) and
 * `requirePostQuantum` (true by default).
 * - With `requirePostQuantum` true, a credential with the Ed25519 proof alone
 *   is refused, and so is a proof set whose issuer has no key in `mldsaKeys`.
 * - With it false, the Ed25519 proof decides when the issuer's ML-DSA key is
 *   not known.
 * - When the issuer's ML-DSA key is known, both proofs must hold, even with
 *   `requirePostQuantum` false. So a proof set cut down to its Ed25519 proof
 *   is refused.
 */

import { roboticsCall } from '../core';
import { decode as decodeMultikey, encodeMLDSAPublic, MLDSA_ALGORITHMS } from '../multikey';
import { requiresPostQuantum, signsPostQuantum } from '../pq-defaults';
import { noPostQuantumKeyMessage, type Signer } from '../signer';

/** How a robot builder signs. */
export interface PostQuantumSigning {
  /**
   * Sign with the ML-DSA key too (default true): two proofs, Ed25519 and
   * ML-DSA, so the Signer needs its ML-DSA key. `false` signs with the
   * Ed25519 key alone.
   */
  postQuantum?: boolean;
}

/** The ML-DSA public keys a check knows: `{ [did]: key }`, each raw bytes or a "u" Multikey. */
export type MldsaKeys = Record<string, Uint8Array | string>;

/** How a robot check treats the ML-DSA proof. */
export interface PostQuantumCheck {
  /**
   * The ML-DSA public keys you know, by DID (raw bytes or a "u" Multikey). A
   * credential from one of these DIDs must carry a good ML-DSA proof under
   * that key, even with `requirePostQuantum` false.
   */
  mldsaKeys?: MldsaKeys;
  /**
   * Refuse a credential without a good ML-DSA proof (default true). `false`
   * lets the Ed25519 proof decide when the issuer's ML-DSA key is not in
   * `mldsaKeys`.
   */
  requirePostQuantum?: boolean;
}

/** The request members of a robot check's rule, as the core reads them. */
export interface RuleMembers {
  requirePostQuantum: boolean;
  mldsaKeys?: Record<string, string>;
}

/** An ML-DSA public key as a "u" Multikey, or undefined when it is not one. */
export function mldsaMultikey(key: unknown): string | undefined {
  if (key instanceof Uint8Array) {
    try {
      return encodeMLDSAPublic(key);
    } catch {
      return undefined;
    }
  }
  if (typeof key === 'string' && key.startsWith('u')) {
    try {
      const { algorithm } = decodeMultikey(key);
      return (MLDSA_ALGORITHMS as readonly string[]).includes(algorithm) ? key : undefined;
    } catch {
      return undefined;
    }
  }
  return undefined;
}

/**
 * The rule members of a robot check, from its options. Several option sets
 * (a check that takes two key sources) join: their ML-DSA keys are merged,
 * and the stricter `requirePostQuantum` wins.
 *
 * @throws TypeError `requirePostQuantum` is not true or false, or
 *   `mldsaKeys` is not a map of DIDs to ML-DSA public keys.
 */
export function pqRule(...options: Array<PostQuantumCheck | undefined>): RuleMembers {
  let require = false;
  let keys: Record<string, string> | undefined;
  const given = options.filter((o): o is PostQuantumCheck => o !== undefined && o !== null);
  if (given.length === 0) require = requiresPostQuantum(undefined);
  for (const o of given) {
    if (requiresPostQuantum(o.requirePostQuantum)) require = true;
    if (o.mldsaKeys === undefined || o.mldsaKeys === null) continue;
    if (typeof o.mldsaKeys !== 'object' || Array.isArray(o.mldsaKeys)) {
      throw new TypeError('mldsaKeys is a map of DIDs to ML-DSA public keys');
    }
    keys = keys ?? {};
    for (const [did, key] of Object.entries(o.mldsaKeys)) {
      if (!did.startsWith('did:')) throw new TypeError('mldsaKeys is a map of DIDs to ML-DSA public keys');
      const text = mldsaMultikey(key);
      if (text === undefined) {
        throw new TypeError(`the ML-DSA key given for ${did.slice(0, 80)} is not a usable ML-DSA key`);
      }
      keys[did] = text;
    }
  }
  return keys === undefined ? { requirePostQuantum: require } : { requirePostQuantum: require, mldsaKeys: keys };
}

/**
 * The members a builder's `finish` request carries to say how it signs: the
 * Signer's ML-DSA key pair (standard base64), or `postQuantum: false`.
 *
 * @throws Error two proofs are asked for, and the Signer holds no ML-DSA key
 *   in this process.
 */
export function signingMembers(signer: Signer, postQuantum: unknown): Record<string, unknown> {
  if (!signsPostQuantum(postQuantum)) return { postQuantum: false };
  const secret: Uint8Array | undefined = signer['mldsaSecretKey'];
  const pub: Uint8Array | undefined = signer['mldsaPublicKey'];
  if (signer['signFunc'] || !secret || !pub) {
    throw new Error(noPostQuantumKeyMessage(signer.getDid()));
  }
  return {
    mldsaSecretKey: Buffer.from(secret).toString('base64'),
    mldsaPublicKey: Buffer.from(pub).toString('base64'),
  };
}

/**
 * The reference a robot record carries to another signed record: a wear
 * attestation's `prevProof`, consent evidence's token references, a handover
 * acknowledgement's handover.
 *
 * A record with one proof gives that proof's `proofValue`. A record with the
 * Ed25519 and ML-DSA proof set gives "u" plus base64url (no padding) of the
 * SHA-256 of the JCS form of `{ [cryptosuite]: proofValue }` over both
 * proofs, so changing or removing either proof changes it. Anything else has
 * no reference: undefined. The core computes it, so every Vouch Protocol SDK
 * gives the same answer.
 *
 * @example
 * ```ts
 * import { Signer, buildWearAttestation, generateIdentity, proofReference, verifyWearChain } from '@vouch-protocol-official/sdk';
 *
 * const robot = Signer.fromKeypair(await generateIdentity('arm-7.example.com'));
 * const robotDid = robot.getDid();
 * const first = await buildWearAttestation(robot, { robotDid, wearLevel: 0.1 });
 * const next = await buildWearAttestation(robot, { robotDid, wearLevel: 0.2, prevProof: proofReference(first) });
 * const keys = { [robotDid]: await robot.getPublicKeyMultikey() };
 * console.log(verifyWearChain([first, next], keys, { mldsaKeys: { [robotDid]: robot.publicKeyMLDSA() } }).ok); // true
 * ```
 */
export function proofReference(record: unknown): string | undefined {
  if (typeof record !== 'object' || record === null || Array.isArray(record)) return undefined;
  try {
    const out = roboticsCall<unknown>('proof_reference', { params: { record } });
    return typeof out === 'string' && out !== '' ? out : undefined;
  } catch {
    return undefined;
  }
}
