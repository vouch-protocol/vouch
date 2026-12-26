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
 * The share format, the Shamir split over GF(2^8), the backup's check value
 * and every recovery rule run in the Rust core (`recoveryRules`), the
 * reference's rules. This module keeps the host's jobs: reading the Ed25519
 * key out of a JWK and handing back Node key objects.
 */

import * as crypto from 'crypto';

import { b64, ruleCall, unb64 } from './core';
import { parseKeyJson } from './key-json';

// The format (pinned by test-vectors/recovery/vector.json): a recovery share
// is "vouch-recovery-2:" followed by the standard base64 of set_id (8 bytes) |
// threshold (1 byte) | index (1 byte) | body, where the bodies are the Shamir
// split of SHA-256(J) | J and J is the identity's canonical JSON. Shares made
// before this format (plain base64 of index | 32-byte seed) still recover the
// Ed25519 key when the caller names the DID.

export const SHARE_PREFIX = 'vouch-recovery-2:';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/** One recovery rule in the core; the request carries secrets (the core wipes its copy). */
function recoveryCall<T>(request: Record<string, unknown>): T {
  return ruleCall<T>('recoveryRules', request);
}

// ---------------------------------------------------------------------------
// Byte-level split / combine
// ---------------------------------------------------------------------------

export interface SplitOptions {
  threshold: number;
  shares: number;
}

/** The split parameters as whole numbers, or the refusal. */
function counts(opts: SplitOptions): { threshold: number; shares: number } {
  const { threshold, shares } = opts ?? ({} as SplitOptions);
  if (!Number.isInteger(threshold) || !Number.isInteger(shares)) {
    throw new Error('threshold and shares must be whole numbers');
  }
  return { threshold, shares };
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
  const { threshold, shares } = counts(opts);
  return recoveryCall<{ shares: string[] }>({ op: 'splitSecret', secret: b64(secret), threshold, shares })
    .shares.map(unb64);
}

/**
 * Reconstruct a secret from `threshold` (or more) pieces made by
 * `splitSecret`. Fewer than the original threshold gives a wrong value, not
 * an error.
 */
export function combineShares(shares: Uint8Array[]): Uint8Array {
  if (!Array.isArray(shares) || !shares.every((s) => s instanceof Uint8Array)) {
    throw new Error('malformed share');
  }
  return unb64(recoveryCall<{ secret: string }>({ op: 'combineShares', shares: shares.map(b64) }).secret);
}

// ---------------------------------------------------------------------------
// Vouch identity recovery
// ---------------------------------------------------------------------------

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

function seedFromPrivateJwk(privateKeyJwk: string): Uint8Array {
  const data = parseKeyJson(privateKeyJwk) as { kty?: unknown; crv?: unknown; d?: unknown };
  if (
    !data ||
    typeof data !== 'object' ||
    Array.isArray(data) ||
    data.kty !== 'OKP' ||
    data.crv !== 'Ed25519' ||
    typeof data.d !== 'string' ||
    !data.d
  ) {
    throw new Error("expected an Ed25519 private JWK with a 'd' seed");
  }
  return new Uint8Array(Buffer.from(data.d, 'base64url'));
}

/** A key row as the core reads it (a row whose bytes are not bytes stays malformed). */
function row(k: RecoveryKey): Record<string, unknown> {
  return {
    id: k?.id,
    alg: k?.alg,
    public_key: k?.publicKey,
    private_key: k?.privateKey instanceof Uint8Array ? b64(k.privateKey) : null,
  };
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
  const { threshold, shares } = counts(opts);
  return recoveryCall<{ shares: string[] }>({
    op: 'splitIdentity',
    identity: { did, seed: b64(seed), keys: keys.map(row) },
    threshold,
    shares,
  }).shares;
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
  const out = recoveryCall<{
    did: string;
    seed: string;
    keys: Array<{ id: string; alg: string; public_key: string; private_key: string }>;
  }>({ op: 'recoverIdentity', shares, did: opts?.did || null });
  return identityFromSeed(
    unb64(out.seed),
    out.did,
    out.keys.map((k) => ({ id: k.id, alg: k.alg, publicKey: k.public_key, privateKey: unb64(k.private_key) }))
  );
}
