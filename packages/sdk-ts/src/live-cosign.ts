/**
 * A live authority co-sign: an authority's quorum signs its current state at
 * the moment of one action, for the `critical` tier.
 *
 * The port of Python's `build_live_authority_cosign` and
 * `verify_live_authority_cosign` (`vouch.status.authority`). The rules run in
 * the Rust core, the same code as every other Vouch Protocol SDK. The shared
 * vector is `test-vectors/live-cosign/`.
 *
 * Making one: {@link buildLiveAuthorityCosign} hands your `sign` function the
 * bytes to sign. Wire a FROST group's signer there ({@link ThresholdSigner}), so
 * the quorum must be reachable and willing right now. Its aggregate is a plain
 * Ed25519 signature, so the verifier needs no FROST code.
 *
 * Checking one: {@link verifyLiveAuthorityCosign} checks the nonce you
 * challenged with (so an old co-sign cannot be used again), the age, the
 * signature under the group key and an active status. Feed `ok` to
 * `evaluateAuthorityFreshness` as `liveCosignOk`.
 */

import * as crypto from 'crypto';

import { b64, core, coreMessage, stripKind, toJsonText, unb64 } from './core';
import { formatProtocolTime, parseProtocolTimeNs } from './timefmt';

/** The type a live co-sign carries. */
export const LIVE_COSIGN_TYPE = 'AuthorityStateCosign';
/** How old a co-sign may be when nothing is said, in seconds. */
export const DEFAULT_COSIGN_MAX_AGE_SECONDS = 30;

/** A live authority co-sign, as it goes on the wire. */
export interface LiveAuthorityCosign {
  type: typeof LIVE_COSIGN_TYPE;
  authority: string;
  authorityEpoch: number;
  status: string;
  nonce: string;
  created: string;
  proofValue: string;
}

/** What to co-sign. */
export interface LiveCosignOptions {
  /** The authority's DID. */
  authorityDid: string;
  /** The authority's current epoch: a whole number from 0 to 2^53 - 1. */
  authorityEpoch: number;
  /** One of the five statuses. `active` when left out. */
  status?: string;
  /** Binds the co-sign to one action. A fresh one is made when left out. */
  nonce?: string;
  /** When it was made (written in whole seconds). Now when left out. */
  created?: Date | string;
}

/** What {@link verifyLiveAuthorityCosign} found. */
export interface LiveCosignResult {
  /** The co-sign is fresh, signed by the group key, and its status active. */
  ok: boolean;
  /** "live co-sign fresh and valid", or why not, such as `cosign_nonce_mismatch`. */
  reason: string;
  /** The epoch the co-sign states, once its signature verified. */
  authorityEpoch: number | null;
  /** The status the co-sign states, once its signature verified. */
  status: string | null;
}

/** A function that signs the bytes with the authority's key. */
export type CosignSign = (signingInput: Uint8Array) => Uint8Array | Promise<Uint8Array>;

function rules<T>(request: Record<string, unknown>): T {
  let answer: string;
  try {
    answer = core().authorityStateRules(toJsonText(request));
  } catch (e) {
    throw new Error(stripKind(coreMessage(e)));
  }
  return JSON.parse(answer) as T;
}

function timeText(value: Date | string, name: string): string {
  if (value instanceof Date) return formatProtocolTime(value);
  if (typeof value !== 'string') throw new TypeError(`${name} must be a Date or a protocol-time string`);
  parseProtocolTimeNs(value);
  return value;
}

/**
 * Make a live co-sign. `sign` gets the bytes to sign and gives back a 64-byte
 * Ed25519 signature.
 *
 * @example
 * ```ts
 * import * as crypto from 'crypto';
 * import { buildLiveAuthorityCosign } from '@vouch-protocol-official/sdk';
 *
 * // A new key made from 32 random bytes, safe to export on Node 20.
 * const group = crypto.createPrivateKey({
 *   key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), crypto.randomBytes(32)]),
 *   format: 'der',
 *   type: 'pkcs8',
 * });
 * const cosign = await buildLiveAuthorityCosign(
 *   { authorityDid: 'did:web:treasury.example.com', authorityEpoch: 7, nonce: 'the-verifier-nonce' },
 *   (bytes) => new Uint8Array(crypto.sign(null, bytes, group)),
 * );
 * ```
 *
 * @throws Error the status is not one of the five, the epoch is not a whole
 *   number from 0 to 2^53 - 1, `sign` fails, or it gives no 64-byte signature.
 */
export async function buildLiveAuthorityCosign(
  options: LiveCosignOptions,
  sign: CosignSign,
): Promise<LiveAuthorityCosign> {
  if (typeof sign !== 'function') throw new TypeError('sign must be a function');
  const request: Record<string, unknown> = {
    fn: 'liveCosignPrepare',
    authority: options.authorityDid,
    authorityEpoch: options.authorityEpoch,
    status: options.status ?? 'active',
    created: timeText(options.created ?? new Date(), 'created'),
  };
  if (options.nonce !== undefined) request.nonce = options.nonce;
  const prepared = rules<{ cosign: unknown; signingInput: string }>(request);
  let signature: Uint8Array;
  try {
    signature = await sign(unb64(prepared.signingInput));
  } catch {
    throw new Error('the signing function did not sign');
  }
  if (!(signature instanceof Uint8Array)) throw new Error('the signing function gave no Ed25519 signature');
  return rules<{ cosign: LiveAuthorityCosign }>({
    fn: 'liveCosignAttach',
    cosign: prepared.cosign,
    signature: b64(signature),
  }).cosign;
}

/** The group key as 32 raw bytes. */
function rawKey(key: Uint8Array | crypto.KeyObject): Uint8Array | null {
  if (key instanceof Uint8Array) return key;
  if (key instanceof crypto.KeyObject && key.asymmetricKeyType === 'ed25519') {
    const publicKey = key.type === 'private' ? crypto.createPublicKey(key) : key;
    const x = (publicKey.export({ format: 'jwk' }) as { x?: string }).x;
    return x ? new Uint8Array(Buffer.from(x, 'base64url')) : null;
  }
  return null;
}

/**
 * Check a live co-sign against the group's Ed25519 public key (32 raw bytes or
 * a `KeyObject`). Anything malformed is a no, never an error.
 *
 * @example
 * ```ts
 * import * as crypto from 'crypto';
 * import { buildLiveAuthorityCosign, verifyLiveAuthorityCosign } from '@vouch-protocol-official/sdk';
 *
 * // A new key made from 32 random bytes, safe to export on Node 20.
 * const privateKey = crypto.createPrivateKey({
 *   key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), crypto.randomBytes(32)]),
 *   format: 'der',
 *   type: 'pkcs8',
 * });
 * const group = { privateKey, publicKey: crypto.createPublicKey(privateKey) };
 * const cosign = await buildLiveAuthorityCosign(
 *   { authorityDid: 'did:web:treasury.example.com', authorityEpoch: 7, nonce: 'the-verifier-nonce' },
 *   (bytes) => new Uint8Array(crypto.sign(null, bytes, group.privateKey)),
 * );
 * const result = verifyLiveAuthorityCosign(cosign, group.publicKey, { expectedNonce: 'the-verifier-nonce' });
 * if (!result.ok) throw new Error(`refused: ${result.reason}`);
 * ```
 */
export function verifyLiveAuthorityCosign(
  cosign: unknown,
  groupPublicKey: Uint8Array | crypto.KeyObject,
  options: { expectedNonce: string; maxAgeSeconds?: number; now?: Date | string },
): LiveCosignResult {
  const no = (reason: string): LiveCosignResult => ({ ok: false, reason, authorityEpoch: null, status: null });
  const key = rawKey(groupPublicKey);
  if (key === null) return no('cosign_bad_key');
  let now: string;
  try {
    const at = options.now ?? new Date();
    now = at instanceof Date ? at.toISOString() : timeText(at, 'now');
  } catch {
    return no('cosign_malformed');
  }
  try {
    return rules<LiveCosignResult>({
      fn: 'verifyLiveCosign',
      cosign,
      groupPublicKey: b64(key),
      expectedNonce: options.expectedNonce,
      maxAgeSeconds: options.maxAgeSeconds ?? DEFAULT_COSIGN_MAX_AGE_SECONDS,
      now,
    });
  } catch {
    return no('cosign_malformed');
  }
}
