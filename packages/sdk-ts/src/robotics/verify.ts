/**
 * Shared verification for robotics credentials. The kernel runs in the Rust
 * core (`verify_robotics_credential`, `collect_verified`); this module keeps
 * the TypeScript API and the key sources a caller may pass.
 *
 * {@link verifyRoboticsCredential}
 * answers one question: did the party named as issuer really sign this
 * credential, and is it usable now? In order: the input is an object no deeper
 * than {@link MAX_NESTING} and no larger than {@link MAX_CREDENTIAL_BYTES};
 * `type` is a string or list of strings that lists the expected type;
 * `credentialSubject` is an object; `issuer` is a DID (a string, or an object
 * with a string `id`); `proof.proofPurpose` is `assertionMethod` and the DID
 * part of `proof.verificationMethod` is exactly the issuer; the key belongs to
 * the issuer (the key inside a did:key, else a key trusted for that DID through
 * a `{did: key}` map or a resolver, never a bare key); the eddsa-jcs-2022 proof
 * verifies under it; present validFrom / validUntil bounds are strict
 * protocol-time strings with now inside the window; and the bound issuer is in
 * the trusted set when one is given. Malformed input never throws: the result
 * carries a reason.
 *
 * With no key source at all (null, undefined, or an empty `{}` map) nothing
 * says which party the caller trusts, so any freshly minted did:key would
 * verify. The key inside a did:key issuer is therefore used only when the
 * caller has named that issuer: a pin ({@link pinned} or the `issuerDid`
 * option, for a self-attestation whose subject the caller knows) equal to the
 * issuer, or a non-empty `trustedIssuers` set that contains it.
 */

import * as crypto from 'crypto';

import { roboticsCall } from '../core';
import { ed25519RawPublicKey } from '../data-integrity';
import { defined, nowArg, paramKeys } from './core-bridge';
import { type PostQuantumCheck, pqRule } from './post-quantum-rule';
import { decode as decodeMultikey } from '../multikey';
import { resolveNowNs, tryParseProtocolTimeNs } from '../timefmt';

export const MAX_NESTING = 128;
export const MAX_CREDENTIAL_BYTES = 1024 * 1024;
export const ASSERTION_METHOD = 'assertionMethod';

export type Window = 'required' | 'from_required' | 'if_present';

/** An Ed25519 public key: a KeyObject, 32 raw bytes, a public JWK, or a Multikey string. */
type RawKey = crypto.KeyObject | Uint8Array | { kty?: string; crv?: string; x?: string } | string;

/** A key source that names the expected issuer and carries no key. See {@link pinned}. */
export class PinnedIssuer {
  constructor(readonly did: string) {}
}

/**
 * No key, but the caller pins the issuer: a did:key issuer equal to `did`
 * verifies under the key inside its DID. Use it for self-attestations whose
 * subject the caller already knows (a robot's own heartbeat, a node's own
 * attestation). Never use it for authority credentials.
 */
export function pinned(did: string): Keys {
  return new PinnedIssuer(did);
}

/**
 * Where an issuer's Ed25519 key comes from:
 * - `null` / `undefined` / `{}`: no key source. A did:key issuer verifies
 *   under its embedded key only when a trusted issuer set names it;
 * - {@link pinned}(did): no key, the issuer pinned to `did`;
 * - a `KeyObject` or 32 raw bytes: a bare key, accepted only for a did:key
 *   issuer whose DID carries exactly that key;
 * - a `{did: key}` object: keys trusted for the DID they are keyed by;
 * - a function `did => key | undefined`: a resolver.
 */
export type Keys =
  | null
  | undefined
  | PinnedIssuer
  | RawKey
  | Record<string, RawKey>
  | ((did: string) => RawKey | null | undefined);

/** Trust `key` for `did` only. */
export function keyFor(did: string, key: RawKey): Keys {
  return { [did]: key };
}

/**
 * Trust `key` for whatever DID a credential names. Use only where a later
 * check pins the DID (for example a chain whose links share one signer).
 */
export function anyDid(key: RawKey): Keys {
  return () => key;
}

/**
 * A verified (issuer, subject) pair, as {@link collectVerified} returns it.
 */
export interface VerifiedPair {
  readonly issuer: string;
  readonly subject: Record<string, unknown>;
}

export interface VerifyOptions extends PostQuantumCheck {
  window?: Window;
  now?: Date | string | null;
  clockSkewSeconds?: number;
  /** A set (or array) of DIDs. A plain string is refused. */
  trustedIssuers?: Set<string> | string[] | null;
  maxBytes?: number;
  /** The issuer the caller expects (a pinned self-attestation). */
  issuerDid?: string | null;
}

/** True when `keys` names no key: null, undefined, a pin, or an empty `{}` map. */
export function noKeySource(keys: unknown): boolean {
  if (keys === null || keys === undefined || keys instanceof PinnedIssuer) return true;
  if (typeof keys === 'string') return keys.length === 0;
  if (keys instanceof Uint8Array) return keys.length === 0;
  return isObject(keys) && !(keys instanceof crypto.KeyObject) && Object.keys(keys).length === 0;
}

/** `v` as a set of DID strings, or null when it is not a set or array of strings. */
export function issuerSet(v: unknown): Set<string> | null {
  if (v instanceof Set) return [...v].every((d) => typeof d === 'string') ? (v as Set<string>) : null;
  if (Array.isArray(v)) return v.every((d) => typeof d === 'string') ? new Set(v as string[]) : null;
  return null;
}

export type VerifyResult =
  | { ok: true; issuer: string; subject: Record<string, unknown> }
  | { ok: false; reason: string };

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);
}

/** The issuer DID from an issuer field, or null. */
export function issuerId(v: unknown): string | null {
  if (typeof v === 'string') return v;
  if (isObject(v) && typeof v.id === 'string') return v.id;
  return null;
}

/** `v` as an integer when it is a real integer (never a boolean or fraction). */
export function strictInt(v: unknown): number | null {
  return typeof v === 'number' && Number.isSafeInteger(v) ? v : null;
}

/** `v` as a finite number (never a boolean), or null. */
export function finiteNumber(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

/** Nanoseconds of a strict protocol-time string, or null. */
export function timeNs(v: unknown): bigint | null {
  return typeof v === 'string' ? tryParseProtocolTimeNs(v) : null;
}

/** The caller's now as nanoseconds (host clock when omitted). */
export function nowNs(now?: Date | string | null): bigint {
  return resolveNowNs(now ?? null);
}

/** The raw 32-byte Ed25519 key of any accepted key form, or null. */
export function rawOf(key: unknown): Uint8Array | null {
  if (key instanceof Uint8Array) return key.length === 32 ? key : null;
  if (typeof key === 'string') {
    try {
      const d = decodeMultikey(key);
      return d.algorithm === 'Ed25519' && d.rawKey.length === 32 ? d.rawKey : null;
    } catch {
      return null;
    }
  }
  if (isObject(key) && typeof key.x === 'string' && (key.crv === undefined || key.crv === 'Ed25519')) {
    const raw = Buffer.from(key.x, 'base64url');
    return raw.length === 32 ? new Uint8Array(raw) : null;
  }
  if (key instanceof crypto.KeyObject) {
    try {
      return ed25519RawPublicKey(key);
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Verify a robotics credential and bind its proof to its issuer.
 * `expectedType` null accepts any well-formed type list. The kernel runs in
 * the core; this function finds the caller's key source.
 */
export function verifyRoboticsCredential(
  credential: unknown,
  keys: Keys,
  expectedType: string | null,
  options: VerifyOptions = {}
): VerifyResult {
  const fail = (reason: string): VerifyResult => ({ ok: false, reason });
  let trusted: Set<string> | null = null;
  if (options.trustedIssuers !== null && options.trustedIssuers !== undefined) {
    trusted = issuerSet(options.trustedIssuers);
    if (trusted === null) return fail('trustedIssuers must be a set of DIDs');
  }
  const rule = pqRule(options);
  const pin = keys instanceof PinnedIssuer ? keys.did : (options.issuerDid ?? null);
  const k = paramKeys(keys, [credential], [], pin);
  if (!k) return fail('unusable public key');
  let now: string | undefined;
  try {
    now = nowArg(options.now);
    nowNs(options.now);
  } catch {
    return fail('now is not acceptable');
  }
  try {
    const r = roboticsCall<{ ok: boolean; issuer: string | null; subject: Record<string, unknown> | null; reason: string | null }>(
      'verify_robotics_credential',
      defined({
        ...rule,
        publicKey: k.publicKey,
        params: defined({
          credential,
          expectedType: expectedType ?? undefined,
          window: WINDOW_NAMES[options.window ?? 'required'],
          ...k.keyParams,
          trustedIssuers: trusted !== null ? [...trusted] : undefined,
          clockSkewSeconds: options.clockSkewSeconds,
          maxBytes: options.maxBytes,
          now,
        }),
      })
    );
    if (!r.ok || typeof r.issuer !== 'string' || !isObject(r.subject)) return fail(r.reason ?? 'does not verify');
    return { ok: true, issuer: r.issuer, subject: r.subject };
  } catch (e) {
    return fail(e instanceof Error ? e.message : String(e));
  }
}

const WINDOW_NAMES: Record<Window, string> = {
  required: 'required',
  from_required: 'fromRequired',
  if_present: 'ifPresent',
};

/**
 * Verify many credentials and keep the good ones as pairs. With `roleField`, a
 * subject that names someone other than its issuer in that field is dropped.
 *
 * A threshold counts distinct parties, so the caller must say which parties
 * exist: a key map (or resolver) in `keys`, or a non-empty member set in
 * `trustedIssuers`. With neither nothing is collected, because any number of
 * freshly minted did:key identities would otherwise count. The core verifies;
 * the pairs it answers are sealed here.
 */
export function collectVerified(
  credentials: unknown[],
  keys: Keys,
  expectedType: string,
  now?: Date | string | null,
  window: Window = 'if_present',
  roleField: string | null = null,
  trustedIssuers: Set<string> | string[] | null = null,
  check: PostQuantumCheck = {}
): VerifiedPair[] {
  const rule = pqRule(check);
  const out: VerifiedPair[] = [];
  if (!Array.isArray(credentials)) return out;
  let trusted: Set<string> | null = null;
  if (trustedIssuers !== null && trustedIssuers !== undefined) {
    trusted = issuerSet(trustedIssuers);
    if (!trusted || trusted.size === 0) return out;
  } else if (noKeySource(keys)) {
    return out;
  }
  const k = paramKeys(keys, credentials);
  if (!k) return out;
  let pairs: Array<{ issuer: string; subject: Record<string, unknown> }>;
  try {
    pairs = roboticsCall('collect_verified', defined({
      ...rule,
      publicKey: k.publicKey,
      params: defined({
        credentials,
        expectedType,
        window: WINDOW_NAMES[window],
        roleField: roleField ?? undefined,
        ...k.keyParams,
        trustedIssuers: trusted !== null ? [...trusted] : undefined,
        now: nowArg(now),
      }),
    }));
  } catch {
    return out;
  }
  for (const p of pairs) {
    const pair: VerifiedPair = Object.freeze({ issuer: p.issuer, subject: p.subject });
    out.push(pair);
  }
  return out;
}
