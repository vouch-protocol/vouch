/**
 * Shared verification for robotics credentials, the port of the Python
 * reference `vouch/robotics/_verify.py`.
 *
 * Every robotics verifier goes through {@link verifyRoboticsCredential}. It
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

import { ed25519PublicKeyFromRaw, ed25519RawPublicKey, verifyProof } from '../data-integrity';
import { decode as decodeMultikey } from '../multikey';
import { checkClockSkew, resolveNowNs, tryParseProtocolTimeNs } from '../timefmt';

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
 * A verified (issuer, subject) pair: what the threshold predicates count.
 * Only {@link collectVerified} makes pairs the predicates accept; an object a
 * caller builds by hand proves nothing about who signed and is ignored.
 */
export interface VerifiedPair {
  readonly issuer: string;
  readonly subject: Record<string, unknown>;
}

const VERIFIED_PAIRS = new WeakSet<object>();

export interface VerifyOptions {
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

function approxSize(value: unknown, limit: number): number {
  let total = 0;
  const stack: unknown[] = [value];
  while (stack.length > 0) {
    const node = stack.pop();
    if (Array.isArray(node)) {
      total += 2 + node.length;
      for (const c of node) stack.push(c);
    } else if (isObject(node)) {
      const keys = Object.keys(node);
      total += 2 + keys.length;
      for (const k of keys) {
        total += [...k].length + 3;
        stack.push(node[k]);
      }
    } else if (typeof node === 'string') {
      total += [...node].length + 2;
    } else {
      total += 24;
    }
    if (total > limit) return total;
  }
  return total;
}

function tooDeep(value: unknown, limit: number): boolean {
  const stack: Array<[unknown, number]> = [[value, 0]];
  while (stack.length > 0) {
    const [node, depth] = stack.pop() as [unknown, number];
    const children = Array.isArray(node) ? node : isObject(node) ? Object.values(node) : null;
    if (children === null) continue;
    const d = depth + 1;
    if (d > limit) return true;
    for (const c of children) {
      if (Array.isArray(c) || isObject(c)) stack.push([c, d]);
    }
  }
  return false;
}

/** A reason when `value` nests too deeply or is too large, else null. */
export function inputTooLarge(value: unknown, maxBytes = MAX_CREDENTIAL_BYTES): string | null {
  if (tooDeep(value, MAX_NESTING)) return 'input nests more than 128 levels';
  if (approxSize(value, maxBytes) > maxBytes) return 'input too large';
  return null;
}

/** Why `proof` is not an assertion by `issuer`, or null. */
export function proofUnboundReason(proof: unknown, issuer: string): string | null {
  if (!isObject(proof)) return 'proof is not an object';
  if (proof.proofPurpose !== ASSERTION_METHOD) return 'proofPurpose is not assertionMethod';
  const vm = proof.verificationMethod;
  if (typeof vm !== 'string' || vm.split('#')[0] !== issuer) {
    return 'proof verificationMethod is not a key of the issuer';
  }
  return null;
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

function didKeyEd25519(did: string): Uint8Array | null {
  try {
    const d = decodeMultikey(did.slice('did:key:'.length));
    return d.algorithm === 'Ed25519' && d.rawKey.length === 32 ? d.rawKey : null;
  } catch {
    return null;
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && Buffer.from(a).equals(Buffer.from(b));
}

/** The raw Ed25519 key that belongs to `issuer`, or a reason. */
export function resolveIssuerKey(
  issuer: string,
  keys: Keys,
  opts: { issuerDid?: string | null; trustedIssuers?: Set<string> | null } = {}
): { key: Uint8Array } | { reason: string } {
  let embedded: Uint8Array | null = null;
  if (issuer.startsWith('did:key:')) {
    embedded = didKeyEd25519(issuer);
    if (!embedded) return { reason: 'did:key issuer does not carry a usable Ed25519 key' };
  }
  let candidate: Uint8Array | null;
  if (noKeySource(keys)) {
    if (!embedded) return { reason: 'no key supplied for issuer' };
    const pin = keys instanceof PinnedIssuer ? keys.did : (opts.issuerDid ?? null);
    if (pin !== null && pin === issuer) return { key: embedded };
    const trusted = opts.trustedIssuers;
    if (trusted && trusted.size > 0 && trusted.has(issuer)) return { key: embedded };
    return {
      reason:
        'no key source: pass keys, a non-empty trusted issuer set, or pin the expected issuer',
    };
  } else if (keys instanceof Uint8Array || keys instanceof crypto.KeyObject || typeof keys === 'string' || isBareJwk(keys)) {
    if (!embedded) return { reason: 'a bare key is accepted only for a did:key issuer' };
    candidate = rawOf(keys);
  } else if (typeof keys === 'function') {
    let k: unknown;
    try {
      k = keys(issuer);
    } catch {
      return { reason: 'resolver failed' };
    }
    if (k === null || k === undefined) return { reason: 'resolver has no key for issuer' };
    candidate = rawOf(k);
  } else if (isObject(keys)) {
    for (const d of Object.keys(keys)) {
      if (!d.startsWith('did:')) return { reason: 'key map must be keyed by DID' };
    }
    if (!Object.prototype.hasOwnProperty.call(keys, issuer)) {
      return { reason: 'issuer is not in the key map' };
    }
    candidate = rawOf((keys as Record<string, unknown>)[issuer]);
  } else {
    return { reason: 'unusable key source' };
  }
  if (!candidate) return { reason: 'unusable public key' };
  if (embedded && !sameBytes(embedded, candidate)) {
    return { reason: 'key does not match the key inside the did:key issuer' };
  }
  return { key: candidate };
}

function isBareJwk(v: unknown): boolean {
  return isObject(v) && typeof v.x === 'string' && (typeof v.kty === 'string' || typeof v.crv === 'string');
}

/** Why `cred` is outside its window at `now` (ns), or null. */
export function windowReason(
  cred: Record<string, unknown>,
  window: Window,
  now: bigint,
  skewSeconds = 0
): string | null {
  const vfPresent = Object.prototype.hasOwnProperty.call(cred, 'validFrom');
  const vuPresent = Object.prototype.hasOwnProperty.call(cred, 'validUntil');
  if (window === 'required' && !(vfPresent && vuPresent)) return 'validFrom and validUntil are required';
  if (window === 'from_required' && !vfPresent) return 'validFrom is required';
  let vf: bigint | null = null;
  let vu: bigint | null = null;
  if (vfPresent) {
    vf = timeNs(cred.validFrom);
    if (vf === null) return 'validFrom is not a strict protocol time';
  }
  if (vuPresent) {
    vu = timeNs(cred.validUntil);
    if (vu === null) return 'validUntil is not a strict protocol time';
  }
  let skew: bigint;
  try {
    skew = BigInt(checkClockSkew(skewSeconds)) * 1_000_000_000n;
  } catch {
    return 'clock skew is not acceptable';
  }
  if (vf !== null && vu !== null && vf > vu) return 'credential window: inverted';
  if (vf !== null && vf - now > skew) return 'credential window: not_yet_valid';
  if (vu !== null && now - vu > skew) return 'credential window: expired';
  return null;
}

/**
 * Verify a robotics credential and bind its proof to its issuer.
 * `expectedType` null accepts any well-formed type list.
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
  if (!isObject(credential)) return fail('credential is not an object');
  const big = inputTooLarge(credential, options.maxBytes ?? MAX_CREDENTIAL_BYTES);
  if (big) return fail(big);
  const t = credential.type;
  let types: string[];
  if (typeof t === 'string') types = [t];
  else if (Array.isArray(t) && t.every((x) => typeof x === 'string')) types = t as string[];
  else return fail('type is not a string or list of strings');
  if (expectedType !== null && !types.includes(expectedType)) return fail(`not a ${expectedType}`);
  const subject = credential.credentialSubject;
  if (!isObject(subject)) return fail('credentialSubject is not an object');
  const issuer = issuerId(credential.issuer);
  if (issuer === null || !issuer.startsWith('did:')) return fail('issuer is not a DID');
  if (!isObject(credential.proof)) return fail('no proof');
  const unbound = proofUnboundReason(credential.proof, issuer);
  if (unbound) return fail(unbound);
  const pin = keys instanceof PinnedIssuer ? keys.did : (options.issuerDid ?? null);
  if (pin !== null && pin !== issuer) return fail('issuer is not the expected issuer');
  const resolved = resolveIssuerKey(issuer, keys, { issuerDid: pin, trustedIssuers: trusted });
  if ('reason' in resolved) return fail(resolved.reason);
  let good = false;
  try {
    good = verifyProof(credential, ed25519PublicKeyFromRaw(resolved.key));
  } catch {
    good = false;
  }
  if (!good) return fail('proof does not verify');
  let now: bigint;
  try {
    now = nowNs(options.now);
  } catch {
    return fail('now is not acceptable');
  }
  const w = windowReason(credential, options.window ?? 'required', now, options.clockSkewSeconds ?? 0);
  if (w) return fail(w);
  if (trusted !== null && !trusted.has(issuer)) return fail('issuer is not trusted');
  return { ok: true, issuer, subject };
}

/** {@link verifyRoboticsCredential} with a window mode at `now`. */
export function verifyBound(
  credential: unknown,
  keys: Keys,
  expectedType: string,
  window: Window,
  now?: Date | string | null,
  extra: { trustedIssuers?: Set<string> | string[] | null; issuerDid?: string | null } = {}
): VerifyResult {
  return verifyRoboticsCredential(credential, keys, expectedType, { window, now, ...extra });
}

/** True when a verified result's subject names its issuer as `id`. */
export function selfAttested(
  r: VerifyResult
): r is { ok: true; issuer: string; subject: Record<string, unknown> } {
  return r.ok && r.subject.id === r.issuer;
}

/**
 * Verify many credentials and keep the good ones as pairs. With `roleField`, a
 * subject that names someone other than its issuer in that field is dropped.
 *
 * A threshold counts distinct parties, so the caller must say which parties
 * exist: a key map (or resolver) in `keys`, or a non-empty member set in
 * `trustedIssuers`. With neither nothing is collected, because any number of
 * freshly minted did:key identities would otherwise count.
 */
export function collectVerified(
  credentials: unknown[],
  keys: Keys,
  expectedType: string,
  now?: Date | string | null,
  window: Window = 'if_present',
  roleField: string | null = null,
  trustedIssuers: Set<string> | string[] | null = null
): VerifiedPair[] {
  const out: VerifiedPair[] = [];
  if (!Array.isArray(credentials)) return out;
  if (trustedIssuers !== null && trustedIssuers !== undefined) {
    const t = issuerSet(trustedIssuers);
    if (!t || t.size === 0) return out;
  } else if (noKeySource(keys)) {
    return out;
  }
  for (const c of credentials) {
    const r = verifyBound(c, keys, expectedType, window, now, { trustedIssuers });
    if (!r.ok) continue;
    if (roleField !== null && r.subject[roleField] !== r.issuer) continue;
    const pair: VerifiedPair = Object.freeze({ issuer: r.issuer, subject: r.subject });
    VERIFIED_PAIRS.add(pair);
    out.push(pair);
  }
  return out;
}

/** The pairs of a list that {@link collectVerified} made; anything else is dropped. */
export function iterPairs(pairs: unknown): VerifiedPair[] {
  if (!Array.isArray(pairs)) return [];
  return pairs.filter(
    (p): p is VerifiedPair =>
      isObject(p) &&
      VERIFIED_PAIRS.has(p) &&
      typeof p.issuer === 'string' &&
      p.issuer.startsWith('did:') &&
      isObject(p.subject)
  );
}

/** Canonical-JSON equality of two decoded values (absent = absent). */
export function sameJson(a: unknown, b: unknown): boolean {
  if (a === undefined || b === undefined) return a === b;
  return JSON.stringify(sortKeys(a)) === JSON.stringify(sortKeys(b));
}

function sortKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (isObject(v)) {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(v).sort()) out[k] = sortKeys(v[k]);
    return out;
  }
  return v;
}

export { isObject as isPlainObject };
