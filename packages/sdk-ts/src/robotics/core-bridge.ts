/**
 * The host side of the robotics rules: turning TypeScript values into the
 * Rust core's robotics requests (`roboticsCall`).
 *
 * The rules themselves (what a credential must carry, how its proof binds to
 * its issuer, windows, thresholds, chains) run in the core. This module keeps
 * only the host's jobs: finding the key the caller trusts for an issuer (a
 * `{did: key}` map, a resolver, a bare key or a pin), encoding bytes, and the
 * caller's clock.
 */

import { coreMessage, roboticsCall, type RoboticsLimitsSource } from '../core';
import { lifetimeMs } from '../lifetime';
import { b58decode, decode as decodeMultikey } from '../multikey';
import type { Signer } from '../signer';

import { type PostQuantumCheck, pqRule, signingMembers } from './post-quantum-rule';
import { type Keys, PinnedIssuer, issuerId, noKeySource, rawOf } from './verify';

type Obj = Record<string, unknown>;

/** Standard base64 of bytes. */
export function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64');
}

/** base64url (no padding) of bytes, the form of a `publicKeys` map value. */
export function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

/** The caller's clock for a core request: a Date or a protocol-time string. */
export function nowArg(now?: Date | string | null): string | undefined {
  if (now === undefined || now === null) return new Date().toISOString();
  if (now instanceof Date) {
    if (Number.isNaN(now.getTime())) return 'invalid';
    return now.toISOString();
  }
  return now;
}

function isObj(v: unknown): v is Obj {
  return typeof v === 'object' && v !== null && !Array.isArray(v) && !(v instanceof Uint8Array);
}

function isKeyMap(keys: unknown): keys is Obj {
  return (
    isObj(keys) &&
    !(keys instanceof PinnedIssuer) &&
    typeof (keys as { x?: unknown }).x !== 'string' &&
    typeof (keys as { type?: unknown }).type !== 'string' &&
    !('asymmetricKeyType' in (keys as object))
  );
}

/**
 * The key the caller trusts for `issuer`, from any key source, as the
 * positional `publicKey` / `issuerDid` pair a facade takes. `undefined` when
 * the source has no usable key for that issuer (the caller then fails).
 */
export function keyArgs(
  credential: unknown,
  keys: Keys
): { publicKey?: string; issuerDid?: string } | undefined {
  return keyArgsFor(isObj(credential) ? issuerId(credential.issuer) : null, keys, false);
}

/**
 * {@link keyArgs} for a signer named `did`. With `pinSelf`, no key source
 * pins `did` itself (a message bound to the DID it is from, whose trust is
 * decided elsewhere).
 */
export function keyArgsFor(
  did: string | null,
  keys: Keys,
  pinSelf: boolean
): { publicKey?: string; issuerDid?: string } | undefined {
  if (keys instanceof PinnedIssuer) return { issuerDid: keys.did };
  if (noKeySource(keys)) return pinSelf && did !== null ? { issuerDid: did } : {};
  if (typeof keys === 'function' || isKeyMap(keys)) {
    if (did === null) return undefined;
    const raw = lookup(keys, did);
    return raw ? { publicKey: b64(raw), issuerDid: did } : undefined;
  }
  const raw = rawOf(keys);
  return raw ? { publicKey: b64(raw) } : undefined;
}

/**
 * {@link keyArgs} for a facade that takes no trusted-issuer set. With no key
 * source, a did:key issuer the caller names in `trusted` is trusted under
 * the key inside its DID (what the trusted set means); the caller still
 * checks that the verified issuer is in `trusted`.
 */
export function keyArgsTrusted(
  credential: unknown,
  keys: Keys,
  trusted: Set<string> | null
): { publicKey?: string; issuerDid?: string } | undefined {
  const issuer = isObj(credential) ? issuerId(credential.issuer) : null;
  if (
    trusted !== null &&
    trusted.size > 0 &&
    issuer !== null &&
    issuer.startsWith('did:key:') &&
    trusted.has(issuer) &&
    noKeySource(keys) &&
    !(keys instanceof PinnedIssuer)
  ) {
    try {
      const d = decodeMultikey(issuer.slice('did:key:'.length));
      if (d.algorithm !== 'Ed25519' || d.rawKey.length !== 32) return undefined;
      return { publicKey: b64(d.rawKey), issuerDid: issuer };
    } catch {
      return undefined;
    }
  }
  return keyArgs(credential, keys);
}

function lookup(keys: Keys, did: string): Uint8Array | null {
  if (typeof keys === 'function') {
    try {
      return rawOf(keys(did));
    } catch {
      return null;
    }
  }
  if (isKeyMap(keys)) {
    if (!did.startsWith('did:')) return null;
    for (const d of Object.keys(keys)) if (!d.startsWith('did:')) return null;
    return Object.prototype.hasOwnProperty.call(keys, did) ? rawOf((keys as Obj)[did]) : null;
  }
  return null;
}

/**
 * A key source as the `publicKeys` map (`{did: base64url}`) a facade takes,
 * for the issuers of `credentials` (and any `extraDids`). `undefined` means
 * no key source (the facade then trusts only a did:key issuer its call
 * names). A bare key is offered only to did:key issuers; the core checks it
 * is the key inside the DID.
 */
export function keyMap(
  keys: Keys,
  credentials: unknown[] = [],
  extraDids: Array<string | null | undefined> = []
): Record<string, string> | undefined {
  if (noKeySource(keys)) return undefined;
  const dids = new Set<string>();
  for (const c of credentials) {
    const d = isObj(c) ? issuerId(c.issuer) : null;
    if (d) dids.add(d);
  }
  for (const d of extraDids) if (typeof d === 'string') dids.add(d);
  const out: Record<string, string> = {};
  if (typeof keys === 'function' || isKeyMap(keys)) {
    if (isKeyMap(keys)) {
      for (const d of Object.keys(keys)) if (!d.startsWith('did:')) return {};
      for (const d of Object.keys(keys)) {
        const raw = rawOf((keys as Obj)[d]);
        if (raw) out[d] = b64url(raw);
      }
      return out;
    }
    for (const d of dids) {
      const raw = lookup(keys, d);
      if (raw) out[d] = b64url(raw);
    }
    return out;
  }
  const raw = rawOf(keys);
  if (!raw) return {};
  for (const d of dids) if (d.startsWith('did:key:')) out[d] = b64url(raw);
  return out;
}

/**
 * A key source as the members of a params-style verifier: `publicKey` (the
 * call's key argument, a bare key for a did:key issuer) and `keyParams`
 * (`publicKeys` map, or `pinnedIssuer`). With no key source, `pin` (when
 * given) names the issuer the caller expects. `undefined` when a bare key is
 * unusable.
 */
export function paramKeys(
  keys: Keys,
  credentials: unknown[] = [],
  extraDids: Array<string | null | undefined> = [],
  pin?: string | null
): { publicKey?: string; keyParams: Obj } | undefined {
  if (keys instanceof PinnedIssuer) return { keyParams: { pinnedIssuer: keys.did } };
  if (noKeySource(keys)) return { keyParams: pin ? { pinnedIssuer: pin } : {} };
  if (typeof keys === 'function' || isKeyMap(keys)) {
    return { keyParams: { publicKeys: keyMap(keys, credentials, extraDids) ?? {} } };
  }
  const raw = rawOf(keys);
  return raw ? { publicKey: b64(raw), keyParams: {} } : undefined;
}

/**
 * Run a params-style verifier facade (`verify_*_params`): the credential, the
 * caller's key source and the facade's own options. `check` carries the
 * verifier's clock and its post-quantum rule. Answers the subject, or
 * undefined when it does not verify or the request is refused.
 */
export function paramsVerify(
  name: string,
  credential: unknown,
  keys: Keys,
  extra: Obj,
  check: { now?: Date | string | null } & PostQuantumCheck,
  pin?: string | null,
  extraDids: Array<string | null | undefined> = []
): Obj | undefined {
  const rule = pqRule(check);
  const k = paramKeys(keys, [credential], extraDids, pin);
  if (!k) return undefined;
  return rverify(name, {
    publicKey: k.publicKey,
    params: defined({ ...extra, credential, ...k.keyParams, now: nowArg(check.now) }),
    ...rule,
  });
}

/**
 * Build and sign a robotics credential with any Signer: the core lays out
 * the credential and its proof (`prepare:<builder>`), the Signer signs that
 * exact proof, and the core attaches and checks the signature (`finish`).
 * `request` is the builder's request without the seed.
 *
 * By default `finish` also adds the ML-DSA proof from the Signer's ML-DSA
 * key pair, so the credential carries two proofs. A Signer with no ML-DSA
 * key (a backend Signer among them) is refused before anything is signed,
 * unless `postQuantum` is false, which keeps the Ed25519 proof alone.
 */
export async function signedBuild(
  builder: string,
  signer: Signer,
  request: Obj,
  wrap: (e: unknown) => Error = (e) => (e instanceof Error ? e : new Error(String(e))),
  postQuantum?: boolean
): Promise<Record<string, unknown>> {
  let how: Obj;
  try {
    how = signingMembers(signer, postQuantum);
  } catch (e) {
    throw wrap(e);
  }
  const { rawKey } = decodeMultikey(await signer.getPublicKeyMultikey());
  const publicKey = b64(rawKey);
  let prepared: { credential: Obj; signingInput: string };
  try {
    prepared = roboticsCall('prepare:' + builder, defined({ ...request, publicKey }));
  } catch (e) {
    throw wrap(e);
  }
  // The proof names the Signer's own verification method (as attachProof
  // always has), which is the builder's own method for the issuer
  // (`did:key:<mb>#<mb>` for a did:key) whenever the Signer is the issuer.
  const { proof, ...body } = prepared.credential;
  const config: Obj = { ...(proof as Obj), verificationMethod: signer.verificationMethodId() };
  prepared.credential = { ...body, proof: config };
  const created = config.created;
  const signed = await signer.attachProof(body, {
    created: typeof created === 'string' ? new Date(created) : undefined,
  });
  const value = (signed.proof as Obj | undefined)?.proofValue;
  if (typeof value !== 'string' || !value.startsWith('z')) throw wrap(new Error('the signer gave no proof value'));
  try {
    return roboticsCall('finish', {
      credential: prepared.credential,
      signature: b64(b58decode(value.slice(1))),
      publicKey,
      ...how,
    });
  } catch (e) {
    throw wrap(e);
  }
}

/** The end of a window `validSeconds` after `issued` (undefined without a lifetime). */
export function untilOf(issued: Date, validSeconds?: number): string | undefined {
  return validSeconds === undefined ? undefined : isoSeconds(new Date(issued.getTime() + lifetimeMs(validSeconds)));
}

/** A Date as a protocol time with whole seconds. */
export function isoSeconds(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** A plain key map (`{did: key}`) as base64url values. */
export function plainKeyMap(keys: Record<string, unknown> | undefined | null): Record<string, string> | undefined {
  if (keys === undefined || keys === null) return undefined;
  const out: Record<string, string> = {};
  for (const [d, k] of Object.entries(keys)) {
    const raw = rawOf(k);
    if (raw) out[d] = b64url(raw);
  }
  return out;
}

/** A core refusal as the module's error class. */
export function wrapAs(Cls: new (message: string) => Error): (e: unknown) => Error {
  return (e) => (e instanceof Cls ? e : new Cls(coreMessage(e)));
}

/** Drop the members whose value is undefined (the core reads null and absent alike). */
export function defined(o: Obj): Obj {
  const out: Obj = {};
  for (const [k, v] of Object.entries(o)) if (v !== undefined) out[k] = v;
  return out;
}

/** Run a robotics facade. */
export function rcall<T = unknown>(name: string, request: Obj, limits?: RoboticsLimitsSource): T {
  return roboticsCall<T>(name, defined(request), limits);
}

/**
 * Run a verifier facade that answers a subject or null. A request the core
 * refuses, or one with no JSON form, is a failed verification.
 */
export function rverify(name: string, request: Obj): Obj | undefined {
  try {
    const s = roboticsCall<Obj | null>(name, defined(request));
    return isObj(s) ? s : undefined;
  } catch {
    return undefined;
  }
}

/** Run a predicate facade; a refused request is `false`. */
export function rbool(name: string, request: Obj): boolean {
  try {
    return roboticsCall<boolean>(name, defined(request)) === true;
  } catch {
    return false;
  }
}
