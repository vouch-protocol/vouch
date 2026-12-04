/**
 * Robot-to-robot trust handshake (Phase 5.4), TypeScript.
 *
 * Mirrors `vouch/robotics/handshake.py`. Two robots in different trust domains
 * authenticate and establish a bounded-trust session via three signed messages
 * (HELLO, ACCEPT, CONFIRM). The session scope is the intersection of what each
 * side offers, never the union, and the responder checks the initiator's domain
 * against its trust policy. Each message is an eddsa-jcs-2022 signed object, so
 * authentication reuses the shared verifier and is interoperable with Python.
 */

import * as crypto from 'crypto';

import { ed25519PublicKeyFromRaw, verifyProof } from '../data-integrity';
import { DidWebvhError, parseDidWebvh } from '../did-webvh';
import type { Signer } from '../signer';

import { type Keys, inputTooLarge, nowNs, proofUnboundReason, resolveIssuerKey, timeNs } from './verify';
import { lifetimeMs } from '../lifetime';

export const HELLO = 'handshake_hello';
export const ACCEPT = 'handshake_accept';
export const CONFIRM = 'handshake_confirm';

export class HandshakeError extends Error {}

/**
 * A peer is trusted when its did:web or did:webvh name is allowed, or when
 * open. The name is the domain plus any path, colon-joined
 * (`did:web:a.example:agents` is `a.example:agents`), so a bare-domain entry
 * trusts the bare domain only and a path is trusted only when it is named.
 */
export class TrustPolicy {
  trustedDomains: Set<string>;
  acceptUnknown: boolean;

  constructor(opts: { trustedDomains?: Iterable<string>; acceptUnknown?: boolean } = {}) {
    this.trustedDomains = new Set(opts.trustedDomains ?? []);
    this.acceptUnknown = opts.acceptUnknown ?? false;
  }

  isTrusted(did: string | null | undefined): boolean {
    if (this.acceptUnknown) return true;
    const d = didWebDomain(did ?? '');
    return d !== undefined && this.trustedDomains.has(d);
  }
}

export interface BoundedSession {
  sessionId: string;
  initiator: string;
  responder: string;
  scope: string[];
  nonce: string;
  validUntil?: string;
}

/**
 * The name a did:web or did:webvh DID is trusted under, or undefined: the
 * domain, then each path segment after a colon. Each prefix keeps its trailing
 * colon, so a did:webvh DID never reads as did:web. A did:webvh DID is parsed
 * strictly (host lower-cased, path percent-decoded); one that does not parse
 * has no name. A did:web with an empty segment has no name.
 */
function didWebDomain(did: string): string | undefined {
  if (typeof did !== 'string') return undefined;
  if (did.startsWith('did:webvh:')) {
    try {
      const parsed = parseDidWebvh(did);
      return [parsed.host, ...parsed.path].join(':');
    } catch (e) {
      if (e instanceof DidWebvhError) return undefined;
      throw e;
    }
  }
  if (did.startsWith('did:web:')) {
    const segments = did.slice('did:web:'.length).split(':');
    return segments.some((s) => s === '') ? undefined : segments.join(':');
  }
  return undefined;
}

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** The default clock skew for handshake freshness checks (seconds). */
export const DEFAULT_HANDSHAKE_SKEW_SECONDS = 30;
/** The oldest HELLO a responder answers (seconds). */
export const DEFAULT_MAX_HELLO_AGE_SECONDS = 300;
/** The longest session an ACCEPT may grant (validUntil - issuedAt). */
export const DEFAULT_MAX_SESSION_SECONDS = 3600;

/**
 * True when `obj` is `expectedType` and its proof is bound to the DID in
 * `from` (assertionMethod, a verification method of that DID, the key
 * resolved for it).
 */
function messageOk(obj: Record<string, unknown>, keys: Keys, expectedType: string): boolean {
  if (!obj || typeof obj !== 'object' || obj.type !== expectedType) return false;
  if (inputTooLarge(obj) !== null) return false;
  const sender = obj.from;
  if (typeof sender !== 'string' || !sender.startsWith('did:')) return false;
  if (proofUnboundReason(obj.proof, sender) !== null) return false;
  // Each message is bound to the DID in `from`; whether that party is trusted
  // is the policy's decision (or the caller's own HELLO or ACCEPT pins it).
  const resolved = resolveIssuerKey(sender, keys, { issuerDid: sender });
  if ('reason' in resolved) return false;
  try {
    return verifyProof(obj, ed25519PublicKeyFromRaw(resolved.key));
  } catch {
    return false;
  }
}

function scopeList(v: unknown): string[] | null {
  return Array.isArray(v) && v.every((x) => typeof x === 'string') ? (v as string[]) : null;
}

function issuedRecently(v: unknown, now: bigint, skew: number, maxAge: number): boolean {
  const issued = timeNs(v);
  if (issued === null) return false;
  const second = 1_000_000_000n;
  return now - BigInt(maxAge + skew) * second <= issued && issued <= now + BigInt(skew) * second;
}

/** True while `now` is at or before the session's validUntil (required). */
export function sessionIsCurrent(session: BoundedSession, now?: Date | string): boolean {
  const u = timeNs(session.validUntil);
  if (u === null) return false;
  try {
    return nowNs(now) <= u;
  } catch {
    return false;
  }
}

export interface BuildHelloOptions {
  proposedScope: string[];
  nonce?: string;
  peerDid?: string;
}

/** A: open the handshake with a proposed scope and a fresh nonce. */
export async function buildHello(
  signer: Signer,
  opts: BuildHelloOptions
): Promise<Record<string, unknown>> {
  const hello = {
    type: HELLO,
    from: signer.getDid(),
    to: opts.peerDid ?? null,
    nonce: opts.nonce ?? crypto.randomBytes(16).toString('hex'),
    proposedScope: [...opts.proposedScope],
    issuedAt: iso(new Date()),
  };
  return signer.attachProof(hello);
}

export interface BuildAcceptOptions {
  hello: Record<string, any>;
  /** Key source for the HELLO's `from` DID (a `{did: key}` map, or the bare key of a did:key initiator). */
  helloKeys: Keys;
  policy: TrustPolicy;
  offeredScope: string[];
  validSeconds?: number;
  sessionId?: string;
  /** The responder's clock (it also judges the HELLO's age). */
  now?: Date | string;
}

/**
 * B: verify A's HELLO, check A's domain, intersect the scope, and sign an
 * acceptance. The HELLO's proof must be bound to its `from` DID; it must be
 * addressed to this responder (`to` unset or this responder's DID) and its
 * `issuedAt` within DEFAULT_MAX_HELLO_AGE_SECONDS (plus
 * DEFAULT_HANDSHAKE_SKEW_SECONDS) of now. The trust policy is applied to the
 * verified `from`. The ACCEPT carries `issuedAt`. Throws HandshakeError on any
 * refusal.
 */
export async function buildAccept(
  signer: Signer,
  opts: BuildAcceptOptions
): Promise<Record<string, unknown>> {
  const { hello, helloKeys, policy, offeredScope } = opts;
  const now = nowNs(opts.now);
  if (!messageOk(hello, helloKeys, HELLO)) {
    throw new HandshakeError('HELLO is not signed by the DID it is from');
  }
  if (!(hello.to === undefined || hello.to === null || hello.to === signer.getDid())) {
    throw new HandshakeError('HELLO is addressed to another node');
  }
  if (!issuedRecently(hello.issuedAt, now, DEFAULT_HANDSHAKE_SKEW_SECONDS, DEFAULT_MAX_HELLO_AGE_SECONDS)) {
    throw new HandshakeError('HELLO is stale, from the future, or has no valid issuedAt');
  }
  const proposed = scopeList(hello.proposedScope);
  if (proposed === null || typeof hello.nonce !== 'string' || !hello.nonce) {
    throw new HandshakeError('HELLO is malformed');
  }
  const initiator = hello.from as string;
  if (!policy.isTrusted(initiator)) {
    throw new HandshakeError(`peer ${initiator} is not in this trust domain's policy`);
  }
  const validSeconds = opts.validSeconds ?? 300;
  if (!(validSeconds > 0)) throw new HandshakeError('validSeconds must be positive');
  const offered = new Set<string>(offeredScope);
  const bounded = [...new Set(proposed)].filter((x) => offered.has(x)).sort();
  const sid = opts.sessionId ?? `urn:uuid:${crypto.randomUUID()}`;
  const nowMs = Number(now / 1_000_000n);
  const accept = {
    type: ACCEPT,
    from: signer.getDid(),
    to: initiator,
    sessionId: sid,
    nonce: hello.nonce,
    boundedScope: bounded,
    issuedAt: iso(new Date(nowMs)),
    validUntil: iso(new Date(nowMs + lifetimeMs(validSeconds))),
  };
  return signer.attachProof(accept);
}

/**
 * A: verify B's ACCEPT against the HELLO that A sent. The ACCEPT's proof must
 * be bound to its `from` DID; it must be addressed to A (`to` == the HELLO's
 * `from`), come from the node the HELLO was addressed to (a HELLO addressed to
 * nobody needs a `policy` that trusts the responder), echo the HELLO's nonce
 * (and `expectedNonce` when given), carry a bounded scope that is a subset of
 * what A proposed, and not have expired at `now`.
 */
export function verifyAccept(
  accept: Record<string, any>,
  acceptKeys: Keys,
  opts: {
    hello: Record<string, any>;
    expectedNonce?: string;
    policy?: TrustPolicy;
    now?: Date | string;
    /** The oldest ACCEPT accepted, by its issuedAt (default 300 s, plus skew). */
    maxAcceptAgeSeconds?: number;
    /** The longest session from issuedAt to validUntil (default 3600 s). */
    maxSessionSeconds?: number;
  }
): { ok: boolean; session?: BoundedSession } {
  const hello = opts?.hello;
  if (!hello || typeof hello !== 'object' || !messageOk(accept, acceptKeys, ACCEPT)) return { ok: false };
  const responder = accept.from as string;
  if (typeof accept.to !== 'string' || accept.to !== hello.from) return { ok: false };
  if (typeof hello.to === 'string') {
    if (hello.to !== responder) return { ok: false };
  } else if (!opts.policy) {
    return { ok: false };
  }
  if (opts.policy && !opts.policy.isTrusted(responder)) return { ok: false };
  if (typeof accept.nonce !== 'string' || accept.nonce !== hello.nonce) return { ok: false };
  if (opts.expectedNonce !== undefined && opts.expectedNonce !== accept.nonce) return { ok: false };
  const bounded = scopeList(accept.boundedScope);
  const proposed = scopeList(hello.proposedScope);
  if (bounded === null || proposed === null || !bounded.every((x) => proposed.includes(x))) return { ok: false };
  if (typeof accept.sessionId !== 'string' || !accept.sessionId) return { ok: false };
  const session: BoundedSession = {
    sessionId: accept.sessionId,
    initiator: accept.to,
    responder,
    scope: [...bounded],
    nonce: accept.nonce,
    validUntil: typeof accept.validUntil === 'string' ? accept.validUntil : undefined,
  };
  if (!sessionIsCurrent(session, opts.now)) return { ok: false };
  // issuedAt is required: an ACCEPT with no date could be replayed for ever.
  let now: bigint;
  try {
    now = nowNs(opts.now);
  } catch {
    return { ok: false };
  }
  const maxAge = opts.maxAcceptAgeSeconds ?? DEFAULT_MAX_HELLO_AGE_SECONDS;
  if (!issuedRecently(accept.issuedAt, now, DEFAULT_HANDSHAKE_SKEW_SECONDS, maxAge)) return { ok: false };
  const issued = timeNs(accept.issuedAt);
  const until = timeNs(accept.validUntil);
  if (issued === null || until === null || until <= issued) return { ok: false };
  const maxSession = BigInt(opts.maxSessionSeconds ?? DEFAULT_MAX_SESSION_SECONDS) * 1_000_000_000n;
  if (until - issued > maxSession) return { ok: false };
  return { ok: true, session };
}

/** A: confirm the bounded session to B. Refuses an expired session. */
export async function buildConfirm(
  signer: Signer,
  opts: { session: BoundedSession; now?: Date | string }
): Promise<Record<string, unknown>> {
  const { session } = opts;
  if (!sessionIsCurrent(session, opts.now)) throw new HandshakeError('the session has expired');
  const confirm = {
    type: CONFIRM,
    from: signer.getDid(),
    to: session.responder,
    sessionId: session.sessionId,
    nonce: session.nonce,
    acceptedScope: [...session.scope],
  };
  return signer.attachProof(confirm);
}

/**
 * B: verify A's CONFIRM closes the session B accepted. `accept` is the ACCEPT
 * B sent. The CONFIRM's proof must be bound to its `from` DID, which must be
 * the initiator (the ACCEPT's `to`); it must be addressed to B, name the same
 * session and nonce, accept a scope within the bounded scope, and arrive while
 * the session is still valid at `now`.
 */
export function verifyConfirm(
  confirm: Record<string, any>,
  confirmKeys: Keys,
  opts: { accept: Record<string, any>; now?: Date | string }
): boolean {
  const accept = opts?.accept;
  if (!accept || typeof accept !== 'object' || !messageOk(confirm, confirmKeys, CONFIRM)) return false;
  for (const [a, b] of [
    ['from', 'to'],
    ['to', 'from'],
    ['sessionId', 'sessionId'],
    ['nonce', 'nonce'],
  ]) {
    if (typeof confirm[a] !== 'string' || confirm[a] !== accept[b]) return false;
  }
  const accepted = scopeList(confirm.acceptedScope);
  const bounded = scopeList(accept.boundedScope);
  if (accepted === null || bounded === null || !accepted.every((x) => bounded.includes(x))) return false;
  const u = timeNs(accept.validUntil);
  if (u === null) return false;
  try {
    return nowNs(opts.now) <= u;
  } catch {
    return false;
  }
}
