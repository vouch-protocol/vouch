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

import { coreMessage } from '../core';
import type { Signer } from '../signer';

import { defined, keyArgsFor, nowArg, rbool, rcall, signedBuild } from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import { type Keys, nowNs, timeNs } from './verify';
import { lifetimeMs } from '../lifetime';

export const HELLO = 'handshake_hello';
export const ACCEPT = 'handshake_accept';
export const CONFIRM = 'handshake_confirm';

export class HandshakeError extends Error {}

export class TrustPolicy {
  trustedDomains: Set<string>;
  acceptUnknown: boolean;

  constructor(opts: { trustedDomains?: Iterable<string>; acceptUnknown?: boolean } = {}) {
    this.trustedDomains = new Set(opts.trustedDomains ?? []);
    this.acceptUnknown = opts.acceptUnknown ?? false;
  }

  /** True when the policy accepts `did` (its did:web / did:webvh domain is listed). Decided by the core. */
  isTrusted(did: string | null | undefined): boolean {
    if (typeof did !== 'string') return this.acceptUnknown;
    return rbool('trust_policy_is_trusted', { params: { policy: this.toJson(), did } });
  }

  /** The policy as the core reads it. */
  toJson(): { trustedDomains: string[]; acceptUnknown: boolean } {
    return { trustedDomains: [...this.trustedDomains], acceptUnknown: this.acceptUnknown };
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

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** The default clock skew for handshake freshness checks (seconds). */
export const DEFAULT_HANDSHAKE_SKEW_SECONDS = 30;
/** The oldest HELLO a responder answers (seconds). */
export const DEFAULT_MAX_HELLO_AGE_SECONDS = 300;
/** The longest session an ACCEPT may grant (validUntil - issuedAt). */
export const DEFAULT_MAX_SESSION_SECONDS = 3600;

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

export interface BuildHelloOptions extends PostQuantumSigning {
  proposedScope: string[];
  nonce?: string;
  peerDid?: string;
}

export async function buildHello(
  signer: Signer,
  opts: BuildHelloOptions
): Promise<Record<string, unknown>> {
  return signedBuild(
    'build_hello',
    signer,
    {
      params: defined({
        fromDid: signer.getDid(),
        proposedScope: [...opts.proposedScope],
        nonce: opts.nonce ?? crypto.randomBytes(16).toString('hex'),
        peerDid: opts.peerDid,
        issuedAt: iso(new Date()),
      }),
    },
    wrap,
    opts.postQuantum
  );
}

/**
 * Options for {@link buildAccept}. `postQuantum` says how the ACCEPT is
 * signed; `mldsaKeys` and `requirePostQuantum` say how the HELLO is checked
 * (the initiator's ML-DSA key goes in `mldsaKeys`).
 */
export interface BuildAcceptOptions extends PostQuantumSigning, PostQuantumCheck {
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

export async function buildAccept(
  signer: Signer,
  opts: BuildAcceptOptions
): Promise<Record<string, unknown>> {
  const { hello, helloKeys, policy, offeredScope } = opts;
  const validSeconds = opts.validSeconds ?? 300;
  if (!(validSeconds > 0)) throw new HandshakeError('validSeconds must be positive');
  let nowMs: number;
  try {
    nowMs = Number(nowNs(opts.now) / 1_000_000n);
  } catch (e) {
    throw new HandshakeError((e as Error).message);
  }
  const rule = pqRule(opts);
  const k = keyArgsFor(hello && typeof hello.from === 'string' ? hello.from : null, helloKeys, true);
  if (!k) throw new HandshakeError('HELLO is not signed by the DID it is from');
  return signedBuild(
    'build_accept',
    signer,
    {
      hello,
      helloPublicKey: k.publicKey,
      policy: policy.toJson(),
      params: defined({
        fromDid: signer.getDid(),
        offeredScope: [...offeredScope],
        sessionId: opts.sessionId ?? `urn:uuid:${crypto.randomUUID()}`,
        validUntil: iso(new Date(nowMs + lifetimeMs(validSeconds))),
        created: iso(new Date(nowMs)),
        helloFromDid: k.issuerDid,
      }),
      ...rule,
    },
    wrap,
    opts.postQuantum
  );
}

/**
 * A: verify B's ACCEPT against the HELLO A sent. The rules (the proof bound to
 * the responder, addressing, nonce, scope, policy, dates and session length,
 * with the caller's limits) run in the core.
 */
export function verifyAccept(
  accept: Record<string, any>,
  acceptKeys: Keys,
  opts: {
    hello: Record<string, any>;
    expectedNonce?: string;
    policy?: TrustPolicy;
    now?: Date | string;
    maxAcceptAgeSeconds?: number;
    maxSessionSeconds?: number;
  } & PostQuantumCheck
): { ok: boolean; session?: BoundedSession } {
  const hello = opts?.hello;
  if (!hello || typeof hello !== 'object' || !accept || typeof accept !== 'object') return { ok: false };
  const k = keyArgsFor(typeof accept.from === 'string' ? accept.from : null, acceptKeys, true);
  if (!k) return { ok: false };
  let session: BoundedSession | null;
  try {
    session = rcall<BoundedSession | null>('verify_accept_params', {
      ...pqRule(opts),
      acceptPublicKey: k.publicKey,
      params: defined({
        accept,
        hello,
        expectedNonce: opts.expectedNonce,
        policy: opts.policy ? opts.policy.toJson() : undefined,
        responderDid: k.issuerDid,
        maxAcceptAgeSeconds: opts.maxAcceptAgeSeconds,
        maxSessionSeconds: opts.maxSessionSeconds,
        now: nowArg(opts.now),
      }),
    });
  } catch {
    return { ok: false };
  }
  if (!session) return { ok: false };
  if (session.validUntil === null) delete session.validUntil;
  return { ok: true, session };
}

export async function buildConfirm(
  signer: Signer,
  opts: { session: BoundedSession; now?: Date | string } & PostQuantumSigning
): Promise<Record<string, unknown>> {
  const { session } = opts;
  if (!sessionIsCurrent(session, opts.now)) throw new HandshakeError('the session has expired');
  return signedBuild(
    'build_confirm',
    signer,
    { fromDid: signer.getDid(), session, created: iso(new Date()), params: {} },
    wrap,
    opts.postQuantum
  );
}

/** A refusal from the core as a HandshakeError. */
function wrap(e: unknown): Error {
  return e instanceof HandshakeError ? e : new HandshakeError(coreMessage(e));
}

/**
 * B: verify A's CONFIRM against the ACCEPT B sent: the proof bound to the
 * initiator, matching session, nonce and parties, an accepted scope inside the
 * bounded scope, and the session still current. The rules run in the core.
 */
export function verifyConfirm(
  confirm: Record<string, any>,
  confirmKeys: Keys,
  opts: { accept: Record<string, any>; now?: Date | string } & PostQuantumCheck
): boolean {
  const accept = opts?.accept;
  if (!accept || typeof accept !== 'object' || !confirm || typeof confirm !== 'object') return false;
  const k = keyArgsFor(typeof confirm.from === 'string' ? confirm.from : null, confirmKeys, true);
  if (!k) return false;
  return rbool('verify_confirm', {
    ...pqRule(opts),
    confirm,
    confirmPublicKey: k.publicKey,
    initiatorDid: k.issuerDid,
    accept,
    now: nowArg(opts.now),
  });
}
