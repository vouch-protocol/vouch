/**
 * Robot delegation lease (TypeScript).
 *
 * Mirrors `vouch/robotics/lease.py` with byte-identical output. A robot often
 * has to act where there is no connectivity (a warehouse aisle, a field, a
 * tunnel), so it cannot call home to check whether it is still allowed to do
 * something. A delegation lease is a self-contained grant of authority it can
 * verify and act on entirely offline: an authority issues the robot a credential
 * that bounds what it may physically do (a physical capability scope, including
 * the zones it may operate in), for a fixed, short window. The robot verifies the
 * lease's signature, that the window is current, and that a proposed action fits
 * the scope, with no network call.
 *
 * Leases nest: an authority can grant a lease, and the holder can sub-grant a
 * narrower lease to another party, each link attenuating (never widening) the one
 * above it. That nesting is the open cross-vendor chain, a vendor leases to an
 * integrator, the integrator to an operator, the operator to the robot, and every
 * link is verifiable and bounded.
 *
 * This is the open layer: a plain, offline-verifiable lease.
 */

import type { Signer } from '../signer';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import { attenuates, checkPhysicalAction, scopeProblems } from './capability';
import type { PhysicalAction } from './capability';
import { RoboticsError } from './identity';
import {
  type Keys,
  issuerId,
  issuerSet,
  nowNs,
  sameJson,
  timeNs,
  verifyRoboticsCredential,
  windowReason,
} from './verify';
import { lifetimeMs } from '../lifetime';

export const DELEGATION_LEASE_TYPE = 'DelegationLeaseCredential';

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export interface BuildDelegationLeaseOptions {
  robotDid: string;
  leaseId: string;
  scope: Record<string, unknown>;
  validSeconds: number;
  validFrom?: Date;
  parentLeaseId?: string;
}

/**
 * Build a signed DelegationLeaseCredential granting `robotDid` a bounded
 * physical `scope` for a fixed window. `scope` is a physicalScope object (the
 * same shape as a PhysicalCapabilityScope credentialSubject.physicalScope).
 * Leases are short-lived by design, so `validSeconds` is required. Set
 * `parentLeaseId` when sub-granting from another lease.
 */
export async function buildDelegationLease(
  signer: Signer,
  opts: BuildDelegationLeaseOptions
): Promise<Record<string, unknown>> {
  if (opts.validSeconds <= 0) {
    throw new RoboticsError('validSeconds must be positive');
  }
  if (!opts.leaseId) {
    throw new RoboticsError('leaseId is required');
  }
  if (opts.scope === null || typeof opts.scope !== 'object' || Array.isArray(opts.scope)) {
    throw new RoboticsError('scope must be a physicalScope object');
  }

  const issued = opts.validFrom ?? new Date();
  const subject: Record<string, unknown> = {
    id: opts.robotDid,
    leaseId: opts.leaseId,
    physicalScope: opts.scope,
  };
  if (opts.parentLeaseId !== undefined) {
    subject.parentLeaseId = opts.parentLeaseId;
  }

  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', DELEGATION_LEASE_TYPE],
    issuer: signer.getDid(),
    validFrom: iso(issued),
    validUntil: iso(new Date(issued.getTime() + lifetimeMs(opts.validSeconds))),
    credentialSubject: subject,
  };
  return signer.attachProof(credential);
}

export interface VerifyDelegationLeaseOptions {
  /** Required: the lease must be granted to this robot. */
  expectedRobot: string;
  now?: Date | string;
  parentScope?: Record<string, unknown>;
  /** A set of DIDs. With no key, a did:key issuer verifies only when it is in this set. */
  trustedIssuers?: Set<string> | string[];
}

/**
 * Verify a DelegationLeaseCredential offline: the proof bound to the issuer,
 * both window bounds present and current, the lease granted to `expectedRobot`
 * with a leaseId and a well-formed scope, and (when `parentScope` is supplied)
 * that this lease's scope attenuates the parent. No network call. Returns
 * { ok, subject }.
 */
export function verifyDelegationLease(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: VerifyDelegationLeaseOptions
): { ok: boolean; subject?: Record<string, unknown> } {
  if (!opts || typeof opts.expectedRobot !== 'string' || !opts.expectedRobot) {
    throw new RoboticsError('expectedRobot is required');
  }
  const r = verifyRoboticsCredential(credential, keys, DELEGATION_LEASE_TYPE, {
    window: 'required',
    now: opts.now,
    trustedIssuers: opts.trustedIssuers,
  });
  if (!r.ok) return { ok: false };
  const subject = r.subject;
  if (subject.id !== opts.expectedRobot || typeof subject.leaseId !== 'string' || !subject.leaseId) {
    return { ok: false };
  }
  const scope = subject.physicalScope;
  if (scope === null || typeof scope !== 'object' || Array.isArray(scope) || scopeProblems(scope).length > 0) {
    return { ok: false };
  }
  if (opts.parentScope !== undefined && !attenuates(opts.parentScope, scope as Record<string, unknown>)) {
    return { ok: false };
  }
  return { ok: true, subject };
}

/**
 * Verify a chain of leases from a trusted root down to `expectedRobot`
 * (`leases` runs root to leaf). The root is issued by one of `rootIssuers` and
 * has no parentLeaseId; each later lease names the previous leaseId as its
 * parentLeaseId, is issued by the party the previous lease was granted to, has
 * a window inside the previous window, and attenuates the previous scope. Every
 * lease is current at `now`; the leaf is for `expectedRobot`. Each issuer is
 * pinned (the roots, then each holder), so did:key parties verify under
 * their own keys even with no key source. Returns { ok, subject } with the
 * leaf subject.
 */
export function verifyLeaseChain(
  leases: Array<Record<string, unknown>>,
  keys: Keys,
  opts: { expectedRobot: string; rootIssuers: Set<string> | string[]; now?: Date | string }
): { ok: boolean; subject?: Record<string, unknown> } {
  const roots = issuerSet(opts?.rootIssuers);
  if (!Array.isArray(leases) || leases.length === 0 || !roots || roots.size === 0) {
    return { ok: false };
  }
  if (!opts.expectedRobot) return { ok: false };
  let prevLease: Record<string, unknown> | undefined;
  let prevSub: Record<string, unknown> | undefined;
  for (let i = 0; i < leases.length; i++) {
    const lease = leases[i];
    const holder = ((lease?.credentialSubject ?? {}) as Record<string, unknown>).id;
    const target = i + 1 === leases.length ? opts.expectedRobot : holder;
    if (typeof target !== 'string' || !target) return { ok: false };
    const parentScope = prevSub?.physicalScope as Record<string, unknown> | undefined;
    const { ok, subject } = verifyDelegationLease(lease, keys, {
      expectedRobot: target,
      now: opts.now,
      parentScope: prevSub ? parentScope ?? {} : undefined,
      trustedIssuers: prevSub ? (typeof prevSub.id === 'string' ? [prevSub.id] : []) : roots,
    });
    if (!ok || !subject) return { ok: false };
    if (prevSub && prevLease) {
      if (subject.parentLeaseId !== prevSub.leaseId) return { ok: false };
      if (issuerId(lease.issuer) !== prevSub.id) return { ok: false };
      const f = timeNs(lease.validFrom) as bigint;
      const u = timeNs(lease.validUntil) as bigint;
      if (f < (timeNs(prevLease.validFrom) as bigint) || u > (timeNs(prevLease.validUntil) as bigint)) {
        return { ok: false };
      }
    } else if (subject.parentLeaseId !== undefined) {
      return { ok: false };
    }
    prevLease = lease;
    prevSub = subject;
  }
  return { ok: true, subject: prevSub };
}

export interface LeasePermitsOptions {
  /** Required: the lease issuer's key source, as for {@link verifyDelegationLease}. */
  keys: Keys;
  now?: Date | string;
  trustedIssuers?: Set<string> | string[];
}

/**
 * Decide whether a verified lease permits a proposed physical action. The full
 * lease `credential` is required and is verified again here (keys and trusted
 * issuers as for {@link verifyDelegationLease}), so its window is read from
 * signed data: a copy with a re-dated validUntil no longer verifies. Its
 * subject must equal `subject`, its window (both bounds) must contain `now`,
 * and the action must fit the scope.
 */
export function leasePermits(
  subject: Record<string, unknown>,
  action: PhysicalAction,
  credential: Record<string, unknown> | undefined,
  opts: LeasePermitsOptions
): boolean {
  if (!credential || typeof credential !== 'object' || !subject || typeof subject !== 'object') return false;
  if (!opts || !('keys' in opts)) return false;
  const robot = subject.id;
  if (typeof robot !== 'string' || !robot) return false;
  const v = verifyDelegationLease(credential, opts.keys, {
    expectedRobot: robot,
    now: opts.now,
    trustedIssuers: opts.trustedIssuers,
  });
  if (!v.ok || !sameJson(v.subject, subject)) return false;
  if (windowReason(credential, 'required', nowNs(opts.now)) !== null) return false;
  if (!sameJson(credential.credentialSubject, subject)) return false;
  const scope = subject.physicalScope;
  if (scope === null || typeof scope !== 'object' || Array.isArray(scope)) return false;
  return checkPhysicalAction(scope as Record<string, unknown>, action).ok;
}
