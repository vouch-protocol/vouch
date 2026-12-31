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

import { type PhysicalAction, scopeProblems } from './capability';
import {
  defined,
  isoSeconds,
  keyMap,
  nowArg,
  paramsVerify,
  rbool,
  rcall,
  signedBuild,
  untilOf,
  wrapAs,
} from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import { RoboticsError } from './identity';
import { type Keys, issuerSet } from './verify';

export const DELEGATION_LEASE_TYPE = 'DelegationLeaseCredential';

export interface BuildDelegationLeaseOptions extends PostQuantumSigning {
  robotDid: string;
  leaseId: string;
  scope: Record<string, unknown>;
  validSeconds: number;
  validFrom?: Date;
  parentLeaseId?: string;
}

/**
 * Build a signed DelegationLeaseCredential granting `robotDid` a bounded
 * physical `scope` for a fixed window (checked and laid out by the core).
 */
export async function buildDelegationLease(
  signer: Signer,
  opts: BuildDelegationLeaseOptions
): Promise<Record<string, unknown>> {
  if (!(opts.validSeconds > 0)) throw new RoboticsError('validSeconds must be positive');
  const problems = scopeProblems(opts.scope);
  if (problems.length > 0) throw new RoboticsError(problems.join('; '));
  const issued = opts.validFrom ?? new Date();
  return signedBuild(
    'build_delegation_lease',
    signer,
    {
      params: defined({
        issuerDid: signer.getDid(),
        robotDid: opts.robotDid,
        leaseId: opts.leaseId,
        scope: opts.scope,
        parentLeaseId: opts.parentLeaseId,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

export interface VerifyDelegationLeaseOptions extends PostQuantumCheck {
  /** Required: the lease must be granted to this robot. */
  expectedRobot: string;
  now?: Date | string;
  parentScope?: Record<string, unknown>;
  /** A set of DIDs. With no key, a did:key issuer verifies only when it is in this set. */
  trustedIssuers?: Set<string> | string[];
}

/**
 * Verify a DelegationLease: the proof bound to the issuer, both validFrom and
 * validUntil present and `now` inside them, the lease granted to
 * `expectedRobot` with a lease id and a well-formed physicalScope, (with
 * `parentScope`) a scope that attenuates it, and the issuer in
 * `trustedIssuers` when given. The rules run in the core.
 */
export function verifyDelegationLease(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: VerifyDelegationLeaseOptions
): { ok: boolean; subject?: Record<string, unknown> } {
  if (!opts || typeof opts.expectedRobot !== 'string' || !opts.expectedRobot) {
    throw new RoboticsError('expectedRobot is required');
  }
  const trusted = trustedList(opts.trustedIssuers);
  if (trusted === null) return { ok: false };
  const subject = paramsVerify(
    'verify_delegation_lease_params',
    credential,
    keys,
    { expectedRobot: opts.expectedRobot, parentScope: opts.parentScope, trustedIssuers: trusted },
    opts
  );
  return subject ? { ok: true, subject } : { ok: false };
}

/** A set of DIDs as a list; null when it is not a set or list of strings. */
function trustedList(t: Set<string> | string[] | undefined | null): string[] | undefined | null {
  if (t === undefined || t === null) return undefined;
  const set = issuerSet(t);
  return set === null ? null : [...set];
}

/**
 * Verify a chain of leases from a root issuer down to `expectedRobot`: each
 * lease verifies, the first is issued by a root, each later one by the holder
 * of the one before, names it as `parentLeaseId`, narrows its scope and sits
 * inside its window. Returns the leaf subject. The rules run in the core.
 */
export function verifyLeaseChain(
  leases: Array<Record<string, unknown>>,
  keys: Keys,
  opts: { expectedRobot: string; rootIssuers: Set<string> | string[]; now?: Date | string } & PostQuantumCheck
): { ok: boolean; subject?: Record<string, unknown> } {
  const rule = pqRule(opts);
  const roots = issuerSet(opts?.rootIssuers);
  if (!Array.isArray(leases) || leases.length === 0 || !roots || roots.size === 0) {
    return { ok: false };
  }
  if (!opts.expectedRobot) return { ok: false };
  let r: { ok: boolean; leaf: Record<string, unknown> | null };
  try {
    r = rcall('verify_lease_chain', {
      params: {
        leases,
        publicKeys: keyMap(keys, leases) ?? {},
        expectedRobot: opts.expectedRobot,
        rootIssuers: [...roots],
        now: nowArg(opts.now),
      },
      ...rule,
    });
  } catch {
    return { ok: false };
  }
  return r.ok && r.leaf ? { ok: true, subject: r.leaf } : { ok: false };
}

export interface LeasePermitsOptions extends PostQuantumCheck {
  /** Required: the lease issuer's key source, as for {@link verifyDelegationLease}. */
  keys: Keys;
  now?: Date | string;
  trustedIssuers?: Set<string> | string[];
}

/**
 * Decide whether a lease permits an action: the lease credential verifies
 * again (so a re-dated copy fails), its subject is exactly `subject`, and the
 * action is inside its physical scope. The rules run in the core.
 */
export function leasePermits(
  subject: Record<string, unknown>,
  action: PhysicalAction,
  credential: Record<string, unknown> | undefined,
  opts: LeasePermitsOptions
): boolean {
  if (!credential || typeof credential !== 'object' || !subject || typeof subject !== 'object') return false;
  if (!opts || !('keys' in opts)) return false;
  const rule = pqRule(opts);
  let trusted: string[] | undefined;
  if (opts.trustedIssuers !== undefined && opts.trustedIssuers !== null) {
    const t = issuerSet(opts.trustedIssuers);
    if (t === null) return false;
    trusted = [...t];
  }
  return rbool('lease_permits', {
    params: defined({
      subject,
      action,
      credential,
      publicKeys: keyMap(opts.keys, [credential]),
      trustedIssuers: trusted,
      now: nowArg(opts.now),
    }),
    ...rule,
  });
}
