/**
 * Robot-to-infrastructure bounded trust (TypeScript): authenticate a robot to
 * physical resources.
 *
 * Mirrors `vouch/robotics/access.py` with byte-identical output. A robot in a
 * warehouse, hospital, or building needs to open doors, call elevators, dock at
 * chargers, and operate machines. This gives it a bounded, revocable, auditable
 * way to do so. The infrastructure operator issues an access grant naming a
 * resource, the permitted operations, an optional zone, and a time window,
 * signed by the operator. The robot presents a signed access request for a
 * specific operation on a specific resource, and the resource authorizes it
 * offline: the grant must be valid and operator-signed, the request valid and
 * robot-signed, the operation permitted, and the moment inside the window. The
 * grant plus the request is a tamper-evident, attributable record of the access.
 *
 * This is the open layer: signed grants and requests, an offline authorize
 * decision, shrink-only attenuation, and the audit record. Hardware-enforced
 * actuation in the resource and managed fleet access-policy orchestration are
 * out of scope for the open layer.
 */

import * as crypto from 'crypto';

import type { Signer } from '../signer';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import { RoboticsError } from './identity';
import { type Keys, noKeySource, nowNs, selfAttested, timeNs, verifyBound, verifyRoboticsCredential } from './verify';
import { lifetimeMs } from '../lifetime';

export const ACCESS_GRANT_TYPE = 'InfrastructureAccessGrant';
export const ACCESS_REQUEST_TYPE = 'InfrastructureAccessRequest';

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

// ---------------------------------------------------------------------------
// Access grant (operator -> robot)
// ---------------------------------------------------------------------------

export interface BuildAccessGrantOptions {
  robotDid: string;
  resource: string;
  operations: string[];
  zone?: string;
  validSeconds: number;
  grantedAt?: Date;
}

/**
 * Build a signed access grant: the infrastructure operator grants `robotDid`
 * permission to perform `operations` on `resource` (optionally within `zone`)
 * for `validSeconds`. Signed by the operator.
 */
export async function buildAccessGrant(
  operatorSigner: Signer,
  opts: BuildAccessGrantOptions
): Promise<Record<string, unknown>> {
  if (!opts.robotDid || !opts.resource) {
    throw new RoboticsError('robotDid and resource are required');
  }
  if (!opts.operations || opts.operations.length === 0) {
    throw new RoboticsError('operations must be a non-empty list');
  }
  const issued = opts.grantedAt ?? new Date();
  const subject: Record<string, unknown> = {
    id: opts.robotDid,
    resource: opts.resource,
    operations: [...opts.operations],
  };
  if (opts.zone !== undefined) {
    subject.zone = opts.zone;
  }

  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', ACCESS_GRANT_TYPE],
    issuer: operatorSigner.getDid(),
    validFrom: iso(issued),
    validUntil: iso(new Date(issued.getTime() + lifetimeMs(opts.validSeconds))),
    credentialSubject: subject,
  };
  return operatorSigner.attachProof(credential);
}

/**
 * Verify an access grant: the proof bound to the operator as issuer, both
 * window bounds present and current at `now`, a non-empty resource and a
 * non-empty list of string operations. Returns { ok, subject }.
 */
export function verifyAccessGrant(
  grant: Record<string, unknown>,
  operatorKeys: Keys,
  opts: { now?: Date | string; trustedOperators?: Set<string> } = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const r = verifyRoboticsCredential(grant, operatorKeys, ACCESS_GRANT_TYPE, {
    window: 'required',
    now: opts.now,
    trustedIssuers: opts.trustedOperators,
  });
  if (!r.ok) return { ok: false };
  const subject = r.subject;
  if (typeof subject.resource !== 'string' || !subject.resource) return { ok: false };
  const ops = subject.operations;
  if (!Array.isArray(ops) || ops.length === 0 || !ops.every((o) => typeof o === 'string')) {
    return { ok: false };
  }
  return { ok: true, subject };
}

// ---------------------------------------------------------------------------
// Access request (robot) + authorize decision (resource, offline)
// ---------------------------------------------------------------------------

export interface BuildAccessRequestOptions {
  robotDid: string;
  resource: string;
  operation: string;
  /** A one-time value the resource remembers to refuse a replay (default: a UUID). */
  nonce?: string;
  requestedAt?: Date;
}

/**
 * Build a signed access request: the robot requests to perform `operation` on
 * `resource`. Signed by the robot. The request carries a one-time nonce.
 */
export async function buildAccessRequest(
  robotSigner: Signer,
  opts: BuildAccessRequestOptions
): Promise<Record<string, unknown>> {
  if (!opts.robotDid || !opts.resource || !opts.operation) {
    throw new RoboticsError('robotDid, resource, and operation are required');
  }
  const issued = opts.requestedAt ?? new Date();
  const subject: Record<string, unknown> = {
    id: opts.robotDid,
    resource: opts.resource,
    operation: opts.operation,
    nonce: opts.nonce ?? crypto.randomUUID(),
  };
  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', ACCESS_REQUEST_TYPE],
    issuer: opts.robotDid,
    validFrom: iso(issued),
    credentialSubject: subject,
  };
  return robotSigner.attachProof(credential);
}

/**
 * The outcome of an offline access authorization: ok plus any reasons it
 * failed.
 */
export interface AuthorizeResult {
  ok: boolean;
  reasons: string[];
}

/** How old an access request may be by default (seconds). */
export const DEFAULT_MAX_REQUEST_AGE_SECONDS = 60;

export interface AuthorizeAccessOptions {
  now?: Date | string;
  /** Required: nonces already used; the request's nonce is added on allow. */
  seenNonces: Set<string>;
  maxRequestAgeSeconds?: number;
  clockSkewSeconds?: number;
  /** With no operator key, the grant verifies only when its did:key operator is in this set. */
  trustedOperators?: Set<string>;
}

/**
 * Decide, offline, whether to allow the requested access. The grant must
 * verify bound to the operator and be in window; the request must verify bound
 * to the robot as issuer (and name it as subject), be no older than the age
 * limit and not from the future, and carry an unseen nonce; the grant and
 * request must name the same robot and resource; and the requested operation
 * must be permitted by the grant. Returns an AuthorizeResult with the reasons
 * for any refusal.
 */
export function authorizeAccess(
  grant: Record<string, unknown>,
  request: Record<string, unknown>,
  operatorKeys: Keys,
  robotKeys: Keys,
  opts: AuthorizeAccessOptions
): AuthorizeResult {
  const reasons: string[] = [];
  if (!opts || !(opts.seenNonces instanceof Set)) {
    throw new RoboticsError('seenNonces is required (replay protection)');
  }
  const now = nowNs(opts.now);
  const grantRes = verifyAccessGrant(grant, operatorKeys, {
    now: opts.now ?? new Date(Number(now / 1_000_000n)),
    trustedOperators: opts.trustedOperators,
  });
  if (!grantRes.ok || grantRes.subject === undefined) {
    reasons.push('grant invalid or out of window');
    return { ok: false, reasons };
  }
  const grantSubject = grantRes.subject;
  // With no robot key, only the robot the verified grant names may sign the request.
  const granted = grantSubject.id;
  const req = verifyBound(request, robotKeys, ACCESS_REQUEST_TYPE, 'from_required', opts.now, {
    issuerDid: typeof granted === 'string' && noKeySource(robotKeys) ? granted : null,
  });
  if (!selfAttested(req)) {
    reasons.push('request invalid');
    return { ok: false, reasons };
  }
  const reqSubject = req.subject;
  const second = 1_000_000_000n;
  const skew = BigInt(opts.clockSkewSeconds ?? 30) * second;
  const maxAge = BigInt(opts.maxRequestAgeSeconds ?? DEFAULT_MAX_REQUEST_AGE_SECONDS) * second;
  const issued = timeNs(request.validFrom);
  if (issued === null || issued > now + skew) reasons.push('request is dated in the future');
  else if (now - issued > maxAge + skew) reasons.push('request is too old');
  const nonce = reqSubject.nonce;
  if (typeof nonce !== 'string' || !nonce) reasons.push('request carries no nonce');
  else if (opts.seenNonces.has(nonce)) reasons.push('request was already used (replay)');
  if (reasons.length > 0) return { ok: false, reasons };

  if (grantSubject.id !== reqSubject.id) {
    reasons.push('grant and request name different robots');
  }
  if (grantSubject.resource !== reqSubject.resource) {
    reasons.push('grant and request name different resources');
  }
  const operations = (grantSubject.operations as string[] | undefined) ?? [];
  if (typeof reqSubject.operation !== 'string' || !operations.includes(reqSubject.operation)) {
    reasons.push('operation not permitted by the grant');
  }
  if (reasons.length === 0) opts.seenNonces.add(nonce as string);
  return { ok: reasons.length === 0, reasons };
}

// ---------------------------------------------------------------------------
// Attenuation (a sub-grant may only narrow)
// ---------------------------------------------------------------------------

/**
 * Return true if `child` is a valid attenuation of `parent`: the same resource,
 * a subset of the operations, and the same zone (or the parent had no zone). A
 * sub-grant may only narrow, never widen, the access it inherits.
 */
export function attenuatesGrant(
  parent: Record<string, unknown>,
  child: Record<string, unknown>
): boolean {
  const p = (parent.credentialSubject ?? {}) as Record<string, unknown>;
  const c = (child.credentialSubject ?? {}) as Record<string, unknown>;
  if (p.resource !== c.resource) return false;
  const parentOps = new Set((p.operations as string[] | undefined) ?? []);
  const childOps = (c.operations as string[] | undefined) ?? [];
  if (!childOps.every((op) => parentOps.has(op))) return false;
  if (p.zone !== undefined && p.zone !== null && c.zone !== p.zone) return false;
  return true;
}
