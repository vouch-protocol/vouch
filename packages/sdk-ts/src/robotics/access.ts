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

import { RoboticsError } from './identity';
import { coreMessage } from '../core';
import {
  defined,
  isoSeconds,
  keyArgs,
  nowArg,
  rcall,
  rverify,
  signedBuild,
  untilOf,
  wrapAs,
} from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import { type Keys, PinnedIssuer, issuerSet, noKeySource } from './verify';

export const ACCESS_GRANT_TYPE = 'InfrastructureAccessGrant';
export const ACCESS_REQUEST_TYPE = 'InfrastructureAccessRequest';

// ---------------------------------------------------------------------------
// Access grant (operator -> robot)
// ---------------------------------------------------------------------------

export interface BuildAccessGrantOptions extends PostQuantumSigning {
  robotDid: string;
  resource: string;
  operations: string[];
  zone?: string;
  validSeconds: number;
  grantedAt?: Date;
}

/** Build a signed AccessGrant from an operator for a robot (laid out by the core). */
export async function buildAccessGrant(
  operatorSigner: Signer,
  opts: BuildAccessGrantOptions
): Promise<Record<string, unknown>> {
  const issued = opts.grantedAt ?? new Date();
  return signedBuild(
    'build_access_grant',
    operatorSigner,
    {
      params: defined({
        operatorDid: operatorSigner.getDid(),
        robotDid: opts.robotDid,
        resource: opts.resource,
        operations: opts.operations,
        zone: opts.zone,
        grantedAt: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify an AccessGrant: the proof bound to the operator, both bounds present
 * and `now` inside them, a resource and a non-empty list of operations, and
 * the operator in `trustedOperators` when given. The rules run in the core.
 */
export function verifyAccessGrant(
  grant: Record<string, unknown>,
  operatorKeys: Keys,
  opts: { now?: Date | string; trustedOperators?: Set<string> } & PostQuantumCheck = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const rule = pqRule(opts);
  const k = keyArgs(grant, operatorKeys);
  if (!k) return { ok: false };
  const trusted = trustedList(opts.trustedOperators);
  if (trusted === null) return { ok: false };
  const subject = rverify('verify_access_grant', {
    credential: defined({ grant, operatorDid: k.issuerDid, trustedOperators: trusted, now: nowArg(opts.now) }),
    operatorPublicKey: k.publicKey,
    ...rule,
  });
  return subject ? { ok: true, subject } : { ok: false };
}

function trustedList(t: Set<string> | undefined): string[] | undefined | null {
  if (t === undefined || t === null) return undefined;
  const set = issuerSet(t);
  return set === null ? null : [...set];
}

// ---------------------------------------------------------------------------
// Access request (robot) + authorize decision (resource, offline)
// ---------------------------------------------------------------------------

export interface BuildAccessRequestOptions extends PostQuantumSigning {
  robotDid: string;
  resource: string;
  operation: string;
  /** A one-time value the resource remembers to refuse a replay (default: a UUID). */
  nonce?: string;
  requestedAt?: Date;
  /** The zone the robot is in. A grant limited to a zone authorizes only a request that names that same zone. */
  zone?: string;
}

/** Build a robot's signed AccessRequest with a fresh nonce (laid out by the core). */
export async function buildAccessRequest(
  robotSigner: Signer,
  opts: BuildAccessRequestOptions
): Promise<Record<string, unknown>> {
  return signedBuild(
    'build_access_request',
    robotSigner,
    {
      params: {
        robotDid: opts.robotDid,
        resource: opts.resource,
        operation: opts.operation,
        requestedAt: isoSeconds(opts.requestedAt ?? new Date()),
        nonce: opts.nonce ?? crypto.randomUUID(),
        zone: opts.zone,
      },
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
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

export interface AuthorizeAccessOptions extends PostQuantumCheck {
  now?: Date | string;
  /** Required: nonces already used; the request's nonce is added on allow. */
  seenNonces: Set<string>;
  maxRequestAgeSeconds?: number;
  clockSkewSeconds?: number;
  /** With no operator key, the grant verifies only when its did:key operator is in this set. */
  trustedOperators?: Set<string>;
}

/**
 * Decide, offline, whether a resource lets a robot in: the grant verifies, the
 * request is self-signed by the granted robot, fresh, carries an unused nonce,
 * and matches the grant's robot, resource and operations. A grant limited to
 * a zone needs a request that names that same zone; a request that names no
 * zone is refused. On success the nonce is added to `seenNonces`. The rules
 * run in the core.
 */
export function authorizeAccess(
  grant: Record<string, unknown>,
  request: Record<string, unknown>,
  operatorKeys: Keys,
  robotKeys: Keys,
  opts: AuthorizeAccessOptions
): AuthorizeResult {
  if (!opts || !(opts.seenNonces instanceof Set)) {
    throw new RoboticsError('seenNonces is required (replay protection)');
  }
  const rule = pqRule(opts);
  const op = keyArgs(grant, operatorKeys);
  if (!op) return { ok: false, reasons: ['grant invalid or out of window'] };
  const granted = (grant?.credentialSubject as Record<string, unknown> | undefined)?.id;
  const robot =
    noKeySource(robotKeys) && !(robotKeys instanceof PinnedIssuer)
      ? { issuerDid: typeof granted === 'string' ? granted : undefined, publicKey: undefined }
      : keyArgs(request, robotKeys);
  if (!robot) return { ok: false, reasons: ['request invalid'] };
  const trusted = trustedList(opts.trustedOperators);
  if (trusted === null) return { ok: false, reasons: ['grant invalid or out of window'] };
  const now = nowArg(opts.now);
  let r: { ok: boolean; reasons: string[]; nonce: string | null };
  try {
    r = rcall('authorize_access', {
      params: defined({
        grant,
        request,
        operatorDid: op.issuerDid,
        robotDid: robot.issuerDid,
        seenNonces: [...opts.seenNonces].filter((n) => typeof n === 'string'),
        trustedOperators: trusted,
        maxRequestAgeSeconds: opts.maxRequestAgeSeconds,
        clockSkewSeconds: opts.clockSkewSeconds,
        now,
      }),
      operatorPublicKey: op.publicKey,
      robotPublicKey: robot.publicKey,
      ...rule,
    });
  } catch (e) {
    return { ok: false, reasons: [coreMessage(e)] };
  }
  if (r.ok && typeof r.nonce === 'string') opts.seenNonces.add(r.nonce);
  return { ok: r.ok, reasons: r.reasons };
}

// ---------------------------------------------------------------------------
// Attenuation (a sub-grant may only narrow)
// ---------------------------------------------------------------------------

/**
 * True when `child` is a valid attenuation of `parent`: the same resource, a
 * subset of its operations, and the parent's zone kept. Both must be grant
 * credentials whose credentialSubject names a resource and a list of string
 * operations (the child's not empty). A zone that is present but not a
 * non-empty string is never an attenuation. Decided by the core.
 */
export function attenuatesGrant(
  parent: Record<string, unknown>,
  child: Record<string, unknown>
): boolean {
  try {
    return rcall<{ ok: boolean }>('attenuates_grant', { params: { parent, child } }).ok === true;
  } catch {
    return false;
  }
}
