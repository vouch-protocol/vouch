/**
 * Operating-domain (ODD) conformance and robot-to-human handover, TypeScript.
 *
 * Port of the Python reference `vouch/robotics/odd.py` and `handover.py`. An
 * operator certifies a robot's operating domain (zones, a speed cap, `maxWindMps` /
 * `minVisibilityM` condition bounds, time windows); the robot self-signs what it observed
 * over an interval and whether that stayed inside, and a verifier recomputes
 * the verdict against the certified domain. A human handover credential records
 * the force and speed when the robot released an object to a person and
 * whether that stayed in the near-human envelope; the recipient signs an
 * acknowledgement bound to that handover by its proof value.
 */

import * as crypto from 'crypto';

import type { Signer } from '../signer';

import { coreMessage } from '../core';

import { defined, isoSeconds, keyMap, nowArg, rbool, rcall, signedBuild, untilOf, wrapAs } from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import { RoboticsError } from './identity';
import { type Keys, issuerSet } from './verify';

export const OPERATING_DOMAIN_TYPE = 'OperatingDomainCredential';
export const ODD_CONFORMANCE_TYPE = 'ODDConformanceAttestation';
export const HUMAN_HANDOVER_TYPE = 'HumanHandoverCredential';
export const HANDOVER_ACK_TYPE = 'HandoverAcknowledgement';

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);

/** Sign an OperatingDomainCredential: the operator certifies `robotDid` to operate inside `domain` (laid out by the core). */
export async function buildOddCredential(
  operatorSigner: Signer,
  opts: { robotDid: string; domain: Obj; validFrom?: Date; validSeconds?: number } & PostQuantumSigning
): Promise<Obj> {
  const issued = opts.validFrom ?? new Date();
  return signedBuild(
    'build_odd_credential',
    operatorSigner,
    {
      params: defined({
        operatorDid: operatorSigner.getDid(),
        robotDid: opts.robotDid,
        domain: opts.domain ?? {},
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify an OperatingDomainCredential bound to the operator as issuer, validFrom
 * present and the window current, and (when given) for `robotDid` and from
 * `trustedOperators`. Returns { ok, domain }. The rules run in the core.
 */
export function verifyOddCredential(
  credential: Obj,
  operatorKeys: Keys,
  opts: { robotDid?: string; trustedOperators?: Set<string>; now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; domain?: Obj } {
  const trusted = setList(opts.trustedOperators);
  if (trusted === null) return { ok: false };
  const r = mapCall<{ ok: boolean; domain: Obj | null }>('verify_odd_credential', credential, operatorKeys, {
    robotDid: opts.robotDid,
    trustedOperators: trusted,
    now: opts.now,
  }, opts);
  return r && r.ok && isObj(r.domain) ? { ok: true, domain: r.domain } : { ok: false };
}

/** A set of DIDs as a list; null when it is not a set or list of strings. */
function setList(t: Set<string> | string[] | undefined | null): string[] | undefined | null {
  if (t === undefined || t === null) return undefined;
  const set = issuerSet(t);
  return set === null ? null : [...set];
}

/**
 * Run a `{credential, publicKeys, ..., now}` verifier facade. A refused
 * request is undefined (a failed verification).
 */
function mapCall<T>(
  name: string,
  credential: unknown,
  keys: Keys,
  extra: Obj,
  check: PostQuantumCheck,
  others: unknown[] = []
): T | undefined {
  const rule = pqRule(check);
  try {
    return rcall<T>(name, {
      params: defined({
        ...extra,
        credential,
        publicKeys: keyMap(keys, [credential, ...others]) ?? {},
        now: nowArg(extra.now as Date | string | undefined),
      }),
      ...rule,
    });
  } catch {
    return undefined;
  }
}

/** The outcome of {@link checkInDomain}: each reason starts with a code and a ":". */
export interface OddResult {
  ok: boolean;
  reasons: string[];
}

/** The domain dimensions {@link checkInDomain} evaluates. Anything else is refused. */
export const ODD_DIMENSIONS: ReadonlySet<string> = new Set(['maxSpeedMps', 'allowedZones', 'conditions', 'timeWindows']);

/**
 * Check observed operating parameters against a certified domain. Every
 * constrained dimension must be observed; malformed domain or observation
 * values are out of domain; an empty observed zone list counts as not
 * observed; an empty time-window list allows no time; an absent domain
 * dimension is unconstrained, but a domain must limit at least one thing: an
 * empty domain (or one whose only member is an empty conditions object) is
 * out of domain (`domain_malformed: the domain sets no limit`). A domain
 * dimension this checker does not know (a misspelt cap, or one it cannot
 * measure) is out of domain (`unknown_dimension`): a limit that is silently
 * ignored limits nothing. The core checks.
 */
export function checkInDomain(domain: unknown, observed: unknown): OddResult {
  if (!isObj(domain) || !isObj(observed)) {
    return { ok: false, reasons: ['malformed: domain and observed must be objects'] };
  }
  try {
    return rcall<OddResult>('check_in_domain', { params: { domain, observed } });
  } catch (e) {
    return { ok: false, reasons: [`malformed: ${coreMessage(e)}`] };
  }
}

/** Sign an ODDConformanceAttestation: the robot's observations and the core's in-domain verdict. */
export async function buildOddConformance(
  robotSigner: Signer,
  opts: { domain: Obj; observed: Obj; intervalIndex: number; attestedAt?: Date; validSeconds?: number } & PostQuantumSigning
): Promise<Obj> {
  const issued = opts.attestedAt ?? new Date();
  return signedBuild(
    'build_odd_conformance',
    robotSigner,
    {
      params: defined({
        robotDid: robotSigner.getDid(),
        domain: opts.domain,
        observed: opts.observed,
        intervalIndex: opts.intervalIndex,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify an ODDConformanceAttestation bound to the robot as issuer and subject,
 * with a boolean inDomain that recomputing {@link checkInDomain} over the
 * attested observations against `domain` (required: the certified domain)
 * reproduces. Returns { ok, subject }. The rules run in the core.
 */
export function verifyOddConformance(
  credential: Obj,
  robotKeys: Keys,
  opts: { domain: Obj; now?: Date | string } & PostQuantumCheck
): { ok: boolean; subject?: Obj } {
  if (!isObj(opts?.domain)) return { ok: false };
  return subjectResult(
    mapCall('verify_odd_conformance', credential, robotKeys, { domain: opts.domain, now: opts.now }, opts)
  );
}

function subjectResult(r: { ok: boolean; subject: Obj | null } | undefined): { ok: boolean; subject?: Obj } {
  return r && r.ok && isObj(r.subject) ? { ok: true, subject: r.subject } : { ok: false };
}

/**
 * True when force and speed fit the near-human envelope of `scope`: the scope
 * well-formed and setting both maxForceN and a speed cap
 * (maxSpeedNearHumansMps or maxSpeedMps), both values finite and
 * non-negative, force within maxForceN, and speed within the lower of the
 * speed caps it sets. A scope that leaves force or speed open (or limits only
 * zones or times) is never an envelope. Decided by the core.
 */
export function handoverInEnvelope(forceN: unknown, speedMps: unknown, scope: unknown): boolean {
  if (typeof forceN !== 'number' || typeof speedMps !== 'number' || !Number.isFinite(forceN) || !Number.isFinite(speedMps)) {
    return false;
  }
  return rbool('handover_in_envelope', { params: { forceN, speedMps, scope: scope === undefined ? null : scope } });
}

/** Sign a HumanHandoverCredential issued by the robot (laid out by the core). */
export async function buildHumanHandover(
  robotSigner: Signer,
  opts: {
    recipient: string;
    objectId: string;
    forceN: number;
    speedMps: number;
    scope?: Obj;
    handoverAt?: Date;
    validSeconds?: number;
  } & PostQuantumSigning
): Promise<Obj> {
  const issued = opts.handoverAt ?? new Date();
  return signedBuild(
    'build_human_handover',
    robotSigner,
    {
      params: defined({
        robotDid: robotSigner.getDid(),
        recipient: opts.recipient,
        objectId: opts.objectId,
        forceN: opts.forceN,
        speedMps: opts.speedMps,
        scope: opts.scope,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify a HumanHandoverCredential bound to the robot as issuer and subject,
 * with finite envelope numbers, and, when `scope` is given, recomputing the
 * envelope check reproduces the attested inEnvelope (no verdict must be
 * inside). Returns { ok, subject }. The rules run in the core.
 */
export function verifyHumanHandover(
  credential: Obj,
  robotKeys: Keys,
  opts: { scope?: Obj | null; now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; subject?: Obj } {
  return subjectResult(
    mapCall('verify_human_handover', credential, robotKeys, {
      scope: opts.scope ?? undefined,
      now: opts.now,
    }, opts)
  );
}

/** Sign a HandoverAcknowledgement by the recipient, bound to `handover` by its proof value (laid out by the core). */
export async function buildHandoverAck(
  recipientSigner: Signer,
  opts: { handover: Obj; acknowledgedAt?: Date } & PostQuantumSigning
): Promise<Obj> {
  return signedBuild(
    'build_handover_ack',
    recipientSigner,
    {
      params: {
        recipientDid: recipientSigner.getDid(),
        handover: opts.handover ?? null,
        validFrom: isoSeconds(opts.acknowledgedAt ?? new Date()),
      },
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify a HandoverAcknowledgement bound to its issuer, who must be its subject
 * and the recipient `handover` names, and bound to `handover` by its proof
 * value. Returns { ok, subject }. The rules run in the core.
 */
export function verifyHandoverAck(
  ack: Obj,
  recipientKeys: Keys,
  opts: { handover: Obj; now?: Date | string } & PostQuantumCheck
): { ok: boolean; subject?: Obj } {
  if (!isObj(opts?.handover)) return { ok: false };
  return subjectResult(
    mapCall('verify_handover_ack', ack, recipientKeys, { handover: opts.handover, now: opts.now }, opts)
  );
}

// ---- Swarm membership and collective action (port of swarm.py) --------------

export const SWARM_MEMBERSHIP_TYPE = 'SwarmMembershipCredential';
export const COLLECTIVE_ACTION_TYPE = 'CollectiveActionAttestation';

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;

/** Sign a SwarmMembershipCredential: the coordinator admits `robotDid` to `swarmId` (laid out by the core). */
export async function buildSwarmMembership(
  coordinatorSigner: Signer,
  opts: { swarmId: string; robotDid: string; role?: string; validFrom?: Date; validSeconds?: number } & PostQuantumSigning
): Promise<Obj> {
  const issued = opts.validFrom ?? new Date();
  return signedBuild(
    'build_swarm_membership',
    coordinatorSigner,
    {
      params: defined({
        coordinatorDid: coordinatorSigner.getDid(),
        swarmId: opts.swarmId,
        robotDid: opts.robotDid,
        role: opts.role,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify a SwarmMembershipCredential bound to the coordinator, with non-empty
 * swarmId and id, and (when given) for `swarmId` and issued by
 * `coordinatorDid`. Returns { ok, subject }. The rules run in the core.
 */
export function verifySwarmMembership(
  credential: Obj,
  coordinatorKeys: Keys,
  opts: { swarmId?: string; coordinatorDid?: string; now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; subject?: Obj } {
  return subjectResult(
    mapCall('verify_swarm_membership', credential, coordinatorKeys, {
      swarmId: opts.swarmId,
      coordinatorDid: opts.coordinatorDid,
      now: opts.now,
    }, opts)
  );
}

/** Sign a CollectiveActionAttestation for a swarm (laid out by the core). */
export async function buildCollectiveAction(
  coordinatorSigner: Signer,
  opts: { swarmId: string; action: string; participants: string[]; actionAt?: Date; validSeconds?: number } & PostQuantumSigning
): Promise<Obj> {
  const issued = opts.actionAt ?? new Date();
  return signedBuild(
    'build_collective_action',
    coordinatorSigner,
    {
      params: defined({
        coordinatorDid: coordinatorSigner.getDid(),
        swarmId: opts.swarmId,
        action: opts.action,
        participants: opts.participants,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify a CollectiveActionAttestation bound to the coordinator, with a swarm,
 * an action and non-empty participants; with `memberships`, every participant
 * must hold a membership in that swarm from the same coordinator, valid when
 * the action was taken. Returns { ok, unverified }. The rules run in the core.
 */
export function verifyCollectiveAction(
  credential: Obj,
  coordinatorKeys: Keys,
  opts: { memberships?: Obj[] | null; now?: Date | string; coordinatorDid?: string } & PostQuantumCheck = {}
): { ok: boolean; unverified: string[] } {
  const memberships = opts.memberships ?? undefined;
  const r = mapCall<{ ok: boolean; unverified: string[] }>(
    'verify_collective_action',
    credential,
    coordinatorKeys,
    { memberships, coordinatorDid: opts.coordinatorDid, now: opts.now },
    opts,
    memberships ?? []
  );
  return r ?? { ok: false, unverified: [] };
}

// ---- Teleoperation control handoff (port of teleop.py) ----------------------

export const CONTROL_HANDOFF_TYPE = 'ControlHandoffCredential';
/** Control modes an interoperable verifier accepts. */
export const CONTROL_MODES = new Set(['autonomous', 'teleoperated', 'shared']);

/** Sign a ControlHandoffCredential by the controller taking over (laid out by the core). */
export async function buildControlHandoff(
  receiverSigner: Signer,
  opts: {
    robotDid: string;
    fromController: string;
    mode: string;
    handoffAt?: Date;
    validSeconds?: number;
    prevHandoffId?: string;
    credentialId?: string;
  } & PostQuantumSigning
): Promise<Obj> {
  const issued = opts.handoffAt ?? new Date();
  return signedBuild(
    'build_control_handoff',
    receiverSigner,
    {
      params: defined({
        robotDid: opts.robotDid,
        fromController: opts.fromController,
        toController: receiverSigner.getDid(),
        mode: opts.mode,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
        prevHandoffId: opts.prevHandoffId,
        credentialId: opts.credentialId ?? `urn:uuid:${crypto.randomUUID()}`,
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify a ControlHandoffCredential: signed by the controller taking over (the
 * issuer is `toController`), a known mode, and (when given) for `robotDid`.
 * Returns { ok, subject }. The rules run in the core.
 */
export function verifyControlHandoff(
  credential: Obj,
  receiverKeys: Keys,
  opts: { robotDid?: string; now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; subject?: Obj } {
  return subjectResult(
    mapCall('verify_control_handoff', credential, receiverKeys, { robotDid: opts.robotDid, now: opts.now }, opts)
  );
}

/**
 * Verify a robot's control chain from `originController`: each handoff verifies
 * (each earlier one at the moment the next began), passes control from the
 * controller before, names the previous handoff and is dated no earlier.
 * Returns the current controller. The rules run in the core.
 */
export function verifyControlChain(
  handoffs: Obj[],
  keys: Keys,
  opts: { robotDid: string; originController?: string; now?: Date | string } & PostQuantumCheck
): { ok: boolean; currentController?: string } {
  if (!opts?.robotDid || !Array.isArray(handoffs)) return { ok: false };
  if (!nonEmpty(opts.originController)) return { ok: false };
  const rule = pqRule(opts);
  try {
    const r = rcall<{ ok: boolean; currentController: string | null }>('verify_control_chain', {
      params: defined({
        handoffs,
        publicKeys: keyMap(keys, handoffs) ?? {},
        robotDid: opts.robotDid,
        originController: opts.originController,
        now: nowArg(opts.now),
      }),
      ...rule,
    });
    return r.ok && typeof r.currentController === 'string'
      ? { ok: true, currentController: r.currentController }
      : { ok: false };
  } catch {
    return { ok: false };
  }
}

/** The controller in charge at protocol time `at` (or null). Computed by the core. */
export function controllerAt(handoffs: Obj[], at: string): string | null {
  if (!Array.isArray(handoffs)) return null;
  try {
    return rcall<{ controller: string | null }>('controller_at', { params: { handoffs, at } }).controller;
  } catch {
    return null;
  }
}

/**
 * Check that each handoff takes control from the controller the one before
 * gave it to; every seam is reported as both a gap and an overlap. Checked by
 * the core.
 */
export function checkControlContinuity(handoffs: Obj[]): {
  ok: boolean;
  gaps: Array<{ expected: string; found: string }>;
  overlaps: Array<{ expected: string; found: string }>;
} {
  if (!Array.isArray(handoffs)) return { ok: false, gaps: [], overlaps: [] };
  try {
    return rcall('check_control_continuity', { params: { handoffs } });
  } catch {
    return { ok: false, gaps: [], overlaps: [] };
  }
}
