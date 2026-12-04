/**
 * Operating-domain (ODD) conformance and robot-to-human handover, TypeScript.
 *
 * Port of the Python reference `vouch/robotics/odd.py` and `handover.py`. An
 * operator certifies a robot's operating domain (zones, a speed cap, `max*` /
 * `min*` condition bounds, time windows); the robot self-signs what it observed
 * over an interval and whether that stayed inside, and a verifier recomputes
 * the verdict against the certified domain. A human handover credential records
 * the force and speed when the robot released an object to a person and
 * whether that stayed in the near-human envelope; the recipient signs an
 * acknowledgement bound to that handover by its proof value.
 */

import * as crypto from 'crypto';

import type { Signer } from '../signer';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import { parseHm, parseWindows, parseZones, scopeProblems, validCap } from './capability';
import { RoboticsError } from './identity';
import { type Keys, finiteNumber, selfAttested, timeNs, verifyBound, verifyRoboticsCredential } from './verify';
import { lifetimeMs } from '../lifetime';

export const OPERATING_DOMAIN_TYPE = 'OperatingDomainCredential';
export const ODD_CONFORMANCE_TYPE = 'ODDConformanceAttestation';
export const HUMAN_HANDOVER_TYPE = 'HumanHandoverCredential';
export const HANDOVER_ACK_TYPE = 'HandoverAcknowledgement';

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const iso = (d: Date): string => d.toISOString().replace(/\.\d{3}Z$/, 'Z');

async function signWindowed(
  signer: Signer,
  credType: string,
  subject: Obj,
  validFrom?: Date,
  validSeconds?: number
): Promise<Obj> {
  const issued = validFrom ?? new Date();
  const credential: Obj = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', credType],
    issuer: signer.getDid(),
    validFrom: iso(issued),
    credentialSubject: subject,
  };
  if (validSeconds !== undefined) credential.validUntil = iso(new Date(issued.getTime() + lifetimeMs(validSeconds)));
  return signer.attachProof(credential);
}

/** Sign an OperatingDomainCredential: the operator certifies `robotDid` to operate inside `domain`. */
export async function buildOddCredential(
  operatorSigner: Signer,
  opts: { robotDid: string; domain: Obj; validFrom?: Date; validSeconds?: number }
): Promise<Obj> {
  if (!opts.robotDid) throw new RoboticsError('robotDid is required');
  return signWindowed(
    operatorSigner,
    OPERATING_DOMAIN_TYPE,
    { id: opts.robotDid, operatingDomain: opts.domain ?? {} },
    opts.validFrom,
    opts.validSeconds
  );
}

/**
 * Verify an OperatingDomainCredential bound to the operator as issuer, validFrom
 * present and the window current, and (when given) for `robotDid` and from
 * `trustedOperators`. Returns { ok, domain }.
 */
export function verifyOddCredential(
  credential: Obj,
  operatorKeys: Keys,
  opts: { robotDid?: string; trustedOperators?: Set<string>; now?: Date | string } = {}
): { ok: boolean; domain?: Obj } {
  const r = verifyRoboticsCredential(credential, operatorKeys, OPERATING_DOMAIN_TYPE, {
    window: 'from_required',
    now: opts.now,
    trustedIssuers: opts.trustedOperators,
  });
  if (!r.ok) return { ok: false };
  if (opts.robotDid !== undefined && r.subject.id !== opts.robotDid) return { ok: false };
  const d = r.subject.operatingDomain;
  if (d === undefined || d === null) return { ok: true, domain: {} };
  return isObj(d) ? { ok: true, domain: d } : { ok: false };
}

/** The outcome of {@link checkInDomain}: each reason starts with a code and a ":". */
export interface OddResult {
  ok: boolean;
  reasons: string[];
}

/** The domain dimensions {@link checkInDomain} evaluates. Anything else is refused. */
export const ODD_DIMENSIONS: ReadonlySet<string> = new Set(['maxSpeedMps', 'allowedZones', 'conditions', 'timeWindows']);

const present = (o: Obj, k: string): unknown => (o[k] === null ? undefined : o[k]);

/**
 * Check observed operating parameters against a certified domain. Every
 * constrained dimension must be observed; malformed domain or observation
 * values are out of domain; an empty time-window list allows no time; an
 * absent domain dimension is unconstrained. A domain dimension this checker
 * does not know (a misspelt cap, or one it cannot measure) is out of domain
 * (`unknown_dimension`): a limit that is silently ignored limits nothing.
 */
export function checkInDomain(domain: unknown, observed: unknown): OddResult {
  if (!isObj(domain) || !isObj(observed)) {
    return { ok: false, reasons: ['malformed: domain and observed must be objects'] };
  }
  const reasons: string[] = [];
  for (const key of Object.keys(domain).filter((k) => !ODD_DIMENSIONS.has(k)).sort()) {
    reasons.push(`unknown_dimension: ${key}`);
  }
  if ('maxSpeedMps' in domain) {
    const cap = domain.maxSpeedMps;
    const val = present(observed, 'maxSpeedMps');
    if (!validCap(cap)) reasons.push('domain_malformed: maxSpeedMps');
    else if (val === undefined) reasons.push('not_observed: maxSpeedMps');
    else if (!validCap(val)) reasons.push('observed_malformed: maxSpeedMps');
    else if ((val as number) > (cap as number)) reasons.push(`speed_out_of_domain: ${val} > ${cap}`);
  }
  if ('allowedZones' in domain) {
    const allowed = parseZones(domain.allowedZones);
    const zones = present(observed, 'zones');
    if (allowed === null) reasons.push('domain_malformed: allowedZones');
    else if (zones === undefined) reasons.push('not_observed: zones');
    else {
      const seen = parseZones(zones);
      if (seen === null) reasons.push('observed_malformed: zones');
      else {
        const outside = seen.filter((z) => !allowed.includes(z));
        if (outside.length > 0) reasons.push(`zone_out_of_domain: ${JSON.stringify(outside)}`);
      }
    }
  }
  if ('conditions' in domain) {
    const bounds = domain.conditions;
    const seen = observed.conditions;
    if (!isObj(bounds)) reasons.push('domain_malformed: conditions');
    else if (!isObj(seen)) reasons.push('not_observed: conditions');
    else {
      for (const [key, bound] of Object.entries(bounds)) {
        const upper = key.startsWith('max');
        if (!upper && !key.startsWith('min')) {
          reasons.push(`domain_malformed: condition ${JSON.stringify(key)}`);
          continue;
        }
        const b = finiteNumber(bound);
        if (b === null) {
          reasons.push(`domain_malformed: condition ${key}`);
          continue;
        }
        const val = present(seen, key);
        if (val === undefined) reasons.push(`not_observed: condition ${key}`);
        else {
          const x = finiteNumber(val);
          if (x === null) reasons.push(`observed_malformed: condition ${key}`);
          else if (upper && x > b) reasons.push(`condition_out_of_domain: ${key} ${x} > ${b}`);
          else if (!upper && x < b) reasons.push(`condition_out_of_domain: ${key} ${x} < ${b}`);
        }
      }
    }
  }
  if ('timeWindows' in domain) {
    const windows = parseWindows(domain.timeWindows);
    const t = present(observed, 'timeHm');
    if (windows === null) reasons.push('domain_malformed: timeWindows');
    else if (t === undefined) reasons.push('not_observed: timeHm');
    else {
      const m = parseHm(t);
      if (m === null) reasons.push('observed_malformed: timeHm');
      else if (!windows.some(([s, e]) => s <= m && m <= e)) reasons.push(`time_out_of_domain: ${t}`);
    }
  }
  return { ok: reasons.length === 0, reasons };
}

/** Sign an ODDConformanceAttestation: the robot reports `observed` and the in-domain verdict. */
export async function buildOddConformance(
  robotSigner: Signer,
  opts: { domain: Obj; observed: Obj; intervalIndex: number; attestedAt?: Date; validSeconds?: number }
): Promise<Obj> {
  const res = checkInDomain(opts.domain, opts.observed);
  return signWindowed(
    robotSigner,
    ODD_CONFORMANCE_TYPE,
    {
      id: robotSigner.getDid(),
      intervalIndex: opts.intervalIndex,
      observed: { ...opts.observed },
      inDomain: res.ok,
      reasons: res.reasons,
    },
    opts.attestedAt,
    opts.validSeconds
  );
}

/**
 * Verify an ODDConformanceAttestation bound to the robot as issuer and subject,
 * with a boolean inDomain that recomputing {@link checkInDomain} over the
 * attested observations against `domain` (required: the certified domain)
 * reproduces. Returns { ok, subject }.
 */
export function verifyOddConformance(
  credential: Obj,
  robotKeys: Keys,
  opts: { domain: Obj; now?: Date | string }
): { ok: boolean; subject?: Obj } {
  const r = verifyBound(credential, robotKeys, ODD_CONFORMANCE_TYPE, 'from_required', opts.now);
  if (!selfAttested(r)) return { ok: false };
  const claimed = r.subject.inDomain;
  const observed = r.subject.observed;
  if (typeof claimed !== 'boolean' || !isObj(observed) || !isObj(opts.domain)) return { ok: false };
  if (checkInDomain(opts.domain, observed).ok !== claimed) return { ok: false };
  return { ok: true, subject: r.subject };
}

/**
 * True when force and speed fit the near-human envelope of `scope`: the scope
 * well-formed, both finite and non-negative, force within maxForceN, and speed
 * within the lower of maxSpeedNearHumansMps and maxSpeedMps.
 */
export function handoverInEnvelope(forceN: unknown, speedMps: unknown, scope: unknown): boolean {
  if (scopeProblems(scope).length > 0) return false;
  const f = finiteNumber(forceN);
  const s = finiteNumber(speedMps);
  if (f === null || s === null || f < 0 || s < 0) return false;
  const sc = scope as Obj;
  if ('maxForceN' in sc && f > (sc.maxForceN as number)) return false;
  for (const k of ['maxSpeedNearHumansMps', 'maxSpeedMps']) {
    if (k in sc && s > (sc[k] as number)) return false;
  }
  return true;
}

/** Sign a HumanHandoverCredential issued by the robot. */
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
  }
): Promise<Obj> {
  if (!opts.recipient || !opts.objectId) throw new RoboticsError('robotDid, recipient, and objectId are required');
  const subject: Obj = {
    id: robotSigner.getDid(),
    recipient: opts.recipient,
    objectId: opts.objectId,
    envelope: { forceN: opts.forceN, speedMps: opts.speedMps },
  };
  if (opts.scope !== undefined) subject.inEnvelope = handoverInEnvelope(opts.forceN, opts.speedMps, opts.scope);
  return signWindowed(robotSigner, HUMAN_HANDOVER_TYPE, subject, opts.handoverAt, opts.validSeconds);
}

/**
 * Verify a HumanHandoverCredential bound to the robot as issuer and subject,
 * with finite envelope numbers, and, when `scope` is given, recomputing the
 * envelope check reproduces the attested inEnvelope (no verdict must be
 * inside). Returns { ok, subject }.
 */
export function verifyHumanHandover(
  credential: Obj,
  robotKeys: Keys,
  opts: { scope?: Obj | null; now?: Date | string } = {}
): { ok: boolean; subject?: Obj } {
  const r = verifyBound(credential, robotKeys, HUMAN_HANDOVER_TYPE, 'from_required', opts.now);
  if (!selfAttested(r)) return { ok: false };
  const env = r.subject.envelope;
  if (!isObj(env) || finiteNumber(env.forceN) === null || finiteNumber(env.speedMps) === null) return { ok: false };
  if (opts.scope !== undefined && opts.scope !== null) {
    const claimed = r.subject.inEnvelope === undefined ? true : r.subject.inEnvelope;
    if (typeof claimed !== 'boolean') return { ok: false };
    if (handoverInEnvelope(env.forceN, env.speedMps, opts.scope) !== claimed) return { ok: false };
  }
  return { ok: true, subject: r.subject };
}

/** Sign a HandoverAcknowledgement by the recipient, bound to `handover` by its proof value. */
export async function buildHandoverAck(
  recipientSigner: Signer,
  opts: { handover: Obj; acknowledgedAt?: Date }
): Promise<Obj> {
  const proof = opts.handover?.proof;
  const ref = isObj(proof) ? proof.proofValue : undefined;
  if (typeof ref !== 'string' || !ref) throw new RoboticsError('recipientDid and a signed handover are required');
  const hs = isObj(opts.handover.credentialSubject) ? opts.handover.credentialSubject : {};
  return signWindowed(
    recipientSigner,
    HANDOVER_ACK_TYPE,
    { id: recipientSigner.getDid(), handoverRef: ref, objectId: hs.objectId ?? null },
    opts.acknowledgedAt
  );
}

/**
 * Verify a HandoverAcknowledgement bound to its issuer, who must be its subject
 * and the recipient `handover` names, and bound to `handover` by its proof
 * value. Returns { ok, subject }.
 */
export function verifyHandoverAck(
  ack: Obj,
  recipientKeys: Keys,
  opts: { handover: Obj; now?: Date | string }
): { ok: boolean; subject?: Obj } {
  const r = verifyBound(ack, recipientKeys, HANDOVER_ACK_TYPE, 'from_required', opts.now);
  if (!selfAttested(r) || !isObj(opts.handover)) return { ok: false };
  const hs = opts.handover.credentialSubject;
  if (!isObj(hs) || hs.recipient !== r.issuer) return { ok: false };
  const proof = opts.handover.proof;
  const ref = isObj(proof) ? proof.proofValue : undefined;
  if (typeof ref !== 'string' || !ref || r.subject.handoverRef !== ref) return { ok: false };
  return { ok: true, subject: r.subject };
}

// ---- Swarm membership and collective action (port of swarm.py) --------------

export const SWARM_MEMBERSHIP_TYPE = 'SwarmMembershipCredential';
export const COLLECTIVE_ACTION_TYPE = 'CollectiveActionAttestation';

const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.length > 0;

/** Sign a SwarmMembershipCredential: the coordinator admits `robotDid` to `swarmId`. */
export async function buildSwarmMembership(
  coordinatorSigner: Signer,
  opts: { swarmId: string; robotDid: string; role?: string; validFrom?: Date; validSeconds?: number }
): Promise<Obj> {
  if (!opts.swarmId || !opts.robotDid) throw new RoboticsError('swarmId and robotDid are required');
  const subject: Obj = { id: opts.robotDid, swarmId: opts.swarmId };
  if (opts.role !== undefined) subject.role = opts.role;
  return signWindowed(coordinatorSigner, SWARM_MEMBERSHIP_TYPE, subject, opts.validFrom, opts.validSeconds);
}

/**
 * Verify a SwarmMembershipCredential bound to the coordinator, with non-empty
 * swarmId and id, and (when given) for `swarmId` and issued by
 * `coordinatorDid`. Returns { ok, subject }.
 */
export function verifySwarmMembership(
  credential: Obj,
  coordinatorKeys: Keys,
  opts: { swarmId?: string; coordinatorDid?: string; now?: Date | string } = {}
): { ok: boolean; subject?: Obj } {
  // With no coordinator key, a did:key coordinator verifies only when coordinatorDid names it.
  const r = verifyBound(credential, coordinatorKeys, SWARM_MEMBERSHIP_TYPE, 'from_required', opts.now, {
    trustedIssuers: typeof opts.coordinatorDid === 'string' ? [opts.coordinatorDid] : null,
  });
  if (!r.ok || !nonEmpty(r.subject.swarmId) || !nonEmpty(r.subject.id)) return { ok: false };
  if (opts.swarmId !== undefined && r.subject.swarmId !== opts.swarmId) return { ok: false };
  if (opts.coordinatorDid !== undefined && r.issuer !== opts.coordinatorDid) return { ok: false };
  return { ok: true, subject: r.subject };
}

/** Sign a CollectiveActionAttestation: `participants` took `action` together as `swarmId`. */
export async function buildCollectiveAction(
  coordinatorSigner: Signer,
  opts: { swarmId: string; action: string; participants: string[]; actionAt?: Date; validSeconds?: number }
): Promise<Obj> {
  if (!opts.swarmId || !opts.action) throw new RoboticsError('swarmId and action are required');
  if (!opts.participants || opts.participants.length === 0) throw new RoboticsError('participants must be a non-empty list');
  return signWindowed(
    coordinatorSigner,
    COLLECTIVE_ACTION_TYPE,
    { swarmId: opts.swarmId, action: opts.action, participants: [...opts.participants] },
    opts.actionAt,
    opts.validSeconds
  );
}

/**
 * Verify a CollectiveActionAttestation bound to the coordinator, with a swarm
 * id and non-empty participant DIDs. With `memberships`, every participant
 * must hold a membership in the same swarm from the same coordinator that was
 * valid at the action's validFrom. Returns { ok, unverified }.
 */
export function verifyCollectiveAction(
  credential: Obj,
  coordinatorKeys: Keys,
  opts: { memberships?: Obj[] | null; now?: Date | string; coordinatorDid?: string } = {}
): { ok: boolean; unverified: string[] } {
  const r = verifyBound(credential, coordinatorKeys, COLLECTIVE_ACTION_TYPE, 'from_required', opts.now, {
    trustedIssuers: typeof opts.coordinatorDid === 'string' ? [opts.coordinatorDid] : null,
  });
  if (!r.ok) return { ok: false, unverified: [] };
  const swarmId = r.subject.swarmId;
  const participants = r.subject.participants;
  if (!nonEmpty(swarmId) || !Array.isArray(participants) || participants.length === 0 || !participants.every(nonEmpty)) {
    return { ok: false, unverified: [] };
  }
  if (opts.memberships === undefined || opts.memberships === null) return { ok: true, unverified: [] };
  const at = credential.validFrom;
  if (typeof at !== 'string') return { ok: false, unverified: [] };
  const covered = new Set<string>();
  for (const m of opts.memberships) {
    const res = verifySwarmMembership(m, coordinatorKeys, { swarmId, coordinatorDid: r.issuer, now: at });
    if (res.ok && nonEmpty(res.subject!.id)) covered.add(res.subject!.id);
  }
  const unverified = (participants as string[]).filter((p) => !covered.has(p));
  return { ok: unverified.length === 0, unverified };
}

// ---- Teleoperation control handoff (port of teleop.py) ----------------------

export const CONTROL_HANDOFF_TYPE = 'ControlHandoffCredential';
/** Control modes an interoperable verifier accepts. */
export const CONTROL_MODES = new Set(['autonomous', 'teleoperated', 'shared']);

/** Sign a ControlHandoffCredential: the receiving controller takes control of `robotDid` under `mode`. */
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
  }
): Promise<Obj> {
  if (!opts.robotDid || !opts.fromController) throw new RoboticsError('robotDid, fromController, and toController are required');
  if (!CONTROL_MODES.has(opts.mode)) throw new RoboticsError('mode must be one of autonomous, shared, teleoperated');
  const issued = opts.handoffAt ?? new Date();
  const to = receiverSigner.getDid();
  const subject: Obj = { id: opts.robotDid, fromController: opts.fromController, toController: to, mode: opts.mode };
  if (opts.prevHandoffId !== undefined) subject.prevHandoffId = opts.prevHandoffId;
  const credential: Obj = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    id: opts.credentialId ?? `urn:uuid:${crypto.randomUUID()}`,
    type: ['VerifiableCredential', CONTROL_HANDOFF_TYPE],
    issuer: to,
    validFrom: iso(issued),
    credentialSubject: subject,
  };
  if (opts.validSeconds !== undefined) credential.validUntil = iso(new Date(issued.getTime() + lifetimeMs(opts.validSeconds)));
  return receiverSigner.attachProof(credential);
}

/**
 * Verify a control handoff bound to its issuer, who must be toController, with
 * non-empty id / fromController, a known mode, and (when given) for
 * `robotDid`. Returns { ok, subject }.
 */
export function verifyControlHandoff(
  credential: Obj,
  receiverKeys: Keys,
  opts: { robotDid?: string; now?: Date | string } = {}
): { ok: boolean; subject?: Obj } {
  const r = verifyBound(credential, receiverKeys, CONTROL_HANDOFF_TYPE, 'from_required', opts.now);
  if (!r.ok) return { ok: false };
  const s = r.subject;
  if (!nonEmpty(s.id) || !nonEmpty(s.fromController) || s.toController !== r.issuer) return { ok: false };
  if (typeof s.mode !== 'string' || !CONTROL_MODES.has(s.mode)) return { ok: false };
  if (opts.robotDid !== undefined && s.id !== opts.robotDid) return { ok: false };
  return { ok: true, subject: s };
}

/**
 * Verify an ordered list of control handoffs for `robotDid` (prevHandoffId
 * linkage, time order, toController -> next fromController, per-link
 * windows). `originController` is required: with no known first controller,
 * anyone could sign a first link taking control from themselves. Returns
 * { ok, currentController }.
 */
export function verifyControlChain(
  handoffs: Obj[],
  keys: Keys,
  opts: { robotDid: string; originController?: string; now?: Date | string }
): { ok: boolean; currentController?: string } {
  if (!opts?.robotDid || !Array.isArray(handoffs)) return { ok: false };
  if (!nonEmpty(opts.originController)) return { ok: false };
  let expected: string = opts.originController;
  let current = opts.originController;
  let prevId: string | null = null;
  let prevTime: bigint | null = null;
  for (let i = 0; i < handoffs.length; i++) {
    const h = handoffs[i];
    let at: Date | string | undefined = opts.now;
    if (i + 1 < handoffs.length) {
      const next = handoffs[i + 1]?.validFrom;
      if (typeof next !== 'string' || timeNs(next) === null) return { ok: false };
      at = next;
    }
    const res = verifyControlHandoff(h, keys, { robotDid: opts.robotDid, now: at });
    if (!res.ok || !res.subject) return { ok: false };
    if (res.subject.fromController !== expected) return { ok: false };
    const t = timeNs(h.validFrom);
    if (t === null || (prevTime !== null && t < prevTime)) return { ok: false };
    prevTime = t;
    if (i > 0 && (prevId === null || res.subject.prevHandoffId !== prevId)) return { ok: false };
    prevId = nonEmpty(h.id) ? h.id : null;
    current = res.subject.toController as string;
    expected = current;
  }
  return { ok: true, currentController: current };
}

/** The controller in charge at protocol time `at` (null if none yet). */
export function controllerAt(handoffs: Obj[], at: string): string | null {
  const when = timeNs(at);
  if (when === null || !Array.isArray(handoffs)) return null;
  let holder: string | null = null;
  for (const h of handoffs) {
    if (!isObj(h)) continue;
    const s = h.credentialSubject;
    if (!isObj(s)) continue;
    const t = timeNs(h.validFrom);
    if (t !== null && t <= when && typeof s.toController === 'string') holder = s.toController;
  }
  return holder;
}

/** Confirm each later handoff's fromController is the previous toController. */
export function checkControlContinuity(handoffs: Obj[]): {
  ok: boolean;
  gaps: Array<{ expected: string; found: string }>;
  overlaps: Array<{ expected: string; found: string }>;
} {
  const seams: Array<{ expected: string; found: string }> = [];
  if (!Array.isArray(handoffs)) return { ok: false, gaps: [], overlaps: [] };
  let prevTo: string | null = null;
  for (const h of handoffs) {
    const s = isObj(h) ? h.credentialSubject : undefined;
    // A link with no subject object makes the timeline unprovable.
    if (!isObj(s)) return { ok: false, gaps: seams, overlaps: [...seams] };
    const from = typeof s.fromController === 'string' ? s.fromController : null;
    if (prevTo !== null && from !== prevTo) seams.push({ expected: prevTo, found: from ?? '' });
    prevTo = typeof s.toController === 'string' ? s.toController : null;
  }
  return { ok: seams.length === 0, gaps: seams, overlaps: [...seams] };
}
