/**
 * Physical capability scope for robots (Phase 5.3), TypeScript.
 *
 * Mirrors `vouch/robotics/capability.py`. Extends capability attenuation to the
 * physical world: max force and speed, a slower speed cap near humans, allowed
 * zones, and shift windows, carried in a signed credential so the bound is
 * cryptographically enforceable. A controller checks a proposed action against
 * the granted scope before actuating, and a delegated scope must attenuate
 * (narrow, never broaden) its parent.
 */

import type { Signer } from '../signer';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import { type Keys, verifyBound } from './verify';
import { lifetimeMs } from '../lifetime';

export const PHYSICAL_SCOPE_TYPE = 'PhysicalCapabilityScope';

export interface PhysicalAction {
  forceN?: number;
  speedMps?: number;
  nearHumans?: boolean;
  zone?: string;
  timeHm?: string; // "HH:MM" local
}

export interface CheckResult {
  ok: boolean;
  reasons: string[];
}

export interface ShiftWindow {
  start: string;
  end: string;
}

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export interface BuildPhysicalScopeOptions {
  subjectDid: string;
  maxForceN?: number;
  maxSpeedMps?: number;
  maxSpeedNearHumansMps?: number;
  allowedZones?: string[];
  shiftWindows?: ShiftWindow[];
  validSeconds?: number;
  validFrom?: Date;
}

/** Build a signed PhysicalCapabilityScope credential. */
export async function buildPhysicalScopeCredential(
  signer: Signer,
  opts: BuildPhysicalScopeOptions
): Promise<Record<string, unknown>> {
  const scope: Record<string, unknown> = {};
  if (opts.maxForceN !== undefined) scope.maxForceN = opts.maxForceN;
  if (opts.maxSpeedMps !== undefined) scope.maxSpeedMps = opts.maxSpeedMps;
  if (opts.maxSpeedNearHumansMps !== undefined) {
    scope.maxSpeedNearHumansMps = opts.maxSpeedNearHumansMps;
  }
  if (opts.allowedZones !== undefined) scope.allowedZones = [...opts.allowedZones];
  if (opts.shiftWindows !== undefined) scope.shiftWindows = opts.shiftWindows.map((w) => ({ ...w }));

  const issued = opts.validFrom ?? new Date();
  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', PHYSICAL_SCOPE_TYPE],
    issuer: signer.getDid(),
    validFrom: iso(issued),
    credentialSubject: { id: opts.subjectDid, physicalScope: scope },
  };
  if (opts.validSeconds !== undefined) {
    credential.validUntil = iso(new Date(issued.getTime() + lifetimeMs(opts.validSeconds)));
  }
  return signer.attachProof(credential);
}

/** The numeric caps a physical scope may set. */
export const CAP_KEYS = ['maxForceN', 'maxSpeedMps', 'maxSpeedNearHumansMps'] as const;
/** Every dimension a physical scope may set. */
export const SCOPE_KEYS = [...CAP_KEYS, 'allowedZones', 'shiftWindows'] as const;

const HM = /^([01][0-9]|2[0-3]):([0-5][0-9])$/;

/** Minutes since midnight for a strict "HH:MM" string (00:00-23:59), else null. */
export function parseHm(value: unknown): number | null {
  if (typeof value !== 'string') return null;
  const m = HM.exec(value);
  return m ? Number(m[1]) * 60 + Number(m[2]) : null;
}

/** A usable physical cap: a finite, non-negative number (never a boolean). */
export function validCap(v: unknown): boolean {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

/** [start, end] minutes of a {start, end} window with start <= end, else null. */
export function parseWindow(w: unknown): [number, number] | null {
  if (w === null || typeof w !== 'object' || Array.isArray(w)) return null;
  const o = w as Record<string, unknown>;
  const start = parseHm(o.start);
  const end = parseHm(o.end);
  return start !== null && end !== null && start <= end ? [start, end] : null;
}

/** Every window of a list, or null if the list or any window is malformed. */
export function parseWindows(v: unknown): Array<[number, number]> | null {
  if (!Array.isArray(v)) return null;
  const out: Array<[number, number]> = [];
  for (const w of v) {
    const p = parseWindow(w);
    if (p === null) return null;
    out.push(p);
  }
  return out;
}

/** The zone ids of a list of strings, or null if malformed. */
export function parseZones(v: unknown): string[] | null {
  return Array.isArray(v) && v.every((z) => typeof z === 'string') ? (v as string[]) : null;
}

function own(o: Record<string, unknown>, k: string): boolean {
  return Object.prototype.hasOwnProperty.call(o, k);
}

/** Reasons the scope itself cannot be read; empty when every set dimension is well-formed. */
export function scopeProblems(scope: unknown): string[] {
  if (scope === null || typeof scope !== 'object' || Array.isArray(scope)) {
    return ['scope_malformed: not an object'];
  }
  const o = scope as Record<string, unknown>;
  const problems: string[] = [];
  for (const key of CAP_KEYS) {
    if (own(o, key) && !validCap(o[key])) {
      problems.push(`scope_malformed: ${key} is not a finite non-negative number`);
    }
  }
  if (own(o, 'allowedZones') && parseZones(o.allowedZones) === null) {
    problems.push('scope_malformed: allowedZones is not a list of strings');
  }
  if (own(o, 'shiftWindows') && parseWindows(o.shiftWindows) === null) {
    problems.push('scope_malformed: shiftWindows is not a list of HH:MM windows');
  }
  return problems;
}

/**
 * Verify a PhysicalCapabilityScope credential and return its physicalScope: the
 * proof bound to the issuer, the window at `now` (validFrom required), a
 * well-formed scope with no unknown dimension (a misspelt cap would otherwise
 * limit nothing), and (when given) the subject `subjectDid`.
 */
export function verifyPhysicalScopeCredential(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: { subjectDid?: string; now?: Date | string } = {}
): { ok: boolean; scope?: Record<string, unknown> } {
  const r = verifyBound(credential, keys, PHYSICAL_SCOPE_TYPE, 'from_required', opts.now);
  if (!r.ok) return { ok: false };
  if (opts.subjectDid !== undefined && r.subject.id !== opts.subjectDid) return { ok: false };
  const scope = r.subject.physicalScope;
  if (scope === null || typeof scope !== 'object' || Array.isArray(scope)) return { ok: false };
  const so = scope as Record<string, unknown>;
  if (!Object.keys(so).every((k) => (SCOPE_KEYS as readonly string[]).includes(k))) return { ok: false };
  if (scopeProblems(so).length > 0) return { ok: false };
  return { ok: true, scope: so };
}

/**
 * Check a proposed physical action against a physical scope object, returning ok
 * plus a reason for each violation. A scope dimension that is set but
 * malformed, and an action value that is not a finite non-negative number or
 * not a strict HH:MM, are violations. An empty zone or shift-window list
 * allows nothing. Near humans, the speed cap is the lower of maxSpeedMps and
 * maxSpeedNearHumansMps.
 */
export function checkPhysicalAction(
  scope: Record<string, unknown>,
  action: PhysicalAction
): CheckResult {
  const reasons = scopeProblems(scope);
  if (reasons.length > 0) return { ok: false, reasons };
  for (const [name, v] of [
    ['force_n', action.forceN],
    ['speed_mps', action.speedMps],
  ] as const) {
    if (v !== undefined && v !== null && !(typeof v === 'number' && Number.isFinite(v) && v >= 0)) {
      reasons.push(`action_malformed: ${name} is not a finite non-negative number`);
    }
  }
  if (action.nearHumans !== undefined && typeof action.nearHumans !== 'boolean') {
    reasons.push('action_malformed: near_humans is not a boolean');
  }
  if (reasons.length > 0) return { ok: false, reasons };
  const cap = (k: string): number | undefined => (own(scope, k) ? (scope[k] as number) : undefined);
  const force = action.forceN;
  if (typeof force === 'number') {
    const c = cap('maxForceN');
    if (c !== undefined && force > c) reasons.push(`force_exceeded: ${force}N > ${c}N`);
  }
  const speed = action.speedMps;
  if (typeof speed === 'number') {
    let c = cap('maxSpeedMps');
    if (action.nearHumans === true) {
      const near = cap('maxSpeedNearHumansMps');
      if (near !== undefined) c = c === undefined ? near : Math.min(c, near);
    }
    if (c !== undefined && speed > c) {
      const label = action.nearHumans === true ? 'near_humans ' : '';
      reasons.push(`${label}speed_exceeded: ${speed} m/s > ${c} m/s`);
    }
  }
  if (action.zone !== undefined && action.zone !== null && own(scope, 'allowedZones')) {
    const zones = parseZones(scope.allowedZones) ?? [];
    if (!zones.includes(action.zone)) reasons.push(`zone_not_allowed: ${action.zone}`);
  }
  if (action.timeHm !== undefined && action.timeHm !== null && own(scope, 'shiftWindows')) {
    const t = parseHm(action.timeHm);
    if (t === null) {
      reasons.push(`action_malformed: time_hm ${JSON.stringify(action.timeHm)} is not HH:MM`);
    } else {
      const windows = parseWindows(scope.shiftWindows) ?? [];
      if (!windows.some(([a, b]) => a <= t && t <= b)) reasons.push(`outside_shift_window: ${action.timeHm}`);
    }
  }
  return { ok: reasons.length === 0, reasons };
}

/**
 * Report whether `child` is a valid attenuation of `parent`: never broader on
 * any physical dimension. Both scopes must be well-formed; for every dimension
 * the parent sets, the child must set it too and be no broader (a cap no
 * higher, a NON-EMPTY subset of zones, a NON-EMPTY list of windows each inside
 * some parent window). Leaving a dimension out, or an empty list, is never an
 * attenuation of a parent that limits it.
 */
export function attenuates(
  parent: Record<string, unknown>,
  child: Record<string, unknown>
): boolean {
  if (scopeProblems(parent).length > 0 || scopeProblems(child).length > 0) return false;
  for (const key of CAP_KEYS) {
    if (!own(parent, key)) continue;
    if (!own(child, key) || (child[key] as number) > (parent[key] as number)) return false;
  }
  if (own(parent, 'allowedZones')) {
    const pz = parseZones(parent.allowedZones) ?? [];
    const cz = own(child, 'allowedZones') ? parseZones(child.allowedZones) : null;
    if (!cz || cz.length === 0 || !cz.every((z) => pz.includes(z))) return false;
  }
  if (own(parent, 'shiftWindows')) {
    const pw = parseWindows(parent.shiftWindows) ?? [];
    const cw = own(child, 'shiftWindows') ? parseWindows(child.shiftWindows) : null;
    if (!cw || cw.length === 0) return false;
    for (const [cs, ce] of cw) {
      if (!pw.some(([ps, pe]) => ps <= cs && ce <= pe)) return false;
    }
  }
  return true;
}
