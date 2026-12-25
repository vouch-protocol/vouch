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

import { coreMessage, toJsonText } from '../core';

import { defined, isoSeconds, keyArgs, nowArg, rbool, rcall, signedBuild, untilOf } from './core-bridge';
import type { Keys } from './verify';

export const PHYSICAL_SCOPE_TYPE = 'PhysicalCapabilityScope';

export interface PhysicalAction {
  forceN?: number;
  speedMps?: number;
  /** Left out, the action is checked as if a person were near. Send false to say no one is near. */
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

/** Build a signed PhysicalCapabilityScope credential (laid out by the core). */
export async function buildPhysicalScopeCredential(
  signer: Signer,
  opts: BuildPhysicalScopeOptions
): Promise<Record<string, unknown>> {
  const issued = opts.validFrom ?? new Date();
  return signedBuild('build_physical_scope_credential', signer, {
    params: defined({
      issuerDid: signer.getDid(),
      subjectDid: opts.subjectDid,
      maxForceN: opts.maxForceN,
      maxSpeedMps: opts.maxSpeedMps,
      maxSpeedNearHumansMps: opts.maxSpeedNearHumansMps,
      allowedZones: opts.allowedZones,
      shiftWindows: opts.shiftWindows,
      validFrom: isoSeconds(issued),
      validUntil: untilOf(issued, opts.validSeconds),
    }),
  });
}

/** The numeric caps a physical scope may set. */
export const CAP_KEYS = ['maxForceN', 'maxSpeedMps', 'maxSpeedNearHumansMps'] as const;
/** Every dimension a physical scope may set. */
export const SCOPE_KEYS = [...CAP_KEYS, 'allowedZones', 'shiftWindows'] as const;

/** Minutes since midnight for a strict "HH:MM" string (00:00-23:59), else null. The core parses. */
export function parseHm(value: unknown): number | null {
  if (typeof value !== 'string') return null;
  return rcall<number | null>('parse_hm', { params: { value } });
}

/** A usable physical cap: a finite, non-negative number (never a boolean). */
export function validCap(v: unknown): boolean {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

/** [start, end] minutes of a {start, end} window with start <= end, else null. */
export function parseWindow(w: unknown): [number, number] | null {
  if (w === null || typeof w !== 'object' || Array.isArray(w)) return null;
  const o = w as Record<string, unknown>;
  // Any other member is malformed: an extra limit would be skipped if read past.
  if (Object.keys(o).some((k) => k !== 'start' && k !== 'end')) return null;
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

/** True when `v` has a JSON form the core can read. */
/** How deep {@link undefinedAsNull} goes before it gives up. */
const UNDEFINED_AS_NULL_DEPTH = 64;

/**
 * `value` with each object member whose value is undefined sent as null, at
 * every depth. On the way to the core such a member would vanish, so a cap
 * written `{maxForceN: undefined}` would read as "not set". As null, the core
 * reads it the way Python (None) and Go (nil) send it, and refuses it.
 * Anything that is not a plain object or a list is returned as it is.
 * Throws RangeError past 64 levels of nesting.
 */
export function undefinedAsNull(value: unknown, depth = 0): unknown {
  if (value === null || typeof value !== 'object') return value;
  if (depth >= UNDEFINED_AS_NULL_DEPTH) throw new RangeError('the value is nested too deep');
  if (Array.isArray(value)) return value.map((v) => undefinedAsNull(v, depth + 1));
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return value;
  return Object.fromEntries(
    Object.entries(value).map(([k, v]) => [k, v === undefined ? null : undefinedAsNull(v, depth + 1)])
  );
}

function jsonable(v: unknown): boolean {
  try {
    toJsonText(v);
    return true;
  } catch {
    return false;
  }
}

/**
 * Reasons the scope itself cannot be read; empty when the scope is a plain
 * object that sets at least one limit, has only the five scope members, and
 * every set dimension is well-formed. The core checks.
 */
export function scopeProblems(scope: unknown): string[] {
  if (scope === null || typeof scope !== 'object' || Array.isArray(scope)) {
    return ['scope_malformed: not an object'];
  }
  let sent: unknown;
  try {
    sent = undefinedAsNull(scope);
  } catch {
    return ['scope_malformed: a value has no JSON form'];
  }
  if (!jsonable(sent)) return ['scope_malformed: a value has no JSON form'];
  return rcall<string[]>('scope_problems', { params: { scope: sent } });
}

/**
 * Verify a PhysicalCapabilityScope credential and return its physicalScope: the
 * proof bound to the issuer, the window at `now` (validFrom required), a
 * well-formed scope with no unknown dimension (a misspelt cap would otherwise
 * limit nothing), and (when given) the subject `subjectDid`. The rules run in
 * the core.
 */
export function verifyPhysicalScopeCredential(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: { subjectDid?: string; now?: Date | string } = {}
): { ok: boolean; scope?: Record<string, unknown> } {
  const k = keyArgs(credential, keys);
  if (!k) return { ok: false };
  let scope: Record<string, unknown> | null;
  try {
    scope = rcall<Record<string, unknown> | null>('verify_physical_scope_credential', {
      credential,
      publicKey: k.publicKey,
      issuerDid: k.issuerDid,
      subjectDid: opts.subjectDid,
      now: nowArg(opts.now),
    });
  } catch {
    return { ok: false };
  }
  if (scope === null || typeof scope !== 'object' || Array.isArray(scope)) return { ok: false };
  return { ok: true, scope };
}

/**
 * Check a proposed physical action against a physical scope object, returning ok
 * plus a reason for each violation. A scope the check cannot read in full (not
 * a plain object, a member it does not know, no limit at all, or a dimension
 * that is set but malformed) allows nothing, and so does an action value that
 * is not a finite non-negative number or not a strict HH:MM. The action must
 * give every value the scope limits (forceN for maxForceN, speedMps for either
 * speed cap, zone for allowedZones, timeHm for shiftWindows); a value left out
 * is refused as field_missing. Leaving out nearHumans counts as a person near,
 * so the lower near-human speed cap applies. An empty zone or shift-window
 * list allows nothing. Near humans, the speed cap is the lower of maxSpeedMps
 * and maxSpeedNearHumansMps. The rules run in the core.
 */
export function checkPhysicalAction(
  scope: Record<string, unknown>,
  action: PhysicalAction
): CheckResult {
  const problems = scopeProblems(scope);
  if (problems.length > 0) return { ok: false, reasons: problems };
  if (!jsonable(action)) return { ok: false, reasons: ['action_malformed: a value has no JSON form'] };
  try {
    return rcall<CheckResult>('check_physical_action_scope', { scope, action });
  } catch (e) {
    return { ok: false, reasons: [`action_malformed: ${coreMessage(e)}`] };
  }
}

/**
 * Report whether `child` is a valid attenuation of `parent`: never broader on
 * any physical dimension. Both scopes must be well-formed; for every dimension
 * the parent sets, the child must set it too and be no broader (a cap no
 * higher, a NON-EMPTY subset of zones, a NON-EMPTY list of windows each inside
 * some parent window). Leaving a dimension out, or an empty list, is never an
 * attenuation of a parent that limits it. The rule runs in the core.
 */
export function attenuates(
  parent: Record<string, unknown>,
  child: Record<string, unknown>
): boolean {
  if (scopeProblems(parent).length > 0 || scopeProblems(child).length > 0) return false;
  return rbool('attenuates', { parent, child });
}
