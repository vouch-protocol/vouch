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
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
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

export interface BuildPhysicalScopeOptions extends PostQuantumSigning {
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
  }, undefined, opts.postQuantum);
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
  // A member set to undefined goes to the core as null (see rcall), so
  // `{maxForceN: undefined}` is refused the way Python's None is.
  if (!jsonable(scope)) return ['scope_malformed: a value has no JSON form'];
  try {
    return rcall<string[]>('scope_problems', { params: { scope } });
  } catch {
    return ['scope_malformed: a value has no JSON form'];
  }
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
  opts: { subjectDid?: string; now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; scope?: Record<string, unknown> } {
  const rule = pqRule(opts);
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
      ...rule,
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
 * The one reason when the scope credential is refused. These are the core's
 * own words, so every Vouch Protocol SDK gives the same text.
 */
export const SCOPE_NOT_VERIFIED = 'scope credential does not verify';

/** Options for {@link checkSignedPhysicalAction}. */
export interface CheckSignedPhysicalActionOptions extends PostQuantumCheck {
  /** When given, the credential must be about this robot. */
  subjectDid?: string;
  /** The verifier's clock (default: now). */
  now?: Date | string;
}

/**
 * Check a proposed physical action against a signed scope credential.
 *
 * Use this at a border, where the scope comes from someone else. It checks
 * the signature first. Only a scope whose credential verifies is used. It
 * answers what {@link verifyPhysicalScopeCredential} and then
 * {@link checkPhysicalAction} give together, with the credential read once.
 *
 * {@link checkPhysicalAction} is different: it takes a plain scope and checks
 * no signature. Every Vouch Protocol SDK has this function under the same
 * name.
 *
 * An action value that cannot be read gives the same reasons as
 * {@link checkPhysicalAction}. A credential that does not verify gives
 * `ok: false` and the one reason {@link SCOPE_NOT_VERIFIED}.
 *
 * @param credential The signed PhysicalCapabilityScope credential.
 * @param action The action the robot wants to take.
 * @param keys The key of the credential's issuer: a `{did: key}` map, a
 *   resolver, or the bare key of a did:key issuer.
 *
 * @example
 * ```ts
 * import { Signer, buildPhysicalScopeCredential, checkSignedPhysicalAction, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const fleet = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(fleet);
 * const scope = await buildPhysicalScopeCredential(owner, {
 *   subjectDid: 'did:web:arm-7.fleet.example',
 *   maxForceN: 50,
 *   allowedZones: ['bay-2'],
 * });
 * const answer = checkSignedPhysicalAction(scope, { forceN: 40, zone: 'bay-2' }, fleet.publicKeyMultikey, {
 *   mldsaKeys: { [fleet.did]: owner.publicKeyMLDSA() },
 * });
 * console.log(answer.ok); // true
 * ```
 */
export function checkSignedPhysicalAction(
  credential: Record<string, unknown>,
  action: PhysicalAction,
  keys: Keys,
  opts: CheckSignedPhysicalActionOptions = {}
): CheckResult {
  // The action's own values are judged before any scope: the plain check runs
  // against a stand-in scope and only its reasons about the action are kept.
  const own = checkPhysicalAction({ maxForceN: 0 }, action).reasons.filter((x) =>
    x.startsWith('action_malformed:')
  );
  if (own.length > 0) return { ok: false, reasons: own };
  const refused: CheckResult = { ok: false, reasons: [SCOPE_NOT_VERIFIED] };
  const rule = pqRule(opts);
  const k = keyArgs(credential, keys);
  if (!k) return refused;
  let r: { ok?: unknown; reasons?: unknown };
  try {
    r = rcall<{ ok?: unknown; reasons?: unknown }>('check_physical_action', {
      scopeCredential: credential,
      action,
      publicKey: k.publicKey,
      issuerDid: k.issuerDid,
      robotDid: opts?.subjectDid,
      now: nowArg(opts?.now),
      ...rule,
    });
  } catch {
    return refused;
  }
  if (r === null || typeof r !== 'object' || !Array.isArray(r.reasons)) return refused;
  if (r.ok === true) return { ok: true, reasons: [] };
  const reasons = r.reasons.filter((x): x is string => typeof x === 'string');
  return { ok: false, reasons: reasons.length > 0 ? reasons : [SCOPE_NOT_VERIFIED] };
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
