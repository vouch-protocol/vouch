/**
 * Robot wear and degradation attestation (TypeScript).
 *
 * Mirrors `vouch/robotics/wear.py` with byte-identical output. A robot does not
 * stay as capable as it left the factory. Actuators wear, joints develop
 * backlash, sensors drift out of calibration, and error rates creep up. This
 * module lets a robot sign its own degradation state, bound to its identity and
 * hash-linked over time so the history is tamper-evident, and it derives a
 * narrowed physical capability scope from that state, so a worn robot operates
 * inside a tighter, verifiable envelope instead of trusting the static limit it
 * shipped with.
 *
 * A wear attestation carries a normalized wear level (0 for as-new, 1 for fully
 * worn) and optional detailed metrics (actuator wear, calibration drift, cycle
 * count, fault rate), signed by the robot. Linking each attestation to the
 * previous one by its proof forms a chain a verifier walks to see how the robot
 * degraded over its life. `attenuateForWear` derives a physical scope whose
 * numeric caps are scaled down by the wear level, and the result is a valid
 * attenuation of the original scope, so the same attenuation rule the rest of
 * Vouch uses carries the derating.
 *
 * This is the open layer: the robot signs its wear state and derives the
 * narrowed scope credential in software. Firmware-level enforcement of the
 * narrowed envelope and managed predictive-maintenance modeling are out of scope
 * for the open layer.
 */

import type { Signer } from '../signer';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import { scopeProblems } from './capability';
import { RoboticsError } from './identity';
import { type Keys, selfAttested, timeNs, verifyBound } from './verify';
import { lifetimeMs } from '../lifetime';

export const WEAR_ATTESTATION_TYPE = 'RobotWearAttestation';

// Numeric caps that scale down with wear. Zones and shift windows are preserved
// unchanged, so the derived scope stays a valid attenuation of the original.
const DERATED_CAPS = ['maxForceN', 'maxSpeedMps', 'maxSpeedNearHumansMps'];

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export interface BuildWearAttestationOptions {
  robotDid: string;
  wearLevel: number;
  metrics?: Record<string, unknown>;
  prevProof?: string;
  attestedAt?: Date;
  validSeconds?: number;
  validFrom?: Date;
}

/**
 * Build a signed RobotWearAttestation: the robot attests its own degradation as
 * a normalized `wearLevel` in [0, 1], optionally with detailed `metrics`. When
 * `prevProof` is the proof value of the previous attestation, the new
 * attestation links to it, forming a tamper-evident wear history. Signed by the
 * robot.
 */
export async function buildWearAttestation(
  signer: Signer,
  opts: BuildWearAttestationOptions
): Promise<Record<string, unknown>> {
  if (!opts.robotDid) {
    throw new RoboticsError('robotDid is required');
  }
  if (opts.wearLevel < 0.0 || opts.wearLevel > 1.0) {
    throw new RoboticsError('wearLevel must be between 0.0 and 1.0');
  }

  const issued = opts.validFrom ?? new Date();
  const attested = opts.attestedAt ?? issued;
  const subject: Record<string, unknown> = {
    id: opts.robotDid,
    wearLevel: opts.wearLevel,
    attestedAt: iso(attested),
  };
  if (opts.metrics !== undefined) {
    subject.metrics = { ...opts.metrics };
  }
  if (opts.prevProof !== undefined) {
    subject.prevProof = opts.prevProof;
  }

  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', WEAR_ATTESTATION_TYPE],
    issuer: opts.robotDid,
    validFrom: iso(issued),
    credentialSubject: subject,
  };
  if (opts.validSeconds !== undefined) {
    credential.validUntil = iso(new Date(issued.getTime() + lifetimeMs(opts.validSeconds)));
  }
  return signer.attachProof(credential);
}

/**
 * Verify a RobotWearAttestation: the proof bound to the robot as issuer (who
 * must also be credentialSubject.id), validFrom present and the window current
 * at `now`, and a finite wear level in [0, 1]. Returns { ok, subject }.
 */
export function verifyWearAttestation(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: { now?: Date | string } = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const r = verifyBound(credential, keys, WEAR_ATTESTATION_TYPE, 'from_required', opts.now);
  if (!selfAttested(r)) return { ok: false };
  const level = r.subject.wearLevel;
  if (typeof level !== 'number' || !Number.isFinite(level) || level < 0.0 || level > 1.0) {
    return { ok: false };
  }
  return { ok: true, subject: r.subject };
}

/**
 * Verify an ordered wear history: each attestation verifies under the same
 * robot, each one after the first links to the previous by its proof value,
 * and they are in time order. Each earlier attestation must still have been
 * valid when the next was made, and the last at `now`. Returns { ok, latest }.
 */
export function verifyWearChain(
  attestations: Array<Record<string, unknown>>,
  keys: Keys,
  opts: { now?: Date | string } = {}
): { ok: boolean; latest?: Record<string, unknown> } {
  if (!Array.isArray(attestations) || attestations.length === 0) return { ok: false };
  let prevProof: unknown;
  let robot: unknown;
  let prevTime: bigint | null = null;
  let latest: Record<string, unknown> | undefined;
  for (let i = 0; i < attestations.length; i++) {
    const att = attestations[i];
    let at: Date | string | undefined = opts.now;
    if (i + 1 < attestations.length) {
      const next = attestations[i + 1].validFrom;
      if (typeof next !== 'string' || timeNs(next) === null) return { ok: false };
      at = next;
    }
    const res = verifyWearAttestation(att, keys, { now: at });
    if (!res.ok || res.subject === undefined) return { ok: false };
    if (i === 0) robot = res.subject.id;
    else if (res.subject.id !== robot) return { ok: false };
    if (i > 0 && res.subject.prevProof !== prevProof) return { ok: false };
    const t = timeNs(att.validFrom);
    if (t === null || (prevTime !== null && t < prevTime)) return { ok: false };
    prevTime = t;
    const proof = (att.proof ?? {}) as Record<string, unknown>;
    prevProof = proof.proofValue;
    latest = res.subject;
  }
  return { ok: true, latest };
}

/**
 * Derive a physical scope narrowed for the given wear level: each numeric cap is
 * scaled by (1 - wearLevel), and the allowed zones and shift windows are carried
 * through unchanged. The result is a valid attenuation of `scope` (never broader
 * on any dimension), so the same attenuation check the rest of Vouch uses
 * accepts it. A wear level of 0 returns the caps unchanged.
 */
export function attenuateForWear(
  scope: Record<string, unknown>,
  wearLevel: number
): Record<string, unknown> {
  // A real number from 0 to 1 only: a string such as "0.5", null, or NaN is
  // refused (NaN would turn every cap into NaN, which a NaN-unaware check
  // would then ignore).
  if (typeof wearLevel !== 'number' || !(wearLevel >= 0.0 && wearLevel <= 1.0)) {
    throw new RoboticsError('wearLevel must be a number between 0.0 and 1.0');
  }
  const problems = scopeProblems(scope);
  if (problems.length > 0) throw new RoboticsError(problems.join('; '));
  const factor = 1.0 - wearLevel;
  const narrowed: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(scope)) {
    if (DERATED_CAPS.includes(key) && typeof value === 'number') {
      narrowed[key] = value * factor;
    } else if (key === 'allowedZones' && Array.isArray(value)) {
      narrowed[key] = [...value];
    } else if (key === 'shiftWindows' && Array.isArray(value)) {
      // A malformed window is copied as is, so the scope check still refuses it.
      narrowed[key] = value.map((w) =>
        w !== null && typeof w === 'object' && !Array.isArray(w) ? { ...w } : w
      );
    } else {
      narrowed[key] = value;
    }
  }
  return narrowed;
}
