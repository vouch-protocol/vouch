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

import { scopeProblems } from './capability';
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
import type { Keys } from './verify';

export const WEAR_ATTESTATION_TYPE = 'RobotWearAttestation';

export interface BuildWearAttestationOptions extends PostQuantumSigning {
  robotDid: string;
  wearLevel: number;
  metrics?: Record<string, unknown>;
  prevProof?: string;
  attestedAt?: Date;
  validSeconds?: number;
  validFrom?: Date;
  /** A verifier's challenge to echo, so a reading made for one buyer can't be shown to another. */
  challenge?: string;
}

/** Build a signed WearAttestation (checked and laid out by the core). */
export async function buildWearAttestation(
  signer: Signer,
  opts: BuildWearAttestationOptions
): Promise<Record<string, unknown>> {
  const issued = opts.validFrom ?? new Date();
  return signedBuild(
    'build_wear_attestation',
    signer,
    {
      params: defined({
        robotDid: opts.robotDid,
        wearLevel: opts.wearLevel,
        metrics: opts.metrics,
        prevProof: opts.prevProof,
        attestedAt: isoSeconds(opts.attestedAt ?? issued),
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
        challenge: opts.challenge,
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify a WearAttestation: self-attested by the robot, validFrom present and
 * current at `now`, and a wear level from 0 to 1. The rules run in the core.
 */
export function verifyWearAttestation(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: { now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const k = keyArgs(credential, keys);
  if (!k) return { ok: false };
  const subject = rverify('verify_wear_attestation', {
    ...pqRule(opts),
    credential,
    publicKey: k.publicKey,
    issuerDid: k.issuerDid,
    now: nowArg(opts.now),
  });
  return subject ? { ok: true, subject } : { ok: false };
}

/**
 * Verify an ordered wear history: every attestation verifies (each earlier one
 * at the moment the next was made), all about one robot, each naming the
 * previous proof and dated no earlier. Returns the latest subject. The rules
 * run in the core.
 *
 * The history can't be cut short. The first reading must start it (no
 * `prevProof`), or link to `fromProof` when the earlier part is already held.
 * The newest reading must be no older than `maxAgeSeconds` (one day by
 * default) and, when `challenge` is given, carry it.
 */
export function verifyWearChain(
  attestations: Array<Record<string, unknown>>,
  keys: Keys,
  opts: {
    now?: Date | string;
    maxAgeSeconds?: number;
    fromProof?: string;
    challenge?: string;
  } & PostQuantumCheck = {}
): { ok: boolean; latest?: Record<string, unknown> } {
  if (!Array.isArray(attestations) || attestations.length === 0) return { ok: false };
  const k = keyArgs(attestations[0], keys);
  if (!k) return { ok: false };
  try {
    const r = rcall<{ ok: boolean; latest: Record<string, unknown> | null }>('verify_wear_chain', {
      ...pqRule(opts),
      params: defined({
        attestations,
        robotDid: k.issuerDid,
        now: nowArg(opts.now),
        maxAgeSeconds: opts.maxAgeSeconds,
        fromProof: opts.fromProof,
        challenge: opts.challenge,
      }),
      publicKey: k.publicKey,
    });
    return r.ok && r.latest ? { ok: true, latest: r.latest } : { ok: false };
  } catch {
    return { ok: false };
  }
}

/**
 * A physical scope narrowed for a wear level from 0 to 1: every derated cap is
 * multiplied by `1 - wearLevel`. Computed by the core; a malformed scope or
 * wear level throws RoboticsError.
 */
export function attenuateForWear(
  scope: Record<string, unknown>,
  wearLevel: number
): Record<string, unknown> {
  if (typeof wearLevel !== 'number' || !(wearLevel >= 0.0 && wearLevel <= 1.0)) {
    throw new RoboticsError('wearLevel must be a number between 0.0 and 1.0');
  }
  const problems = scopeProblems(scope);
  if (problems.length > 0) throw new RoboticsError(problems.join('; '));
  try {
    return rcall<Record<string, unknown>>('attenuate_for_wear', { params: { scope, wearLevel } });
  } catch (e) {
    throw new RoboticsError(coreMessage(e));
  }
}
