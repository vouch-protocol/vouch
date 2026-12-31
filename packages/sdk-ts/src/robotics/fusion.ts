/**
 * Fused-sensor provenance (TypeScript).
 *
 * Mirrors `vouch/robotics/fusion.py` with byte-identical output. Perception
 * provenance signs individual sensor frames. A robot rarely acts on one frame,
 * though: it fuses many frames, from cameras, lidar, radar, and other sensors,
 * into a single world model, an object set, an occupancy grid, or a pose
 * estimate, and acts on that. This module binds a fused output to the exact set
 * of input frames that produced it and the fusion method that produced it,
 * signed by the robot, so a manipulated fusion result or a silently dropped or
 * substituted input is detectable at the provenance layer.
 *
 * A fused-perception attestation carries the hash of the fused output, an
 * ordered list of the input frame hashes, a digest over those inputs, and a
 * fusion method identifier, signed by the robot. A verifier reproduces the input
 * digest from the listed inputs and, when it holds the raw fused output,
 * reproduces its hash, so the attestation commits to exactly those inputs and
 * that output. Checking each listed input against the robot's signed perception
 * log confirms every fused input traces to a frame the robot actually recorded.
 *
 * The fused output and the frames themselves are not carried here, only their
 * hashes, so the attestation stays small and the raw data can live wherever the
 * deployment keeps it. This is the open layer: the robot signs the binding of a
 * fused output to its inputs in software, reusing the perception frame hashes.
 * Hardware sensor attestation and managed sensor-fusion orchestration are out of
 * scope for the open layer.
 */

import { coreMessage } from '../core';
import type { Signer } from '../signer';

import { RoboticsError } from './identity';
import {
  b64,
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

export const FUSED_PERCEPTION_TYPE = 'FusedPerceptionAttestation';

/** Multibase SHA-256 of a raw fused output (computed by the core). */
export function hashFusedOutput(output: Uint8Array): string {
  if (!(output instanceof Uint8Array) && !Buffer.isBuffer(output)) {
    throw new RoboticsError('output must be bytes');
  }
  return rcall<string>('hash_fused_output', { output: b64(output) });
}

/** Input-digest version 1: SHA-256 over the hashes joined by "\n". */
export const INPUTS_DIGEST_V1 = '1';
/** Input-digest version 2 (the default): SHA-256 over the JCS JSON array. */
export const INPUTS_DIGEST_V2 = '2';

/**
 * The deterministic digest over an ordered list of input frame hashes: version
 * "2" (default) hashes their JCS array, version "1" (legacy) their newline
 * join. Computed by the core.
 */
export function fusionInputsDigest(inputFrameHashes: string[], version: string = INPUTS_DIGEST_V2): string {
  if (!Array.isArray(inputFrameHashes) || inputFrameHashes.length === 0) {
    throw new RoboticsError('inputFrameHashes must be a non-empty list');
  }
  try {
    return rcall<string>('fusion_inputs_digest', { params: { inputFrameHashes, version } });
  } catch (e) {
    throw new RoboticsError(coreMessage(e));
  }
}

export interface BuildFusedAttestationOptions extends PostQuantumSigning {
  robotDid: string;
  fusionMethod: string;
  inputFrameHashes: string[];
  fusedOutput?: Uint8Array;
  fusedOutputHash?: string;
  capturedAt?: Date;
  validSeconds?: number;
  validFrom?: Date;
}

/** Build a signed FusedPerceptionAttestation (checked and laid out by the core). */
export async function buildFusedAttestation(
  signer: Signer,
  opts: BuildFusedAttestationOptions
): Promise<Record<string, unknown>> {
  if (opts.fusedOutput !== undefined && !(opts.fusedOutput instanceof Uint8Array)) {
    throw new RoboticsError('output must be bytes');
  }
  const issued = opts.validFrom ?? new Date();
  return signedBuild(
    'build_fused_attestation',
    signer,
    {
      params: defined({
        robotDid: opts.robotDid,
        fusionMethod: opts.fusionMethod,
        inputFrameHashes: opts.inputFrameHashes,
        fusedOutputMb:
          opts.fusedOutput !== undefined ? 'u' + Buffer.from(opts.fusedOutput).toString('base64url') : undefined,
        fusedOutputHash: opts.fusedOutputHash,
        capturedAt: isoSeconds(opts.capturedAt ?? issued),
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify a FusedPerceptionAttestation: self-attested by the robot, validFrom
 * present and current at `now`, the inputs digest recomputed over the named
 * inputs, and (with `fusedOutput`) the output hashing to the attested value.
 * The rules run in the core.
 */
export function verifyFusedAttestation(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: { fusedOutput?: Uint8Array; now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const k = keyArgs(credential, keys);
  if (!k) return { ok: false };
  if (opts.fusedOutput !== undefined && !(opts.fusedOutput instanceof Uint8Array)) return { ok: false };
  const subject = rverify('verify_fused_attestation', {
    ...pqRule(opts),
    credential,
    publicKey: k.publicKey,
    issuerDid: k.issuerDid,
    fusedOutputMb:
      opts.fusedOutput !== undefined ? 'u' + Buffer.from(opts.fusedOutput).toString('base64url') : undefined,
    now: nowArg(opts.now),
  });
  return subject ? { ok: true, subject } : { ok: false };
}

/**
 * Confirm every input frame the attestation names was recorded in the robot's
 * perception log. Returns `{ok, missing}`. Checked by the core.
 */
export function verifyFusionInputs(
  credential: Record<string, unknown>,
  logEntries: Array<Record<string, unknown>>
): { ok: boolean; missing: string[] } {
  if (!credential || typeof credential !== 'object' || !Array.isArray(logEntries)) {
    return { ok: false, missing: [] };
  }
  try {
    return rcall('verify_fusion_inputs', { params: { credential, logEntries } });
  } catch {
    return { ok: false, missing: [] };
  }
}
