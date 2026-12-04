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

import * as crypto from 'crypto';

import { canonicalize } from '../jcs';
import type { Signer } from '../signer';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import { RoboticsError } from './identity';
import { type Keys, selfAttested, verifyBound } from './verify';
import { lifetimeMs } from '../lifetime';

export const FUSED_PERCEPTION_TYPE = 'FusedPerceptionAttestation';

function mb64(b: Uint8Array): string {
  return 'u' + Buffer.from(b).toString('base64url');
}

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** Return the multibase (base64url) SHA-256 of a raw fused output. */
export function hashFusedOutput(output: Uint8Array): string {
  if (!(output instanceof Uint8Array) && !Buffer.isBuffer(output)) {
    throw new RoboticsError('output must be bytes');
  }
  return mb64(crypto.createHash('sha256').update(Buffer.from(output)).digest());
}

/** Input-digest version 1: SHA-256 over the hashes joined by "\n". */
export const INPUTS_DIGEST_V1 = '1';
/** Input-digest version 2 (the default): SHA-256 over the JCS JSON array. */
export const INPUTS_DIGEST_V2 = '2';

/**
 * Deterministic multibase digest over an ordered list of input frame hashes,
 * version 2 by default. It commits to the exact inputs and their order.
 * Version 1 refuses a hash containing "\n" (two lists could otherwise share a
 * digest).
 */
export function fusionInputsDigest(inputFrameHashes: string[], version: string = INPUTS_DIGEST_V2): string {
  if (!Array.isArray(inputFrameHashes) || inputFrameHashes.length === 0) {
    throw new RoboticsError('inputFrameHashes must be a non-empty list');
  }
  for (const h of inputFrameHashes) {
    if (!h || typeof h !== 'string') {
      throw new RoboticsError('each input frame hash must be a non-empty string');
    }
  }
  if (version === INPUTS_DIGEST_V2) {
    return mb64(crypto.createHash('sha256').update(Buffer.from(canonicalize(inputFrameHashes))).digest());
  }
  if (version === INPUTS_DIGEST_V1) {
    if (inputFrameHashes.some((h) => h.includes('\n'))) {
      throw new RoboticsError('a version 1 input digest cannot carry a hash containing a newline');
    }
    const joined = Buffer.from(inputFrameHashes.join('\n'), 'utf-8');
    return mb64(crypto.createHash('sha256').update(joined).digest());
  }
  throw new RoboticsError(`unknown inputs digest version ${JSON.stringify(version)}`);
}

export interface BuildFusedAttestationOptions {
  robotDid: string;
  fusionMethod: string;
  inputFrameHashes: string[];
  fusedOutput?: Uint8Array;
  fusedOutputHash?: string;
  capturedAt?: Date;
  validSeconds?: number;
  validFrom?: Date;
}

/**
 * Build a signed FusedPerceptionAttestation: the robot attests that a fused
 * output was produced by `fusionMethod` from the frames named in
 * `inputFrameHashes`. Provide either the raw `fusedOutput` (it is hashed) or a
 * precomputed `fusedOutputHash`. The attestation carries a digest over the
 * ordered inputs, so the set of inputs is tamper-evident.
 */
export async function buildFusedAttestation(
  signer: Signer,
  opts: BuildFusedAttestationOptions
): Promise<Record<string, unknown>> {
  if (!opts.robotDid) {
    throw new RoboticsError('robotDid is required');
  }
  if (!opts.fusionMethod) {
    throw new RoboticsError('fusionMethod is required');
  }
  if (!opts.inputFrameHashes || opts.inputFrameHashes.length === 0) {
    throw new RoboticsError('inputFrameHashes must be a non-empty list');
  }
  if (opts.fusedOutput !== undefined && opts.fusedOutputHash !== undefined) {
    throw new RoboticsError('provide either fusedOutput or fusedOutputHash, not both');
  }
  let fusedOutputHash = opts.fusedOutputHash;
  if (opts.fusedOutput !== undefined) {
    fusedOutputHash = hashFusedOutput(opts.fusedOutput);
  }
  if (!fusedOutputHash) {
    throw new RoboticsError('fusedOutput or fusedOutputHash is required');
  }

  const issued = opts.validFrom ?? new Date();
  const captured = opts.capturedAt ?? issued;
  const subject: Record<string, unknown> = {
    id: opts.robotDid,
    fusionMethod: opts.fusionMethod,
    fusedOutputHash,
    inputFrameHashes: [...opts.inputFrameHashes],
    inputsDigest: fusionInputsDigest(opts.inputFrameHashes),
    inputsDigestVersion: INPUTS_DIGEST_V2,
    capturedAt: iso(captured),
  };

  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', FUSED_PERCEPTION_TYPE],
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
 * Verify a FusedPerceptionAttestation: the proof bound to the robot as issuer
 * (who must also be credentialSubject.id), validFrom present and the window
 * current at `now`, the digest over the listed inputs under the stated
 * `inputsDigestVersion` (absent = "1") reproduces `inputsDigest`, and, when the
 * raw `fusedOutput` is supplied, its hash reproduces `fusedOutputHash`.
 * Returns { ok, subject }.
 */
export function verifyFusedAttestation(
  credential: Record<string, unknown>,
  keys: Keys,
  opts: { fusedOutput?: Uint8Array; now?: Date | string } = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const r = verifyBound(credential, keys, FUSED_PERCEPTION_TYPE, 'from_required', opts.now);
  if (!selfAttested(r)) return { ok: false };
  const subject = r.subject;
  const inputs = subject.inputFrameHashes;
  if (
    typeof subject.fusedOutputHash !== 'string' ||
    !subject.fusedOutputHash ||
    !Array.isArray(inputs) ||
    inputs.length === 0 ||
    !inputs.every((x) => typeof x === 'string')
  ) {
    return { ok: false };
  }
  let version = INPUTS_DIGEST_V1;
  if (subject.inputsDigestVersion !== undefined) {
    if (subject.inputsDigestVersion !== INPUTS_DIGEST_V1 && subject.inputsDigestVersion !== INPUTS_DIGEST_V2) {
      return { ok: false };
    }
    version = subject.inputsDigestVersion;
  }
  try {
    if (fusionInputsDigest(inputs as string[], version) !== subject.inputsDigest) return { ok: false };
  } catch (e) {
    if (e instanceof RoboticsError) return { ok: false };
    throw e;
  }
  if (opts.fusedOutput !== undefined) {
    try {
      if (hashFusedOutput(opts.fusedOutput) !== subject.fusedOutputHash) return { ok: false };
    } catch (e) {
      if (e instanceof RoboticsError) return { ok: false };
      throw e;
    }
  }
  return { ok: true, subject };
}

/**
 * Confirm every input frame the attestation names was actually recorded in the
 * robot's perception log. Returns { ok, missing }, where `missing` lists the
 * input frame hashes that do not appear as a recorded frame, so a dropped or
 * substituted fused input is named rather than hidden. A missing or empty input
 * list is malformed and fails closed.
 */
export function verifyFusionInputs(
  credential: Record<string, unknown>,
  logEntries: Array<Record<string, unknown>>
): { ok: boolean; missing: string[] } {
  if (!credential || typeof credential !== 'object' || !Array.isArray(logEntries)) {
    return { ok: false, missing: [] };
  }
  const recorded = new Set<string>();
  for (const e of logEntries) {
    const fh = e && typeof e === 'object' ? e.frameHash : undefined;
    if (typeof fh === 'string' && fh) recorded.add(fh);
  }
  const subject = (credential.credentialSubject ?? {}) as Record<string, unknown>;
  const inputs = subject.inputFrameHashes;
  if (!Array.isArray(inputs) || inputs.length === 0) return { ok: false, missing: [] };
  const missing = inputs
    .filter((h) => !(typeof h === 'string' && recorded.has(h)))
    .map((h) => (typeof h === 'string' ? h : JSON.stringify(h)));
  return { ok: missing.length === 0, missing };
}
