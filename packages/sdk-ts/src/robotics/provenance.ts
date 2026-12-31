/**
 * Model-and-config provenance attestation for robots (Phase 5.2), TypeScript.
 *
 * Mirrors `vouch/robotics/provenance.py` with byte-identical output. A
 * ModelProvenanceAttestation is an eddsa-jcs-2022 VC recording the VLA model
 * name, weights hash, safety policy, and a configHash computed over the
 * JCS-canonical config so any verifier reproduces it. Re-signable on an OTA
 * update via `supersedes`, forming a tamper-evident chain.
 */

import type { Signer } from '../signer';

import {
  defined,
  isoSeconds,
  keyArgs,
  keyMap,
  nowArg,
  rcall,
  rverify,
  signedBuild,
  untilOf,
} from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import type { Keys } from './verify';

export const MODEL_PROVENANCE_TYPE = 'ModelProvenanceAttestation';

/** Multibase SHA-256 of the JCS-canonical config object (computed by the core). */
export function configHash(config: Record<string, unknown>): string {
  return rcall<string>('config_hash', { config });
}

export interface BuildProvenanceOptions extends PostQuantumSigning {
  robotDid: string;
  modelName: string;
  weightsHash: string;
  safetyPolicy: string;
  config?: Record<string, unknown>;
  version?: string;
  supersedes?: string;
  validSeconds?: number;
  validFrom?: Date;
}

/** Build a signed ModelProvenanceAttestation for the software on a robot (laid out by the core). */
export async function buildProvenanceAttestation(
  signer: Signer,
  opts: BuildProvenanceOptions
): Promise<Record<string, unknown>> {
  const issued = opts.validFrom ?? new Date();
  return signedBuild('build_provenance_attestation', signer, {
    params: defined({
      issuerDid: signer.getDid(),
      robotDid: opts.robotDid,
      modelName: opts.modelName,
      weightsHash: opts.weightsHash,
      safetyPolicy: opts.safetyPolicy,
      config: opts.config,
      version: opts.version,
      supersedes: opts.supersedes,
      validFrom: isoSeconds(issued),
      validUntil: untilOf(issued, opts.validSeconds),
    }),
  }, undefined, opts.postQuantum);
}

/**
 * Verify a ModelProvenanceAttestation bound to its issuer, with validFrom
 * present and the window current at `now`. When `config` is supplied, also
 * check that its hash matches the recorded configHash. The rules run in the
 * core.
 */
export function verifyProvenanceAttestation(
  attestation: Record<string, unknown>,
  keys: Keys,
  config?: Record<string, unknown>,
  opts: { now?: Date | string } & PostQuantumCheck = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const k = keyArgs(attestation, keys);
  if (!k) return { ok: false };
  const subject = rverify('verify_provenance_attestation', {
    ...pqRule(opts),
    attestation,
    publicKey: k.publicKey,
    issuerDid: k.issuerDid,
    config,
    now: nowArg(opts.now),
  });
  return subject ? { ok: true, subject } : { ok: false };
}

/**
 * The reference a superseding attestation uses: multibase SHA-256 of the JCS
 * form of the whole signed attestation (proof included).
 */
export function provenanceAttestationId(attestation: Record<string, unknown>): string {
  return rcall<string>('provenance_attestation_id', { params: { attestation } });
}

/**
 * Verify an ordered OTA history of provenance attestations for `robotDid`:
 * every attestation verifies and is about `robotDid`; each one after the first
 * names the previous by {@link provenanceAttestationId} as `supersedes` and is
 * dated no earlier. Each earlier attestation must still have been valid when
 * the next was made, and the last at `now`. Returns { ok, latest }.
 */
export function verifyProvenanceChain(
  attestations: Array<Record<string, unknown>>,
  keys: Keys,
  opts: { robotDid: string; now?: Date | string } & PostQuantumCheck
): { ok: boolean; latest?: Record<string, unknown> } {
  if (!Array.isArray(attestations) || attestations.length === 0 || !opts?.robotDid) return { ok: false };
  const latest = rverify('verify_provenance_chain', {
    ...pqRule(opts),
    params: { attestations, publicKeys: keyMap(keys, attestations), robotDid: opts.robotDid, now: nowArg(opts.now) },
  });
  return latest ? { ok: true, latest } : { ok: false };
}
