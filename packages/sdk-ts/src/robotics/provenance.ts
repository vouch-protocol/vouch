/**
 * Model-and-config provenance attestation for robots (Phase 5.2), TypeScript.
 *
 * Mirrors `vouch/robotics/provenance.py` with byte-identical output. A
 * ModelProvenanceAttestation is an eddsa-jcs-2022 VC recording the VLA model
 * name, weights hash, safety policy, and a configHash computed over the
 * JCS-canonical config so any verifier reproduces it. Re-signable on an OTA
 * update via `supersedes`, forming a tamper-evident chain.
 */

import * as crypto from 'crypto';

import { canonicalize } from '../jcs';
import type { Signer } from '../signer';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import { type Keys, timeNs, verifyBound } from './verify';
import { lifetimeMs } from '../lifetime';

export const MODEL_PROVENANCE_TYPE = 'ModelProvenanceAttestation';

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** Multibase SHA-256 of the JCS-canonical config object. */
export function configHash(config: Record<string, unknown>): string {
  const digest = crypto.createHash('sha256').update(canonicalize(config)).digest();
  return 'u' + digest.toString('base64url');
}

export interface BuildProvenanceOptions {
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

/** Build a signed ModelProvenanceAttestation for the software on a robot. */
export async function buildProvenanceAttestation(
  signer: Signer,
  opts: BuildProvenanceOptions
): Promise<Record<string, unknown>> {
  const issued = opts.validFrom ?? new Date();
  const vla: Record<string, unknown> = {
    modelName: opts.modelName,
    weightsHash: opts.weightsHash,
    safetyPolicy: opts.safetyPolicy,
  };
  if (opts.version !== undefined) vla.version = opts.version;
  if (opts.config !== undefined) vla.configHash = configHash(opts.config);

  const subject: Record<string, unknown> = { id: opts.robotDid, vla };
  if (opts.supersedes !== undefined) subject.supersedes = opts.supersedes;

  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', MODEL_PROVENANCE_TYPE],
    issuer: signer.getDid(),
    validFrom: iso(issued),
    credentialSubject: subject,
  };
  if (opts.validSeconds !== undefined) {
    credential.validUntil = iso(new Date(issued.getTime() + lifetimeMs(opts.validSeconds)));
  }
  return signer.attachProof(credential);
}

/**
 * Verify a ModelProvenanceAttestation bound to its issuer, with validFrom
 * present and the window current at `now`. When `config` is supplied, also
 * check that its hash matches the recorded configHash.
 */
export function verifyProvenanceAttestation(
  attestation: Record<string, unknown>,
  keys: Keys,
  config?: Record<string, unknown>,
  opts: { now?: Date | string } = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const r = verifyBound(attestation, keys, MODEL_PROVENANCE_TYPE, 'from_required', opts.now);
  if (!r.ok) return { ok: false };
  if (config !== undefined) {
    const vla = (r.subject.vla ?? {}) as Record<string, unknown>;
    if (vla.configHash !== configHash(config)) return { ok: false };
  }
  return { ok: true, subject: r.subject };
}

/**
 * The reference a superseding attestation uses: multibase SHA-256 of the JCS
 * form of the whole signed attestation (proof included).
 */
export function provenanceAttestationId(attestation: Record<string, unknown>): string {
  return 'u' + crypto.createHash('sha256').update(canonicalize(attestation)).digest().toString('base64url');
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
  opts: { robotDid: string; now?: Date | string }
): { ok: boolean; latest?: Record<string, unknown> } {
  if (!Array.isArray(attestations) || attestations.length === 0 || !opts?.robotDid) return { ok: false };
  let prev: Record<string, unknown> | undefined;
  let latest: Record<string, unknown> | undefined;
  for (let i = 0; i < attestations.length; i++) {
    const att = attestations[i];
    let at: Date | string | undefined = opts.now;
    if (i + 1 < attestations.length) {
      const next = attestations[i + 1].validFrom;
      if (typeof next !== 'string' || timeNs(next) === null) return { ok: false };
      at = next;
    }
    const res = verifyProvenanceAttestation(att, keys, undefined, { now: at });
    if (!res.ok || !res.subject || res.subject.id !== opts.robotDid) return { ok: false };
    if (prev !== undefined) {
      if (res.subject.supersedes !== provenanceAttestationId(prev)) return { ok: false };
      if ((timeNs(att.validFrom) as bigint) < (timeNs(prev.validFrom) as bigint)) return { ok: false };
    }
    prev = att;
    latest = res.subject;
  }
  return { ok: true, latest };
}
