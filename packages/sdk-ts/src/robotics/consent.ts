/**
 * Bystander-consent evidence for robot capture (TypeScript).
 *
 * Mirrors `vouch/robotics/consent.py` with byte-identical output. A robot
 * working in a shared or public space captures people incidentally through its
 * cameras and microphones. This lets the robot record, at capture time, the
 * basis on which a capture was permitted, bound to the specific capture and to
 * the robot's identity, and lets a bystander (or their device) sign a consent
 * token bound to that one capture. Only hashes and a consent basis are stored,
 * never an image or a bystander's identifying data, so the evidence is
 * verifiable without retaining anyone's biometrics.
 *
 * A bystander consent token is signed by the bystander over the hash of the
 * capture and the robot's DID, so it verifies only against the capture it was
 * given for and cannot be replayed to a different recording. A bystander-consent
 * evidence credential is signed by the robot, binding the capture hash to a
 * consent basis (an explicit token, posted notice, a legitimate interest, or a
 * redaction that was applied) and, when the basis is explicit consent, to the
 * tokens that cover it.
 *
 * This is the open layer: the cryptographic binding of a consent basis to a
 * capture, and its verification, holding only hashes. On-device biometric
 * detection and redaction, and managed consent-registry orchestration, are out
 * of scope for the open layer.
 */

import * as crypto from 'crypto';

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
import { type Keys, rawOf } from './verify';

export const CONSENT_EVIDENCE_TYPE = 'BystanderConsentEvidence';
export const CONSENT_TOKEN_TYPE = 'BystanderConsentToken';

// Accepted consent bases. Implementers MAY use additional values, but these are
// the interoperable set a verifier can rely on.
export const CONSENT_BASES: ReadonlySet<string> = new Set([
  'explicit-consent',
  'posted-notice',
  'legitimate-interest',
  'redacted',
]);

/** Multibase SHA-256 of a raw capture (computed by the core). */
export function hashCapture(capture: Uint8Array): string {
  if (!(capture instanceof Uint8Array) && !Buffer.isBuffer(capture)) {
    throw new RoboticsError('capture must be bytes');
  }
  return rcall<string>('hash_capture', { capture: b64(capture) });
}

// ---------------------------------------------------------------------------
// Bystander consent token (signed by the bystander, bound to one capture)
// ---------------------------------------------------------------------------

export interface BuildConsentTokenOptions extends PostQuantumSigning {
  bystanderDid: string;
  captureHash: string;
  robotDid: string;
  scope?: string;
  grantedAt?: Date;
  validSeconds?: number;
}

/** Build a bystander's signed consent token bound to one capture and robot (laid out by the core). */
export async function buildConsentToken(
  bystanderSigner: Signer,
  opts: BuildConsentTokenOptions
): Promise<Record<string, unknown>> {
  const issued = opts.grantedAt ?? new Date();
  return signedBuild(
    'build_consent_token',
    bystanderSigner,
    {
      params: defined({
        bystanderDid: opts.bystanderDid,
        captureHash: opts.captureHash,
        robotDid: opts.robotDid,
        scope: opts.scope,
        grantedAt: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify a bystander consent token: self-attested by the bystander, validFrom
 * present and current at `now`, and bound to this capture and robot. The
 * rules run in the core.
 */
export function verifyConsentToken(
  token: Record<string, unknown>,
  bystanderKeys: Keys,
  opts: { captureHash: string; robotDid: string; now?: Date | string } & PostQuantumCheck
): { ok: boolean; subject?: Record<string, unknown> } {
  const rule = pqRule(opts);
  const k = keyArgs(token, bystanderKeys);
  if (!k) return { ok: false };
  const subject = rverify('verify_consent_token', {
    params: defined({
      token,
      captureHash: opts.captureHash,
      robotDid: opts.robotDid,
      bystanderDid: k.issuerDid,
      now: nowArg(opts.now),
    }),
    bystanderPublicKey: k.publicKey,
    ...rule,
  });
  return subject ? { ok: true, subject } : { ok: false };
}

// ---------------------------------------------------------------------------
// Bystander-consent evidence (signed by the robot)
// ---------------------------------------------------------------------------

export interface BuildConsentEvidenceOptions extends PostQuantumSigning {
  robotDid: string;
  captureHash: string;
  basis: string;
  consentTokens?: Array<Record<string, unknown>>;
  redactionHash?: string;
  attestedAt?: Date;
  validSeconds?: number;
  validFrom?: Date;
}

/** Build the robot's signed bystander-consent evidence (checked and laid out by the core). */
export async function buildConsentEvidence(
  robotSigner: Signer,
  opts: BuildConsentEvidenceOptions
): Promise<Record<string, unknown>> {
  const start = opts.validFrom ?? opts.attestedAt ?? new Date();
  return signedBuild(
    'build_consent_evidence',
    robotSigner,
    {
      params: defined({
        robotDid: opts.robotDid,
        captureHash: opts.captureHash,
        basis: opts.basis,
        consentTokens: opts.consentTokens ?? [],
        redactionHash: opts.redactionHash,
        validFrom: isoSeconds(start),
        validUntil: untilOf(start, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

/**
 * Verify bystander-consent evidence: self-attested by the robot, validFrom
 * present and current at `now`, a known basis and a capture hash (matching
 * `capture` when given); with tokens and bystander keys, every token verifies
 * and is referenced, and an explicit-consent basis needs all its references
 * backed. The rules run in the core.
 */
export function verifyConsentEvidence(
  evidence: Record<string, unknown>,
  robotKeys: Keys,
  opts: {
    capture?: Uint8Array;
    consentTokens?: Array<Record<string, unknown>>;
    bystanderKeys?: Record<string, crypto.KeyObject | Uint8Array>;
    now?: Date | string;
  } & PostQuantumCheck = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const rule = pqRule(opts);
  const k = keyArgs(evidence, robotKeys);
  if (!k) return { ok: false };
  if (opts.capture !== undefined && !(opts.capture instanceof Uint8Array)) return { ok: false };
  let bystanderKeys: Record<string, string> | undefined;
  if (opts.bystanderKeys !== undefined) {
    bystanderKeys = {};
    for (const [did, key] of Object.entries(opts.bystanderKeys)) {
      const raw = rawOf(key);
      if (raw) bystanderKeys[did] = 'u' + Buffer.from(raw).toString('base64url');
    }
  }
  const subject = rverify('verify_consent_evidence', {
    params: defined({
      evidence,
      robotDid: k.issuerDid,
      captureMb: opts.capture !== undefined ? 'u' + Buffer.from(opts.capture).toString('base64url') : undefined,
      consentTokens: opts.consentTokens,
      bystanderKeys,
      now: nowArg(opts.now),
    }),
    robotPublicKey: k.publicKey,
    ...rule,
  });
  return subject ? { ok: true, subject } : { ok: false };
}
