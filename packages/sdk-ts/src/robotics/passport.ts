/**
 * Scannable robot passport (Phase 5.6), TypeScript.
 *
 * Mirrors `vouch/robotics/passport.py`. A compact, signed RobotPassport that
 * anyone can scan (QR or NFC) to check a robot's owner, authorized actions,
 * certification, and current standing, offline. The QR/NFC payload is a
 * `vouch-passport:` URI carrying the multibase JCS bytes of the credential, so
 * an offline reader verifies the signature with no network round-trip. The URI
 * encoding is deterministic, so a passport encoded by either language decodes
 * and verifies in the other.
 */

import { coreMessage } from '../core';
import type { Signer } from '../signer';

import { defined, isoSeconds, keyMap, nowArg, rcall, signedBuild, untilOf, wrapAs } from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import { type Keys, issuerSet } from './verify';

export const ROBOT_PASSPORT_TYPE = 'RobotPassport';
export const PASSPORT_URI_SCHEME = 'vouch-passport:';
export const STATUS_ACTIVE = 'active';
export const STATUS_SUSPENDED = 'suspended';
export const STATUS_DECOMMISSIONED = 'decommissioned';

export class PassportError extends Error {}

export interface BuildPassportOptions extends PostQuantumSigning {
  robotDid: string;
  make: string;
  model: string;
  owner: string;
  authorizedActions: string[];
  certification?: string;
  status?: string;
  validSeconds?: number;
  validFrom?: Date;
}

/** Build a signed RobotPassport (laid out by the core). */
export async function buildPassport(
  signer: Signer,
  opts: BuildPassportOptions
): Promise<Record<string, unknown>> {
  const issued = opts.validFrom ?? new Date();
  return signedBuild(
    'build_passport',
    signer,
    {
      params: defined({
        issuerDid: signer.getDid(),
        robotDid: opts.robotDid,
        make: opts.make,
        model: opts.model,
        owner: opts.owner,
        authorizedActions: opts.authorizedActions,
        certification: opts.certification,
        status: opts.status,
        validFrom: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(PassportError),
    opts.postQuantum
  );
}

/** Encode a passport into a compact vouch-passport: URI for a QR or NFC tag. */
/** The compact `vouch-passport:` URI of a passport (encoded by the core). */
export function encodePassport(passport: Record<string, unknown>): string {
  return rcall<string>('encode_passport', { passport });
}

/** Decode a `vouch-passport:` URI back to the passport (decoded by the core). */
export function decodePassport(uri: string): Record<string, unknown> {
  if (typeof uri !== 'string') throw new PassportError(`not a ${PASSPORT_URI_SCHEME} URI`);
  try {
    return rcall<Record<string, unknown>>('decode_passport', { uri });
  } catch (e) {
    throw new PassportError(coreMessage(e));
  }
}

export interface PassportSummary {
  robot?: string;
  make?: string;
  model?: string;
  owner?: string;
  authorizedActions: string[];
  certification?: string;
  status?: string;
  issuer?: string;
}

/**
 * Verify a RobotPassport (an object or a `vouch-passport:` URI): the proof bound
 * to the issuer, validFrom present and current at `now`, the issuer in
 * `trustedIssuers` when given, and well-formed authorizedActions. Returns the
 * summary a scanner shows. The rules run in the core.
 */
export function verifyPassport(
  passport: Record<string, any> | string,
  keys: Keys,
  opts: { now?: Date | string; trustedIssuers?: Set<string> } & PostQuantumCheck = {}
): { ok: boolean; summary?: PassportSummary } {
  let p: Record<string, any>;
  if (typeof passport === 'string') {
    try {
      p = decodePassport(passport);
    } catch {
      return { ok: false };
    }
  } else {
    p = passport;
  }
  let trusted: string[] | undefined;
  if (opts.trustedIssuers !== undefined && opts.trustedIssuers !== null) {
    const t = issuerSet(opts.trustedIssuers);
    if (t === null) return { ok: false };
    trusted = [...t];
  }
  let r: { ok: boolean; summary: Record<string, unknown> | null };
  try {
    r = rcall('verify_passport_summary', {
      ...pqRule(opts),
      params: defined({ passport: p, publicKeys: keyMap(keys, [p]), trustedIssuers: trusted, now: nowArg(opts.now) }),
    });
  } catch {
    return { ok: false };
  }
  if (!r.ok || !r.summary) return { ok: false };
  const summary: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(r.summary)) if (v !== null) summary[k] = v;
  return { ok: true, summary: summary as unknown as PassportSummary };
}
