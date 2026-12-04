/**
 * Physical quorum (TypeScript).
 *
 * Mirrors `vouch/robotics/physical_quorum.py` with byte-identical output. Some
 * physical actions are serious enough that no single authority should be able to
 * order them alone: applying large force near a person, entering a restricted
 * area, an irreversible cut or weld. A physical quorum requires M approvals out
 * of a set of N approvers before the action is authorized. Each approver signs an
 * approval over the same action, and the action is authorized only when at least
 * the threshold number of distinct, valid approvers from the set have approved
 * it.
 *
 * This is the open layer: a plain M-of-N over distinct approvers.
 */

import * as crypto from 'crypto';

import type { Signer } from '../signer';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import { RoboticsError } from './identity';
import { type Keys, issuerSet, rawOf, selfAttested, timeNs, verifyBound } from './verify';

export const ACTION_APPROVAL_TYPE = 'PhysicalActionApprovalCredential';
export const APPROVE = 'approve';
export const REJECT = 'reject';
/** An approval's life when the builder is given none: approvals are short-lived. */
export const DEFAULT_APPROVAL_SECONDS = 300;
/** The longest approval life a verifier accepts. */
export const MAX_APPROVAL_SECONDS = 900;

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export interface BuildActionApprovalOptions {
  actionId: string;
  robotDid: string;
  decision?: string;
  validSeconds?: number;
  validFrom?: Date;
}

/**
 * Build a signed approval (or rejection) by one approver for a specific physical
 * action, identified by `actionId`, that `robotDid` would perform.
 */
export async function buildActionApproval(
  approverSigner: Signer,
  opts: BuildActionApprovalOptions
): Promise<Record<string, unknown>> {
  const decision = opts.decision ?? APPROVE;
  if (decision !== APPROVE && decision !== REJECT) {
    throw new RoboticsError(
      `decision must be '${APPROVE}' or '${REJECT}', got '${decision}'`
    );
  }
  if (!opts.actionId) {
    throw new RoboticsError('actionId is required');
  }

  const issued = opts.validFrom ?? new Date();
  const subject: Record<string, unknown> = {
    id: approverSigner.getDid(),
    actionId: opts.actionId,
    robotDid: opts.robotDid,
    decision,
  };
  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', ACTION_APPROVAL_TYPE],
    issuer: approverSigner.getDid(),
    validFrom: iso(issued),
    credentialSubject: subject,
  };
  // A verifier refuses an approval without validUntil.
  const life = opts.validSeconds ?? DEFAULT_APPROVAL_SECONDS;
  credential.validUntil = iso(new Date(issued.getTime() + life * 1000));
  return approverSigner.attachProof(credential);
}

export interface VerifyActionAuthorizationOptions {
  actionId: string;
  robotDid: string;
  approverKeys: Record<string, crypto.KeyObject | Uint8Array | Record<string, unknown>>;
  threshold: number;
  approverSet?: Set<string> | string[];
  now?: Date | string;
}

function rawKeyOf(k: unknown): string | null {
  const raw = rawOf(k);
  return raw ? Buffer.from(raw).toString('hex') : null;
}

/** The key inside a did:key DID, as hex, or null. */
function didKeyHex(did: string): string | null {
  return did.startsWith('did:key:') ? rawKeyOf(did.slice('did:key:'.length)) : null;
}

/**
 * Verify that a high-consequence physical action is authorized by a quorum.
 *
 * Each approval must verify bound to its approver as issuer (who must also be
 * credentialSubject.id) under the key in `approverKeys`, carry both window
 * bounds with `now` inside and a life no longer than MAX_APPROVAL_SECONDS, and
 * match `actionId` and `robotDid`. When `approverSet` is supplied, the approver
 * must be in it. The approvers must be known: an empty `approverKeys` map
 * verifies nothing unless a non-empty `approverSet` is given, in which case
 * its did:key members verify under the keys inside their DIDs. Only each
 * approver's latest decision counts, and any latest reject vetoes the action.
 * A rejection that verifies but is not yet valid at `now` (clocks drift) is
 * checked at its own validFrom and still vetoes; an early approval never
 * counts. Approvers are counted once per distinct key, so
 * one key under several DIDs counts once. Returns [authorized, sorted list of
 * the counted approving DIDs].
 */
export function verifyActionAuthorization(
  approvals: Array<Record<string, unknown>>,
  opts: VerifyActionAuthorizationOptions
): [boolean, string[]] {
  if (typeof opts.threshold !== 'number' || !Number.isInteger(opts.threshold) || opts.threshold < 1) {
    throw new RoboticsError('threshold must be at least 1');
  }
  const keys = opts.approverKeys as Keys & Record<string, unknown>;
  if (!keys || typeof keys !== 'object' || Array.isArray(keys) || !Array.isArray(approvals)) return [false, []];
  let members: Set<string> | null = null;
  if (opts.approverSet !== undefined && opts.approverSet !== null) {
    members = issuerSet(opts.approverSet);
    if (members === null) throw new RoboticsError('approverSet must be a set of DIDs');
  }
  const latest = new Map<string, { start: bigint; reject: boolean }>();
  for (const approval of approvals) {
    const extra = { trustedIssuers: members };
    let r = verifyBound(approval, keys, ACTION_APPROVAL_TYPE, 'required', opts.now, extra);
    let early = false;
    if (!r.ok && r.reason === 'credential window: not_yet_valid' && approval && typeof approval === 'object') {
      // Re-check everything else at the approval's own start; only a rejection is kept.
      const at = approval.validFrom;
      if (typeof at === 'string') {
        r = verifyBound(approval, keys, ACTION_APPROVAL_TYPE, 'required', at, extra);
        early = true;
      }
    }
    if (!selfAttested(r)) continue;
    if (early && r.subject.decision !== REJECT) continue;
    if (r.subject.actionId !== opts.actionId || r.subject.robotDid !== opts.robotDid) continue;
    let reject: boolean;
    if (r.subject.decision === APPROVE) reject = false;
    else if (r.subject.decision === REJECT) reject = true;
    else continue;
    if (members !== null && !members.has(r.issuer)) continue;
    const start = timeNs(approval.validFrom);
    const end = timeNs(approval.validUntil);
    if (start === null || end === null) continue;
    if (end - start > BigInt(MAX_APPROVAL_SECONDS) * 1_000_000_000n) continue;
    const prev = latest.get(r.issuer);
    if (prev === undefined || start > prev.start || (start === prev.start && reject)) {
      latest.set(r.issuer, { start, reject });
    }
  }
  for (const d of latest.values()) {
    if (d.reject) return [false, []];
  }
  const approvers: string[] = [];
  const seen = new Set<string>();
  for (const did of [...latest.keys()].sort()) {
    const raw = rawKeyOf(keys[did]) ?? didKeyHex(did);
    if (raw === null || seen.has(raw)) continue;
    seen.add(raw);
    approvers.push(did);
  }
  approvers.sort();
  return [approvers.length >= opts.threshold, approvers];
}
