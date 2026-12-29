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

import { RoboticsError } from './identity';
import { defined, isoSeconds, nowArg, plainKeyMap, rcall, signedBuild, wrapAs } from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import { issuerSet } from './verify';

export const ACTION_APPROVAL_TYPE = 'PhysicalActionApprovalCredential';
export const APPROVE = 'approve';
export const REJECT = 'reject';
/** An approval's life when the builder is given none: approvals are short-lived. */
export const DEFAULT_APPROVAL_SECONDS = 300;
/** The longest approval life a verifier accepts. */
export const MAX_APPROVAL_SECONDS = 900;

export interface BuildActionApprovalOptions extends PostQuantumSigning {
  actionId: string;
  robotDid: string;
  decision?: string;
  validSeconds?: number;
  validFrom?: Date;
}

/** Build a signed ActionApproval (or rejection) for one action on one robot (checked and laid out by the core). */
export async function buildActionApproval(
  approverSigner: Signer,
  opts: BuildActionApprovalOptions
): Promise<Record<string, unknown>> {
  const issued = opts.validFrom ?? new Date();
  const life = opts.validSeconds ?? DEFAULT_APPROVAL_SECONDS;
  return signedBuild(
    'build_action_approval',
    approverSigner,
    {
      params: defined({
        approverDid: approverSigner.getDid(),
        actionId: opts.actionId,
        robotDid: opts.robotDid,
        decision: opts.decision ?? APPROVE,
        validFrom: isoSeconds(issued),
        validUntil: isoSeconds(new Date(issued.getTime() + life * 1000)),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

export interface VerifyActionAuthorizationOptions extends PostQuantumCheck {
  actionId: string;
  robotDid: string;
  approverKeys: Record<string, crypto.KeyObject | Uint8Array | Record<string, unknown>>;
  threshold: number;
  approverSet?: Set<string> | string[];
  now?: Date | string;
}

/**
 * Decide whether `approvals` authorize the action: at least `threshold`
 * distinct approvers (by DID and by key) whose latest decision for this action
 * and robot is an approval, and no current rejection. Each approval is a
 * self-attested ActionApproval with both bounds, no longer than the maximum
 * approval lifetime. The rules run in the core. Returns `[authorized,
 * approvers]`.
 */
export function verifyActionAuthorization(
  approvals: Array<Record<string, unknown>>,
  opts: VerifyActionAuthorizationOptions
): [boolean, string[]] {
  if (typeof opts.threshold !== 'number' || !Number.isInteger(opts.threshold) || opts.threshold < 1) {
    throw new RoboticsError('threshold must be at least 1');
  }
  const keys = opts.approverKeys;
  if (!keys || typeof keys !== 'object' || Array.isArray(keys) || !Array.isArray(approvals)) return [false, []];
  let members: Set<string> | null = null;
  if (opts.approverSet !== undefined && opts.approverSet !== null) {
    members = issuerSet(opts.approverSet);
    if (members === null) throw new RoboticsError('approverSet must be a set of DIDs');
  }
  try {
    const r = rcall<{ authorized: boolean; approvers: string[] }>('verify_action_authorization', {
      ...pqRule(opts),
      params: defined({
        approvals,
        actionId: opts.actionId,
        robotDid: opts.robotDid,
        approverKeys: plainKeyMap(keys as Record<string, unknown>),
        threshold: opts.threshold,
        approverSet: members ? [...members] : undefined,
        now: nowArg(opts.now),
      }),
    });
    return [r.authorized, r.approvers];
  } catch {
    return [false, []];
  }
}
