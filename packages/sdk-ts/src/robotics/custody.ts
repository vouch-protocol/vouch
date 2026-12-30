/**
 * Physical custody handoff (TypeScript): an accountable chain for a task or
 * object across actors.
 *
 * Mirrors `vouch/robotics/custody.py` with byte-identical output. A physical
 * task or object passes across a chain of actors, human and robot: a person
 * picks an item, hands it to a robot, that robot hands it to another robot,
 * which places it. Each handoff is a signed custody transition, so a
 * physical-world incident (damage, loss, mis-delivery) traces to the exact hop
 * and the actor responsible.
 *
 * A custody handoff credential records that a receiving actor accepted custody
 * of a task or object from a releasing actor, signed by the receiver. Linking
 * each handoff to the previous forms a chain a verifier walks to establish who
 * held the task at any time. A condition attested at each handoff lets a
 * physical state change be localized to the specific hop whose holder was
 * responsible.
 *
 * This is the open layer: signed handoff credentials, chain verification, a
 * holder-at-time helper, and software condition localization. Managed logistics
 * custody orchestration and fleet-scale tracking are out of scope for the open
 * layer.
 */

import * as crypto from 'crypto';

import type { Signer } from '../signer';

import { RoboticsError } from './identity';
import {
  defined,
  isoSeconds,
  keyMap,
  nowArg,
  paramsVerify,
  rcall,
  signedBuild,
  untilOf,
  wrapAs,
} from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import { type Keys } from './verify';

export const CUSTODY_HANDOFF_TYPE = 'CustodyHandoffCredential';

function nonEmpty(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0;
}

// ---------------------------------------------------------------------------
// Handoff credential + custody chain
// ---------------------------------------------------------------------------

/** The releasing actor's signed release of a task. */
export const CUSTODY_RELEASE_TYPE = 'CustodyReleaseCredential';

/** Build the releasing actor's signed release of a task to `toActor` (laid out by the core). */
export async function buildRelease(
  releaserSigner: Signer,
  opts: { taskId: string; toActor: string; releasedAt?: Date } & PostQuantumSigning
): Promise<Record<string, unknown>> {
  return signedBuild(
    'build_release',
    releaserSigner,
    {
      params: {
        releaserDid: releaserSigner.getDid(),
        taskId: opts.taskId,
        toActor: opts.toActor,
        releasedAt: isoSeconds(opts.releasedAt ?? new Date()),
      },
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

export interface BuildHandoffOptions extends PostQuantumSigning {
  taskId: string;
  fromActor: string;
  toActor: string;
  condition?: string;
  handoffAt?: Date;
  validSeconds?: number;
  /** The releasing actor's signed {@link buildRelease} (a chain verifier requires it). */
  release?: Record<string, unknown>;
  /** The previous handoff's `id`. */
  prevHandoffId?: string;
  /** This handoff's `id`; a urn:uuid is generated when omitted. */
  credentialId?: string;
}

/** Build a CustodyHandoff signed by the receiving actor (laid out by the core). */
export async function buildHandoff(
  receiverSigner: Signer,
  opts: BuildHandoffOptions
): Promise<Record<string, unknown>> {
  const issued = opts.handoffAt ?? new Date();
  return signedBuild(
    'build_handoff',
    receiverSigner,
    {
      params: defined({
        taskId: opts.taskId,
        fromActor: opts.fromActor,
        toActor: opts.toActor,
        condition: opts.condition,
        handoffAt: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
        release: opts.release,
        prevHandoffId: opts.prevHandoffId,
        credentialId: opts.credentialId ?? `urn:uuid:${crypto.randomUUID()}`,
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

export interface VerifyHandoffOptions extends PostQuantumCheck {
  /** When given, the handoff must be for this task. */
  taskId?: string;
  /** Key source for the releasing actor; giving one requires the release. */
  releaserKeys?: Keys;
  /** Require the releasing actor's signed release. */
  requireRelease?: boolean;
  now?: Date | string;
  /**
   * The releasing actor the caller expects. The release must be signed by it;
   * with no releaser key a did:key releaser verifies only when this names it.
   */
  fromActor?: string;
  /**
   * The receiver the caller expects. With no receiver key, a did:key receiver
   * verifies only when it is this DID or (with `fromActor`) the receiver the
   * pinned releaser's verified release names.
   */
  toActor?: string;
}

/**
 * Verify a CustodyHandoff signed by the receiving actor (the issuer is
 * `toActor`), validFrom present and current at `now`, with a task, both actors
 * and (when given) the task id. With `requireRelease`, `releaserKeys` or
 * `fromActor`, the releasing actor's signed release must be present, signed
 * by `fromActor` and name the same task and receiver. Returns { ok, subject }.
 * The rules run in the core.
 */
export function verifyHandoff(
  credential: Record<string, unknown>,
  receiverKeys: Keys,
  opts: VerifyHandoffOptions = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const releaserKeys = opts.releaserKeys !== undefined ? opts.releaserKeys : receiverKeys;
  const release = (credential?.credentialSubject as Record<string, unknown> | undefined)?.release;
  const needRelease = opts.requireRelease === true || opts.releaserKeys !== undefined || opts.fromActor !== undefined;
  const subject = paramsVerify(
    'verify_handoff_params',
    credential,
    receiverKeys,
    {
      taskId: opts.taskId,
      releaserKeys: needRelease ? keyMap(releaserKeys, [release], [opts.fromActor]) : undefined,
      requireRelease: needRelease,
      fromActor: opts.fromActor,
    },
    opts,
    opts.toActor
  );
  return subject ? { ok: true, subject } : { ok: false };
}

export interface VerifyHandoffChainOptions extends PostQuantumCheck {
  /** Required: the chain must be for this task. */
  taskId: string;
  /** Required: the first holder. Without it the chain proves nothing. */
  originActor?: string;
  requireRelease?: boolean;
  now?: Date | string;
}

/**
 * Verify a task's chain of custody from `originActor`: each handoff verifies
 * (each earlier one at the moment the next began), is received by the next
 * actor from the one before, names the previous handoff and is dated no
 * earlier; with `requireRelease`, every releasing actor's signed release must
 * be present. Returns the current holder. The rules run in the core.
 */
export function verifyHandoffChain(
  handoffs: Array<Record<string, unknown>>,
  publicKeys: Keys,
  opts: VerifyHandoffChainOptions
): { ok: boolean; currentHolder?: string } {
  if (!opts || !nonEmpty(opts.taskId) || !Array.isArray(handoffs)) return { ok: false };
  if (!nonEmpty(opts.originActor)) return { ok: false };
  const rule = pqRule(opts);
  const releases = handoffs.map((h) => (h?.credentialSubject as Record<string, unknown> | undefined)?.release);
  try {
    const r = rcall<{ ok: boolean; currentHolder: string | null }>('verify_handoff_chain', {
      params: defined({
        handoffs,
        publicKeys: keyMap(publicKeys, [...handoffs, ...releases], [opts.originActor]),
        taskId: opts.taskId,
        originActor: opts.originActor,
        requireRelease: opts.requireRelease === true,
        now: nowArg(opts.now),
      }),
      ...rule,
    });
    return r.ok ? { ok: true, currentHolder: r.currentHolder ?? undefined } : { ok: false };
  } catch {
    return { ok: false };
  }
}

// ---------------------------------------------------------------------------
// Holder-at-time and condition localization
// ---------------------------------------------------------------------------

/** The actor holding the task at protocol time `at` (or null). Computed by the core. */
export function holderAt(
  handoffs: Array<Record<string, unknown>>,
  at: string
): string | null {
  try {
    return rcall<{ holder: string | null }>('holder_at', { params: { handoffs, at } }).holder;
  } catch {
    return null;
  }
}

export interface ConditionChange {
  responsibleHolder: string | null;
  fromCondition: string;
  toCondition: string;
}

/**
 * The first attested condition change in a chain, with the holder responsible
 * (the one who held the item while it changed), or null. Computed by the core.
 */
export function locateConditionChange(
  handoffs: Array<Record<string, unknown>>
): ConditionChange | null {
  return rcall<{ change: ConditionChange | null }>('locate_condition_change', { params: { handoffs } }).change;
}
