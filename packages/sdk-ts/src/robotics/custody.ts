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
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import { RoboticsError } from './identity';
import { type Keys, timeNs, verifyBound } from './verify';
import { lifetimeMs } from '../lifetime';

export const CUSTODY_HANDOFF_TYPE = 'CustodyHandoffCredential';

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function nonEmpty(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0;
}

// ---------------------------------------------------------------------------
// Handoff credential + custody chain
// ---------------------------------------------------------------------------

/** The releasing actor's signed release of a task. */
export const CUSTODY_RELEASE_TYPE = 'CustodyReleaseCredential';

/**
 * Build a signed custody release by the signer (the releasing actor) of
 * `taskId` to `toActor`, dated `releasedAt` (default now).
 */
export async function buildRelease(
  releaserSigner: Signer,
  opts: { taskId: string; toActor: string; releasedAt?: Date }
): Promise<Record<string, unknown>> {
  if (!opts.taskId || !opts.toActor) throw new RoboticsError('taskId and toActor are required');
  const did = releaserSigner.getDid();
  return releaserSigner.attachProof({
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', CUSTODY_RELEASE_TYPE],
    issuer: did,
    validFrom: iso(opts.releasedAt ?? new Date()),
    credentialSubject: { id: opts.taskId, fromActor: did, toActor: opts.toActor },
  });
}

export interface BuildHandoffOptions {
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

/**
 * Build a signed custody handoff: the receiving actor `toActor` accepts custody
 * of `taskId` from `fromActor`, signed by the receiver (the party taking
 * responsibility). `condition` optionally attests the state of the task or
 * object as received, which lets a later state change be localized to a hop.
 */
export async function buildHandoff(
  receiverSigner: Signer,
  opts: BuildHandoffOptions
): Promise<Record<string, unknown>> {
  if (!opts.taskId || !opts.fromActor || !opts.toActor) {
    throw new RoboticsError('taskId, fromActor, and toActor are required');
  }
  const issued = opts.handoffAt ?? new Date();
  const subject: Record<string, unknown> = {
    id: opts.taskId,
    fromActor: opts.fromActor,
    toActor: opts.toActor,
  };
  if (opts.condition !== undefined) subject.condition = opts.condition;
  if (opts.release !== undefined) subject.release = opts.release;
  if (opts.prevHandoffId !== undefined) subject.prevHandoffId = opts.prevHandoffId;
  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    id: opts.credentialId ?? `urn:uuid:${crypto.randomUUID()}`,
    type: ['VerifiableCredential', CUSTODY_HANDOFF_TYPE],
    issuer: opts.toActor,
    validFrom: iso(issued),
    credentialSubject: subject,
  };
  if (opts.validSeconds !== undefined) {
    credential.validUntil = iso(new Date(issued.getTime() + lifetimeMs(opts.validSeconds)));
  }
  return receiverSigner.attachProof(credential);
}

function releaseOk(
  subject: Record<string, unknown>,
  releaserKeys: Keys,
  now: Date | string | undefined,
  fromActor?: string
): boolean {
  const r = verifyBound(subject.release, releaserKeys, CUSTODY_RELEASE_TYPE, 'from_required', now, {
    issuerDid: fromActor ?? null,
  });
  if (!r.ok) return false;
  return (
    subject.fromActor === r.issuer &&
    r.subject.fromActor === r.issuer &&
    r.subject.id === subject.id &&
    r.subject.toActor === subject.toActor
  );
}

export interface VerifyHandoffOptions {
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
 * Verify a custody handoff: the receiver's proof bound to the issuer, the
 * issuer is the receiving actor (toActor), id / fromActor / toActor are
 * non-empty strings, and the window is current (validFrom required). With
 * options, the task is pinned and the embedded release must be signed by the
 * fromActor and name the same task and receiver. Returns { ok, subject }.
 */
export function verifyHandoff(
  credential: Record<string, unknown>,
  receiverKeys: Keys,
  opts: VerifyHandoffOptions = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const releaserKeys = opts.releaserKeys !== undefined ? opts.releaserKeys : receiverKeys;
  let receiverPin: string | undefined = opts.toActor;
  if (receiverPin === undefined && opts.fromActor !== undefined && credential && typeof credential === 'object') {
    const raw = credential.credentialSubject;
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      const rel = verifyBound((raw as Record<string, unknown>).release, releaserKeys, CUSTODY_RELEASE_TYPE, 'from_required', opts.now, {
        issuerDid: opts.fromActor,
      });
      if (rel.ok && rel.subject.fromActor === rel.issuer && typeof rel.subject.toActor === 'string') {
        receiverPin = rel.subject.toActor;
      }
    }
  }
  const r = verifyBound(credential, receiverKeys, CUSTODY_HANDOFF_TYPE, 'from_required', opts.now, {
    issuerDid: receiverPin ?? null,
  });
  if (!r.ok) return { ok: false };
  const s = r.subject;
  if (!nonEmpty(s.id) || !nonEmpty(s.fromActor) || !nonEmpty(s.toActor)) return { ok: false };
  if (s.toActor !== r.issuer) return { ok: false };
  if (opts.taskId !== undefined && s.id !== opts.taskId) return { ok: false };
  if (opts.fromActor !== undefined && s.fromActor !== opts.fromActor) return { ok: false };
  if (opts.requireRelease || opts.releaserKeys !== undefined || opts.fromActor !== undefined) {
    if (!releaseOk(s, releaserKeys, opts.now, opts.fromActor)) return { ok: false };
  }
  return { ok: true, subject: s };
}

export interface VerifyHandoffChainOptions {
  /** Required: the chain must be for this task. */
  taskId: string;
  /** Required: the first holder. Without it the chain proves nothing. */
  originActor?: string;
  requireRelease?: boolean;
  now?: Date | string;
}

/**
 * Verify an ordered list of handoff credentials forms a valid custody chain for
 * `taskId`: every handoff verifies under its receiver's key and (with
 * `requireRelease`) carries a release signed by its releasing actor (keys for
 * both from `publicKeys`); each toActor matches the next link's fromActor; each
 * link after the first names the previous link's `id` as `prevHandoffId`;
 * links are in time order; and the first fromActor is `originActor`
 * (required: with no known first holder anyone could hand the task from
 * themselves). Each earlier link must still have been valid when the next
 * began, and the last at `now`. Each link's releaser is pinned (the origin,
 * then each toActor), so did:key actors verify under their own keys even when
 * `publicKeys` has no entry for them. Returns { ok, currentHolder }.
 */
export function verifyHandoffChain(
  handoffs: Array<Record<string, unknown>>,
  publicKeys: Keys,
  opts: VerifyHandoffChainOptions
): { ok: boolean; currentHolder?: string } {
  if (!opts || !nonEmpty(opts.taskId) || !Array.isArray(handoffs)) return { ok: false };
  if (!nonEmpty(opts.originActor)) return { ok: false };
  let expectedFrom: string = opts.originActor;
  let currentHolder: string | undefined = opts.originActor;
  let prevId: string | null = null;
  let prevTime: bigint | null = null;
  for (let i = 0; i < handoffs.length; i++) {
    const handoff = handoffs[i];
    let at: Date | string | undefined = opts.now;
    if (i + 1 < handoffs.length) {
      const next = handoffs[i + 1].validFrom;
      if (typeof next !== 'string' || timeNs(next) === null) return { ok: false };
      at = next;
    }
    const { ok, subject } = verifyHandoff(handoff, publicKeys, {
      taskId: opts.taskId,
      releaserKeys: opts.requireRelease ? publicKeys : undefined,
      requireRelease: opts.requireRelease,
      now: at,
      fromActor: opts.requireRelease ? expectedFrom : undefined,
    });
    if (!ok || subject === undefined) return { ok: false };
    if (subject.fromActor !== expectedFrom) return { ok: false };
    const t = timeNs(handoff.validFrom);
    if (t === null || (prevTime !== null && t < prevTime)) return { ok: false };
    prevTime = t;
    if (i > 0 && (prevId === null || subject.prevHandoffId !== prevId)) return { ok: false };
    prevId = nonEmpty(handoff.id) ? handoff.id : null;
    currentHolder = subject.toActor as string;
    expectedFrom = currentHolder;
  }
  return { ok: true, currentHolder };
}

// ---------------------------------------------------------------------------
// Holder-at-time and condition localization
// ---------------------------------------------------------------------------

/**
 * Return the actor holding the task at ISO time `at`: the receiver (toActor) of
 * the most recent handoff whose handoff time is at or before `at`. Returns null
 * if no handoff had occurred yet. `handoffs` is assumed in chain order.
 */
export function holderAt(
  handoffs: Array<Record<string, unknown>>,
  at: string
): string | null {
  const when = timeNs(at);
  if (when === null) return null;
  let holder: string | null = null;
  for (const handoff of handoffs) {
    const start = timeNs(handoff.validFrom);
    const subject = (handoff.credentialSubject ?? {}) as Record<string, unknown>;
    if (start !== null && start <= when) {
      holder = (subject.toActor as string | undefined) ?? null;
    }
  }
  return holder;
}

export interface ConditionChange {
  responsibleHolder: string | null;
  fromCondition: string;
  toCondition: string;
}

/**
 * Find the first hop where the attested condition differs from the previous
 * handoff. The holder responsible for the change is the actor who held the task
 * during it (the previous handoff's receiver). Returns a dict with
 * responsibleHolder, fromCondition, and toCondition, or null if the condition
 * never changed. Handoffs without a condition are skipped for the comparison.
 */
export function locateConditionChange(
  handoffs: Array<Record<string, unknown>>
): ConditionChange | null {
  let prevCondition: string | undefined;
  let prevHolder: string | null = null;
  for (const handoff of handoffs) {
    const subject = (handoff.credentialSubject ?? {}) as Record<string, unknown>;
    const condition = subject.condition;
    if (condition === undefined || condition === null) continue;
    if (prevCondition !== undefined && condition !== prevCondition) {
      return {
        responsibleHolder: prevHolder,
        fromCondition: prevCondition,
        toCondition: condition as string,
      };
    }
    prevCondition = condition as string;
    prevHolder = (subject.toActor as string | undefined) ?? null;
  }
  return null;
}
