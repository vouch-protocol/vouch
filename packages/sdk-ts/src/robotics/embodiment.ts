/**
 * Cross-embodiment identity continuity (TypeScript): one accountable agent
 * across robot bodies.
 *
 * Mirrors `vouch/robotics/embodiment.py` with byte-identical output. An AI agent
 * (a "mind": a policy with its own Vouch identity) can run on one robot body
 * today and a different body tomorrow. This makes that continuous and
 * accountable. An embodiment credential binds the agent identity to a specific
 * body (a hardware-rooted robot identity) and that body's hardware root for a
 * period, signed by the agent's own persistent key. Linking each embodiment to
 * the previous forms a continuity chain a verifier walks to confirm the same
 * accountable agent persisted across bodies, re-binding to each body's hardware
 * root as it moved. A fork check confirms the agent was never actively embodied
 * in two bodies at once.
 *
 * This is the inverse of the ownership custody chain: there one body passes
 * between owners; here one mind passes between bodies, and the constant that
 * signs every link is the agent identity itself.
 *
 * This is the open layer: plain signed embodiment credentials, continuity-chain
 * verification, and software fork detection. Managed key custody and fleet-scale
 * migration are out of scope for the open layer.
 */

import type { Signer } from '../signer';
import { VC_CONTEXT_V2, VOUCH_CONTEXT_V1 } from '../vc';

import { RoboticsError } from './identity';
import { type Keys, selfAttested, timeNs, verifyBound } from './verify';
import { lifetimeMs } from '../lifetime';

export const EMBODIMENT_TYPE = 'AgentEmbodimentCredential';

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

// ---------------------------------------------------------------------------
// Embodiment credential + continuity chain
// ---------------------------------------------------------------------------

export interface BuildEmbodimentOptions {
  agentDid: string;
  bodyDid: string;
  bodyHardwareRoot: string;
  fromBody?: string;
  embodiedAt?: Date;
  validSeconds?: number;
}

/**
 * Build a signed embodiment credential: the agent `agentDid` authorizes running
 * on `bodyDid`, re-binding to that body's hardware root `bodyHardwareRoot`.
 * Signed by the agent's own persistent key, so the whole continuity chain is
 * signed by one accountable identity. `fromBody` links this embodiment to the
 * body the agent left, forming the chain. `validSeconds`, when given, bounds the
 * active window (used by fork detection).
 */
export async function buildEmbodiment(
  agentSigner: Signer,
  opts: BuildEmbodimentOptions
): Promise<Record<string, unknown>> {
  if (!opts.agentDid || !opts.bodyDid || !opts.bodyHardwareRoot) {
    throw new RoboticsError('agentDid, bodyDid, and bodyHardwareRoot are required');
  }
  const issued = opts.embodiedAt ?? new Date();
  const subject: Record<string, unknown> = {
    id: opts.agentDid,
    body: opts.bodyDid,
    bodyHardwareRoot: opts.bodyHardwareRoot,
  };
  if (opts.fromBody !== undefined) {
    subject.fromBody = opts.fromBody;
  }

  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', EMBODIMENT_TYPE],
    issuer: opts.agentDid,
    validFrom: iso(issued),
    credentialSubject: subject,
  };
  if (opts.validSeconds !== undefined) {
    credential.validUntil = iso(new Date(issued.getTime() + lifetimeMs(opts.validSeconds)));
  }
  return agentSigner.attachProof(credential);
}

export interface VerifyEmbodimentOptions {
  /** Pins each body DID to its hardware root. */
  bodyHardwareRoots?: Record<string, string>;
  now?: Date | string;
}

/**
 * Verify an embodiment credential: the proof bound to the agent as issuer (a
 * mind authorizes its own embodiment, so the issuer is credentialSubject.id),
 * validFrom present and the window current, and body and bodyHardwareRoot
 * non-empty (and pinned, when `bodyHardwareRoots` is given). Returns
 * { ok, subject }.
 */
export function verifyEmbodiment(
  credential: Record<string, unknown>,
  agentKeys: Keys,
  opts: VerifyEmbodimentOptions = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const r = verifyBound(credential, agentKeys, EMBODIMENT_TYPE, 'from_required', opts.now);
  if (!selfAttested(r)) return { ok: false };
  const body = r.subject.body;
  const root = r.subject.bodyHardwareRoot;
  if (typeof body !== 'string' || !body || typeof root !== 'string' || !root) return { ok: false };
  if (opts.bodyHardwareRoots !== undefined && opts.bodyHardwareRoots[body] !== root) {
    return { ok: false };
  }
  return { ok: true, subject: r.subject };
}

export interface VerifyContinuityChainOptions {
  originBody?: string;
  bodyHardwareRoots?: Record<string, string>;
  now?: Date | string;
}

/**
 * Verify an ordered list of embodiment credentials forms a valid continuity
 * chain: every link verifies under the same agent (the persistent mind), each
 * link's `fromBody` matches the previous link's `body`, and (when given) the
 * first `fromBody` is `originBody`. Links start in order; each earlier link
 * must still have been valid when the next one started, and the last link at
 * `now`. The verified links are then checked for forks. Returns
 * { ok, currentBody }.
 */
export function verifyContinuityChain(
  embodiments: Array<Record<string, unknown>>,
  agentKeys: Keys,
  opts: VerifyContinuityChainOptions = {}
): { ok: boolean; currentBody?: string } {
  let expectedFrom = opts.originBody;
  let currentBody: string | undefined = opts.originBody;
  let agent: string | undefined;
  let prevStart: bigint | null = null;
  for (let i = 0; i < embodiments.length; i++) {
    const embodiment = embodiments[i];
    let at: Date | string | undefined = opts.now;
    if (i + 1 < embodiments.length) {
      const next = embodiments[i + 1].validFrom;
      if (typeof next !== 'string' || timeNs(next) === null) return { ok: false };
      at = next;
    }
    const { ok, subject } = verifyEmbodiment(embodiment, agentKeys, {
      bodyHardwareRoots: opts.bodyHardwareRoots,
      now: at,
    });
    if (!ok || subject === undefined) return { ok: false };
    if (agent === undefined) agent = subject.id as string;
    else if (subject.id !== agent) return { ok: false };
    const t = timeNs(embodiment.validFrom);
    if (t === null || (prevStart !== null && t < prevStart)) return { ok: false };
    prevStart = t;
    if (expectedFrom !== undefined && subject.fromBody !== expectedFrom) return { ok: false };
    currentBody = subject.body as string;
    expectedFrom = currentBody;
  }
  if (!checkNoFork(embodiments).ok) return { ok: false };
  return { ok: true, currentBody };
}

// ---------------------------------------------------------------------------
// Fork detection (a mind cannot be actively embodied in two bodies at once)
// ---------------------------------------------------------------------------

export interface CheckNoForkConflict {
  bodyA: string;
  bodyB: string;
}

/**
 * Half-open intervals [start, end); a missing end is +infinity. A clean handover
 * sets one window's end to the next window's start, which does not overlap.
 */
function overlaps(
  startA: bigint,
  endA: bigint | undefined,
  startB: bigint,
  endB: bigint | undefined
): boolean {
  const aBeforeB = endA !== undefined && endA <= startB;
  const bBeforeA = endB !== undefined && endB <= startA;
  return !(aBeforeB || bBeforeA);
}

/**
 * Confirm no two embodiments place the agent in different bodies with
 * overlapping active windows. Each embodiment is active from `validFrom` to
 * `validUntil` (a missing `validUntil` is treated as open-ended). Two
 * embodiments on different bodies whose windows overlap are a fork. Returns
 * { ok, conflict } where conflict, when present, names the two conflicting
 * bodies.
 */
export function checkNoFork(
  embodiments: Array<Record<string, unknown>>
): { ok: boolean; conflict?: CheckNoForkConflict } {
  const windows: Array<{ body: string; start: bigint; end: bigint | undefined }> = [];
  for (const embodiment of embodiments) {
    const subject = (embodiment.credentialSubject ?? {}) as Record<string, unknown>;
    const body = subject.body;
    const start = timeNs(embodiment.validFrom);
    if (typeof body !== 'string' || !body || start === null) return { ok: false };
    // A present end must be a strict time; only an absent end is open-ended.
    let end: bigint | undefined;
    if (embodiment.validUntil !== undefined) {
      const e = timeNs(embodiment.validUntil);
      if (e === null) return { ok: false };
      end = e;
    }
    windows.push({ body, start, end });
  }

  for (let i = 0; i < windows.length; i++) {
    const wi = windows[i];
    for (let j = i + 1; j < windows.length; j++) {
      const wj = windows[j];
      if (wi.body === wj.body) continue;
      if (overlaps(wi.start, wi.end, wj.start, wj.end)) {
        return { ok: false, conflict: { bodyA: wi.body, bodyB: wj.body } };
      }
    }
  }
  return { ok: true };
}
