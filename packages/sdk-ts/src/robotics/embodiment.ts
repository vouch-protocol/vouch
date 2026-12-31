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

import type { RoboticsLimitsSource } from '../core';
import type { Signer } from '../signer';

import { RoboticsError } from './identity';
import {
  defined,
  isoSeconds,
  keyArgs,
  nowArg,
  paramsVerify,
  rcall,
  signedBuild,
  untilOf,
  wrapAs,
} from './core-bridge';
import { type PostQuantumCheck, type PostQuantumSigning, pqRule } from './post-quantum-rule';
import type { Keys } from './verify';

export const EMBODIMENT_TYPE = 'AgentEmbodimentCredential';

// ---------------------------------------------------------------------------
// Embodiment credential + continuity chain
// ---------------------------------------------------------------------------

export interface BuildEmbodimentOptions extends PostQuantumSigning {
  agentDid: string;
  bodyDid: string;
  bodyHardwareRoot: string;
  fromBody?: string;
  embodiedAt?: Date;
  validSeconds?: number;
}

/** Build a signed EmbodimentCredential: the agent says it runs in `bodyDid` (laid out by the core). */
export async function buildEmbodiment(
  agentSigner: Signer,
  opts: BuildEmbodimentOptions
): Promise<Record<string, unknown>> {
  const issued = opts.embodiedAt ?? new Date();
  return signedBuild(
    'build_embodiment',
    agentSigner,
    {
      params: defined({
        agentDid: opts.agentDid,
        body: opts.bodyDid,
        bodyHardwareRoot: opts.bodyHardwareRoot,
        fromBody: opts.fromBody,
        embodiedAt: isoSeconds(issued),
        validUntil: untilOf(issued, opts.validSeconds),
      }),
    },
    wrapAs(RoboticsError),
    opts.postQuantum
  );
}

export interface VerifyEmbodimentOptions extends PostQuantumCheck {
  /** Pins each body DID to its hardware root. */
  bodyHardwareRoots?: Record<string, string>;
  now?: Date | string;
}

/**
 * Verify an EmbodimentCredential: self-attested by the agent, validFrom present
 * and current at `now`, naming a body and its hardware root, and (with
 * `bodyHardwareRoots`) the root pinned for that body. The rules run in the
 * core.
 */
export function verifyEmbodiment(
  credential: Record<string, unknown>,
  agentKeys: Keys,
  opts: VerifyEmbodimentOptions = {}
): { ok: boolean; subject?: Record<string, unknown> } {
  const subject = paramsVerify(
    'verify_embodiment_params',
    credential,
    agentKeys,
    { bodyHardwareRoots: opts.bodyHardwareRoots },
    opts
  );
  return subject ? { ok: true, subject } : { ok: false };
}

export interface VerifyContinuityChainOptions extends PostQuantumCheck {
  originBody?: string;
  bodyHardwareRoots?: Record<string, string>;
  now?: Date | string;
}

/**
 * Verify an agent's continuity chain: every embodiment verifies under the one
 * agent key (each earlier one at the moment the next began), all name the same
 * agent, start no earlier than the one before, chain `fromBody` to the body
 * before, and no two overlap in different bodies. Returns the current body.
 * The rules run in the core.
 */
export function verifyContinuityChain(
  embodiments: Array<Record<string, unknown>>,
  agentKeys: Keys,
  opts: VerifyContinuityChainOptions = {}
): { ok: boolean; currentBody?: string } {
  if (!Array.isArray(embodiments)) return { ok: false };
  if (embodiments.length === 0) return { ok: true, currentBody: opts.originBody };
  const rule = pqRule(opts);
  const k = keyArgs(embodiments[0], agentKeys);
  if (!k) return { ok: false };
  try {
    const r = rcall<{ ok: boolean; currentBody: string | null }>('verify_continuity_chain', {
      params: defined({
        embodiments,
        originBody: opts.originBody,
        agentDid: k.issuerDid,
        bodyHardwareRoots: opts.bodyHardwareRoots,
        now: nowArg(opts.now),
      }),
      agentPublicKey: k.publicKey,
      ...rule,
    });
    return r.ok ? { ok: true, currentBody: r.currentBody ?? undefined } : { ok: false };
  } catch {
    return { ok: false };
  }
}

// ---------------------------------------------------------------------------
// Fork detection (a mind cannot be actively embodied in two bodies at once)
// ---------------------------------------------------------------------------

export interface CheckNoForkConflict {
  bodyA: string;
  bodyB: string;
}

/**
 * Check that no two embodiments place the agent in different bodies with
 * overlapping active windows (an open end runs for ever). A malformed
 * embodiment fails. The core checks the set in one sorted pass.
 */
export function checkNoFork(
  embodiments: Array<Record<string, unknown>>,
  opts: { limits?: RoboticsLimitsSource } = {}
): { ok: boolean; conflict?: CheckNoForkConflict } {
  if (!Array.isArray(embodiments)) return { ok: false };
  try {
    const r = rcall<{ ok: boolean; conflict: CheckNoForkConflict | null }>(
      'check_no_fork',
      { params: { embodiments } },
      opts.limits
    );
    return r.conflict ? { ok: r.ok, conflict: r.conflict } : { ok: r.ok };
  } catch {
    return { ok: false };
  }
}
