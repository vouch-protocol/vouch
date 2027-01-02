/**
 * LivePass checks for a verifier (Specification §11.5).
 *
 * A heartbeat vitals service issues a short-lived LivePass to an agent that
 * keeps proving it is live. A verifier checks the live pass was issued by a
 * vitals service it trusts (one, or M of N), is inside its window, and was not
 * issued by the agent to itself; then that its trust, which decays with
 * time, still reaches what the action needs. The guard (`Guard`) runs these
 * checks itself for every tier that asks for a session.
 *
 * Every rule runs in the Rust core (`./core`), the same code as the Python
 * reference and every other Vouch Protocol SDK.
 */

import { core, coreJson, coreMessage, toJsonText } from './core';
import { requiresPostQuantum } from './pq-defaults';
import { ATTR_DID, ATTR_SESSION_ID, observeSync, showableText, telemetryEnabled } from './telemetry';

/**
 * The vitals services a verifier trusts: `{vitals DID: key}` (a Multikey, a
 * JWK, or null for a did:key, whose key is read from the DID) or a list of
 * did:key DIDs. A single key (a did:key DID or a Multikey) checks a live pass
 * from that vitals service.
 *
 * A live pass has two signatures. Name both keys of a service to check them:
 * `{ ed25519, mldsa }`, for one service or for each DID (`ed25519` may be null
 * for a did:key). The service prints its ML-DSA key with
 * `vouch whoami --mldsa-key`.
 */
export type TrustedVitals = Record<string, string | Record<string, unknown> | null> | string[] | string;

export interface VerifyLivePassOptions {
  /** How many of the vitals services must have signed (default 1). */
  threshold?: number;
  /**
   * `false` checks the Ed25519 signature alone, for a vitals service on an
   * older version. Left out, both signatures are needed.
   */
  requirePostQuantum?: boolean;
  /** The agent's own key (the key its credential verified under). */
  subjectKey?: string;
  /** When to check (default now). */
  now?: Date | string;
  /** Allowed clock drift, 0 to 120 seconds (default 30). */
  clockSkewSeconds?: number;
}

/** `{ok: true, reason: 'live_pass_ok'}`, or the refusal. */
export interface LivePassVerdict {
  ok: boolean;
  reason: string;
}

function nowText(now: Date | string | undefined): string {
  if (now === undefined) return new Date().toISOString();
  return typeof now === 'string' ? now : now.toISOString();
}

/**
 * Check a LivePass (one live pass, or a list of copies each signed by
 * one vitals service).
 *
 * Refusals: `live_pass_malformed:<why>`, `live_pass_unverified:<why>`,
 * `live_pass_signature_invalid`, `live_pass_copies_differ`,
 * `live_pass_self_issued`, `live_pass_quorum_not_met:<n><<threshold>`,
 * `live_pass_expired`, `live_pass_not_yet_valid`, `post_quantum_required` (one
 * signature came), `mldsa_key_missing` (no ML-DSA key was given to check the
 * second one).
 *
 * @throws TypeError the vitals services, threshold, subject key or clock skew are
 *   not acceptable (a caller mistake, never a verdict).
 */
export function verifyLivePass(
  livePass: unknown,
  vitalsServices: TrustedVitals,
  opts: VerifyLivePassOptions = {},
): LivePassVerdict {
  if (!telemetryEnabled()) return verifyLivePassCore(livePass, vitalsServices, opts);
  return observeSync('vouch.live_pass.verify', 'live_pass.verify', {}, (op) => {
    const verdict = verifyLivePassCore(livePass, vitalsServices, opts);
    op.decision(verdict.ok, verdict.reason);
    const subject = verdict.ok && livePass && typeof livePass === 'object'
      ? (livePass as { credentialSubject?: { id?: unknown; sessionId?: unknown } }).credentialSubject
      : undefined;
    op.set(ATTR_DID, typeof subject?.id === 'string' ? showableText(subject.id, '<did>') : undefined);
    op.set(ATTR_SESSION_ID, typeof subject?.sessionId === 'string' ? showableText(subject.sessionId, '<session>') : undefined);
    return verdict;
  });
}

function verifyLivePassCore(
  livePass: unknown,
  vitalsServices: TrustedVitals,
  opts: VerifyLivePassOptions,
): LivePassVerdict {
  let text: unknown;
  try {
    text = JSON.parse(toJsonText(livePass));
  } catch {
    text = null;
  }
  try {
    return coreJson<LivePassVerdict>(core().verifyLivePass, {
      livePass: text,
      vitals: vitalsServices,
      threshold: opts.threshold ?? 1,
      requirePostQuantum: requiresPostQuantum(opts.requirePostQuantum),
      subjectKey: opts.subjectKey ?? null,
      now: nowText(opts.now),
      clockSkewSeconds: opts.clockSkewSeconds ?? 30,
    });
  } catch (error) {
    // core-wasm 4.4.0 puts "json error: " in front; removable once sdk-ts needs core-wasm 4.4.1 or later.
    throw new TypeError(coreMessage(error).replace(/^json error: /, ''));
  }
}

/** A live pass's trust at a moment, against a threshold. */
export interface TrustEvaluation {
  trust: number;
  threshold: number;
  passed: boolean;
  elapsedSeconds: number;
  initialTrust: number;
  decayLambda: number;
}

/**
 * The live pass's decayed trust at `now`: initialTrust * exp(-decayLambda *
 * seconds since validFrom), and whether it reaches `threshold`. Run it only
 * on a live pass that verified.
 *
 * @throws Error the live pass is not a LivePass with numeric trust
 *   parameters and a validFrom, or the threshold is negative.
 */
export function evaluateTrust(livePass: unknown, threshold: number, now?: Date | string): TrustEvaluation {
  try {
    return coreJson<TrustEvaluation>(core().evaluateTrust, {
      livePass: JSON.parse(toJsonText(livePass)),
      threshold,
      now: nowText(now),
    });
  } catch (error) {
    // core-wasm 4.4.0 puts "json error: " in front; removable once sdk-ts needs core-wasm 4.4.1 or later.
    throw new Error(coreMessage(error).replace(/^json error: /, ''));
  }
}
