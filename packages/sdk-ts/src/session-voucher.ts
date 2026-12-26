/**
 * SessionVoucher checks for a verifier (Specification §11.5).
 *
 * A heartbeat validator issues a short-lived SessionVoucher to an agent that
 * keeps proving it is live. A verifier checks the voucher was issued by a
 * validator it trusts (one, or M of N), is inside its window, and was not
 * issued by the agent to itself; then that its trust, which decays with
 * time, still reaches what the action needs. The guard (`Guard`) runs these
 * checks itself for every tier that asks for a session.
 *
 * Every rule runs in the Rust core (`./core`), the same code as the Python
 * reference and every other Vouch Protocol SDK.
 */

import { core, coreJson, coreMessage, toJsonText } from './core';
import { ATTR_DID, ATTR_SESSION_ID, observeSync, showableText, telemetryEnabled } from './telemetry';

/**
 * The validators a verifier trusts: `{validator DID: key}` (a Multikey, a
 * JWK, or null for a did:key, whose key is read from the DID) or a list of
 * did:key DIDs. A single key (a did:key DID or a Multikey) checks a voucher
 * with one proof from that validator.
 */
export type TrustedValidators = Record<string, string | Record<string, unknown> | null> | string[] | string;

export interface VerifySessionVoucherOptions {
  /** How many of the validators must have signed (default 1). */
  threshold?: number;
  /** The agent's own key (the key its credential verified under). */
  subjectKey?: string;
  /** When to check (default now). */
  now?: Date | string;
  /** Allowed clock drift, 0 to 120 seconds (default 30). */
  clockSkewSeconds?: number;
}

/** `{ok: true, reason: 'voucher_ok'}`, or the refusal. */
export interface SessionVoucherVerdict {
  ok: boolean;
  reason: string;
}

function nowText(now: Date | string | undefined): string {
  if (now === undefined) return new Date().toISOString();
  return typeof now === 'string' ? now : now.toISOString();
}

/**
 * Check a SessionVoucher (one voucher, or a list of copies each signed by
 * one validator).
 *
 * Refusals: `voucher_malformed:<why>`, `voucher_unverified:<why>`,
 * `voucher_signature_invalid`, `voucher_copies_differ`,
 * `voucher_self_issued`, `voucher_quorum_not_met:<n><<threshold>`,
 * `voucher_expired`, `voucher_not_yet_valid`.
 *
 * @throws TypeError the validators, threshold, subject key or clock skew are
 *   not acceptable (a caller mistake, never a verdict).
 */
export function verifySessionVoucher(
  voucher: unknown,
  validators: TrustedValidators,
  opts: VerifySessionVoucherOptions = {},
): SessionVoucherVerdict {
  if (!telemetryEnabled()) return verifySessionVoucherCore(voucher, validators, opts);
  return observeSync('vouch.voucher.verify', 'voucher.verify', {}, (op) => {
    const verdict = verifySessionVoucherCore(voucher, validators, opts);
    op.decision(verdict.ok, verdict.reason);
    const subject = verdict.ok && voucher && typeof voucher === 'object'
      ? (voucher as { credentialSubject?: { id?: unknown; sessionId?: unknown } }).credentialSubject
      : undefined;
    op.set(ATTR_DID, typeof subject?.id === 'string' ? showableText(subject.id, '<did>') : undefined);
    op.set(ATTR_SESSION_ID, typeof subject?.sessionId === 'string' ? showableText(subject.sessionId, '<session>') : undefined);
    return verdict;
  });
}

function verifySessionVoucherCore(
  voucher: unknown,
  validators: TrustedValidators,
  opts: VerifySessionVoucherOptions,
): SessionVoucherVerdict {
  let text: unknown;
  try {
    text = JSON.parse(toJsonText(voucher));
  } catch {
    text = null;
  }
  try {
    return coreJson<SessionVoucherVerdict>(core().verifySessionVoucher, {
      voucher: text,
      validators,
      threshold: opts.threshold ?? 1,
      subjectKey: opts.subjectKey ?? null,
      now: nowText(opts.now),
      clockSkewSeconds: opts.clockSkewSeconds ?? 30,
    });
  } catch (error) {
    throw new TypeError(coreMessage(error).replace(/^json error: /, ''));
  }
}

/** A voucher's trust at a moment, against a threshold. */
export interface TrustEvaluation {
  trust: number;
  threshold: number;
  passed: boolean;
  elapsedSeconds: number;
  initialTrust: number;
  decayLambda: number;
}

/**
 * The voucher's decayed trust at `now`: initialTrust * exp(-decayLambda *
 * seconds since validFrom), and whether it reaches `threshold`. Run it only
 * on a voucher that verified.
 *
 * @throws Error the voucher is not a SessionVoucher with numeric trust
 *   parameters and a validFrom, or the threshold is negative.
 */
export function evaluateTrust(voucher: unknown, threshold: number, now?: Date | string): TrustEvaluation {
  try {
    return coreJson<TrustEvaluation>(core().evaluateTrust, {
      voucher: JSON.parse(toJsonText(voucher)),
      threshold,
      now: nowText(now),
    });
  } catch (error) {
    throw new Error(coreMessage(error).replace(/^json error: /, ''));
  }
}
