/**
 * Event-triggered intent recheck (the secondary seal), on the Rust core.
 *
 * A heartbeat proves an agent is still running. It does not prove the agent's
 * intent is current at the moment of a sensitive action: someone who knows the
 * pulse interval could time an action to land between two heartbeats, riding
 * on an intent sealed earlier. `checkIntentFreshness` checks a
 * ReasonedActionCredential the way the Python SDK's
 * `vouch.profiles.reasoning.check_reasoned_action` and
 * `vouch.heartbeat.intent.verify_intent_freshness` do (the MCP signer's
 * `check_intent_freshness` tool runs the same two steps):
 *
 * 1. the credential verifies under the agent's key, and for a tier that needs
 *    a fresh seal (high and critical) it carries an escrow receipt that
 *    verifies under the escrow's key and names this agent;
 * 2. the seal (the receipt's `depositedAt`) comes after the last heartbeat
 *    boundary and, when the caller sets `maxAgeSeconds`, is no older than
 *    that, judged on the verifier's clock. A max age is opt-in;
 *    `referenceIntentMaxAge` gives the reference values.
 */

import { coreMessage, ruleCall } from './core';
import { proofCall } from './proof-rules';
import { requiresPostQuantum } from './pq-defaults';
import { mldsaCheckKey } from './records';

/** Consequence tiers, as in Python (`vouch.heartbeat.intent`). */
export const INTENT_TIERS = Object.freeze({ routine: 0, low: 1, medium: 2, high: 3, critical: 4 });
export type IntentTier = keyof typeof INTENT_TIERS;

export interface IntentFreshnessOptions {
  /** The consequence tier (default `'high'`). Routine, low and medium need no fresh seal. */
  tier?: IntentTier;
  /** The most recent heartbeat boundary, `YYYY-MM-DDTHH:MM:SSZ`. */
  lastPulse: string;
  /** The agent's Ed25519 key: a Multikey, a JWK (object or JSON text), or the 32 raw bytes. */
  agentPublicKey: string | Record<string, unknown> | Uint8Array;
  /** The escrow's Ed25519 key, in the same forms. Required for high and critical. */
  escrowPublicKey?: string | Record<string, unknown> | Uint8Array;
  /** The agent's ML-DSA key: a Multikey (`u...`) or the raw bytes. */
  agentMldsaPublicKey?: string | Uint8Array;
  /** The escrow's ML-DSA key, in the same forms. */
  escrowMldsaPublicKey?: string | Uint8Array;
  /**
   * `false` accepts a credential or receipt with the Ed25519 proof alone from
   * a signer whose ML-DSA key is not given. By default both proofs are needed.
   */
  requirePostQuantum?: boolean;
  /** The verifier's clock (default: now). */
  now?: Date;
  /** Clock skew allowed, whole seconds from 0 to 120 (default 30). */
  clockSkewSeconds?: number;
  /**
   * The oldest a seal may be, in whole seconds, for a tier that needs a fresh
   * seal. Opt-in: without it no max age applies. `referenceIntentMaxAge`
   * gives the reference values (300 seconds high, 60 seconds critical).
   */
  maxAgeSeconds?: number;
}

/**
 * The reference max age for a tier, in seconds, the same values every SDK
 * gives (300 high, 60 critical), or null for a tier that needs no fresh
 * seal. Never applied unless passed as `maxAgeSeconds`.
 *
 * @example
 * ```ts
 * import { referenceIntentMaxAge } from '@vouch-protocol-official/sdk';
 *
 * // Pass one of these as maxAgeSeconds to checkIntentFreshness to apply it.
 * console.log(referenceIntentMaxAge('high')); // 300
 * console.log(referenceIntentMaxAge('critical')); // 60
 * ```
 */
export function referenceIntentMaxAge(tier: IntentTier): number | null {
  if (!Object.prototype.hasOwnProperty.call(INTENT_TIERS, tier)) {
    throw new Error(`tier must be one of ${Object.keys(INTENT_TIERS).join(', ')}`);
  }
  let answer: { requireFreshSeal: boolean; maxAgeSeconds: number };
  try {
    answer = ruleCall<{ requireFreshSeal: boolean; maxAgeSeconds: number }>('reasoningRules', {
      fn: 'referenceRequirement',
      tier: INTENT_TIERS[tier],
    });
  } catch (error) {
    throw new Error(coreMessage(error));
  }
  return answer.requireFreshSeal ? answer.maxAgeSeconds : null;
}

/**
 * A key as the caller wrote it, read by the core the reference's way (a
 * Multikey, a JWK object or its JSON text, strictly checked), or 32 raw bytes.
 */
export function rawEd25519(key: string | Record<string, unknown> | Uint8Array, what: string): Uint8Array {
  if (key instanceof Uint8Array) {
    if (key.length !== 32) throw new Error(`${what} must be a 32-byte Ed25519 key`);
    return key;
  }
  const value = typeof key === 'string' ? key.trim() : key;
  // x is base64url: say so when a JWK's x uses another alphabet.
  const jwk = typeof value === 'object' && value !== null && !(value instanceof Uint8Array) ? value : undefined;
  if (jwk && typeof jwk.x === 'string' && !/^[A-Za-z0-9_-]+$/.test(jwk.x.replace(/=+$/, ''))) {
    throw new Error(`${what} is not a base64url Ed25519 JWK`);
  }
  const out = proofCall<{ publicKey: string | null }>({ op: 'keyFrom', key: value });
  if (out.publicKey === null) throw new Error(`${what} is neither a Multikey nor a JWK of a usable Ed25519 key`);
  return new Uint8Array(Buffer.from(out.publicKey, 'base64'));
}

function isoSeconds(moment: Date): string {
  if (Number.isNaN(moment.getTime())) throw new Error('now is not a valid date');
  return moment.toISOString().replace(/\.\d+Z$/, 'Z');
}

/**
 * Decide whether a ReasonedActionCredential's intent seal is fresh enough for
 * its tier. Returns null when it is (or the tier needs no fresh seal), else the
 * stable reason string the Python SDK gives, for example
 * `intent_seal_stale:...`, `escrow_receipt_invalid` or a verification reason.
 *
 * @throws Error a key, the time or the tier is malformed.
 */
export function checkIntentFreshness(credential: unknown, options: IntentFreshnessOptions): string | null {
  const tierName = options.tier ?? 'high';
  if (!Object.prototype.hasOwnProperty.call(INTENT_TIERS, tierName)) {
    throw new Error(`tier must be one of ${Object.keys(INTENT_TIERS).join(', ')}`);
  }
  const tier = INTENT_TIERS[tierName];
  if (typeof options.lastPulse !== 'string') throw new Error('lastPulse must be a time like YYYY-MM-DDTHH:MM:SSZ');
  const skew = options.clockSkewSeconds ?? 30;
  const maxAge = options.maxAgeSeconds;
  if (maxAge !== undefined && (typeof maxAge !== 'number' || !Number.isInteger(maxAge) || maxAge < 1)) {
    throw new Error('maxAgeSeconds must be a positive whole number of seconds');
  }
  const now = isoSeconds(options.now ?? new Date());
  const agent = Buffer.from(rawEd25519(options.agentPublicKey, 'agentPublicKey')).toString('base64');
  const escrow =
    options.escrowPublicKey === undefined
      ? null
      : Buffer.from(rawEd25519(options.escrowPublicKey, 'escrowPublicKey')).toString('base64');
  const requirePostQuantum = requiresPostQuantum(options.requirePostQuantum);
  const escrowMldsa =
    options.escrowMldsaPublicKey === undefined
      ? {}
      : { escrowMldsaPublicKey: mldsaCheckKey(options.escrowMldsaPublicKey) };
  if (!credential || typeof credential !== 'object' || Array.isArray(credential)) {
    return 'malformed_credential';
  }
  const reasoning = (request: Record<string, unknown>): string | null => {
    try {
      return ruleCall<{ reason: string | null }>('reasoningRules', request).reason ?? null;
    } catch (error) {
      throw new Error(coreMessage(error));
    }
  };
  const refused = reasoning({
    fn: 'checkReasonedAction',
    credential,
    publicKey: agent,
    escrowPublicKey: escrow,
    ...(options.agentMldsaPublicKey === undefined
      ? {}
      : { mldsaPublicKey: mldsaCheckKey(options.agentMldsaPublicKey) }),
    ...escrowMldsa,
    requirePostQuantum,
    requireEscrow: tier >= INTENT_TIERS.high,
    now,
    clockSkewSeconds: skew,
  });
  if (refused) return refused;
  return reasoning({
    fn: 'recheckIntentFreshness',
    credential,
    tier,
    lastPulse: options.lastPulse,
    now,
    clockSkewSeconds: skew,
    escrowPublicKey: escrow,
    ...escrowMldsa,
    requirePostQuantum,
    ...(maxAge === undefined
      ? {}
      : {
          requirement: {
            requireFreshSeal: tier >= INTENT_TIERS.high,
            // A local setting, never signed. No seal is older than 2^53
            // seconds, so a longer limit goes over as that and means the same.
            maxAgeSeconds: Math.min(maxAge, Number.MAX_SAFE_INTEGER),
          },
        }),
  });
}
