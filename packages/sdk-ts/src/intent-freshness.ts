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
 *    boundary and is recent enough for the tier, judged on the verifier's
 *    clock.
 */

import { core, coreMessage } from './core';
import { decode as decodeMultikey } from './multikey';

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
  /** The verifier's clock (default: now). */
  now?: Date;
  /** Clock skew allowed, whole seconds from 0 to 120 (default 30). */
  clockSkewSeconds?: number;
}

function rawEd25519(key: string | Record<string, unknown> | Uint8Array, what: string): Uint8Array {
  if (key instanceof Uint8Array) {
    if (key.length !== 32) throw new Error(`${what} must be a 32-byte Ed25519 key`);
    return key;
  }
  let jwk: Record<string, unknown> | undefined;
  if (typeof key === 'string') {
    const text = key.trim();
    if (text.startsWith('z')) {
      const decoded = decodeMultikey(text);
      if (decoded.algorithm !== 'Ed25519') throw new Error(`${what} is not an Ed25519 key`);
      return decoded.rawKey;
    }
    try {
      jwk = JSON.parse(text) as Record<string, unknown>;
    } catch {
      throw new Error(`${what} is neither a Multikey nor a JWK`);
    }
  } else {
    jwk = key;
  }
  if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.x !== 'string') {
    throw new Error(`${what} is not an Ed25519 JWK`);
  }
  // x is base64url: Buffer would also read "+" and "/", so refuse them first.
  if (!/^[A-Za-z0-9_-]+$/.test(jwk.x.replace(/=+$/, ''))) {
    throw new Error(`${what} is not a base64url Ed25519 JWK`);
  }
  const raw = Buffer.from(jwk.x, 'base64url');
  if (raw.length !== 32) throw new Error(`${what} must be a 32-byte Ed25519 key`);
  return new Uint8Array(raw);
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
  const now = isoSeconds(options.now ?? new Date());
  const agent = Buffer.from(rawEd25519(options.agentPublicKey, 'agentPublicKey')).toString('base64');
  const escrow =
    options.escrowPublicKey === undefined
      ? null
      : Buffer.from(rawEd25519(options.escrowPublicKey, 'escrowPublicKey')).toString('base64');
  if (!credential || typeof credential !== 'object' || Array.isArray(credential)) {
    return 'malformed_credential';
  }
  const text = JSON.stringify(credential);
  try {
    const refused = core().reasoningCheckReasonedActionAt(text, agent, escrow, tier >= INTENT_TIERS.high, now, skew);
    if (refused) return refused;
    const stale = core().reasoningRecheckIntentFreshness(text, tier, options.lastPulse, now, skew, escrow);
    return stale ?? null;
  } catch (error) {
    throw new Error(coreMessage(error));
  }
}
