/**
 * The Rust core's proof rules (`proofRules`): Data Integrity signing inputs,
 * proof shapes, proofValue encodings, verification, Multikey and the strict
 * Ed25519 rules, with the reference's refusal texts. No Node `crypto` here,
 * so the portable surface can use it too.
 */

import { core, coreMessage, stripKind } from './core';
import { exactJsonText } from './jcs';

/** A refusal of the strict Ed25519 rules (a weak key or signature). */
export class WeakKey extends Error {}

/** How the core's strict Ed25519 rules start a refusal of a key or signature. */
const WEAK = ['Ed25519 public key ', 'Ed25519 signature '];

/**
 * One proof rule in the core (`proofRules`). A refusal throws with the
 * reference's text; a key or signature the strict Ed25519 rules refuse throws
 * a {@link WeakKey}.
 */
export function proofCall<T>(request: Record<string, unknown>): T {
  // The JCS writer's refusals, and bigints exactly. A whole number outside the
  // 64-bit range is refused, here or in the core.
  const text = exactJsonText(request);
  let answer: string;
  try {
    answer = core().proofRules(text);
  } catch (e) {
    const message = coreMessage(e);
    const words = stripKind(message);
    // core-wasm 4.4.0 marks a weak key with "crypto error: "; removable once sdk-ts needs core-wasm 4.4.1 or later.
    if (message.startsWith('crypto error: ') || WEAK.some((lead) => words.startsWith(lead))) throw new WeakKey(words);
    throw new Error(words);
  }
  return JSON.parse(answer) as T;
}

/**
 * A verification in the core whose refusal by the strict Ed25519 rules reads
 * as "does not verify" (this SDK's verify functions answer false for a weak
 * key or signature; a malformed proof still throws).
 */
export function proofVerdict(request: Record<string, unknown>): boolean {
  try {
    return proofCall<{ valid: boolean }>(request).valid === true;
  } catch (e) {
    if (e instanceof WeakKey) return false;
    throw e;
  }
}

