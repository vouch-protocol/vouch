/**
 * v1.7 capability attenuation: the non-expansion rule over the six delegation
 * dimensions, verifier cost budgets, and chain-cascade revocation
 * (Specification 9.3-9.6).
 *
 * Every rule runs in the Rust core (`core/vouch-core/src/attenuation.rs`,
 * through `./core`), the same code as every other Vouch Protocol SDK, held to
 * test-vectors/delegation-attenuation.
 *
 * Security posture: default-deny. Any malformed input or ambiguous comparison
 * rejects, because delegation grants authority and a false "valid" is an
 * authority-escalation bug.
 *
 * The rules, in plain terms (the same in every language):
 *
 * - A dimension a link leaves out is inherited from its parent. A dimension a
 *   link writes down must be well formed: `null` or the wrong type is refused
 *   on every link, so nobody can erase a bound by writing `null`.
 * - A parent bound that is malformed refuses the step: the child cannot be
 *   shown to be inside it.
 * - A resource is refused when it holds a backslash, `%2F` or `%5C` (any
 *   case), an ASCII control character, or a `.` or `..` path segment (also
 *   spelled with `%2e`), because a server that normalises the URL would land
 *   outside the parent's resource.
 * - A child rate can never allow a burst its parent forbids, in exact
 *   integers: `child.limit <= parent.limit` and
 *   `child.limit * ceil(parent.window / child.window) <= parent.limit`.
 * - Every number in a budget or a rate is an integer of the right range.
 * - Times follow the one strict grammar in ./timefmt, compared to the
 *   nanosecond.
 * - There is no fixed depth limit; a caller may set `maxDepth`. An encoded
 *   chain larger than 1 MiB is refused, and so is JSON nested deeper than 128
 *   levels.
 */

import { core, toJsonText } from './core';

/** Largest encoded chain (compact JSON, UTF-8) a verifier will look at. */
export const MAX_CHAIN_BYTES = 1024 * 1024;

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

/** Ask the core for one capability rule. */
function rule(fn: string, args: Record<string, unknown>): Json {
  const request = toJsonText({ fn, ...args });
  return (JSON.parse(core().attenuationRules(request)) as { ok: Json }).ok;
}

/**
 * The UTF-8 length of a value's JCS form, the size every language measures a
 * chain by.
 *
 * @throws RangeError or TypeError the value is not plain JSON.
 */
export function encodedSize(value: Json): number {
  return rule('encodedSize', { value }) as number;
}

/**
 * Map a signed Vouch credential onto the six-dimension link shape that
 * `nonExpansion` compares (Specification 9.2): action / target / resource from
 * `credentialSubject.intent`, time from `validFrom` / `validUntil`, rate and
 * policy from `intent.rate` / `intent.policy`, subject from `intent.delegatee`.
 * Mirrors `vouch.attenuation.capability_view` (Python reference).
 */
export function capabilityView(credential: Json, includeTime = true): Json {
  return rule('capabilityView', { credential, includeTime });
}

/**
 * Returns the offending dimension if `child` broadens `parent`, else null. A
 * malformed dimension on either side is reported as that dimension: a child
 * cannot erase a bound with `null`, and nothing can be shown to sit inside a
 * malformed parent bound.
 */
export function nonExpansion(parent: Json, child: Json): string | null {
  return rule('nonExpansion', { parent, child }) as string | null;
}

/**
 * The child's effective capability: any dimension it omits is inherited
 * unchanged from its parent's effective capability (Specification 9.2).
 * `amount` is per action and is never inherited.
 */
export function inherit(parentEffective: Json, child: Json): Json {
  return rule('inherit', { parentEffective, child });
}

/**
 * JSON boundary matching the core: request in, verdict JSON out. Infallible.
 * An option that is present must be well formed (null included).
 */
export function validateChainJson(requestJson: string): string {
  if (typeof requestJson !== 'string') {
    return JSON.stringify({ valid: false, code: 'malformed_delegation', detail: 'request must be JSON text' });
  }
  return core().validateDelegationChain(requestJson);
}
