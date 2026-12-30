/**
 * The post-quantum defaults, in one place.
 *
 * Vouch Protocol signs with two proofs by default (Ed25519 and ML-DSA), and
 * every verifier requires the post-quantum proof by default. `postQuantum:
 * false` and `requirePostQuantum: false` are the opt-outs, passed per call.
 *
 * This module is internal: the package does not export it. The package's own
 * tests about other rules turn the defaults off here (as the Python
 * reference's tests do with `tests/_classical.py`), and the tests about the
 * post-quantum rules run with the real defaults.
 */

/** The defaults. Each is true in the package. */
export const POST_QUANTUM_DEFAULTS = {
  /** `sign` and `delegate` add the post-quantum proof. */
  sign: true,
  /** Verifiers require the post-quantum proof. */
  verify: true,
  /** A new identity holds an ML-DSA key from the start. */
  newIdentity: true,
};

/**
 * Whether a signing call adds the post-quantum proof: the value given, else
 * the default.
 *
 * @throws TypeError the value is neither true, false nor left out.
 */
export function signsPostQuantum(value: unknown): boolean {
  if (value === undefined) return POST_QUANTUM_DEFAULTS.sign;
  if (typeof value !== 'boolean') throw new TypeError('postQuantum must be true or false');
  return value;
}

/**
 * Whether a verifier requires the post-quantum proof: the value given, else
 * the default.
 *
 * @throws TypeError the value is neither true, false nor left out.
 */
export function requiresPostQuantum(value: unknown): boolean {
  if (value === undefined) return POST_QUANTUM_DEFAULTS.verify;
  if (typeof value !== 'boolean') throw new TypeError('requirePostQuantum must be true or false');
  return value;
}

/**
 * Whether a helper's grant, or a call signed under a job card, adds the
 * post-quantum proof: the value given, else false. A helper is made while
 * the job runs, so no guard can pin its ML-DSA key; a guard lets such a call
 * through with Ed25519 alone only under a card whose owner it pins with both
 * keys.
 *
 * @throws TypeError the value is neither true, false nor left out.
 */
export function underCardPostQuantum(value: unknown): boolean {
  if (value === undefined) return false;
  return signsPostQuantum(value);
}
