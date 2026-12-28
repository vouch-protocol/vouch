/**
 * Test-only: the post-quantum defaults for a test file.
 *
 * Vouch Protocol signs with two proofs and requires the post-quantum proof by
 * default. Most test files here check one other rule with identities that
 * hold an Ed25519 key alone, so `vitest.setup.ts` runs them with the opt-out:
 * every default reads false, as if each call passed `postQuantum: false` and
 * `requirePostQuantum: false` itself (the Python reference's tests do the
 * same with `tests/_classical.py`).
 *
 * A file about the post-quantum defaults calls {@link useRealPostQuantumDefaults}
 * once, at its top level, and then runs with the package's real defaults.
 */
import { POST_QUANTUM_DEFAULTS } from '../src/pq-defaults';

/** The package's real defaults, read before any test changes them. */
export const REAL_DEFAULTS = Object.freeze({ sign: true, verify: true, newIdentity: true });

/** Every default off: the opt-out. */
export const CLASSICAL_DEFAULTS = Object.freeze({ sign: false, verify: false, newIdentity: false });

const marked = { real: false };

/** Run this test file with the package's real post-quantum defaults. */
export function useRealPostQuantumDefaults(): void {
  marked.real = true;
  Object.assign(POST_QUANTUM_DEFAULTS, REAL_DEFAULTS);
}

/** Set the defaults for the next test: the real ones when the file asked for them. */
export function resetPostQuantumDefaults(): void {
  Object.assign(POST_QUANTUM_DEFAULTS, marked.real ? REAL_DEFAULTS : CLASSICAL_DEFAULTS);
}

/**
 * Run `fn` with the package's real defaults, then put back the ones before:
 * for a test that runs with the opt-out but needs, say, an identity made
 * with its ML-DSA key.
 */
export async function withRealDefaults<T>(fn: () => Promise<T>): Promise<T> {
  const before = { ...POST_QUANTUM_DEFAULTS };
  Object.assign(POST_QUANTUM_DEFAULTS, REAL_DEFAULTS);
  try {
    return await fn();
  } finally {
    Object.assign(POST_QUANTUM_DEFAULTS, before);
  }
}
