/**
 * Options that were renamed.
 *
 * Each option has one name. A JavaScript caller who still passes an old name
 * gets a TypeError that names the new one, so the option is never dropped
 * without a word. That matters most for a check: a trusted root left behind
 * under its old name would otherwise make the check looser, not stricter.
 */

/**
 * Throw when `options` carries a renamed option.
 *
 * @param options What the caller passed.
 * @param renamed Each old name, with its new name.
 * @throws TypeError an old name is there, even with the value `undefined`.
 */
export function refuseRenamed(options: unknown, renamed: Readonly<Record<string, string>>): void {
  if (options === null || typeof options !== 'object') return;
  for (const [old, now] of Object.entries(renamed)) {
    if (old in options) throw new TypeError(`${old} was renamed: use ${now}`);
  }
}

/** `trustedRoots` became `trustedRoot`. */
export const TRUSTED_ROOT_RENAMED: Readonly<Record<string, string>> = { trustedRoots: 'trustedRoot' };

/**
 * The ML-DSA names lost their level in 5.0: one slot holds an ML-DSA key of
 * any level (44, 65 or 87).
 */
export const MLDSA_RENAMED: Readonly<Record<string, string>> = {
  mldsa44Key: 'mldsaKey',
  mldsa44PublicKey: 'mldsaPublicKey',
  mldsa44SecretKey: 'mldsaSecretKey',
  mldsa44KeyResolver: 'mldsaKeyResolver',
  mldsa44VerificationMethod: 'mldsaVerificationMethod',
  mldsa44Keys: 'mldsaKeys',
};

/** A passport's `iss` became `issuer`. */
export const ISSUER_RENAMED: Readonly<Record<string, string>> = { iss: 'issuer' };

/** The fields of a verify result that were renamed. */
export const RESULT_RENAMED: Readonly<Record<string, string>> = { isValid: 'valid', error: 'reason' };

/**
 * Make each old field name of `out` throw when read.
 *
 * An old caller that checks only `if (result.error)` would otherwise read
 * `undefined` and take a refusal for a pass. The detectors are not
 * enumerable, so the result's keys, its JSON form and a spread copy stay
 * the same. A copy has no detectors.
 *
 * @param out The result to guard.
 * @param renamed Each old name, with its new name.
 * @returns `out` itself.
 */
export function detectRenamedFields<T extends object>(out: T, renamed: Readonly<Record<string, string>>): T {
  for (const [old, now] of Object.entries(renamed)) {
    Object.defineProperty(out, old, {
      get(): never {
        throw new TypeError(`${old} was renamed: use ${now}`);
      },
      enumerable: false,
      configurable: true,
    });
  }
  return out;
}
