/**
 * The one lifetime rule every Vouch Protocol signer applies.
 *
 * A signed object (credential, grant, status list, livePass, lease) carries a
 * lifetime in whole seconds. A lifetime of zero or less would sign something
 * that is already expired, and a fraction is a caller mistake, so every
 * builder refuses them before it signs anything.
 */

/** The refusal for a lifetime that is not a whole number of seconds above zero. */
export const INVALID_VALID_SECONDS =
  'validSeconds must be a whole number of seconds greater than zero';

/**
 * Refuse a lifetime that is not a whole number of seconds above zero.
 * `undefined` is allowed: it means "use the default" or "no end date".
 */
export function checkValidSeconds(validSeconds: unknown): void {
  if (validSeconds === undefined) return;
  if (
    typeof validSeconds !== 'number' ||
    !Number.isSafeInteger(validSeconds) ||
    validSeconds <= 0
  ) {
    throw new RangeError(INVALID_VALID_SECONDS);
  }
}

/** The lifetime in milliseconds, after {@link checkValidSeconds}. */
export function lifetimeMs(validSeconds: number): number {
  checkValidSeconds(validSeconds);
  return validSeconds * 1000;
}
