/**
 * One name for one thing.
 *
 * Some options have two spellings: the name every Vouch Protocol SDK shares,
 * and the earlier TypeScript name, which keeps working and means the same.
 * {@link oneOf} reads such an option. A caller gives it under one name. Both
 * names in one call is refused, so the two can never disagree.
 */

/**
 * The value of an option that has two names.
 *
 * Given means not `undefined`: `null`, an empty list and an empty map all
 * count as given, and `null` is handed back as it is.
 *
 * @param newName The shared name, for example `postQuantum`.
 * @param newValue What the caller gave under the shared name, or `undefined`.
 * @param oldName The earlier name, for example `hybrid`.
 * @param oldValue What the caller gave under the earlier name, or `undefined`.
 * @param lead How the refusal starts. Left out: "give this".
 * @returns The value that was given, or `undefined` when neither was.
 * @throws TypeError both were given.
 */
export function oneOf<T>(
  newName: string,
  newValue: T | undefined,
  oldName: string,
  oldValue: T | undefined,
  lead: string = 'give this'
): T | undefined {
  if (newValue !== undefined && oldValue !== undefined) {
    throw new TypeError(`${lead} once, as ${newName} or ${oldName}, not both`);
  }
  return newValue !== undefined ? newValue : oldValue;
}

/**
 * The trusted root a caller named, as `trustedRoot` (the shared name) or
 * `trustedRoots` (the earlier one).
 *
 * @throws TypeError both were given.
 */
export function trustedRootOf<N, O>(options: { trustedRoot?: N; trustedRoots?: O }): N | O | undefined {
  return oneOf<N | O>(
    'trustedRoot',
    options.trustedRoot,
    'trustedRoots',
    options.trustedRoots,
    'name the trusted root'
  );
}
