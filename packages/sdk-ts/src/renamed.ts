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
