/**
 * Loading Node.js modules the same way in every build of the package: the ES
 * module build, the CommonJS build and an app's own bundle.
 */

import { createRequire } from 'node:module';

/**
 * A require for this package. ES module builds make it from this file's own
 * address; CommonJS builds (where import.meta is empty) have `require`.
 */
export function packageRequire(): NodeRequire {
  const url = (import.meta as { url?: string }).url;
  return typeof url === 'string' && url ? createRequire(url) : require;
}

/**
 * A module built into Node.js, or undefined when it cannot be loaded (as in a
 * browser). Newer Node has process.getBuiltinModule; older Node (18, and 20
 * before 20.16) loads it with packageRequire.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function nodeBuiltin(name: string): any {
  try {
    const proc = globalThis.process as unknown as { getBuiltinModule?: (m: string) => unknown } | undefined;
    if (typeof proc?.getBuiltinModule === 'function') return proc.getBuiltinModule(name);
    return packageRequire()(name);
  } catch {
    return undefined; // the caller says what it cannot do without it
  }
}
