/**
 * Test-only setup: expose the Web Crypto API as a global for the Vitest
 * runner.
 *
 * The shipped SDK code resolves randomness via `globalThis.crypto`
 * (available in Node 18.19+, all browsers, and React Native with a
 * getRandomValues polyfill). Vitest executes test modules inside a sandboxed
 * module-runner context that does NOT inherit Node's `globalThis.crypto`, so
 * we inject Node's Web Crypto implementation here.
 *
 * This shim is NOT part of the published package — it only affects tests.
 * The same goes for the did:webvh reset at the end.
 */
import { webcrypto } from 'node:crypto';

import { beforeEach } from 'vitest';

if (typeof (globalThis as { crypto?: unknown }).crypto === 'undefined') {
  Object.defineProperty(globalThis, 'crypto', {
    value: webcrypto,
    configurable: true,
    enumerable: false,
    writable: false,
  });
}

// Each test starts with an empty did:webvh version record and state cache.
// The did:webvh test logs come from fixed seeds, so the same DID appears in
// many tests with different logs; inside one test both still apply. The module
// is imported here, not at the top, so a test file's vi.mock of its imports
// (the careful fetcher) still applies to it.
beforeEach(async () => {
  const { DEFAULT_WEBVH_RECORD, WEBVH_STATES } = await import('./src/did-webvh');
  DEFAULT_WEBVH_RECORD.clear();
  WEBVH_STATES.clear();
});
