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
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { beforeAll, beforeEach } from 'vitest';

// Making and exporting a key can freeze Node 20; see the file.
import './tests/safe-keygen.cjs';
import { resetPostQuantumDefaults } from './tests/pq-defaults-helper';

// Most tests check one other rule with Ed25519-only identities, so they run
// with the post-quantum opt-out; a file about the post-quantum defaults turns
// the real ones back on (see tests/pq-defaults-helper.ts).
resetPostQuantumDefaults();
beforeEach(() => resetPostQuantumDefaults());

// Each test file gets a home folder of its own, so nothing a test saves
// reaches the real ~/.vouch, and the settings that would point at a real
// identity are unset. Programs a test starts inherit it.
{
  const home = mkdtempSync(join(tmpdir(), 'vouch-test-home-'));
  process.env.HOME = home;
  process.env.USERPROFILE = home;
  process.env.XDG_CONFIG_HOME = join(home, '.config');
  process.env.XDG_DATA_HOME = join(home, '.local', 'share');
  for (const name of ['VOUCH_DIR', 'VOUCH_KEY', 'VOUCH_DID', 'VOUCH_KEY_PASSPHRASE', 'VOUCH_POLICY', 'VOUCH_GRANT']) {
    delete process.env[name];
  }
  // No test reaches a real OS vault: a test that wants one gives the store
  // a stand-in (tests/os-vault.test.ts).
  process.env.VOUCH_VAULT = 'none';
  delete process.env.VOUCH_SIDECAR_BIN;
}

// When VOUCH_TEST_NOTES names a folder (scripts/watch_tests.sh sets it), each
// test process writes there the test it is starting. A test that never
// finishes can then be named.
const notes = process.env.VOUCH_TEST_NOTES;
if (notes) {
  const note = (text: string): void => writeFileSync(join(notes, String(process.pid)), `${text}\n`);
  beforeAll((suite) => note(`${suite.file?.name ?? suite.name}, before its tests`));
  beforeEach((context) => note(`${context.task.file?.name ?? ''} > ${context.task.name}`));
}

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
