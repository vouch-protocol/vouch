/**
 * Test-only setup.
 */
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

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
}

// The tests here check the guard's rules with agents that sign with the
// Ed25519 proof alone, so they run with the post-quantum opt-out, as the
// SDK's own tests do (see packages/sdk-ts/tests/pq-defaults-helper.ts). The
// SDK is read from its source, so this is the module the tests' SDK uses.
import { beforeEach } from 'vitest';

import { resetPostQuantumDefaults } from '../sdk-ts/tests/pq-defaults-helper';

resetPostQuantumDefaults();
beforeEach(() => resetPostQuantumDefaults());
