/**
 * Making a key and exporting it must never freeze the test process
 * (tests/safe-keygen.cjs). The loop runs in a child process, because a frozen
 * process cannot time itself out.
 */

import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { join } from 'node:path';

const LOOP = `
const { generateKeyPairSync } = require('node:crypto');
for (let i = 0; i < 40000; i++) generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' });
process.stdout.write('done');
`;

describe('keys made in tests', () => {
  test('tests get the safe key maker', () => {
    expect(generateKeyPairSync.name).toBe('generateKeyPairSyncSafe');
  });

  test('40,000 keys are made and exported without freezing', () => {
    // A small young generation makes the garbage collector run often.
    const args = ['--max-semi-space-size=1', '-r', join(__dirname, 'safe-keygen.cjs'), '-e', LOOP];
    const out = execFileSync(process.execPath, args, { timeout: 60_000, killSignal: 'SIGKILL' });
    expect(out.toString()).toBe('done');
  }, 90_000);
});
