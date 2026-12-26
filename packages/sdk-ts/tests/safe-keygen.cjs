/**
 * Test-only: keep Node 20 from freezing while a test exports a new key.
 *
 * On Node 20, `generateKeyPairSync` leaves behind a job object that shares a
 * lock with the keys it returns. Exporting such a key as a JWK holds that lock
 * while it builds the result. If the garbage collector frees the job at that
 * moment, the job waits for the same lock and the process stops for good. No
 * test timeout can fire, because the one thread that runs timers is the one
 * waiting.
 *
 * So the keys are asked for as bytes and read back in. Keys made that way share
 * nothing with the job. Loaded by vitest.setup.ts.
 */
'use strict';

const crypto = require('node:crypto');
const { syncBuiltinESMExports } = require('node:module');

const generate = crypto.generateKeyPairSync;

crypto.generateKeyPairSync = function generateKeyPairSyncSafe(type, options) {
  // A caller that asks for bytes gets what it asked for.
  if (options && (options.publicKeyEncoding || options.privateKeyEncoding)) {
    return generate(type, options);
  }
  const pair = generate(type, {
    ...options,
    publicKeyEncoding: { type: 'spki', format: 'der' },
    privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  });
  return {
    publicKey: crypto.createPublicKey({ key: pair.publicKey, format: 'der', type: 'spki' }),
    privateKey: crypto.createPrivateKey({ key: pair.privateKey, format: 'der', type: 'pkcs8' }),
  };
};

// So that `import { generateKeyPairSync } from 'crypto'` sees it too.
syncBuiltinESMExports();
