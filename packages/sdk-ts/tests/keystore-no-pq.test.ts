/**
 * Without the optional @noble/post-quantum package, a two-key identity still
 * opens. The sizes and the Multikey of its post-quantum key are checked; the
 * probe signature that checks its two halves belong together is skipped, as
 * the Python keystore skips it without pqcrypto.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../src/data-integrity-hybrid', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/data-integrity-hybrid')>()),
  postQuantumAvailable: () => false,
  getMlDsa44: () => {
    throw new Error('@noble/post-quantum is not installed');
  },
}));

import { EncryptedFileKeyStore } from '../src/keystore';

const FIXTURES = path.join(__dirname, 'fixtures', 'keystore');
const DID = 'did:web:python.example';

const made: string[] = [];
afterEach(() => {
  for (const dir of made.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function withFile(change: (data: { keys: Record<string, unknown>[] }) => void): EncryptedFileKeyStore {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-nopq-'));
  made.push(dir);
  const store = new EncryptedFileKeyStore({ keyDir: dir, plain: true });
  const data = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python-unlocked.json'), 'utf8'));
  change(data);
  // A private key is in it, so only its owner may read it, even in a test.
  fs.writeFileSync(store.filename(DID), JSON.stringify(data), { mode: 0o600 });
  return store;
}

describe('without the post-quantum package', () => {
  it('opens a two-key identity', async () => {
    const loaded = await withFile(() => undefined).load(DID);
    expect(loaded.additionalKeys).toHaveLength(1);
  });

  it('still checks the size and the Multikey of the saved key', async () => {
    const ed = 'z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    await expect(
      withFile((d) => {
        d.keys[0].public_key = ed;
      }).load(DID)
    ).rejects.toThrow('saved ML-DSA-44 public key is not an ML-DSA-44 key');
  });
});
