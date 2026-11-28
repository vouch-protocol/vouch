/**
 * Without the optional @noble/post-quantum package, a two-key identity still
 * opens. The sizes and the Multikey of its post-quantum key are checked; the
 * probe signature that checks its two halves belong together is skipped, as
 * the Python keystore skips it without pqcrypto.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { describe, expect, it, vi } from 'vitest';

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

function withFile(change: (data: { keys: Record<string, unknown>[] }) => void): EncryptedFileKeyStore {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-nopq-'));
  const store = new EncryptedFileKeyStore({ keyDir: dir });
  const data = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python-unlocked.json'), 'utf8'));
  change(data);
  fs.writeFileSync(store.filename(DID), JSON.stringify(data));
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
