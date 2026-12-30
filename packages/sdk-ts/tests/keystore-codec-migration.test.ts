/**
 * Identity files saved before the move to the registered ML-DSA-44 multicodec
 * (0x1210) hold the post-quantum public key under the retired code 0x1207.
 * They keep loading: the reader re-encodes the key under 0x1210 (the raw key
 * is unchanged), and the next save writes 0x1210. Nothing else reads 0x1207.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { currentMlDsa44Multikey, EncryptedFileKeyStore } from '../src/keystore';
import { b58decode, b58encode, decode, MLDSA44_PUB_PREFIX, multicodecVarint } from '../src/multikey';

// Files written here are the owner's alone, as the tools write them: a
// private key file others can read is refused.
let savedUmask = 0;
beforeAll(() => {
  savedUmask = process.umask(0o077);
});
afterAll(() => {
  process.umask(savedUmask);
});


const FIXTURES = path.join(__dirname, 'fixtures', 'keystore');
const expected = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python-identity.json'), 'utf8'));

function retired(multikey: string): string {
  const raw = decode(multikey).rawKey;
  return 'z' + b58encode(new Uint8Array([...multicodecVarint(0x1207), ...raw]));
}

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-codec-'));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('the retired ML-DSA-44 code in saved identity files', () => {
  it('the registered code is 0x1210, as an unsigned varint', () => {
    expect(Buffer.from(MLDSA44_PUB_PREFIX).toString('hex')).toBe(
      Buffer.from(multicodecVarint(0x1210)).toString('hex')
    );
  });

  it('is refused by the multikey decoder everywhere else', () => {
    expect(() => decode(retired(expected.main.mldsa44_public_key))).toThrow(/Unknown multicodec/);
  });

  it('a saved row with the retired code loads under 0x1210 and is saved back that way', async () => {
    const data = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python-unlocked.json'), 'utf8'));
    const current = data.keys[0].public_key as string;
    data.keys[0].public_key = retired(current);
    const store = new EncryptedFileKeyStore({ keyDir: dir, plain: true });
    const file = store.filename(expected.main.did);
    fs.writeFileSync(file, JSON.stringify(data));

    const loaded = await store.load(expected.main.did);
    const pq = loaded.additionalKeys![0];
    expect(pq.publicKey).toBe(current);
    expect(Buffer.from(decode(pq.publicKey).rawKey).equals(Buffer.from(decode(current).rawKey))).toBe(true);

    fs.rmSync(file);
    await store.save(loaded);
    const written = JSON.parse(fs.readFileSync(file, 'utf8'));
    const prefix = b58decode((written.keys[0].public_key as string).slice(1)).slice(0, 2);
    expect(Buffer.from(prefix).toString('hex')).toBe(Buffer.from(MLDSA44_PUB_PREFIX).toString('hex'));
  });

  it('leaves any other text unchanged', () => {
    expect(currentMlDsa44Multikey('not-a-multikey')).toBe('not-a-multikey');
    expect(currentMlDsa44Multikey(expected.main.mldsa44_public_key)).toBe(expected.main.mldsa44_public_key);
  });
});
