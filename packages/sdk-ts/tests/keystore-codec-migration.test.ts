/**
 * ML-DSA public keys in a saved identity file are written in base64url ("u")
 * under the registered multicodec (0x1210 for ML-DSA-44), as the W3C draft
 * writes them. A file that holds one in base58btc ("z"), under the registered
 * code or the retired 0x1207, is refused with the reason, never re-encoded.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { EncryptedFileKeyStore } from '../src/keystore';
import { b58encode, decode, MLDSA44_PUB_PREFIX, multicodecVarint, REASON_PQ_KEY_NOT_BASE64URL } from '../src/multikey';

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

/** The same raw key in base58btc ("z") under `code`. */
function base58(multikey: string, code: number): string {
  const raw = decode(multikey).rawKey;
  return 'z' + b58encode(new Uint8Array([...multicodecVarint(code), ...raw]));
}

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-codec-'));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

describe('ML-DSA keys in saved identity files', () => {
  it('the registered code is 0x1210, as an unsigned varint', () => {
    expect(Buffer.from(MLDSA44_PUB_PREFIX).toString('hex')).toBe(
      Buffer.from(multicodecVarint(0x1210)).toString('hex')
    );
  });

  it('the fixture key is written in base64url', () => {
    expect(expected.main.mldsa_public_key.startsWith('u')).toBe(true);
    expect(decode(expected.main.mldsa_public_key).algorithm).toBe('ML-DSA-44');
  });

  it('a base58btc key is refused by the multikey decoder, with the reason', () => {
    expect(() => decode(base58(expected.main.mldsa_public_key, 0x1210))).toThrow(REASON_PQ_KEY_NOT_BASE64URL);
    expect(() => decode(base58(expected.main.mldsa_public_key, 0x1207))).toThrow();
  });

  for (const [name, code] of [['the registered code', 0x1210], ['the retired code', 0x1207]] as const) {
    it(`a saved row in base58btc under ${name} is refused, not re-encoded`, async () => {
      const data = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python-unlocked.json'), 'utf8'));
      data.keys[0].public_key = base58(data.keys[0].public_key as string, code);
      const store = new EncryptedFileKeyStore({ keyDir: dir });
      fs.writeFileSync(store.filename(expected.main.did), JSON.stringify(data));
      await expect(store.load(expected.main.did)).rejects.toThrow(/ML-DSA/);
      if (code === 0x1210) {
        await expect(store.load(expected.main.did)).rejects.toThrow(
          `saved ML-DSA-44 public key: ${REASON_PQ_KEY_NOT_BASE64URL}`
        );
      }
    });
  }
});
