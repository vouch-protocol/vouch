/**
 * Making a key and exporting it must never freeze Node 20 (src/ed25519-key.ts).
 * The shipped code makes its keys from random bytes, never with
 * `generateKeyPairSync` or `generateKeyPair`. The tests run with Node's own
 * key maker, untouched, so they prove it.
 */

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { newEd25519KeyPair, newEd25519PrivateKey } from '../src/ed25519-key';
import { SoftwareRootOfTrust } from '../src/robotics/identity';
import { generateIdentity } from '../src/signer';

const nodeCrypto = createRequire(__filename)('node:crypto') as typeof import('node:crypto');

describe('keys the SDK makes', () => {
  test("Node's own key maker is the one tests run with", () => {
    expect(nodeCrypto.generateKeyPairSync.name).toBe('generateKeyPairSync');
  });

  test('a new key is a working Ed25519 key, different each time', () => {
    const one = newEd25519KeyPair();
    const two = newEd25519KeyPair();
    expect(one.privateKey.asymmetricKeyType).toBe('ed25519');
    expect(one.publicKey.asymmetricKeyType).toBe('ed25519');
    const message = Buffer.from('hello');
    const signature = nodeCrypto.sign(null, message, one.privateKey);
    expect(nodeCrypto.verify(null, message, one.publicKey, signature)).toBe(true);
    expect(nodeCrypto.verify(null, message, two.publicKey, signature)).toBe(false);
    const x = (k: ReturnType<typeof newEd25519PrivateKey>) => (k.export({ format: 'jwk' }) as { x: string }).x;
    expect(x(one.privateKey)).not.toBe(x(two.privateKey));
  });

  test('shipped code never asks Node to generate a key pair', async () => {
    const sync = nodeCrypto.generateKeyPairSync;
    const async_ = nodeCrypto.generateKeyPair;
    const refuse = (): never => {
      throw new Error('a key pair job was used');
    };
    nodeCrypto.generateKeyPairSync = refuse as typeof sync;
    nodeCrypto.generateKeyPair = refuse as unknown as typeof async_;
    syncBuiltinESMExports();
    try {
      const made = await generateIdentity('agent.example.com', { postQuantum: false });
      expect(JSON.parse(made.privateKeyJwk).crv).toBe('Ed25519');
      expect(new SoftwareRootOfTrust().publicKeyRaw()).toHaveLength(32);
    } finally {
      nodeCrypto.generateKeyPairSync = sync;
      nodeCrypto.generateKeyPair = async_;
      syncBuiltinESMExports();
    }
  });

  test('no shipped file asks Node to generate a key pair', () => {
    // jose reads Node's key maker when it loads, so a stand-in cannot catch it
    // there: the source is read instead. Comments (examples for readers) are
    // left out.
    const src = join(__dirname, '..', 'src');
    const found: string[] = [];
    for (const name of readdirSync(src, { recursive: true }) as string[]) {
      if (!name.endsWith('.ts') || name.endsWith('.test.ts')) continue;
      const code = readFileSync(join(src, name), 'utf8')
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/^\s*\/\/.*$/gm, '');
      if (/generateKeyPair(Sync)?\s*\(/.test(code)) found.push(name);
    }
    expect(found).toEqual([]);
  });

  test('no example tells a reader to make a key the freezing way', () => {
    // The examples in the shipped files, the README and the website help.
    const root = join(__dirname, '..');
    const files = [join(root, 'README.md'), join(root, '..', '..', 'website', 'src', 'app', 'help', 'help-data.ts')];
    for (const name of readdirSync(join(root, 'src'), { recursive: true }) as string[]) {
      if (name.endsWith('.ts') && !name.endsWith('.test.ts') && name !== 'ed25519-key.ts') {
        files.push(join(root, 'src', name));
      }
    }
    const found = files.filter((file) => {
      try {
        return /generateKeyPair(Sync)?\s*\(/.test(readFileSync(file, 'utf8'));
      } catch {
        return false; // the website is not part of every checkout
      }
    });
    expect(found).toEqual([]);
  });

  test('40,000 keys are made and exported without freezing', async () => {
    // The shipped file, built as it ships, runs in a child process: a frozen
    // process cannot time itself out.
    const { build } = await import('tsup');
    const out = mkdtempSync(join(tmpdir(), 'vouch-keygen-'));
    try {
      await build({
        entry: { key: join(__dirname, '..', 'src', 'ed25519-key.ts') },
        outDir: out,
        format: ['cjs'],
        config: false,
        silent: true,
        dts: false,
      });
      const loop = `
const { newEd25519KeyPair } = require(${JSON.stringify(join(out, 'key.js'))});
for (let i = 0; i < 40000; i++) newEd25519KeyPair().privateKey.export({ format: 'jwk' });
process.stdout.write('done');
`;
      // A small young generation makes the garbage collector run often.
      const args = ['--max-semi-space-size=1', '-e', loop];
      // The child runs beside the test, so the test worker keeps answering Vitest.
      const ran = await promisify(execFile)(process.execPath, args, { timeout: 60_000, killSignal: 'SIGKILL' });
      expect(ran.stdout).toBe('done');
    } finally {
      rmSync(out, { recursive: true, force: true });
    }
  }, 90_000);
});
