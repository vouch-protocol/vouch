/**
 * An AgentIdentity made twice for the same domain keeps the identity it saved the
 * first time, as `vouch init` keeps an existing identity, and saving an
 * identity that is already saved changes nothing.
 */

import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterEach, beforeEach, describe, expect, test } from 'vitest';

import { AgentIdentity, EncryptedFileKeyStore, IdentityExistsError, generateIdentity } from '../src';

const INTENT = { action: 'read', target: 'did:web:files', resource: 'https://files/x' };

let home: string;
let keyDir: string;

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-agent-'));
  keyDir = path.join(home, '.vouch', 'keys');
});
afterEach(() => {
  fs.rmSync(home, { recursive: true, force: true });
});

describe('AgentIdentity persistence', () => {
  test('a second run with a password keeps the saved identity', () => {
    // The default store lives in the home folder, so each run is a separate
    // process with HOME pointed at a temporary folder (a test worker cannot
    // move the home folder of the process it runs in).
    const script = path.join(home, 'run.ts');
    fs.writeFileSync(
      script,
      `import { AgentIdentity } from ${JSON.stringify(path.join(__dirname, '..', 'src'))};\n` +
      `AgentIdentity.create('agent.example', { password: 'pw' }).then(async (a) => {\n` +
      `  const signed = await a.sign(${JSON.stringify(INTENT)});\n` +
      `  console.log(JSON.stringify({ did: a.did, key: a.publicKeyJwk, at: a.storedAt, signed }));\n` +
      `});\n`
    );
    const run = () => {
      const out = spawnSync(path.join(__dirname, '..', 'node_modules', '.bin', 'vite-node'), [script], {
        env: { ...process.env, HOME: home, VOUCH_KEY: '', VOUCH_KEY_PASSPHRASE: '' },
        encoding: 'utf8',
      });
      expect(out.status, out.stderr).toBe(0);
      return JSON.parse(out.stdout.trim().split('\n').pop() as string);
    };
    const first = run();
    const file = path.join(keyDir, 'did-web-agent.example.json');
    const before = fs.readFileSync(file);
    const second = run();
    expect(second.did).toBe(first.did);
    expect(second.key).toBe(first.key);
    expect(second.at).toContain('encrypted');
    expect(fs.readFileSync(file)).toEqual(before);
    expect(JSON.parse(fs.readFileSync(file, 'utf8')).encrypted).toBe(true);
    // Both runs sign as the same agent.
    expect(second.signed.proof.verificationMethod).toBe(first.signed.proof.verificationMethod);
  }, 60_000);

  test('a second run with an explicit store keeps the saved identity', async () => {
    const store = new EncryptedFileKeyStore({ keyDir, password: 'pw' });
    const first = await AgentIdentity.create('agent.example', { store });
    const second = await AgentIdentity.create('agent.example', { store });
    expect(second.publicKeyJwk).toBe(first.publicKeyJwk);
    // A wrong password is still an error, not a new identity.
    await expect(
      AgentIdentity.create('agent.example', { store: new EncryptedFileKeyStore({ keyDir, password: 'wrong' }) })
    ).rejects.toThrow();
  });

  test('saving an agent loaded from its store changes nothing', async () => {
    const store = new EncryptedFileKeyStore({ keyDir, password: 'pw' });
    const made = await AgentIdentity.create('agent.example', { store });
    const file = store.filename(made.did);
    const before = fs.readFileSync(file);
    const loaded = await AgentIdentity.fromStore(made.did, store);
    expect(await loaded.save(undefined, { keyDir, password: 'pw' })).toContain('encrypted');
    expect(await loaded.save(store)).toContain('encrypted');
    expect(fs.readFileSync(file)).toEqual(before);
  });

  test('a different identity under the same DID is still refused', async () => {
    const store = new EncryptedFileKeyStore({ keyDir, password: 'pw' });
    await AgentIdentity.create('agent.example', { store });
    const other = await generateIdentity('agent.example');
    const impostor = AgentIdentity.load(other.privateKeyJwk, other.did!, { publicKeyJwk: other.publicKeyJwk });
    await expect(impostor.save(store)).rejects.toBeInstanceOf(IdentityExistsError);
  });

  test('a did:key agent is new on every run', async () => {
    const store = new EncryptedFileKeyStore({ keyDir, password: 'pw' });
    const a = await AgentIdentity.create(undefined, { store });
    const b = await AgentIdentity.create(undefined, { store });
    expect(a.did).not.toBe(b.did);
  });
});
