/**
 * A saved identity is used only under the DID its file names. Every reader
 * asks for one DID, and a file that names another one is refused.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { AgentIdentity, EncryptedFileKeyStore, MemoryKeyStore, generateIdentity } from '../src';
import { IdentityError, IdentityLockedError, WrongPasswordError, type StoredIdentity } from '../src/keystore';

const MINE = 'did:web:mine.example';
const OTHER = 'did:web:other.example';
const WORDS = 'names a different identity';

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-names-'));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

const store = (password?: string) => new EncryptedFileKeyStore({ keyDir: dir, password, plain: password === undefined });

async function identityFor(did: string): Promise<StoredIdentity> {
  const keys = await generateIdentity();
  return { did, privateKeyJwk: keys.privateKeyJwk, publicKeyJwk: keys.publicKeyJwk };
}

/** Save OTHER, then put its file where the one of MINE goes. */
async function swapped(password?: string): Promise<void> {
  await store(password).save(await identityFor(OTHER));
  fs.copyFileSync(store().filename(OTHER), store().filename(MINE));
}

const readers: Record<string, (s: EncryptedFileKeyStore) => Promise<unknown>> = {
  load: (s) => s.load(MINE),
  ensurePostQuantumKey: (s) => s.ensurePostQuantumKey(MINE),
  'AgentIdentity.fromStore': (s) => AgentIdentity.fromStore(MINE, s),
  'AgentIdentity.create': (s) => AgentIdentity.create('mine.example', { store: s }),
};

describe('a file that names another DID', () => {
  for (const [name, read] of Object.entries(readers)) {
    it.each([undefined, 'correct horse'])(`is refused by ${name}`, async (password) => {
      await swapped(password);
      const before = fs.readFileSync(store().filename(MINE));
      const error = await read(store(password)).then(
        () => undefined,
        (e: Error) => e,
      );
      expect(error).toBeInstanceOf(IdentityError);
      expect(error?.message).toContain(WORDS);
      expect(error?.message).toContain(MINE);
      expect(fs.readFileSync(store().filename(MINE))).toEqual(before);
      expect((await store(password).load(OTHER)).did).toBe(OTHER);
    });
  }

  it('is refused before a passphrase is asked for or tried', async () => {
    await swapped('correct horse');
    for (const password of [undefined, 'wrong']) {
      const error = await store(password).load(MINE).then(
        () => undefined,
        (e: Error) => e,
      );
      expect(error?.message).toContain(WORDS);
      expect(error).not.toBeInstanceOf(IdentityLockedError);
      expect(error).not.toBeInstanceOf(WrongPasswordError);
    }
    expect([store().isLocked(OTHER), store().isLocked(MINE)]).toEqual([true, false]);
  });

  it('is refused in the layout of earlier releases too', async () => {
    const other = await identityFor(OTHER);
    const { did, privateKeyJwk, publicKeyJwk } = other;
    const text = JSON.stringify({ v: 1, did, publicKeyJwk, encrypted: false, privateKeyJwk });
    fs.writeFileSync(store().filename(MINE), text, { mode: 0o600 });
    await expect(store().load(MINE)).rejects.toThrow(WORDS);
    fs.writeFileSync(store().filename(OTHER), text, { mode: 0o600 });
    expect((await store().load(OTHER)).did).toBe(OTHER);
  });

  it.each(['did:web:Mine.example', 'did:web:mine.example ', '', 5, null, ['did:web:mine.example']])(
    'the DID has to be the same text (%j)',
    async (named) => {
      await store().save(await identityFor(MINE));
      const file = store().filename(MINE);
      const data = JSON.parse(fs.readFileSync(file, 'utf8'));
      fs.writeFileSync(file, JSON.stringify({ ...data, id: named }));
      await expect(store().load(MINE)).rejects.toThrow(WORDS);
    },
  );

  it('one that names no DID is damaged, as before', async () => {
    await store().save(await identityFor(MINE));
    const file = store().filename(MINE);
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    delete data.id;
    fs.writeFileSync(file, JSON.stringify(data));
    await expect(store().load(MINE)).rejects.toThrow("it has no 'id' field");
  });

  it('is refused from a store of your own', async () => {
    const memory = new MemoryKeyStore();
    await memory.save(await identityFor(OTHER));
    const lying = Object.assign(new MemoryKeyStore(), { load: () => memory.load(OTHER) });
    await expect(AgentIdentity.fromStore(MINE, lying)).rejects.toThrow(WORDS);
    expect((await AgentIdentity.fromStore(OTHER, lying)).did).toBe(OTHER);
  });
});
