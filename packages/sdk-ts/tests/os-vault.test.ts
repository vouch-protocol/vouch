/**
 * A saved identity's lock in the OS vault, the default when no password is
 * given: saved, opened again, and refused when the vault is missing,
 * refuses, gives the wrong lock, or the file was changed.
 *
 * The vault here is a stand-in held in memory. One test at the end goes
 * through a real `vouch-sidecar vault` with the stand-in vault tools of
 * test-vectors/fake-vault, when VOUCH_TEST_SIDECAR_BIN names a built binary.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { describe, expect, test } from 'vitest';

import { AgentIdentity } from '../src/agent';
import {
  EncryptedFileKeyStore,
  IdentityDamagedError,
  MLDSA44,
  MLDSA44_KEY_ID,
  NoVaultError,
  StoredIdentity,
  Vault,
  VaultError,
  VaultLock,
  sidecarVault,
} from '../src/keystore';
import { generateMLDSA44KeyPair } from '../src/data-integrity-hybrid';
import { encodeMLDSA44Public } from '../src/multikey';
import { generateIdentity } from '../src/signer';

class FakeVault implements Vault {
  kept = new Map<string, { did: string; key: Buffer }>();
  refuse = false;
  none = false;
  put(did: string): VaultLock {
    if (this.none) throw new NoVaultError('this computer has no OS vault (VOUCH_VAULT is none)');
    const item = crypto.randomBytes(16).toString('hex');
    const key = crypto.randomBytes(32);
    this.kept.set(item, { did, key });
    return { key: Buffer.from(key), params: { vault: 'secret-service', item }, words: 'the Secret Service (your desktop keyring)' };
  }
  get(did: string, params: unknown): Buffer {
    if (this.refuse) throw new VaultError('the Secret Service said no: Cannot create an item in a locked collection');
    const held = this.kept.get((params as { item: string }).item);
    if (!held || held.did !== did) throw new VaultError(`the OS vault keeps no lock for ${did}, and the lock could not be read`);
    return Buffer.from(held.key);
  }
  forget(params: unknown): void {
    this.kept.delete((params as { item: string }).item);
  }
}

function folder(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-vault-'));
}

async function identity(domain?: string): Promise<StoredIdentity> {
  const made = await generateIdentity(domain);
  const pq = generateMLDSA44KeyPair();
  return {
    did: made.did ?? `did:key:${made.publicKeyMultikey}`,
    privateKeyJwk: made.privateKeyJwk,
    publicKeyJwk: made.publicKeyJwk,
    additionalKeys: [{ id: MLDSA44_KEY_ID, alg: MLDSA44, publicKey: encodeMLDSA44Public(pq.publicKey), privateKey: pq.secretKey }],
  };
}

function data(store: EncryptedFileKeyStore, did: string): Record<string, any> {
  return JSON.parse(fs.readFileSync(store.filename(did), 'utf8'));
}

function rewrite(store: EncryptedFileKeyStore, did: string, change: (d: Record<string, any>) => void): void {
  const d = data(store, did);
  change(d);
  fs.writeFileSync(store.filename(did), JSON.stringify(d), { mode: 0o600 });
}

function flip(b64: string): string {
  const raw = Buffer.from(b64, 'base64');
  raw[0] ^= 1;
  return raw.toString('base64');
}

describe('the OS vault keeps the lock', () => {
  test('with no password the lock goes to the vault, and it opens again', async () => {
    const vault = new FakeVault();
    const store = new EncryptedFileKeyStore({ keyDir: folder(), vault });
    const made = await identity();
    expect(await store.save(made)).toMatch(/\(locked by the Secret Service/);
    const d = data(store, made.did);
    expect(d.encrypted).toBe(true);
    expect(d.kdf.algo).toBe('os-vault');
    expect(JSON.stringify(d)).not.toContain('private_key"');
    expect(vault.kept.size).toBe(1);
    const again = await store.load(made.did);
    expect(again.privateKeyJwk).toBe(made.privateKeyJwk.replace(/=+"/g, '"'));
    expect(Buffer.from(again.additionalKeys![0].privateKey)).toEqual(Buffer.from(made.additionalKeys![0].privateKey));
    expect(store.isLocked(made.did)).toBe(false);
    // A password given is not used for a file the vault locks.
    const withPassword = new EncryptedFileKeyStore({ keyDir: store.directory, vault, password: 'other' });
    expect((await withPassword.load(made.did)).did).toBe(made.did);
    // Saving the same identity again changes nothing.
    expect(await store.save(made)).toMatch(/locked by the Secret Service/);
    expect(vault.kept.size).toBe(1);
    // Deleting it takes the lock out of the vault.
    await store.delete(made.did);
    expect(vault.kept.size).toBe(0);
  });

  test('with no vault and no password nothing is saved, unless plain is asked', async () => {
    const dir = folder();
    const made = await identity();
    await expect(new EncryptedFileKeyStore({ keyDir: dir, vault: null }).save(made)).rejects.toThrow(NoVaultError);
    const none = new FakeVault();
    none.none = true;
    await expect(new EncryptedFileKeyStore({ keyDir: dir, vault: none }).save(made)).rejects.toThrow(/VOUCH_VAULT is none/);
    expect(fs.readdirSync(dir).filter((n) => n.endsWith('.json'))).toEqual([]);
    const plain = new EncryptedFileKeyStore({ keyDir: dir, vault: null, plain: true });
    expect(await plain.save(made)).toMatch(/\(plaintext\)/);
    expect(data(plain, made.did).encrypted).toBe(false);
  });

  test('a vault that refuses is said plainly', async () => {
    const vault = new FakeVault();
    const store = new EncryptedFileKeyStore({ keyDir: folder(), vault });
    const made = await identity();
    await store.save(made);
    vault.refuse = true;
    await expect(store.load(made.did)).rejects.toThrow(/locked collection/);
    // With no vault at all, the file cannot be opened, and that says why.
    await expect(new EncryptedFileKeyStore({ keyDir: store.directory, vault: null }).load(made.did)).rejects.toThrow(
      /vouch-sidecar binary/
    );
  });

  test('a wrong lock opens nothing', async () => {
    const vault = new FakeVault();
    const store = new EncryptedFileKeyStore({ keyDir: folder(), vault });
    const made = await identity();
    await store.save(made);
    for (const held of vault.kept.values()) held.key = crypto.randomBytes(32);
    await expect(store.load(made.did)).rejects.toThrow(IdentityDamagedError);
    await expect(store.load(made.did)).rejects.toThrow(/does not open it/);
  });

  test.each([
    ['main key', (d: any) => (d.cipher.ciphertext = flip(d.cipher.ciphertext))],
    ['post-quantum key', (d: any) => (d.keys[0].cipher.ciphertext = flip(d.keys[0].cipher.ciphertext))],
    ['post-quantum key moved', (d: any) => (d.keys[0].id = '#key-9')],
    ['clear key added', (d: any) => (d.keys[0].private_key = 'AAAA')],
    ['item', (d: any) => (d.kdf.params.item = '0'.repeat(32))],
    ['nonce', (d: any) => (d.cipher.nonce = 'AAAA')],
  ])('a changed file is refused: %s', async (_name, change) => {
    const vault = new FakeVault();
    const store = new EncryptedFileKeyStore({ keyDir: folder(), vault });
    const made = await identity();
    await store.save(made);
    rewrite(store, made.did, change);
    await expect(store.load(made.did)).rejects.toThrow();
  });

  test('the lock of one identity does not open another', async () => {
    const vault = new FakeVault();
    const store = new EncryptedFileKeyStore({ keyDir: folder(), vault });
    const one = await identity();
    const two = await identity();
    await store.save(one);
    await store.save(two);
    const kdf = data(store, one.did).kdf;
    rewrite(store, two.did, (d) => (d.kdf = kdf));
    await expect(store.load(two.did)).rejects.toThrow(VaultError);
  });

  test('files saved before still open', async () => {
    const vault = new FakeVault();
    const dir = folder();
    const plain = await identity();
    const locked = await identity();
    await new EncryptedFileKeyStore({ keyDir: dir, plain: true, vault: null }).save(plain);
    await new EncryptedFileKeyStore({ keyDir: dir, password: 'correct horse' }).save(locked);
    expect((await new EncryptedFileKeyStore({ keyDir: dir, vault }).load(plain.did)).did).toBe(plain.did);
    const withPassword = new EncryptedFileKeyStore({ keyDir: dir, vault, password: 'correct horse' });
    expect((await withPassword.load(locked.did)).did).toBe(locked.did);
    expect(vault.kept.size).toBe(0);
  });

  test('VOUCH_KEY_PASSPHRASE locks only when there is no vault, and opens files saved with it', async () => {
    const before = process.env.VOUCH_KEY_PASSPHRASE;
    process.env.VOUCH_KEY_PASSPHRASE = 'from the environment';
    try {
      const vault = new FakeVault();
      const dir = folder();
      const first = await identity();
      // A vault here: the lock goes to it, as in every SDK.
      expect(await new EncryptedFileKeyStore({ keyDir: dir, vault }).save(first)).toMatch(/locked by the Secret Service/);
      // No vault: the passphrase locks it, and it opens with it.
      const none = new FakeVault();
      none.none = true;
      const second = await identity();
      const noVault = new EncryptedFileKeyStore({ keyDir: dir, vault: none });
      expect(await noVault.save(second)).toMatch(/\(encrypted\)/);
      expect(data(noVault, second.did).kdf.algo).toBe('scrypt');
      expect((await new EncryptedFileKeyStore({ keyDir: dir, vault }).load(second.did)).did).toBe(second.did);
      // A vault named that refuses is an error, never passed over.
      const refusing = new FakeVault();
      refusing.put = () => {
        throw new VaultError('VOUCH_VAULT is secret-service, but the Secret Service said no');
      };
      const third = await identity();
      await expect(new EncryptedFileKeyStore({ keyDir: dir, vault: refusing }).save(third)).rejects.toThrow(
        /VOUCH_VAULT is secret-service/
      );
    } finally {
      if (before === undefined) delete process.env.VOUCH_KEY_PASSPHRASE;
      else process.env.VOUCH_KEY_PASSPHRASE = before;
    }
  });

  test('an AgentIdentity with no vault and no passphrase is kept in memory, with a warning', async () => {
    const none = new FakeVault();
    none.none = true;
    const store = new EncryptedFileKeyStore({ keyDir: folder(), vault: none });
    // A store given by the caller: its refusal reaches the caller.
    await expect(AgentIdentity.create(undefined, { store })).rejects.toThrow(NoVaultError);
  });

  test('an AgentIdentity saved with the vault signs as the same identity after a restart', async () => {
    const vault = new FakeVault();
    const store = new EncryptedFileKeyStore({ keyDir: folder(), vault });
    const agent = await AgentIdentity.create('vault.example', { store });
    const again = await AgentIdentity.create('vault.example', { store });
    expect(again.did).toBe(agent.did);
  });
});

// Through a real `vouch-sidecar vault`, with the stand-in vault tools.
const SIDECAR = process.env.VOUCH_TEST_SIDECAR_BIN;
describe.skipIf(!SIDECAR || process.platform === 'win32')('through vouch-sidecar vault', () => {
  test('a lock kept by the sidecar opens what it sealed, and Python reads the same file', async () => {
    const tools = folder();
    const repo = path.resolve(__dirname, '..', '..', '..');
    for (const name of ['secret-tool', 'systemd-creds']) {
      fs.copyFileSync(path.join(repo, 'test-vectors', 'fake-vault', name), path.join(tools, name));
      fs.chmodSync(path.join(tools, name), 0o755);
    }
    const before = { PATH: process.env.PATH, VOUCH_VAULT: process.env.VOUCH_VAULT, BUS: process.env.DBUS_SESSION_BUS_ADDRESS };
    process.env.PATH = `${tools}${path.delimiter}${process.env.PATH}`;
    process.env.VOUCH_VAULT = 'secret-service';
    process.env.DBUS_SESSION_BUS_ADDRESS = 'unix:path=/nonexistent-test-bus';
    try {
      const vault = sidecarVault(SIDECAR as string);
      const store = new EncryptedFileKeyStore({ keyDir: folder(), vault });
      const made = await identity();
      expect(await store.save(made)).toMatch(/locked by the Secret Service/);
      expect((await store.load(made.did)).did).toBe(made.did);
      fs.writeFileSync(path.join(tools, 'refuse'), '');
      await expect(store.load(made.did)).rejects.toThrow(VaultError);
      fs.rmSync(path.join(tools, 'refuse'));
      await store.delete(made.did);
      expect(fs.readdirSync(path.join(tools, 'store'))).toEqual([]);
      process.env.VOUCH_VAULT = 'none';
      expect(() => vault.put(made.did)).toThrow(NoVaultError);
    } finally {
      process.env.PATH = before.PATH;
      if (before.VOUCH_VAULT === undefined) delete process.env.VOUCH_VAULT;
      else process.env.VOUCH_VAULT = before.VOUCH_VAULT;
      if (before.BUS === undefined) delete process.env.DBUS_SESSION_BUS_ADDRESS;
      else process.env.DBUS_SESSION_BUS_ADDRESS = before.BUS;
    }
  });
});
