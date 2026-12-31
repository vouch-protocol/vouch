import { execSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { expect, it } from 'vitest';

import { AgentIdentity } from '../src/agent';
import { EncryptedFileKeyStore } from '../src/keystore';
import { readRegularFile, settled, vouchDir } from '../src/readfile';

it('does not take half of a text for the whole while its owner writes it', () => {
  const seen = ['{"a":', '{"a": 1', '{"a": 1}', '{"a": 1}', 'later'].map((text) => Buffer.from(text));
  expect(settled(() => seen.shift()!).toString()).toBe('{"a": 1}');
});

it('reads a plain file and no more than it was asked to', () => {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-read-'));
  const file = path.join(folder, 'grant.json');
  fs.writeFileSync(file, 'x'.repeat(90000));
  expect(readRegularFile(file, 10)).toHaveLength(11);
  expect(readRegularFile(file, 1 << 20)).toHaveLength(90000);
  expect(() => readRegularFile(folder, 10)).toThrow(/not a file|EISDIR/);
  fs.rmSync(folder, { recursive: true });
});

it('looks for identities where `vouch init` saved them', () => {
  const before = process.env.VOUCH_DIR;
  try {
    process.env.VOUCH_DIR = '/srv/vouch';
    expect(new EncryptedFileKeyStore().directory).toBe('/srv/vouch/keys');
    process.env.VOUCH_DIR = '~/second';
    expect(new EncryptedFileKeyStore().directory).toBe(path.join(os.homedir(), 'second', 'keys'));
    delete process.env.VOUCH_DIR;
    expect(new EncryptedFileKeyStore().directory).toBe(path.join(os.homedir(), '.vouch', 'keys'));
  } finally {
    if (before === undefined) delete process.env.VOUCH_DIR;
    else process.env.VOUCH_DIR = before;
  }
});

it('does not make a new key while the saved one is still in ~/.vouch', async () => {
  const before = { ...process.env };
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'home-'));
  try {
    if (process.platform === 'win32') process.env.USERPROFILE = home;
    else process.env.HOME = home;
    delete process.env.VOUCH_DIR;
    delete process.env.VOUCH_KEY;
    process.env.VOUCH_KEY_PASSPHRASE = 'correct horse battery';
    const saved = await AgentIdentity.create('agent.example.com');
    process.env.VOUCH_DIR = path.join(home, "my agent's");
    const lost = await AgentIdentity.create('agent.example.com').catch((e: Error) => e);
    expect(String(lost)).toMatch(/is saved in .*\.vouch\/keys, and VOUCH_DIR now makes/);
    const inMemory = await AgentIdentity.create('agent.example.com', { persist: false });
    await expect(inMemory.save(undefined, { password: 'x' })).rejects.toThrow(/is saved in/);
    expect(fs.existsSync(path.join(process.env.VOUCH_DIR, 'keys'))).toBe(false);
    // The command it prints is the whole fix.
    execSync(String(lost).split('Move it: ')[1]);
    expect((await AgentIdentity.create('agent.example.com')).publicKeyJwk).toBe(saved.publicKeyJwk);
    // Any other name is new here, and gets a key.
    expect((await AgentIdentity.create('other.example.com')).did).toBe('did:web:other.example.com');
  } finally {
    process.env = before;
    fs.rmSync(home, { recursive: true });
  }
});

it('takes the home folder that Python and Go take', () => {
  const on = Object.getOwnPropertyDescriptor(process, 'platform')!;
  try {
    Object.defineProperty(process, 'platform', { value: 'win32' });
    expect(vouchDir({ HOME: '/h', USERPROFILE: '/users/bob' })).toBe('/users/bob/.vouch');
  } finally {
    Object.defineProperty(process, 'platform', on);
  }
  expect(vouchDir({ HOME: '/h', USERPROFILE: '/users/bob' })).toBe('/h/.vouch');
});
