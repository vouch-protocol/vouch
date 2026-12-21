import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { expect, it } from 'vitest';

import { EncryptedFileKeyStore } from '../src/keystore';
import { readRegularFile, settled } from '../src/readfile';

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
