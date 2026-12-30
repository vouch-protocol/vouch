/**
 * Keystore rules from the third review: which file an AgentIdentity may use, files
 * saved by the first release under its file names, delete and migrate edge
 * cases, and the reader limits every implementation shares.
 */

import * as fs from 'fs';
import { createRequire, syncBuiltinESMExports } from 'module';
import * as os from 'os';
import * as path from 'path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { AgentIdentity } from '../src/agent';
import {
  EncryptedFileKeyStore,
  IdentityExistsError,
  IdentityNotFoundError,
  MemoryKeyStore,
  type StoredIdentity,
} from '../src/keystore';
import { nestingTooDeep, parsePyJson, PyJsonError } from '../src/pycompat';
import { generateIdentity } from '../src/signer';

const FIXTURES = path.join(__dirname, 'fixtures', 'keystore');
const PY = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'python-identity.json'), 'utf8')) as {
  main: { did: string };
};

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-round3-'));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

const store = (password?: string, keyDir = dir) => new EncryptedFileKeyStore({ keyDir, password, plain: password === undefined });

async function identityFor(did: string): Promise<StoredIdentity> {
  const keys = await generateIdentity();
  return { did, privateKeyJwk: keys.privateKeyJwk, publicKeyJwk: keys.publicKeyJwk };
}

/** A file in the layout the first release of this store wrote. */
function earlierLayout(identity: StoredIdentity): string {
  return JSON.stringify({
    v: 1,
    did: identity.did,
    publicKeyJwk: identity.publicKeyJwk,
    encrypted: false,
    privateKeyJwk: identity.privateKeyJwk,
  });
}

function writeUnlockedPython(change: (text: string) => string): string {
  const file = store().filename(PY.main.did);
  fs.writeFileSync(file, change(fs.readFileSync(path.join(FIXTURES, 'python-unlocked.json'), 'utf8')), {
    mode: 0o600,
  });
  return file;
}

describe('AgentIdentity.create uses only the identity saved under its DID', () => {
  it('refuses a file of another DID that maps to the same name', async () => {
    // did:web:a.example:3A8443 and did:web:a.example%3A8443 share a file name.
    const a = await AgentIdentity.create('a.example:3A8443', { store: store('pw') });
    const b = await AgentIdentity.create('a.example%3A8443', { store: store('pw', path.join(dir, 'other')) });
    fs.copyFileSync(
      path.join(dir, 'other', fs.readdirSync(path.join(dir, 'other'))[0]),
      path.join(dir, 'backup-port-form.json')
    );
    await expect(AgentIdentity.create('a.example%3A8443', { store: store('pw') })).rejects.toThrow(
      'the keystore file for did:web:a.example%3A8443 names a different identity'
    );
    // a's identity is never handed out under b's DID.
    expect(b.did).toBe('did:web:a.example%3A8443');
    expect(a.did).toBe('did:web:a.example:3A8443');
  });

  it('does not use a copy saved under another name', async () => {
    const copy = await identityFor('did:web:agent.example');
    fs.writeFileSync(path.join(dir, 'my-agent.json'), earlierLayout(copy), { mode: 0o600 });
    const agent = await AgentIdentity.create('agent.example', { store: store() });
    expect(agent.did).toBe('did:web:agent.example');
    expect(agent.publicKeyJwk).not.toBe(copy.publicKeyJwk);
    expect(fs.existsSync(store().filename('did:web:agent.example'))).toBe(true);
  });

  it('uses the identity a concurrent first run saved', async () => {
    const winner = await identityFor('did:web:race.example');
    class Racing extends EncryptedFileKeyStore {
      private raced = false;
      async save(identity: StoredIdentity): Promise<string> {
        if (!this.raced) {
          this.raced = true;
          await store().save(winner);
        }
        return super.save(identity);
      }
    }
    const agent = await AgentIdentity.create('race.example', { store: new Racing({ keyDir: dir }) });
    expect(agent.publicKeyJwk).toBe(winner.publicKeyJwk);
  });

  it('works with the memory store too', async () => {
    const memory = new MemoryKeyStore();
    await expect(memory.load('did:web:none.example')).rejects.toBeInstanceOf(IdentityNotFoundError);
    const first = await AgentIdentity.create('mem.example', { store: memory });
    const second = await AgentIdentity.create('mem.example', { store: memory });
    expect(second.publicKeyJwk).toBe(first.publicKeyJwk);
  });
});

describe('files saved by the first release under its file names', () => {
  // The first release named files by UTF-16 units: a character above U+FFFF
  // became two hyphens.
  const did = 'did:web:\u{1f600}.example';
  const earlierName = 'did-web---.example.json';

  it('are found by load, migrate and AgentIdentity.create', async () => {
    expect(path.basename(store().filename(did))).toBe('did-web--.example.json');
    const identity = await identityFor(did);
    fs.writeFileSync(path.join(dir, earlierName), earlierLayout(identity), { mode: 0o600 });
    expect((await store().load(did)).privateKeyJwk).toBe(identity.privateKeyJwk);
    const agent = await AgentIdentity.create('\u{1f600}.example', { store: store() });
    expect(agent.publicKeyJwk).toBe(identity.publicKeyJwk);
    // Saving the same identity again does not write a second copy.
    expect(fs.readdirSync(dir)).toEqual([earlierName]);
    // migrate writes it under its own name in the current layout and removes the old file.
    await store().migrate(did);
    expect(fs.readdirSync(dir)).toEqual(['did-web--.example.json']);
    expect(JSON.parse(fs.readFileSync(store().filename(did), 'utf8')).id).toBe(did);
    expect((await store().load(did)).privateKeyJwk).toBe(identity.privateKeyJwk);
  });

  it('are used only when they name the DID', async () => {
    const other = await identityFor('did:web:other.example');
    fs.writeFileSync(path.join(dir, earlierName), earlierLayout(other), { mode: 0o600 });
    await expect(store().load(did)).rejects.toBeInstanceOf(IdentityNotFoundError);
  });
});

describe('delete', () => {
  it('removes a damaged or cut-off file under the DID name', async () => {
    const identity = await identityFor('did:web:gone.example');
    await store().save(identity);
    const file = store().filename(identity.did);
    const text = fs.readFileSync(file, 'utf8');
    fs.writeFileSync(file, text.slice(0, text.length / 2));
    await store().delete(identity.did);
    expect(fs.existsSync(file)).toBe(false);
    fs.writeFileSync(file, Buffer.from([0xff, 0xfe]));
    await store().delete(identity.did);
    expect(fs.existsSync(file)).toBe(false);
  });

  it('refuses a readable file of a different identity, and a folder', async () => {
    const identity = await identityFor('did:web:a.example');
    await store().save(identity);
    await expect(store().delete('did-web-a.example')).rejects.toThrow(
      'the keystore file for did-web-a.example holds a different identity, so it was left as it is'
    );
    expect(fs.existsSync(store().filename(identity.did))).toBe(true);
    fs.mkdirSync(store().filename('did:web:folder.example'));
    await expect(store().delete('did:web:folder.example')).rejects.toThrow('is a folder');
  });

  it('leaves a file it cannot read at all, and says why', async () => {
    if (process.platform === 'win32' || process.getuid?.() === 0) return;
    // did:web:a:b.example and did:web:a-b.example share one file name.
    const identity = await identityFor('did:web:a-b.example');
    await store().save(identity);
    const file = store().filename('did:web:a:b.example');
    expect(file).toBe(store().filename(identity.did));
    fs.chmodSync(file, 0o000);
    try {
      await expect(store().delete('did:web:a:b.example')).rejects.toMatchObject({ code: 'EACCES' });
      await expect(store().delete(identity.did)).rejects.toMatchObject({ code: 'EACCES' });
      expect(fs.existsSync(file)).toBe(true);
    } finally {
      fs.chmodSync(file, 0o600);
    }
    expect((await store().load(identity.did)).privateKeyJwk).toBe(identity.privateKeyJwk);
  });
});

describe("a store of the caller's own", () => {
  /** A store like the ones 3.0.0 shipped: load throws a plain Error for a missing DID. */
  function plainStore() {
    const items = new Map<string, StoredIdentity>();
    const loads: string[] = [];
    return {
      loads,
      store: {
        name: 'custom',
        async save(identity: StoredIdentity) {
          items.set(identity.did, identity);
          return 'custom';
        },
        async load(did: string) {
          loads.push(did);
          const found = items.get(did);
          if (!found) throw new Error(`Identity ${did} not found`);
          return found;
        },
        async list() {
          return [...items.keys()];
        },
        async delete(did: string) {
          items.delete(did);
        },
      },
    };
  }

  it('is asked for its list first, so a missing identity is minted, then kept', async () => {
    const { store: custom, loads } = plainStore();
    const first = await AgentIdentity.create('custom.example', { store: custom });
    expect(first.did).toBe('did:web:custom.example');
    expect(loads).toEqual([]);
    const second = await AgentIdentity.create('custom.example', { store: custom });
    expect(second.publicKeyJwk).toBe(first.publicKeyJwk);
    expect(loads).toEqual(['did:web:custom.example']);
  });

  it('still has to give back the identity it was asked for', async () => {
    const { store: custom } = plainStore();
    const other = await identityFor('did:web:other.example');
    await custom.save(other);
    // A store that lists the DID but hands back another identity is refused.
    const lying = { ...custom, list: async () => ['did:web:custom.example'], load: async () => other };
    await expect(AgentIdentity.create('custom.example', { store: lying })).rejects.toThrow(
      'the keystore file for did:web:custom.example names a different identity'
    );
    // A load that fails for a listed DID is not taken as "missing".
    const failing = { ...custom, list: async () => ['did:web:custom.example'], load: async () => { throw new Error('disk on fire'); } };
    await expect(AgentIdentity.create('custom.example', { store: failing })).rejects.toThrow('disk on fire');
  });
});

describe('a key folder named through a link and ".."', () => {
  it('is found where the operating system finds it, as Python finds it', async () => {
    if (process.platform === 'win32') return;
    // dir/sublink leads to dir/real/sub, so dir/sublink/../keys is dir/real/keys.
    fs.mkdirSync(path.join(dir, 'real', 'sub'), { recursive: true });
    fs.mkdirSync(path.join(dir, 'real', 'keys'));
    fs.symlinkSync(path.join(dir, 'real', 'sub'), path.join(dir, 'sublink'));
    const keyDir = `${dir}/sublink/../keys`;
    const identity = await identityFor('did:web:far.example');
    await store(undefined, keyDir).save(identity);
    expect(fs.readdirSync(path.join(dir, 'real', 'keys'))).toEqual(['did-web-far.example.json']);
    expect(fs.existsSync(path.join(dir, 'keys'))).toBe(false);
    expect(store(undefined, keyDir).filename(identity.did)).toBe(`${keyDir}/did-web-far.example.json`);
    expect((await store(undefined, keyDir).list())).toEqual([identity.did]);
    expect((await store(undefined, keyDir).load(identity.did)).privateKeyJwk).toBe(identity.privateKeyJwk);
    // A link inside the folder that leads out of it is still refused.
    fs.symlinkSync(path.join(dir, 'elsewhere.json'), path.join(dir, 'real', 'keys', 'did-web-out.example.json'));
    expect(() => store(undefined, keyDir).filename('did:web:out.example')).toThrow('is a link');
  });
});

describe('strict base64url', () => {
  it('takes no padding, or exactly the padding the length needs', async () => {
    const { strictB64url } = await import('../src/pycompat');
    const cases: Array<[string, number | null]> = [
      ['AA', 1], ['AA==', 1], ['AA=', null], ['AA===', null],
      ['AAA', 2], ['AAA=', 2], ['AAA==', null],
      ['AAAA', 3], ['AAAA=', null], ['AAAA==', null],
      ['A', null], ['A===', null], ['', null], ['==', null], ['AB', null], ['AA==\n', null],
    ];
    for (const [text, length] of cases) {
      let got: number | null;
      try {
        got = strictB64url(text).length;
      } catch {
        got = null;
      }
      expect([text, got]).toEqual([text, length]);
    }
  });
});

describe('migrate', () => {
  it('leaves the file alone when it changes while it is converted', async () => {
    const identity = await identityFor('did:web:busy.example');
    const file = store().filename(identity.did);
    fs.writeFileSync(file, earlierLayout(identity), { mode: 0o600 });
    const nodeFs = createRequire(__filename)('fs') as typeof fs;
    const realFsync = nodeFs.fsyncSync;
    nodeFs.fsyncSync = (fd) => {
      realFsync(fd);
      nodeFs.writeFileSync(file, 'another program wrote this');
    };
    syncBuiltinESMExports();
    try {
      await expect(store().migrate(identity.did)).rejects.toThrow(
        'the identity file for did:web:busy.example changed while it was being converted; try again'
      );
    } finally {
      nodeFs.fsyncSync = realFsync;
      syncBuiltinESMExports();
    }
    expect(fs.readFileSync(file, 'utf8')).toBe('another program wrote this');
    expect(fs.readdirSync(dir)).toEqual([path.basename(file)]);
  });

  it('refuses a file that names a different DID', async () => {
    const identity = await identityFor('did:web:a.example');
    // The file name of "did-web-a.example" is also the name of did:web:a.example.
    fs.writeFileSync(store().filename('did-web-a.example'), earlierLayout(identity), { mode: 0o600 });
    const before = fs.readFileSync(store().filename('did-web-a.example'));
    await expect(store().migrate('did-web-a.example')).rejects.toThrow(
      'the keystore file for did-web-a.example names a different identity'
    );
    expect(fs.readFileSync(store().filename('did-web-a.example'))).toEqual(before);
  });
});

describe('the shared reader limits', () => {
  const nested = (levels: number) => '['.repeat(levels) + ']'.repeat(levels);

  it('refuses nesting deeper than 64 levels, before anything else', async () => {
    // The file object is level 1, so 63 lists inside reach 64.
    writeUnlockedPython((t) => t.replace('"algo": "Ed25519",', `"x": ${nested(63)},\n  "algo": "Ed25519",`));
    expect((await store().load(PY.main.did)).did).toBe(PY.main.did);
    writeUnlockedPython((t) => t.replace('"algo": "Ed25519",', `"x": ${nested(64)},\n  "algo": "Ed25519",`));
    await expect(store().load(PY.main.did)).rejects.toThrow(
      'identity file is damaged: it is nested too deeply (more than 64 levels)'
    );
    // Brackets inside strings do not count; deep nesting wins over other damage.
    writeUnlockedPython((t) => t.replace('"algo": "Ed25519",', `"x": "${nested(100).replace(/\]/g, '\\\\]')}",\n  "algo": "Ed25519",`));
    expect((await store().load(PY.main.did)).did).toBe(PY.main.did);
    const file = store().filename(PY.main.did);
    fs.writeFileSync(file, Buffer.concat([Buffer.from(`{"x": ${'['.repeat(70)}`), Buffer.from([0xff])]));
    await expect(store().load(PY.main.did)).rejects.toThrow('it is nested too deeply (more than 64 levels)');
    // Nesting a JavaScript stack could not hold is refused by the same rule.
    fs.writeFileSync(file, `{"x": ${nested(200000)}}`);
    await expect(store().load(PY.main.did)).rejects.toThrow('it is nested too deeply');
  });

  it('refuses an integer longer than 4300 digits', async () => {
    writeUnlockedPython((t) => t.replace('"algo": "Ed25519",', `"x": ${'9'.repeat(4300)},\n  "algo": "Ed25519",`));
    expect((await store().load(PY.main.did)).did).toBe(PY.main.did);
    writeUnlockedPython((t) => t.replace('"algo": "Ed25519",', `"x": -${'9'.repeat(4301)},\n  "algo": "Ed25519",`));
    await expect(store().load(PY.main.did)).rejects.toThrow('identity file is damaged: it holds a number that is too long');
  });

  it('reads the JWK strings strictly too', async () => {
    const editJwk = (member: string, value: string) =>
      writeUnlockedPython((t) => {
        const data = JSON.parse(t);
        data.private_key = data.private_key.replace('"kty":"OKP"', `"kty":"OKP","${member}":${value}`);
        return JSON.stringify(data, null, 2);
      });
    editJwk('extra', 'NaN');
    await expect(store().load(PY.main.did)).rejects.toThrow('identity file is damaged: its Ed25519 key cannot be read');
    editJwk('extra', '-Infinity');
    await expect(store().load(PY.main.did)).rejects.toThrow('its Ed25519 key cannot be read');
    editJwk('extra', '1'.repeat(4301));
    await expect(store().load(PY.main.did)).rejects.toThrow('identity file is damaged: it holds a number that is too long');
    // Depth is checked in the JWK text before it is parsed, as in the file.
    editJwk('extra', nested(64));
    await expect(store().load(PY.main.did)).rejects.toThrow(
      'identity file is damaged: it is nested too deeply (more than 64 levels)'
    );
    editJwk('extra', nested(63));
    expect((await store().load(PY.main.did)).did).toBe(PY.main.did);
    // Only text is a JWK.
    for (const value of [5, null, { kty: 'OKP' }, ['x']]) {
      writeUnlockedPython((t) => JSON.stringify({ ...JSON.parse(t), private_key: value }, null, 2));
      await expect(store().load(PY.main.did)).rejects.toThrow('identity file is damaged: its Ed25519 key cannot be read');
    }
  });

  it('checks that a file named on purpose is still the one it resolved when it opens it', async () => {
    const { readIdentityFile } = await import('../src/keystore');
    const file = path.join(dir, 'key.json');
    const other = path.join(dir, 'other.json');
    fs.writeFileSync(file, '{"x": 1}');
    fs.writeFileSync(other, '{"x": 2}');
    const nodeFs = createRequire(__filename)('fs') as typeof fs;
    const realOpen = nodeFs.openSync;
    let swapped = false;
    nodeFs.openSync = ((p: fs.PathLike, ...rest: unknown[]) => {
      // Another program replaces the file between the check and the open.
      if (!swapped && String(p) === file) {
        swapped = true;
        nodeFs.renameSync(other, file);
      }
      return (realOpen as (...args: unknown[]) => number)(p, ...rest);
    }) as typeof fs.openSync;
    syncBuiltinESMExports();
    try {
      expect(() => readIdentityFile(file, { followLinks: true })).toThrow(
        'identity file is damaged: it was replaced while it was being read'
      );
    } finally {
      nodeFs.openSync = realOpen;
      syncBuiltinESMExports();
    }
    expect(swapped).toBe(true);
    expect(readIdentityFile(file, { followLinks: true }).data).toEqual({ x: 2 });
  });

  it('refuses scrypt settings with N of 2^(16r) or more', async () => {
    const lock = await identityFor('did:web:scrypt.example');
    await store('pw').save(lock);
    const file = store().filename(lock.did);
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    for (const [n, r] of [[2 ** 16, 1], [2 ** 17, 1], [2 ** 32, 2]]) {
      data.kdf.params.n = n;
      data.kdf.params.r = r;
      fs.writeFileSync(file, JSON.stringify(data));
      await expect(store('pw').load(lock.did)).rejects.toThrow('identity file is damaged: its passphrase settings are malformed');
    }
  });

  it('reads with its own stack, so deep text never runs out of call stack', () => {
    const deep = nested(100000);
    let value = parsePyJson(deep, { maxDepth: Infinity }) as unknown[];
    let levels = 1;
    while (value.length) {
      value = value[0] as unknown[];
      levels++;
    }
    expect(levels).toBe(100000);
    // Python's decoder stops at 9997 levels; so does this reader by default.
    expect(() => parsePyJson(nested(9997))).not.toThrow();
    expect(() => parsePyJson(nested(9998))).toThrow(PyJsonError);
    expect(nestingTooDeep(nested(64), 64)).toBe(false);
    expect(nestingTooDeep(nested(65), 64)).toBe(true);
    expect(nestingTooDeep('"[[[[\\"[[[["' + nested(64), 64)).toBe(false);
  });

  it('lists only regular files', async () => {
    const identity = await identityFor('did:web:listed.example');
    await store().save(identity);
    fs.mkdirSync(path.join(dir, 'folder.json'));
    fs.writeFileSync(path.join(dir, 'deep.json'), `{"id": "did:web:deep.example", "x": ${nested(70)}}`);
    expect(await store().list()).toEqual(['did:web:listed.example']);
  });

  it('never reports an existing identity as missing when a save races', async () => {
    const identity = await identityFor('did:web:twice.example');
    await store().save(identity);
    const other = await identityFor('did:web:twice.example');
    await expect(store().save(other)).rejects.toBeInstanceOf(IdentityExistsError);
  });
});
