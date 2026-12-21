/**
 * The TypeScript keystore reads and writes the identity files `vouch init`
 * (Python KeyManager) uses.
 *
 * The fixtures under tests/fixtures/keystore were written by the Python
 * keystore (make_python_fixtures.py) and by this store (make-ts-fixtures.ts).
 * tamper-cases.json lists changes to the Python files with what the Python
 * keystore says about each one; this store must say exactly the same.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import { createRequire, syncBuiltinESMExports } from 'module';
import * as os from 'os';
import * as path from 'path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { generateMLDSA44KeyPair } from '../src/data-integrity-hybrid';
import {
  EncryptedFileKeyStore,
  IdentityDamagedError,
  IdentityError,
  IdentityExistsError,
  IdentityLockedError,
  IdentityNotFoundError,
  WrongPasswordError,
  type StoredIdentity,
} from '../src/keystore';
import { encodeMLDSA44Public } from '../src/multikey';
import { parsePyJson, PyFloat, pyB64Decode, pyJsonDumps } from '../src/pycompat';
import { generateIdentity } from '../src/signer';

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

function fixture<T = Record<string, unknown>>(name: string): T {
  return JSON.parse(fs.readFileSync(path.join(FIXTURES, name), 'utf8')) as T;
}

interface IdentitySummary {
  did: string;
  private_key_jwk: string;
  public_key_jwk: string;
  ed25519_seed_hex: string;
  mldsa44_public_key: string;
  mldsa44_private_key_sha256: string;
}

interface Expected {
  passphrase: string;
  main: IdentitySummary;
  unicode: IdentitySummary;
}

const sha256 = (bytes: Uint8Array): string =>
  crypto.createHash('sha256').update(bytes).digest('hex');

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-keystore-'));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

/** Put a fixture file where the store looks for `did`. */
function place(name: string, did: string): void {
  const store = new EncryptedFileKeyStore({ keyDir: dir });
  fs.writeFileSync(store.filename(did), fs.readFileSync(path.join(FIXTURES, name)));
}

function store(password?: string): EncryptedFileKeyStore {
  return new EncryptedFileKeyStore({ keyDir: dir, password });
}

function checkSummary(loaded: StoredIdentity, want: IdentitySummary): void {
  expect(loaded.did).toBe(want.did);
  expect(loaded.privateKeyJwk).toBe(want.private_key_jwk);
  expect(loaded.publicKeyJwk).toBe(want.public_key_jwk);
  const d = (JSON.parse(loaded.privateKeyJwk) as { d: string }).d;
  expect(Buffer.from(d, 'base64url').toString('hex')).toBe(want.ed25519_seed_hex);
  expect(loaded.additionalKeys).toHaveLength(1);
  const pq = loaded.additionalKeys![0];
  expect(pq.id).toBe('#key-2');
  expect(pq.alg).toBe('ML-DSA-44');
  expect(pq.publicKey).toBe(want.mldsa44_public_key);
  expect(sha256(pq.privateKey)).toBe(want.mldsa44_private_key_sha256);
}

// ---------------------------------------------------------------------------
// Files written by Python
// ---------------------------------------------------------------------------

describe('identity files written by the Python keystore', () => {
  const expected = fixture<Expected>('python-identity.json');

  it('opens the unlocked file with the same seed and keys', async () => {
    place('python-unlocked.json', expected.main.did);
    checkSummary(await store().load(expected.main.did), expected.main);
  });

  it('opens the locked file with the same seed and keys', async () => {
    place('python-locked.json', expected.main.did);
    checkSummary(await store(expected.passphrase).load(expected.main.did), expected.main);
  });

  it('opens a locked file whose DID holds characters outside ASCII', async () => {
    // The row only decrypts when the binding is the exact bytes Python wrote.
    place('python-locked-unicode.json', expected.unicode.did);
    checkSummary(await store(expected.passphrase).load(expected.unicode.did), expected.unicode);
  });

  it('signs with the Python post-quantum key so the Python public key verifies', async () => {
    place('python-unlocked.json', expected.main.did);
    const pq = (await store().load(expected.main.did)).additionalKeys![0];
    const { ml_dsa44 } = await import('@noble/post-quantum/ml-dsa');
    const { decode } = await import('../src/multikey');
    const message = new TextEncoder().encode('interop');
    const signature = ml_dsa44.sign(pq.privateKey, message);
    expect(ml_dsa44.verify(decode(pq.publicKey).rawKey, message, signature)).toBe(true);
  });

  it('refuses a secret key with out-of-range coefficients', async () => {
    // The shared key check range-checks every s1 and s2 coefficient, as the
    // Python, Go and Rust readers do.
    const data = fixture('python-unlocked.json') as { keys: Record<string, unknown>[] };
    const raw = pyB64Decode(data.keys[0].private_key, true);
    raw[128] = 0xff; // the first s1 coefficients become 7, outside [0, 4]
    data.keys[0].private_key = b64(raw);
    data.keys[0].private_key_sha256 = sha256(raw);
    fs.writeFileSync(store().filename(expected.main.did), JSON.stringify(data));
    await expect(store().load(expected.main.did)).rejects.toThrow(
      'saved ML-DSA-44 public key does not match its private key'
    );
  });

  it('lists the identity and reads its public key without a passphrase', async () => {
    place('python-locked.json', expected.main.did);
    expect(await store().list()).toEqual([expected.main.did]);
    expect(store().getPublicKey(expected.main.did)).toBe(expected.main.public_key_jwk);
    expect(store().isLocked(expected.main.did)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Every tamper case gives the outcome Python gives
// ---------------------------------------------------------------------------

type Op = [string, ...unknown[]];

interface TamperCase {
  name: string;
  base: 'locked' | 'unlocked';
  password: string | null;
  ops: Op[];
  expect:
    | { error: string; message: string }
    | {
        ok: {
          did: string;
          private_key_jwk: string;
          mldsa44_private_key_sha256: string | null;
          other_keys: number;
        };
      };
}

function walk(data: unknown, keyPath: (string | number)[]): [Record<string | number, unknown>, string | number] {
  let node = data as Record<string | number, unknown>;
  for (const step of keyPath.slice(0, -1)) node = node[step] as Record<string | number, unknown>;
  return [node, keyPath[keyPath.length - 1]];
}

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64');

/** A deep copy that keeps PyFloat values (structuredClone would not). */
function clone<T>(value: T): T {
  if (value instanceof PyFloat || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(clone) as unknown as T;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    Object.defineProperty(out, k, { value: clone(v), writable: true, enumerable: true, configurable: true });
  }
  return out as T;
}

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** The same changes make_python_fixtures.py applies, applied here. */
function applyOps(data: Record<string, unknown>, ops: Op[]): string | Buffer {
  let prefix = '';
  const replacements: [string, string][] = [];
  for (const op of ops) {
    const [kind, ...args] = op;
    if (kind === 'raw') return args[0] as string;
    if (kind === 'raw_b64') return Buffer.from(args[0] as string, 'base64');
    if (kind === 'prefix') {
      prefix = args[0] as string;
      continue;
    }
    if (kind === 'text_replace') {
      replacements.push([args[0] as string, args[1] as string]);
      continue;
    }
    if (kind === 'fix_digest') {
      const row = (data.keys as Record<string, unknown>[])[0];
      row.private_key_sha256 = sha256(pyB64Decode(row.private_key, false));
      continue;
    }
    const [parent, last] = walk(data, args[0] as (string | number)[]);
    const value = parent[last];
    switch (kind) {
      case 'set':
        Object.defineProperty(parent, last, { value: clone(args[1]), writable: true, enumerable: true, configurable: true });
        break;
      case 'delete':
        delete parent[last];
        break;
      case 'append_copy':
        (value as unknown[]).push(clone((value as unknown[])[args[1] as number]));
        break;
      case 'insert':
        (value as unknown[]).splice(args[1] as number, 0, clone(args[2]));
        break;
      case 'non_canonical': {
        const text = value as string;
        const body = text.replace(/=+$/, '');
        parent[last] = body.slice(0, -1) + ALPHABET[ALPHABET.indexOf(body[body.length - 1]) + 1] + text.slice(body.length);
        break;
      }
      case 'jwk_append':
      case 'jwk_nudge': {
        const jwk = parsePyJson(value as string) as Record<string, unknown>;
        const text = jwk[args[1] as string] as string;
        const url = ALPHABET.replace('+', '-').replace('/', '_');
        jwk[args[1] as string] =
          kind === 'jwk_append'
            ? text + (args[2] as string)
            : text.slice(0, -1) + url[url.indexOf(text[text.length - 1]) + 1];
        parent[last] = pyJsonDumps(jwk, { separators: [',', ':'] });
        break;
      }
      case 'set_jwk': {
        const jwk = parsePyJson(value as string) as Record<string, unknown>;
        if (args.length > 2) jwk[args[1] as string] = clone(args[2]);
        else delete jwk[args[1] as string];
        parent[last] = pyJsonDumps(jwk, { separators: [',', ':'] });
        break;
      }
      case 'flip_byte': {
        const raw = pyB64Decode(value, false);
        raw[args[1] as number] ^= 0x01;
        parent[last] = b64(raw);
        break;
      }
      case 'drop_bytes': {
        const raw = pyB64Decode(value, false);
        parent[last] = b64(raw.subarray(0, raw.length - (args[1] as number)));
        break;
      }
      case 'chop':
        parent[last] = (value as string).slice(0, -(args[1] as number));
        break;
      case 'insert_text': {
        const text = value as string;
        const at = Math.min(args[1] as number, text.length);
        parent[last] = text.slice(0, at) + (args[2] as string) + text.slice(at);
        break;
      }
      case 'upper':
        parent[last] = (value as string).toUpperCase();
        break;
      default:
        throw new Error(`unknown op ${kind}`);
    }
  }
  // Written as Python's json.dumps(data, indent=2) writes it.
  let text = pyJsonDumps(data, { indent: 2 });
  for (const [from, to] of replacements) {
    if (!text.includes(from)) throw new Error(`no ${from} to replace`);
    text = text.replace(from, to);
  }
  return prefix + text;
}

/** A fixture read as Python reads it: floats and big integers kept. */
function pyFixture<T = Record<string, unknown>>(name: string): T {
  return parsePyJson(fs.readFileSync(path.join(FIXTURES, name), 'utf8')) as T;
}

describe('changed identity files are judged as the Python keystore judges them', () => {
  const cases = pyFixture<TamperCase[]>('tamper-cases.json');
  const did = 'did:web:python.example';

  it('covers every field of both layouts', () => {
    expect(cases.length).toBeGreaterThan(150);
  });

  for (const c of cases) {
    it(c.name, async () => {
      const data = pyFixture(`python-${c.base}.json`);
      const keyStore = store(c.password ?? undefined);
      fs.writeFileSync(keyStore.filename(did), applyOps(data, c.ops));
      let outcome: unknown;
      try {
        const loaded = await keyStore.load(did);
        const pq = (loaded.additionalKeys ?? []).find((k) => k.alg === 'ML-DSA-44');
        outcome = {
          ok: {
            did: loaded.did,
            private_key_jwk: loaded.privateKeyJwk,
            mldsa44_private_key_sha256: pq ? sha256(pq.privateKey) : null,
            other_keys: (loaded.otherKeys ?? []).length,
          },
        };
      } catch (e) {
        outcome = { error: (e as Error).name, message: (e as Error).message };
      }
      expect(outcome).toEqual(c.expect);
    });
  }
});

// ---------------------------------------------------------------------------
// Files written by this store
// ---------------------------------------------------------------------------

async function newIdentity(did = 'did:web:agent.example', withPq = true): Promise<StoredIdentity> {
  const keys = await generateIdentity();
  const identity: StoredIdentity = {
    did,
    privateKeyJwk: keys.privateKeyJwk,
    publicKeyJwk: keys.publicKeyJwk,
  };
  if (withPq) {
    const pq = generateMLDSA44KeyPair();
    identity.additionalKeys = [
      { id: '#key-2', alg: 'ML-DSA-44', publicKey: encodeMLDSA44Public(pq.publicKey), privateKey: pq.secretKey },
    ];
  }
  return identity;
}

describe('identity files written by this store', () => {
  const expected = fixture<Expected>('ts-identity.json');

  it('still opens the files it wrote for the Python test', async () => {
    place('ts-unlocked.json', expected.main.did);
    checkSummary(await store().load(expected.main.did), expected.main);
    fs.rmSync(store().filename(expected.main.did));
    place('ts-locked.json', expected.main.did);
    checkSummary(await store(expected.passphrase).load(expected.main.did), expected.main);
    place('ts-locked-unicode.json', expected.unicode.did);
    checkSummary(await store(expected.passphrase).load(expected.unicode.did), expected.unicode);
  });

  it('writes the unlocked layout `vouch init` writes', async () => {
    const identity = await newIdentity();
    await store().save(identity);
    const text = fs.readFileSync(store().filename(identity.did), 'utf8');
    const data = JSON.parse(text);
    // Laid out as Python's json.dump(data, f, indent=2).
    expect(text).toBe(pyJsonDumps(data, { indent: 2 }));
    expect(Object.keys(data)).toEqual(['v', 'id', 'algo', 'public_key', 'encrypted', 'private_key', 'keys']);
    expect(data).toMatchObject({
      v: 2,
      id: identity.did,
      algo: 'Ed25519',
      public_key: identity.publicKeyJwk,
      encrypted: false,
      private_key: identity.privateKeyJwk,
    });
    const pq = identity.additionalKeys![0];
    expect(data.keys).toEqual([
      {
        id: '#key-2',
        alg: 'ML-DSA-44',
        public_key: pq.publicKey,
        private_key: b64(pq.privateKey),
        private_key_sha256: sha256(pq.privateKey),
      },
    ]);
  });

  it('writes an identity with one key as a version-one file', async () => {
    const identity = await newIdentity('did:web:one.example', false);
    await store().save(identity);
    const saved = JSON.parse(fs.readFileSync(store().filename(identity.did), 'utf8'));
    expect(saved.v).toBe(1);
    expect('keys' in saved).toBe(false);
    expect((await store().load(identity.did)).additionalKeys).toEqual([]);
  });

  it('writes the locked layout, sealing each key on its own', async () => {
    const identity = await newIdentity();
    await store('pw').save(identity);
    const data = JSON.parse(fs.readFileSync(store().filename(identity.did), 'utf8'));
    expect(Object.keys(data)).toEqual(['v', 'id', 'algo', 'public_key', 'encrypted', 'kdf', 'cipher', 'keys']);
    expect(data.encrypted).toBe(true);
    expect(data.kdf.algo).toBe('scrypt');
    expect(data.kdf.params).toMatchObject({ n: 16384, r: 8, p: 1 });
    expect(Buffer.from(data.kdf.params.salt, 'base64')).toHaveLength(16);
    expect(Object.keys(data.cipher)).toEqual(['algo', 'nonce', 'ciphertext']);
    expect(Buffer.from(data.cipher.nonce, 'base64')).toHaveLength(12);
    expect(JSON.stringify(data)).not.toContain('private_key');

    // The Ed25519 key is sealed with no associated data, tag after ciphertext.
    const key = crypto.scryptSync('pw', Buffer.from(data.kdf.params.salt, 'base64'), 32, {
      N: 16384,
      r: 8,
      p: 1,
    });
    const open = (nonce: string, sealedText: string, aad?: Buffer): Buffer => {
      const sealed = Buffer.from(sealedText, 'base64');
      const d = crypto.createDecipheriv('chacha20-poly1305', key, Buffer.from(nonce, 'base64'), {
        authTagLength: 16,
      });
      d.setAuthTag(sealed.subarray(sealed.length - 16));
      if (aad) d.setAAD(aad);
      return Buffer.concat([d.update(sealed.subarray(0, sealed.length - 16)), d.final()]);
    };
    expect(open(data.cipher.nonce, data.cipher.ciphertext).toString('utf8')).toBe(identity.privateKeyJwk);

    // The row is bound to exactly these bytes.
    const row = data.keys[0];
    expect(Object.keys(row)).toEqual(['id', 'alg', 'public_key', 'cipher']);
    const binding = Buffer.from(
      `{"alg":"ML-DSA-44","did":"${identity.did}","id":"#key-2","public_key":"${row.public_key}"}`
    );
    expect(open(row.cipher.nonce, row.cipher.ciphertext, binding)).toEqual(
      Buffer.from(identity.additionalKeys![0].privateKey)
    );
    expect(row.cipher.nonce).not.toBe(data.cipher.nonce);

    const loaded = await store('pw').load(identity.did);
    expect(loaded.privateKeyJwk).toBe(identity.privateKeyJwk);
    expect(sha256(loaded.additionalKeys![0].privateKey)).toBe(sha256(identity.additionalKeys![0].privateKey));
  });

  it('carries rows of unknown key types through a save', async () => {
    const identity = await newIdentity();
    identity.otherKeys = [{ id: '#key-3', alg: 'Future', public_key: 'z' }];
    await store('pw').save(identity);
    const loaded = await store('pw').load(identity.did);
    expect(loaded.otherKeys).toEqual(identity.otherKeys);
  });

  it('refuses a key whose halves do not belong together', async () => {
    const identity = await newIdentity();
    identity.additionalKeys![0].publicKey = encodeMLDSA44Public(generateMLDSA44KeyPair().publicKey);
    await expect(store().save(identity)).rejects.toThrow('does not match its private key');
    expect(fs.existsSync(store().filename(identity.did))).toBe(false);
  });

  it('refuses two keys of one algorithm', async () => {
    const identity = await newIdentity();
    identity.additionalKeys!.push({ ...identity.additionalKeys![0], id: '#key-3' });
    await expect(store().save(identity)).rejects.toThrow('one key per algorithm');
  });
});

// ---------------------------------------------------------------------------
// A saved file is never replaced or changed
// ---------------------------------------------------------------------------

describe('saving never replaces an identity file', () => {
  it('refuses to save over an existing file and leaves it as it was', async () => {
    const first = await newIdentity();
    await store().save(first);
    const file = store().filename(first.did);
    const before = fs.readFileSync(file);

    const second = await newIdentity();
    await expect(store().save(second)).rejects.toBeInstanceOf(IdentityExistsError);
    await expect(store('pw').save(second)).rejects.toThrow(`an identity is already saved for ${first.did}`);
    expect(fs.readFileSync(file)).toEqual(before);
    expect(fs.readdirSync(dir).filter((n) => n.endsWith('.tmp'))).toEqual([]);
  });

  it('points at `vouch init` to add a post-quantum key to a saved identity', async () => {
    const identity = await newIdentity('did:web:agent.example', false);
    await store().save(identity);
    const before = fs.readFileSync(store().filename(identity.did));

    const withKey = { ...identity, additionalKeys: (await newIdentity()).additionalKeys };
    await expect(store().save(withKey)).rejects.toThrow(
      'run `vouch init --did did:web:agent.example --add-post-quantum-key`'
    );
    await expect(store().ensurePostQuantumKey(identity.did)).rejects.toThrow(
      'Run `vouch init --did did:web:agent.example --add-post-quantum-key` to add one'
    );
    expect(fs.readFileSync(store().filename(identity.did))).toEqual(before);
  });

  it('returns an identity that already has its post-quantum key', async () => {
    const identity = await newIdentity();
    await store().save(identity);
    const loaded = await store().ensurePostQuantumKey(identity.did);
    expect(loaded.additionalKeys![0].publicKey).toBe(identity.additionalKeys![0].publicKey);
  });

  it('a file that appears while saving wins', async () => {
    // The final name is taken by a hard link, which fails when the name
    // exists. Simulate the other program winning the race.
    const identity = await newIdentity();
    const file = store().filename(identity.did);
    const nodeFs = createRequire(__filename)('fs') as typeof fs;
    const realLink = nodeFs.linkSync;
    nodeFs.linkSync = (from, to) => {
      nodeFs.writeFileSync(to, 'the other program');
      return realLink(from, to);
    };
    syncBuiltinESMExports();
    try {
      await expect(store().save(identity)).rejects.toBeInstanceOf(IdentityExistsError);
    } finally {
      nodeFs.linkSync = realLink;
      syncBuiltinESMExports();
    }
    expect(fs.readFileSync(file, 'utf8')).toBe('the other program');
    expect(fs.readdirSync(dir).filter((n) => n.endsWith('.tmp'))).toEqual([]);
  });

  it('creates the file readable by its owner only, in a folder only its owner can open', async () => {
    if (process.platform === 'win32') return;
    const identity = await newIdentity();
    const nested = path.join(dir, 'fresh', 'keys');
    const s = new EncryptedFileKeyStore({ keyDir: nested, password: 'pw' });
    await s.save(identity);
    expect(fs.statSync(s.filename(identity.did)).mode & 0o777).toBe(0o600);
    expect(fs.statSync(nested).mode & 0o777).toBe(0o700);
  });

  it('saving the same identity again changes nothing', async () => {
    const identity = await newIdentity();
    expect(await store('pw').save(identity)).toContain('encrypted');
    const file = store().filename(identity.did);
    const before = fs.readFileSync(file);
    // The same DID and keys: nothing to do, whatever this store's password.
    expect(await store('pw').save(identity)).toContain('encrypted');
    expect(await store().save(identity)).toContain('encrypted');
    expect(await store().save({ ...identity, additionalKeys: [] })).toContain('encrypted');
    expect(fs.readFileSync(file)).toEqual(before);
    // The same DID with a different key is refused.
    const other = await newIdentity();
    await expect(store('pw').save({ ...other, did: identity.did })).rejects.toThrow(
      `an identity is already saved for ${identity.did}`
    );
    // The same Ed25519 key with a different post-quantum key is refused too.
    const otherPq = (await newIdentity()).additionalKeys;
    await expect(store('pw').save({ ...identity, additionalKeys: otherPq })).rejects.toThrow(
      `an identity is already saved for ${identity.did}`
    );
    expect(fs.readFileSync(file)).toEqual(before);
  });

  it('sweeps temporary files a stopped save left behind', async () => {
    const identity = await newIdentity();
    const file = store().filename(identity.did);
    const stale = `${file}.123.abcd.tmp`;
    const fresh = `${file}.456.ef01.tmp`;
    fs.writeFileSync(stale, 'old');
    fs.writeFileSync(fresh, 'new');
    const twoMinutesAgo = new Date(Date.now() - 120_000);
    fs.utimesSync(stale, twoMinutesAgo, twoMinutesAgo);
    await store().save(identity);
    expect(fs.existsSync(stale)).toBe(false);
    expect(fs.existsSync(fresh)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// Typed errors, file names, listing
// ---------------------------------------------------------------------------

describe('loading', () => {
  it('tells locked, wrong passphrase, missing and damaged apart', async () => {
    const identity = await newIdentity();
    await store('right').save(identity);
    await expect(store().load(identity.did)).rejects.toBeInstanceOf(IdentityLockedError);
    await expect(store('wrong').load(identity.did)).rejects.toBeInstanceOf(WrongPasswordError);
    await expect(store().load('did:web:nobody.example')).rejects.toBeInstanceOf(IdentityNotFoundError);
    fs.writeFileSync(store().filename(identity.did), '{"broken"');
    await expect(store('right').load(identity.did)).rejects.toBeInstanceOf(IdentityDamagedError);
    for (const E of [IdentityLockedError, WrongPasswordError, IdentityDamagedError, IdentityExistsError]) {
      expect(new E('x')).toBeInstanceOf(IdentityError);
    }
  });

  it('reads only regular files of at most 1 MiB', async () => {
    const identity = await newIdentity();
    await store().save(identity);
    const file = store().filename(identity.did);
    const text = fs.readFileSync(file, 'utf8');

    // Too large, even when the extra is only white space.
    fs.writeFileSync(file, text + ' '.repeat((1 << 20) - text.length + 1));
    await expect(store().load(identity.did)).rejects.toThrow('identity file is damaged: it is too large');
    fs.writeFileSync(file, text + ' '.repeat((1 << 20) - text.length));
    expect((await store().load(identity.did)).did).toBe(identity.did);

    // A folder, or a link (even to a good identity file in the same folder).
    fs.rmSync(file);
    fs.mkdirSync(file);
    await expect(store().load(identity.did)).rejects.toThrow('identity file is damaged: it is not a regular file');
    fs.rmdirSync(file);
    if (process.platform !== 'win32') {
      fs.writeFileSync(path.join(dir, 'elsewhere.json'), text);
      fs.symlinkSync(path.join(dir, 'elsewhere.json'), file);
      await expect(store().load(identity.did)).rejects.toThrow('is a link, and links are not followed there');
      expect(store().getPublicKey(identity.did)).toBeNull();
      expect(store().identities().map((e) => path.basename(e.file))).toEqual(['elsewhere.json']);
      // A broken link is there, and is not an identity.
      fs.rmSync(file);
      fs.symlinkSync(path.join(dir, 'missing.json'), file);
      await expect(store().load(identity.did)).rejects.toThrow('is a link, and links are not followed there');
    }
  });

  it('refuses a passphrase for an unlocked file', async () => {
    const identity = await newIdentity();
    await store().save(identity);
    await expect(store('pw').load(identity.did)).rejects.toThrow(
      `the identity file for ${identity.did} is not locked, but a passphrase was given`
    );
  });
});

describe('file names', () => {
  it('match the names `vouch init` uses', () => {
    const s = store();
    expect(path.basename(s.filename('did:web:agent.example.com'))).toBe('did-web-agent.example.com.json');
    expect(path.basename(s.filename('did:web:a/b\\c'))).toBe('did-web-a-b-c.json');
    // One hyphen per character, including characters above U+FFFF.
    expect(path.basename(s.filename('did:web:café:\u{1f600}'))).toBe('did-web-caf---.json');
    expect(path.basename(s.filename('..did..'))).toBe('did.json');
  });

  it('cannot leave the key folder', () => {
    const s = store();
    expect(path.dirname(s.filename('../../etc/passwd'))).toBe(dir);
    expect(() => s.filename('...')).toThrow('does not yield a safe filename');
    expect(() => s.filename('')).toThrow('does not yield a safe filename');
  });

  it('refuses a file name that is a link out of the key folder', async () => {
    if (process.platform === 'win32') return;
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-outside-'));
    try {
      fs.symlinkSync(path.join(outside, 'x.json'), path.join(dir, 'did-web-evil.example.json'));
      expect(() => store().filename('did:web:evil.example')).toThrow('is a link, and links are not followed there');
      await expect(store().save(await newIdentity('did:web:evil.example'))).rejects.toThrow('is a link, and links are not followed there');
      expect(fs.readdirSync(outside)).toEqual([]);
    } finally {
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });
});

describe('listing and removing', () => {
  it('lists saved identities once each, sorted, skipping unreadable files', async () => {
    await store().save(await newIdentity('did:web:b.example', false));
    await store().save(await newIdentity('did:web:a.example', false));
    fs.writeFileSync(path.join(dir, 'broken.json'), '{');
    fs.writeFileSync(path.join(dir, '.hidden.json'), '{"id":"did:web:hidden.example"}');
    fs.writeFileSync(path.join(dir, 'notes.txt'), '{"id":"did:web:notes.example"}');
    fs.writeFileSync(path.join(dir, 'copy.json'), '{"id":"did:web:a.example"}');
    fs.writeFileSync(path.join(dir, 'empty-id.json'), '{"id":""}');
    fs.writeFileSync(path.join(dir, 'twice.json'), '{"id":"did:web:twice.example","id":"did:web:twice.example"}');
    expect(await store().list()).toEqual(['did:web:a.example', 'did:web:b.example']);
  });

  it('only removes a file that names the DID', async () => {
    const identity = await newIdentity('did:web:a.example', false);
    await store().save(identity);
    // "did-web-a.example" is also the file name for this other DID.
    await expect(store().delete('did-web-a.example')).rejects.toThrow('left as it is');
    expect(fs.existsSync(store().filename(identity.did))).toBe(true);
    expect(store().getPublicKey('did-web-a.example')).toBeNull();
    await store().delete(identity.did);
    expect(fs.existsSync(store().filename(identity.did))).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Files from earlier releases of this store
// ---------------------------------------------------------------------------

describe('files in the earlier TypeScript layout', () => {
  const legacy = fixture<{ did: string; passphrase: string; privateKeyJwk: string; publicKeyJwk: string }>(
    'legacy-ts-identity.json'
  );

  it('still open, locked and unlocked', async () => {
    place('legacy-ts-locked.json', legacy.did);
    const locked = await store(legacy.passphrase).load(legacy.did);
    expect(locked).toMatchObject({
      did: legacy.did,
      privateKeyJwk: legacy.privateKeyJwk,
      publicKeyJwk: legacy.publicKeyJwk,
    });
    await expect(store().load(legacy.did)).rejects.toBeInstanceOf(IdentityLockedError);
    await expect(store('wrong').load(legacy.did)).rejects.toBeInstanceOf(WrongPasswordError);
    expect(await store().list()).toEqual([legacy.did]);
    expect(store().identities()).toMatchObject([{ did: legacy.did, layout: 'earlier', locked: true }]);
    // As in the Python keystore, only the current layout answers here.
    expect(store().getPublicKey(legacy.did)).toBeNull();

    fs.rmSync(store().filename(legacy.did));
    place('legacy-ts-unlocked.json', legacy.did);
    expect((await store().load(legacy.did)).privateKeyJwk).toBe(legacy.privateKeyJwk);
    await expect(store('pw').load(legacy.did)).rejects.toBeInstanceOf(WrongPasswordError);
  });

  it('can be rewritten in the current layout, keeping the key and the passphrase', async () => {
    place('legacy-ts-locked.json', legacy.did);
    expect(await store(legacy.passphrase).migrate(legacy.did)).toContain('encrypted');
    const file = store().filename(legacy.did);
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    expect(data).toMatchObject({ v: 1, id: legacy.did, encrypted: true, public_key: legacy.publicKeyJwk });
    expect('did' in data).toBe(false);
    expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    expect(fs.readdirSync(dir).filter((n) => n.endsWith('.tmp'))).toEqual([]);
    const loaded = await store(legacy.passphrase).load(legacy.did);
    expect(loaded.privateKeyJwk).toBe(legacy.privateKeyJwk);
    expect(store().getPublicKey(legacy.did)).toBe(legacy.publicKeyJwk);
    expect(store().identities()).toMatchObject([{ did: legacy.did, layout: 'current', locked: true }]);
    // Once is enough.
    await expect(store(legacy.passphrase).migrate(legacy.did)).rejects.toThrow('already in the layout vouch init uses');
  });

  it('are left as they are when the passphrase is wrong', async () => {
    place('legacy-ts-locked.json', legacy.did);
    const before = fs.readFileSync(store().filename(legacy.did));
    await expect(store('wrong').migrate(legacy.did)).rejects.toBeInstanceOf(WrongPasswordError);
    await expect(store().migrate(legacy.did)).rejects.toBeInstanceOf(IdentityLockedError);
    expect(fs.readFileSync(store().filename(legacy.did))).toEqual(before);
  });

  it('migrate an unlocked file to an unlocked file', async () => {
    place('legacy-ts-unlocked.json', legacy.did);
    expect(await store().migrate(legacy.did)).toContain('plaintext');
    expect((await store().load(legacy.did)).privateKeyJwk).toBe(legacy.privateKeyJwk);
  });

  it('notice a changed tag', async () => {
    const data = fixture('legacy-ts-locked.json') as { cipher: { tag: string } };
    data.cipher.tag = Buffer.alloc(16).toString('base64');
    fs.writeFileSync(store().filename(legacy.did), JSON.stringify(data));
    await expect(store(legacy.passphrase).load(legacy.did)).rejects.toBeInstanceOf(WrongPasswordError);
  });
});

// ---------------------------------------------------------------------------
// The Python-compatible encoders
// ---------------------------------------------------------------------------

describe('Python-compatible JSON and base64', () => {
  it('escapes like json.dumps with ensure_ascii and sort_keys', () => {
    // Expected strings computed with CPython's json.dumps.
    expect(
      pyJsonDumps(
        {
          did: 'did:web:café.example:\u{1f600}: :\u007f',
          id: '#key-2',
          alg: 'ML-DSA-44',
          public_key: 'z"\\\n\t\u0001',
        },
        { sortKeys: true, separators: [',', ':'] }
      )
    ).toBe(
      '{"alg":"ML-DSA-44","did":"did:web:caf\\u00e9.example:\\ud83d\\ude00:\\u2028:\\u007f","id":"#key-2","public_key":"z\\"\\\\\\n\\t\\u0001"}'
    );
    expect(
      pyJsonDumps({ '\u{1f600}': 1, '￿': 2, b: 3, B: 4, 'é': 5 }, { sortKeys: true, separators: [',', ':'] })
    ).toBe('{"B":4,"b":3,"\\u00e9":5,"\\uffff":2,"\\ud83d\\ude00":1}');
    expect(pyJsonDumps([2.5, 1e-7, -0.0001, 0.1, 1.2345e-5, 3.14159, 1e-4, 123.456])).toBe(
      '[2.5, 1e-07, -0.0001, 0.1, 1.2345e-05, 3.14159, 0.0001, 123.456]'
    );
    expect(pyJsonDumps({ b: [1, { x: [] }], a: { y: true } }, { indent: 2 })).toBe(
      '{\n  "b": [\n    1,\n    {\n      "x": []\n    }\n  ],\n  "a": {\n    "y": true\n  }\n}'
    );
  });

  it('decodes base64 exactly as Python does', () => {
    const strict = (s: string): string | null => {
      try {
        return Buffer.from(pyB64Decode(s, true)).toString('latin1');
      } catch {
        return null;
      }
    };
    const lenient = (s: string): string | null => {
      try {
        return Buffer.from(pyB64Decode(s, false)).toString('latin1');
      } catch {
        return null;
      }
    };
    // Outcomes recorded from CPython's base64.b64decode(s, validate=True).
    const strictCases: [string, string | null][] = [
      ['YQ==', 'a'], ['YR==', 'a'], ['YQ', null], ['Y Q==', null], ['YQ==\n', null], ['', ''],
      ['=', null], ['YQ===', null], ['YWI=', 'ab'], ['YWJ=', 'ab'], ['YQ==YQ==', null],
      ['-_8=', null], ['YWJj', 'abc'], ['Y===', null], ['====', null], ['é', null],
    ];
    for (const [input, want] of strictCases) expect([input, strict(input)]).toEqual([input, want]);
    // And from base64.b64decode(s).
    const lenientCases: [string, string | null][] = [
      ['YQ==', 'a'], ['YQ', null], ['Y!Q==', 'a'], ['YQ==YQ==', 'a'], ['YWJj\n', 'abc'],
      ['Y===', null], ['YQ=', null],
    ];
    for (const [input, want] of lenientCases) expect([input, lenient(input)]).toEqual([input, want]);
    expect(() => pyB64Decode(7, true)).toThrow();
  });
});
