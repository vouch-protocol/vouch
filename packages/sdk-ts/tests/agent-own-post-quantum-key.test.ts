/**
 * An AgentIdentity and its post-quantum keys: a new identity holds one from the start,
 * it signs with the keys its identity holds, checks its own post-quantum
 * credentials with them, and says how to get a key when it has none.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  AgentIdentity,
  EncryptedFileKeyStore,
  MemoryKeyStore,
  Signer,
  encodeMLDSA44Public,
  generateIdentity,
  generateMLDSA44KeyPair,
  slhdsa128PublicKey,
  verify,
} from '../src';
import { generateSLHDSA128KeyPair } from '../src/data-integrity-hybrid';
import { SLHDSA128, SLHDSA128_KEY_ID, type StoredIdentity, type StoredKey } from '../src/keystore';
import { encodeSLHDSA128Public } from '../src/multikey';

const INTENT = { action: 'read', target: 'files', resource: 'r/1' };
const ML = 'mldsa44-jcs-2024';
const SLH = 'slhdsa128-jcs-2024';
/** No DID document is fetched here. */
const OFFLINE = { allowDidResolution: false };
const HOW = /vouch init --did .* --add-post-quantum-key/;
const NONE = /holds no post-quantum key, so it cannot sign with one/;
const NEW = /A new identity made with AgentIdentity\.create\(\) holds one from the start/;
const PYTHON = path.join(__dirname, 'fixtures', 'keystore', 'python-unlocked.json');

type Obj = Record<string, unknown>;

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-pq-'));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

const files = (password?: string) => new EncryptedFileKeyStore({ keyDir: dir, password, plain: password === undefined });

function mlRow(): StoredKey {
  const made = generateMLDSA44KeyPair();
  return { id: '#key-2', alg: 'ML-DSA-44', publicKey: encodeMLDSA44Public(made.publicKey), privateKey: made.secretKey };
}

function slhRow(): StoredKey {
  const { secretKey } = generateSLHDSA128KeyPair();
  return {
    id: SLHDSA128_KEY_ID,
    alg: SLHDSA128,
    publicKey: encodeSLHDSA128Public(slhdsa128PublicKey(secretKey)),
    privateKey: secretKey,
  };
}

async function identity(...rows: StoredKey[]): Promise<StoredIdentity> {
  const keys = await generateIdentity();
  const did = keys.did ?? `did:key:${keys.publicKeyMultikey}`;
  return { did, privateKeyJwk: keys.privateKeyJwk, publicKeyJwk: keys.publicKeyJwk, additionalKeys: rows };
}

async function agentWith(...rows: StoredKey[]): Promise<AgentIdentity> {
  const store = new MemoryKeyStore();
  const held = await identity(...rows);
  await store.save(held);
  return AgentIdentity.fromStore(held.did, store);
}

const suitesOf = (credential: unknown) =>
  ((credential as Obj).proof as Obj[]).map((proof) => proof.cryptosuite);

describe('AgentIdentity.verify checks its own post-quantum credentials', () => {
  it.each([
    ['ML-DSA-44', [ML]],
    ['both', [ML, SLH]],
    ['SLH-DSA', [SLH]],
  ])('with the keys it holds (%s)', async (_name, suites) => {
    const rows = [...(suites.includes(ML) ? [mlRow()] : []), ...(suites.includes(SLH) ? [slhRow()] : [])];
    const agent = await agentWith(...rows);
    const signed = await agent.signer.signPostQuantum({ intent: INTENT, postQuantumSuites: suites });
    expect(suitesOf(signed)).toEqual(['eddsa-jcs-2022', ...suites]);
    const result = await agent.verify(signed);
    expect([result.valid, result.passport?.issuer]).toEqual([true, agent.did]);
    // Its plain credentials verify too, though it holds more keys.
    expect((await agent.verify(await agent.sign({ intent: INTENT }))).valid).toBe(true);
    if (suites.length === 2) {
      // One post-quantum proof of the two, and a credential given as text.
      const one = await agent.signer.signPostQuantum({ intent: INTENT, postQuantumSuites: [ML] });
      expect((await agent.verify(JSON.stringify(one))).valid).toBe(true);
    }
  });

  it('and refuses a changed one, proofs of another one, and one used before', async () => {
    const agent = await agentWith(mlRow());
    const signed = (await agent.signer.signPostQuantum({ intent: INTENT })) as unknown as Obj;
    const changed = JSON.parse(JSON.stringify(signed)) as Obj;
    ((changed.credentialSubject as Obj).intent as Obj).resource = 'r/2';
    expect((await agent.verify(changed)).valid).toBe(false);
    const other = (await agent.signer.signPostQuantum({ intent: { ...INTENT, resource: 'r/3' } })) as unknown as Obj;
    expect((await agent.verify({ ...signed, proof: other.proof })).valid).toBe(false);
    expect((await agent.verify(signed)).valid).toBe(true);
    expect((await agent.verify(signed)).valid).toBe(false);
  });

  it('and refuses a post-quantum proof made with a key it does not hold', async () => {
    const held = await identity(mlRow());
    const store = new MemoryKeyStore();
    await store.save(held);
    const stranger = new Signer({ privateKey: held.privateKeyJwk, did: held.did });
    const signed = await stranger.signPostQuantum({ intent: INTENT });
    expect((await (await AgentIdentity.fromStore(held.did, store)).verify(signed)).valid).toBe(false);
    const none = AgentIdentity.load(held.privateKeyJwk, held.did);
    const result = await none.verify(signed);
    expect(result.valid).toBe(false);
    expect(result.reason).toMatch(/ML-DSA-44 key/);
  });

  it.each([[null], [[]], ['x'], [5], [[null]], [[5, 'x', []]], [[{ cryptosuite: ML }]], [[{ cryptosuite: [ML] }]]])(
    'and refuses a malformed proof (%j)',
    async (proof) => {
      const agent = await agentWith(mlRow());
      const signed = { ...((await agent.sign({ intent: INTENT })) as unknown as Obj), proof };
      expect((await agent.verify(signed)).valid).toBe(false);
      expect((await agent.verify(JSON.stringify(signed))).valid).toBe(false);
    },
  );
});

describe('an AgentIdentity signs post-quantum only with a key its identity holds', () => {
  const ways: Record<string, () => Promise<AgentIdentity>> = {
    load: async () => {
      const { privateKeyJwk, did } = await identity();
      return AgentIdentity.load(privateKeyJwk, did);
    },
    fromStore: async () => {
      const held = await identity();
      await files().save(held);
      return AgentIdentity.fromStore(held.did, files());
    },
    'fromStore, in memory': () => agentWith(),
  };

  it.each(Object.keys(ways))('and says how to get one when it has none (%s)', async (way) => {
    const agent = await ways[way]();
    const { signer } = agent;
    const said = await signer.signPostQuantum({ intent: INTENT }).then(
      () => '',
      (e: Error) => e.message,
    );
    expect(said).toMatch(NONE);
    expect(said).toMatch(NEW);
    expect(said).toContain(agent.did);
    // Each way it names keeps the DID. The command works on key files, so an
    // identity kept anywhere else is saved to one first.
    expect(said).toMatch(HOW);
    expect(said.includes('To keep this DID, save it to a key file with agent.save()')).toBe(way !== 'fromStore');
    const plain = await agent.sign({ intent: INTENT });
    await expect(signer.attachProofSet(plain as unknown as Obj)).rejects.toThrow(NONE);
    expect(() => signer.publicKeyMLDSA44()).toThrow(NONE);
    expect((await agent.verify(plain, OFFLINE)).valid).toBe(true);
  });

  it('a new identity holds its key from the start, and is saved with it', async () => {
    for (const password of [undefined, 'correct horse']) {
      fs.rmSync(dir, { recursive: true, force: true });
      const agent = await AgentIdentity.create('agent.example', { store: files(password) });
      const first = agent.signer.publicKeyMLDSA44Multikey();
      const signed = await agent.signer.signPostQuantum({ intent: INTENT });
      // The same program run again opens the saved identity, with that key.
      const again = await AgentIdentity.create('agent.example', { store: files(password) });
      expect(again.signer.publicKeyMLDSA44Multikey()).toBe(first);
      expect((await again.verify(signed, OFFLINE)).valid).toBe(true);
      const opened = await AgentIdentity.fromStore(agent.did, files(password));
      expect((await opened.verify(await opened.signer.signPostQuantum({ intent: INTENT }), OFFLINE)).valid).toBe(true);
    }
  });

  it('uses the key `vouch init` saved, on every run', async () => {
    const saved = JSON.parse(fs.readFileSync(PYTHON, 'utf8')) as { id: string; keys: { public_key: string }[] };
    fs.writeFileSync(files().filename(saved.id), fs.readFileSync(PYTHON), { mode: 0o600 });
    const runs = [
      await AgentIdentity.fromStore(saved.id, files()),
      await AgentIdentity.create(saved.id.slice('did:web:'.length), { store: files() }),
    ];
    for (const agent of runs) {
      expect(agent.signer.publicKeyMLDSA44Multikey()).toBe(saved.keys[0].public_key);
      const signed = await agent.signer.signPostQuantum({ intent: INTENT });
      const result = await verify(signed, agent.publicKeyJwk, {
        mldsa44PublicKey: saved.keys[0].public_key,
        ...OFFLINE,
      });
      expect(result.valid).toBe(true);
    }
    const signer = Signer.fromKeypair(await files().load(saved.id));
    expect(signer.publicKeyMLDSA44Multikey()).toBe(saved.keys[0].public_key);
  });

  it('a new identity in memory keeps one key, and saving it saves that key', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const first = agent.signer.publicKeyMLDSA44Multikey();
    const signed = await agent.signer.signPostQuantum({ intent: INTENT });
    expect((await agent.verify(signed)).valid).toBe(true);
    expect(agent.signer.publicKeyMLDSA44Multikey()).toBe(first);
    await agent.save(files('correct horse'));
    const again = await AgentIdentity.fromStore(agent.did, files('correct horse'));
    expect(again.signer.publicKeyMLDSA44Multikey()).toBe(first);
    expect((await again.verify(await again.signer.signPostQuantum({ intent: INTENT }))).valid).toBe(true);
  });

  it('a new identity saved later keeps its key', async () => {
    const agent = await AgentIdentity.create('agent.example', { persist: false });
    const first = agent.signer.publicKeyMLDSA44Multikey();
    await agent.save(files());
    expect((await agent.verify(await agent.signer.signPostQuantum({ intent: INTENT }), OFFLINE)).valid).toBe(true);
    expect((await AgentIdentity.fromStore(agent.did, files())).signer.publicKeyMLDSA44Multikey()).toBe(first);
  });

  it('a post-quantum credential checked with a key given is not valid, and does not throw', async () => {
    const one = await AgentIdentity.create(undefined, { persist: false });
    const two = await AgentIdentity.create(undefined, { persist: false });
    for (const issuer of [one, two]) {
      const signed = await issuer.signer.signPostQuantum({ intent: INTENT });
      const result = await one.verify(signed, { publicKey: issuer.publicKeyJwk, ...OFFLINE });
      expect(result.valid).toBe(false);
    }
  });

  it('a Signer on its own still makes a key, as the guides show', async () => {
    const keys = await generateIdentity('agent.example');
    for (const signer of [new Signer({ privateKey: keys.privateKeyJwk, did: keys.did! }), Signer.fromKeypair(keys)]) {
      const signed = await signer.signPostQuantum({ intent: INTENT });
      const result = await verify(signed, keys.publicKeyJwk, {
        mldsa44PublicKey: signer.publicKeyMLDSA44(),
        ...OFFLINE,
      });
      expect(result.valid).toBe(true);
    }
  });
});
