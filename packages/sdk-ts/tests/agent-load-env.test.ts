/**
 * `AgentIdentity.load()` with no arguments opens this computer's identity as
 * Python's does: the key `VOUCH_KEY` names (inline or a key file), signing as
 * `VOUCH_DID` or the key file's DID, else the identity `vouch init` saved.
 * This is how an agent `vouch job` starts finds the identity made for it.
 */

import * as fs from 'fs';
import * as path from 'path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  AgentIdentity,
  encodeMLDSAPublic,
  encodeSLHDSA128Public,
  generateMLDSAKeyPair,
  generateSLHDSA128KeyPair,
} from '../src';
import { didKeyFor, keyFileText } from '../src/keysource';
import { newEd25519KeyPair } from '../src/ed25519-key';

const SET = ['VOUCH_KEY', 'VOUCH_DID', 'VOUCH_KEY_PASSPHRASE', 'VOUCH_DIR'];

afterEach(() => {
  for (const name of SET) delete process.env[name];
});

function freshKey(): { jwk: string; seed: Uint8Array } {
  const { privateKey } = newEd25519KeyPair();
  const jwk = privateKey.export({ format: 'jwk' }) as { d: string };
  return { jwk: JSON.stringify(jwk), seed: new Uint8Array(Buffer.from(jwk.d, 'base64url')) };
}

describe('AgentIdentity.load() with no arguments', () => {
  it('opens an inline VOUCH_KEY as its did:key, with the raw key gated', async () => {
    const { jwk } = freshKey();
    process.env.VOUCH_KEY = jwk;
    const agent = await AgentIdentity.load();
    expect(agent.did).toBe(didKeyFor(jwk));
    expect(() => agent.privateKeyJwk()).toThrow();
    const signed = await agent.sign({ action: 'read', target: 't', resource: 'r' });
    expect((await agent.verify(signed)).valid).toBe(true);
  });

  it('opens a key file VOUCH_KEY names, as the DID the file names', async () => {
    const { seed, jwk } = freshKey();
    const did = didKeyFor(jwk);
    const file = path.join(process.env.HOME!, 'agent-key.json');
    fs.writeFileSync(file, keyFileText({ did, ed25519Seed: seed }), { mode: 0o600 });
    process.env.VOUCH_KEY = file;
    expect((await AgentIdentity.load()).did).toBe(did);
  });

  it('opens the text of a key file in VOUCH_KEY with every key in it, and signs with both', async () => {
    const { jwk, seed } = freshKey();
    const mldsa = generateMLDSAKeyPair();
    const slhdsa128 = generateSLHDSA128KeyPair();
    process.env.VOUCH_KEY = keyFileText({ did: didKeyFor(jwk), ed25519Seed: seed, mldsa, slhdsa128 });
    const agent = await AgentIdentity.load();
    expect(agent.agentLine).toBe(
      `${didKeyFor(jwk)}=${encodeMLDSAPublic(mldsa.publicKey)},${encodeSLHDSA128Public(slhdsa128.publicKey)}`,
    );
    const signed = await agent.sign({ intent: { action: 'read', target: 't', resource: 'r' }, postQuantum: true });
    const suites = (signed.proof as Array<{ cryptosuite: string }>).map((proof) => proof.cryptosuite);
    expect(suites).toContain('eddsa-jcs-2022');
    expect(suites).toContain('mldsa44-jcs-2024');
  });

  it('refuses a VOUCH_DID that is another key, and an ephemeral VOUCH_KEY', async () => {
    process.env.VOUCH_KEY = freshKey().jwk;
    process.env.VOUCH_DID = didKeyFor(freshKey().jwk);
    await expect(AgentIdentity.load()).rejects.toThrow(/does not name this private key/);
    delete process.env.VOUCH_DID;
    process.env.VOUCH_KEY = 'ephemeral';
    await expect(AgentIdentity.load()).rejects.toThrow(/names no saved identity/);
  });

  it('opens the only saved identity, locked with VOUCH_KEY_PASSPHRASE', async () => {
    process.env.VOUCH_DIR = fs.mkdtempSync(path.join(process.env.HOME!, 'vouch-'));
    await expect(AgentIdentity.load()).rejects.toThrow(/Run: vouch init/);
    const saved = await AgentIdentity.create(undefined, { password: 'pass phrase one' });
    process.env.VOUCH_KEY_PASSPHRASE = 'pass phrase one';
    expect((await AgentIdentity.load()).did).toBe(saved.did);
    await AgentIdentity.create(undefined, { password: 'pass phrase one' });
    await expect(AgentIdentity.load()).rejects.toThrow(/Set VOUCH_DID/);
    process.env.VOUCH_DID = saved.did;
    expect((await AgentIdentity.load()).did).toBe(saved.did);
  });

  it('still opens a key given in code, and refuses a DID with no key', async () => {
    const { jwk } = freshKey();
    expect(AgentIdentity.load(jwk, didKeyFor(jwk)).did).toBe(didKeyFor(jwk));
    const load = AgentIdentity.load as unknown as (k?: string, d?: string) => Promise<unknown>;
    await expect(load(undefined, didKeyFor(jwk))).rejects.toThrow(TypeError);
  });
});
