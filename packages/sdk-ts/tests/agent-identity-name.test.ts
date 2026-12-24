/**
 * AgentIdentity is the clearer name for Agent. Both names are the same class,
 * not a copy: instanceof, saved keys and every method and option are the
 * same, and code written with Agent keeps running unchanged.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterEach, vi } from 'vitest';

import * as sdk from '../src';
import { Agent, AgentIdentity, EncryptedFileKeyStore, MemoryKeyStore, verify } from '../src';
import { Agent as ModuleAgent, AgentIdentity as ModuleAgentIdentity } from '../src/agent';

const INTENT = { action: 'read', target: 'reports-api', resource: 'reports/q3' };
const FIXED = new Date('2026-12-24T09:00:00Z');

function withoutIdAndProof(credential: Record<string, unknown>): Record<string, unknown> {
  const { id: _id, proof: _proof, ...rest } = credential;
  return rest;
}

afterEach(() => {
  vi.useRealTimers();
});

describe('AgentIdentity, the clearer name for Agent', () => {
  test('is the same class, not a copy', () => {
    expect(AgentIdentity).toBe(Agent);
    expect(ModuleAgentIdentity).toBe(ModuleAgent);
    expect(sdk.AgentIdentity).toBe(sdk.Agent);
    // The class keeps its one name, so messages read as before.
    expect(AgentIdentity.name).toBe('Agent');
  });

  test('the constructor is private under both names', () => {
    // Compile-time: `new` is refused under both names, so an identity is made
    // only with create(), load() or fromStore(). The arguments have the type
    // `never`, which fits any parameter, so the only error left is the private
    // constructor. The type check of this file (tsconfig.tests.json) fails if
    // either `new` line compiles.
    const tryNew = (identity: never, signer: never): unknown[] => [
      // @ts-expect-error the constructor of Agent is private
      new AgentIdentity(identity, signer, false),
      // @ts-expect-error the constructor of Agent is private
      new Agent(identity, signer, false),
    ];
    expect(typeof tryNew).toBe('function');
  });

  test('both names are exported from the package', () => {
    const names = Object.keys(sdk);
    expect(names).toContain('Agent');
    expect(names).toContain('AgentIdentity');
  });

  test('the type works under both names', async () => {
    // Compile-time: each name is a type for the other's instances.
    const made: AgentIdentity = await Agent.create(undefined, { persist: false });
    const old: Agent = await AgentIdentity.create(undefined, { persist: false });
    for (const agent of [made, old]) {
      expect(agent).toBeInstanceOf(Agent);
      expect(agent).toBeInstanceOf(AgentIdentity);
      expect(Object.getPrototypeOf(agent)).toBe(Agent.prototype);
    }
  });

  test('the same key and payload sign to identical bytes', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(FIXED);
    const source = await AgentIdentity.create(undefined, { persist: false, allowKeyExport: true });
    const signed: string[] = [];
    for (const cls of [Agent, AgentIdentity]) {
      const agent = cls.load(source.privateKeyJwk(), source.did);
      const credential = await agent.signer.sign({
        intent: INTENT,
        credentialId: 'urn:uuid:00000000-0000-4000-8000-0000000000aa',
        validFrom: FIXED,
      });
      signed.push(JSON.stringify(credential));
    }
    expect(signed[0]).toBe(signed[1]);
  });

  test('sign through either name gives the same credential', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date());
    const source = await Agent.create(undefined, { persist: false, allowKeyExport: true });
    const old = await Agent.load(source.privateKeyJwk(), source.did).sign({ intent: INTENT });
    const made = await AgentIdentity.load(source.privateKeyJwk(), source.did).sign({ intent: INTENT });
    // Each credential gets a fresh id, which the proof covers; the rest is the same.
    expect(withoutIdAndProof(made as unknown as Record<string, unknown>)).toEqual(
      withoutIdAndProof(old as unknown as Record<string, unknown>)
    );
  });

  test('each name verifies what the other signed', async () => {
    const source = await AgentIdentity.create(undefined, { persist: false, allowKeyExport: true });
    const old = Agent.load(source.privateKeyJwk(), source.did);
    const made = AgentIdentity.load(source.privateKeyJwk(), source.did);
    expect((await made.verify(await old.sign({ intent: INTENT }))).isValid).toBe(true);
    expect((await old.verify(await made.sign({ intent: INTENT }))).isValid).toBe(true);
  });

  test('a key saved under one name loads under the other', async () => {
    const keyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-agent-identity-'));
    try {
      const store = new EncryptedFileKeyStore({ keyDir, password: 'test-only-pw' });

      const savedNew = await AgentIdentity.create(undefined, { store });
      const loadedOld = await Agent.fromStore(savedNew.did, store);
      expect(loadedOld.publicKeyJwk).toBe(savedNew.publicKeyJwk);
      expect((await savedNew.verify(await loadedOld.sign({ intent: INTENT }))).isValid).toBe(true);

      const savedOld = await Agent.create(undefined, { store });
      const loadedNew = await AgentIdentity.fromStore(savedOld.did, store);
      expect(loadedNew.publicKeyJwk).toBe(savedOld.publicKeyJwk);
      expect((await savedOld.verify(await loadedNew.sign({ intent: INTENT }))).isValid).toBe(true);

      const memory = new MemoryKeyStore();
      await loadedNew.save(memory);
      expect((await Agent.fromStore(savedOld.did, memory)).did).toBe(savedOld.did);
    } finally {
      fs.rmSync(keyDir, { recursive: true, force: true });
    }
  });

  test('a grant from one name is used by the other, and only inside it', async () => {
    const principal = await AgentIdentity.create(undefined, { persist: false });
    const worker = await Agent.create(undefined, { persist: false });
    const grant = await principal.delegate({
      action: 'read',
      target: 'reports-api',
      resource: 'reports/',
      to: worker.did,
    });
    const inside = await worker.sign({ intent: INTENT, parentCredential: grant });
    expect((await verify(inside, undefined, { trustedRoots: [principal.did] })).isValid).toBe(true);
    await expect(
      worker.sign({
        intent: { action: 'read', target: 'reports-api', resource: 'secrets/keys' },
        parentCredential: grant,
      })
    ).rejects.toThrow();
  });
});
