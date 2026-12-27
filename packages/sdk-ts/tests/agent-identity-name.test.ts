/**
 * AgentIdentity, the one object that holds an identity: construction, signing
 * the same bytes from the same key, saved keys and grants between identities.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

import { afterEach, vi } from 'vitest';

import * as sdk from '../src';
import { AgentIdentity, EncryptedFileKeyStore, MemoryKeyStore, verify } from '../src';
import { AgentIdentity as ModuleAgentIdentity } from '../src/agent';

const INTENT = { action: 'read', target: 'reports-api', resource: 'reports/q3' };
const FIXED = new Date('2026-12-24T09:00:00Z');

function withoutIdAndProof(credential: Record<string, unknown>): Record<string, unknown> {
  const { id: _id, proof: _proof, ...rest } = credential;
  return rest;
}

afterEach(() => {
  vi.useRealTimers();
});

describe('AgentIdentity', () => {
  test('is one class, the same from the package and its module', () => {
    expect(sdk.AgentIdentity).toBe(ModuleAgentIdentity);
    expect(AgentIdentity.name).toBe('AgentIdentity');
  });

  test('the constructor is private', () => {
    // Compile-time: `new` is refused, so an identity is made only with
    // create(), load() or fromStore(). The arguments have the type `never`,
    // which fits any parameter, so the only error left is the private
    // constructor. The type check of this file (tsconfig.tests.json) fails if
    // the `new` line compiles.
    const tryNew = (identity: never, signer: never): unknown =>
      // @ts-expect-error the constructor of AgentIdentity is private
      new AgentIdentity(identity, signer, false);
    expect(typeof tryNew).toBe('function');
  });

  test('the same key and payload sign to identical bytes', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(FIXED);
    const source = await AgentIdentity.create(undefined, { persist: false, allowKeyExport: true });
    const signed: string[] = [];
    for (let turn = 0; turn < 2; turn++) {
      const agent = AgentIdentity.load(source.privateKeyJwk(), source.did);
      const credential = await agent.signer.sign({
        intent: INTENT,
        credentialId: 'urn:uuid:00000000-0000-4000-8000-0000000000aa',
        validFrom: FIXED,
      });
      signed.push(JSON.stringify(credential));
    }
    expect(signed[0]).toBe(signed[1]);
  });

  test('two identities loaded from one key sign the same credential', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date());
    const source = await AgentIdentity.create(undefined, { persist: false, allowKeyExport: true });
    const one = await AgentIdentity.load(source.privateKeyJwk(), source.did).sign({ intent: INTENT });
    const two = await AgentIdentity.load(source.privateKeyJwk(), source.did).sign({ intent: INTENT });
    // Each credential gets a fresh id, which the proof covers; the rest is the same.
    expect(withoutIdAndProof(two as unknown as Record<string, unknown>)).toEqual(
      withoutIdAndProof(one as unknown as Record<string, unknown>)
    );
  });

  test('each loaded copy verifies what the other signed', async () => {
    const source = await AgentIdentity.create(undefined, { persist: false, allowKeyExport: true });
    const one = AgentIdentity.load(source.privateKeyJwk(), source.did);
    const two = AgentIdentity.load(source.privateKeyJwk(), source.did);
    expect((await two.verify(await one.sign({ intent: INTENT }))).valid).toBe(true);
    expect((await one.verify(await two.sign({ intent: INTENT }))).valid).toBe(true);
  });

  test('a saved key loads again from a file store and a memory store', async () => {
    const keyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-agent-identity-'));
    try {
      const store = new EncryptedFileKeyStore({ keyDir, password: 'test-only-pw' });

      const first = await AgentIdentity.create(undefined, { store });
      const firstAgain = await AgentIdentity.fromStore(first.did, store);
      expect(firstAgain.publicKeyJwk).toBe(first.publicKeyJwk);
      expect((await first.verify(await firstAgain.sign({ intent: INTENT }))).valid).toBe(true);

      const second = await AgentIdentity.create(undefined, { store });
      const secondAgain = await AgentIdentity.fromStore(second.did, store);
      expect(secondAgain.publicKeyJwk).toBe(second.publicKeyJwk);
      expect((await second.verify(await secondAgain.sign({ intent: INTENT }))).valid).toBe(true);

      const memory = new MemoryKeyStore();
      await secondAgain.save(memory);
      expect((await AgentIdentity.fromStore(second.did, memory)).did).toBe(second.did);
    } finally {
      fs.rmSync(keyDir, { recursive: true, force: true });
    }
  });

  test('a grant from one identity is used by another, and only inside it', async () => {
    const principal = await AgentIdentity.create(undefined, { persist: false });
    const worker = await AgentIdentity.create(undefined, { persist: false });
    const grant = await principal.delegate({
      action: 'read',
      target: 'reports-api',
      resource: 'reports/',
      to: worker.did,
    });
    const inside = await worker.sign({ intent: INTENT, parentCredential: grant });
    expect((await verify(inside, undefined, { trustedRoot: [principal.did] })).valid).toBe(true);
    await expect(
      worker.sign({
        intent: { action: 'read', target: 'reports-api', resource: 'secrets/keys' },
        parentCredential: grant,
      })
    ).rejects.toThrow();
  });
});
