// An option passed under its old name is refused with the new name, never
// dropped. A dropped trusted root or post-quantum switch would quietly change
// what a check accepts or what a signature carries.

import { describe, expect, it } from 'vitest';

import {
  AgentIdentity,
  Guard,
  MemoryReplayStore,
  Rules,
  policyFromObject,
  SidecarClient,
  Verifier,
  signAiSdkTools,
  signMastraTools,
  verify,
  verifyDelegatedChain,
  verifyDelegationChain,
  verifyIdentityChain,
  verifyRobotIdentityChain,
} from '../src';

const signer = { sign: async () => ({}) } as never;

describe('renamed options are refused', () => {
  it('trustedRoots in verify, Verifier and the chain checks', async () => {
    const was = /trustedRoots was renamed: use trustedRoot/;
    expect(() => new Verifier({ trustedRoots: {} } as never)).toThrow(was);
    await expect(verify({}, undefined, { trustedRoots: ['did:web:a.example'] } as never)).rejects.toThrow(was);
    await expect(Verifier.verify({}, undefined, 30, { trustedRoots: [] } as never)).rejects.toThrow(was);
    await expect(new Verifier().checkVouchCredential({}, { trustedRoots: [] } as never)).rejects.toThrow(was);
    await expect(verifyDelegationChain({}, { trustedRoots: [] } as never)).rejects.toThrow(was);
    await expect(verifyDelegatedChain([], { trustedRoots: {} } as never)).rejects.toThrow(was);
    expect(() => new Rules({ trustedRoots: 'a.example' } as never)).toThrow(was);
  });

  it('trustedRoots in the identity chain checks', async () => {
    const was = /trustedRoots was renamed: use pinnedKeys/;
    await expect(verifyIdentityChain({}, {}, { trustedRoots: {} } as never)).rejects.toThrow(was);
    await expect(verifyRobotIdentityChain({}, {}, {}, { trustedRoots: {} } as never)).rejects.toThrow(was);
  });

  it('parent in the AI SDK and Mastra wrappers', () => {
    const was = /parent was renamed: use parentCredential/;
    expect(() => signAiSdkTools({}, { signer, parent: {} } as never)).toThrow(was);
    expect(() => signMastraTools({}, { signer, parent: {} } as never)).toThrow(was);
  });

  it('timeout and hybrid in the sidecar client', async () => {
    expect(() => new SidecarClient({ timeout: 5000 } as never)).toThrow(/timeout was renamed: use timeoutSeconds/);
    const client = new SidecarClient({ url: 'http://127.0.0.1:9', token: 'x' });
    await expect(client.sign({ action: 'read' }, { hybrid: true } as never)).rejects.toThrow(
      /hybrid was renamed: use postQuantum/,
    );
  });
});

describe('renamed result fields are refused when read', () => {
  it('isValid and error throw on a refusal and on a pass, and the keys stay the same', async () => {
    const refused = await verify({}, undefined);
    expect(refused.valid).toBe(false);
    expect(() => (refused as never as { error: unknown }).error).toThrow(/error was renamed: use reason/);
    expect(() => (refused as never as { isValid: unknown }).isValid).toThrow(/isValid was renamed: use valid/);
    expect(Object.keys(refused)).not.toContain('error');
    expect(Object.keys(refused)).not.toContain('isValid');
    const shape = JSON.parse(JSON.stringify(refused));
    expect(Object.keys(shape).sort()).toEqual(Object.keys(refused).sort());
    expect(shape.valid).toBe(false);
    expect(shape.reason).toBe(refused.reason);

    const agent = await AgentIdentity.create(undefined, { persist: false });
    const signed = await agent.sign({ intent: { action: 'read', target: 'files', resource: 'https://files.example/x' } });
    const passed = await agent.verify(signed);
    expect(passed.valid).toBe(true);
    expect(() => (passed as never as { error: unknown }).error).toThrow(/error was renamed: use reason/);
    expect(() => (passed as never as { isValid: unknown }).isValid).toThrow(/isValid was renamed: use valid/);
    expect(JSON.stringify(passed)).not.toMatch(/isValid|"error"/);
  });

  it('a spread copy keeps the same keys and carries no detector', async () => {
    const refused = await verify({}, undefined);
    const copy = { ...refused };
    expect(Object.keys(copy)).toEqual(Object.keys(refused));
    expect(JSON.stringify(copy)).toBe(JSON.stringify(refused));
    expect((copy as never as { error?: unknown }).error).toBeUndefined();
  });
});

describe('the passport issuer has one name', () => {
  it('reading passport.iss throws, from verify and from a guard decision', async () => {
    const was = /iss was renamed: use issuer/;
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const signed = await agent.sign({ intent: { action: 'read', target: 'api', resource: 'files/x' } });
    const verified = await verify(signed, agent.publicKeyJwk);
    expect(verified.valid).toBe(true);
    expect(verified.passport!.issuer).toBe(agent.did);
    expect(() => (verified.passport as never as { iss: unknown }).iss).toThrow(was);
    expect(Object.keys(verified.passport!)).not.toContain('iss');

    const guard = new Guard(
      policyFromObject(
        {
          version: 1,
          target: 'api',
          trust: { issuers: [agent.did] },
          checks: { revocation: false },
          rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
        },
        { env: {} },
      ),
      { replayStore: new MemoryReplayStore() },
    );
    const decision = await guard.check(signed, { action: 'read', resource: 'files/x' });
    expect(decision.allowed).toBe(true);
    expect(decision.passport!.issuer).toBe(agent.did);
    expect(() => (decision.passport as never as { iss: unknown }).iss).toThrow(was);
  });
});
