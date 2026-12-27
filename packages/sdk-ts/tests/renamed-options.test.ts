// An option passed under its old name is refused with the new name, never
// dropped. A dropped trusted root or post-quantum switch would quietly change
// what a check accepts or what a signature carries.

import { describe, expect, it } from 'vitest';

import {
  Rules,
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
