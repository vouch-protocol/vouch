/**
 * `helper` and `signCall` sign with both keys by default, Ed25519 and ML-DSA,
 * and with the Ed25519 key alone only when told `postQuantum: false`.
 */
import { describe, expect, it } from 'vitest';

import { AgentIdentity, MemoryJobStore } from '../src/index';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

const proofs = (document: unknown): number => {
  const proof = (document as { proof?: unknown }).proof;
  return Array.isArray(proof) ? proof.length : proof === undefined ? 0 : 1;
};

async function signed(postQuantum?: boolean) {
  const owner = await AgentIdentity.create(undefined, { persist: false });
  const lead = await AgentIdentity.create(undefined, { persist: false });
  const card = await owner.jobCard('Look up 2 customers', {
    to: lead,
    tools: [{ name: 'look_up_customer', arguments: ['customer_id'] }],
    target: 'shop',
    store: new MemoryJobStore(),
    approve: () => true,
  });
  const helper = await lead.helper({ actions: ['look_up_customer'], parentCredential: card, postQuantum });
  const request = await helper.signCall('look_up_customer', { customer_id: 'C1' }, { postQuantum });
  const subject = request.credential.credentialSubject as unknown as {
    delegationChain: { parentCredential: unknown }[];
  };
  return { call: proofs(request.credential), grant: proofs(subject.delegationChain.at(-1)?.parentCredential) };
}

describe('helper and signCall: the post-quantum option', () => {
  it('signs the helper grant and the call with both keys by default', async () => {
    expect(await signed()).toEqual({ call: 2, grant: 2 });
  });

  it('signs both with the Ed25519 key alone with postQuantum: false', async () => {
    expect(await signed(false)).toEqual({ call: 1, grant: 1 });
  });

  it('refuses a postQuantum that is not true or false', async () => {
    await expect(signed('yes' as unknown as boolean)).rejects.toThrow('postQuantum must be true or false');
  });
});
