/**
 * An ML-DSA proof is checked only with a key of its own level: an ML-DSA-65
 * proof with an ML-DSA-44 key (or the other way round) is refused, however
 * the key is given. These run with the package's real defaults.
 */
import { describe, expect, it } from 'vitest';

import { AgentIdentity, verify } from '../src/index';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

const INTENT = { action: 'read', target: 'reports-api', resource: 'reports/q3' };

describe('ML-DSA levels that do not match', () => {
  it('refuses an ML-DSA-65 proof checked with an ML-DSA-44 key, and the other way round', async () => {
    const at65 = await AgentIdentity.create(undefined, { persist: false, postQuantumSuite: 'mldsa65-jcs-2024' });
    const at44 = await AgentIdentity.create(undefined, { persist: false });
    const signed65 = await at65.sign({ intent: INTENT });
    const signed44 = await at44.sign({ intent: INTENT });
    const suites = (signed65.proof as unknown as Array<{ cryptosuite: string }>).map((p) => p.cryptosuite);
    expect(suites).toEqual(['eddsa-jcs-2022', 'mldsa65-jcs-2024']);

    // Each with its own key: valid, so the refusals below are about the level.
    for (const [credential, agent] of [[signed65, at65], [signed44, at44]] as const) {
      const own = await verify(credential, agent.publicKeyJwk, { mldsaPublicKey: agent.signer.publicKeyMLDSA(), replayStore: false });
      expect(own.valid).toBe(true);
    }
    for (const [credential, agent, other] of [[signed65, at65, at44], [signed44, at44, at65]] as const) {
      for (const key of [other.signer.publicKeyMLDSA(), other.signer.publicKeyMLDSAMultikey()]) {
        const given = await verify(credential, agent.publicKeyJwk, { mldsaPublicKey: key, replayStore: false });
        expect(given.valid).toBe(false);
        expect(given.reason).toBeTruthy();
        const resolved = await verify(credential, agent.publicKeyJwk, { mldsaKeyResolver: () => key, replayStore: false });
        expect(resolved.valid).toBe(false);
      }
    }
  });
});
