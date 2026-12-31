/**
 * When a grant is refused over its proofs, the guard's log line names the cause.
 * The caller gets the same fixed reason as before.
 */

import { AgentIdentity, Guard, MemoryReplayStore, policyFromObject, refusalPayload } from '../src';
import { withRealDefaults } from './pq-defaults-helper';

describe('the log names which proof of a grant was refused', () => {
  describe.each([
    [true, false, 'a proof whose key is not known'],
    [false, true, 'a post-quantum proof is missing'],
  ])('both proofs: %s, both keys pinned: %s', (both, pinned, cause) => {
    test('the cause is in the log and not in the refusal', async () => {
      // The root holds an ML-DSA key, as a new identity does by default.
      const root = await withRealDefaults(() => AgentIdentity.create(undefined, { persist: false }));
      const agent = await AgentIdentity.create(undefined, { persist: false });
      const intent = { action: 'read', target: 'files', resource: 'db', delegatee: agent.did };
      const grant = both ? await root.signer.signPostQuantum({ intent }) : await root.signer.sign({ intent });
      const keys = { ed25519: await root.signer.getPublicKeyMultikey(), mldsa: root.signer.publicKeyMLDSAMultikey() };
      const lines: string[] = [];
      const guard = new Guard(
        policyFromObject(
          {
            version: 1,
            target: 'files',
            trust: { roots: [root.did], ...(pinned ? { keys: { [root.did]: keys } } : {}) },
            checks: { revocation: false },
            rules: [{ did: '*', allow: [{ action: 'read', resource: '**' }] }],
          },
          { env: {} },
        ),
        { replayStore: new MemoryReplayStore(), log: (line) => lines.push(line) },
      );
      const credential = await agent.signer.sign({
        intent: { action: 'read', target: 'files', resource: 'db/x' },
        parentCredential: grant,
      });
      const decision = await guard.check(credential, { action: 'read', resource: 'db/x' });
      expect(decision.reason).toBe('credential did not verify');
      expect(lines).toHaveLength(1);
      expect(lines[0]).toContain(`[${cause}]`);
      expect(JSON.stringify(refusalPayload(decision, 'read'))).not.toContain('proof');
    });
  });
});
