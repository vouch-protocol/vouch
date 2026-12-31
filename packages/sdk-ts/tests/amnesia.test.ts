/**
 * The Amnesia bridge signs a VC 2.0 with validFrom (and validUntil when asked),
 * never the VC 1.1 issuanceDate, and only with eddsa-jcs-2022 or, for the
 * post-quantum proof set, mldsa44-jcs-2024. Mirrors
 * tests/test_amnesia_attestation.py.
 */

import * as crypto from 'crypto';

import { Signer, generateIdentity } from '../src';
import { verifyProof } from '../src/data-integrity';
import { attestDecision, type AmnesiaEgressDecision } from '../src/integrations/amnesia';
import { generateMLDSAKeyPair } from '../src/data-integrity-hybrid';

const DECISION: AmnesiaEgressDecision = {
  workspace: 'w',
  decided_at: '2026-12-01T00:00:00Z',
  diff_hash: 'd'.repeat(64),
  policy_hash: 'p'.repeat(64),
  overall: 'block',
  block_reason: 'secret in diff',
  rule_decisions: [
    {
      rule_id: 'no-secrets',
      rule_body: 'no secrets',
      severity: 'block',
      matched: true,
      matched_patterns: [],
      matched_lines: [],
    },
  ],
};

async function newSigner() {
  const keys = await generateIdentity('agent.example.com');
  const signer = new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: keys.privateKeyJwk, did: 'did:web:agent.example.com' });
  const publicKey = crypto.createPublicKey({ key: JSON.parse(keys.publicKeyJwk), format: 'jwk' });
  return { signer, publicKey };
}

describe('Amnesia attestation', () => {
  it('carries validFrom and no issuanceDate, and verifies', async () => {
    const { signer, publicKey } = await newSigner();
    const before = Math.floor(Date.now() / 1000) * 1000;
    const result = await attestDecision(DECISION, signer);
    const vc = result.credential as Record<string, unknown>;
    expect(vc.issuanceDate).toBeUndefined();
    expect(vc.validUntil).toBeUndefined();
    expect(typeof vc.validFrom).toBe('string');
    expect(vc.validFrom as string).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    expect(Date.parse(vc.validFrom as string)).toBeGreaterThanOrEqual(before);
    expect((vc.proof as { cryptosuite: string }).cryptosuite).toBe('eddsa-jcs-2022');
    expect(verifyProof(vc, publicKey)).toBe(true);
  });

  it('sets validUntil validSeconds after validFrom', async () => {
    const { signer, publicKey } = await newSigner();
    const vc = (await attestDecision(DECISION, signer, { validSeconds: 3600 }))
      .credential as Record<string, unknown>;
    const span = Date.parse(vc.validUntil as string) - Date.parse(vc.validFrom as string);
    expect(span).toBe(3600 * 1000);
    expect(verifyProof(vc, publicKey)).toBe(true);
    // validUntil is covered by the proof.
    expect(verifyProof({ ...vc, validUntil: '2999-01-01T00:00:00Z' }, publicKey)).toBe(false);
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, '60' as unknown as number])(
    'refuses validSeconds %s',
    async (bad) => {
      const { signer } = await newSigner();
      await expect(attestDecision(DECISION, signer, { validSeconds: bad })).rejects.toThrow(
        /validSeconds must be a whole number of seconds above zero/
      );
    }
  );

  it('mldsa44-jcs-2024 attaches the proof set', async () => {
    const { signer } = await newSigner();
    const vc = (await attestDecision(DECISION, signer, { cryptosuite: 'mldsa44-jcs-2024' }))
      .credential as Record<string, unknown>;
    const suites = (vc.proof as Array<{ cryptosuite: string }>).map((p) => p.cryptosuite).sort();
    expect(suites).toEqual(['eddsa-jcs-2022', 'mldsa44-jcs-2024']);
    expect(vc.issuanceDate).toBeUndefined();
  });

  it.each(['rsa', 'ecdsa-jcs-2019', '', 'EDDSA-JCS-2022'])('refuses cryptosuite %s', async (suite) => {
    const { signer } = await newSigner();
    await expect(
      attestDecision(DECISION, signer, { cryptosuite: suite as 'eddsa-jcs-2022' })
    ).rejects.toThrow(/unsupported cryptosuite/);
  });
});
