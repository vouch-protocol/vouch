import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import { limitsCall } from '../src/limits/store';
import {
  LimitRefusedError,
  MemoryLimitStore,
  ReputationEngine,
  ReputationLedger,
  Signer,
  buildDispute,
  buildDisputeResolution,
  buildReputationCredential,
  buildReputationProof,
  buildStateReceipt,
  evaluateReputation,
  generateDidKeyIdentity,
  policyForStakes,
  receiptDigest,
  reputationPointer,
  verifyReputationCredential,
  verifyReputationProof,
  verifyStateReceipt,
} from '../src';

const vector = JSON.parse(
  readFileSync(new URL('../../../test-vectors/reputation/vector.json', import.meta.url), 'utf8')
);

/** Every member `want` names is in `got`; numbers agree within 1e-12. */
function holds(want: unknown, got: unknown): boolean {
  if (typeof want === 'number') return typeof got === 'number' && Math.abs(want - got) <= 1e-12;
  if (Array.isArray(want)) {
    return Array.isArray(got) && want.length === got.length && want.every((w, i) => holds(w, got[i]));
  }
  if (want !== null && typeof want === 'object') {
    return (
      got !== null &&
      typeof got === 'object' &&
      Object.entries(want).every(([k, v]) => k in got && holds(v, (got as Record<string, unknown>)[k]))
    );
  }
  return want === got;
}

async function party() {
  const identity = await generateDidKeyIdentity();
  const signer = new Signer({ privateKey: identity.privateKeyJwk, did: identity.did! });
  return { signer, did: identity.did!, key: await signer.getPublicKeyMultikey() };
}

describe('reputation', () => {
  it('holds the shared vectors', () => {
    const stores = new Map<string, Map<string, string>>();
    for (const { name, request, store: storeName, expect: want } of vector.cases) {
      // The vectors hold receipts with one signature.
      let answer = limitsCall<any>(
        /score|admit|verify|evaluate/.test(request.fn) ? { requirePostQuantum: false, ...request } : request,
      );
      if (storeName) {
        const store = stores.get(storeName) ?? new Map<string, string>();
        stores.set(storeName, store);
        if (answer.next === 'read') {
          answer = limitsCall<any>({ ...request, stored: { [answer.key]: store.get(answer.key) ?? null } });
        }
        if (answer.next === 'swap') {
          store.set(answer.key, answer.new);
          answer = answer.ifSwapped;
        } else {
          answer = answer.answer;
        }
      }
      expect(holds(want, answer), `${name}: ${JSON.stringify(answer)}`).toBe(true);
    }
  });

  it('keeps a score, and refuses when the store cannot answer', async () => {
    const store = new MemoryLimitStore();
    const engine = new ReputationEngine(store);
    expect((await engine.recordSuccess('did:web:a.example')).score).toBe(51);
    expect((await new ReputationEngine(store).recordFailure('did:web:a.example')).score).toBe(49);
    expect((await engine.slash('did:web:a.example', 40)).tier).toBe('untrusted');
    expect((await engine.reset('did:web:a.example')).score).toBe(50);
    const down = new ReputationEngine({
      read: () => {
        throw new Error('down');
      },
      swap: () => false,
    });
    await expect(down.getScore('did:web:a.example')).rejects.toBeInstanceOf(LimitRefusedError);
  });

  it('counts signed receipts once, leaves disputed ones out, and proves a score', async () => {
    const [bank, arbiter, agent] = [await party(), await party(), await party()];
    const keys: Record<string, string> = { [bank.did]: bank.key };
    const ledger = new ReputationLedger((did) => keys[did]);
    const receipt = await buildStateReceipt(bank.signer, {
      agent: agent.did,
      interactionId: 'i-1',
      action: 'pay',
      result: 'success',
      slaMet: true,
    });
    expect(verifyStateReceipt(receipt, bank.key).allowed).toBe(true);
    expect(verifyStateReceipt(receipt, arbiter.key).allowed).toBe(false);
    expect(ledger.append(receipt)).toBe(true);
    expect(ledger.append(receipt)).toBe(false);
    expect(ledger.count(agent.did)).toBe(1);
    expect(ledger.root(agent.did)).toBeTruthy();

    const snapshot = await ledger.snapshot(bank.signer, agent.did, { validSeconds: 600 });
    expect(verifyReputationCredential(snapshot, bank.key, { subject: agent.did }).reasons).toEqual([]);
    const decision = evaluateReputation({ snapshot, publicKey: bank.key }, policyForStakes('low'), {
      subject: agent.did,
    });
    expect(decision.allowed, String(decision.reasons)).toBe(true);
    const score = ledger.score(agent.did).score as { composite: number; dimensions: Record<string, number> };
    expect(evaluateReputation({ computed: score }, { minDimensions: { nothing: 1 } }, { subject: agent.did }).allowed).toBe(false);

    const proof = await buildReputationProof(bank.signer, {
      agent: agent.did,
      score: { composite: score.composite, dimensions: score.dimensions },
      predicates: [{ path: 'composite', op: '>=', value: 50 }],
    });
    expect(verifyReputationProof(proof, bank.key, { subject: agent.did }).allowed).toBe(true);
    const direct = await buildReputationCredential(bank.signer, {
      agent: agent.did,
      score: { version: '1', composite: 50, dimensions: {} },
    });
    expect(verifyReputationCredential(direct, bank.key).allowed).toBe(true);

    const dispute = await buildDispute(agent.signer, receipt, 'not mine');
    const resolution = await buildDisputeResolution(arbiter.signer, dispute, true);
    expect((dispute.credentialSubject as any).receipt.digest).toBe(receiptDigest(receipt));
    expect(ledger.applyResolution(resolution, arbiter.key)).toBe(true);
    expect(ledger.count(agent.did)).toBe(0);
    expect(() => ledger.applyResolution(resolution, bank.key)).toThrow(LimitRefusedError);
    expect(reputationPointer({ registry: 'https://r.example' }).kind).toBe('reputation');
  });

  it('leaves out a disputed receipt signed again, even when the ledger never held it', async () => {
    const [bank, shop, arbiter, agent] = [await party(), await party(), await party(), await party()];
    const keys: Record<string, string> = { [bank.did]: bank.key, [shop.did]: shop.key };
    const about = (interactionId: string) => ({ agent: agent.did, interactionId, action: 'pay', result: 'failure' as const });
    const original = await buildStateReceipt(bank.signer, about('i-1'));
    const resolution = await buildDisputeResolution(
      arbiter.signer,
      await buildDispute(agent.signer, original, 'not mine'),
      true
    );
    const again = await buildStateReceipt(bank.signer, about('i-1'));
    expect(again.id).not.toBe(original.id);
    const ledger = new ReputationLedger((did) => keys[did]);
    for (const receipt of [
      again,
      await buildStateReceipt(bank.signer, about('i-2')),
      await buildStateReceipt(shop.signer, about('i-1')),
    ]) {
      expect(ledger.append(receipt)).toBe(true);
    }
    expect(ledger.count(agent.did)).toBe(3);
    expect(ledger.applyResolution(resolution, arbiter.key)).toBe(false);
    // Another receipt from the same issuer, and the other issuer's about the same interaction, still count.
    expect(ledger.count(agent.did)).toBe(2);
    expect(ledger.score(agent.did).leftOut).toEqual([{ index: 0, reason: 'reputation_receipt_excluded' }]);
  });
});
