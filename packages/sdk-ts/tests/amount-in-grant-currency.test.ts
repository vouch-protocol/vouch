/**
 * Under a grant whose spend cap names a currency, a signer states that
 * currency for an amount that names none, and for a sub-grant's cap
 * (tests/test_amount_in_grant_currency.py is the reference).
 */

import { AgentIdentity, grantChain, verifyDelegationChain } from '../src';

const BANK = 'https://bank.example/accounts/7';
const PAY = { action: 'pay', target: 'bank', resource: BANK };

type Obj = Record<string, unknown>;

async function inRupees() {
  const root = await AgentIdentity.create(undefined, { persist: false });
  const a = await AgentIdentity.create(undefined, { persist: false });
  const b = await AgentIdentity.create(undefined, { persist: false });
  const rootGrant = await root.sign({
    intent: { ...PAY, delegatee: a.did, policy: { maxSpend: 5000, currency: 'INR' } },
    validSeconds: 3600,
  } as never);
  const verdict = (c: unknown) => verifyDelegationChain(c as never, { trustedRoot: [root.did] });
  return { a, b, rootGrant, verdict };
}

const intentOf = (credential: unknown) => (credential as { credentialSubject: { intent: Obj } }).credentialSubject.intent;

describe('a signer states the currency of the grant it signs under', () => {
  test('an amount with no currency is signed in the grant currency and verifies', async () => {
    const w = await inRupees();
    const made = await w.a.sign({ intent: { ...PAY, amount: 10 }, parentCredential: w.rootGrant } as never);
    expect(intentOf(made).currency).toBe('INR');
    expect(await w.verdict(made)).toBeNull();
  });

  test('the amount option gets the currency too', async () => {
    const w = await inRupees();
    const made = await w.a.sign({ ...PAY, amount: 10, parentCredential: w.rootGrant } as never);
    expect(intentOf(made).currency).toBe('INR');
  });

  test('a sub-grant cap with no currency keeps the grant currency, and an action under it verifies', async () => {
    const w = await inRupees();
    const sub = await w.a.sign({
      intent: { ...PAY, delegatee: w.b.did, policy: { maxSpend: 100 } },
      parentCredential: w.rootGrant,
      validSeconds: 600,
    } as never);
    expect(intentOf(sub).policy).toEqual({ maxSpend: 100, currency: 'INR' });
    const chain = grantChain(w.rootGrant as never, sub as never);
    const made = await w.b.sign({ intent: { ...PAY, amount: 40 }, parentCredential: chain } as never);
    expect(intentOf(made).currency).toBe('INR');
    expect(await w.verdict(made)).toBeNull();
  });

  test.each([['USD'], ['inr'], [null]])('a currency the caller states (%j) is kept, and refused', async (currency) => {
    const w = await inRupees();
    await expect(
      w.a.sign({ intent: { ...PAY, amount: 10, currency }, parentCredential: w.rootGrant } as never),
    ).rejects.toThrow(/currency_mismatch/);
  });

  test('an action outside the grant is refused for that, not for its currency', async () => {
    const w = await inRupees();
    await expect(
      w.a.sign({ intent: { ...PAY, action: 'steal', amount: 10 }, parentCredential: w.rootGrant } as never),
    ).rejects.toThrow(/non-expansion/);
  });
});
