/**
 * An action under a spend cap states what it spends, and a tool can bind it
 * (tests/test_amount_under_spend_cap.py is the reference).
 *
 * `policy.maxSpend` caps the `intent.amount` of every action under a grant
 * (Specification 9.3). Under an effective cap an action must state a number
 * amount from zero up to the cap; a sub-grant hands the cap on and states
 * none. A tool that knows what it really spends passes `amount` on the call,
 * and the guard refuses a credential whose intent.amount is missing or
 * different.
 */

import {
  AgentIdentity,
  Guard,
  MemoryReplayStore,
  chainLinks,
  grantChain,
  policyFromObject,
  verifyDelegatedChain,
  verifyDelegationChain,
} from '../src';

const BANK = 'https://bank.example/accounts/7';
const PAY = { action: 'pay', target: 'bank', resource: BANK };
const REFUSED = 'scope_exceeds_parent:policy';
const DETAIL_SCOPE = 'scope exceeds the delegating grant';
const DETAIL_AMOUNT = 'intent.amount does not match the amount this call spends';
const DETAIL_CALL_AMOUNT = "the call's amount is not a finite number the guard can compare";

type Obj = Record<string, unknown>;

async function capped(rootCap: unknown = 100, aPolicy?: Obj) {
  // rootCap null: the root grant writes no cap.
  const root = await AgentIdentity.create(undefined, { persist: false });
  const a = await AgentIdentity.create(undefined, { persist: false });
  const b = await AgentIdentity.create(undefined, { persist: false });
  const rootIntent: Obj = { ...PAY, delegatee: a.did };
  if (rootCap !== null) rootIntent.policy = { maxSpend: rootCap };
  const rootGrant = await root.sign({ intent: rootIntent, validSeconds: 3600 } as never);
  const aIntent: Obj = { ...PAY, delegatee: b.did };
  if (aPolicy !== undefined) aIntent.policy = aPolicy;
  const aGrant = await a.sign({ intent: aIntent, parentCredential: rootGrant, validSeconds: 3600 } as never);
  const grants = grantChain(rootGrant as never, aGrant as never) as Obj[];
  // b signs with hand-built links, as a key holder can: no signer-side check.
  const raw = (intent: Obj) =>
    b.sign({ intent, delegationChain: chainLinks(grants, intent), validSeconds: 60 } as never) as Promise<Obj>;
  const guard = new Guard(
    policyFromObject(
      {
        version: 1,
        target: 'bank',
        trust: { issuers: [b.did], roots: [root.did] },
        rules: [{ did: b.did, allow: [{ action: 'pay', resource: '**' }] }],
        checks: { revocation: false },
      },
      { env: {} },
    ),
    { replayStore: new MemoryReplayStore() },
  );
  const verdict = (c: Obj) => verifyDelegationChain(c, { trustedRoot: [root.did] });
  return { root, a, b, rootGrant, aGrant, grants, raw, guard, verdict };
}

describe('every verifier: an action under a cap states its amount', () => {
  test('no amount under a cap is refused', async () => {
    const w = await capped();
    expect(await w.verdict(await w.raw({ ...PAY }))).toBe(REFUSED);
  });

  test('no amount under an inherited cap is refused', async () => {
    const w = await capped(100, undefined);
    expect(await w.verdict(await w.raw({ ...PAY }))).toBe(REFUSED);
  });

  test.each([[null], ['15'], [true], [-1], [101]])('amount %j is refused', async (amount) => {
    const w = await capped();
    expect(await w.verdict(await w.raw({ ...PAY, amount }))).toBe(REFUSED);
  });

  test.each([[0], [15], [100], [99.5]])('amount %j within the cap verifies', async (amount) => {
    const w = await capped();
    expect(await w.verdict(await w.raw({ ...PAY, amount }))).toBeNull();
  });

  test('a sub-grant under a cap states no amount', async () => {
    const w = await capped();
    const c = await AgentIdentity.create(undefined, { persist: false });
    const sub = await w.b.sign({ intent: { ...PAY, delegatee: c.did }, parentCredential: w.grants, validSeconds: 600 } as never);
    expect(await w.verdict(sub as never)).toBeNull();
  });

  test('no cap anywhere needs no amount', async () => {
    const w = await capped(null);
    expect(await w.verdict(await w.raw({ ...PAY }))).toBeNull();
  });

  test('the signer refuses an action with no amount under a cap', async () => {
    const w = await capped();
    await expect(w.b.sign({ intent: { ...PAY }, parentCredential: w.grants } as never)).rejects.toThrow(/must state what it spends/);
    const ok = await w.b.sign({ intent: { ...PAY, amount: 15 }, parentCredential: w.grants } as never);
    expect(await w.verdict(ok as never)).toBeNull();
  });

  test('a fleet leaf with no amount under a cap is refused', async () => {
    const w = await capped(50, undefined);
    const roots = { [w.root.did]: w.root.publicKeyJwk };
    const leaf = await w.raw({ ...PAY });
    const r = await verifyDelegatedChain([w.rootGrant, w.aGrant, leaf] as never, { trustedRoot: roots, replayStore: false } as never);
    expect(r.ok).toBe(false);
    const honest = await w.b.sign({ intent: { ...PAY, amount: 50 }, parentCredential: w.grants } as never);
    const ok = await verifyDelegatedChain([w.rootGrant, w.aGrant, honest] as never, { trustedRoot: roots, replayStore: false } as never);
    expect(ok.ok).toBe(true);
  });
});

describe('the guard: the cap at the tool, and amount binds the real spend', () => {
  const call = (amount?: unknown) => ({ action: 'pay', resource: BANK, amount: amount as number });

  test('no amount under a cap is refused at the tool', async () => {
    const w = await capped();
    const d = await w.guard.check(await w.raw({ ...PAY }), call());
    expect([d.allowed, d.detail]).toEqual([false, DETAIL_SCOPE]);
  });

  test('a stated amount that matches the call is allowed', async () => {
    const w = await capped();
    expect((await w.guard.check(await w.raw({ ...PAY, amount: 15 }), call(15))).allowed).toBe(true);
    expect((await w.guard.check(await w.raw({ ...PAY, amount: 7.25 }), call(7.25))).allowed).toBe(true);
    expect((await w.guard.check(await w.raw({ ...PAY, amount: 15 }), call())).allowed).toBe(true);
  });

  test.each([
    [1, 1000],
    [15, 15.5],
    [100, 99],
    [0, 1],
  ])('stated %j with the call spending %j is refused', async (stated, real) => {
    const w = await capped(10_000);
    const d = await w.guard.check(await w.raw({ ...PAY, amount: stated }), call(real));
    expect([d.allowed, d.detail]).toEqual([false, DETAIL_AMOUNT]);
    expect((await w.guard.check(await w.raw({ ...PAY, amount: real }), call(real))).allowed).toBe(true);
  });

  test.each([['15'], [true], [null], [[15]], [2 ** 53]])('a stated amount of %j cannot be compared', async (stated) => {
    const w = await capped(null);
    const d = await w.guard.check(await w.raw({ ...PAY, amount: stated }), call(15));
    expect(d.allowed).toBe(false);
  });

  test('a missing amount is refused when the call spends', async () => {
    const w = await capped(null);
    const d = await w.guard.check(await w.raw({ ...PAY }), call(15));
    expect([d.allowed, d.detail]).toEqual([false, DETAIL_AMOUNT]);
  });

  test.each([[true], ['15'], [NaN], [Infinity], [2 ** 53], [-(2 ** 53)], [[15]]])(
    'a call amount of %j refuses the call',
    async (real) => {
      const w = await capped();
      const d = await w.guard.check(await w.raw({ ...PAY, amount: 15 }), call(real));
      expect([d.allowed, d.detail]).toEqual([false, DETAIL_CALL_AMOUNT]);
    },
  );
});
