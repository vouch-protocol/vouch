'use client';

import React, { useState } from 'react';

import { budgetWords, runLimit } from '../_shared/limits';
import { Button, Buttons, Card, Lab, Said, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, ask, iso, newIdentity, short, signBoth, type Core, type Identity } from '../_shared/wasm';

/**
 * A budget credential as `budget.build` makes it, signed by the owner, and
 * each payment checked and counted by `budget.spend`.
 */

type World = { owner: Identity; agent: Identity; budget: string; store: Map<string, string> };

function begin(core: Core): World {
  const owner = newIdentity(core);
  const agent = newIdentity(core);
  const now = iso(new Date());
  const { credential } = ask(core, 'limitsRules', {
    fn: 'budget.build',
    issuer: owner.did_key,
    subjectDid: agent.did_key,
    currency: 'USD',
    perTransaction: '60',
    daily: '100',
    now,
  });
  return { owner, agent, budget: JSON.stringify(signBoth(core, credential, owner, now)), store: new Map() };
}

function pay(core: Core, world: World, amount: string, currency = 'USD', budget = world.budget) {
  return runLimit(core, world.store, {
    fn: 'budget.spend',
    credential: budget,
    publicKey: world.owner.multikey,
    mldsaPublicKey: world.owner.mldsa.multikey,
    agentDid: world.agent.did_key,
    now: iso(new Date()),
    payment: { amount, currency },
  });
}

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [rows, setRows] = useState<Row[]>([]);
  const [tries, setTries] = useState<Row[]>([]);

  const answer = (what: string, got: { allowed: boolean; reasons: string[] }): Row => ({
    what,
    ok: got.allowed,
    words: budgetWords(got),
  });
  const paid = (amount: string) =>
    run(() => {
      if (core && world) setRows([...rows, answer(`pay ${amount} dollars`, pay(core, world, amount))]);
    });
  const attempt = (what: string, f: (c: Core, w: World) => ReturnType<typeof pay>) =>
    run(() => {
      if (core && world) setTries([...tries, answer(what, f(core, world))]);
    });

  return (
    <>
      <Step n={1} title="Give the agent a budget" done={!!world}>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core) return;
            setWorld(begin(core));
            setRows([]);
            setTries([]);
          })}
        >
          {world ? 'Start again with new keys' : 'Sign a budget of 100 dollars a day'}
        </Button>
        {world && (
          <Card label="Signed by you">
            {`for: ${short(world.agent.did_key)}\nat most 60 dollars in one payment\nat most 100 dollars in a day`}
          </Card>
        )}
      </Step>

      <Step n={2} title="The agent pays" done={rows.some((r) => !r.ok)}>
        <Buttons>
          {['40', '50', '10'].map((amount) => (
            <Button key={amount} disabled={!world} onClick={paid(amount)}>
              Pay {amount}
            </Button>
          ))}
          <Button disabled={!world} onClick={paid('40')}>
            Pay another 40
          </Button>
        </Buttons>
        {rows.length > 0 && <Verdicts rows={rows} />}
        <Said>
          Click 40, then 50, then another 40. The third one would make 130, so it is refused, and it counts for nothing.
          10 more still fits.
        </Said>
      </Step>

      <Step n={3} title="Try to get around it" done={tries.length > 0}>
        <Buttons>
          <Button
            disabled={!world}
            onClick={attempt('edit the budget to 9000 a day, then pay 40', (c, w) =>
              pay(c, w, '40', 'USD', w.budget.replace('"daily":"100"', '"daily":"9000"')),
            )}
          >
            Edit the budget
          </Button>
          <Button disabled={!world} onClick={attempt('pay 70 in one go', (c, w) => pay(c, w, '70'))}>
            Pay 70 at once
          </Button>
          <Button disabled={!world} onClick={attempt('pay 5 euros', (c, w) => pay(c, w, '5', 'EUR'))}>
            Pay in another currency
          </Button>
        </Buttons>
        {tries.length > 0 && <Verdicts rows={tries} />}
      </Step>
    </>
  );
}

export default function SpendingDemo() {
  return (
    <Lab
      heading="One budget, counted payment by payment"
      note="Three steps · budget credentials"
      needs={[...KEY_CALLS, 'signDual', 'limitsRules']}
    >
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
