'use client';

import React, { useState } from 'react';

import { budgetWords, runLimit } from '../_shared/limits';
import { Button, Buttons, Card, Lab, Said, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, ask, iso, newIdentity, short, signBoth, type Core, type Identity, type Json } from '../_shared/wasm';

/**
 * A budget with a cap for one payee. An AP2 style mandate is checked with
 * `budget.mandate`, which counts nothing. An x402 style requirement is checked
 * and counted with `budget.spend`.
 */

const SHOP = 'did:web:shop.acme.com';
const API = 'did:web:api.acme.com';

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
    perCounterparty: { [SHOP]: '80' },
    now,
  });
  return { owner, agent, budget: JSON.stringify(signBoth(core, credential, owner, now)), store: new Map() };
}

const base = (world: World) => ({
  credential: world.budget,
  publicKey: world.owner.multikey,
  mldsaPublicKey: world.owner.mldsa.multikey,
  agentDid: world.agent.did_key,
  now: iso(new Date()),
});

const MANDATES: { label: string; mandate: (w: World) => Json }[] = [
  { label: '45 dollars to the shop', mandate: (w) => ({ amount: '45', currency: 'USD', payee: SHOP, payer: w.agent.did_key }) },
  { label: '75 dollars to the shop', mandate: (w) => ({ amount: '75', currency: 'USD', payee: SHOP, payer: w.agent.did_key }) },
  { label: "another agent's mandate", mandate: () => ({ amount: '5', currency: 'USD', payee: SHOP, payer: 'did:web:someone.example' }) },
];

const REQUIREMENTS = [
  { label: '50 dollars for data', amount: '50', currency: 'USD', payTo: API },
  { label: '55 dollars more', amount: '55', currency: 'USD', payTo: API },
  { label: '5 euros', amount: '5', currency: 'EUR', payTo: API },
];

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [mandates, setMandates] = useState<Row[]>([]);
  const [required, setRequired] = useState<Row[]>([]);

  return (
    <>
      <Step n={1} title="Sign the budget" done={!!world}>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core) return;
            setWorld(begin(core));
            setMandates([]);
            setRequired([]);
          })}
        >
          {world ? 'Start again with new keys' : 'Sign a budget'}
        </Button>
        {world && (
          <Card label="Signed by you">
            {`for: ${short(world.agent.did_key)}\n60 dollars a payment, 100 dollars a day\nat most 80 dollars to ${SHOP}`}
          </Card>
        )}
      </Step>

      <Step n={2} title="An AP2 style mandate arrives" done={mandates.length > 0}>
        <Buttons>
          {MANDATES.map((m) => (
            <Button
              key={m.label}
              disabled={!world}
              onClick={run(() => {
                if (!core || !world) return;
                const got = ask(core, 'limitsRules', { fn: 'budget.mandate', ...base(world), mandate: m.mandate(world) });
                setMandates([...mandates, { what: m.label, ok: got.allowed, words: budgetWords(got) }]);
              })}
            >
              Check {m.label}
            </Button>
          ))}
        </Buttons>
        {mandates.length > 0 && <Verdicts rows={mandates} />}
        <Said>A mandate check asks whether this payment fits the budget on its own. It counts nothing.</Said>
      </Step>

      <Step n={3} title="An x402 style payment requirement arrives" done={required.length > 0}>
        <Buttons>
          {REQUIREMENTS.map((r) => (
            <Button
              key={r.label}
              disabled={!world}
              onClick={run(() => {
                if (!core || !world) return;
                const got = runLimit(core, world.store, {
                  fn: 'budget.spend',
                  ...base(world),
                  payment: { amount: r.amount, currency: r.currency, counterparty: r.payTo },
                });
                setRequired([...required, { what: r.label, ok: got.allowed, words: budgetWords(got) }]);
              })}
            >
              Pay {r.label}
            </Button>
          ))}
        </Buttons>
        {required.length > 0 && <Verdicts rows={required} />}
        <Said>Each allowed payment here counts toward the day. Pay 50, then 55, and the second one is refused.</Said>
      </Step>
    </>
  );
}

export default function PaymentDemo() {
  return (
    <Lab heading="The request asks, the budget decides" note="Three steps · AP2 and x402" needs={[...KEY_CALLS, 'signDual', 'limitsRules']}>
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
