'use client';

import React, { useState } from 'react';

import { Button, Buttons, Card, Lab, Said, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, ask, iso, mldsaKeysOf, newIdentity, signBoth, type Core, type Identity, type Json } from '../_shared/wasm';

/** `reputation.receipt`, `reputation.score` and `reputation.evaluate`. */

const NEEDED = 80;

type World = { shop: Identity; agent: Identity; receipts: { label: string; text: string }[] };

function receipt(core: Core, world: World, members: Json): string {
  const now = iso(new Date());
  const { credential } = ask(core, 'limitsRules', {
    fn: 'reputation.receipt',
    issuer: world.shop.did_key,
    agent: world.agent.did_key,
    interactionId: `order-${world.receipts.length + 1}`,
    now,
    ...members,
  });
  return JSON.stringify(signBoth(core, credential, world.shop, now));
}

function score(core: Core, world: World) {
  const at = iso(new Date());
  return ask(core, 'limitsRules', {
    fn: 'reputation.score',
    agent: world.agent.did_key,
    receipts: world.receipts.map((r) => r.text),
    publicKeys: { [world.shop.did_key]: world.shop.multikey },
    mldsaPublicKeys: mldsaKeysOf(world.shop),
    at,
  });
}

const WHY: Record<string, string> = {
  reputation_proof_invalid: 'edited after the shop signed it',
  reputation_receipt_already_counted: 'already counted',
};

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [asked, setAsked] = useState<Row[]>([]);
  const result = core && world && world.receipts.length ? score(core, world) : null;

  const add = (label: string, text: (c: Core, w: World) => string) =>
    run(() => {
      if (!core || !world) return;
      setWorld({ ...world, receipts: [...world.receipts, { label, text: text(core, world) }] });
      setAsked([]);
    });
  const good = () => ({ kind: 'state', action: 'ship order', result: 'success', slaMet: true });
  const has = !!result;

  return (
    <>
      <Step n={1} title="The shop signs what the agent did" done={has}>
        <Buttons>
          <Button
            disabled={!core}
            onClick={run(() => {
              if (!core) return;
              setWorld({ shop: newIdentity(core), agent: newIdentity(core), receipts: [] });
              setAsked([]);
            })}
          >
            {world ? 'Start again' : 'Open the shop'}
          </Button>
          <Button disabled={!world} onClick={add('order shipped on time', (c, w) => receipt(c, w, good()))}>
            An order shipped on time
          </Button>
          <Button
            disabled={!world}
            onClick={add('broke a rule', (c, w) => receipt(c, w, { kind: 'penalty', penaltyKind: 'policy_breach', severity: 1 }))}
          >
            The agent broke a rule
          </Button>
        </Buttons>
      </Step>

      <Step n={2} title="Someone tries to pad the score" done={!!result?.leftOut.length}>
        <Buttons>
          <Button
            quiet
            disabled={!has}
            onClick={add('the first receipt again', (_c, w) => w.receipts[0].text)}
          >
            Send the first receipt again
          </Button>
          <Button
            quiet
            disabled={!has}
            onClick={add('a forged receipt', (c, w) =>
              receipt(c, w, { ...good(), result: 'failure', slaMet: false }).replace('"failure"', '"success"'),
            )}
          >
            Edit a receipt into a success
          </Button>
        </Buttons>
        {result && world && (
          <>
            <Card label={`Score from ${result.receiptCount} receipt(s)`}>
              {`${result.score.composite} out of 100`}
              {'\n'}
              {world.receipts
                .map((r, i) => {
                  const out = result.leftOut.find((l: Json) => l.index === i);
                  return `${out ? 'left out' : 'counted '}  ${r.label}${out ? `: ${WHY[out.reason] ?? out.reason}` : ''}`;
                })
                .join('\n')}
            </Card>
          </>
        )}
      </Step>

      <Step n={3} title={`A server that wants at least ${NEEDED}`} done={asked.length > 0}>
        <Button
          disabled={!has}
          onClick={run(() => {
            if (!core || !world || !result) return;
            const got = ask(core, 'limitsRules', {
              fn: 'reputation.evaluate',
              subject: world.agent.did_key,
              at: iso(new Date()),
              policy: { minComposite: NEEDED },
              computedScore: { composite: result.score.composite, dimensions: result.score.dimensions },
            });
            setAsked([{ what: `a call by an agent scoring ${result.score.composite}`, ok: got.allowed, words: got.allowed ? '' : `the score is below ${NEEDED}` }]);
          })}
        >
          Ask to be let in
        </Button>
        {asked.length > 0 && <Verdicts rows={asked} />}
        <Said>Add a broken rule, then ask again.</Said>
      </Step>
    </>
  );
}

export default function ReputationDemo() {
  return (
    <Lab heading="Receipts in, score out" note="Three steps · reputation" needs={[...KEY_CALLS, 'signDual', 'limitsRules']}>
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
