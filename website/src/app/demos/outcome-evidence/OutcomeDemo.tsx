'use client';

import React, { useState } from 'react';

import { Button, Buttons, Card, Lab, Said, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, ask, iso, methodOf, newIdentity, short, type Core, type Identity, type Json } from '../_shared/wasm';

/**
 * `commitOutcome` signs a salted digest of the claim; `attestOutcome` and
 * `verifyAttestation` settle it and check that it came after.
 */

type World = { agent: Identity; station: Identity; commitment: string; secret: string };

const signer = (by: Identity, at: Date) => ({
  did: by.did_key,
  verificationMethod: methodOf(by),
  created: iso(at),
  seed: by.seed_b64,
  mldsaSecretKey: by.mldsa.secret_b64,
  mldsaPublicKey: by.mldsa.public_b64,
});

/** An hour ago, so the settlement below clearly comes later. */
const earlier = (hours: number) => new Date(Date.now() - hours * 3600_000);

function begin(core: Core): World {
  const agent = newIdentity(core);
  const station = newIdentity(core);
  const made = ask(core, 'accountabilityRules', {
    fn: 'commitOutcome',
    signer: signer(agent, earlier(1)),
    claim: { rainTomorrow: 'yes' },
    settlement: { method: 'weather-station', resolutionCriteria: 'more than 1 mm in the rain gauge' },
    private: true,
  });
  return { agent, station, commitment: made.document, secret: made.secret };
}

function settle(core: Core, world: World, at: Date, extra: Json): Row {
  const what = extra.claim ? 'settle as if it had said "no"' : `settle, dated ${at < earlier(1.5) ? 'before the forecast' : 'now'}`;
  try {
    const attestation = ask(core, 'accountabilityRules', {
      fn: 'attestOutcome',
      signer: signer(world.station, at),
      commitment: world.commitment,
      outcome: { rainMm: extra.claim ? 0 : 3 },
      matches: true,
      ...extra,
    }).document;
    const got = ask(core, 'accountabilityRules', {
      fn: 'verifyAttestation',
      attestation,
      publicKey: world.station.public_b64,
      mldsaPublicKey: world.station.mldsa.multikey,
      commitment: world.commitment,
      committerPublicKey: world.agent.public_b64,
      committerMldsaPublicKey: world.agent.mldsa.multikey,
    });
    return {
      what,
      ok: got.ok,
      words: got.ok ? 'it opens the sealed forecast: "yes", and the gauge read 3 mm' : got.reasons.join(', '),
    };
  } catch (e) {
    return { what, ok: false, words: e instanceof Error ? e.message : String(e) };
  }
}

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [rows, setRows] = useState<Row[]>([]);

  const add = (f: (c: Core, w: World) => Row) =>
    run(() => {
      if (core && world) setRows([...rows, f(core, world)]);
    });

  return (
    <>
      <Step n={1} title="The agent seals its forecast" done={!!world}>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core) return;
            setWorld(begin(core));
            setRows([]);
          })}
        >
          {world ? 'Start again with new keys' : 'Seal the forecast'}
        </Button>
        {world && (
          <>
            <Card label="What everyone can see">
              {`agent: ${short(world.agent.did_key)}\nsealed claim: ${JSON.parse(world.commitment).credentialSubject.commitment.digest}`}
            </Card>
            <Said>
              The forecast is &ldquo;rain tomorrow: yes&rdquo;, but all anyone sees is its seal. The agent keeps the
              words and a secret number to open it with later.
            </Said>
          </>
        )}
      </Step>

      <Step n={2} title="Someone else settles it" done={rows.length > 0}>
        <Buttons>
          <Button disabled={!world} onClick={add((c, w) => settle(c, w, new Date(), { secret: w.secret }))}>
            Settle it with the rain gauge
          </Button>
          <Button
            quiet
            disabled={!world}
            onClick={add((c, w) =>
              settle(c, w, new Date(), { claim: { rainTomorrow: 'no' }, salt: JSON.parse(w.secret).salt }),
            )}
          >
            Claim it said &ldquo;no&rdquo;
          </Button>
          <Button quiet disabled={!world} onClick={add((c, w) => settle(c, w, earlier(2), { secret: w.secret }))}>
            Backdate the result
          </Button>
        </Buttons>
        {rows.length > 0 && <Verdicts rows={rows} yes="VERIFIED" />}
      </Step>
    </>
  );
}

export default function OutcomeDemo() {
  return (
    <Lab heading="Say it first, settle it later" note="Two steps · outcome evidence" needs={[...KEY_CALLS, 'accountabilityRules']}>
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
