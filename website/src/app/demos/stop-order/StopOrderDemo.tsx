'use client';

import React, { useState } from 'react';

import { Button, Buttons, Card, Lab, Said, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, iso, mldsaKeysOf, newIdentity, short, type Core, type Identity } from '../_shared/wasm';

/** `roboticsBuildKillswitch` and `roboticsVerifyKillswitch`. */

type World = { officer: Identity; stranger: Identity; robot: Identity };

function order(core: Core, world: World, by: Identity): string {
  return core.roboticsBuildKillswitch(
    by.seed_b64,
    JSON.stringify({
      issuerDid: by.did_key,
      target: world.robot.did_key,
      reason: 'spill on the floor',
      command: 'halt',
      validFrom: iso(new Date()),
      validUntil: iso(new Date(Date.now() + 600_000)),
      mldsaSecretKey: by.mldsa.secret_b64,
      mldsaPublicKey: by.mldsa.public_b64,
    }),
  );
}

/** The robot's check: the officer is the only one on its list. */
function obeys(core: Core, world: World, what: string, signed: string, by: Identity): Row {
  const got = core.roboticsVerifyKillswitch(
    signed,
    by.public_b64,
    JSON.stringify([world.officer.did_key]),
    by.did_key,
    iso(new Date()),
    JSON.stringify({ mldsaKeys: mldsaKeysOf(by) }),
  );
  const ok = !!got && got !== 'null';
  return { what, ok, words: ok ? 'the robot halts' : 'the robot carries on' };
}

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [rows, setRows] = useState<Row[]>([]);

  const send = (what: string, make: (c: Core, w: World) => [string, Identity]) =>
    run(() => {
      if (!core || !world) return;
      const [signed, by] = make(core, world);
      setRows([...rows, obeys(core, world, what, signed, by)]);
    });

  return (
    <>
      <Step n={1} title="The robot learns who may stop it" done={!!world}>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core) return;
            setWorld({ officer: newIdentity(core), stranger: newIdentity(core), robot: newIdentity(core) });
            setRows([]);
          })}
        >
          {world ? 'Start again with new keys' : 'Set up the robot'}
        </Button>
        {world && (
          <Card label="On the robot">{`may stop me: the safety officer, ${short(world.officer.did_key)}`}</Card>
        )}
      </Step>

      <Step n={2} title="Orders arrive" done={rows.length > 1}>
        <Buttons>
          <Button disabled={!world} onClick={send('the officer says halt', (c, w) => [order(c, w, w.officer), w.officer])}>
            The officer says halt
          </Button>
          <Button quiet disabled={!world} onClick={send('a stranger says halt', (c, w) => [order(c, w, w.stranger), w.stranger])}>
            A stranger says halt
          </Button>
          <Button
            quiet
            disabled={!world}
            onClick={send('the officer’s order, with the reason edited', (c, w) => [
              order(c, w, w.officer).replace('spill on the floor', 'fire drill'),
              w.officer,
            ])}
          >
            Edit the officer&apos;s order
          </Button>
        </Buttons>
        {rows.length > 0 && <Verdicts rows={rows} yes="OBEYED" />}
        <Said>A refused order changes nothing on the robot.</Said>
      </Step>
    </>
  );
}

export default function StopOrderDemo() {
  return (
    <Lab
      heading="Who may stop this robot"
      note="Two steps · kill switch credential"
      needs={[...KEY_CALLS, 'roboticsBuildKillswitch', 'roboticsVerifyKillswitch']}
    >
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
