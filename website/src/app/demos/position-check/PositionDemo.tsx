'use client';

import React, { useState } from 'react';

import { Button, Buttons, Card, Lab, Said, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, iso, mldsaKeysOf, newIdentity, toUrl, type Core, type Identity, type Json } from '../_shared/wasm';

/** Signed range observations, counted by `location_confirmed`. */

type Position = [number, number, number];
const REAL: Position = [3, 4, 0];
const POSTS: Position[] = [
  [0, 0, 0],
  [10, 0, 0],
  [0, 10, 0],
];
const metres = (a: Position, b: Position) => Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]);

type World = { robot: Identity; observers: Identity[]; observations: Json[] };

function measure(core: Core): World {
  const robot = newIdentity(core);
  const observers = POSTS.map(() => newIdentity(core));
  const observations = observers.map((by, i) =>
    JSON.parse(
      core.roboticsBuildRangeObservation(
        by.seed_b64,
        JSON.stringify({
          observerDid: by.did_key,
          targetDid: robot.did_key,
          observerPosition: POSTS[i],
          measuredRangeM: Math.round(metres(POSTS[i], REAL) * 100) / 100,
          nonce: `measure-${i}`,
          epoch: 1,
          mldsaSecretKey: by.mldsa.secret_b64,
          mldsaPublicKey: by.mldsa.public_b64,
        }),
      ),
    ),
  );
  return { robot, observers, observations };
}

function confirm(core: Core, world: World, what: string, claimed: Position, observations: Json[]): Row {
  const ok = JSON.parse(
    core.roboticsCall(
      'location_confirmed',
      JSON.stringify({
        params: {
          claimedPosition: claimed,
          observations,
          publicKeys: Object.fromEntries(world.observers.map((o) => [o.did_key, toUrl(o.public_b64)])),
          targetDid: world.robot.did_key,
          threshold: 2,
          toleranceM: 0.5,
        },
        mldsaKeys: mldsaKeysOf(...world.observers),
      }),
    ),
  ) as boolean;
  return { what, ok, words: ok ? 'at least two observers agree' : 'fewer than two observers agree' };
}

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [rows, setRows] = useState<Row[]>([]);

  const claim = (what: string, at: Position, change: (o: Json[]) => Json[] = (o) => o) =>
    run(() => {
      if (core && world) setRows([...rows, confirm(core, world, what, at, change(world.observations))]);
    });

  return (
    <>
      <Step n={1} title="Three neighbours measure the robot" done={!!world}>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core) return;
            setWorld(measure(core));
            setRows([]);
          })}
        >
          {world ? 'Measure again with new keys' : 'Measure'}
        </Button>
        {world && (
          <Card label="Signed measurements">
            {world.observations
              .map((o, i) => `observer at (${POSTS[i][0]}, ${POSTS[i][1]}): ${o.credentialSubject.measuredRangeM} metres`)
              .join('\n')}
          </Card>
        )}
      </Step>

      <Step n={2} title="The robot says where it is" done={rows.some((r) => !r.ok)}>
        <Buttons>
          <Button disabled={!world} onClick={claim('"I am at (3, 4)"', REAL)}>
            Claim (3, 4)
          </Button>
          <Button disabled={!world} onClick={claim('"I am at (9, 9)"', [9, 9, 0])}>
            Claim (9, 9)
          </Button>
          <Button
            quiet
            disabled={!world}
            onClick={claim('(3, 4), with two measurements edited', REAL, (o) =>
              o.map((obs, i) =>
                i < 2 ? { ...obs, credentialSubject: { ...obs.credentialSubject, measuredRangeM: 1 } } : obs,
              ),
            )}
          >
            Edit two measurements
          </Button>
        </Buttons>
        {rows.length > 0 && <Verdicts rows={rows} yes="CONFIRMED" />}
        <Said>An edited measurement no longer carries its observer&apos;s signature, so it is not counted.</Said>
      </Step>
    </>
  );
}

export default function PositionDemo() {
  return (
    <Lab
      heading="Believe it when others can confirm it"
      note="Two steps · position checks"
      needs={[...KEY_CALLS, 'roboticsBuildRangeObservation', 'roboticsCall']}
    >
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
