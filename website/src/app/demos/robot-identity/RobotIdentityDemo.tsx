'use client';

import React, { useState } from 'react';

import { Button, Buttons, Card, Lab, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, iso, mldsaKeysOf, newIdentity, short, toB64, toUrl, type Core, type Identity } from '../_shared/wasm';

/** `roboticsMintIdentity` and `roboticsVerifyIdentity`, with the chip pinned. */

type World = { robot: Identity; chip: Identity; other: Identity; identity: string };

function mint(core: Core): World {
  const [robot, chip, other] = [0, 1, 2].map(() => newIdentity(core));
  // The chip signs that this robot key is its own.
  const bound = core.canonicalize(JSON.stringify({ key: robot.multikey, robotDid: robot.did_key }));
  const identity = core.roboticsMintIdentity(
    robot.seed_b64,
    JSON.stringify({
      robotDid: robot.did_key,
      make: 'Acme',
      model: 'Porter 2',
      serial: 'P2-0042',
      rootKind: 'software-reference',
      rootPublicMultibase: chip.multikey,
      attestation: `u${toUrl(core.ed25519Sign(chip.seed_b64, toB64(bound)))}`,
      validFrom: iso(new Date()),
      mldsaSecretKey: robot.mldsa.secret_b64,
      mldsaPublicKey: robot.mldsa.public_b64,
    }),
  );
  return { robot, chip, other, identity };
}

function check(core: Core, world: World, what: string, identity: string, chip: Identity): Row {
  const got = core.roboticsVerifyIdentity(
    identity,
    world.robot.public_b64,
    world.robot.did_key,
    chip.multikey,
    iso(new Date()),
    JSON.stringify({ mldsaKeys: mldsaKeysOf(world.robot) }),
  );
  const ok = !!got && got !== 'null';
  return { what, ok, words: ok ? 'this robot, on this chip' : 'the identity does not hold here' };
}

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [rows, setRows] = useState<Row[]>([]);

  const look = (what: string, f: (w: World) => [string, Identity]) =>
    run(() => {
      if (!core || !world) return;
      const [identity, chip] = f(world);
      setRows([...rows, check(core, world, what, identity, chip)]);
    });

  return (
    <>
      <Step n={1} title="Give the robot its identity" done={!!world}>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core) return;
            setWorld(mint(core));
            setRows([]);
          })}
        >
          {world ? 'Start again with new keys' : 'Make the identity'}
        </Button>
        {world && (
          <Card label="Signed identity">
            {`Acme Porter 2, serial P2-0042\nrobot: ${short(world.robot.did_key)}\nchip:  ${short(world.chip.multikey)}`}
          </Card>
        )}
      </Step>

      <Step n={2} title="Check it, then try to move it" done={rows.some((r) => !r.ok)}>
        <Buttons>
          <Button disabled={!world} onClick={look('on its own chip', (w) => [w.identity, w.chip])}>
            Check it on its own chip
          </Button>
          <Button quiet disabled={!world} onClick={look('copied to another chip', (w) => [w.identity, w.other])}>
            Copy it to another body
          </Button>
          <Button
            quiet
            disabled={!world}
            onClick={look('with serial P2-0043', (w) => [w.identity.replace('P2-0042', 'P2-0043'), w.chip])}
          >
            Change the serial number
          </Button>
        </Buttons>
        {rows.length > 0 && <Verdicts rows={rows} yes="VERIFIED" />}
      </Step>
    </>
  );
}

export default function RobotIdentityDemo() {
  return (
    <Lab
      heading="One identity, one body"
      note="Two steps · robot identity"
      needs={[...KEY_CALLS, 'canonicalize', 'ed25519Sign', 'roboticsMintIdentity', 'roboticsVerifyIdentity']}
    >
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
