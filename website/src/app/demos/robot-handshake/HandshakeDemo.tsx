'use client';

import React, { useState } from 'react';

import { Button, Buttons, Card, Lab, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, iso, mldsaKeysOf, newIdentity, type Core, type Identity } from '../_shared/wasm';

/** HELLO, ACCEPT and CONFIRM from the robotics rules. */

const PROPOSED = ['carry', 'open_door', 'charge'];
const OFFERED = ['carry', 'charge', 'weld'];
const POLICY = JSON.stringify({ trustedDomains: [], acceptUnknown: true });

const keys = (by: Identity) => ({ mldsaSecretKey: by.mldsa.secret_b64, mldsaPublicKey: by.mldsa.public_b64 });
const pinned = (by: Identity) => JSON.stringify({ mldsaKeys: mldsaKeysOf(by) });

type World = { porter: Identity; lift: Identity; hello: string; accept: string; scope: string[] };

/** The porter checks the lift's ACCEPT against the HELLO it sent. */
function verify(core: Core, porter: Identity, lift: Identity, hello: string, accept: string): string {
  return core.roboticsVerifyAccept(accept, lift.public_b64, hello, 'meet-1', POLICY, lift.did_key, iso(new Date()), pinned(lift));
}

function meet(core: Core): World {
  const porter = newIdentity(core);
  const lift = newIdentity(core);
  const hello = core.roboticsBuildHello(
    porter.seed_b64,
    JSON.stringify({ fromDid: porter.did_key, proposedScope: PROPOSED, nonce: 'meet-1', issuedAt: iso(new Date()), ...keys(porter) }),
  );
  const accept = core.roboticsBuildAccept(
    lift.seed_b64,
    hello,
    porter.public_b64,
    POLICY,
    JSON.stringify({
      fromDid: lift.did_key,
      offeredScope: OFFERED,
      sessionId: 'session-1',
      validUntil: iso(new Date(Date.now() + 600_000)),
      created: iso(new Date()),
      ...keys(lift),
    }),
    pinned(porter),
  );
  const session = JSON.parse(verify(core, porter, lift, hello, accept));
  return { porter, lift, hello, accept, scope: session.scope };
}

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [rows, setRows] = useState<Row[]>([]);

  return (
    <>
      <Step n={1} title="The porter robot says hello, the lift answers" done={!!world}>
        <Card label="What each one can offer">{`porter proposes: ${PROPOSED.join(', ')}\nlift offers:     ${OFFERED.join(', ')}`}</Card>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core) return;
            setWorld(meet(core));
            setRows([]);
          })}
        >
          {world ? 'Meet again with new keys' : 'Meet'}
        </Button>
        {world && <Card label="Agreed for this session">{world.scope.join(', ')}</Card>}
      </Step>

      <Step n={2} title="Finish, and try to cheat" done={rows.length > 1}>
        <Buttons>
          <Button
            disabled={!world}
            onClick={run(() => {
              if (!core || !world) return;
              const session = verify(core, world.porter, world.lift, world.hello, world.accept);
              const confirm = core.roboticsBuildConfirm(
                world.porter.seed_b64,
                world.porter.did_key,
                session,
                iso(new Date()),
                JSON.stringify(keys(world.porter)),
              );
              const ok = core.roboticsVerifyConfirm(
                confirm,
                world.porter.public_b64,
                world.accept,
                world.porter.did_key,
                iso(new Date()),
                pinned(world.porter),
              );
              setRows([...rows, { what: 'the porter confirms', ok, words: ok ? 'the session is open' : 'no session' }]);
            })}
          >
            Confirm the session
          </Button>
          <Button
            quiet
            disabled={!world}
            onClick={run(() => {
              if (!core || !world) return;
              const forged = world.accept.replace('"charge"', '"weld"');
              const session = verify(core, world.porter, world.lift, world.hello, forged);
              const ok = !!session && session !== 'null';
              setRows([...rows, { what: 'an answer with "weld" slipped in', ok, words: ok ? '' : 'the lift did not sign that' }]);
            })}
          >
            Slip &ldquo;weld&rdquo; into the answer
          </Button>
        </Buttons>
        {rows.length > 0 && <Verdicts rows={rows} />}
      </Step>
    </>
  );
}

export default function HandshakeDemo() {
  return (
    <Lab
      heading="Three signed messages"
      note="Two steps · robot handshake"
      needs={[...KEY_CALLS, 'roboticsBuildHello', 'roboticsBuildAccept', 'roboticsVerifyAccept', 'roboticsBuildConfirm', 'roboticsVerifyConfirm']}
    >
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
