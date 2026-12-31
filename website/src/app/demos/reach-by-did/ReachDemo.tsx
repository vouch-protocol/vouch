'use client';

import React, { useState } from 'react';

import { Button, Buttons, Card, Lab, Said, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, ask, iso, issue, newIdentity, short, type Core, type Identity } from '../_shared/wasm';

/** `routeBuild` and `routeAccept`, then `envelopeSeal` and `envelopeOpen`. */

type Route = { record: string; seq: number };
type World = { agent: Identity; me: Identity; old: Route; current: Route };

function sign(core: Core, by: Identity, endpoint: string, lastSeq: number): Route {
  return ask<Route>(core, 'transportRules', {
    fn: 'routeBuild',
    seedB64: by.seed_b64,
    did: by.did_key,
    endpoint,
    lastSeq,
    now: iso(new Date()),
  });
}

function accept(core: Core, world: World, what: string, record: string, highestSeq: number | null): Row {
  const got = ask(core, 'transportRules', {
    fn: 'routeAccept',
    record,
    did: world.agent.did_key,
    highestSeq,
    now: iso(new Date()),
  });
  const ok = !got.refused;
  return { what, ok, words: ok ? 'signed by the agent, in date and the newest seen' : got.refused };
}

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [routes, setRoutes] = useState<Row[]>([]);
  const [envelopes, setEnvelopes] = useState<Row[]>([]);

  const route = (what: string, record: (c: Core, w: World) => string, seen = true) =>
    run(() => {
      if (core && world) setRoutes([...routes, accept(core, world, what, record(core, world), seen ? world.old.seq : null)]);
    });
  const envelope = (what: string, change: (wire: string) => string) =>
    run(() => {
      if (!core || !world) return;
      const payload = issue(core, world.me, { action: 'share', target: world.agent.did_key, resource: 'report-q3' });
      const { wire } = ask(core, 'transportRules', {
        fn: 'envelopeSeal',
        to: world.agent.did_key,
        from: world.me.did_key,
        payload: JSON.stringify(payload),
        now: iso(new Date()),
      });
      const got = ask(core, 'transportRules', { fn: 'envelopeOpen', wire: change(wire) });
      setEnvelopes([
        ...envelopes,
        { what, ok: !got.refused, words: got.refused ?? 'the parts match the seal' },
      ]);
    });

  return (
    <>
      <Step n={1} title="The agent moves, and signs its new address" done={!!world}>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core) return;
            const agent = newIdentity(core);
            const old = sign(core, agent, 'https://old.acme.com/agent', 0);
            const current = sign(core, agent, 'https://new.acme.com/agent', old.seq);
            setWorld({ agent, me: newIdentity(core), old, current });
            setRoutes([]);
            setEnvelopes([]);
          })}
        >
          {world ? 'Start again with new keys' : 'Sign two addresses'}
        </Button>
        {world && (
          <Card label="The agent you want to reach">
            {`${short(world.agent.did_key)}\nbefore: https://old.acme.com/agent\nnow:    https://new.acme.com/agent`}
          </Card>
        )}
      </Step>

      <Step n={2} title="Which address do you use?" done={routes.some((r) => !r.ok)}>
        <Buttons>
          <Button disabled={!world} onClick={route('the new address', (_c, w) => w.current.record, false)}>
            Use the new one
          </Button>
          <Button
            quiet
            disabled={!world}
            onClick={run(() => {
              if (!core || !world) return;
              setRoutes([...routes, accept(core, world, 'the old address, sent again', world.old.record, world.current.seq)]);
            })}
          >
            Replay the old one
          </Button>
          <Button
            quiet
            disabled={!world}
            onClick={route('an address pointing at evil.example', (_c, w) =>
              w.current.record.replace('new.acme.com', 'evil.example'),
            )}
          >
            Point it at evil.example
          </Button>
        </Buttons>
        {routes.length > 0 && <Verdicts rows={routes} yes="USED" />}
      </Step>

      <Step n={3} title="Send it an envelope" done={envelopes.length > 0}>
        <Buttons>
          <Button disabled={!world} onClick={envelope('the envelope as sent', (wire) => wire)}>
            Send it
          </Button>
          <Button
            quiet
            disabled={!world}
            onClick={envelope('the envelope, changed on the way', (wire) => wire.replace('report-q3', 'salaries'))}
          >
            Change it on the way
          </Button>
        </Buttons>
        {envelopes.length > 0 && <Verdicts rows={envelopes} yes="OPENED" />}
        <Said>Inside is a signed credential, which the receiving agent checks on its own.</Said>
      </Step>
    </>
  );
}

export default function ReachDemo() {
  return (
    <Lab
      heading="A signed address and a sealed envelope"
      note="Three steps · reach agents by identity"
      needs={[...KEY_CALLS, 'issueCredential', 'transportRules']}
    >
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
