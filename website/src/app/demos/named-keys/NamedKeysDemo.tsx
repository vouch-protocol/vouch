'use client';

import React, { useState } from 'react';

import { Button, Buttons, Card, Lab, Said, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, short, type Core, type Json } from '../_shared/wasm';
import { agentLine, begin, check, handOver, signCall, type Caller, type World } from './engine';

const WHAT: Record<Caller, string> = {
  helper: 'read q3.txt, signed with both of its keys',
  'one signature': 'read q3.txt, signed with one key',
  forger: 'read q3.txt, with the helper’s first key and a second key of the forger’s own',
};

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [line, setLine] = useState('');
  const [grant, setGrant] = useState<Json>(null);
  const [rows, setRows] = useState<Row[]>([]);

  const call = (caller: Caller, namesKeys = true) =>
    run(() => {
      if (!core || !world) return;
      const under = namesKeys ? grant : handOver(core, world, false);
      const said = check(core, world, signCall(core, world, under, caller));
      const named = said.namedBy === world.lead.did_key ? 'The helper’s key was named by Acme’s agent.' : '';
      setRows([
        ...rows,
        {
          who: caller === 'forger' ? 'Forger' : 'Helper',
          what: namesKeys ? WHAT[caller] : `${WHAT[caller]}, on a grant that names no keys`,
          ok: said.ok,
          words: said.ok ? named : [said.words, said.log && `The server’s log adds: ${said.log}`].filter(Boolean).join('. '),
        },
      ]);
    });

  return (
    <>
      <Step n={1} title="Tell the server about Acme" done={!!world}>
        <Said>The server gets Acme’s two public keys. Nobody tells it about Acme’s agent or the helper.</Said>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core) return;
            const made = begin(core);
            setWorld(made);
            setLine(agentLine(core, made.helper));
            setGrant(null);
            setRows([]);
          })}
        >
          {world ? 'Start again with new keys' : 'Start the server'}
        </Button>
        {world && (
          <Card label="The keys in its policy">
            {`Acme\n  Ed25519  ${short(world.owner.multikey)}\n  ML-DSA   ${short(world.owner.mldsa.multikey)}`}
          </Card>
        )}
      </Step>

      <Step n={2} title="Acme’s agent gives the helper a grant" done={!!grant}>
        <Said>The helper hands over one line: its name and its second key. Nothing in it is secret. The agent’s grant writes that key down.</Said>
        {world && (
          <Card label="The helper’s line">{`${short(world.helper.did_key)}=${short(line.slice(line.indexOf('=') + 1))}`}</Card>
        )}
        <Button
          disabled={!world}
          onClick={run(() => {
            if (core && world) setGrant(handOver(core, world));
          })}
        >
          Write the grant
        </Button>
        {grant && (
          <Card label="In the grant">
            {JSON.stringify(
              {
                action: grant.credentialSubject.intent.action,
                resource: grant.credentialSubject.intent.resource,
                delegatee: short(grant.credentialSubject.intent.delegatee),
                delegateeKeys: { mldsa: short(grant.credentialSubject.intent.delegateeKeys.mldsa) },
              },
              null,
              2,
            )}
          </Card>
        )}
      </Step>

      <Step n={3} title="Call the server" done={rows.some((r) => r.ok) && rows.some((r) => !r.ok)}>
        <Said>
          Let the helper call first. Then play a forger who has copied the helper’s first key, which is the best a thief
          could do if Ed25519 were ever broken.
        </Said>
        <Buttons>
          <Button disabled={!grant} onClick={call('helper')}>
            The helper reads q3.txt
          </Button>
          <Button disabled={!grant} onClick={call('forger')}>
            Forge the helper’s call
          </Button>
          <Button quiet disabled={!grant} onClick={call('one signature')}>
            Sign with one key
          </Button>
          <Button quiet disabled={!grant} onClick={call('helper', false)}>
            Use a grant that names no keys
          </Button>
        </Buttons>
        {rows.length > 0 && <Verdicts rows={rows} />}
      </Step>
    </>
  );
}

export default function NamedKeysDemo() {
  return (
    <Lab
      heading="From Acme to the helper"
      note="Three steps · keys named in grants"
      needs={[...KEY_CALLS, 'issueCredential', 'attachProof', 'grantChainRules', 'guardRules']}
    >
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
