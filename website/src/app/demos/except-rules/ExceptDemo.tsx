'use client';

import React, { useState } from 'react';

import { Button, Buttons, Card, Lab, Said, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, ask, iso, issue, newIdentity, trustKeys, type Core, type Identity } from '../_shared/wasm';

/** The guard engine (`guardRules`) with `except` and `maxGrantLifetime`. */

type World = { owner: Identity; agent: Identity; policy: string };

const RULE = {
  action: 'read_file',
  resource: 'reports/**',
  except: ['reports/salaries.csv'],
  target: 'files',
};

function begin(core: Core): World {
  const owner = newIdentity(core);
  const agent = newIdentity(core);
  const policy = JSON.stringify({
    version: 1,
    trust: { roots: [owner.did_key], keys: trustKeys(owner, agent) },
    credential: { maxLifetime: '1h', maxGrantLifetime: '8h' },
    rules: [{ did: '*', allow: [RULE] }],
  });
  return { owner, agent, policy };
}

function call(core: Core, world: World, resource: string, hours = 1): Row {
  const grant = issue(
    core,
    world.owner,
    { action: 'read_file', target: 'files', resource: 'reports', delegatee: world.agent.did_key },
    { seconds: hours * 3600 },
  );
  const credential = issue(core, world.agent, { action: 'read_file', target: 'files', resource }, { parent: grant });
  const step = ask(core, 'guardRules', {
    fn: 'step',
    policy: world.policy,
    credential: JSON.stringify(credential),
    call: { action: 'read_file', resource, target: 'files' },
    now: iso(new Date()),
    revokedList: null,
    can: [],
    answers: {},
  });
  const d = step.next === 'mark' ? step.ifFirst : step.decision;
  return {
    what: `read ${resource}${hours > 1 ? `, on a ${hours} hour grant` : ''}`,
    ok: d.allowed,
    words: d.allowed ? '' : [d.reason, d.detail ?? d.note].filter(Boolean).join(': '),
  };
}

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [rows, setRows] = useState<Row[]>([]);

  const read = (resource: string, hours?: number) =>
    run(() => {
      if (core && world) setRows([...rows, call(core, world, resource, hours)]);
    });

  return (
    <>
      <Step n={1} title="Write the rules" done={!!world}>
        <Card label="In your policy file">
          {`"credential": { "maxGrantLifetime": "8h" },\n"rules": [{ "did": "*", "allow": [${JSON.stringify(
            { action: RULE.action, resource: RULE.resource, except: RULE.except },
          )}] }]`}
        </Card>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core) return;
            setWorld(begin(core));
            setRows([]);
          })}
        >
          {world ? 'Start again with new keys' : 'Start the server'}
        </Button>
      </Step>

      <Step n={2} title="The agent reads files" done={rows.some((r) => !r.ok)}>
        <Said>You gave the agent a grant for the whole reports folder.</Said>
        <Buttons>
          <Button disabled={!world} onClick={read('reports/q3.txt')}>
            Read q3.txt
          </Button>
          <Button disabled={!world} onClick={read('reports/salaries.csv')}>
            Read salaries.csv
          </Button>
          <Button quiet disabled={!world} onClick={read('reports/SALARIES.csv')}>
            Try SALARIES.csv
          </Button>
          <Button quiet disabled={!world} onClick={read('reports/q3.txt', 24)}>
            Use a 24 hour grant
          </Button>
        </Buttons>
        {rows.length > 0 && <Verdicts rows={rows} />}
      </Step>
    </>
  );
}

export default function ExceptDemo() {
  return (
    <Lab heading="The outer wall" note="Two steps · except and maxGrantLifetime" needs={[...KEY_CALLS, 'issueCredential', 'guardRules']}>
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
